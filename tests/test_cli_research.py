"""The research side of the command line: take a researcher's folder in, check it, show it, approve it, and plan with it."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import researching
from attackclear import answer
from attackclear.cli import main
from attackclear.library import DATA

PHISHED = DATA / "scenarios" / "phished-workstation"
KEY = researching.KEY
PRODUCT = ('\n[[product]]\nid = "sw1"\nname = "ExampleOS Server"\nversion = "12.4"\nvendor = "examplesoft"\n'
           'role = "operating-system"\nabout = ["d2"]\nbasis = "asserted"\nby = "responder-one"\n')


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "incident"
        shutil.copytree(PHISHED, self.folder)
        with open(self.folder / "record.toml", "a") as handle:
            handle.write(PRODUCT)
        # what the researcher is handed, and what the researcher returns
        self.code, out, _ = self.run_command("research", "request", str(self.folder), "--format", "json", "--show",
                                             "--key", KEY, "--binding", "synthetic-stack", "--person-authored")
        self.asked = json.loads(out)
        self.rid = self.asked["id"]
        self.pages = self.root / "pages"
        self.pages.mkdir()
        for name in researching.CAPTURES:
            shutil.copy(researching.FOLDER / name, self.pages / name)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*argv] if argv[0] != "research" else [argv[0], argv[1], *argv[2:]])
        return code, out.getvalue(), err.getvalue()

    def research(self, step, *more, folder=True):
        base = [str(self.folder)] if folder else []
        return self.run_command("research", step, *base, *more, "--person-authored")

    def captured(self):
        for row, name in zip(researching.provenance(), researching.CAPTURES):
            code, out, err = self.run_command(
                "research", "capture", str(self.folder), self.rid, str(self.pages / name), "--url", row["url"],
                "--retrieved", row["retrieved"], "--by", row["retrieved_by"], "--publisher", row["publisher"],
                "--title", row["title"])
            self.assertEqual(code, 0, out + err)

    def shown(self):
        """The procedure_sha256 that show prints, as an approver reads it."""
        code, out, err = self.research("show", self.rid, "--binding", "synthetic-stack")
        self.assertEqual(code, 0, out + err)
        return next(line.split(": ")[1] for line in out.splitlines() if "procedure_sha256: " in line)

    def written(self):
        text = (researching.FOLDER / "answer.toml").read_text(encoding="utf-8")
        text = text.replace("@REQUEST@", self.rid).replace("@SHA256@", self.asked["sha256"])
        (self.folder / "research" / self.rid / "answer.toml").write_text(text, encoding="utf-8")

    def approve(self, by, role, *more):
        return self.research("approve", self.rid, "--by", by, "--role", role, "--date", "2026-03-05",
                             "--version", "12.4", "--sha256", self.shown(), "--choose", "disable-first=at-once",
                             "--ack", "gap:rollback", "--ack", "opened:S1", "--ack", "opened:S2",
                             "--ack", "unverified:step-1", "--ack", "unverified:step-2",
                             "--ack", "unverified:verification-1", "--binding", "synthetic-stack", *more)


class WholePath(Base):
    def test_from_request_to_a_plan_with_the_removal_unblocked(self):
        self.assertEqual(self.code, 0)
        self.captured()
        code, out, err = self.research("new-answer", self.rid, "--binding", "synthetic-stack")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.research("new-answer", self.rid, "--binding", "synthetic-stack")[0], 2)
        self.written()
        code, out, err = self.research("check", self.rid, "--binding", "synthetic-stack")
        self.assertEqual(code, 0, out + err)
        self.assertIn(f"{self.rid}: checked", out)
        self.assertIn("gap:rollback", out)
        code, out, err = self.research("show", self.rid, "--binding", "synthetic-stack")
        self.assertEqual(code, 0, err)
        for words in ("docs.example.com", "vendor", "extask remove --name {persistence_name} --yes", "disable-first"):
            self.assertIn(words, out)
        self.assertEqual(self.approve("j.doe", "system-owner")[0], 0)
        code, out, _ = self.research("status", "--binding", "synthetic-stack")
        self.assertIn("checked", out)
        code, out, err = self.approve("a.chief", "incident-lead")
        self.assertEqual(code, 0, out + err)
        self.assertIn("now approved", out)
        plan_file = self.root / "plan.json"
        code, out, err = self.run_command("plan", str(self.folder), "--format", "json", "--out", str(plan_file),
                                          "--binding", "synthetic-stack", "--person-authored")
        self.assertIn(code, (0, 3), err)
        found = json.loads(plan_file.read_text())
        steps = {s["id"]: s for s in found["steps"]}
        removal = next(s for sid, s in steps.items() if sid.startswith("remove-scheduled-task@"))
        self.assertEqual((removal["procedure"]["key"], removal["effect"], removal["gate"]),
                         (KEY, "destructive", "two-person"))
        self.assertTrue(steps[f"approve-procedure@procedure:{KEY}"]["done"])
        code, out, err = self.run_command("lint", str(plan_file), "--record", str(self.folder))
        self.assertEqual((code, out.strip()), (0, "clean"), out + err)
        code, out, _ = self.research("status", "--binding", "synthetic-stack")
        self.assertIn("approved", out)

    def test_each_refusal(self):
        self.captured()
        self.research("new-answer", self.rid, "--binding", "synthetic-stack")
        self.written()
        # the researcher, a model, a missing acknowledgement, a wrong role, a wrong version
        code, out, err = self.approve("Researcher One", "system-owner")
        self.assertEqual(code, 1)
        self.assertIn("research", err)
        self.assertEqual(self.approve("model-x", "system-owner", "--model", "model-x")[0], 1)
        self.assertEqual(self.approve("j.doe", "network-admin")[0], 1)
        code, _, err = self.research("approve", self.rid, "--by", "j.doe", "--role", "system-owner", "--date",
                                     "2026-03-05", "--version", "12.4", "--sha256", self.shown(), "--binding",
                                     "synthetic-stack")
        self.assertEqual(code, 1)
        self.assertIn("disable-first", err)
        self.assertFalse((self.folder / "research" / "approvals.toml").exists())
        # a check that fails exits 1 and says what
        path = self.folder / "research" / self.rid / "answer.toml"
        path.write_text(path.read_text().replace('visible = true\nat = ["S1:L7-10"]', 'visible = true'))
        code, out, _ = self.research("check", self.rid, "--binding", "synthetic-stack")
        self.assertEqual(code, 1)
        self.assertIn("step 2", out)
        self.assertEqual(self.research("check", "rq-000000000000", "--binding", "synthetic-stack")[0], 2)

    def test_the_arguments_that_are_not_ids_or_files(self):
        self.assertEqual(self.run_command("research", "capture", str(self.folder), "../x", str(self.pages / "vendor.txt"),
                                          "--url", "https://docs.example.com/x", "--retrieved",
                                          "2026-03-04T08:00:00Z", "--by", "a")[0], 2)
        self.assertEqual(self.run_command("research", "capture", str(self.folder), self.rid,
                                          "https://docs.example.com/x", "--url", "https://docs.example.com/x",
                                          "--retrieved", "2026-03-04T08:00:00Z", "--by", "a")[0], 2)
        self.assertEqual(self.run_command("research", "capture", str(self.folder), self.rid,
                                          str(self.pages / "vendor.txt"), "--retrieved", "2026-03-04T08:00:00Z",
                                          "--by", "a")[0], 2)

    def test_locate_and_compare(self):
        self.captured()
        code, out, _ = self.run_command("research", "locate", str(self.folder), self.rid,
                                        "extask remove --name <name> --yes")
        self.assertEqual((code, out.strip()), (0, "S1:L8\nS3:L2"))
        other = self.root / "other.toml"
        text = (researching.FOLDER / "answer.toml").read_text().replace("@REQUEST@", self.rid) \
            .replace("@SHA256@", self.asked["sha256"]).replace("--yes", "--force")
        other.write_text(text)
        self.written()
        code, out, _ = self.run_command("research", "compare", str(self.folder), self.rid, str(other))
        self.assertEqual(code, 0)
        self.assertIn("differs-commands", out)
        self.assertIn("[[conflict]]", out)
        self.assertEqual(self.run_command("research", "compare", str(self.folder), self.rid, str(other))[1], out)

    def test_nothing_is_written_outside_the_folder(self):
        before = {p for p in self.root.rglob("*") if self.folder not in p.parents and p != self.folder}
        self.captured()
        self.research("new-answer", self.rid, "--binding", "synthetic-stack")
        self.written()
        self.research("check", self.rid, "--binding", "synthetic-stack")
        self.approve("j.doe", "system-owner")
        after = {p for p in self.root.rglob("*") if self.folder not in p.parents and p != self.folder}
        self.assertEqual(before, after)
        for path in self.pages.iterdir():
            self.assertEqual(path.read_bytes(), (researching.FOLDER / path.name).read_bytes())

    def test_the_output_holds_nothing_a_terminal_would_act_on(self):
        self.captured()
        page = (researching.FOLDER / "vendor.txt").read_text().replace("Save what it prints", "\x1b[31mSave what it prints")
        (self.pages / "vendor.txt").write_text(page)
        # a changed page is a changed capture: it is not the one taken in
        self.research("new-answer", self.rid, "--binding", "synthetic-stack")
        self.written()
        code, out, err = self.research("show", self.rid, "--binding", "synthetic-stack")
        self.assertNotIn("\x1b", out + err)


if __name__ == "__main__":
    unittest.main()


class ApprovalBindsWhatWasShown(Base):
    def ready(self):
        self.captured()
        self.research("new-answer", self.rid, "--binding", "synthetic-stack")
        self.written()

    def test_show_prints_both_hashes(self):
        self.ready()
        _, out, _ = self.research("show", self.rid, "--binding", "synthetic-stack")
        self.assertRegex(out, r"procedure_sha256: [0-9a-f]{64}")
        self.assertIn(f"request_sha256: {self.asked['sha256']}", out)

    def test_a_folder_changed_after_show_is_not_approved(self):
        self.ready()
        shown = self.shown()
        path = self.folder / "research" / self.rid / "answer.toml"
        path.write_text(path.read_text().replace("Delete", "Remove", 1))
        code, _, err = self.research("approve", self.rid, "--by", "j.doe", "--role", "system-owner", "--date",
                                     "2026-03-05", "--version", "12.4", "--sha256", shown,
                                     "--choose", "disable-first=at-once", "--binding", "synthetic-stack")
        self.assertEqual(code, 1)
        self.assertIn("not the one that was shown", err)
        self.assertNotRegex(err, r"[0-9a-f]{20}")        # the new hash is not handed out to be pasted
        self.assertFalse((self.folder / "research" / "approvals.toml").exists())

    def test_approve_without_a_hash_is_a_usage_error(self):
        self.ready()
        with self.assertRaises(SystemExit) as found:
            self.research("approve", self.rid, "--by", "j.doe", "--role", "system-owner", "--date", "2026-03-05",
                          "--version", "12.4", "--binding", "synthetic-stack")
        self.assertEqual(found.exception.code, 2)

    def test_a_matching_hash_approves(self):
        self.ready()
        code, out, err = self.approve("j.doe", "system-owner")
        self.assertEqual(code, 0, out + err)
        self.assertIn(self.shown(), out)
