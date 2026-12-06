"""`clearplan plan` holds a record to what `record check` holds it to: a record that fails is not planned."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from attackclear import plan, record, sources
from attackclear.cli import main
from attackclear.library import DATA, Library

PHISHED = DATA / "scenarios" / "phished-workstation"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "incident"
        shutil.copytree(PHISHED, self.folder)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["plan", str(self.folder), "--format", "json", *argv])
        return code, out.getvalue(), err.getvalue()

    def append(self, text):
        path = self.folder / "record.toml"
        path.write_text(path.read_text() + text)

    def refused(self, *argv):
        code, out, err = self.run_command(*argv)
        self.assertEqual(code, 1, out[:400] + err)
        self.assertNotIn("clear-plan/1", out)
        return out + err


class Checked(Base):
    def test_a_persons_record_declared_one_is_planned_as_before(self):
        code, out, err = self.run_command("--person-authored")
        self.assertEqual(code, 0, out[:400] + err)
        data, _ = record.load(self.folder / "record.toml")
        self.assertEqual(out, plan.dumps(plan.build(record.Record(data), Library(),
                                                    bundle=sources.Bundle(self.folder))))

    def test_without_the_flag_it_is_held_to_the_rules_for_a_model_and_says_so(self):
        out = self.refused()
        self.assertIn("T1053.005", out)
        self.assertIn("held to the rules for a model (--person-authored if a person wrote it)", out)

    def test_an_invented_host(self):
        self.append('\n[[device]]\nid = "d9"\nhostname = "DC-01"\nat = ["S1:L4"]\n')
        self.assertIn("DC-01", self.refused("--person-authored"))

    def test_a_secret(self):
        self.append('\n[[unknown]]\nwhat = "the password=hunter2hunter2 was used"\nmatters_for = "d1"\n')
        out = self.refused("--person-authored")
        self.assertIn("secret", out)
        self.assertNotIn("hunter2", out)

    def test_a_named_model_is_not_declared_a_person(self):
        code, out, err = self.run_command("--person-authored", "--model-author", "responder-one")
        self.assertEqual(code, 2, out[:400] + err)
        self.assertIn("T1053.005", self.refused("--model-author", "responder-one"))


class Command(Base):
    def command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as stopped:
                code = f"usage {stopped.code}"
        return code, out.getvalue(), err.getvalue()

    def plan_file(self, name="plan.json", *argv):
        path = self.folder.parent / name
        code, out, err = self.command("plan", str(self.folder), "--format", "json", "--person-authored", "--binding",
                                      "synthetic-stack", "--out", str(path), *argv)
        self.assertEqual((code, out), (0, ""), err)
        return path

    def tree(self):
        return {p.relative_to(self.folder.parent).as_posix(): p.read_bytes()
                for p in sorted(self.folder.parent.rglob("*")) if p.is_file()}

    def research(self, *argv):
        return self.command("research", "request", str(self.folder), "--person-authored", "--binding",
                            "synthetic-stack", *argv)

    def test_plan_writes_nowhere_but_out(self):
        before = self.tree()
        self.command("plan", str(self.folder), "--person-authored")
        self.assertEqual(self.tree(), before)
        path = self.plan_file()
        self.assertEqual(set(self.tree()) - set(before), {path.name})
        made = json.loads(path.read_text())
        self.assertIsNone(made["as_of"])
        self.assertEqual(json.loads(self.plan_file("dated.json", "--as-of", "2026-03-04").read_text())["as_of"],
                         "2026-03-04")
        self.assertEqual(self.command("plan", str(self.folder), "--person-authored", "--as-of", "soon")[0], 2)

    def test_the_plan_names_both_keys(self):
        code, out, err = self.command("plan", str(self.folder), "--person-authored", "--binding", "synthetic-stack")
        self.assertEqual(code, 0, err)
        for key in ("remove-scheduled-task/exampleos-server/12.4", "reset-credential/unknown/unknown"):
            self.assertIn(key, out)

    def test_lint(self):
        path = self.plan_file()
        self.assertEqual(self.command("lint", str(path), "--record", str(self.folder))[:2], (0, "clean\n"))
        made = json.loads(path.read_text())
        made["edges"] = [e for e in made["edges"] if not e["from"].startswith("approve-procedure@")]
        path.write_text(json.dumps(made))
        code, out, _ = self.command("lint", str(path), "--record", str(self.folder))
        self.assertEqual(code, 1)
        self.assertIn("I32", out)
        self.assertIn("sha256", out)

    def test_lint_refuses_a_confirmation_the_folder_does_not_hold(self):
        path = self.plan_file()
        made = json.loads(path.read_text())
        made["record_confirmed"] = True
        made["sha256"] = plan.plan_sha256(made)
        path.write_text(json.dumps(made))
        code, out, _ = self.command("lint", str(path), "--record", str(self.folder))
        self.assertEqual(code, 1)
        self.assertIn("holds no confirmation", out)

    def test_next_diff_approval_and_handover(self):
        path = self.plan_file()
        made = json.loads(path.read_text())
        book = self.folder.parent / "ledger.jsonl"
        book.write_text(json.dumps({"schema": "clear-ledger/1", "plan_sha256": made["sha256"]}) + "\n")
        code, out, err = self.command("next", str(path), "--ledger", str(book))
        self.assertEqual(code, 0, err)
        self.assertIn("open-responder-channel@incident", out)
        book.write_text(book.read_text() + json.dumps(
            {"node": "test-responder-access@incident", "state": "failed", "by": "a", "at": "t"}) + "\n")
        code, out, _ = self.command("next", str(path), "--ledger", str(book))
        self.assertEqual(code, 1)
        self.assertIn("failed", out)
        code, out, _ = self.command("diff", str(path), str(path))
        self.assertEqual((code, json.loads(out)["added"]), (0, []))
        code, out, _ = self.command("approval", str(path), "group:containment")
        self.assertEqual(code, 0)
        self.assertIn("Approve the group", out)
        self.assertEqual(self.command("approval", str(path), "nothing@incident")[0], 2)
        for to, key in (("hunt", "hunt"), ("harden", "harden"), ("assess", "assess")):
            code, out, _ = self.command("handover", str(path), "--to", to)
            self.assertEqual(code, 0)
            self.assertIn(key, json.loads(out))
        made["steps"][0]["gate"] = "two-person"
        path.write_text(json.dumps(made))
        for argv in (("next", str(path), "--ledger", str(book)), ("approval", str(path), "group:containment"),
                     ("handover", str(path), "--to", "hunt"), ("diff", str(path), str(path))):
            code, _, err = self.command(*argv)
            self.assertEqual(code, 1, argv[0])
            self.assertIn("sha256", err)

    def test_scenarios(self):
        code, out, err = self.command("scenarios")
        self.assertEqual(code, 0, out + err)
        self.assertIn("phished-workstation: clean", out)

    def test_research_request(self):
        before = self.tree()
        one, two = self.folder.parent / "one", self.folder.parent / "two"
        code, out, err = self.research("--out", str(one))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.research("--out", str(two))[0], 0)
        files = sorted(p.name for p in one.iterdir())
        self.assertEqual(len(files), 2, files)
        self.assertEqual([(one / n).read_bytes() for n in files], [(two / n).read_bytes() for n in files])
        for name in files:
            text = (one / name).read_text()
            self.assertEqual(json.loads(text)["id"] + ".json", name)
            for value in ("fs-02", "ws-0142", "exampleupdater", "adm.kline"):
                self.assertNotIn(value, text.lower())
        self.assertEqual({k for k in self.tree() if not k.startswith(("one/", "two/"))}, set(before))
        self.assertEqual(self.research()[0], 0)
        self.assertEqual(sorted(p.name for p in (self.folder / "research" / "requests").iterdir()), files)

    def test_show_prints_the_exact_bytes_and_writes_nothing(self):
        before = self.tree()
        key = "remove-scheduled-task/exampleos-server/12.4"
        code, out, err = self.research("--show", "--key", key)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.research("--out", str(self.folder.parent / "one"), "--key", key)[0], 0)
        written, = (self.folder.parent / "one").iterdir()
        self.assertEqual(out, written.read_text())
        code, out, _ = self.research("--show", "--key", key, "--format", "md")
        self.assertIn("# Research request rq-", out)
        self.assertEqual(self.research("--key", "no/such/key")[0], 2)

    def test_a_leaking_product_writes_nothing(self):
        path = self.folder / "record.toml"
        path.write_text(path.read_text().replace('os_version = "12.4"', 'os_version = "FS-02"'))
        before = self.tree()
        code, out, err = self.research()
        self.assertEqual(code, 1, out + err)
        self.assertIn("FS-02", out + err)
        self.assertEqual(self.tree(), before)

    def test_a_long_candidate_is_not_printed_whole(self):
        source = self.folder.parent / "long.log"
        source.write_text("x C:\\" + "a" * 5000 + ".exe y\n")
        out_folder = self.folder.parent / "long"
        self.assertEqual(self.command("intake", str(source), "--out", str(out_folder), "--kind", "long.log=log")[0], 0)
        code, out, _ = self.command("candidates", str(out_folder))
        self.assertEqual(code, 0)
        self.assertLess(max(map(len, out.splitlines())), 500)
        self.assertIn("more characters", out)


class Contract(unittest.TestCase):
    def test_the_executor_is_told_how_research_goes(self):
        text = (DATA.parent.parent / "docs" / "executor.md").read_text(encoding="utf-8")
        self.assertIn("## Research", text)
        self.assertIn("all a researcher is given", text)

    def test_a_data_folder_is_said_to_be_trusted_like_code(self):
        self.assertIn("trusted like code", (DATA.parent.parent / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
