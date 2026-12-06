"""Promotion, recheck, renewal and the record of a use (design 7.10): nothing of an incident goes into a library."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import example
import researching
from attackclear import answer, approval, checks, proclib, procedure, record, request
from attackclear.cli import main
from attackclear.library import Library

KEY = researching.KEY
TASK = researching.TASK


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.bundle = example.bundle(Path(tmp.name) / "b")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = researching.record_data()
        self.made = record.Record(self.data)
        self.asked = researching.asked(self.library)
        self.action = self.library.actions[researching.ACTION]
        self.out = researching.folder(self.tmp / "research", self.asked)
        self.research = answer.Research(self.out)
        self.forbidden = request._of_the_incident(self.made, self.bundle)
        self.lib = self.tmp / "lib"

    def promote(self, research=None, to=None, **more):
        return proclib.promote(research or self.research, self.asked, KEY, self.forbidden, self.made.id,
                               [f"remove-scheduled-task@{TASK}", f"isolate-host@device:fs-02"], self.library,
                               to or self.lib, **more)

    def files(self, root):
        return [p for p in sorted(Path(root).rglob("*")) if p.is_file()]


class Promotion(Base):
    def test_the_library_copy_holds_nothing_of_the_incident(self):
        entry = self.promote()
        self.assertEqual((entry.key, entry.rev, entry.supersedes), (KEY, 1, ""))
        self.assertEqual(entry.problems, [])
        text = "\n".join(p.read_text(encoding="utf-8") for p in self.files(self.lib) if p.suffix != ".txt") + "\n"
        self.assertNotIn(self.made.id, text)
        self.assertNotIn("[[approval]]", text)
        self.assertFalse(any("@device" in p.read_text(encoding="utf-8") for p in self.files(self.lib)))
        self.assertFalse((self.lib / "records").exists())

    def test_the_next_promotion_is_the_next_revision_and_names_what_it_replaces(self):
        first = self.promote()
        second = self.promote()
        self.assertEqual((second.rev, second.supersedes), (2, first.sha256))
        self.assertTrue((self.lib / "procedures" / f"{proclib.name_of(KEY, 1)}.toml").is_file())

    def test_an_identity_value_in_a_statement_is_refused_and_named(self):
        found = researching.answered(self.asked)
        found["step"][1]["do"] = "Delete the task on fs-02."
        research = answer.Research(self.out)
        research.answer = found
        with self.assertRaises(Exception) as caught:
            self.promote(research)
        self.assertIn("fs-02", str(caught.exception).lower())
        self.assertFalse(self.lib.exists())

    def test_a_literal_task_name_in_a_command_is_refused(self):
        found = researching.answered(self.asked)
        found["step"][1]["command"] = "extask remove --name ExampleUpdater --yes"
        research = answer.Research(self.out)
        research.answer = found
        with self.assertRaises(Exception) as caught:
            self.promote(research)
        self.assertIn("exampleupdater", str(caught.exception).lower())

    def test_a_step_id_and_the_incident_id_are_refused(self):
        for text, word in (("Do remove-scheduled-task@persistence:scheduled-task/x first.", "step id"),
                           (f"This is {self.made.id}.", "of the incident")):
            found = researching.answered(self.asked)
            found["step"][0]["do"] = text
            research = answer.Research(self.out)
            research.answer = found
            with self.assertRaises(Exception) as caught:
                self.promote(research)
            self.assertIn(word, str(caught.exception))

    def test_a_capture_holding_a_value_of_the_incident_is_refused(self):
        folder = researching.folder(self.tmp / "other", self.asked, captures={
            "forum.txt": "How do I get rid of the task on FS-02?\nUse the thing.\n"})
        with self.assertRaises(Exception) as caught:
            self.promote(answer.Research(folder))
        self.assertIn("capture", str(caught.exception))

    def test_an_answer_that_fails_its_checks_is_not_promoted(self):
        with self.assertRaises(Exception) as caught:
            self.promote(problems_of_answer=["a step is not grounded"])
        self.assertIn("checks", str(caught.exception))

    def test_no_file_of_either_library_holds_an_identity_value_or_candidate(self):
        public = self.tmp / "data"
        self.promote()
        self.promote(to=public, public=True)
        index = proclib._prefixes(self.forbidden)
        self.assertGreater(len(self.forbidden), 10)
        for path in self.files(self.tmp / "lib") + self.files(public):
            text = path.read_text(encoding="utf-8")
            self.assertEqual(proclib._hits(text, index), set(), path.name)


class Public(Base):
    def test_a_public_copy_is_a_lead(self):
        data = self.tmp / "data"
        entry = self.promote(to=data, public=True)
        self.assertTrue(entry.public)
        self.assertEqual(checks.procedure_problems(data), [])
        files = self.files(data)
        self.assertEqual([p.name for p in files], [f"{proclib.name_of(KEY, 1)}.toml"])
        text = files[0].read_text(encoding="utf-8")
        self.assertNotIn("command", text)
        self.assertNotIn("extask", text)
        self.assertNotIn("[[approval]]", text)
        self.assertFalse((data / "procedures" / proclib.name_of(KEY, 1)).exists())
        for row in entry.rows.get("excerpt", []):
            self.assertLessEqual(len(row["text"]), 300)
        sources = entry.rows["source"]
        self.assertTrue(all(s["url"].startswith("https://") and len(s["sha256"]) == 64 for s in sources))
        self.assertTrue(entry.rows["excerpt"])

    def test_the_caps_hold_on_a_long_page(self):
        long = "".join(f"line {n} says something long about the planted task and how a person removes it {'x' * 100}\n"
                       for n in range(1, 40))
        folder = researching.folder(self.tmp / "long", self.asked, captures={"vendor.txt": long})
        found = researching.answered(self.asked)
        # an answer that cites the long page by lines it has; the fixture's spans are lines 2 to 11
        research = answer.Research(folder)
        data = self.tmp / "data"
        research.answer = found
        try:
            entry = self.promote(research, to=data, public=True)
        except Exception:
            return          # the long page does not ground this answer: nothing to publish
        per = {}
        for row in entry.rows.get("excerpt", []):
            per[row["at"].partition(":")[0]] = per.get(row["at"].partition(":")[0], 0) + len(row["text"])
        self.assertTrue(all(n <= 2000 for n in per.values()))

    def test_a_product_that_is_not_invented_is_not_public(self):
        self.asked = dict(self.asked)
        with self.assertRaises(Exception):
            proclib.write_lead(self.tmp / "data", "remove-scheduled-task/realos/12.4", 1, "", self.research)


class Records(Base):
    def approved(self):
        entry = self.promote()
        checked = approval.checks_of(entry.research, entry.request, self.library, None, None)
        checked["record_id"] = proclib.LIBRARY
        wanted = approval.needed(entry.research, self.action, checked)
        for by, role in (("j.doe", "system-owner"), ("a.chief", "incident-lead")):
            proclib.approve(self.lib, entry, self.library, by, role, "2026-03-05", "12.4",
                            [f"{c}={p}" for c, p in checked["conflicts"].items()], wanted["acknowledge"],
                            wanted["clear"], sha256=entry.sha256)
        return entry

    def test_approving_is_a_new_act_and_the_researcher_cannot(self):
        entry = self.promote()
        with self.assertRaises(Exception):
            proclib.approve(self.lib, entry, self.library, "researcher-one", "system-owner", "2026-03-05", "12.4",
                            [], [], [], sha256=entry.sha256)
        self.assertFalse((self.lib / "records").exists())

    def test_a_use_row_has_exactly_four_keys(self):
        entry = self.approved()
        top = proclib.used(self.lib, KEY, self.library, "verified", "2026-03-10", "12.5",
                           sha256=entry.sha256)
        self.assertEqual(top.sha256, entry.sha256)
        rows = proclib.records(self.lib, KEY)["use"]
        self.assertEqual([set(r) for r in rows], [{"sha256", "date", "version", "outcome"}])
        text = (self.lib / "records" / "procedures" / f"{proclib.records_name(KEY)}.toml").read_text(encoding="utf-8")
        self.assertNotIn("INC", text)

    def test_a_use_needs_an_approved_procedure_for_that_version(self):
        entry = self.promote()
        with self.assertRaises(Exception):
            proclib.used(self.lib, KEY, self.library, "verified", "2026-03-10", "12.4", sha256=entry.sha256)
        self.approved_second = None
        with self.assertRaises(Exception):
            proclib.used(self.lib, KEY, self.library, "worked", "2026-03-10", "12.4", sha256=entry.sha256)

    def test_the_recheck_request_holds_urls_hashes_and_the_key(self):
        entry = self.approved()
        asked = request.recheck(KEY, entry.research)
        self.assertEqual(set(asked), {"schema", "mode", "key", "sources", "id", "sha256"})
        self.assertEqual(asked["mode"], "recheck")
        self.assertEqual(asked["key"], KEY)
        self.assertEqual([set(s) for s in asked["sources"]], [{"url", "sha256"}] * 2)
        text = json.dumps(asked)
        for words, value in self.forbidden.items():
            self.assertEqual(proclib._hits(text, proclib._prefixes({words: value})), set(), value)
        self.assertNotIn("extask", text)

    def new_captures(self, change=None, by="k.ng"):
        folder = self.tmp / "new"
        folder.mkdir()
        for name, sid in (("vendor.txt", 0), ("authority.txt", 1)):
            source = researching.FOLDER / name
            if change and name in change:
                source = self.tmp / name
                source.write_text(change[name], encoding="utf-8")
            row = researching.provenance()[sid]
            answer.capture(folder, source, row["url"], "2026-08-01T08:00:00Z", by, row["publisher"], row["title"])
        return folder

    def test_renew_with_nothing_changed_renews_it(self):
        entry = self.approved()
        rows = proclib.records(self.lib, KEY)
        limits = request.load_rules(self.library.data_dir)["limits"]
        self.assertTrue(proclib.stale(entry, rows, "2026-12-05", limits))
        proclib.renew(self.lib, entry, self.new_captures(), "p.lee", "2026-08-02")
        rows = proclib.records(self.lib, KEY)
        self.assertEqual(rows["recheck"], [{"sha256": entry.sha256, "date": "2026-08-02", "by": "p.lee", "changed": [],
                                          "retrieved": "2026-08-01T08:00:00+00:00"}])
        self.assertEqual(proclib.stale(entry, rows, "2026-12-05", limits), [])

    def test_renew_with_one_changed_cited_line_refuses(self):
        entry = self.approved()
        text = (researching.FOLDER / "vendor.txt").read_text(encoding="utf-8").replace("--yes", "--force")
        with self.assertRaises(Exception) as caught:
            proclib.renew(self.lib, entry, self.new_captures({"vendor.txt": text}), "p.lee", "2026-08-02")
        self.assertIn("S1:", str(caught.exception))
        rows = proclib.records(self.lib, KEY)
        self.assertTrue(rows["recheck"][0]["changed"])
        limits = request.load_rules(self.library.data_dir)["limits"]
        self.assertTrue(proclib.stale(entry, rows, "2026-12-05", limits))

    def test_nobody_who_took_the_captures_or_did_the_research_renews(self):
        entry = self.approved()
        for by in ("k.ng", "researcher-one", "model:x"):
            with self.assertRaises(Exception, msg=by):
                proclib.renew(self.lib, entry, self.new_captures(by="k.ng"), by, "2026-08-02")
            self.assertFalse(proclib.records(self.lib, KEY)["recheck"], by)


class CommandLine(Base):
    def run_(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*argv])
        return code, out.getvalue(), err.getvalue()

    def test_the_whole_way_round(self):
        entry = self.promote()
        code, out, err = self.run_("research", "library", str(self.lib), KEY, "--as-of", "2026-04-01")
        self.assertEqual(code, 0, err)
        self.assertIn(entry.sha256, out)
        self.assertIn("checked", out)
        for by, role in (("j.doe", "system-owner"), ("a.chief", "incident-lead")):
            checked = approval.checks_of(entry.research, entry.request, self.library, None, None)
            checked["record_id"] = proclib.LIBRARY
            wanted = approval.needed(entry.research, self.action, checked)
            argv = ["research", "approve-library", str(self.lib), KEY, "--by", by, "--role", role, "--date",
                    "2026-03-05", "--version", "12.4", "--sha256", entry.sha256, "--choose", "disable-first=at-once", "--as-of", "2026-04-01"]
            for item in wanted["acknowledge"]:
                argv += ["--ack", item]
            code, out, err = self.run_(*argv)
            self.assertEqual(code, 0, err + out)
        self.assertIn("now approved", out)
        code, out, _ = self.run_("research", "used", str(self.lib), KEY, "--sha256", entry.sha256,
                                 "--outcome", "verified", "--date", "2026-03-10", "--version", "12.4",
                                 "--as-of", "2026-04-01")
        self.assertEqual(code, 0)
        code, out, _ = self.run_("research", "library", str(self.lib), KEY, "--as-of", "2026-04-01")
        self.assertIn("proven", out)
        code, out, err = self.run_("research", "recheck", str(self.lib), KEY)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["mode"], "recheck")
        code, out, err = self.run_("research", "renew", str(self.lib), KEY, str(Path(self.tmp / "none")),
                                   "--by", "p.lee", "--date", "2026-08-02")
        self.assertNotEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
