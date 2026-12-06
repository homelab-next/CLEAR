"""The final review's findings on the procedure library (F1 to F4, F11, F12), each from its reproduction."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import researching
from attackclear import approval, answer, proclib, procedure, request
from attackclear.model import ProcedureRejected
from test_proclib import Base, KEY


def change_step(text):
    return lambda a: a["step"][0].update(do=a["step"][0]["do"] + text)


class UseNamesTheRevision(Base):
    def two(self):
        one = self.revision(1)
        self.both(one)
        two = self.revision(2, change=change_step(" Then check again."), supersedes=one.sha256)
        self.both(two, date="2026-03-20")
        return self.reload(one), self.reload(two)

    def test_a_failure_is_recorded_against_the_revision_named(self):
        one, two = self.two()
        top = proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=one.sha256)
        self.assertEqual(top.rev, 1)
        self.assertEqual(self.judge(two)["state"], "approved")
        self.assertEqual(self.judge(one)["state"], "checked")
        self.assertEqual(self.best()[0].rev, 2)

    def test_the_failed_revision_and_those_below_it_are_not_offered(self):
        one, two = self.two()
        proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=two.sha256)
        self.assertIsNone(self.best()[0])

    def test_a_person_approving_the_lower_one_again_offers_it(self):
        one, two = self.two()
        proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=two.sha256)
        self.both(one, date="2026-04-02")
        self.assertEqual(self.best("2026-04-03")[0].rev, 1)

    def test_a_hash_that_is_not_of_the_family_or_the_version_is_refused(self):
        one, two = self.two()
        with self.assertRaises(ProcedureRejected):
            proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256="0" * 64)
        with self.assertRaises(ProcedureRejected):
            proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "13.0", sha256=one.sha256)
        self.assertEqual(proclib.records(self.lib, KEY)["use"], [])


class TheLinterSaysTheSame(Base):
    def test_a_plan_that_carries_a_failed_revision_is_refused(self):
        one = self.revision(1)
        self.both(one)
        made = self.build()
        self.assertEqual([p for p in self.lint(made) if p.startswith("I34")], [])
        proclib.append(self.lib, KEY, "use", {"sha256": one.sha256, "date": "2026-03-10", "version": "12.4",
                                             "outcome": "failed"})
        self.assertTrue([p for p in self.lint(made) if p.startswith("I34") and "failed" in p], self.lint(made))

    def test_a_plan_that_carries_a_revision_below_a_failed_one_is_refused(self):
        one = self.revision(1)
        self.both(one)
        made = self.build()
        two = self.revision(2, change=change_step(" Then check again."), supersedes=one.sha256)
        self.both(two, date="2026-03-20")
        proclib.append(self.lib, KEY, "use", {"sha256": two.sha256, "date": "2026-03-25", "version": "12.4",
                                             "outcome": "failed"})
        self.assertTrue([p for p in self.lint(made) if "higher revision" in p], self.lint(made))


class Renewal(Base):
    def renewed_base(self):
        one = self.revision()
        self.both(one)
        return self.reload(one)

    def captures(self, name, retrieved, by="k.ng", hostile=False):
        folder = self.tmp / name
        folder.mkdir()
        for n, file in ((0, "vendor.txt"), (1, "authority.txt")):
            row = researching.provenance()[n]
            answer.capture(folder, researching.FOLDER / file, row["url"], retrieved, by, row["publisher"], row["title"])
        return folder

    def test_a_copy_of_the_original_captures_is_refused(self):
        one = self.renewed_base()
        copy = self.tmp / "copy"
        shutil.copytree(one.file.with_suffix(""), copy)
        (copy / "answer.toml").write_text("", encoding="utf-8")
        with self.assertRaises(ProcedureRejected) as caught:
            proclib.renew(self.lib, one, copy, "p.lee", "2026-03-05", limit=30)
        self.assertIn("not later", str(caught.exception))
        self.assertEqual(proclib.records(self.lib, KEY)["recheck"], [])

    def test_the_same_times_and_hashes_are_a_copy(self):
        one = self.renewed_base()
        same = self.captures("same", "2026-03-04T08:00:00Z")
        with self.assertRaises(ProcedureRejected):
            proclib.renew(self.lib, one, same, "p.lee", "2026-03-05")
        self.assertEqual(proclib.records(self.lib, KEY)["recheck"], [])

    def test_a_future_date_is_refused(self):
        one = self.renewed_base()
        new = self.captures("new", "2026-08-01T08:00:00Z")
        with self.assertRaises(ProcedureRejected) as caught:
            proclib.renew(self.lib, one, new, "p.lee", "2030-01-01")
        self.assertIn("2030-01-01", str(caught.exception))
        import datetime
        with self.assertRaises(ProcedureRejected) as caught:
            proclib.renew(self.lib, one, new, "p.lee", "2026-08-02", today=datetime.date(2026, 8, 1))
        self.assertIn("future", str(caught.exception))

    def test_a_date_after_the_captures_is_refused(self):
        one = self.renewed_base()
        with self.assertRaises(ProcedureRejected) as caught:
            proclib.renew(self.lib, one, self.captures("new", "2026-08-01T08:00:00Z"), "p.lee", "2026-08-20")
        self.assertIn("later than the day after", str(caught.exception))

    def test_captures_far_before_the_date_are_refused(self):
        one = self.renewed_base()
        new = self.captures("new", "2026-08-01T08:00:00Z")
        with self.assertRaises(ProcedureRejected) as caught:
            proclib.renew(self.lib, one, new, "p.lee", "2026-08-02", limit=0)
        self.assertIn("more than", str(caught.exception))

    def test_a_renewal_counts_only_up_to_its_newest_capture(self):
        one = self.renewed_base()
        new = self.captures("new", "2026-08-01T08:00:00Z")
        proclib.renew(self.lib, one, new, "p.lee", "2026-08-02")
        row = proclib.records(self.lib, KEY)["recheck"][0]
        self.assertTrue(row["retrieved"].startswith("2026-08-01"))
        rows = proclib.records(self.lib, KEY)
        rows["recheck"][0]["date"] = "2030-01-01"
        self.assertEqual(proclib.renewed(one, rows), "2026-08-02")


class Promotion(unittest.TestCase):
    """F3: promotion copies only what it scanned, and scans what it copies."""

    def setUp(self):
        import example
        from attackclear import record
        from attackclear.library import Library
        self.library = Library()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.made = record.Record(researching.record_data())
        self.asked = researching.asked(self.library)
        bundle = example.bundle(self.tmp / "b")
        self.forbidden = request._of_the_incident(self.made, bundle)
        self.out = researching.folder(self.tmp / "research", self.asked)

    def promote(self):
        return proclib.promote(answer.Research(self.out), self.asked, KEY, self.forbidden, self.made.id,
                               [f"remove-scheduled-task@{researching.TASK}"], self.library, self.tmp / "lib")

    def test_a_manifest_name_of_the_incident_is_refused(self):
        manifest = json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))
        manifest["sources"][2]["name"] = "FS-02 ExampleUpdater cleanup.txt"
        (self.out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ProcedureRejected) as caught:
            self.promote()
        self.assertIn("manifest S3", str(caught.exception))
        self.assertFalse((self.tmp / "lib").exists())

    def test_a_file_the_manifest_does_not_list_is_refused(self):
        (self.out / "sources" / "notes.txt").write_text("host fs-02, incident " + self.made.id + "\n", encoding="utf-8")
        with self.assertRaises(ProcedureRejected) as caught:
            self.promote()
        self.assertIn("notes.txt", str(caught.exception))
        self.assertFalse((self.tmp / "lib").exists())

    def test_what_is_written_is_only_what_is_listed_under_a_plain_name(self):
        entry = self.promote()
        stored = sorted(p.name for p in (entry.file.with_suffix("") / "sources").iterdir())
        self.assertEqual(stored, ["S1.txt", "S2.txt", "S3.txt"])
        manifest = json.loads((entry.file.with_suffix("") / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in manifest["sources"]], stored)

    def test_percent_encoding_and_full_width_forms_are_read(self):
        index = proclib._prefixes(self.forbidden)
        self.assertTrue(proclib._hits("https://forum.example.org/t/fs%2D02-task", index))
        self.assertTrue(proclib._hits("ｆｓ-02", index))
        self.assertFalse(proclib._hits("https://forum.example.org/t/4411", index))


class TheCap(Base):
    def two(self):
        one = self.revision(1)
        self.both(one)
        two = self.revision(2, change=change_step(" Then check again."), supersedes=one.sha256)
        self.both(two, date="2026-03-20")
        return one, two

    def test_many_other_entries_do_not_hide_the_newest_revision(self):
        self.two()
        for n in range(198):
            (self.lib / "procedures" / f"aaa-other-{n:03d}--r1.toml").write_text("", encoding="utf-8")
        self.assertEqual([e.rev for e in proclib.entries(self.lib, KEY)], [1, 2])
        self.assertEqual(self.best()[0].rev, 2)

    def test_revisions_sort_by_number_not_by_name(self):
        one, two = self.two()
        found = [e.rev for e in proclib.entries(self.lib, KEY)]
        self.assertEqual(found, sorted(found))

    def test_more_revisions_of_a_key_than_the_cap_is_refused_in_the_plan(self):
        self.two()
        stem = proclib.name_of(KEY, 1).rpartition("--r")[0]
        for n in range(3, proclib.MAX_REVISIONS + 3):
            (self.lib / "procedures" / f"{stem}--r{n}.toml").write_text("", encoding="utf-8")
        with self.assertRaises(ProcedureRejected):
            proclib.entries(self.lib, KEY)
        found = self.best()
        self.assertIsNone(found[0])
        self.assertTrue(any("more than" in n for n in found[2]), found[2])
        carried = [s for s in self.build()["steps"] if s.get("procedure")]
        self.assertEqual(carried, [])
        why = " ".join(str(s.get("why", "")) for s in self.build()["steps"])
        self.assertIn("more than", why + str(self.build()))

    def test_too_many_files_are_refused_not_cut(self):
        for n in range(proclib.MAX_FILES + 1):
            (self.lib / "procedures").mkdir(parents=True, exist_ok=True)
            (self.lib / "procedures" / f"k{n}--r1.toml").write_text("", encoding="utf-8")
        with self.assertRaises(ProcedureRejected):
            proclib.entries(self.lib)


class DatesAndBinding(Base):
    def test_a_source_nobody_dated_is_stale(self):
        rows = researching.provenance()
        for row in rows:
            for key in ("retrieved", "retrieved_by"):
                row.pop(key, None)
            row.update(origin="local", by="ops.owner")
            row.pop("url", None)
        folder = researching.folder(self.tmp / "local", self.asked, rows=rows)
        entry = proclib.write_revision(self.lib, KEY, 1, folder, self.asked, "")
        found = proclib.stale(entry, proclib.records(self.lib, KEY), "2026-04-01", self.limits())
        self.assertTrue(found and "no retrieval date" in found[0], found)
        self.assertTrue(procedure.stale(entry.research, "2026-04-01", self.limits()))

    def test_a_date_before_the_approval_or_the_retrieval_is_refused(self):
        entry = self.revision()
        self.both(entry)
        self.assertEqual(self.judge(entry, "2026-04-01")["state"], "approved")
        before_approval = self.judge(entry, "2026-03-04")
        self.assertEqual(before_approval["state"], "refused")
        self.assertIn("before the approval", before_approval["why"][0])
        too_early = self.judge(entry, "2020-01-01")
        self.assertNotEqual(too_early["state"], "approved")
        self.assertIsNone(self.best("2020-01-01")[0])
        self.assertIsNone(self.best("2026-03-04")[0])

    def test_the_linter_says_the_same_of_a_plan_dated_too_early(self):
        entry = self.revision()
        self.both(entry)
        made = self.build("2026-04-01")
        made["as_of"] = "2026-03-04"
        lines = [p for p in self.lint(made) if p.startswith("I32")]
        self.assertTrue([p for p in lines if "before an approval" in p], lines)

    def test_an_edited_request_json_refuses_the_revision(self):
        entry = self.revision()
        self.both(entry)
        file = entry.file.with_suffix("") / "request.json"
        data = json.loads(file.read_text(encoding="utf-8"))
        data["product"]["vendor"] = "Example response team"
        file.write_text(json.dumps(data), encoding="utf-8")
        edited = self.reload(entry)
        self.assertTrue(edited.problems and "changed after approval" in edited.problems[0], edited.problems)
        self.assertEqual(self.judge(entry)["state"], "refused")
        self.assertIsNone(self.best()[0])

    def test_the_linter_does_not_find_an_edited_request_json(self):
        entry = self.revision()
        self.both(entry)
        made = self.build()
        self.assertEqual([p for p in self.lint(made) if p.startswith("I34")], [])
        file = entry.file.with_suffix("") / "request.json"
        data = json.loads(file.read_text(encoding="utf-8"))
        data["product"]["vendor"] = "Example response team"
        file.write_text(json.dumps(data), encoding="utf-8")
        self.assertTrue([p for p in self.lint(made) if p.startswith("I34")])
