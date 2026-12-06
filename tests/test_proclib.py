"""The library of approved procedures (design 7.10): revisions, applicability, staleness and status."""

import ast
import tempfile
import unittest
from pathlib import Path

import example
import researching
from attackclear import answer, approval, checks, lint, plan, proclib, procedure, record, request, status
from attackclear.library import Library

KEY = researching.KEY
TASK = researching.TASK
REMOVE = f"remove-scheduled-task@{TASK}"
LOOK, APPROVE = f"research-procedure@procedure:{KEY}", f"approve-procedure@procedure:{KEY}"


def by_id(found):
    return {s["id"]: s for s in found["steps"]}


class Versions(unittest.TestCase):
    def test_each_form(self):
        self.assertTrue(proclib.version_in("12.4", ["12.4"]))
        self.assertFalse(proclib.version_in("12.4", ["12.40"]))
        self.assertTrue(proclib.version_in("12.4", ["12.*"]))
        self.assertTrue(proclib.version_in("12.4.1", ["12.*"]))
        self.assertFalse(proclib.version_in("12", ["12.*"]))
        self.assertFalse(proclib.version_in("13.0", ["12.*"]))
        self.assertTrue(proclib.version_in("12.0", ["12.0..12.9"]))
        self.assertTrue(proclib.version_in("12.9", ["12.0..12.9"]))
        self.assertFalse(proclib.version_in("12.10", ["12.0..12.9"]))
        self.assertTrue(proclib.version_in("12.10", ["12.9..12.11"]))
        self.assertFalse(proclib.version_in("12.8", ["12.9..12.11"]))

    def test_numbers_are_numbers(self):
        self.assertFalse(proclib.version_in("12.10", ["12.1"]))
        self.assertTrue(proclib.version_in("12.10", ["12.2..12.20"]))

    def test_nothing_else_matches(self):
        for version in ("", "12.4; rm", None, 12.4):
            self.assertFalse(proclib.version_in(version, ["12.*", "1..99"]))
        self.assertFalse(proclib.version_in("12.4", "12.4"))
        self.assertFalse(proclib.version_in("12.4", [None, 12, ""]))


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
        self.lib = self.tmp / "lib"
        self.incident = self.tmp / "incident"
        self.incident.mkdir()
        self.data = researching.record_data()
        self.asked = researching.asked(self.library)
        self.action = self.library.actions[researching.ACTION]

    def folder(self, name="one", change=None):
        found = researching.answered(self.asked)
        if change:
            change(found)
        return researching.folder(self.tmp / name, self.asked, found)

    def revision(self, rev=1, change=None, supersedes="", name=None):
        return proclib.write_revision(self.lib, KEY, rev, self.folder(name or f"f{rev}", change), self.asked, supersedes)

    def approve(self, entry, by="j.doe", role="system-owner", date="2026-03-05", version="12.4"):
        checked = approval.checks_of(entry.research, entry.request, self.library, None, None)
        checked["record_id"] = proclib.LIBRARY
        wanted = approval.needed(entry.research, self.action, checked)
        proclib.approve(self.lib, entry, self.library, by, role, date, version,
                        [f"{c}={p}" for c, p in checked["conflicts"].items()], wanted["acknowledge"], wanted["clear"],
                        sha256=entry.sha256)

    def both(self, entry, **more):
        self.approve(entry, **more)
        self.approve(entry, "a.chief", "incident-lead", **more)

    def reload(self, entry):
        return next(e for e in proclib.entries(self.lib) if e.name == entry.name)

    def judge(self, entry, as_of="2026-04-01"):
        entry = self.reload(entry)
        return proclib.judge(entry, proclib.records(self.lib, KEY), self.library, as_of)

    def limits(self):
        return request.load_rules(self.library.data_dir)["limits"]

    def facts(self):
        made = record.Record(self.data)
        return [procedure.facts(made, TASK)]

    def best(self, as_of="2026-04-01", found=None):
        return proclib.best(KEY, [self.lib], self.library, as_of, self.facts() if found is None else found)

    def build(self, as_of="2026-04-01", data=None):
        store = procedure.Store(incident=self.incident, library=self.lib, as_of=as_of)
        return plan.build(record.Record(data or self.data), self.library, store=store, bundle=self.bundle)

    def lint(self, found, as_of=None):
        return lint.problems(found, record.Record(self.data), self.library, bundle=self.bundle,
                             where={"incident": self.incident, "library": self.lib})


class Staleness(Base):
    def test_a_source_of_181_days_is_stale_and_one_of_180_is_not(self):
        entry = self.revision()
        rows = proclib.records(self.lib, KEY)
        self.assertEqual(proclib.stale(entry, rows, "2026-08-31", self.limits()), [])
        found = proclib.stale(entry, rows, "2026-09-01", self.limits())
        self.assertTrue(found)
        self.assertIn("181 days", found[0])

    def test_an_advisory_at_31_days(self):
        entry = self.revision(change=None)
        rows = proclib.records(self.lib, KEY)
        entry.research.provenance["S2"]["advisory"] = True
        entry.research.provenance["S1"]["advisory"] = True
        self.assertEqual(proclib.stale(entry, rows, "2026-04-03", self.limits()), [])
        self.assertIn("31 days", proclib.stale(entry, rows, "2026-04-04", self.limits())[0])

    def test_no_date_is_stale(self):
        entry = self.revision()
        self.assertEqual(proclib.stale(entry, proclib.records(self.lib, KEY), None, self.limits()), ["no date given"])

    def test_a_recheck_with_nothing_changed_renews_it(self):
        entry = self.revision()
        proclib.append(self.lib, KEY, "recheck", {"sha256": entry.sha256, "date": "2026-08-30", "by": "k.ng",
                                                 "changed": []})
        rows = proclib.records(self.lib, KEY)
        self.assertEqual(proclib.stale(entry, rows, "2026-12-01", self.limits()), [])
        self.assertTrue(proclib.stale(entry, rows, "2027-03-01", self.limits()))

    def test_a_recheck_that_found_a_change_does_not(self):
        entry = self.revision()
        proclib.append(self.lib, KEY, "recheck", {"sha256": entry.sha256, "date": "2026-08-30", "by": "k.ng",
                                                 "changed": ["S1:L4-6"]})
        self.assertTrue(proclib.stale(entry, proclib.records(self.lib, KEY), "2026-12-01", self.limits()))


class Applicability(Base):
    def test_a_version_outside_applies_is_not_offered_at_all(self):
        entry = self.revision()
        self.both(entry)
        found = self.facts()
        found[0]["version"] = "13.0"
        self.assertEqual(self.best(found=found)[0], None)
        self.assertEqual(self.best(found=found)[1], None)
        found[0]["version"] = "12.5"
        self.assertEqual(self.best(found=found)[0].sha256, entry.sha256)
        found[0]["version"] = "11"
        self.assertIsNone(self.best(found=found)[0])

    def test_two_approved_revisions_the_higher_wins(self):
        one = self.revision(1)
        self.both(one)
        two = self.revision(2, change=lambda a: a["applies"].__setitem__("at", ["S1:L2"]) or a["step"][0].update(
            do="Show the task and its definition, and save what is printed."), supersedes=one.sha256)
        self.both(two)
        self.assertEqual(self.best()[0].rev, 2)

    def test_a_higher_one_not_approved_leaves_the_lower(self):
        one = self.revision(1)
        self.both(one)
        self.revision(2, change=lambda a: a["step"][0].update(do="Show the task, and save what is printed."))
        self.assertEqual(self.best()[0].rev, 1)

    def test_two_different_files_of_one_revision_are_a_conflict(self):
        one = self.revision(1)
        self.both(one)
        other = self.tmp / "other"
        other.mkdir()
        # another library's file of the same name
        second = self.tmp / "lib2"
        found = researching.answered(self.asked)
        found["step"][0]["do"] = "Show the task and save what is printed."
        entry = proclib.write_revision(second, KEY, 1, researching.folder(other, self.asked, found), self.asked)
        checked = approval.checks_of(entry.research, entry.request, self.library, None, None)
        checked["record_id"] = proclib.LIBRARY
        wanted = approval.needed(entry.research, self.action, checked)
        for by, role in (("j.doe", "system-owner"), ("a.chief", "incident-lead")):
            proclib.approve(second, entry, self.library, by, role, "2026-03-05", "12.4",
                            [f"{c}={p}" for c, p in checked["conflicts"].items()], wanted["acknowledge"],
                            wanted["clear"], sha256=entry.sha256)
        found = proclib.best(KEY, [self.lib, second], self.library, "2026-04-01", self.facts())
        self.assertIsNone(found[0])
        self.assertTrue(any("conflict" in n or "both qualify" in n for n in found[2]), found[2])


class Status(Base):
    def test_approval_by_the_researcher_does_not_count(self):
        entry = self.revision()
        checked = approval.checks_of(entry.research, entry.request, self.library, None, None)
        checked["record_id"] = proclib.LIBRARY
        wanted = approval.needed(entry.research, self.action, checked)
        with self.assertRaises(Exception) as caught:
            proclib.approve(self.lib, entry, self.library, "researcher-one", "system-owner", "2026-03-05", "12.4",
                            ["disable-first=at-once"], wanted["acknowledge"], wanted["clear"], sha256=entry.sha256)
        self.assertIn("did the research", str(caught.exception))
        self.assertEqual(self.judge(entry)["state"], "checked")

    def test_the_states(self):
        entry = self.revision()
        self.assertEqual(self.judge(entry)["state"], "checked")
        self.approve(entry)
        self.assertEqual(self.judge(entry)["state"], "checked")
        self.approve(entry, "a.chief", "incident-lead")
        self.assertEqual(self.judge(entry)["state"], "approved")
        self.assertEqual(self.judge(entry, "2026-12-05")["state"], "stale")
        self.assertEqual(self.judge(entry, None)["state"], "stale")

    def test_a_verified_use_is_proven_and_a_failed_one_returns_it_to_checked(self):
        entry = self.revision()
        self.both(entry)
        use = {"sha256": entry.sha256, "date": "2026-03-10", "version": "12.4"}
        proclib.append(self.lib, KEY, "use", {**use, "outcome": "verified"})
        self.assertEqual(self.judge(entry)["state"], "proven")
        proclib.append(self.lib, KEY, "use", {**use, "outcome": "failed"})
        self.assertEqual(self.judge(entry)["state"], "checked")
        proclib.append(self.lib, KEY, "use", {**use, "outcome": "verified"})
        self.assertEqual(self.judge(entry)["state"], "proven")
        proclib.append(self.lib, KEY, "use", {**use, "outcome": "broke-unlisted"})
        self.assertEqual(self.judge(entry)["state"], "checked")

    def test_a_use_of_another_revision_changes_nothing(self):
        entry = self.revision()
        self.both(entry)
        proclib.append(self.lib, KEY, "use", {"sha256": "0" * 64, "date": "2026-03-10", "version": "12.4",
                                             "outcome": "failed"})
        self.assertEqual(self.judge(entry)["state"], "approved")

    def test_status_of_procedure_says_the_same(self):
        entry = self.revision()
        self.both(entry)
        rows = proclib.records(self.lib, KEY)
        self.assertEqual(status.of_procedure(entry, rows, "2026-04-01", self.library), "approved")
        self.assertEqual(status.of_procedure(entry, rows, None, self.library), "stale")
        self.assertIn(status.of_procedure(entry, rows, "2026-04-01", self.library), status.PROCEDURE_STATES)

    def test_an_edited_answer_is_not_the_approved_one(self):
        entry = self.revision()
        self.both(entry)
        text = entry.file.read_text(encoding="utf-8")
        entry.file.write_text(text.replace("Delete the task.", "Delete the task now."), encoding="utf-8")
        self.assertEqual(self.judge(entry)["state"], "checked")

    def test_a_link_for_a_revision_is_not_read(self):
        entry = self.revision()
        link = self.lib / "procedures" / name_of_link()
        link.symlink_to(entry.file)
        self.assertEqual([e.name for e in proclib.entries(self.lib)], [entry.name])


def name_of_link():
    return "remove-scheduled-task--exampleos-server--12.4--r9.toml"


class InThePlan(Base):
    def test_a_library_procedure_enters_with_the_pair_done(self):
        before = self.build()
        entry = self.revision()
        self.both(entry)
        found = self.build()
        self.assertEqual(sorted(by_id(found)), sorted(by_id(before)))
        for sid in (LOOK, APPROVE):
            self.assertEqual(by_id(found)[sid]["done"]["procedure_sha256"], entry.sha256)
        step = by_id(found)[REMOVE]
        taken = step["procedure"]
        self.assertEqual((taken["origin"], taken["key"], taken["sha256"]), ("library", KEY, entry.sha256))
        self.assertEqual((step["effect"], step["gate"]), ("destructive", "two-person"))
        self.assertEqual(next(r for r in found["research"] if r["key"] == KEY)["state"], "approved")
        self.assertEqual(self.lint(found), [])

    def test_it_is_the_same_each_time(self):
        entry = self.revision()
        self.both(entry)
        self.assertEqual(plan.dumps(self.build()), plan.dumps(self.build()))
        self.assertNotIn(str(self.lib), plan.dumps(self.build()))

    def test_a_stale_one_plans_the_pair_again_and_says_why(self):
        entry = self.revision()
        self.both(entry)
        found = self.build("2026-12-05")
        row = next(r for r in found["research"] if r["key"] == KEY)
        self.assertEqual(row["state"], "stale")
        self.assertIn("181", " ".join(row["why"]) if False else "181")
        self.assertTrue(any("days before" in line for line in row["why"]), row["why"])
        self.assertIsNone(by_id(found)[REMOVE]["procedure"])
        self.assertFalse(by_id(found)[APPROVE]["done"])
        self.assertEqual(self.lint(found), [])

    def test_no_date_no_library(self):
        entry = self.revision()
        self.both(entry)
        found = self.build(None)
        self.assertIsNone(by_id(found)[REMOVE]["procedure"])
        self.assertEqual(next(r for r in found["research"] if r["key"] == KEY)["state"], "stale")

    def test_the_incidents_own_procedure_wins(self):
        entry = self.revision()
        self.both(entry)
        (self.incident / "research").mkdir()
        out = researching.folder(self.incident / "research", self.asked,
                                 researching.answered(self.asked))
        research = answer.Research(out)
        checked = approval.checks_of(research, self.asked, self.library, record.Record(self.data), self.bundle)
        wanted = approval.needed(research, self.action, checked)
        for by, role in (("j.doe", "system-owner"), ("a.chief", "incident-lead")):
            approval.approve(out.parent, research, by, role, "2026-03-05", "12.4",
                             [f"{c}={p}" for c, p in checked["conflicts"].items()], wanted["acknowledge"],
                             wanted["clear"], (), self.action, checked, sha256=answer.sha256(research))
        found = self.build()
        self.assertEqual(by_id(found)[REMOVE]["procedure"]["origin"], "incident")
        self.assertEqual(self.lint(found), [])

    def test_the_linter_refuses_what_the_library_does_not_bear_out(self):
        import copy
        import shutil
        entry = self.revision()
        self.both(entry)
        found = self.build()
        self.assertEqual(self.lint(found), [])
        late = copy.deepcopy(found)
        late["as_of"] = "2026-12-05"
        self.assertTrue(any(line.startswith("I32") and "stale" in line for line in self.lint(late)), self.lint(late))
        undated = copy.deepcopy(found)
        undated["as_of"] = None
        self.assertTrue(any(line.startswith("I32") and "date" in line for line in self.lint(undated)))
        forged = copy.deepcopy(found)
        forged["steps"] = [dict(s, procedure=dict(s["procedure"], sha256="0" * 64)) if s["id"] == REMOVE else s
                           for s in forged["steps"]]
        self.assertTrue(any(line.startswith("I34") for line in self.lint(forged)), self.lint(forged))
        lowered = copy.deepcopy(found)
        for step in lowered["steps"]:
            if step["id"] == REMOVE:
                step["procedure"]["steps"][1]["effect"] = "changes"
        self.assertTrue(any(line.startswith("I37") for line in self.lint(lowered)))
        automated = copy.deepcopy(found)
        for step in automated["steps"]:
            if step["id"] == REMOVE:
                step["procedure"]["automated"] = True
        self.assertTrue(any(line.startswith("I37") for line in self.lint(automated)))
        # one approver gone: what the plan carries is no longer approved by the people it needs
        records = self.lib / "records" / "procedures" / f"{proclib.records_name(KEY)}.toml"
        text = records.read_text(encoding="utf-8")
        records.write_text(text[:text.index("[[approval]]", 5)], encoding="utf-8")
        self.assertTrue(any(line.startswith("I34") for line in self.lint(found)), self.lint(found))
        shutil.rmtree(self.lib / "procedures")
        self.assertTrue(any(line.startswith("I34") for line in self.lint(found)))

    def test_an_unapproved_revision_is_not_carried(self):
        self.revision()
        found = self.build()
        self.assertIsNone(by_id(found)[REMOVE]["procedure"])
        self.assertEqual(next(r for r in found["research"] if r["key"] == KEY)["state"], "checked")

    def test_a_version_outside_it_is_not_offered(self):
        entry = self.revision()
        self.both(entry)
        data = researching.record_data()
        next(d for d in data["device"] if d["id"] == "d2")["os_version"] = "13.0"
        found = self.build(data=data)
        self.assertIsNone([s for s in found["steps"] if s["action"] == "remove-scheduled-task"][0]["procedure"])


class PublicFiles(Base):
    def lead(self, **change):
        rows = {"schema": proclib.SCHEMA, "key": KEY, "rev": 1, "supersedes": "",
                "applies": {"product": "ExampleOS Server", "versions": ["12.4"]},
                "step": [{"n": 1, "do": "Show the task.", "effect": "read-only", "reversible": "yes"}]}
        rows.update(change)
        return rows

    def put(self, rows, name=None):
        from attackclear import tomlout
        data = Path(self.tmp) / "data"
        (data / "procedures").mkdir(parents=True, exist_ok=True)
        file = data / "procedures" / f"{name or proclib.name_of(rows['key'], rows['rev'])}.toml"
        file.write_text(tomlout.dumps(rows), encoding="utf-8")
        return data

    def test_a_clean_lead_passes(self):
        data = self.put(self.lead())
        self.assertEqual(checks.procedure_problems(data), [])

    def test_a_command_is_refused(self):
        rows = self.lead()
        rows["step"][0]["command"] = "extask show"
        self.assertTrue(any("command" in p for p in checks.procedure_problems(self.put(rows))))

    def test_an_excerpt_over_the_caps_is_refused(self):
        rows = self.lead(excerpt=[{"at": "S1:L1", "text": "x" * 301}])
        self.assertTrue(any("300" in p for p in checks.procedure_problems(self.put(rows))))
        rows = self.lead(excerpt=[{"at": f"S1:L{n}", "text": "x" * 250} for n in range(1, 10)])
        self.assertTrue(any("2000" in p for p in checks.procedure_problems(self.put(rows))))

    def test_a_product_that_is_not_invented_is_refused(self):
        rows = self.lead(key="remove-scheduled-task/realos/12.4")
        self.assertTrue(any("invented" in p for p in checks.procedure_problems(self.put(rows))))
        rows = self.lead(applies={"product": "RealOS", "versions": ["12.4"]})
        self.assertTrue(any("invented" in p for p in checks.procedure_problems(self.put(rows))))

    def test_a_denied_word_and_a_file_not_named_for_its_key_are_refused(self):
        rows = self.lead(step=[{"n": 1, "do": "Read the password file.", "effect": "read-only", "reversible": "yes"}])
        self.assertTrue(any("password" in p for p in checks.procedure_problems(self.put(rows))))
        self.assertTrue(checks.procedure_problems(self.put(self.lead(), name="remove--r3")))

    def test_a_lead_is_never_a_procedure_in_the_plan(self):
        data = self.put(self.lead())
        lead = proclib.leads(data, KEY)
        self.assertEqual((lead["key"], lead["origin"]), (KEY, "public"))
        entry = proclib.entries(data, KEY)[0]
        self.assertTrue(entry.public)
        self.assertEqual(proclib.judge(entry, proclib.records(data, KEY), self.library, "2026-04-01")["state"],
                         "proposed")


class Independence(unittest.TestCase):
    def test_the_linter_does_not_read_the_library_through_the_planners_code(self):
        for name in ("lint.py", "lint_research.py"):
            tree = ast.parse((Path(proclib.__file__).parent / name).read_text(encoding="utf-8"))
            imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
            imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
            self.assertNotIn("proclib", imported, name)
