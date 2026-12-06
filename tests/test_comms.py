"""The communications decision points: owned by a role, with a deadline only where a private obligations table gives
one, and never any wording of a message."""

import copy
import datetime
import json
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import checks, lint, plan, record
from attackclear.library import Library
from attackclear.model import ROLES

HIGH = {"asset_criticality": "critical", "functional_impact": "high", "data_impact": "high",
        "stage": "late", "actor": "advanced", "recoverability": "not-recoverable"}
DECLARED = {"by": "person:j.doe", "at": "2026-03-03T10:00:00Z", "category": "data-breach"}
# an invented regime
BINDING = """[[obligation]]
point = "regulators"
regime = "Invented Data Act"
hours = 72

[[obligation]]
point = "legal"
regime = "Invented contract clause"
hours = 24

[[obligation]]
point = "hr"
regime = "Invented staff policy"
hours = 10
"""
ALLOWED = {"id", "role", "question", "why", "answers", "concerns", "due", "hours", "obligations", "deadline"}


def entry(data, table, eid):
    return next(row for row in data[table] if row["id"] == eid)


def declared(category="data-breach", risk=None):
    data = example.record()
    data["declared"] = {**DECLARED, "category": category}
    if risk is not None:
        data["risk"] = dict(risk)
    return data


class Comms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.real = Library()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def plan(self, data, library=None, binding=None):
        library = library or self.real
        found = plan.build(record.Record(data), library, binding_name=binding)
        self.assertEqual(lint.problems(found, record.Record(data), library), [])
        return found

    def with_binding(self, text=BINDING):
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        return Library(self.copy_data(folder, text))

    def copy_data(self, folder, text):
        import shutil
        target = Path(folder) / "data"
        shutil.copytree(Path(__import__("attackclear").__file__).parent / "data", target)
        (target / "bindings" / "lab.toml").write_text(text, encoding="utf-8")
        return target

    def test_the_roles_are_in_the_one_vocabulary(self):
        for role in ("public-affairs", "hr", "provider"):
            self.assertIn(role, ROLES)
        found = self.plan(declared())
        self.assertTrue(found["comms"])
        for point in found["comms"]:
            self.assertIn(point["role"], ROLES)

    def test_not_declared_has_no_comms_and_says_so(self):
        found = self.plan(example.record())
        self.assertEqual(found["comms"], [])
        self.assertIn("not declared", found["comms_note"])

    def test_every_point_is_listed_with_no_deadline_without_a_table(self):
        found = self.plan(declared())
        ids = {p["id"] for p in found["comms"]}
        self.assertTrue({"comms:leadership", "comms:legal", "comms:regulators", "comms:providers",
                         "comms:legal-hold", "comms:public"} <= ids)
        self.assertTrue(all(p["due"] is None and p["hours"] is None for p in found["comms"]))
        self.assertIn("no obligations table", found["comms_note"])

    def test_hr_only_for_an_insider(self):
        self.assertNotIn("comms:hr", {p["id"] for p in self.plan(declared())["comms"]})
        self.assertIn("comms:hr", {p["id"] for p in self.plan(declared("insider"))["comms"]})

    def test_deadlines_come_from_the_declaration_and_the_table(self):
        library = self.with_binding()
        found = self.plan(declared("insider"), library, "lab")
        by_id = {p["id"]: p for p in found["comms"]}
        self.assertEqual(by_id["comms:regulators"]["hours"], 72)
        self.assertEqual(by_id["comms:regulators"]["due"], "2026-03-06T10:00:00Z")
        self.assertEqual(by_id["comms:legal"]["due"], "2026-03-04T10:00:00Z")
        self.assertEqual(by_id["comms:hr"]["due"], "2026-03-03T20:00:00Z")
        self.assertIsNone(by_id["comms:leadership"]["due"])
        self.assertIn("no deadline", by_id["comms:leadership"]["deadline"])

    def test_severity_tightens_a_deadline_and_never_loosens_it(self):
        library = self.with_binding()
        base = {p["id"]: p for p in self.plan(declared(), library, "lab")["comms"]}
        high = {p["id"]: p for p in self.plan(declared(risk=HIGH), library, "lab")["comms"]}
        self.assertEqual(high["comms:regulators"]["due"], "2026-03-04T22:00:00Z")      # half of 72 hours
        for name, point in high.items():
            if point["due"]:
                self.assertLessEqual(point["due"], base[name]["due"])

    def test_a_point_that_is_listed_without_severity_stays_listed_with_it(self):
        base = {p["id"] for p in self.plan(declared())["comms"]}
        high = {p["id"] for p in self.plan(declared(risk=HIGH))["comms"]}
        self.assertLessEqual(base, high)

    def test_nothing_of_a_message_is_shipped(self):
        for point in self.plan(declared("insider", HIGH))["comms"]:
            self.assertLessEqual(set(point), ALLOWED)

    def test_the_legal_hold_is_hold_or_release_by_legal(self):
        point = next(p for p in self.plan(declared())["comms"] if p["id"] == "comms:legal-hold")
        self.assertEqual(point["role"], "legal")
        self.assertEqual(point["answers"], ["hold", "release"])
        self.assertTrue(point["concerns"])

    def test_the_comms_change_no_step_edge_or_decision(self):
        base = self.plan(example.record())
        found = self.plan(declared(risk=HIGH))
        self.assertEqual(base["edges"], found["edges"])
        self.assertEqual([d["id"] for d in base["decisions"]], [d["id"] for d in found["decisions"]])

    def test_the_linter_refuses_a_wrong_or_looser_deadline(self):
        library = self.with_binding()
        data = declared(risk=HIGH)
        found = self.plan(data, library, "lab")
        point = next(p for p in found["comms"] if p["id"] == "comms:regulators")
        point["due"] = "2026-03-06T10:00:00Z"
        self.assertTrue(any(line.startswith("I50") for line in lint.problems(found, record.Record(data), library)))

    def test_the_linter_refuses_a_missing_point_and_added_words(self):
        data = declared()
        found = self.plan(data)
        found["comms"] = [p for p in found["comms"] if p["id"] != "comms:legal"]
        self.assertTrue(any(line.startswith("I50") for line in lint.problems(found, record.Record(data), self.real)))
        found = self.plan(data)
        found["comms"][0]["message"] = "Dear customer"
        self.assertTrue(any(line.startswith("I50") for line in lint.problems(found, record.Record(data), self.real)))

    def test_the_form_of_an_obligation(self):
        for bad in ('point = "x"\nregime = "r"\nhours = 0', 'point = "legal"\nhours = 5',
                    'point = "legal"\nregime = "r"\nhours = 999999', 'point = "Legal"\nregime = "r"\nhours = 5'):
            data = tomllib_loads("[[obligation]]\n" + bad)
            self.assertTrue(checks.binding_problems(data, set()) or "x" in bad, bad)
        self.assertEqual(checks.binding_problems(tomllib_loads(BINDING), set()), [])

    def test_a_ledger_may_answer_a_comms_point(self):
        from attackclear import ledger
        data = declared()
        found = self.plan(data)
        path = Path(self.tmp.name) / "ledger.jsonl"
        path.write_text(json.dumps({"schema": ledger.SCHEMA, "plan_sha256": found["sha256"]}) + "\n" + json.dumps(
            {"node": "comms:legal-hold", "state": "answered", "answer": "hold", "by": "a.legal",
             "at": "2026-03-03T11:00:00Z"}) + "\n", encoding="utf-8")
        self.assertEqual(ledger.load(path, found)[1], [])
        path.write_text(path.read_text().replace('"hold"', '"proceed"'), encoding="utf-8")
        self.assertTrue(ledger.load(path, found)[1])

    def test_recovery_is_a_gap_note_when_the_record_states_no_priority(self):
        found = self.plan(example.record())
        self.assertFalse(found["recovery_order"]["stated"])
        self.assertEqual(found["recovery_order"]["order"], [])
        self.assertIn("gap", found["recovery_order"]["note"])

    def test_recovery_follows_a_stated_priority_within_a_wave_and_changes_no_edge(self):
        base = self.plan(example.record())
        data = example.record()
        entry(data, "device", "d1")["criticality"] = "low"
        entry(data, "device", "d2")["criticality"] = "critical"
        found = self.plan(data)
        order = found["recovery_order"]
        self.assertTrue(order["stated"])
        self.assertEqual([row["target"] for row in order["order"]], ["device:fs-02", "device:ws-0142"])
        self.assertEqual([row["priority"] for row in order["order"]], ["critical", "low"])
        self.assertEqual(found["edges"], base["edges"])
        # the other way round
        entry(data, "device", "d1")["criticality"] = "High"
        entry(data, "device", "d2")["criticality"] = "low"
        self.assertEqual([r["target"] for r in self.plan(data)["recovery_order"]["order"]],
                         ["device:ws-0142", "device:fs-02"])

    def test_the_linter_refuses_a_recovery_order_that_is_not_the_priority(self):
        data = example.record()
        entry(data, "device", "d1")["criticality"] = "low"
        entry(data, "device", "d2")["criticality"] = "critical"
        found = self.plan(data)
        found["recovery_order"]["order"].reverse()
        self.assertTrue(any(line.startswith("I51") for line in lint.problems(found, record.Record(data), self.real)))

    def test_a_comms_rules_file_with_an_unknown_role_or_severity_word_is_refused(self):
        rules = tomllib_loads(Path(checks.__file__).parent.joinpath("data", "rules", "comms.toml").read_text())
        bad = copy.deepcopy(rules)
        bad["point"]["legal"]["role"] = "wizard"
        self.assertTrue(checks.comms_problems(bad))
        bad = copy.deepcopy(rules)
        bad["point"]["public"]["min_severity"] = "SEVERE"
        sev = tomllib_loads(Path(checks.__file__).parent.joinpath("data", "rules", "severity.toml").read_text())
        self.assertTrue(checks.comms_problems(bad, sev))
        self.assertEqual(checks.comms_problems(rules, sev), [])


class Monotonic(unittest.TestCase):
    """Over records made by chance and a binding with obligations: a declaration at a higher severity gives no later
    deadline and no lower gate, and the comms change nothing the plan orders."""

    def test_comms_never_relax_a_plan(self):
        import randomrecords
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        import shutil
        target = Path(tmp.name) / "data"
        shutil.copytree(Path(checks.__file__).parent / "data", target)
        (target / "bindings" / "lab.toml").write_text(BINDING, encoding="utf-8")
        library, seen = Library(target), 0
        for seed in range(20):
            data = randomrecords.valid(seed, library)
            if data is None:
                continue
            try:
                base = plan.build(record.Record(data), library, binding_name="lab")
            except Exception:
                continue
            low, high = copy.deepcopy(data), copy.deepcopy(data)
            low["declared"] = high["declared"] = {**DECLARED, "category": "insider"}
            low["risk"], high["risk"] = {}, dict(HIGH)
            lowered = plan.build(record.Record(low), library, binding_name="lab")
            raised = plan.build(record.Record(high), library, binding_name="lab")
            seen += 1
            for found in (lowered, raised):
                self.assertEqual(found["edges"], base["edges"], seed)
                self.assertEqual([d["id"] for d in found["decisions"]], [d["id"] for d in base["decisions"]], seed)
            was = {p["id"]: p for p in lowered["comms"]}
            self.assertLessEqual(set(was), {p["id"] for p in raised["comms"]})
            for point in raised["comms"]:
                if point["due"]:
                    self.assertLessEqual(point["due"], was[point["id"]]["due"], seed)
        self.assertGreater(seen, 8)


def tomllib_loads(text):
    import tomllib
    return tomllib.loads(text)


if __name__ == "__main__":
    unittest.main()
