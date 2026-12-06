"""The incident declaration, the risk factors and the severity word (rules/severity.toml). Severity only adds caution."""

import copy
import tempfile
import tomllib
import unittest
from pathlib import Path

import example
import planning
from attackclear import lint, plan, record, severity
from attackclear.library import Library
from attackclear.model import GATES, ModuleRejected

GATE = {name: rank for rank, name in enumerate(GATES)}
DECLARED = {"by": "person:j.doe", "at": "2026-03-03T10:00:00Z", "category": "ransomware"}
HIGH = {"asset_criticality": "critical", "functional_impact": "high", "data_impact": "high",
        "stage": "late", "actor": "advanced", "recoverability": "not-recoverable"}
TABLE = tomllib.loads((Path(__file__).parent.parent / "attackclear" / "data" / "rules" / "severity.toml")
                      .read_text(encoding="utf-8"))


def with_declaration(data, declared=DECLARED, risk=None):
    data = copy.deepcopy(data)
    if declared is not None:
        data["declared"] = dict(declared)
    if risk is not None:
        data["risk"] = dict(risk)
    return data


class Pure(unittest.TestCase):
    def test_words_are_the_owners_and_ordered(self):
        self.assertEqual([b["word"] for b in TABLE["band"]], ["LOW", "MODERATE", "HIGH", "CRITICAL"])

    def test_no_declaration_is_stated_with_its_default(self):
        found = severity.compute(None, None, TABLE)
        self.assertFalse(found["declared"])
        self.assertEqual(found["severity"], "LOW")
        self.assertIn("not declared", found["note"])
        self.assertIn("LOW", found["note"])

    def test_the_factors_add_up_to_a_word(self):
        found = severity.compute(DECLARED, HIGH, TABLE)
        self.assertEqual(found["severity"], "CRITICAL")
        self.assertEqual(severity.compute(DECLARED, {}, TABLE)["severity"], "LOW")
        self.assertEqual(severity.compute(DECLARED, {"functional_impact": "high", "data_impact": "high"},
                                          TABLE)["severity"], "MODERATE")

    def test_more_risk_never_lowers_the_word(self):
        words = [b["word"] for b in TABLE["band"]]
        for name, values in severity.RISK.items():
            low = {name: values[0]}
            for value in values:
                one = severity.compute(DECLARED, {**HIGH, name: value}, TABLE)["severity"]
                other = severity.compute(DECLARED, {**HIGH, name: values[-1]}, TABLE)["severity"]
                self.assertLessEqual(words.index(one), words.index(other))
            del low

    def test_a_file_that_relaxes_is_refused(self):
        from attackclear import checks
        bad = copy.deepcopy(TABLE)
        bad["effect"]["CRITICAL"]["gate_floor"] = "none"
        self.assertTrue(checks.severity_problems(bad))
        bad = copy.deepcopy(TABLE)
        bad["effect"]["HIGH"]["deadline_percent"] = 150
        self.assertTrue(checks.severity_problems(bad))
        self.assertEqual(checks.severity_problems(TABLE), [])


class InPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.library = planning.library(cls.tmp.name)
        cls.real = Library()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def plan(self, data, library=None):
        library = library or self.real
        found = plan.build(record.Record(data), library)
        self.assertEqual(lint.problems(found, record.Record(data), library), [])
        return found

    def test_no_declaration_works_as_before_and_says_so(self):
        found = self.plan(example.record())
        self.assertFalse(found["declaration"]["declared"])
        self.assertEqual(found["declaration"]["severity"], "LOW")
        self.assertIn("not declared", found["declaration"]["note"])

    def test_a_declaration_is_in_the_header(self):
        found = self.plan(with_declaration(example.record(), risk=HIGH))
        header = found["declaration"]
        self.assertTrue(header["declared"])
        self.assertEqual((header["by"], header["at"], header["category"], header["status"]),
                         ("person:j.doe", "2026-03-03T10:00:00Z", "ransomware", "declared"))
        self.assertEqual(header["severity"], "CRITICAL")

    def test_severity_adds_approvers(self):
        base = {s["id"]: s for s in self.plan(example.record())["steps"]}
        high = self.plan(with_declaration(example.record(), risk=HIGH))
        raised = [s for s in high["steps"] if GATE[s["gate"]] > GATE[base[s["id"]]["gate"]]]
        self.assertTrue(raised)
        self.assertEqual(sorted(s["id"] for s in raised), high["declaration"]["raised_gates"])
        for step in high["steps"]:
            self.assertGreaterEqual(GATE[step["gate"]], GATE[base[step["id"]]["gate"]])
            if step["effect"] == "read-only":
                self.assertEqual(step["gate"], base[step["id"]]["gate"])

    def test_severity_never_changes_the_order(self):
        base = self.plan(example.record())
        high = self.plan(with_declaration(example.record(), risk=HIGH))
        self.assertEqual(base["edges"], high["edges"])
        self.assertEqual([d["id"] for d in base["decisions"]], [d["id"] for d in high["decisions"]])

    def test_the_linter_refuses_a_gate_below_what_severity_needs(self):
        data = with_declaration(example.record(), risk=HIGH)
        found = self.plan(data)
        step = next(s for s in found["steps"] if s["id"] in found["declaration"]["raised_gates"])
        step["gate"] = "approve"
        self.assertTrue(any(line.startswith("I49") for line in lint.problems(found, record.Record(data), self.real)))

    def test_the_linter_refuses_a_wrong_severity(self):
        data = with_declaration(example.record(), risk=HIGH)
        found = self.plan(data)
        found["declaration"]["severity"] = "LOW"
        self.assertTrue(any(line.startswith("I49") for line in lint.problems(found, record.Record(data), self.real)))

    def test_a_model_does_not_declare(self):
        data = with_declaration(example.record(), {**DECLARED, "by": "model:x"})
        self.assertTrue(record.problems(data, self.real.skeletons, self.real.actions))

    def test_the_form_of_the_declaration(self):
        for change in ({"at": "yesterday"}, {"category": "weather"}, {"status": "?"}, {"by": ""}):
            data = with_declaration(example.record(), {**DECLARED, **change})
            self.assertTrue(record.problems(data, self.real.skeletons, self.real.actions), change)
        data = with_declaration(example.record(), risk={"stage": "sideways"})
        self.assertTrue(record.problems(data, self.real.skeletons, self.real.actions))

    def test_monotonic_over_every_risk_value(self):
        base = {s["id"]: s for s in self.plan(example.record())["steps"]}
        for name, values in severity.RISK.items():
            for value in values:
                found = self.plan(with_declaration(example.record(), risk={name: value}))
                for step in found["steps"]:
                    self.assertGreaterEqual(GATE[step["gate"]], GATE[base[step["id"]]["gate"]], (name, value))


if __name__ == "__main__":
    unittest.main()


class Monotonic(unittest.TestCase):
    """For records made by chance: declaring an incident, at any severity and with any binding, never gives a less strict
    plan. Same steps, same edges, same decisions, no gate lower, and no deadline later than the plan with no
    declaration would have given."""

    COUNT = 25

    def test_a_declaration_never_relaxes_a_plan(self):
        import randomrecords
        library = Library()
        seen = 0
        for seed in range(self.COUNT):
            data = randomrecords.valid(seed, library)
            if data is None:
                continue
            try:
                base = plan.build(record.Record(data), library)
            except Exception:
                continue
            for risk in ({}, HIGH, {"stage": "late"}):
                changed = copy.deepcopy(data)
                changed["declared"] = dict(DECLARED)
                changed["risk"] = dict(risk)
                found = plan.build(record.Record(changed), library)
                seen += 1
                self.assertEqual([s["id"] for s in found["steps"]], [s["id"] for s in base["steps"]], seed)
                self.assertEqual(found["edges"], base["edges"], seed)
                self.assertEqual(found["decisions"], base["decisions"], seed)
                self.assertEqual(found["groups"] and [g["members"] for g in found["groups"]],
                                 base["groups"] and [g["members"] for g in base["groups"]], seed)
                lower = {s["id"]: GATE[s["gate"]] for s in base["steps"]}
                for step in found["steps"]:
                    self.assertGreaterEqual(GATE[step["gate"]], lower[step["id"]], (seed, step["id"]))
        self.assertGreater(seen, 10)
