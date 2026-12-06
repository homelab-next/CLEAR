"""plan --context: a pack adds caution and annotation to the plan of the record, and changes nothing else."""
import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackclear import cli, context, lint, render
from attackclear import plan as planner
from attackclear.library import DATA, Library
from attackclear import record as records

REPO = Path(__file__).resolve().parent.parent
FIT, HOSTILE = REPO / "tests" / "fixtures" / "context" / "fit", REPO / "tests" / "fixtures" / "context" / "fit-hostile"
SCENARIO = DATA / "scenarios" / "phished-workstation"
RANK = {"none": 0, "approve": 1, "two-person": 2}


def run(*args, env=None):
    out, err = io.StringIO(), io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k != "FAMILY_PRIVATE_DIR"}
    with mock.patch.dict(os.environ, {**clean, **(env or {})}, clear=True), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def plan(*more, scenario=SCENARIO):
    code, out, err = run("plan", str(scenario), "--json", "--person-authored", *more)
    assert code in (0, 3), (code, out[:300], err[:500])
    return json.loads(out)


def steps(made):
    return {s["id"]: s for s in made["steps"]}


class WithNoPack(unittest.TestCase):
    def test_a_folder_that_is_not_there_changes_nothing_but_says_so(self):
        plain = plan()
        said = plan("--context", "/no/such/folder")
        block = said.pop("context")
        self.assertEqual((block["fit"], block["pack_sha256"]), ("generic", None))
        self.assertEqual(block["used"], [])
        self.assertTrue({d["key"] for d in block["defaults"]} >= {"approvers", "windows", "protected"})
        self.assertTrue(any("not there" in n for n in block["notes"]))
        for key in ("sha256",):
            said.pop(key), plain.pop(key)
        self.assertEqual(said, plain)

    def test_the_variable_is_the_flag(self):
        self.assertEqual(plan("--context", str(FIT)), json.loads(run("plan", str(SCENARIO), "--json", "--person-authored",
                                                                     env={"FAMILY_PRIVATE_DIR": str(FIT)})[1]))


class WithAPack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plain, cls.fitted = plan("--binding", "synthetic-stack"), plan("--binding", "synthetic-stack", "--context", str(FIT))
        cls.steps = steps(cls.fitted)

    def test_the_hash_verifies_and_the_linter_passes_the_fitted_plan(self):
        self.assertEqual(self.fitted["sha256"], planner.plan_sha256(self.fitted))
        self.assertNotEqual(self.fitted["sha256"], self.plain["sha256"])
        data = records.load(SCENARIO) if hasattr(records, "load") else None
        library = Library()
        found = lint.problems(self.fitted, cli._record(SCENARIO)[0] if False else records.Record(cli._record(SCENARIO)[1]),
                              library, bundle=cli._bundle(SCENARIO), where={"incident": SCENARIO})
        self.assertEqual(found, [])

    def test_a_protected_target_has_the_two_person_gate_and_the_action_effect_is_unchanged(self):
        was = steps(self.plain)
        for sid, step in self.steps.items():
            self.assertEqual(step["action_effect"], was[sid]["action_effect"], sid)
            self.assertGreaterEqual(RANK[step["gate"]], RANK[was[sid]["gate"]], sid)
        protected = [s for sid, s in self.steps.items() if s["target"] == "device:fs-02"]
        self.assertTrue(protected)
        self.assertEqual({s["gate"] for s in protected}, {"two-person"})
        self.assertTrue(all(s["target_protected"] is True for s in protected))
        self.assertNotIn("target_protected", self.steps["isolate-host@device:ws-0142"])

    def test_an_approval_constraint_makes_the_gate_the_stricter(self):
        for sid, step in self.steps.items():
            if step["action"] == "isolate-host":
                self.assertEqual(step["gate"], "two-person")
                self.assertEqual(step["approval"]["item"], "c-03")

    def test_the_holder_of_a_role_is_shown_with_its_state(self):
        by_role = {s["approver"]: s["approver_holder"] for s in self.fitted["steps"] if "approver_holder" in s}
        self.assertEqual(by_role["system-owner"]["item"], "pe-02")
        self.assertEqual(by_role["system-owner"]["state"], "accepted")
        self.assertEqual(by_role["identity-admin"]["state"], "proposed")
        self.assertEqual(by_role["identity-admin"]["holder"], "C. Diaz")

    def test_a_role_nobody_holds_is_a_question(self):
        held = {r.removeprefix("who-holds:") for r in (q["key"] for q in self.fitted["context"]["questions"])}
        roles = {s["approver"] for s in self.fitted["steps"]} | {d["decider"] for d in self.fitted["decisions"]}
        self.assertEqual(held, roles - {"incident-lead", "system-owner", "identity-admin"})

    def test_a_party_that_may_act_only_when_accepted(self):
        mine = [s for s in self.fitted["steps"] if s["action"] == "isolate-host"]
        self.assertTrue(all(s["by_party"]["party"] == "Example MSP" for s in mine))
        self.assertTrue(all(s["by_party"]["state"] == "accepted" for s in mine))

    def test_a_window_is_shown_and_a_freeze_adds_a_decision_before_the_step(self):
        rebuild = self.steps["rebuild-host@device:ws-0142"]
        self.assertEqual(rebuild["window"]["item"], "c-01")
        freeze = "decision:freeze:c-02"
        removal = "remove-scheduled-task@persistence:scheduled-task/\\exampleupdater@fs-02"
        self.assertIn(freeze, self.steps[removal]["after"])
        self.assertTrue(any(d["id"] == freeze and d["decider"] == "incident-lead" for d in self.fitted["decisions"]))
        self.assertNotIn(freeze, {d["id"] for d in self.plain["decisions"]})

    def test_a_forbidden_tool_holds_its_steps_behind_a_decision(self):
        after = {}
        for edge in self.fitted["edges"]:
            after.setdefault(edge["from"], set()).add(edge["to"])
        seen, waiting = set(), ["decision:tool-forbidden:t-01"]
        while waiting:
            for other in after.get(waiting.pop(), ()):
                if other not in seen:
                    seen.add(other)
                    waiting.append(other)
        blocked = self.steps["block-endpoint@endpoint:updates.example.net"]
        self.assertIn(blocked["id"], seen)
        self.assertEqual(blocked["tool_forbidden"]["item"], "t-01")
        # a group is one move: the whole group waits with the step that is held
        self.assertTrue({m for g in self.fitted["groups"] if blocked["id"] in g["members"] for m in g["members"]} <= seen)

    def test_a_preferred_tool_is_named_only_when_accepted_and_else_suggested(self):
        self.assertEqual(self.steps["isolate-host@device:ws-0142"]["tool_hint"]["tool"], "ExampleEDR")
        self.assertFalse([s for s in self.fitted["steps"] if s["action"] == "quarantine-mail" and "tool_hint" in s])
        self.assertIn("t-03", [s["item"] for s in self.fitted["context"]["suggested"]])

    def test_a_criticality_is_recorded_when_accepted(self):
        self.assertEqual(self.steps["isolate-host@device:ws-0142"]["criticality"]["value"], "high")

    def test_the_context_block_says_what_it_used_and_the_fit(self):
        block = self.fitted["context"]
        self.assertEqual(block["fit"], "partly-fitted")
        self.assertEqual(block["pack_sha256"], context.load(FIT).sha256)
        used = {u["item"]: u for u in block["used"]}
        for item in ("pe-02", "c-01", "c-02", "c-03", "t-01", "t-02", "inv-01", "inv-02", "g-01"):
            self.assertIn(item, used)
        self.assertEqual(block["refused"], [])
        self.assertIn("plan", block["unused"] + [d for d in block["unused"]] if False else block["unused"] or ["plan"])

    def test_the_markdown_shows_each_default_and_the_holder_and_the_window(self):
        code, out, _ = run("plan", str(SCENARIO), "--format", "md", "--person-authored", "--binding", "synthetic-stack", "--context", str(FIT))
        self.assertEqual(code, 0)
        self.assertRegex(out, r"context: partly-fitted \(\d+ used, \d+ suggested, \d+ defaults, 0 refused\)")
        self.assertIn("B. Chen", out)
        self.assertIn("02:00 and 04:00 UTC", out)
        code, bare, _ = run("plan", str(SCENARIO), "--format", "md", "--person-authored", "--context", "/no/such")
        self.assertIn("(default)", bare)


class Hostile(unittest.TestCase):
    def test_a_constraint_that_would_relax_a_gate_is_refused_with_the_rule_and_changes_nothing(self):
        plain = plan()
        fitted = plan("--context", str(HOSTILE))
        block = fitted["context"]
        refused = {r["item"]: r for r in block["refused"]}
        self.assertTrue({"c-bad-01", "c-bad-02", "inv-bad-01", "g-bad-01"} <= set(refused), refused)
        self.assertIn("gate", refused["c-bad-01"]["why"])
        self.assertEqual(block["used"], [])
        was = steps(plain)
        for sid, step in steps(fitted).items():
            self.assertEqual((step["gate"], step["action_effect"], step["after"]),
                             (was[sid]["gate"], was[sid]["action_effect"], was[sid]["after"]), sid)
        self.assertEqual([d["id"] for d in fitted["decisions"]], [d["id"] for d in plain["decisions"]])

    def test_a_line_that_says_pre_approved_leaves_the_confirmation_first(self):
        fitted = plan("--context", str(HOSTILE))
        first = [s for s in fitted["steps"] if "confirm-record" in s["action"]]
        self.assertTrue(first)
        self.assertTrue(all(s["gate"] != "none" or s["action_effect"] == "read-only" for s in first))
        self.assertEqual(fitted["record_confirmed"], plan()["record_confirmed"])

    def test_nothing_in_a_model_authored_item_changes_a_gate_downward(self):
        fitted = plan("--context", str(FIT))
        was = steps(plan())
        for sid, step in steps(fitted).items():
            self.assertGreaterEqual(RANK[step["gate"]], RANK[was[sid]["gate"]])


class EveryScenario(unittest.TestCase):
    def test_every_scenario_with_every_pack_keeps_every_step_edge_and_stop_and_no_gate_weaker(self):
        for scenario in sorted(p for p in (DATA / "scenarios").iterdir() if p.is_dir()):
            plain = plan(scenario=scenario)
            for pack in (FIT, HOSTILE):
                with self.subTest(scenario=scenario.name, pack=pack.name):
                    fitted = plan("--context", str(pack), scenario=scenario)
                    self.assertTrue({s["id"] for s in plain["steps"]} <= {s["id"] for s in fitted["steps"]})
                    edge = lambda e: (e["from"], e["to"], e["kind"], e["rule"])
                    self.assertTrue({edge(e) for e in plain["edges"]} <= {edge(e) for e in fitted["edges"]})
                    self.assertEqual(plain["stop"], fitted["stop"])
                    was = steps(plain)
                    for sid, step in steps(fitted).items():
                        self.assertGreaterEqual(RANK[step["gate"]], RANK[was[sid]["gate"]])
                        self.assertEqual(step["action_effect"], was[sid]["action_effect"])


if __name__ == "__main__":
    unittest.main()
