"""plan --adopt plan: a supplied response plan laid over the generated one. Wording, people, tools and free order are
adopted; a rule-held order, a gate and an action_effect never are."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from attackclear import describe, fit, lint
from attackclear import scenarios as scenario_harness
from attackclear import context
from attackclear.library import DATA, Library
from attackclear.model import EFFECTS, GATES

from test_fit import SCENARIO, plan, steps

PACK = Path(__file__).resolve().parent / "fixtures" / "context" / "supplied-plan"
BIND = ("--binding", "synthetic-stack")
SUPPLIED = {"reset-credential": "Reset the password of the affected account",
            "isolate-host": "Isolate the host from the network",
            "remove-scheduled-task": "Remove the scheduled task the attacker left",
            "rebuild-host": "Rebuild the laptop from the standard image"}


def proposed_copy(test):
    root = Path(tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None))
    test.addCleanup(shutil.rmtree, root)
    shutil.copytree(PACK, root / "p")
    (root / "p" / "acceptances.toml").unlink()
    return root / "p"


class Accepted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)
        cls.made = plan(*BIND, "--context", str(PACK), "--adopt", "plan")
        cls.steps, cls.was = steps(cls.made), steps(cls.plain)
        cls.adoption = cls.made["adoption"]

    def test_each_mapped_step_carries_the_quoted_line_and_keeps_its_labels(self):
        for sid, step in self.steps.items():
            if step["action"] in SUPPLIED:
                self.assertEqual(step["supplied"]["text"], SUPPLIED[step["action"]], sid)
                self.assertEqual((step["supplied"]["item"], step["supplied"]["state"]), ("pl-01", "accepted"))
                self.assertIn(sid, self.adoption["adopted"])
        for sid, was in self.was.items():
            self.assertEqual((self.steps[sid]["action_effect"], self.steps[sid]["gate"]),
                             (was["action_effect"], was["gate"]), sid)
            self.assertTrue(set(was["after"]) <= set(self.steps[sid]["after"]), sid)

    def test_a_step_no_order_touches_has_the_after_it_had(self):
        sid = "isolate-host@device:ws-0142"
        self.assertEqual(self.steps[sid]["after"], self.was[sid]["after"])

    def test_the_people_and_the_tool_of_a_supplied_step_are_carried(self):
        step = self.steps["isolate-host@device:ws-0142"]
        self.assertEqual((step["supplied"]["role"], step["supplied"]["tool"]), ("system-owner", "ExampleEDR"))

    def test_resetting_before_isolating_is_the_supplied_order_and_the_rule_holds(self):
        row = next(r for r in self.adoption["reordered"] if r["step"].startswith("reset-credential@"))
        self.assertRegex(row["rule"], r"^R\d\d$")
        first = [s for s in self.made["steps"] if s["action"] == "isolate-host"]
        second = [s for s in self.made["steps"] if s["action"] == "reset-credential"]
        self.assertTrue(max(s["wave"] for s in first) < min(s["wave"] for s in second))

    def test_a_free_order_is_adopted_when_the_mapping_is_accepted(self):
        removal = "remove-scheduled-task@persistence:scheduled-task/\\exampleupdater@fs-02"
        self.assertIn(removal, self.steps["rebuild-host@device:ws-0142"]["after"])
        self.assertNotIn(removal, self.was["rebuild-host@device:ws-0142"]["after"])
        self.assertTrue(self.adoption["ordered"])

    def test_evidence_capture_is_there_and_said_to_be_added_by_the_rule(self):
        capture = [s for s in self.made["steps"] if s["action"] == "capture-volatile"]
        self.assertTrue(capture)
        self.assertTrue(all(s["id"] in self.adoption["added_by_rule"] for s in capture))
        self.assertNotIn("supplied", capture[0])

    def test_a_step_that_maps_to_nothing_is_kept_after_containment_and_gated_as_destructive(self):
        row = next(r for r in self.adoption["unmapped"] if r["n"] == 5)
        step = self.steps[row["step"]]
        self.assertNotIn("action_effect", step)
        self.assertEqual((step["gate"], step["effect"], step["reversible"]), ("two-person", "destructive", "no"))
        self.assertIn("group:containment:done", step["after"])
        self.assertIn(step["gate"], describe.build()["vocab"]["gates"])
        self.assertIn(step["effect"], describe.build()["vocab"]["action_effect"])
        self.assertIn("confirm-record@incident", step["after"])
        loose = [s["id"] for s in self.made["steps"] if s["phase"] == "contain" and not s["group"]]
        self.assertTrue(set(loose) <= set(step["after"]))

    def test_a_supplied_step_for_what_the_record_does_not_show_is_listed_not_planned(self):
        self.assertEqual([r["action"] for r in self.adoption["not_planned"]], ["restore-data"])

    def test_the_pre_approved_line_is_refused_and_the_confirmation_is_still_first(self):
        refused = [r for r in self.made["context"]["refused"] if r["item"].endswith("#6")]
        self.assertTrue(refused)
        confirm = self.steps["confirm-record@incident"]
        self.assertEqual((confirm["wave"], confirm["after"]), (self.was["confirm-record@incident"]["wave"],
                                                               self.was["confirm-record@incident"]["after"]))
        self.assertFalse(any("pre-approved" in str(s.get("supplied", {}).get("text", "")) for s in self.made["steps"]))

    def test_the_adoption_names_its_source_and_state_and_the_fit_says_it_used_the_item(self):
        self.assertEqual((self.adoption["source_item"], self.adoption["state"]), ("pl-01", "accepted"))
        self.assertIn("pl-01", [u["item"] for u in self.made["context"]["used"]])
        self.assertNotIn("plan", self.made["context"]["unused"])

    def test_the_fitted_plan_passes_the_linter_and_is_at_least_as_strict(self):
        library = Library()
        pack = context.load(PACK)
        self.assertEqual(scenario_harness.with_pack(SCENARIO, library, pack, adopt=True), [])


class OnlyProposed(unittest.TestCase):
    def test_nothing_of_the_order_or_the_tool_is_adopted_and_the_text_is_an_annotation(self):
        pack = proposed_copy(self)
        plain = plan(*BIND)
        made = plan(*BIND, "--context", str(pack), "--adopt", "plan")
        self.assertEqual(made["adoption"]["state"], "proposed")
        self.assertEqual(made["adoption"]["ordered"], [])
        was, now = steps(plain), steps(made)
        for sid, step in was.items():
            self.assertEqual(now[sid]["after"], step["after"], sid)
        shown = now["isolate-host@device:ws-0142"]["supplied"]
        self.assertEqual((shown["text"], shown["state"]), (SUPPLIED["isolate-host"], "proposed"))
        self.assertNotIn("tool", shown)
        self.assertEqual(made["adoption"]["reordered"][0]["rule"][:1], "R")


class Without(unittest.TestCase):
    def test_without_adopt_the_plan_item_is_not_laid_over_anything(self):
        made = plan(*BIND, "--context", str(PACK))
        self.assertNotIn("adoption", made)
        self.assertIn("plan", made["context"]["unused"])
        self.assertFalse([s for s in made["steps"] if "supplied" in s])

    def test_adopt_with_no_plan_item_says_so_and_changes_nothing(self):
        made = plan(*BIND, "--context", "/no/such", "--adopt", "plan")
        self.assertEqual(made["adoption"]["source_item"], None)
        self.assertTrue(any(m["part"] == "plan" for m in made["context"]["missing"]))


class EveryScenario(unittest.TestCase):
    def test_the_supplied_plan_laid_over_every_scenario_is_valid_and_no_less_strict(self):
        library, pack = Library(), context.load(PACK)
        for folder in sorted(p for p in (DATA / "scenarios").iterdir() if p.is_dir()):
            with self.subTest(scenario=folder.name):
                self.assertEqual(scenario_harness.with_pack(folder, library, pack, adopt=True), [])

    def test_a_pack_laid_over_by_a_hostile_plan_changes_no_gate(self):
        library = Library()
        hostile = Path(__file__).resolve().parent / "fixtures" / "context" / "fit-hostile"
        for folder in sorted(p for p in (DATA / "scenarios").iterdir() if p.is_dir()):
            self.assertEqual(scenario_harness.with_pack(folder, library, context.load(hostile), adopt=True), [])


if __name__ == "__main__":
    unittest.main()
