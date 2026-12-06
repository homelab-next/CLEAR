"""The scenario `identity-no-foothold`: the identity plane is compromised and nothing on it is identified."""

import copy
import unittest

from attackclear import lint, plan, procedure, record, render, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "identity-no-foothold"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        data, bundle, expect = scenarios.read(FOLDER)
        cls.data, cls.bundle, cls.expect = data, bundle, expect
        cls.made = plan.build(record.Record(data), cls.library, bundle=bundle, store=procedure.Store(incident=FOLDER))
        cls.steps = {s["id"]: s for s in cls.made["steps"]}

    def built(self, data):
        return plan.build(record.Record(data), self.library, bundle=self.bundle, store=procedure.Store(incident=FOLDER))


class TheScenario(Base):
    def test_it_runs_clean(self):
        self.assertEqual(scenarios.run(FOLDER, self.library), [])

    def test_the_plan_goes_back_to_the_hunt_and_a_person_decides_about_the_foothold(self):
        self.assertTrue(self.made["return_to_hunt"])
        self.assertIn("decision:foothold", {d["id"] for d in self.made["decisions"]})
        self.assertTrue([s for s in self.steps if s.startswith("hunt@")])

    def test_no_account_is_reset_but_the_directory_is_rotated_twice_behind_the_foothold_decision(self):
        self.assertFalse([s for s in self.steps if s.startswith(("reset-credential", "disable-account"))])
        rotations = ("rotate-directory-secrets@incident", "rotate-directory-secrets-again@incident")
        for step in rotations:
            self.assertIn(step, self.steps)
            self.assertTrue(scenarios.reaches(self.made, "decision:foothold", step), step)
            self.assertTrue(scenarios.reaches(self.made, "hunt@technique:T1558.001", step), step)
            self.assertTrue(scenarios.reaches(self.made, step, "hand-over@incident"), step)
        self.assertEqual({r["key"] for r in self.made["research"]},
                         {"rotate-directory-secrets/exampledir/4.0", "rotate-directory-secrets-again/exampledir/4.0"})

    def test_a_plan_that_drops_the_rotation_is_refused(self):
        for step in ("rotate-directory-secrets@incident", "rotate-directory-secrets-again@incident"):
            found = scenarios.mutate(self.made, {"op": "drop-step", "step": step})
            lines = lint.problems(found, record.Record(self.data), self.library)
            self.assertTrue([p for p in lines if p.startswith("I22")], (step, lines))

    def test_the_machine_that_may_be_involved_is_still_contained(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        self.assertEqual(group["members"], ["isolate-host@device:ws-0412"])

    def test_the_responder_is_told_to_go_back_to_the_hunt(self):
        text = render.markdown(self.made)
        self.assertIn("### Go back to the hunt", text)
        self.assertIn("The attacker's foothold has not been identified", text)

    def test_one_asserted_finding_gives_the_plan_with_a_foothold(self):
        data = copy.deepcopy(self.data)
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d2"], "standing": "confirmed",
                                "basis": "asserted", "by": "responder-one"})
        found = self.built(data)
        steps = {s["id"] for s in found["steps"]}
        self.assertFalse(found["return_to_hunt"])
        self.assertIn("rotate-directory-secrets@incident", steps)
        self.assertIn("isolate-host@device:dc-02", steps)
        self.assertNotIn("decision:foothold", {d["id"] for d in found["decisions"]})
        self.assertEqual({r["key"] for r in found["research"]},
                         {"rotate-directory-secrets/exampledir/4.0", "rotate-directory-secrets-again/exampledir/4.0"})

    def test_a_person_who_knows_more_overrules_the_sources_in_the_usual_way(self):
        # the finding is the person's, by name: nothing else about the record changes
        data = copy.deepcopy(self.data)
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d2"], "standing": "confirmed",
                                "basis": "asserted", "by": "responder-one"})
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])


if __name__ == "__main__":
    unittest.main()
