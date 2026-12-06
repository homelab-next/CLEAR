"""The scenario `contradictory-report`: prose only, two contradictions, a weak identity, no system said anywhere."""

import unittest

from attackclear import plan, procedure, record, render, scenarios, sources
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "contradictory-report"
HELD = ["isolate-host@device:fin-lt-22", "isolate-host@device:fin-lt-23", "isolate-host@device:files-09",
        "isolate-host@device:192.0.2.140"]
CERTAIN = ["disable-account@user:s.brandt", "revoke-sessions@user:s.brandt", "quarantine-mail@incident"]
RESET = "reset-credential@user:s.brandt"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        data, bundle, _ = scenarios.read(FOLDER)
        cls.data, cls.bundle = data, bundle
        cls.made = plan.build(record.Record(data), cls.library, bundle=bundle, store=procedure.Store(incident=FOLDER))
        cls.steps = {s["id"]: s for s in cls.made["steps"]}


class TheScenario(Base):
    def test_it_runs_clean(self):
        self.assertEqual(scenarios.run(FOLDER, self.library), [])

    def test_it_is_prose_only_with_two_contradictions_a_weak_identity_and_no_system(self):
        self.assertEqual([s["kind"] for s in sources.Bundle(FOLDER).sources.values()], ["report"])
        self.assertEqual(len(self.data["contradiction"]), 2)
        self.assertFalse([row for row in self.data["device"] if "os_version" in row or "os_type" in row])
        self.assertEqual([row["ip"] for row in self.data["device"] if "hostname" not in row], [["192.0.2.140"]])
        unknown = [name for name in ("active_harm", "data_left", "identity_plane_compromised")
                   if name not in self.data.get("answers", {})]
        self.assertEqual(len(unknown), 3)

    def test_what_is_certain_is_contained_at_once_and_each_machine_is_held_out(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        self.assertTrue(group["partial"])
        self.assertEqual(sorted(group["members"]), sorted(CERTAIN))
        self.assertEqual(sorted(row["step"] for row in group["held_out"]), sorted(HELD))
        kinds = {row["step"]: row["doubt"] for row in group["held_out"]}
        self.assertIn("weak-identity", kinds["isolate-host@device:192.0.2.140"])
        self.assertIn("contradicted", kinds["isolate-host@device:fin-lt-22"])

    def test_every_changing_step_has_a_person_deciding_before_it(self):
        for sid, step in self.steps.items():
            if step["effect"] != "read-only":
                self.assertNotEqual(step["gate"], "none", sid)
        for sid in HELD:
            self.assertTrue(any(scenarios.reaches(self.made, d["id"], sid) for d in self.made["decisions"]), sid)
        for decision in ("decision:scope-settled", "decision:identity-plane", "decision:unconfirmed:user:s.brandt"):
            self.assertTrue(scenarios.reaches(self.made, decision, RESET), decision)

    def test_the_system_is_established_before_any_research(self):
        self.assertTrue(scenarios.reaches(self.made, "establish-product-of-account@user:s.brandt",
                                          "research-procedure@procedure:reset-credential/unknown/unknown"))
        self.assertEqual(self.made["research"][0]["missing"], ["product", "version"])
        self.assertIsNone(self.steps[RESET]["procedure"])

    def test_the_responder_reads_what_is_disputed_and_what_is_not_known(self):
        text = render.markdown(self.made)
        self.assertIn("IT says the laptop was FIN-LT-22", text)
        self.assertIn("not known and to be established: product, version", text)
        self.assertIn("held out for a decision", text)

    def test_the_only_technique_is_a_suspected_phishing_one_with_its_response(self):
        self.assertEqual([t["id"] for t in self.data["technique"]], ["T1566.001"])
        self.assertEqual(self.data["technique"][0]["standing"], "suspected")


if __name__ == "__main__":
    unittest.main()
