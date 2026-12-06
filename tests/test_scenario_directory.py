"""The scenario `directory-compromise`: the identity plane is compromised and there is a foothold to contain."""

import unittest

from attackclear import plan, procedure, record, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "directory-compromise"
ROTATE = "rotate-directory-secrets@incident"
AGAIN = "rotate-directory-secrets-again@incident"
RESET = "reset-credential@user:corp.example\\svc-backup"
REYES = "user:corp.example\\adm.reyes"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        data, bundle, _ = scenarios.read(FOLDER)
        cls.data = data
        cls.made = plan.build(record.Record(data), cls.library, bundle=bundle, store=procedure.Store(incident=FOLDER))
        cls.steps = {s["id"]: s for s in cls.made["steps"]}


class TheScenario(Base):
    def test_it_runs_clean(self):
        self.assertEqual(scenarios.run(FOLDER, self.library), [])

    def test_the_identity_plane_is_compromised_and_there_is_a_foothold(self):
        self.assertEqual(self.data["answers"]["identity_plane_compromised"], "yes")
        self.assertFalse(self.made["return_to_hunt"])
        self.assertNotIn("decision:foothold", {d["id"] for d in self.made["decisions"]})
        self.assertIn("isolate-host@device:dc-01", self.steps)

    def test_nothing_is_reset_or_rotated_before_the_plane_is_cleaned_and_decided(self):
        for target in (RESET, ROTATE):
            for before in ("group:containment", "check-clean-admin-path@incident", "decision:identity-plane",
                           "lockout-check@incident"):
                if target == ROTATE and before.startswith("check"):
                    continue
                self.assertTrue(scenarios.reaches(self.made, before, target), (before, target))

    def test_the_rotation_is_two_person_and_waits_for_its_approved_procedure(self):
        for sid, key in ((ROTATE, "rotate-directory-secrets/exampledir/4.0"),
                         (AGAIN, "rotate-directory-secrets-again/exampledir/4.0")):
            self.assertEqual(self.steps[sid]["gate"], "two-person")
            self.assertIsNone(self.steps[sid]["procedure"])
            self.assertTrue(scenarios.reaches(self.made, f"approve-procedure@procedure:{key}", sid))
        self.assertTrue(scenarios.reaches(self.made, "group:resets", AGAIN))
        self.assertIn("10 hours", " ".join(self.steps[AGAIN]["needs"]))

    def test_the_protected_account_gets_the_lock_out_check_and_the_emergency_account_is_left_alone(self):
        self.assertTrue(scenarios.reaches(self.made, "lockout-check@incident", f"reset-credential@{REYES}"))
        self.assertFalse([s for s in self.steps if "break.glass" in s])
        protected = {row["name"] for row in self.data["protected"]}
        self.assertEqual(protected, {"adm.reyes", "break.glass"})

    def test_the_directory_key_names_the_directory_product(self):
        self.assertIn("rotate-directory-secrets/exampledir/4.0", {r["key"] for r in self.made["research"]})

    def test_the_responses_it_needs_are_written(self):
        for number in ("T1003.006", "T1558.001"):
            self.assertEqual(self.library.technique(number).rejected, [])
            self.assertTrue(self.library.technique(number).written_for("Windows"), number)


if __name__ == "__main__":
    unittest.main()
