"""The scenario `web-shell-data-loss`: a web shell on a Linux server and records that left it."""

import unittest

from attackclear import plan, procedure, record, render, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "web-shell-data-loss"
SHELL = "persistence:web-shell/thumb.php@web-07"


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

    def test_data_left_and_it_is_on_a_linux_server(self):
        self.assertEqual(self.data["answers"]["data_left"], "yes")
        self.assertEqual(self.data["device"][0]["os_type"], "Linux")

    def test_the_shell_is_kept_before_it_is_removed_and_removal_waits_for_its_procedure(self):
        remove = f"remove-web-shell@{SHELL}"
        for before in (f"preserve-artefact@{SHELL}", "preserve-logs@device:web-07", "group:containment",
                       "approve-procedure@procedure:remove-web-shell/examplelinux/9.1/examplehttp/2.4"):
            self.assertTrue(scenarios.reaches(self.made, before, remove), before)
        self.assertEqual(self.steps[remove]["gate"], "two-person")
        self.assertIsNone(self.steps[remove]["procedure"])

    def test_the_data_loss_track_and_the_decision_to_notify(self):
        self.assertIn("establish-data-left@incident", self.steps)
        self.assertEqual(self.steps["rotate-exposed-secrets@incident"]["gate"], "two-person")
        decision = next(d for d in self.made["decisions"] if d["id"] == "decision:notification")
        self.assertEqual(decision["decider"], "legal")
        self.assertTrue(scenarios.reaches(self.made, "decision:notification", "hand-over@incident"))

    def test_the_server_is_contained_without_waiting_for_the_shell_to_be_kept(self):
        self.assertFalse(scenarios.reaches(self.made, f"preserve-artefact@{SHELL}", "isolate-host@device:web-07"))
        self.assertNotIn("rebuild-host@device:web-07", self.steps)

    def test_the_responder_reads_that_notification_is_a_person_s_to_decide(self):
        text = render.markdown(self.made)
        self.assertIn("decision:notification", text)
        self.assertIn("remove-web-shell/examplelinux/9.1/examplehttp/2.4", text)

    def test_the_responses_it_needs_are_written(self):
        for number in ("T1505.003", "T1567.002"):
            technique = self.library.technique(number)
            self.assertEqual(technique.rejected, [])
            self.assertTrue(technique.written_for("Linux"), number)


if __name__ == "__main__":
    unittest.main()
