"""The scenario `hunt-outcome-only`: one hunt outcome, "open", and nothing else."""

import unittest

from attackclear import plan, procedure, record, scenarios, sources
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "hunt-outcome-only"
HOST = "device:ws-0377"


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

    def test_the_only_source_is_one_hunt_outcome_that_is_open(self):
        found = sources.Bundle(FOLDER)
        self.assertEqual([(s["kind"]) for s in found.sources.values()], ["hunt-outcome"])
        self.assertIn('disposition = "open"', (FOLDER / "sources" / "S1.toml").read_text(encoding="utf-8"))
        self.assertEqual(self.data["finding"][0]["standing"], "suspected")

    def test_nothing_above_read_only_goes_without_a_person_deciding(self):
        for sid, step in self.steps.items():
            if step["effect"] != "read-only":
                self.assertNotEqual(step["gate"], "none", sid)
                self.assertNotEqual(step["effect"], "destructive", sid)
        self.assertEqual(sorted(s for s, step in self.steps.items() if step["effect"] != "read-only"),
                         sorted([f"isolate-host@{HOST}", f"lift-isolation@{HOST}", f"return-to-service@{HOST}"]))

    def test_the_plan_is_mostly_locate(self):
        reading = [s for s in self.made["steps"] if s["effect"] == "read-only"]
        self.assertGreater(len(reading) / len(self.made["steps"]), 0.6)
        self.assertGreaterEqual(len([s for s in self.steps if s.startswith("hunt@")]), 4)

    def test_the_incident_lead_may_close_the_notification_as_no_data_involved(self):
        decision = next(d for d in self.made["decisions"] if d["id"] == "decision:notification")
        self.assertEqual(decision["decider"], "legal")
        option = next(o for o in decision["options"] if o["answer"] == "no data involved")
        self.assertEqual(option["by"], "incident-lead")
        self.assertEqual(option["unblocks"], next(o for o in decision["options"] if o["answer"] == "proceed")["unblocks"])
        self.assertIn("hand-over@incident", option["unblocks"])
        self.assertIn("without legal", option["means"])
        # the others are as they were
        self.assertEqual([o["answer"] for o in decision["options"]],
                         ["proceed", "no data involved", "do not proceed"])

    def test_the_ledger_takes_that_answer_for_the_notification_and_for_nothing_else(self):
        from attackclear import ledger
        decisions = {d["id"]: d for d in self.made["decisions"]}
        line = lambda node, **more: {"node": node, "state": "answered", "by": "a.chief", "at": "2026-03-03T12:00:00Z",
                                     "evidence": "the hunt found no transfer", **more}
        good = line("decision:notification", answer="no data involved")
        self.assertEqual(ledger._line_problems(good, self.steps, decisions), [])
        other = line("decision:cleared:device:ws-0377", answer="no data involved")
        self.assertTrue(ledger._line_problems(other, self.steps, decisions))
        self.assertTrue(ledger._Walk._proceeds("decision:notification", good))
        self.assertFalse(ledger._Walk._proceeds("decision:cleared:device:ws-0377", other))
        # it is the same as proceed for what waits behind the notification: the hand-over is ready after it
        ready = ledger.ready(self.made, {"plan_sha256": self.made["sha256"], "nodes": {}})
        self.assertNotIn("hand-over@incident", ready)

    def test_no_research_is_asked_for(self):
        self.assertEqual(self.made["research"], [])
        self.assertFalse([s for s in self.steps if s.startswith(("research-procedure", "approve-procedure"))])

    def test_nothing_is_removed_reset_rebuilt_or_rotated(self):
        self.assertFalse([s for s in self.steps if s.startswith(("remove-", "reset-", "rebuild-", "rotate-", "restore-"))])

    def test_the_host_is_not_known_to_the_hunt_by_its_system_so_the_record_says_it_is_the_responders_word(self):
        device = self.data["device"][0]
        self.assertEqual((device["basis"], device["by"]), ("asserted", "responder-one"))
        self.assertEqual(device["os_version"], "11.2")


if __name__ == "__main__":
    unittest.main()
