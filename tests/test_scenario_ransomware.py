"""The scenario `ransomware-in-progress`: files being encrypted now, one address known by nothing but itself."""

import unittest

from attackclear import plan, procedure, record, render, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "ransomware-in-progress"
UNNAMED = "isolate-host@device:192.0.2.77"
CERTAIN = ["isolate-host@device:fs-11", "isolate-host@device:ws-0310", "isolate-host@device:bk-03",
           "disable-account@user:adm.vega", "revoke-sessions@user:adm.vega"]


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

    def test_every_host_but_the_unnamed_one_says_its_system_and_version(self):
        for row in self.data["device"]:
            if row.get("hostname"):
                self.assertTrue(row.get("os_type") and row.get("os_name") and row.get("os_version"), row["id"])
            else:
                self.assertEqual(row["ip"], ["192.0.2.77"])

    def test_harm_is_active(self):
        self.assertEqual(self.data["answers"]["active_harm"], "yes")

    def test_what_is_certain_goes_at_once_and_the_unnamed_address_is_held_out(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        self.assertTrue(group["partial"])
        self.assertEqual(sorted(group["members"]), sorted(CERTAIN))
        self.assertEqual([row["step"] for row in group["held_out"]], [UNNAMED])
        self.assertEqual(group["held_out"][0]["doubt"], "weak-identity")
        self.assertNotIn(UNNAMED, group["members"])
        self.assertEqual(self.steps[UNNAMED]["gate"], "approve")

    def test_no_isolation_waits_for_capture_or_research(self):
        for sid in CERTAIN[:3]:
            before = {e["from"] for e in self.made["edges"] if e["to"] == sid}
            self.assertFalse([b for b in before if b.startswith(("capture-", "preserve-", "research-", "approve-procedure",
                                                                 "decision:restore"))], (sid, before))

    def test_no_restore_before_the_restore_point_is_chosen_and_the_restore_waits_for_its_procedure(self):
        restore = "restore-data@dataset:finance"
        for before in ("decision:restore-point", "choose-restore-point@dataset:finance",
                       "approve-procedure@procedure:restore-data/exampleos-server/12.4",
                       "rebuild-host@device:fs-11"):
            self.assertTrue(scenarios.reaches(self.made, before, restore), before)
        self.assertEqual(self.steps[restore]["gate"], "two-person")
        self.assertIsNone(self.steps[restore]["procedure"])

    def test_the_backup_server_is_released_and_returned_after_scope_the_identity_plane_and_the_account_reset(self):
        for step in ("lift-isolation@device:bk-03", "return-to-service@device:bk-03"):
            for before in ("decision:scope-settled", "decision:identity-plane", "reset-credential@user:adm.vega",
                           "verify-credential-dead@user:adm.vega"):
                self.assertTrue(scenarios.reaches(self.made, before, step), (before, step))

    def test_deleted_recovery_copies_are_set_up_again_on_their_own_clean_host_not_restored(self):
        step = "reestablish-recovery@dataset:recovery-copies"
        self.assertIn(step, self.steps)
        self.assertNotIn("restore-data@dataset:recovery-copies", self.steps)
        self.assertNotIn("choose-restore-point@dataset:recovery-copies", self.steps)
        self.assertEqual((self.steps[step]["effect"], self.steps[step]["reversible"]), ("changes", "yes"))
        for before in ("verify-host@device:bk-03", "return-to-service@device:bk-03", "decision:scope-settled"):
            self.assertTrue(scenarios.reaches(self.made, before, step), before)
        self.assertFalse(scenarios.reaches(self.made, "rebuild-host@device:fs-11", step))
        self.assertTrue(scenarios.reaches(self.made, "rebuild-host@device:fs-11", "restore-data@dataset:finance"))

    def test_the_responder_is_told_in_the_plan(self):
        text = render.markdown(self.made)
        self.assertIn("Containment is partial: the attacker may notice.", text)
        self.assertIn("held out for a decision", text)
        self.assertIn("192.0.2.77", text)
        self.assertIn("rebuild-host/exampleos-server/12.4", text)

    def test_the_responses_it_needs_are_written(self):
        for number in ("T1486", "T1490", "T1021.002"):
            technique = self.library.technique(number)
            self.assertEqual(technique.rejected, [])
            self.assertEqual(technique.response.author, "claude-sonnet-5-5")


if __name__ == "__main__":
    unittest.main()
