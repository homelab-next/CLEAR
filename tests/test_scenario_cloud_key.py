"""The scenario `leaked-cloud-key`: a cloud key read from a file and used from outside."""

import unittest

from attackclear import plan, procedure, record, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "leaked-cloud-key"
KEY = "remove-account/examplecloud-account/unknown"
LEAKED = "revoke-cloud-key@persistence:key-or-token/exkey-7f3a91@ex-acct-4410"
ADDED = "revoke-cloud-key@persistence:key-or-token/exkey-c41d02@ex-acct-4410"
MADE = "remove-account@persistence:account/svc-sync-2@ex-acct-4410"
SNAPSHOT = "snapshot-resource@resource:ex-acct-4410"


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

    def test_the_revocations_and_what_cuts_the_account_off_are_one_group(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        for sid in (LEAKED, ADDED, "disable-account@user:ci-bot", "restrict-resource@resource:ex-acct-4410"):
            self.assertIn(sid, group["members"])
        self.assertEqual(self.steps[LEAKED]["gate"], "two-person")
        self.assertFalse(group.get("held_out"), "a revocation of a key that is certainly the attacker's is not doubted")

    def test_the_resource_is_snapshotted_before_anything_is_removed(self):
        for sid, step in self.steps.items():
            if step["effect"] != "read-only" and sid.startswith(("remove-", "rebuild-")):
                self.assertTrue(scenarios.reaches(self.made, SNAPSHOT, sid), sid)

    def test_containment_waits_for_the_snapshot_for_nothing(self):
        self.assertFalse(scenarios.reaches(self.made, SNAPSHOT, LEAKED))

    def test_the_key_of_the_procedure_is_the_provider_and_the_service(self):
        keys = {r["key"] for r in self.made["research"]}
        self.assertIn(KEY, keys)
        self.assertFalse([k for k in keys if "linux" in k], keys)
        self.assertEqual(self.steps[MADE]["effect"], "changes")
        self.assertIsNone(self.steps[MADE]["procedure"])

    def test_the_account_the_attacker_made_is_removed_and_never_enabled_again(self):
        self.assertNotIn("enable-account@persistence:account/svc-sync-2@ex-acct-4410", self.steps)
        self.assertFalse([s for s in self.steps if s.startswith("enable-account") and "svc-sync-2" in s])

    def test_the_build_server_is_not_rebuilt_for_a_file_that_was_read(self):
        self.assertNotIn("rebuild-host@device:build-04", self.steps)

    def test_the_responses_it_needs_are_written(self):
        for number in ("T1552.001", "T1078.004", "T1098.001"):
            technique = self.library.technique(number)
            self.assertEqual(technique.rejected, [])
            self.assertTrue(technique.written_for("IaaS"), number)


if __name__ == "__main__":
    unittest.main()
