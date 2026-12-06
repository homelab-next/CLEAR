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
WHOLE = "restrict-resource@resource:ex-acct-4410"
DISABLED = "disable-cloud-identity@persistence:account/svc-sync-2@ex-acct-4410"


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

    def test_the_credential_scoped_containment_is_one_group_and_is_not_doubted(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        for sid in (LEAKED, ADDED, "disable-account@user:ci-bot", DISABLED):
            self.assertIn(sid, group["members"])
        self.assertEqual(self.steps[LEAKED]["gate"], "two-person")
        self.assertEqual([row["step"] for row in group["held_out"]], [WHOLE])

    def test_the_whole_account_is_not_restricted_on_one_approval(self):
        self.assertEqual(self.steps[WHOLE]["gate"], "two-person")
        self.assertTrue(scenarios.reaches(self.made, "decision:blast-radius", WHOLE))
        decision = next(d for d in self.made["decisions"] if d["id"] == "decision:blast-radius")
        self.assertEqual((decision["decider"], decision["about"]), ("cloud-admin", [f"resource:ex-acct-4410"]))
        self.assertIn("who loses access", decision["question"])
        # what is scoped to the credential does not wait for it
        for sid in (LEAKED, ADDED, DISABLED, "disable-account@user:ci-bot"):
            self.assertFalse(scenarios.reaches(self.made, "decision:blast-radius", sid), sid)

    def test_the_attackers_own_account_is_disabled_in_containment_and_removed_later(self):
        self.assertEqual(self.steps[DISABLED]["phase"], "contain")
        self.assertEqual((self.steps[DISABLED]["effect"], self.steps[DISABLED]["reversible"]), ("changes", "yes"))
        self.assertTrue(scenarios.reaches(self.made, "group:containment:done", MADE))
        self.assertTrue(scenarios.reaches(self.made, DISABLED, MADE))

    def test_the_buckets_access_logs_and_the_build_server_have_steps(self):
        self.assertIn("preserve-resource-logs@resource:ex-billing-archive", self.steps)
        self.assertIn("preserve-logs@device:build-04", self.steps)
        self.assertFalse([u for u in self.made["untouched"] if u["target"] in (
            "resource:ex-billing-archive", "device:build-04")])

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
