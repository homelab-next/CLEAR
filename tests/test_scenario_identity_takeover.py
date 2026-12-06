"""The scenario `identity-takeover`: an identity-provider account taken over, with a factor, a consent and a mail rule."""

import unittest

from attackclear import plan, procedure, record, render, scenarios
from attackclear.library import DATA, Library

FOLDER = DATA / "scenarios" / "identity-takeover"
ENABLE = "enable-account@user:n.okafor"
REMOVALS = ("remove-factor@persistence:mfa-device/authenticator-b2@n.okafor",
            "remove-app-consent@persistence:app-consent/mailsyncpro@n.okafor",
            "remove-mail-rule@persistence:mail-rule/forwardarchive@n.okafor")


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

    def test_no_machine_is_in_it(self):
        self.assertNotIn("device", self.data)
        self.assertFalse([s for s in self.steps if "@device:" in s])

    def test_sessions_are_revoked_in_containment_and_with_the_reset(self):
        group = next(g for g in self.made["groups"] if g["id"] == "containment")
        self.assertIn("revoke-sessions@user:n.okafor", group["members"])
        self.assertIn("revoke-sessions", self.library.actions["reset-credential"].classes)

    def test_each_thing_the_attacker_added_is_removed_before_the_account_is_enabled(self):
        for sid in REMOVALS:
            self.assertTrue(scenarios.reaches(self.made, sid, ENABLE), sid)
            self.assertEqual(self.steps[sid]["gate"], "two-person")
        self.assertTrue(scenarios.reaches(self.made, "reset-credential@user:n.okafor", ENABLE))

    def test_the_key_of_every_procedure_names_the_identity_provider_or_the_mail_service(self):
        keys = {r["key"] for r in self.made["research"]}
        self.assertEqual(keys, {"remove-app-consent/exampleid/5.2", "remove-factor/exampleid/5.2",
                                "remove-mail-rule/examplemail/8.0", "reset-credential/exampleid/5.2"})
        self.assertFalse([k for k in keys if "unknown" in k or "os" in k.split("/")[1:2]], keys)

    def test_a_mail_rule_is_keyed_and_checked_on_the_mail_product_not_the_identity_provider(self):
        found = procedure.facts(record.Record(self.data), "persistence:mail-rule/forwardarchive@n.okafor")
        self.assertEqual((found["product"], found["version"], found["of"]), ("ExampleMail", "8.0", None))
        self.assertIn("ExampleID", found["also"])
        self.assertEqual(procedure.key("remove-mail-rule", found), "remove-mail-rule/examplemail/8.0")
        self.assertEqual(procedure.target_names([found]), ["ExampleMail/8.0"])
        # the account's own steps stay with the identity provider
        own = procedure.facts(record.Record(self.data), "user:n.okafor")
        self.assertEqual((own["product"], own["version"]), ("ExampleID", "5.2"))
        # the linter reads the same key by itself
        from attackclear import lint
        found_plan = scenarios.mutate(self.made, {"op": "alter-request", "key": "remove-mail-rule/examplemail/8.0"})
        self.assertTrue([p for p in lint.problems(found_plan, record.Record(self.data), self.library,
                                                 where={"incident": FOLDER}) if p.startswith("I39")])

    def test_what_is_kept_before_it_is_removed(self):
        for sid in REMOVALS:
            kept = sid.replace("remove-factor", "preserve-artefact").replace("remove-app-consent", "preserve-artefact") \
                .replace("remove-mail-rule", "preserve-artefact")
            self.assertTrue(scenarios.reaches(self.made, kept, sid), sid)

    def test_the_responder_reads_who_waits_for_what(self):
        text = render.markdown(self.made)
        self.assertIn("remove-factor/exampleid/5.2", text)
        self.assertIn("approve the group `resets`", text)

    def test_the_responses_it_needs_are_written(self):
        for number in ("T1556.006", "T1114.003", "T1528"):
            self.assertEqual(self.library.technique(number).rejected, [])
        self.assertTrue(self.library.technique("T1114.003").written_for("Office Suite"))
        self.assertTrue(self.library.technique("T1528").written_for("Identity Provider"))


if __name__ == "__main__":
    unittest.main()
