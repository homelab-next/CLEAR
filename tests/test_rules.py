import tempfile
import tomllib
import unittest

import example
from attackclear import checks, record, rules
from attackclear.library import Library
from attackclear.model import QUESTIONS, ModuleRejected, PlanConflict
from support import make_data
import planning
from planning import ACTIONS, ORDER, QUESTIONS_FILE, ROLES_FILE, SELECT, rule, toml_rules


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def data(self, order=ORDER, select=SELECT, roles=ROLES_FILE, questions=QUESTIONS_FILE, **more):
        files = {"order": order, "select": select, "roles": roles, "questions": questions, **more}
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        return make_data(folder, actions=ACTIONS, rules={k: v for k, v in files.items() if v is not None})

    def problems(self, **files):
        data = self.data(**files)
        library = Library(data)
        self.assertEqual(library.rejected_actions, {})
        return checks.rules_problems(data, library._raw_actions)

    def refused(self, text, *rows, **files):
        found = self.problems(order=toml_rules(rows), **files) if rows else self.problems(**files)
        self.assertTrue(any(text in p for p in found), (text, found))


BEFORE = dict(id="R08", kind="before", first="contain", then="credential-reset", relate="logged-on")
TOGETHER = dict(id="R07", kind="together", then="contain", group="containment", window="one window",
                fallback=["identity", "network", "machines"], warning="The attacker may notice.",
                partial_when=["answer:active_harm=yes"],
                doubtful=["then:contradicted", "then:weak-identity", "then:irreversible"])
GATE = dict(id="R12", kind="gate", first="scope-settled", then="remove", decider="incident-lead",
            question="Is scope settled?")


class Order(Base):
    def test_the_test_rules_are_clean(self):
        self.assertEqual(self.problems(), [])

    def test_each_required_key_by_kind(self):
        for base, keys in ((BEFORE, ("id", "kind", "first", "then", "relate", "why", "risk")),
                           (TOGETHER, ("id", "kind", "then", "group", "window", "why", "risk")),
                           (GATE, ("id", "kind", "first", "then", "decider", "question", "why", "risk"))):
            for key in keys:
                row = rule(**base)
                del row[key]
                with self.subTest(kind=base["kind"], key=key):
                    self.refused(f"missing {key}", row)

    def test_a_key_of_another_kind_is_unknown(self):
        self.refused("unknown key 'window'", rule(**BEFORE, window="x"))
        self.refused("unknown key 'relate'", rule(**GATE, relate="same"))
        self.refused("unknown key 'first'", rule(**TOGETHER, first="contain"))

    def test_each_vocabulary(self):
        for base, key, value in ((BEFORE, "kind", "after"), (BEFORE, "first", "containment"), (BEFORE, "first", "any"),
                                 (BEFORE, "then", "reset"), (BEFORE, "relate", "near"), (TOGETHER, "then", "any"),
                                 (GATE, "decider", "boss"), (GATE, "first", "Scope Settled"), (BEFORE, "id", "R8")):
            with self.subTest(key=key, value=value):
                self.refused(key, rule(**{**base, key: value}))

    def test_a_duplicate_rule_id(self):
        self.refused("R08 is used twice", rule(**BEFORE), rule(**BEFORE))

    def test_ensure(self):
        self.assertEqual(self.problems(order=toml_rules([rule(**BEFORE, ensure="isolate-host")])), [])
        self.refused("unknown action 'fly-away'", rule(**BEFORE, ensure="fly-away"))
        self.refused("is not of class contain", rule(**BEFORE, ensure="capture-volatile"))

    def test_where_and_when_grammar(self):
        for where in ("first:clean", "then:compromised-ish", "first:protected", "target:compromised"):
            with self.subTest(where=where):
                self.refused("where", rule(**BEFORE, where=[where]))
        self.refused("where", rule(**GATE, where=["first:compromised"]))
        for when in ("answer:active_harm", "answer:mood=yes", "answer:data_left=unknown", "answer:data_left=maybe",
                     "strategy:fast", "standing:observed"):
            with self.subTest(when=when):
                self.refused("when", rule(**BEFORE, when=[when]))

    def test_informed_by(self):
        self.assertEqual(self.problems(order=toml_rules([rule(**GATE, informed_by=["T1003.001", "check-network"])])), [])
        self.refused("not a live technique ID", rule(**GATE, informed_by=["T9999"]))
        self.refused("unknown action", rule(**GATE, informed_by=["ask-around"]))
        self.refused("must be read-only", rule(**GATE, informed_by=["isolate-host"]))

    def test_a_product_name_is_refused(self):
        self.refused("denied term", rule(**{**BEFORE, "why": "Splunk says so."}))

    def test_a_file_that_is_no_rules_file(self):
        self.refused("not a rules file", extra="# x\n")


class OwnerChanges(Base):
    """docs/decisions.md changes R04, R07 and R12."""

    def test_r04_unsure_means_active(self):
        self.refused("active_harm must be cautious 'yes'",
                     questions=QUESTIONS_FILE.replace('[question.active_harm]\nask = "active_harm?"\ncautious = "yes"',
                                                      '[question.active_harm]\nask = "active_harm?"\ncautious = "no"'))

    def test_r04_isolation_never_waits_unless_harm_is_known_not_active(self):
        waits = dict(id="R04", kind="before", first="preserve-volatile", then="contain", relate="same")
        self.assertEqual(self.problems(order=toml_rules([rule(**waits, when=["answer:active_harm=no"])])), [])
        for change in ({}, {"when": ["answer:active_harm!=yes", "answer:data_left=no"]}, {"first": "locate"},
                       {"then": "any"}, {"then": "attacker-visible"}):
            with self.subTest(change=change):
                self.refused("only when answer:active_harm=no", rule(**{**waits, **change}))

    def test_r04_no_gate_makes_containment_wait_on_a_hunt(self):
        held = rule(**{**GATE, "id": "R05", "first": "look-first", "then": "contain"}, informed_by=["T1003.001"])
        self.refused("only when answer:active_harm=no", held)
        self.refused("scope is never settled before containment", rule(**{**GATE, "then": "contain"}))

    def test_r07_the_containment_group_says_the_order(self):
        self.assertEqual(self.problems(order=toml_rules([rule(**TOGETHER)])), [])
        for change in ({"fallback": ["network", "identity", "machines"]}, {"fallback": ["identity", "machines"]}):
            with self.subTest(change=change):
                self.refused("identity, network, machines", rule(**{**TOGETHER, **change}))
        self.refused("attacker may notice", rule(**{**TOGETHER, "warning": "Be quick."}))
        for key in ("fallback", "warning"):
            row = rule(**TOGETHER)
            del row[key]
            self.refused(key, row)
        self.refused("group must be 'containment'", rule(**{**TOGETHER, "group": "other"}))

    def test_r07_partial_containment_is_said_on_the_containment_rule_only(self):
        for key in ("partial_when", "doubtful"):
            row = rule(**TOGETHER)
            del row[key]
            self.refused(key, row)
        self.refused("partial_when", rule(**{**TOGETHER, "partial_when": ["answer:data_left=yes"]}))
        self.refused("doubtful", rule(**{**TOGETHER, "doubtful": ["then:suspected"]}))
        self.refused("doubtful", rule(**{**TOGETHER, "doubtful": []}))
        self.refused("doubtful", rule(**BEFORE, doubtful=["then:contradicted"]))
        self.refused("partial_when", rule(**{**TOGETHER, "then": "credential-reset", "group": "resets"}))

    def test_r12_only_the_incident_lead_settles_scope(self):
        self.assertEqual(self.problems(order=toml_rules([rule(**GATE, one_step_when_small=True)])), [])
        self.refused("incident-lead", rule(**{**GATE, "decider": "system-owner"}))
        self.refused("one_step_when_small is for scope-settled",
                     rule(**{**GATE, "first": "identity-plane"}, one_step_when_small=True))


class Pinned(unittest.TestCase):
    """What the shipped content must say, whoever writes it."""

    def test_a_cloud_key_is_revoked_in_the_identity_tier(self):
        text = planning.action("Revoke", "contain", "cloud", "resource", ["contain"], "changes", "yes", "cloud-admin")
        data = tomllib.loads(text)
        platforms = {"windows", "linux"}
        self.assertTrue(any("must have domain identity" in p
                            for p in checks.action_problems("revoke-cloud-key", data, platforms)))
        self.assertEqual(checks.action_problems("revoke-cloud-key", {**data, "domain": "identity"}, platforms), [])


class OtherFiles(Base):
    def test_every_question_has_a_cautious_value(self):
        for question in QUESTIONS:
            cut = QUESTIONS_FILE.replace(f"[question.{question}]", f"[question.x_{question}]")
            with self.subTest(question=question):
                self.refused(f"no entry for {question}", questions=cut)
        self.refused("missing question backups_clean cautious", questions=QUESTIONS_FILE.replace('cautious = "no"\n', "", 1))
        self.refused("no entry for", questions=None)
        self.refused("cautious must be one of", questions=QUESTIONS_FILE.replace('"no"', '"unknown"', 1))

    def test_select(self):
        self.refused("unknown action", select='[[always]]\naction = "fly-away"\n')
        self.refused("target must be incident", select='[[always]]\naction = "isolate-host"\n')
        row = '[[default]]\nfinding = "compromised"\ntarget = "device"\naction = "isolate-host"\n'
        self.assertEqual(self.problems(select=row), [])
        self.refused("finding must be one of", select=row.replace('"compromised"', '"odd"'))
        self.refused("target must be one of", select=row.replace('"device"', '"host"'))
        self.refused("applies to device", select=row.replace('"device"', '"user"'))
        self.refused("is not a condition", select=row + 'when = ["sometimes"]\n')

    def test_a_default_of_several_findings_and_of_any_persistence(self):
        row = ('[[default]]\nfinding = ["compromised", "malicious"]\ntarget = "device"\naction = "isolate-host"\n')
        self.assertEqual(self.problems(select=row), [])
        self.refused("finding must be one of", select=row.replace('"malicious"', '"odd"'))
        self.refused("finding", select=row.replace('["compromised", "malicious"]', "[]"))
        found = rules.load(self.data(order=toml_rules([rule(**TOGETHER)]), select=row))
        self.assertEqual([d["finding"] for d in found.defaults], ["compromised", "malicious"])
        # an eradication says what kind of persistence it removes
        any_kind = '[[default]]\nfinding = "compromised"\ntarget = "persistence"\naction = "remove-scheduled-task"\n'
        self.refused("which kind of persistence", select=any_kind)

    def test_always_may_name_answers_only(self):
        row = '[[always]]\naction = "confirm-record"\nwhen = ["answer:data_left=yes"]\n'
        self.assertEqual(self.problems(select=row), [])
        self.refused("may only ask for an answer", select=row.replace("answer:data_left=yes", "standing:observed"))

    def test_roles(self):
        self.refused("not a role", roles='[role.boss]\ntitle = "x"\ndecides = "y"\n')
        self.refused("missing role legal title", roles='[role.legal]\ndecides = "y"\n')

    def test_check_reports_them(self):
        data = self.data(order=toml_rules([rule(**BEFORE, ensure="fly-away")]))
        self.assertTrue(any(p.startswith("rules/order.toml") and "fly-away" in p for p in checks.check(data)))


class Load(Base):
    def test_load(self):
        found = rules.load(self.data(order=toml_rules([rule(**TOGETHER), rule(**GATE)])))
        self.assertEqual([r["id"] for r in found.order], ["R07", "R12"])
        self.assertEqual(found.questions["active_harm"]["cautious"], "yes")
        self.assertEqual(found.order[0]["cautious"]["backups_clean"], "no")
        self.assertIn("incident-lead", found.roles)
        self.assertEqual([a["action"] for a in found.always if "when" not in a],
                         ["hand-over", "open-responder-channel", "test-responder-access"])
        self.assertTrue(found.defaults)

    def test_faulty_or_missing_rules_are_refused(self):
        for files in ({"order": None}, {"questions": None}, {"select": None}, {"roles": None},
                      {"order": toml_rules([rule(**BEFORE, ensure="fly-away")])}, {"order": "= ="},
                      {"order": "# no rule\n"}):
            with self.subTest(files=files):
                with self.assertRaises(ModuleRejected):
                    rules.load(self.data(**files))


class Holds(unittest.TestCase):
    def made(self, strategy="contain-first", **answers):
        data = example.record()
        data["strategy"] = strategy
        data["answers"] = {k: v for key, value in answers.items() for k, v in ((key, value), (f"{key}_by", "a"))}
        return record.Record(data)

    def holds(self, when, **answers):
        row = {"id": "R01", "when": when, "cautious": {q: "yes" for q in QUESTIONS} | {"backups_clean": "no"}}
        return rules.holds(row, self.made(**answers))

    def test_yes_and_no(self):
        self.assertEqual(self.holds(["answer:data_left=yes"], data_left="yes"), (True, ["data_left"]))
        self.assertEqual(self.holds(["answer:data_left=yes"], data_left="no"), (False, ["data_left"]))

    def test_unknown_takes_the_cautious_branch_and_is_listed(self):
        self.assertEqual(self.holds(["answer:data_left!=no"]), (True, ["data_left"]))
        self.assertEqual(self.holds(["answer:data_left=no"]), (False, ["data_left"]))
        self.assertEqual(self.holds(["answer:backups_clean!=yes"]), (True, ["backups_clean"]))

    def test_not_equal(self):
        self.assertEqual(self.holds(["answer:data_left!=yes"], data_left="yes")[0], False)
        self.assertEqual(self.holds(["answer:data_left!=yes"], data_left="no")[0], True)

    def test_unsure_harm_is_active_whatever_the_file_says(self):
        row = {"id": "R04", "when": ["answer:active_harm=no"], "cautious": {"active_harm": "no"}}
        self.assertEqual(rules.holds(row, self.made()), (False, ["active_harm"]))

    def test_every_condition_must_hold_and_every_question_is_listed(self):
        self.assertEqual(self.holds(["answer:data_left=no", "answer:active_harm=yes"], data_left="yes"),
                         (False, ["active_harm", "data_left"]))
        self.assertEqual(self.holds([]), (True, []))

    def test_strategy(self):
        row = {"id": "R21", "when": ["strategy:scope-first"]}
        self.assertEqual(rules.holds(row, self.made()), (False, []))

    def test_what_cannot_be_told_is_an_error(self):
        for row in ({"id": "R01", "when": ["answer:data_left=yes"]}, {"id": "R01", "when": ["moon:full"]},
                    {"id": "R01", "when": ["answer:mood=yes"], "cautious": {}}):
            with self.subTest(row=row):
                with self.assertRaises(PlanConflict):
                    rules.holds(row, self.made())


if __name__ == "__main__":
    unittest.main()
