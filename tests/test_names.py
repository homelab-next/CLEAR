"""One name rule for the planner, the linter and the approvals; and a folder the linter disbelieves never refuses the
plan (review clear-research-3: N10a, N12, N13, N15)."""

import unittest
from unittest import mock

import test_plan_research
from attackclear import approval, lint_research, plan, principal

ASSERT = {"n": 3, "do": "Turn the guard off for the host.", "command": "extask guard off", "shell": "posix",
          "effect": "changes", "reversible": "no", "basis": "asserted"}


class Base(test_plan_research.Base):
    def guard(self, by):
        def change(found):
            found["step"].append(dict(ASSERT, by=by))
        self.put(change)

    def three(self, asserter="j.doe", **more):
        self.approve("k.owner", **more)
        self.approve("a.chief", "incident-lead", **more)
        self.approve(asserter, "system-owner", asserted=["step-3"], **more)


class OneRule(Base):
    def test_the_answers_asserter_with_a_prefix_and_bare_rows(self):
        self.guard("person:j.doe")
        self.three("j.doe")
        found = self.build()
        self.assertEqual(self.entry(found)["state"], "approved", self.entry(found).get("why"))
        self.assertEqual(self.lint(found), [])

    def test_the_rows_asserter_with_a_prefix_and_a_bare_answer(self):
        self.guard("j.doe")
        self.three("person:j.doe")
        found = self.build()
        self.assertEqual(self.entry(found)["state"], "approved", self.entry(found).get("why"))
        self.assertEqual(self.lint(found), [])

    def test_the_name_is_one_function(self):
        self.assertEqual(approval.person("Person:J.Doe"), approval.person("j.doe"))
        self.assertIs(lint_research._name, approval.person)

    def test_a_linter_that_disbelieves_the_folder_never_costs_the_plan(self):
        self.guard("j.doe")
        self.three("j.doe")
        with mock.patch.object(lint_research, "_approved_by", lambda *a, **k: (None, set(), [])):
            found = self.build()
        entry = self.entry(found)
        self.assertEqual(entry["state"], "needed")
        self.assertTrue(any("I34" in why for why in entry["why"]), entry["why"])
        contained = [s for s in found["steps"] if s["phase"] == "contain"]
        self.assertTrue(contained)


class Kinds(unittest.TestCase):
    def test_the_kind_is_read_whatever_its_case_and_spacing(self):
        for text in ("Model:x", "MODEL:x", "model :x", " model: x"):
            self.assertEqual(principal.kind_of(text), "model", text)
        self.assertEqual(principal.name_of("Model:x"), "x")

    def test_a_prefix_that_is_no_kind_is_no_name(self):
        self.assertEqual(principal.kind_of("robot:x"), "invalid")
        self.assertFalse(principal.sound("robot:x"))
        self.assertEqual(principal.kind_of("a: b"), "invalid")
        self.assertIsNone(principal.kind_of("j.doe"))


class OnlyAPersonApproves(Base):
    def test_personas_approve_nothing_in_a_real_incident(self):
        self.put()
        for by, role in (("persona:sim-a", "system-owner"), ("persona:sim-b", "incident-lead")):
            with self.assertRaises(Exception) as caught:
                self.approve(by, role)
            self.assertIn("simulated", str(caught.exception))

    def test_a_model_in_any_spelling_approves_nothing(self):
        self.put()
        with self.assertRaises(Exception) as caught:
            self.approve("Model:x")
        self.assertIn("model", str(caught.exception))


class OnePersonOneSpelling(Base):
    def test_look_alike_spellings_fold_to_one_identity(self):
        self.assertEqual(approval.person("j.dοe"), approval.person("j.doe"))
        self.assertEqual(approval.person("j.dоe"), approval.person("J_Doe"))

    def test_a_mixed_script_name_is_refused(self):
        self.put()
        with self.assertRaises(Exception) as caught:
            self.approve("j.dοe")
        self.assertIn("script", str(caught.exception))

    def test_an_asserter_and_a_look_alike_routine_approver_are_one_person(self):
        self.guard("j.doe")
        self.approve("j.doe", "system-owner", asserted=["step-3"])
        # a look-alike written straight into the file, as a hand edit would
        from attackclear import tomlout
        path = self.incident / "research" / "approvals.toml"
        rows = approval.read(self.incident / "research")
        rows.append(dict(rows[0], by="j.dοe", asserted=[]))
        rows.append(dict(rows[0], by="a.chief", role="incident-lead", asserted=[]))
        path.write_text(tomlout.dumps({"approval": rows}))
        self.assertNotEqual(self.entry(self.build())["state"], "approved")


if __name__ == "__main__":
    unittest.main()
