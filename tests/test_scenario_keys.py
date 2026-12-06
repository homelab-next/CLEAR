"""The expectations a scenario may state beyond the first ones, each shown to fail when the plan does not meet it."""

import unittest
from pathlib import Path

from attackclear import plan, procedure, record, scenarios
from attackclear.library import DATA, Library

PHISHED = DATA / "scenarios" / "phished-workstation"
WS = "device:ws-0142"


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        data, bundle, _ = scenarios.read(PHISHED)
        cls.data = data
        cls.made = plan.build(record.Record(data), cls.library, "synthetic-stack", bundle=bundle,
                              store=procedure.Store(incident=PHISHED))

    def lines(self, **expect):
        return scenarios._expectations(self.made, self.data, expect, self.library)

    def test_unordered_names_what_must_not_wait(self):
        self.assertEqual(self.lines(unordered=[[f"rebuild-host@{WS}", f"capture-volatile@{WS}"]]), [])
        found = self.lines(unordered=[[f"capture-volatile@{WS}", f"rebuild-host@{WS}"]])
        self.assertEqual(len(found), 1)
        self.assertIn("must not", found[0])
        self.assertIn("is not in the plan", self.lines(unordered=[["nothing@here", f"rebuild-host@{WS}"]])[0])

    def test_partial(self):
        self.assertEqual(self.lines(partial=["containment"]), [])
        self.assertEqual(self.lines(partial=["nowhere"]), ["partial: the group nowhere is not partial"])

    def test_return_to_hunt(self):
        self.assertEqual(self.lines(return_to_hunt=False), [])
        self.assertTrue(self.lines(return_to_hunt=True))

    def test_no_research(self):
        self.assertEqual(self.lines(no_research=False), [])
        self.assertTrue(self.lines(no_research=True))

    def test_behind_decision_says_a_person_decides_before_anything_changes(self):
        self.assertEqual(self.lines(behind_decision=True), [])
        import copy
        found = copy.deepcopy(self.made)
        found["steps"] = [dict(s, gate="none") if s["id"] == f"isolate-host@{WS}" else s for s in found["steps"]]
        self.assertEqual(scenarios._expectations(found, self.data, {"behind_decision": True}, self.library),
                         [f"behind_decision: isolate-host@{WS} changes something and needs no approval"])
        loose = copy.deepcopy(self.made)
        loose["decisions"] = []
        loose["edges"] = [e for e in loose["edges"] if not e["from"].startswith("decision:")]
        found = scenarios._expectations(loose, self.data, {"behind_decision": True}, self.library)
        self.assertTrue(found and all("no decision stands before it" in line for line in found), found)

    def test_mostly_read_only(self):
        self.assertEqual(self.lines(mostly_read_only=True), [])
        import copy
        found = copy.deepcopy(self.made)
        found["steps"] = [dict(s, effect="changes") for s in found["steps"]]
        self.assertTrue(scenarios._expectations(found, self.data, {"mostly_read_only": True}, self.library))

    def test_keyed(self):
        self.assertEqual(self.lines(keyed=["remove-scheduled-task/exampleos-server/12.4"]), [])
        self.assertEqual(self.lines(keyed=["remove-scheduled-task/other/1"]),
                         ["keyed: remove-scheduled-task/other/1 is not the key of the research"])

    def test_a_variant_is_planned_with_its_finding_and_held_to_what_it_expects(self):
        # one more finding a person asserts: the reset of the example's second account is planned the same way
        row = {"name": "x", "add_finding": {"id": "f99", "kind": "compromised", "about": ["u1"], "standing": "probable",
                                            "by": "responder-one"}, "expect": {"include": [f"isolate-host@{WS}"]}}
        self.assertEqual(scenarios._variant(row, self.data, scenarios.read(PHISHED)[1], self.library,
                                            "synthetic-stack", PHISHED), [])
        row["expect"] = {"include": ["nothing@here"]}
        found = scenarios._variant(row, self.data, scenarios.read(PHISHED)[1], self.library, "synthetic-stack", PHISHED)
        self.assertEqual(found, ["variant x: include: nothing@here is not there"])
        row["add_finding"] = {"id": "f99", "kind": "compromised", "about": ["nobody"], "standing": "probable", "by": "x"}
        self.assertIn("the record is not good", scenarios._variant(row, self.data, scenarios.read(PHISHED)[1],
                                                                  self.library, "synthetic-stack", PHISHED)[0])

    def test_an_unknown_key_is_refused(self):
        self.assertTrue(self.lines(nonsense=1))


if __name__ == "__main__":
    unittest.main()
