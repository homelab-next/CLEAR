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

    def test_behind_decision(self):
        self.assertTrue(self.lines(behind_decision=True), "the example has containment that waits for no decision")

    def test_keyed(self):
        self.assertEqual(self.lines(keyed=["remove-scheduled-task/exampleos-server/12.4"]), [])
        self.assertEqual(self.lines(keyed=["remove-scheduled-task/other/1"]),
                         ["keyed: remove-scheduled-task/other/1 is not the key of the research"])

    def test_an_unknown_key_is_refused(self):
        self.assertTrue(self.lines(nonsense=1))


if __name__ == "__main__":
    unittest.main()
