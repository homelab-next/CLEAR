import random
import tempfile
import unittest

import example
import planning
from attackclear import derive, record, rules, select
from attackclear.model import PlanConflict

TASK = r"persistence:scheduled-task/\exampleupdater@fs-02"
EXPECTED = sorted([
    "open-responder-channel@incident", "test-responder-access@incident", "hand-over@incident",
    "lift-isolation@device:ws-0142", "lift-isolation@device:fs-02",
    "hunt@technique:T1003", "hunt@technique:T1021.001", "hunt@technique:T1003.001", "hunt@technique:T1059.001",
    "hunt@technique:T1053.005",
    "isolate-host@device:ws-0142", "rebuild-host@device:ws-0142", "capture-volatile@device:ws-0142",
    "verify-clean-host@device:ws-0142", "verify-credential-dead@user:m.ortiz", "verify-credential-dead@user:adm.kline",
    "return-to-service@device:ws-0142", "monitor-entity@device:ws-0142",
    "isolate-host@device:fs-02", "capture-volatile@device:fs-02", "return-to-service@device:fs-02",
    "monitor-entity@device:fs-02", "verify-clean-host@device:fs-02",
    "disable-account@user:m.ortiz", "revoke-sessions@user:m.ortiz", "reset-credential@user:m.ortiz",
    "disable-account@user:adm.kline", "revoke-sessions@user:adm.kline", "reset-credential@user:adm.kline",
    f"preserve-artefact@{TASK}", f"remove-scheduled-task@{TASK}", f"verify-absent@{TASK}",
])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def library(self, **more):
        return planning.library(tempfile.mkdtemp(dir=self.tmp.name), **more)

    def unwritten(self):
        """What is not planned, beside the two of the example's techniques that the test library writes nothing for."""
        found = [(n["technique"], n["why"]) for n in self.not_planned]
        self.assertLessEqual({(n, "no response module") for n in ("T1021.001", "T1053.005")}, set(found))
        return [row for row in found if row[0] not in ("T1021.001", "T1053.005")]

    def select(self, change=None, **more):
        data = example.record()
        if change:
            change(data)
        library = self.library(**more)
        made = record.Record(data)
        steps, not_planned = select.steps(made, library, rules.load(library.data_dir), derive.implied(made, library))
        self.not_planned = not_planned
        self.assertEqual([s.id for s in steps], sorted(s.id for s in steps))
        return {s.id: s for s in steps}


def technique(data, number, on, **more):
    data["technique"].append({"id": number, "standing": "observed", "platform": "Windows", "on": on, **more})


def refute(data, *ids):
    for row in data["finding"]:
        if row["id"] in ids:
            row["standing"] = "refuted"


class Selecting(Base):
    def test_the_example(self):
        steps = self.select()
        self.assertEqual(sorted(steps), EXPECTED)
        self.assertEqual(self.unwritten(), [])
        step = steps["isolate-host@device:ws-0142"]
        self.assertEqual((step.action, step.target), ("isolate-host", "device:ws-0142"))

    def test_one_step_with_both_reasons(self):
        step = self.select()["isolate-host@device:ws-0142"]
        self.assertEqual(step.because, ["T1003.001", "T1059.001", "f1", "f2"])
        self.assertEqual(step.standing, "confirmed")

    def test_standing_is_the_strongest_reason(self):
        steps = self.select()
        self.assertEqual(steps["isolate-host@device:fs-02"].standing, "probable")
        self.assertEqual(steps["open-responder-channel@incident"].because, [])
        self.assertEqual(steps["open-responder-channel@incident"].standing, "suspected")

    def test_done_marks_its_step(self):
        steps = self.select()
        self.assertEqual(steps["reset-credential@user:m.ortiz"].done,
                         {"time": "10:20", "time_precision": "local time, zone not stated", "at": ["S1:L1", "S1:L2"]})
        self.assertIsNone(steps["reset-credential@user:adm.kline"].done)

    def test_a_refuted_finding_selects_nothing(self):
        steps = self.select(lambda d: refute(d, "f6"))
        self.assertFalse([s for s in steps if "fs-02" in s])

    def test_a_technique_whose_findings_are_all_refuted_selects_nothing(self):
        steps = self.select(lambda d: refute(d, "f2"))
        self.assertNotIn("rebuild-host@device:ws-0142", steps)
        self.assertNotIn("hunt@technique:T1003", steps)

    def test_suspected_only_selects_only_what_its_when_allows(self):
        def suspected(data):
            data["technique"][1]["standing"] = "suspected"
            data["finding"][1]["standing"] = "suspected"

        steps = self.select(suspected)
        self.assertNotIn("rebuild-host@device:ws-0142", steps)
        self.assertIn("hunt@technique:T1003", steps)

    def test_unsure_harm_counts_as_active_in_a_condition(self):
        responses = {**planning.RESPONSES, "T1059.001": planning.response(
            uses=[("check-network", "device", "answer:active_harm=yes"),
                  ("image-disk", "device", "answer:active_harm=no")])}
        steps = self.select(responses=responses)
        self.assertIn("check-network@device:ws-0142", steps)
        self.assertNotIn("image-disk@device:ws-0142", steps)

    def test_what_is_observed_is_hunted_elsewhere(self):
        # found here is not looked for everywhere: what a response says to locate, and the technique itself
        steps = self.select(lambda d: technique(d, "T1021.001", ["d2"]))
        self.assertIn("hunt@technique:T1021.001", steps)
        for number in ("T1003.001", "T1059.001"):
            self.assertIn(number, steps[f"hunt@technique:{number}"].because)

    def test_a_technique_with_no_response_is_hunted_all_the_same(self):
        steps = self.select(lambda d: technique(d, "T1486", ["d2"]))
        self.assertEqual(steps["hunt@technique:T1486"].because, ["T1486"])

    def test_a_technique_of_which_everything_is_refuted_is_not_hunted(self):
        steps = self.select(lambda d: refute(d, "f2"))
        self.assertNotIn("hunt@technique:T1003.001", steps)

    def test_a_response_with_no_use_on_the_platform_still_says_where_to_look(self):
        responses = {**planning.RESPONSES, "T1486": planning.response(locate=["T1078"])}
        steps = self.select(lambda d: technique(d, "T1486", ["d2"]), responses=responses)
        self.assertIn("hunt@technique:T1078", steps)
        self.assertEqual(self.unwritten(), [("T1486", "no written response for windows")])

    def test_an_always_action_may_wait_for_an_answer(self):
        self.assertNotIn("rotate-directory-secrets@incident", self.select())

        def yes(data):
            data["answers"].update(identity_plane_compromised="yes", identity_plane_compromised_by="a")

        self.assertIn("rotate-directory-secrets@incident", self.select(yes))

    def test_a_technique_with_no_response(self):
        steps = self.select(lambda d: technique(d, "T1486", ["d2"]))
        self.assertEqual(self.unwritten(), [("T1486", "no response module")])
        self.assertTrue(self.not_planned[0]["mitigations"][0]["id"].startswith("M"))
        self.assertIn("isolate-host@device:fs-02", steps)           # the finding defaults still apply

    def test_a_rejected_response_is_absent_and_named(self):
        responses = {**planning.RESPONSES, "T1486": "author = 1\n"}
        data = example.record()
        technique(data, "T1486", ["d2"])
        library = self.library(responses=responses)
        made = record.Record(data)
        _, not_planned = select.steps(made, library, rules.load(library.data_dir), [])
        self.not_planned = not_planned
        ((number, why),) = self.unwritten()
        self.assertEqual(number, "T1486")
        self.assertTrue(why.startswith("response rejected"))

    def test_a_parent_technique_asks_which_sub_technique(self):
        responses = {**planning.RESPONSES, "T1003": planning.response(triage=[("Memory was read.", "T1003.001")])}
        steps = self.select(lambda d: technique(d, "T1003", ["d1"]), responses=responses)
        self.assertEqual(steps["decide-sub-technique@incident"].because, ["T1003"])
        actions = {k: v for k, v in planning.ACTIONS.items() if k != "decide-sub-technique"}
        steps = self.select(lambda d: technique(d, "T1003", ["d1"]), responses=responses, actions=actions)
        self.assertNotIn("decide-sub-technique@incident", steps)
        self.assertEqual([n for n, _ in self.unwritten()], ["T1003"])

    def test_a_hunt_that_cannot_be_planned_is_not_dropped(self):
        actions = {k: v for k, v in planning.ACTIONS.items() if k != "hunt"}
        order = planning.toml_rules([planning.before("R01", "contain", "restore", "same")])
        with self.assertRaisesRegex(PlanConflict, "hunt"):
            self.select(actions=actions, order=order)

    def test_the_same_whatever_the_order_of_the_tables(self):
        def shown(steps):
            return [(s.id, s.because, s.standing, s.done) for s in steps.values()]

        first = shown(self.select())
        for seed in range(20):
            def shuffle(data, seed=seed):
                for value in data.values():
                    if isinstance(value, list):
                        random.Random(seed).shuffle(value)

            self.assertEqual(shown(self.select(shuffle)), first)


if __name__ == "__main__":
    unittest.main()
