"""The two actions that put a changed setting back, in a plan and against the linter, on a copy of the shipped data
whose uses are set here: one order rule at a time is then what puts the steps in order."""

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from attackclear import lint, plan, record
from attackclear.library import DATA, Library
from test_content import BY, answers, device, finding, incident
from test_plan import ancestors, steps

DEVICE, RESOURCE = "device:ws-0142", "resource:res-1"


def use(action, target, platform):
    return (f'\n[[uses]]\naction = "{action}"\ntarget = "{target}"\nplatform = "{platform}"\n'
            'why = "An invented use for a test."\nbasis = "writer"\n')


class PutBack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        data = Path(tmp.name) / "data"
        shutil.copytree(DATA, data)
        for number, action, target, platform in (("T1505.003", "restore-setting", "device", "Windows"),
                                                 ("T1078.004", "restore-resource-setting", "resource", "IaaS")):
            with open(data / "responses" / f"{number}.toml", "a", encoding="utf-8") as file:
                file.write(use(action, target, platform))
        # two short responses, so that one order rule at a time is what puts the steps in order
        for number, used in (("T1112", ("restore-setting", "return-to-service")),
                             ("T1547.001", ("rebuild-host", "restore-setting", "verify-host"))):
            path = data / "responses" / f"{number}.toml"
            head = path.read_text(encoding="utf-8").split("[[uses]]")[0]
            path.write_text(head + "".join(use(action, "device", "Windows") for action in used), encoding="utf-8")
        cls.library = Library(data)

    def planned(self, data):
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])
        made = record.Record(data)
        found = plan.build(made, self.library)
        self.assertEqual(lint.problems(found, made, self.library), [])
        return found, made

    def on_a_device(self):
        return incident(
            device=[device("d1", "WS-0142")],
            persistence=[{"id": "p1", "kind": "web-shell", "name": "planted page", "on": "d1", **BY}],
            technique=[{"id": "T1505.003", "platform": "Windows", "standing": "observed", "on": ["d1", "p1"], "at": ["S1:L1"]}],
            finding=[finding("f1", "compromised", ["d1"], technique="T1505.003"),
                     finding("f2", "persistence-present", ["p1"], technique="T1505.003")],
            answers=answers(active_harm="yes"))

    def on_a_resource(self):
        return incident(
            resource=[{"id": "r1", "uid": "res-1", **BY}],
            persistence=[{"id": "p1", "kind": "cloud-role", "name": "planted role", "on": "r1", **BY}],
            technique=[{"id": "T1078.004", "platform": "IaaS", "standing": "observed", "on": ["r1"], "at": ["S1:L1"]}],
            finding=[finding("f1", "compromised", ["r1"], technique="T1078.004"),
                     finding("f2", "persistence-present", ["p1"])],
            answers=answers(active_harm="yes"))

    def changed(self, number):
        return incident(
            device=[device("d1", "WS-0142")],
            technique=[{"id": number, "platform": "Windows", "standing": "observed", "on": ["d1"], "at": ["S1:L1"]}],
            finding=[finding("f1", "config-changed", ["d1"], technique=number)], answers=answers(active_harm="no"))

    def held(self, data, setting, then):
        found, made = self.planned(data)
        self.assertIn(setting, steps(found))
        removals = [sid for sid in steps(found) if sid.startswith("remove-")]
        self.assertTrue(removals, sorted(steps(found)))
        for sid in removals:
            self.assertIn(sid, ancestors(found, setting))
        for sid in then:
            self.assertIn(setting, ancestors(found, sid), sid)
        for other in (removals[0], then[0]):
            lines = lint.problems(swapped(found, setting, other), made, self.library)
            self.assertTrue([line for line in lines if line.startswith("I56 ") and other in line], (other, lines))

    def test_the_actions_apply_where_the_verifications_do_and_are_bound(self):
        bound = self.library.binding("synthetic-stack")["action"]
        for setting, verification in (("restore-setting", "verify-host"),
                                      ("restore-resource-setting", "verify-resource")):
            self.assertIn(setting, bound)
            self.assertEqual(self.library.actions[setting].platforms, self.library.actions[verification].platforms)

    def test_before_the_return_where_nothing_is_verified(self):
        found, _ = self.planned(self.changed("T1112"))
        self.assertNotIn(f"verify-host@{DEVICE}", steps(found))
        self.assertIn(f"restore-setting@{DEVICE}", ancestors(found, f"return-to-service@{DEVICE}"))

    def test_after_the_rebuild(self):
        found, _ = self.planned(self.changed("T1547.001"))
        self.assertIn(f"rebuild-host@{DEVICE}", ancestors(found, f"restore-setting@{DEVICE}"))
        self.assertIn(f"restore-setting@{DEVICE}", ancestors(found, f"verify-host@{DEVICE}"))

    def test_on_a_device(self):
        self.held(self.on_a_device(), f"restore-setting@{DEVICE}",
                  [f"verify-host@{DEVICE}", f"return-to-service@{DEVICE}"])

    def test_on_a_resource(self):
        self.held(self.on_a_resource(), f"restore-resource-setting@{RESOURCE}",
                  [f"verify-resource@{RESOURCE}", f"lift-restriction@{RESOURCE}"])


def swapped(found, one, two):
    """The plan with two of its steps in each other's place in the graph."""
    made = copy.deepcopy(found)
    names = {one: two, two: one}
    for edge in made["edges"]:
        edge["from"], edge["to"] = names.get(edge["from"], edge["from"]), names.get(edge["to"], edge["to"])
    waves = {step["id"]: step["wave"] for step in made["steps"]}
    for step in made["steps"]:
        step["wave"] = waves[names.get(step["id"], step["id"])]
        step["after"] = sorted({edge["from"] for edge in made["edges"] if edge["to"] == step["id"]})
    return made


if __name__ == "__main__":
    unittest.main()
