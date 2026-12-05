"""Two things the shipped content showed the engine and the linter still let through. Each is held twice, with the test
content."""

import json
import unittest

from attackclear import lint, record
from test_plan import ancestors, steps
from test_safety import BY, Built, answers, device, finding, incident

REBUILD, RESET = "rebuild-host@device:ws1", "reset-credential@user:m.ortiz"


def disputed(kind="process"):
    """WS1 is to be rebuilt, and the record contradicts itself about something that lives on it."""
    living = {"process": {"id": "x1", "name": "bad.exe", "device": "d1", **BY},
              "file": {"id": "x1", "path": "C:\\bad.exe", "device": "d1", **BY}}[kind]
    return incident(device=[device("d1", "WS1")], **{kind: [living]},
                    finding=[finding("f1", "compromised", ["d1"], technique="T1003.001"),
                             finding("f2", "malicious", ["x1"]), finding("f3", "malicious", ["x1"], "refuted")],
                    technique=[{"id": "T1003.001", "standing": "observed", "platform": "Windows", "on": ["d1"], **BY}],
                    answers=answers(active_harm="yes"))


class AContradictionAboutWhatLivesOnAHost(Built):
    def decision(self, found):
        return next(f"decision:{c['id']}" for c in found["contradictions"])

    def test_it_is_decided_before_the_host_is_rebuilt(self):
        for kind in ("process", "file"):
            with self.subTest(kind):
                found = self.of(disputed(kind))
                self.assertIn(REBUILD, steps(found))
                self.assertIn(self.decision(found), ancestors(found, REBUILD))

    def test_cutting_the_host_off_does_not_wait_for_it(self):
        found = self.of(disputed())
        self.assertNotIn(self.decision(found), ancestors(found, "isolate-host@device:ws1"))

    def test_the_linter(self):
        data = disputed()
        found = self.of(data)
        node = self.decision(found)
        found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (node, REBUILD)]
        for step in found["steps"]:
            step["after"] = sorted({e["from"] for e in found["edges"] if e["to"] == step["id"]})
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I21 ") and REBUILD in p], lines)


class AnAccountComesBackOnlyAfterItsReset(Built):
    """A lift of an account's disabling with no reset of it would hand it back to whoever holds its credential."""

    def library_with_enable(self, tmp):
        import planning
        select = planning.SELECT + planning._default("credential-exposed", "user", "enable-account")
        actions = {**planning.ACTIONS, "enable-account": planning._change(
            "Enable", "restore", "identity", "user", ["lift"], approver="identity-admin")}
        return planning.library(tmp, actions=actions, select=select)

    def setUp(self):
        import tempfile
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.lib = self.library_with_enable(self.folder.name)

    def data(self, **more):
        return incident(device=[device("d1", "WS1")], user=[{"id": "u1", "name": "m.ortiz", **BY}],
                        finding=[finding("f1", "compromised", ["d1"]), finding("f3", "logged-on", ["u1", "d1"]),
                                 finding("f4", "credential-exposed", ["u1"])],
                        answers=answers(active_harm="yes", **more))

    def test_it_waits_for_the_reset(self):
        found = self.of(self.data(), library=self.lib)
        self.assertIn(RESET, ancestors(found, "enable-account@user:m.ortiz"))

    def test_with_no_reset_planned_there_is_no_step_that_brings_it_back(self):
        found = self.of(self.data(identity_plane_compromised="yes"), library=self.lib)
        self.assertNotIn(RESET, steps(found))
        self.assertNotIn("enable-account@user:m.ortiz", steps(found))
        self.assertIn("enable-account@user:m.ortiz", {u["step"] for u in found["unmet"]})

    def test_the_linter(self):
        data = self.data()
        found = self.of(data, library=self.lib)
        found = json.loads(json.dumps(found))
        found["steps"] = [s for s in found["steps"] if s["id"] != RESET]
        found["edges"] = [e for e in found["edges"] if RESET not in (e["from"], e["to"])]
        lines = lint.problems(found, record.Record(data), self.lib)
        self.assertTrue([p for p in lines if p.startswith("I27 ") and "reset" in p], lines)


if __name__ == "__main__":
    unittest.main()
