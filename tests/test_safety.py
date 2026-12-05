"""Defects an independent review found. Each is held here twice: what the planner builds, and what the linter, written
on its own, refuses."""

import unittest

import test_lint
import test_plan
from attackclear import derive, lint, plan, record
from test_lint import CAP, CLEAN, D, ISO, LIFT, REBUILD, REMOVE, RESET, RETURN
from test_plan import ancestors, steps

WS = "device:ws1"
ISOLATE = f"isolate-host@{WS}"
BY = {"basis": "asserted", "by": "a"}


def device(eid, name, **more):
    return {"id": eid, **({"hostname": name} if name else {}), **BY, **more}


def finding(fid, kind, about, standing="confirmed", **more):
    return {"id": fid, "kind": kind, "about": about, "standing": standing, **BY, **more}


def answers(**given):
    return {k: v for question, value in given.items() for k, v in ((question, value), (f"{question}_by", "a"))}


def incident(**tables):
    return {"schema": "clear-record/1", "id": "INC-0100", "author": "a", **tables}


def process_only(**more):
    """A malicious process that ran on WS1; nothing says the device itself is compromised."""
    return incident(device=[device("d1", "WS1")], process=[{"id": "pr1", "name": "bad.exe", "device": "d1", **BY}],
                    finding=[finding("f1", "malicious", ["pr1"]), finding("f2", "executed", ["pr1", "d1"])],
                    answers=answers(active_harm="yes"), **more)


class Built(test_plan.Base):
    def of(self, data, library=None, **more):
        library = library or self.library
        self.assertEqual(record.problems(data, library.skeletons, library.actions), [])
        made = record.Record(data)
        try:
            found = plan.build(made, library, **more)
        except plan.PlanRejected as error:
            self.fail(f"no plan is served: {error}")
        self.assertEqual(lint.problems(found, made, library), [])
        return found


class ALivingThingCompromisesItsDevice(Built):
    def test_the_host_of_a_malicious_process_is_contained(self):
        found = self.of(process_only())
        self.assertIn(ISOLATE, steps(found))

    def test_a_reset_waits_for_that_host(self):
        data = process_only(user=[{"id": "u1", "name": "m.ortiz", **BY}])
        data["finding"] += [finding("f3", "logged-on", ["u1", "d1"]), finding("f4", "credential-exposed", ["u1"])]
        found = self.of(data)
        self.assertIn(ISOLATE, ancestors(found, "reset-credential@user:m.ortiz"))


class ALivingThingCompromisesItsDeviceLint(test_lint.Base):
    def ran(self, kind="executed"):
        self.entity("process", id="pr9", name="bad.exe", device="d9")
        self.entity("device", id="d9", hostname="APP-09")
        self.finding("f9", kind, ["pr9", "d9"] if kind == "executed" else ["pr9"], "probable")
        return self.problems()

    def test_i19_its_host_is_contained(self):
        for kind in ("executed", "malicious"):
            self.setUp()
            found = self.ran(kind)
            self.assertTrue([p for p in found if p.startswith("I19 ") and "app-09" in p], found)

    def test_i05_a_reset_waits_for_it(self):
        next(f for f in self.data["finding"] if f["id"] == "f1")["standing"] = "suspected"
        self.entity("process", id="pr1", name="bad.exe", device="d1")
        self.finding("f9", "executed", ["pr1", "d1"], "probable")
        self.cut(ISO)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I05 ") and D in p], found)


if __name__ == "__main__":
    unittest.main()
