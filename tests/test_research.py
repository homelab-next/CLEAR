"""Research in the graph (R24, design 7.9): what removes, resets, rebuilds or restores waits for research and an
approved procedure, and nothing that contains, keeps or looks ever does. Planned with the shipped content."""

import copy
import random
import shutil
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import scenarios
from attackclear import lint, plan, record, render
from attackclear.library import DATA, Library
from attackclear.model import ENTITY_KINDS

BY = {"basis": "asserted", "by": "responder-two"}
TASK = "persistence:scheduled-task/\\exampleupdater@fs-02"
REMOVE = f"remove-scheduled-task@{TASK}"
KEY = "remove-scheduled-task/exampleos-server/12.4"
LOOK, APPROVE = f"research-procedure@procedure:{KEY}", f"approve-procedure@procedure:{KEY}"
UNTOUCHED = {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
             "locate", "lockout-check"}


def incident(hosts, tasks=1, **more):
    """Hosts as {name: os version or None}, each with this many planted tasks."""
    devices, planted, findings = [], [], []
    for n, (name, version) in enumerate(sorted(hosts.items())):
        row = {"id": f"d{n}", "hostname": name, "os_type": "Windows", "os_name": "ExampleOS", **BY}
        if version:
            row["os_version"] = version
        devices.append(row)
        for m in range(tasks):
            planted.append({"id": f"p{n}x{m}", "kind": "scheduled-task", "name": f"job{n}x{m}", "on": f"d{n}", **BY})
            findings.append({"id": f"f{n}x{m}", "kind": "persistence-present", "about": [f"p{n}x{m}", f"d{n}"],
                             "standing": "confirmed", "time": "2026-03-01T10:00:00Z", **BY})
    return {"schema": "clear-record/1", "id": "INC-0100", "author": "responder-two", "device": devices,
            "persistence": planted, "finding": findings, **more}


def by_id(found):
    return {s["id"]: s for s in found["steps"]}


def edges(found):
    return {(e["from"], e["to"]) for e in found["edges"]}


def of(found, start):
    return sorted(s for s in by_id(found) if s.startswith(start))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def built(self, data=None, library=None, **more):
        data = data or example.record()
        library = library or self.library
        self.assertEqual(record.problems(data, library.skeletons, library.actions), [])
        found = plan.build(record.Record(data), library, **more)
        self.assertEqual(lint.problems(found, record.Record(data), library), [])
        return found

    def ancestors_classes(self, found, sid, library=None):
        steps = by_id(found)
        return {c for other, step in steps.items() if scenarios.reaches(found, other, sid)
                for c in (library or self.library).actions[step["action"]].classes}


class InTheGraph(Base):
    def test_a_removal_gets_exactly_research_and_an_approval(self):
        found = self.built(incident({"HOST-A": "11.2"}))
        removal = of(found, "remove-scheduled-task@")[0]
        key = "remove-scheduled-task/exampleos/11.2"
        self.assertEqual(of(found, "research-procedure@"), [f"research-procedure@procedure:{key}"])
        self.assertEqual(of(found, "approve-procedure@"), [f"approve-procedure@procedure:{key}"])
        self.assertEqual(of(found, "establish-product"), [])
        look, approve = of(found, "research-procedure@")[0], of(found, "approve-procedure@")[0]
        self.assertIn((look, approve), edges(found))
        self.assertIn((approve, removal), edges(found))
        self.assertEqual(by_id(found)[look]["after"], [])
        self.assertEqual(by_id(found)[look]["wave"], 0)
        self.assertEqual([e for e in edges(found) if e[0] == look], [(look, approve)])
        self.assertEqual([e for e in edges(found) if e[0] == approve], [(approve, removal)])
        self.assertEqual((by_id(found)[look]["gate"], by_id(found)[approve]["gate"]), ("none", "none"))
        # decided by whoever may approve the removal itself
        self.assertEqual(by_id(found)[approve]["approver"], by_id(found)[removal]["approver"])
        entry = next(r for r in found["research"] if r["key"] == key)
        self.assertEqual((entry["steps"], entry["state"], entry["missing"], entry["refused"]),
                         ([removal], "needed", [], []))
        self.assertRegex(entry["request"], r"\Arq-[0-9a-f]{12}\Z")
        self.assertEqual((found["as_of"], found["reference_sha256"]), (None, None))
        self.assertRegex(found["procedures_sha256"], r"\A[0-9a-f]{64}\Z")

    def test_ten_removals_with_one_key_share_one_pair_and_another_version_adds_one(self):
        found = self.built(incident({"HOST-A": "11.2", "HOST-B": "11.2"}, tasks=5))
        self.assertEqual(len(of(found, "remove-scheduled-task@")), 10)
        self.assertEqual(len(of(found, "research-procedure@procedure:remove-")), 1)
        self.assertEqual(len(of(found, "approve-procedure@procedure:remove-")), 1)
        found = self.built(incident({"HOST-A": "11.2", "HOST-B": "11.3"}, tasks=5))
        self.assertEqual(len(of(found, "research-procedure@procedure:remove-")), 2)

    def test_a_missing_version_is_asked_before_the_research_and_nothing_else_is(self):
        found = self.built(incident({"HOST-A": None}))
        look = of(found, "research-procedure@")[0]
        self.assertEqual(by_id(found)[look]["after"], ["establish-product@device:host-a"])
        self.assertEqual(found["research"][0]["missing"], ["version"])

    def test_containment_and_preservation_get_nothing(self):
        found = self.built(incident({"HOST-A": "11.2"}))
        targets = {entry["key"].partition("/")[0] for entry in found["research"]}
        self.assertEqual(targets, {"remove-scheduled-task"})
        self.assertTrue(of(found, "capture-volatile@"))

    def test_nothing_that_contains_keeps_or_looks_waits_for_research(self):
        for data in (example.record(), incident({"HOST-A": None, "HOST-B": "11.3"}, tasks=2)):
            found = self.built(data)
            self.assertTrue(found["research"])
            for sid, step in by_id(found).items():
                if set(self.library.actions[step["action"]].classes) & UNTOUCHED:
                    self.assertFalse({"research", "procedure-approval"} & self.ancestors_classes(found, sid), sid)
            self.assertFalse({"research", "procedure-approval"}
                             & self.ancestors_classes(found, "decision:scope-settled"))
            for sid in of(found, "research-procedure@"):
                self.assertTrue(set(by_id(found)[sid]["after"]) <= set(of(found, "establish-product")), sid)

    def test_the_example(self):
        found = self.built()
        keys = [r["key"] for r in found["research"]]
        self.assertIn(KEY, keys)
        self.assertIn("reset-credential/unknown/unknown", keys)
        self.assertIn(APPROVE, by_id(found))
        self.assertTrue(scenarios.reaches(found, APPROVE, REMOVE))
        self.assertEqual(by_id(found)[LOOK]["wave"], 0)

    def test_the_directory_rotation_is_researched_too(self):
        data = example.record()
        data["answers"].update(identity_plane_compromised="yes", identity_plane_compromised_by="responder-one")
        data["user"].append({"id": "u9", "name": "root.admin", "type": "admin", **BY})
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["u9"], "standing": "confirmed",
                                "time": "2026-03-03T10:00:00Z", **BY})
        found = self.built(data)
        rotation = "rotate-directory-secrets@incident"
        self.assertIn(rotation, by_id(found))
        self.assertTrue(scenarios.reaches(
            found, "approve-procedure@procedure:rotate-directory-secrets/unknown/unknown", rotation))
        self.assertIn("establish-product-of-incident@incident", by_id(found))

    def test_a_runbook_of_the_binding_stands_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            shutil.copytree(DATA, data_dir)
            (data_dir / "bindings" / "lab.toml").write_text(
                '[action.remove-scheduled-task]\nhow = "As written."\napprover = "team"\nautomated = false\n'
                'runbook = "Task clean-up"\nrunbook_owner = "platform"\n')
            library = Library(data_dir)
            found = self.built(incident({"HOST-A": "11.2"}), library, binding_name="lab")
            self.assertEqual(found["research"], [])
            self.assertEqual(of(found, "research-procedure@") + of(found, "approve-procedure@"), [])
            removal = by_id(found)[of(found, "remove-scheduled-task@")[0]]
            self.assertEqual(removal["procedure"], {"runbook": {"title": "Task clean-up", "owner": "platform"}})
            # the linter reads the binding itself
            made = record.Record(incident({"HOST-A": "11.2"}))
            removal["procedure"] = {"runbook": {"title": "Another", "owner": "platform"}}
            self.assertTrue([p for p in lint.problems(found, made, library) if p.startswith("I32 ")])

    def test_content_below_a_minimum_holds_nothing_in_front_of_research(self):
        found = self.built(min_status="reviewed")
        for sid in of(found, "research-procedure@") + of(found, "establish-product"):
            self.assertFalse([n for n in by_id(found)[sid]["after"] if n.startswith("decision:held:")], sid)

    def test_a_product_that_would_leak_refuses_the_request_and_not_the_plan(self):
        data = incident({"HOST-A": "HOST-A"})
        found = self.built(data)
        entry = found["research"][0]
        self.assertEqual((entry["request"], entry["request_sha256"]), (None, None))
        self.assertIn("HOST-A", entry["refused"][0])
        self.assertTrue(of(found, "isolate-host@") and of(found, "capture-volatile@"))
        removal = of(found, "remove-scheduled-task@")[0]
        self.assertTrue(scenarios.reaches(found, of(found, "approve-procedure@")[0], removal))

    def test_the_same_plan_for_a_shuffled_record(self):
        data = incident({"HOST-A": None, "HOST-B": "11.3", "HOST-C": "11.3"}, tasks=2)
        wanted = plan.dumps(self.built(data))
        for seed in range(20):
            shuffled = copy.deepcopy(data)
            rng = random.Random(seed)
            for value in shuffled.values():
                if isinstance(value, list):
                    rng.shuffle(value)
            self.assertEqual(plan.dumps(plan.build(record.Record(shuffled), self.library)), wanted, seed)


class WhoHere(Base):
    def test_whoever_approves_the_step_here_approves_its_procedure(self):
        binding = self.library.binding("synthetic-stack")["action"]
        found = plan.build(record.Record(example.record()), self.library, "synthetic-stack")
        approve = by_id(found)["approve-procedure@procedure:reset-credential/unknown/unknown"]
        self.assertEqual(approve["how"]["approver"], binding["reset-credential"]["approver"])
        self.assertEqual(approve["how"]["how"], binding["approve-procedure"]["how"])


class Linted(Base):
    def setUp(self):
        self.made = record.Record(example.record())
        self.plan = plan.build(self.made, self.library)

    def refused(self, found, invariant):
        lines = lint.problems(found, self.made, self.library)
        self.assertTrue([p for p in lines if p.startswith(invariant + " ")], (invariant, lines[:6]))

    def test_the_approval_edge_into_a_removal_dropped(self):
        self.assertIn(APPROVE, by_id(self.plan))
        self.refused(scenarios.mutate(self.plan, {"op": "drop-edge", "from": APPROVE, "to": REMOVE}), "I32")

    def test_research_or_approval_removed(self):
        for sid in (LOOK, APPROVE):
            self.assertIn(sid, by_id(self.plan))
            self.refused(scenarios.mutate(self.plan, {"op": "drop-step", "step": sid}), "I32")

    def test_an_approval_said_done_that_nothing_approved(self):
        found = copy.deepcopy(self.plan)
        next(s for s in found["steps"] if s["id"] == APPROVE)["done"] = {"by": "someone"}
        self.refused(found, "I32")

    def test_research_given_a_predecessor_and_research_before_containment(self):
        for edge in ((f"test-responder-access@incident", LOOK), (APPROVE, "isolate-host@device:fs-02"),
                     (LOOK, "capture-volatile@device:fs-02"), (APPROVE, "decision:scope-settled")):
            found = copy.deepcopy(self.plan)
            found["edges"].append({"from": edge[0], "to": edge[1], "kind": "rule", "rule": "R24", "why": "x"})
            scenarios._after(found)
            self.refused(found, "I33")

    def test_a_request_altered_or_naming_the_incident(self):
        self.assertTrue(self.plan.get("research"))
        for change in ({"request_sha256": "0" * 64}, {"key": "remove-scheduled-task/other/1"},
                       {"steps": []}):
            found = copy.deepcopy(self.plan)
            entry = next(r for r in found["research"] if r["key"] == KEY)
            entry.update(change)
            self.refused(found, "I39")
        found = copy.deepcopy(self.plan)
        found["research"] = []
        self.refused(found, "I39")


class Shown(Base):
    def test_to_research(self):
        text = render.markdown(self.built(incident({"HOST-A": None})))
        part = text.partition("## To research")[2].partition("\n## ")[0]
        for words in ("remove-scheduled-task/exampleos/unknown", "remove-scheduled-task@", "version", "rq-"):
            self.assertIn(words, part)


if __name__ == "__main__":
    unittest.main()
