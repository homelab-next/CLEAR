"""The executor's ledger, what may start next, and what a new plan changes (design 4). CLEAR only reads the ledger."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from attackclear import scenarios
from attackclear import ledger, plan, record
from attackclear.library import DATA, Library
from attackclear.model import PlanRejected

PHISHED = DATA / "scenarios" / "phished-workstation"
TASK = "persistence:scheduled-task/\\exampleupdater@fs-02"
REMOVE = f"remove-scheduled-task@{TASK}"
KEY = "remove-scheduled-task/exampleos-server/12.4"
LOOK, APPROVE = f"research-procedure@procedure:{KEY}", f"approve-procedure@procedure:{KEY}"
SCOPE = "decision:scope-settled"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        cls.data, cls.bundle, _ = scenarios.read(PHISHED)
        cls.confirmed = {"record_sha256": record.sha256(cls.data), "by": "responder-one"}
        cls.plan = cls.built(cls.data)

    @classmethod
    def built(cls, data, confirmed=True):
        confirmation = {"record_sha256": record.sha256(data), "by": "responder-one"} if confirmed else None
        return plan.build(record.Record(data), cls.library, confirmed=confirmation, bundle=cls.bundle)

    def state(self, lines=(), of=None):
        return {"plan_sha256": (of or self.plan)["sha256"], "nodes": {line["node"]: line for line in lines}}

    def line(self, node, state, **more):
        return {"node": node, "state": state, "by": "executor", "at": "2026-03-03T12:00:00Z", "evidence": "x", **more}

    def step(self, sid, of=None):
        return next(s for s in (of or self.plan)["steps"] if s["id"] == sid)

    def run_all(self, of=None, keep=lambda node: True):
        """Answer proceed and verify whatever is ready, until nothing more is: (the ledger's lines, in order)."""
        of = of or self.plan
        lines = []
        while True:
            ready = [n for n in ledger.ready(of, self.state(lines, of)) if keep(n)
                     and not n.startswith("approve-procedure@")]
            if not ready:
                return lines
            lines += [self.line(n, "answered", answer="proceed") if n.startswith("decision:")
                      else self.line(n, "verified") for n in ready]


class Ready(Base):
    def test_a_fresh_ledger_gives_what_waits_for_nothing(self):
        wave0 = {s["id"] for s in self.plan["steps"] if s["wave"] == 0 and not s["done"]}
        first = set(ledger.ready(self.plan, self.state()))
        self.assertLessEqual(wave0, first)
        self.assertIn(LOOK, first)
        self.assertIn("open-responder-channel@incident", first)
        self.assertFalse([n for n in first if self.plan["record_confirmed"] and n.startswith("isolate-host@")])

    def test_a_group_is_ready_together_or_not_at_all(self):
        members = set(self.plan["groups"][0]["members"])
        lines = []
        while not members & set(ledger.ready(self.plan, self.state(lines))):
            ready = [n for n in ledger.ready(self.plan, self.state(lines)) if not n.startswith("approve-")]
            self.assertTrue(ready)
            node = ready[0]
            lines.append(self.line(node, "answered", answer="proceed") if node.startswith("decision:")
                         else self.line(node, "verified"))
        self.assertLessEqual(members, set(ledger.ready(self.plan, self.state(lines))))

    def test_without_a_confirmed_record_nothing_that_changes_is_ready_whatever_the_ledger_says(self):
        found = self.built(self.data, confirmed=False)
        lines = [self.line(s["id"], "verified") for s in found["steps"] if s["id"] == "confirm-record@incident"]
        ready = set(ledger.ready(found, self.state(lines, found)))
        self.assertFalse([n for n in ready if not n.startswith("decision:") and self.step(n, found)["effect"] != "read-only"])
        lines = self.run_all(found)
        self.assertFalse([l for l in lines if not l["node"].startswith("decision:")
                          and self.step(l["node"], found)["effect"] != "read-only"])

    def test_a_removal_waits_for_the_plans_own_word_that_the_procedure_is_approved(self):
        lines = self.run_all()
        ran = {l["node"] for l in lines}
        self.assertIn(LOOK, ran)
        self.assertNotIn(REMOVE, ran)
        self.assertIn(APPROVE, ledger.ready(self.plan, self.state(lines)))
        # a ledger line says nothing for an approval
        forged = [*lines, self.line(APPROVE, "verified")]
        self.assertNotIn(REMOVE, ledger.ready(self.plan, self.state(forged)))

    def test_a_changing_step_counts_once_verified_and_not_when_only_done(self):
        lines = self.run_all(keep=lambda n: not n.startswith("isolate-host@"))
        isolations = [n for n in ledger.ready(self.plan, self.state(lines)) if n.startswith("isolate-host@")]
        self.assertTrue(isolations)
        waiting = [self.line(n, "done") for n in isolations]
        ready = ledger.ready(self.plan, self.state([*lines, *waiting]))
        self.assertFalse(set(isolations) & set(ready))
        self.assertNotIn("reset-credential@user:adm.kline", ready)

    def test_a_failure_stops_everything_and_says_so(self):
        for line in (self.line("test-responder-access@incident", "failed"),
                     self.line("test-responder-access@incident", "rolled-back"),
                     self.line("decision:c:listed:d1+f5", "answered", answer="plan again")):
            lines = [] if not line["node"].startswith("decision:") else self.run_all(
                keep=lambda n: n != line["node"])
            state = self.state([*lines, line])
            self.assertEqual(ledger.ready(self.plan, state), [], line)
            self.assertIn(line["node"], " ".join(ledger.halted(self.plan, state)))

    def test_a_refusal_blocks_what_waits_and_nothing_else(self):
        lines = self.run_all(keep=lambda n: n != SCOPE)
        state = self.state([*lines, self.line(SCOPE, "answered", answer="do not proceed")])
        self.assertEqual(ledger.halted(self.plan, state), [])
        self.assertNotIn(REMOVE, ledger.ready(self.plan, state))
        self.assertNotIn(SCOPE, ledger.ready(self.plan, state))

    def test_what_ran_before_what_it_waits_for_stops_everything(self):
        state = self.state([self.line("reset-credential@user:adm.kline", "verified")])
        self.assertIn("reset-credential@user:adm.kline", " ".join(ledger.halted(self.plan, state)))
        self.assertEqual(ledger.ready(self.plan, state), [])

    def test_another_plans_ledger_is_refused(self):
        with self.assertRaises(PlanRejected):
            ledger.ready(self.plan, {"plan_sha256": "0" * 64, "nodes": {}})


class Loaded(Base):
    def load(self, rows):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            path.write_text("".join((row if isinstance(row, str) else json.dumps(row)) + "\n" for row in rows))
            return ledger.load(path, self.plan)

    def header(self):
        return {"schema": "clear-ledger/1", "plan_sha256": self.plan["sha256"]}

    def test_the_latest_line_of_a_node_counts(self):
        node = "open-responder-channel@incident"
        state, problems = self.load([self.header(), self.line(node, "running"), self.line(node, "verified")])
        self.assertEqual(problems, [])
        self.assertEqual((state.get("plan_sha256"), state["nodes"][node]["state"]), (self.plan["sha256"], "verified"))

    def test_what_is_not_a_ledger_line_is_a_problem(self):
        node = "open-responder-channel@incident"
        for bad in (self.line("nothing@incident", "done"), self.line(node, "finished"), "not json", "[1]",
                    self.line(node, "answered", answer="proceed"), self.line(SCOPE, "verified"),
                    self.line(SCOPE, "answered", answer="maybe"), {"node": node, "state": "done"},
                    self.line(LOOK, "done", evidence="")):
            with self.subTest(str(bad)[:80]):
                self.assertTrue(self.load([self.header(), bad])[1])
        self.assertTrue(self.load([self.line(node, "done")])[1])


class Diff(Base):
    def test_a_third_host(self):
        data = copy.deepcopy(self.data)
        data["device"].append({"id": "d3", "hostname": "HR-07", "os_type": "Windows", "basis": "asserted", "by": "a"})
        data["persistence"].append({"id": "p9", "kind": "scheduled-task", "name": "\\ExampleUpdater", "on": "d3",
                                    "basis": "asserted", "by": "a"})
        data["finding"].append({"id": "f20", "kind": "persistence-present", "about": ["p9", "d3"],
                                "standing": "confirmed", "time": "2026-03-03T11:00:00Z", "basis": "asserted", "by": "a"})
        found = ledger.diff(self.plan, self.built(data))
        self.assertIn("isolate-host@device:hr-07", found["added"])
        self.assertEqual(found["removed"], [])
        self.assertIn("containment", found["changed_groups"])
        self.assertIn(SCOPE, found["reopened"])

    def test_an_approval_unblocks_and_removes_nothing(self):
        # made by hand until task 37 reads approvals
        approved = copy.deepcopy(self.plan)
        self.step(APPROVE, approved)["done"] = {"by": "an approver"}
        approved["sha256"] = plan.plan_sha256(approved)
        found = ledger.diff(self.plan, approved)
        self.assertIn(REMOVE, found["unblocked"])
        self.assertEqual((found["added"], found["removed"]), ([], []))
        back = ledger.diff(approved, self.plan)
        self.assertIn(APPROVE, back["reopened"])
        changed = copy.deepcopy(approved)
        next(r for r in changed["research"] if r["key"] == KEY)["request_sha256"] = "1" * 64
        self.assertIn(APPROVE, ledger.diff(approved, changed)["reopened"])


class Contract(unittest.TestCase):
    def test_an_agent_never_confirms_and_never_approves(self):
        text = (DATA.parent.parent / "docs" / "executor.md").read_text(encoding="utf-8")
        for words in ("clear-ledger/1", "never runs `record confirm`", "never writes `confirmations.toml`", "CASE",
                      ):
            self.assertIn(words, text)


if __name__ == "__main__":
    unittest.main()
