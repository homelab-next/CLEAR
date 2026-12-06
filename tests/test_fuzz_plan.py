"""Plans of records made by chance, and an ordering check that shares nothing with the planner or the linter: it reads the
plan's steps, decisions, groups and edges, and the classes of the actions, and nothing else. CLEAR_FUZZ_PLAN says how many
records (5000 for a release)."""

import ast
import os
import unittest
from pathlib import Path

import randomrecords
from attackclear import plan, record
from attackclear.library import Library
from attackclear.model import PlanConflict, PlanRejected

COUNT = int(os.environ.get("CLEAR_FUZZ_PLAN", "150"))
FREE = {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
        "locate", "lockout-check"}
RESET = {"credential-reset", "second-reset"}


class Order:
    """One plan, read as a graph."""

    def __init__(self, found, classes):
        self.steps = {s["id"]: s for s in found["steps"]}
        self.classes = {sid: set(classes[s["action"]]) for sid, s in self.steps.items()}
        self.nodes = {*self.steps, *(d["id"] for d in found["decisions"]),
                      *(f"group:{g['id']}" for g in found["groups"]), *(f"group:{g['id']}:done" for g in found["groups"])}
        self.groups = found["groups"]
        self.up, self.down = {}, {}
        for e in found["edges"]:
            self.up.setdefault(e["to"], set()).add(e["from"])
            self.down.setdefault(e["from"], set()).add(e["to"])
        self.edges = found["edges"]
        self._above = {}

    def above(self, node):
        if node not in self._above:
            seen, todo = set(), [node]
            while todo:
                for before in self.up.get(todo.pop(), ()):
                    if before not in seen:
                        seen.add(before)
                        todo.append(before)
            self._above[node] = seen
        return self._above[node]

    def acyclic(self):
        left = {n: len(self.up.get(n, ())) for n in self.nodes}
        todo = [n for n, k in left.items() if k == 0]
        done = 0
        while todo:
            node = todo.pop()
            done += 1
            for after in self.down.get(node, ()):
                left[after] -= 1
                if left[after] == 0:
                    todo.append(after)
        return done == len(self.nodes)

    def of(self, name):
        return [sid for sid, c in self.classes.items() if name in c and not self.steps[sid]["done"]]

    def problems(self):
        out = []
        out += [f"edge {e['from']} -> {e['to']}: a node that is not in the plan" for e in self.edges
                if e["from"] not in self.nodes or e["to"] not in self.nodes]
        if not self.acyclic():
            return out + ["the plan has a cycle"]
        # what destroys what is on a device is preceded by what keeps it
        for sid in self.of("rebuild"):
            target = self.steps[sid]["target"]
            out += [f"{keep} does not precede {sid}" for name in ("preserve-volatile", "preserve-durable")
                    for keep in self.of(name) if self.steps[keep]["target"] == target and keep not in self.above(sid)]
        # no credential is reset while anything is still being contained, held out or not
        for sid in [s for name in RESET for s in self.of(name)]:
            out += [f"{c} does not precede {sid}" for c in self.of("contain") if c not in self.above(sid)]
        # nothing is restored before a person chooses the point, unless the plan itself says what the point must be
        # earlier than (the first sign that is known)
        for sid in self.of("restore"):
            if self.steps[sid].get("restore_before") is None \
                    and not any(n.startswith("decision:restore-point") for n in self.above(sid)):
                out.append(f"{sid} is restored with no decision of the restore point before it")
        # what contains, keeps or looks waits for no research and no approval of a procedure
        for sid, found in self.classes.items():
            if found & FREE:
                bad = [a for a in self.above(sid) if a in self.classes and self.classes[a] & {"research", "procedure-approval"}]
                out += [f"{sid} waits for {a}" for a in bad]
        # whoever approves is a person
        for sid, step in self.steps.items():
            if step["effect"] != "read-only" and not step["done"] and step["gate"] == "none":
                out.append(f"{sid} changes something and nobody approves it")
            if (step["effect"] == "destructive" or step["reversible"] != "yes") and not step["done"] \
                    and step["gate"] != "two-person":
                out.append(f"{sid} cannot wholly be undone and fewer than two people approve it")
        # a group is approved before it starts, and ends after all its members
        for group in self.groups:
            for member in group["members"]:
                if f"group:{group['id']}" not in self.above(member):
                    out.append(f"{member} does not wait for the approval of the group {group['id']}")
                if member not in self.above(f"group:{group['id']}:done"):
                    out.append(f"{member} is not before the end of the group {group['id']}")
        # a device returns to service only after it is verified and after what is removed from it
        for sid in self.of("return"):
            target = self.steps[sid]["target"]
            out += [f"{v} does not precede {sid}" for v in self.of("verify")
                    if self.steps[v]["target"] == target and v not in self.above(sid)]
        # the hand-over closes everything that contains
        for sid in self.of("handover"):
            out += [f"{c} does not precede {sid}" for c in self.of("contain") if c not in self.above(sid)]
        return out


class Fuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        cls.classes = {name: a.classes for name, a in cls.library.actions.items()}

    def test_the_order_of_random_plans(self):
        wrong, planned, steps = [], 0, 0
        for seed in range(COUNT):
            data = randomrecords.valid(seed, self.library)
            if data is None:
                continue
            if seed % 3 == 0:
                # a declared, high-severity incident: the order must hold all the same
                data["declared"] = {"by": "person:p", "at": "2026-03-03T10:00:00Z", "category": "ransomware"}
                data["risk"] = {"functional_impact": "high", "data_impact": "high", "asset_criticality": "critical",
                                "recoverability": "not-recoverable"}
            confirmation = {"record_sha256": record.sha256(data), "by": "p"} if seed % 2 else None
            try:
                found = plan.build(record.Record(data), self.library, confirmed=confirmation)
            except (PlanRejected, PlanConflict) as error:
                wrong.append((seed, "no plan", str(error).splitlines()[:2]))
                continue
            planned += 1
            steps += len(found["steps"])
            wrong += [(seed, line) for line in Order(found, self.classes).problems()]
        self.assertEqual(wrong[:8], [], f"{len(wrong)} faults in {planned} plans")
        self.assertGreater(planned, COUNT // 2)
        self.assertGreater(steps, planned)

    def test_the_check_shares_no_code_with_the_planner_or_the_linter(self):
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
        imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertFalse(imported & {"lint", "order", "lint_research", "graph", "select"}, imported)

    def test_the_check_finds_what_it_is_for(self):
        data = randomrecords.valid(3, self.library)
        found = None
        for seed in range(60):
            data = randomrecords.valid(seed, self.library)
            if data is None:
                continue
            try:
                found = plan.build(record.Record(data), self.library)
            except (PlanRejected, PlanConflict):
                continue
            order = Order(found, self.classes)
            if order.of("contain") and [s for name in RESET for s in order.of(name)]:
                break
        else:
            self.skipTest("no random plan with containment and a reset")
        order = Order(found, self.classes)
        self.assertEqual(order.problems(), [])
        reset = [s for name in RESET for s in order.of(name)][0]
        cut = dict(found, edges=[e for e in found["edges"] if e["to"] != reset])
        self.assertTrue(Order(cut, self.classes).problems())
        cyclic = dict(found, edges=[*found["edges"], {"from": found["steps"][0]["id"], "to": found["steps"][0]["id"]}])
        self.assertEqual(Order(cyclic, self.classes).problems(), ["the plan has a cycle"])


if __name__ == "__main__":
    unittest.main()
