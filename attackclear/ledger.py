"""The executor's ledger, what may start next, and what a new plan changes (design 4). CLEAR reads a ledger and never
writes one.

A ledger is lines of JSON: the first names the plan, each other says what became of one node. A node counts only where
all before it counts: a step run before what it waits for stops everything. What a step's refusal, failure or absence
precedes is never offered. The confirmation of the record and the approval of a procedure are the plan's word alone: no
ledger line stands in for either.
"""

import json

from .graph import Graph
from .model import PlanRejected
from .sources import read_regular

SCHEMA = "clear-ledger/1"
STATES = ("approved", "running", "done", "verified", "failed", "skipped", "rolled-back", "answered")
ANSWERS = ("proceed", "plan again", "do not proceed", "stop", "no data involved")
# the incident lead's own way to close the notification decision, where nothing calls for a notification
NO_DATA = ("decision:notification", "no data involved")
# a step in one of these has been taken up: it is not offered again
TAKEN = ("running", "done", "verified", "failed", "skipped", "rolled-back", "answered")
# in one of these it was run, whatever came of it
RAN = ("running", "done", "verified", "failed", "rolled-back")
LINE = ("node", "state", "by", "at", "evidence", "answer")
CONFIRM = "confirm-record"
MAX_LEDGER = 8_000_000


def _approval(step):
    return step["target"].startswith("procedure:") and step["phase"] == "coordinate"


def _research(step):
    return step["target"].startswith("procedure:") and step["phase"] == "locate"


def _line_problems(row, steps, decisions, comms=None):
    if not isinstance(row, dict) or not all(isinstance(v, str) for v in row.values()) or set(row) - set(LINE):
        return ["is not a ledger line"]
    out = [f"has no {name}" for name in ("node", "state", "by", "at") if not row.get(name)]
    node, state = row.get("node"), row.get("state")
    if out:
        return out
    if state not in STATES:
        return [f"unknown state {state[:40]!r}"]
    if steps is None:
        return []
    if comms and node in comms:
        # a communications decision point: answered by the role that decides it, in the words the plan gives
        if state != "answered" or row.get("answer") not in comms[node]:
            return [f"{node}: a communications decision is answered: {', '.join(comms[node])}"]
        return []
    if node in decisions:
        if state != "answered" or row.get("answer") not in ANSWERS:
            return [f"{node}: a decision is answered: {', '.join(ANSWERS)}"]
        if row["answer"] == NO_DATA[1] and node != NO_DATA[0]:
            return [f"{node}: {NO_DATA[1]!r} answers only {NO_DATA[0]}"]
    elif node not in steps:
        return [f"unknown node {node[:200]!r}"]
    elif state == "answered":
        return [f"{node}: only a decision is answered"]
    elif _research(steps[node]) and state in ("done", "verified") and not row.get("evidence"):
        return [f"{node}: research is done when its evidence names the folder's request"]
    return []


def load(path, plan=None):
    """({"plan_sha256", "nodes": {node: its latest line}}, problems). plan: the plan whose nodes the lines name. A line
    with a problem counts for nothing; any problem means the ledger is not to be acted on."""
    try:
        text = read_regular(path, MAX_LEDGER).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the ledger is not text") from None
    steps = None if plan is None else {s["id"]: s for s in plan["steps"]}
    decisions = set() if plan is None else {d["id"] for d in plan["decisions"]}
    comms = {} if plan is None else {p["id"]: p["answers"] for p in plan.get("comms", [])}
    state, problems = {"plan_sha256": None, "nodes": {}, "lines": []}, []
    for number, line in enumerate((x for x in text.split("\n") if x.strip()), 1):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            problems.append(f"line {number}: is not JSON")
            continue
        if number == 1:
            if isinstance(row, dict) and row.get("schema") == SCHEMA and isinstance(row.get("plan_sha256"), str):
                state["plan_sha256"] = row["plan_sha256"]
            else:
                problems.append(f"line 1: must be {{\"schema\": \"{SCHEMA}\", \"plan_sha256\": ...}}")
            continue
        found = _line_problems(row, steps, decisions, comms)
        problems += [f"line {number}: {p}" for p in found]
        if not found:
            state["nodes"][row["node"]] = row
            state["lines"].append({**row, "line": number})
    if state["plan_sha256"] is None and not problems:
        problems.append("the ledger is empty: its first line names the plan")
    return state, problems


class _Walk:
    """The plan as a graph, with what of it counts as satisfied."""

    def __init__(self, plan, state):
        if state.get("plan_sha256") != plan["sha256"]:
            raise PlanRejected("the ledger is of another plan: start one for this plan")
        self.lines = state["nodes"]
        self.steps = {s["id"]: s for s in plan["steps"]}
        self.decisions = {d["id"] for d in plan["decisions"]}
        self.confirmed = plan["record_confirmed"] is True
        graph = Graph()
        for node in (*self.steps, *self.decisions, *(f"group:{g['id']}{end}" for g in plan["groups"]
                                                     for end in ("", ":done"))):
            graph.add(node)
        for edge in plan["edges"]:
            graph.edge(edge["from"], edge["to"], edge["kind"], edge["rule"], edge["why"])
        self.before = {node: graph.before(node) for node in graph.nodes()}
        self.satisfied, self.early = set(), []
        for node in graph.order():
            clear = all(other in self.satisfied for other in self.before[node])
            if node.startswith("group:"):
                if clear:
                    self.satisfied.add(node)
                continue
            line = self.lines.get(node, {})
            said = self._says(node, line)
            done = node in self.steps and bool(self.steps[node]["done"])
            if (line.get("state") in RAN or self._proceeds(node, line)) and not done \
                    and not (clear and self._may(node)):
                self.early.append(node)
            elif done or (said and clear and self._may(node)):
                self.satisfied.add(node)

    def _may(self, node):
        """Whether a ledger line can say anything of it at all."""
        step = self.steps.get(node)
        if step is None:
            return True
        if step["action"] == CONFIRM or _approval(step):
            return False
        return self.confirmed or step["effect"] == "read-only"

    @staticmethod
    def _proceeds(node, line):
        """Whether a ledger line answers a decision so that what waits for it may go on."""
        return line.get("answer") == "proceed" or (node, line.get("answer")) == NO_DATA

    def _says(self, node, line):
        if node in self.decisions:
            return line.get("state") == "answered" and self._proceeds(node, line)
        state = line.get("state")
        return state == "verified" or (state == "done" and self.steps[node]["effect"] == "read-only")


def halted(plan, state):
    """Why nothing more may start: [] where nothing says so."""
    walk = _Walk(plan, state)
    out = []
    for node, line in sorted(walk.lines.items()):
        if line["state"] in ("failed", "rolled-back"):
            out.append(f"{node} {line['state']}: add what happened to the record and plan again")
        elif line.get("answer") in ("plan again", "stop"):
            out.append(f"{node} was answered {line['answer']!r}: correct the record and plan again")
    return out + [f"{node} is recorded as run, and what it waits for is not done (or the plan alone can say it): plan "
                  f"again with what was done in the record" for node in sorted(walk.early)]


def ready(plan, state):
    """The steps and decisions that may start now, sorted. A step with a gate still asks for its approval. Nothing
    where anything halts. A step that only reads is satisfied when done, any other when verified; the members of a
    group are offered together. Another plan's ledger raises PlanRejected."""
    if halted(plan, state):
        return []
    walk = _Walk(plan, state)

    def clear(node):
        return all(other in walk.satisfied for other in walk.before[node])

    held = set()            # members of a group whose members cannot all start
    for group in plan["groups"]:
        waiting = [m for m in group["members"]
                   if m not in walk.satisfied and walk.lines.get(m, {}).get("state") not in TAKEN]
        if not all(clear(m) for m in waiting):
            held.update(group["members"])
    out = []
    for node in (*walk.steps, *walk.decisions):
        if node in walk.satisfied or node in held or not clear(node) \
                or walk.lines.get(node, {}).get("state") in TAKEN:
            continue
        step = walk.steps.get(node)
        # offered so that a person may be asked; the plan made after the confirmation or approval marks it done
        if step is None or walk.confirmed or step["effect"] == "read-only":
            out.append(node)
    return sorted(out)


def _before(plan):
    found = {}
    for edge in plan["edges"]:
        found.setdefault(edge["to"], set()).add(edge["from"])
    return found


def diff(old, new):
    """What a new plan changes: "added", "removed", "moved" (what a node waits for), "changed_groups", "reopened" (a
    decision to be asked again, a step no longer done, an approval whose request or word changed), "repeat" (done, and
    to be done again) and "unblocked" (what waited for an approval that is now given). Each sorted."""
    def nodes(plan):
        return {n["id"]: n for n in (*plan["steps"], *plan["decisions"])}

    was, now = nodes(old), nodes(new)
    both = sorted(set(was) & set(now))
    before_was, before_now = _before(old), _before(new)
    groups = {plan: {g["id"]: sorted(g["members"]) for g in found["groups"]}
              for plan, found in (("old", old), ("new", new))}
    requests = {plan: {r["key"]: r["request_sha256"] for r in found.get("research", [])}
                for plan, found in (("old", old), ("new", new))}
    reopened, unblocked = set(), set()
    for node in both:
        a, b = was[node], now[node]
        if node.startswith("decision:"):
            asked = ("question", "about", "informed_by")
            if any(a.get(k) != b.get(k) for k in asked):
                reopened.add(node)
            continue
        if a["done"] and not b["done"]:
            reopened.add(node)
        if _approval(b):
            key = b["target"].removeprefix("procedure:")
            if a["done"] and (requests["old"].get(key) != requests["new"].get(key) or a["done"] != b["done"]):
                reopened.add(node)
            if b["done"] and not a["done"]:
                unblocked.update(next((r["steps"] for r in new.get("research", []) if r["key"] == key), []))
    return {
        "added": sorted(set(now) - set(was)),
        "removed": sorted(set(was) - set(now)),
        "moved": sorted(n for n in both if before_was.get(n, set()) != before_now.get(n, set())),
        "changed_groups": sorted(name for name in {*groups["old"], *groups["new"]}
                                 if groups["old"].get(name) != groups["new"].get(name)),
        "reopened": sorted(reopened),
        "repeat": sorted(new.get("repeated", [])),
        "unblocked": sorted(unblocked),
    }
