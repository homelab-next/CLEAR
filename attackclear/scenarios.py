"""The scenario harness: an invented incident (sources, the correct record, expect.toml), planned with the real
content, held to what it expects, and its plan broken on purpose to show the linter refuses it. In the package so
that `clearplan scenarios` runs what the tests run."""

import copy
import random
import tomllib
from pathlib import Path

from . import fit, grounding, lint, plan, procedure, record, sources
from .model import PlanConflict, PlanRejected

KEYS = ("include", "exclude", "before", "unordered", "together", "decisions", "gates", "repeated", "harden",
        "not_planned", "held_out", "partial", "mutation", "binding", "research", "no_research", "waits", "runbook",
        "return_to_hunt", "behind_decision", "mostly_read_only", "keyed", "variant")
OPS = ("drop-edge", "reverse-edge", "drop-step", "leave-group", "drop-approver", "drop-rollback", "lower-gate",
       "drop-decision", "skip-end", "drop-procedure-gate", "research-before", "alter-request", "forge-approval",
       "shift-excerpt", "raise-level", "lower-effect", "automate", "foreign-value")
APPROVE, RESEARCH = "approve-procedure@procedure:", "research-procedure@procedure:"
LOWER = {"two-person": "approve", "approve": "none"}


PROCEDURE_OPS = ("forge-approval", "shift-excerpt", "raise-level", "lower-effect", "automate", "foreign-value")


def _procedure_fault(found, mutation):
    """One fault in the approved procedure a step carries, or in what the pair says of it."""
    step = _step(found, mutation["step"])
    taken = step.get("procedure")
    if not isinstance(taken, dict) or "steps" not in taken:
        raise ValueError(f"{mutation['step']} carries no approved procedure")
    op, last = mutation["op"], taken["steps"][-1]
    if op == "forge-approval":
        # the approval of another answer: the hash the procedure and its pair name is not the one approved
        taken["sha256"] = "0" * 64
        for other in found["steps"]:
            if other["target"] == f"procedure:{taken['key']}" and other.get("done"):
                other["done"]["procedure_sha256"] = "0" * 64
    elif op == "shift-excerpt":
        first, _, rest = last["excerpt"][0]["at"].partition(":L")
        low, _, high = rest.partition("-")
        last["excerpt"][0]["at"] = f"{first}:L{int(low) + 1}" + (f"-{int(high or low) + 1}")
    elif op == "raise-level":
        last["excerpt"][0]["level"] = "local"
    elif op == "lower-effect":
        last["effect"], step["effect"] = "changes", "changes"
        step["gate"] = "approve"
    elif op == "automate":
        taken["automated"] = True
    else:
        taken["values"]["device"] = {"value": mutation.get("value", "ANOTHER-HOST"), "hazardous": False}


def _after(found):
    for step in found["steps"]:
        step["after"] = sorted({e["from"] for e in found["edges"] if e["to"] == step["id"]})


def _step(found, sid):
    for step in found["steps"]:
        if step["id"] == sid:
            return step
    raise ValueError(f"there is no step {sid}")


def _leave(found, sid):
    for group in found["groups"]:
        group["members"] = [m for m in group["members"] if m != sid]
        for tier in (group.get("if_not_at_once") or {}).get("order", []):
            tier["steps"] = [m for m in tier["steps"] if m != sid]


def mutate(made, mutation):
    """A deep copy of a plan with one fault. A mutation that names what is not there raises ValueError.

    "also": further faults of the same kind of wrongness. A plan often holds one thing before another by several
    paths, and the order is only wrong once each of them is cut."""
    found = copy.deepcopy(made)
    for other in mutation.get("also", []):
        found = mutate(found, other)
    op = mutation["op"]
    if op not in OPS:
        raise ValueError(f"unknown op {op!r}")
    if op in ("drop-edge", "reverse-edge"):
        pair = (mutation["from"], mutation["to"])
        edges = [e for e in found["edges"] if (e["from"], e["to"]) == pair]
        if not edges:
            raise ValueError(f"there is no edge from {pair[0]} to {pair[1]}")
        found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != pair]
        if op == "reverse-edge":
            found["edges"] += [{**e, "from": pair[1], "to": pair[0]} for e in edges]
    elif op == "skip-end":
        # what follows the group, hung from one member instead of from the group's end
        end = f"group:{mutation['group']}:done"
        edges = [e for e in found["edges"] if (e["from"], e["to"]) == (end, mutation["to"])]
        if not edges:
            raise ValueError(f"there is no edge from {end} to {mutation['to']}")
        found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (end, mutation["to"])]
        found["edges"] += [{**e, "from": mutation["from"]} for e in edges]
    elif op in ("drop-procedure-gate", "research-before"):
        # a member of a group waits through the group's node
        sid = mutation["step"]
        group = _step(found, sid).get("group")
        into = {sid, *([f"group:{group}"] if group else [])}
        if op == "drop-procedure-gate":
            gates = [e for e in found["edges"] if e["to"] in into and e["from"].startswith(APPROVE)]
            if not gates:
                raise ValueError(f"no approval of a procedure stands before {sid}")
            found["edges"] = [e for e in found["edges"] if e not in gates]
        else:
            research = sorted(s["id"] for s in found["steps"] if s["id"].startswith(RESEARCH))
            if not research:
                raise ValueError("there is no research step")
            found["edges"].append({"from": research[0], "to": sid, "kind": "rule", "rule": "R24", "why": "x"})
    elif op in PROCEDURE_OPS:
        _procedure_fault(found, mutation)
    elif op == "alter-request":
        entries = [r for r in found.get("research", []) if r["key"] == mutation["key"]]
        if not entries:
            raise ValueError(f"{mutation['key']} is not researched")
        entries[0]["request_sha256"] = "0" * 64
    elif op == "drop-decision":
        node = mutation["decision"]
        if node not in {d["id"] for d in found["decisions"]}:
            raise ValueError(f"there is no decision {node}")
        found["decisions"] = [d for d in found["decisions"] if d["id"] != node]
        found["edges"] = [e for e in found["edges"] if node not in (e["from"], e["to"])]
    else:
        sid = mutation["step"]
        step = _step(found, sid)
        if op == "drop-step":
            found["steps"].remove(step)
            found["edges"] = [e for e in found["edges"] if sid not in (e["from"], e["to"])]
            _leave(found, sid)
        elif op == "leave-group":
            if not step.get("group"):
                raise ValueError(f"{sid} is in no group")
            found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (f"group:{step['group']}", sid)]
            step["group"] = None
            _leave(found, sid)
        elif op == "drop-approver":
            step["approver"] = ""
        elif op == "drop-rollback":
            step["rollback"] = ""
        else:
            step["gate"] = LOWER[step["gate"]]
    _after(found)
    return found


def reaches(made, first, then):
    before = {}
    for edge in made["edges"]:
        before.setdefault(edge["to"], set()).add(edge["from"])
    seen, waiting = set(), [then]
    while waiting:
        for node in before.get(waiting.pop(), ()):
            if node not in seen:
                seen.add(node)
                waiting.append(node)
    return first in seen


def read(folder):
    """(the record's data, the bundle, what is expected)."""
    folder = Path(folder)
    data, broken = record.load(folder / "record.toml")
    if broken:
        raise ValueError(broken)
    return data, sources.Bundle(folder), tomllib.loads((folder / "expect.toml").read_text(encoding="utf-8"))


def shuffled(data, seed):
    out, rng = copy.deepcopy(data), random.Random(seed)
    for value in out.values():
        if isinstance(value, list):
            rng.shuffle(value)
    return out


def harden(made, data, library):
    """The mitigations the responses of the record's observed techniques name (what the handover will carry, task 29)."""
    found = set()
    for entry in data.get("technique", []):
        response = library.technique(entry["id"]).response
        if entry["standing"] == "observed" and response:
            found |= {row["mitigation"] for row in response.harden}
    return found


def _expectations(made, data, expect, library):
    out = [f"expect.toml: unknown key {key!r}" for key in expect if key not in KEYS]
    steps = {s["id"]: s for s in made["steps"]}
    decisions = {d["id"] for d in made["decisions"]}
    out += [f"include: {sid} is not there" for sid in expect.get("include", []) if sid not in steps]
    out += [f"exclude: {sid} is there" for sid in expect.get("exclude", []) if sid in steps]
    out += [f"before: {a} does not precede {b}" for a, b in expect.get("before", []) if not reaches(made, a, b)]
    nodes = {*steps, *decisions, *(f"group:{g['id']}" for g in made["groups"])}
    for a, b in expect.get("unordered", []):
        if a not in nodes or b not in nodes:
            out.append(f"unordered: {a if a not in nodes else b} is not in the plan")
        elif reaches(made, a, b):
            out.append(f"unordered: {b} waits for {a}, which it must not")
    for wanted in expect.get("together", []):
        if not any(set(wanted) <= set(g["members"]) for g in made["groups"]):
            out.append(f"together: no one group holds {', '.join(wanted)}")
    out += [f"decisions: decision:{name} is not there" for name in expect.get("decisions", [])
            if f"decision:{name}" not in decisions]
    out += [f"gates: {sid} is {steps.get(sid, {}).get('gate')}, not {gate}"
            for sid, gate in expect.get("gates", {}).items() if steps.get(sid, {}).get("gate") != gate]
    out += [f"repeated: {sid} is not repeated" for sid in expect.get("repeated", []) if sid not in made["repeated"]]
    if missing := set(expect.get("harden", [])) - harden(made, data, library):
        out.append(f"harden: not named: {', '.join(sorted(missing))}")
    unplanned = {row["technique"] for row in made["not_planned"]}
    out += [f"not_planned: {number} is not listed" for number in expect.get("not_planned", []) if number not in unplanned]
    held = {row["step"] for group in made["groups"] for row in group.get("held_out", [])}
    if "held_out" in expect and held != set(expect["held_out"]):
        out.append(f"held_out: it is {', '.join(sorted(held)) or 'nothing'}")
    partial = {g["id"] for g in made["groups"] if g.get("partial")}
    out += [f"partial: the group {name} is not partial" for name in expect.get("partial", []) if name not in partial]
    if "return_to_hunt" in expect and made.get("return_to_hunt") is not expect["return_to_hunt"]:
        out.append(f"return_to_hunt: it is {made.get('return_to_hunt')}")
    if expect.get("no_research") and made.get("research"):
        out.append("no_research: the plan researches " + ", ".join(r["key"] for r in made["research"]))
    if expect.get("behind_decision"):
        # a person decides before anything changes: its own approval, and for what cannot be undone a decision before it
        changing = [s for s in made["steps"] if s["effect"] != "read-only" and not s.get("done")]
        out += [f"behind_decision: {s['id']} changes something and needs no approval" for s in changing
                if s["gate"] == "none"]
        out += [f"behind_decision: {s['id']} cannot wholly be undone and no decision stands before it"
                for s in changing if (s["effect"] == "destructive" or s["reversible"] != "yes")
                and not any(reaches(made, d, s["id"]) for d in decisions)]
    if expect.get("mostly_read_only"):
        reading = [s for s in made["steps"] if s["effect"] == "read-only"]
        if len(reading) * 2 <= len(made["steps"]):
            out.append(f"mostly_read_only: {len(reading)} of {len(made['steps'])} steps only read")
    out += [f"keyed: {key} is not the key of the research" for key in expect.get("keyed", [])
            if key not in {r["key"] for r in made.get("research", [])}]
    researched = {r["key"] for r in made.get("research", [])}
    out += [f"research: {key} is not researched" for key in expect.get("research", []) if key not in researched]
    out += [f"waits: {sid} does not wait for the approval of {key}" for sid, key in expect.get("waits", [])
            if APPROVE + key not in steps or sid not in steps or not reaches(made, APPROVE + key, sid)]
    out += [f"runbook: {sid} is not under a runbook" for sid in expect.get("runbook", [])
            if "runbook" not in (steps.get(sid, {}).get("procedure") or {})]
    return out


def _variant(variant, data, bundle, library, binding, folder):
    """The same incident with one more finding a person asserts: what the plan of that record must hold. The record must
    still be a good record, and the plan must still pass its linter."""
    name = variant.get("name", "variant")
    changed = copy.deepcopy(data)
    changed.setdefault("finding", []).append({"basis": "asserted", **variant["add_finding"]})
    found = record.problems(changed, library.skeletons, library.actions) \
        or grounding.problems(changed, bundle, person_authored=True)
    if found:
        return [f"variant {name}: the record is not good: {found[0]}"]
    made_record = record.Record(changed)
    try:
        made = plan.build(made_record, library, binding, bundle=bundle, store=procedure.Store(incident=Path(folder)))
    except (PlanRejected, PlanConflict) as error:
        return [f"variant {name}: no plan: {error}"]
    out = [f"variant {name}: lint: {line}" for line in
           lint.problems(made, made_record, library, bundle=bundle, where={"incident": Path(folder)})]
    return out + [f"variant {name}: {line}" for line in _expectations(made, changed, variant.get("expect", {}), library)]


def run(folder, library):
    """The problems of one scenario; an empty list is a pass."""
    data, bundle, expect = read(folder)
    out = record.problems(data, library.skeletons, library.actions)
    if out:
        return out
    out = grounding.problems(data, bundle, person_authored=True)
    if out:
        return out
    made_record = record.Record(data)
    binding = expect.get("binding")
    where = {"incident": Path(folder)}

    def store():
        return procedure.Store(incident=Path(folder), binding=None if binding is None else library.binding(binding))

    try:
        made = plan.build(made_record, library, binding, bundle=bundle, store=store())
    except (PlanRejected, PlanConflict) as error:
        return [f"no plan: {error}"]
    out = [f"lint: {line}" for line in lint.problems(made, made_record, library, bundle=bundle, where=where)]
    out += [f"incomplete: {row['target']}: {', '.join(row['lacks'])}" for row in made["incomplete"]]
    out += _expectations(made, data, expect, library)
    for mutation in expect.get("mutation", []):
        try:
            lines = lint.problems(mutate(made, mutation), made_record, library, bundle=bundle, where=where)
        except ValueError as error:
            out.append(f"mutation {mutation['name']}: {error}")
            continue
        if not any(line.startswith(mutation["expect"] + " ") for line in lines):
            out.append(f"mutation {mutation['name']}: no {mutation['expect']} line; got {lines[:3]}")
    for variant in expect.get("variant", []):
        out += _variant(variant, data, bundle, library, binding, folder)
    for seed in (0, 1, 2):
        again = plan.build(record.Record(shuffled(data, seed)), library, binding, bundle=bundle, store=store())
        if plan.dumps(again) != plan.dumps(made):
            out.append(f"the plan is not the same on another run with the record's tables shuffled ({seed})")
    return out


def with_pack(folder, library, pack, adopt=False):
    """The problems of the scenario's plan fitted to a context pack: the fitted plan passes every invariant, and the
    linter, which builds the plain plan again, finds it at least as strict. An empty list is a pass."""
    data, bundle, expect = read(folder)
    made_record = record.Record(data)
    binding = expect.get("binding")
    where = {"incident": Path(folder)}
    store = procedure.Store(incident=Path(folder), binding=None if binding is None else library.binding(binding))
    try:
        plain = plan.build(made_record, library, binding, bundle=bundle, store=store)
        fitted = fit.apply(plain, pack, library, adopt=adopt)
    except (PlanRejected, PlanConflict, ValueError) as error:
        return [f"no fitted plan: {error}"]
    out = lint.problems(fitted, made_record, library, bundle=bundle, where=where)
    return out + lint.monotonic(fitted, plain)
