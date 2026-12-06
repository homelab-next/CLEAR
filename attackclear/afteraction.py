"""The skeleton of an after-action report: structure and timings of what a plan and an executor's ledger say.

Pure: a function of the plan and the ledger it names. Nothing here is invented. A time is one the ledger, the plan or the
declaration gave; an interval is between two such times and is None where either is not recorded; whether a decision
was answered late is said only where the plan gave a deadline. What was learned, what the plan lacked and what to change
are for people to write (`improvement/1`, docs/contract.md 16): the skeleton lists those as `to_complete` and leaves
them empty.
"""

import datetime
import hashlib
import json

from . import __version__, ledger
from .model import PlanRejected

SCHEMA = "clear-afteraction/1"
TIME = "%Y-%m-%dT%H:%M:%SZ"
NOT_STARTED = "not started"
TO_COMPLETE = ("lessons", "what the plan lacked", "changes proposed for the content of CLEAR, HUNT or HARDEN "
               "(one improvement/1 record each)", "the record of who was told, and when")
REFUSED_STATES = ("failed", "skipped", "rolled-back")
REFUSED_ANSWERS = ("do not proceed", "plan again", "stop")
# what the plan's classes call the moments of an incident
CONTAIN = "contain"


def _seconds(start, end):
    if not start or not end:
        return None
    try:
        return int((datetime.datetime.strptime(end, TIME) - datetime.datetime.strptime(start, TIME)).total_seconds())
    except ValueError:
        return None


def sha256(report):
    body = {key: value for key, value in report.items() if key != "sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def dumps(report):
    return json.dumps(report, sort_keys=True, ensure_ascii=False, indent=1) + "\n"


def build(plan, state, record_sha256=None):
    """The skeleton. state: what ledger.load gave for this plan. A ledger of another plan raises PlanRejected."""
    if state.get("plan_sha256") != plan["sha256"]:
        raise PlanRejected("the ledger is of another plan: an after-action report is of a plan and its own ledger")
    latest, rows = state["nodes"], state["lines"]
    steps = {s["id"]: s for s in plan["steps"]}
    decisions = {d["id"]: d for d in plan["decisions"]}
    points = {p["id"]: p for p in plan.get("comms", [])}
    declaration = plan.get("declaration") or {"declared": False}

    def kind(node):
        return "step" if node in steps else "decision" if node in decisions else "comms"

    timeline = [{"at": r["at"], "line": r["line"], "node": r["node"], "kind": kind(r["node"]), "state": r["state"],
                 "by": r["by"], **({"answer": r["answer"]} if r.get("answer") else {})}
                for r in sorted(rows, key=lambda r: (r["at"], r["line"]))]
    shown_steps = []
    for sid, step in steps.items():
        line = latest.get(sid)
        shown_steps.append({"id": sid, "action": step["action"], "target": step["target"], "phase": step["phase"],
                            "wave": step["wave"], "gate": step["gate"], "approver": step["approver"],
                            "done_before": bool(step["done"]),
                            "state": line["state"] if line else NOT_STARTED, "by": line["by"] if line else None,
                            "at": line["at"] if line else None})
    shown_steps.sort(key=lambda s: (s["wave"], s["id"]))
    asked = []
    for node, entry in sorted({**decisions, **points}.items()):
        line = latest.get(node)
        due = entry.get("due") if node in points else None
        answered = line["at"] if line and line["state"] == "answered" else None
        asked.append({"id": node, "kind": kind(node), "decider": entry.get("decider") or entry.get("role"),
                      "answer": line.get("answer") if line else None, "by": line["by"] if line else None,
                      "at": answered, "due": due,
                      "late": None if not due or not answered else answered > due})
    refused = [{"node": r["node"], "state": r["state"], **({"answer": r["answer"]} if r.get("answer") else {}),
                "by": r["by"], "at": r["at"]}
               for r in sorted(latest.values(), key=lambda r: (r["at"], r["node"]))
               if r["state"] in REFUSED_STATES or r.get("answer") in REFUSED_ANSWERS]
    halted = ledger.halted(plan, state)
    counts = {}
    for row in shown_steps:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    # a time is a verified or finished step's own
    contained = [latest[m]["at"] for g in plan["groups"] if g["id"] == "containment" for m in g["members"]
                 if m in latest and latest[m]["state"] in ("done", "verified")]
    all_contained = len(contained) == len(next((g["members"] for g in plan["groups"] if g["id"] == "containment"), [])) \
        and bool(contained)
    first = min((r["at"] for r in rows), default=None)
    last = max((r["at"] for r in rows), default=None)
    declared_at = declaration.get("at")
    timings = {"declared_at": declared_at, "first_ledger_at": first,
               "last_ledger_at": last,
               "declared_to_first_ledger_seconds": _seconds(declared_at, first),
               "containment_group_done_at": max(contained) if all_contained else None,
               "declared_to_containment_group_done_seconds":
                   _seconds(declared_at, max(contained) if all_contained else None),
               "first_to_last_ledger_seconds": _seconds(first, last)}
    gaps = []
    if not declaration.get("declared"):
        gaps.append("the incident was not declared: no declaration time, so no interval from it")
    if plan.get("comms_note"):
        gaps.append(plan["comms_note"])
    order = plan.get("recovery_order") or {}
    if not order.get("stated") and order.get("note", "").startswith("gap"):
        gaps.append(order["note"])
    gaps += [f"the plan was incomplete at {row['target']}: {'; '.join(row['lacks'])}" for row in plan.get("incomplete", [])]
    gaps += [f"unknown when planned: {u.get('what') or u}" for u in plan.get("unknowns", []) if isinstance(u, dict)]
    if record_sha256 is not None and record_sha256 != plan["record_sha256"]:
        gaps.append("the record given is not the record this plan was made from")
    report = {
        "schema": SCHEMA, "library": "clear", "version": __version__, "plan_sha256": plan["sha256"],
        "record_id": plan["record_id"], "record_sha256": plan["record_sha256"],
        "declaration": {k: declaration.get(k) for k in ("declared", "by", "at", "category", "status", "severity")},
        "timings": timings, "timeline": timeline, "steps": shown_steps, "step_counts": dict(sorted(counts.items())),
        "decisions": asked, "refused": refused, "stop_conditions_hit": halted,
        "stop_conditions_of_the_plan": [s["when"] for s in plan["stop"]], "plan_gaps": gaps,
        "handover": plan["handover"], "to_complete": list(TO_COMPLETE)}
    report["sha256"] = sha256(report)
    return report
