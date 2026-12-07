"""HARDEN's hold requests, read as caution and nothing else.

HARDEN (`harden-plan/1`) names, for a temporary measure that CLEAR lifts, the verification steps of the measures that
replace it (`handover.clear[].wait_for`) and asks that the lift wait for them. This file reads such a plan (hostile
data: bounded, checked, single printable lines, unknown keys ignored with a note, nothing required) and lays a person's
decision `decision:hardening:<target>` before the lift step of exactly that target, default "do not proceed" (do not
lift). It only adds: no step, edge, gate or rule is touched, and nothing but a lift step of the restore phase is ever
held, never containment. A row that matches no lift step is listed under `hardening_unmatched`.

The linter does not import this file: it holds the plan to the plan made without it (I52) and restates the rule alone
(I55).
"""

import hashlib
import json
import re

from . import fit, sources
from . import plan as planner

SCHEMA = re.compile(r"harden-plan/([1-9][0-9]{0,5})")
KNOWN = 1
MAX_BYTES = 2_000_000
MAX_ROWS = 200
MAX_NAMES = 200
QUESTION_NAMES = 20
MAX_LINE = 200
PREFIX = "decision:hardening:"
RULE = "H-hold"
_KEYS = ("clear_step", "clear_lifts", "clear_lift", "wait_for", "target")
_TOP = ("schema", "library", "version", "sha256", "taken", "handover")


def _line(value):
    """The text if it is one printable line of reasonable length, else None."""
    ok = isinstance(value, str) and 0 < len(value) <= MAX_LINE and value.isprintable() and value == value.strip()
    return value if ok else None


def read(path):
    """(rows, notes, sha256 of the file or None). A row: {target, lift, wait_for}. Nothing here raises for what the
    document says; a file that cannot be read at all is the caller's error, as for every input file."""
    raw = sources.read_regular(path, MAX_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    notes = []
    try:
        data = json.loads(raw.decode("utf-8"))
    except (RecursionError, ValueError):
        return [], ["the hardening file is not JSON: nothing of it is used"], digest
    if not isinstance(data, dict):
        return [], ["the hardening file is not an object: nothing of it is used"], digest
    schema = data.get("schema")
    found = SCHEMA.fullmatch(schema) if isinstance(schema, str) else None
    if not found or int(found.group(1)) != KNOWN:
        return [], ["the hardening file is not a harden-plan/1: nothing of it is used"], digest
    if odd := sorted(str(k)[:30] for k in data if k not in _TOP and k not in (
            "measures", "if_confirmed", "not_planned", "steps", "decisions", "edges", "stop", "normalize", "context",
            "input", "as_of", "incomplete", "standing", "defaults", "min_status", "record_id", "binding")):
        notes.append(f"unknown keys of the hardening file are ignored: {', '.join(odd[:8])}")
    handover = data.get("handover")
    rows = handover.get("clear") if isinstance(handover, dict) else None
    if not isinstance(rows, list):
        return [], notes + ["the hardening file has no handover.clear list: nothing of it is used"], digest
    if len(rows) > MAX_ROWS:
        notes.append(f"only the first {MAX_ROWS} of {len(rows)} rows of handover.clear are read")
    out, skipped, odd, dropped_rows, dropped_names = [], 0, set(), 0, 0
    for row in rows[:MAX_ROWS]:
        if not isinstance(row, dict):
            skipped += 1
            continue
        odd.update(str(k)[:30] for k in row if k not in _KEYS)
        names = row.get("wait_for")
        step, lift = _line(row.get("clear_step")), _line(row.get("clear_lift"))
        target = _line(row.get("target")) or (step.partition("@")[2] or None if step else None)
        if row.get("clear_lifts") is False or not isinstance(names, list) or not names \
                or (target is None and lift is None):
            skipped += 1
            continue
        # A hold request only adds caution: an odd name or too many names costs the names, never the hold.
        seen = names[:MAX_NAMES * 5]
        good = sorted({n for n in seen if _line(n)})
        usable = good[:MAX_NAMES]
        dropped = sum(1 for n in seen if not _line(n)) + len(good) - len(usable) + len(names) - len(seen)
        if dropped:
            dropped_rows += 1
            dropped_names += dropped
        out.append({"target": target, "lift": lift, "wait_for": usable, "dropped": dropped})
    if odd:
        notes.append(f"unknown keys of handover.clear rows are ignored: {', '.join(sorted(odd)[:8])}")
    if dropped_names:
        notes.insert(0, f"{dropped_names} names of {dropped_rows} hold rows were dropped (not one printable line, or "
                        f"more than {MAX_NAMES}): those lifts are still held")
    if skipped:
        notes.append(f"{skipped} rows of handover.clear ask for no hold or are not well formed: not used")
    return out, notes, digest


def _question(target, names, dropped=0):
    shown = ", ".join(names[:QUESTION_NAMES]) + (f" and {len(names) - QUESTION_NAMES} more"
                                                 if len(names) > QUESTION_NAMES else "")
    more = f" (HARDEN named {dropped} more that could not be read)" if dropped else ""
    if not names:
        return (f"HARDEN asks that the lift on {target} wait for what replaces the measure, and no name of it could be "
                f"read{more}. Lift it now?")
    return (f"HARDEN asks that the lift on {target} wait until {shown}{more} "
            f"{'is' if len(names) == 1 and not dropped else 'are'} done and a person has seen that it is. Lift it now?")


def lay(plain, rows, notes, digest, library, table=None):
    """The plan with a person's decision before each lift step a row names, and a `hardening` block. A pure function of
    the plan and the rows; the plan is copied."""
    maker = fit._Fit(plain, None, library.actions, table)
    lifts = {s["id"]: s for s in maker.steps if s["action"] in library.actions
             and "lift" in library.actions[s["action"]].classes}
    held, unmatched, seen = [], [], set()
    for row in rows:
        hits = sorted(sid for sid, s in lifts.items()
                      if (row["target"] is not None and s["target"] == row["target"]) or sid == row["lift"])
        hits = [sid for sid in hits if lifts[sid]["phase"] == "restore" and not lifts[sid]["group"]]
        if not hits:
            unmatched.append({"target": row["target"] or row["lift"], "wait_for": row["wait_for"]})
            continue
        for sid in hits:
            target = lifts[sid]["target"]
            if (target, sid) in seen:
                continue
            seen.add((target, sid))
            did = PREFIX + target
            mine = [r for r in rows if r["target"] == target or r["lift"] == sid]
            lost = sum(r["dropped"] for r in mine)
            names = sorted({n for r in mine for n in r["wait_for"]})
            if any(d["id"] == did for d in maker.decisions):
                continue
            maker.hold(did, {target}, [sid], _question(target, names, lost),
                       "HARDEN asks that this lift wait for the verification of what replaces the measure",
                       "hardening", RULE)
            held.append({"decision": did, "step": sid, "wait_for": names} | ({"dropped": lost} if lost else {}))
    maker.settle()
    out = maker.plan
    out["hardening"] = {"source_sha256": digest, "held": held, "hardening_unmatched": unmatched, "notes": notes[:20]}
    out["sha256"] = planner.plan_sha256(out)
    return out
