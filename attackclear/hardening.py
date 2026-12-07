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
MAX_ROWS = 2000
MAX_NAMES = 200
QUESTION_NAMES = 20
MAX_LINE = 200
PREFIX = "decision:hardening:"
OVERFLOW = PREFIX + "overflow"
RULE = "H-hold"
_KEYS = ("clear_step", "clear_lifts", "clear_lift", "wait_for", "target")
MAX_TEXT = 400
_HANDOVER = ("assess", "hunt", "clear", "hardening_handback")
_HANDBACK = ("clear_plan_sha256", "rows", "clear_must", "executor_carries")
_TOP = ("schema", "library", "version", "sha256", "taken", "handover")


def _line(value):
    """The text if it is one printable line of reasonable length, else None."""
    ok = isinstance(value, str) and 0 < len(value) <= MAX_LINE and value.isprintable() and value == value.strip()
    return value if ok else None


def read(path):
    """(rows, notes, sha256 of the file or None, extra). A row: {target, lift, wait_for}. `extra` is {"handback": the
    screened lines of handover.hardening_handback, "overflow": the number of rows past MAX_ROWS, which are not read}.
    Nothing here raises for what the document says; a file that cannot be read at
    all is the caller's error, as for every input file. HARDEN's hash of CLEAR's plan is never shown or kept: `extra`
    holds it only for `lay` to compare with the plan being made; hashes run from CLEAR's plan to HARDEN's, not back."""
    raw = sources.read_regular(path, MAX_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    notes, extra = [], {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (RecursionError, ValueError):
        return [], ["the hardening file is not JSON: nothing of it is used"], digest, extra
    if not isinstance(data, dict):
        return [], ["the hardening file is not an object: nothing of it is used"], digest, extra
    schema = data.get("schema")
    found = SCHEMA.fullmatch(schema) if isinstance(schema, str) else None
    if not found or int(found.group(1)) != KNOWN:
        return [], ["the hardening file is not a harden-plan/1: nothing of it is used"], digest, extra
    if odd := sorted(str(k)[:30] for k in data if k not in _TOP and k not in (
            "measures", "if_confirmed", "not_planned", "steps", "decisions", "edges", "stop", "normalize", "context",
            "input", "as_of", "incomplete", "standing", "defaults", "min_status", "record_id", "binding")):
        notes.append(f"unknown keys of the hardening file are ignored: {', '.join(odd[:8])}")
    handover = data.get("handover")
    rows = handover.get("clear") if isinstance(handover, dict) else None
    if isinstance(handover, dict):
        if odd := sorted(str(k)[:30] for k in handover if k not in _HANDOVER):
            notes.append(f"unknown keys of handover are ignored: {', '.join(odd[:8])}")
        extra["handback"] = _handback(handover.get("hardening_handback"), notes)
        back = handover.get("hardening_handback")
        said = [back.get("clear_plan_sha256")] if isinstance(back, dict) else []
        if isinstance(data.get("input"), dict):
            said.append(data["input"].get("clear_plan_sha256"))
        extra["made_from"] = sorted({h for h in said if isinstance(h, str) and h})
    if not isinstance(rows, list):
        return [], notes + ["the hardening file has no handover.clear list: nothing of it is used"], digest, extra
    if len(rows) > MAX_ROWS:
        extra["overflow"] = len(rows) - MAX_ROWS
        notes.insert(0, f"only the first {MAX_ROWS} of {len(rows)} rows of handover.clear are read; {len(rows) - MAX_ROWS} "
                        "rows are lost, so every lift of the restore phase is held by " + OVERFLOW)
    out, skipped, odd, dropped_rows, dropped_names, single = [], 0, set(), 0, 0, 0
    for row in rows[:MAX_ROWS]:
        if not isinstance(row, dict):
            skipped += 1
            continue
        odd.update(str(k)[:30] for k in row if k not in _KEYS)
        names = row.get("wait_for")
        step, lift = _line(row.get("clear_step")), _line(row.get("clear_lift"))
        target = _line(row.get("target")) or (step.partition("@")[2] or None if step else None)
        if row.get("clear_lifts") is False or names is None or names in ([], "", {}) \
                or (target is None and lift is None):
            skipped += 1
            continue
        if not isinstance(names, list):
            # A value that is no list still asks for the hold: a line is one name, anything else is one odd name.
            single += 1
            names = [names]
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
    if single:
        notes.append(f"{single} rows have a wait_for that is not a list: read as one name, or counted as an odd name "
                     "where it is not one printable line; those lifts are still held")
    if skipped:
        notes.append(f"{skipped} rows of handover.clear ask for no hold or are not well formed: not used")
    return out, notes, digest, extra


def _handback(value, notes):
    """The two sentences of HARDEN's hand-back as screened single lines; the rest of the section is not used."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        notes.append("handover.hardening_handback is not an object: not used")
        return {}
    if odd := sorted(str(k)[:30] for k in value if k not in _HANDBACK):
        notes.append(f"unknown keys of handover.hardening_handback are ignored: {', '.join(odd[:8])}")
    out = {}
    for key in ("clear_must", "executor_carries"):
        text = value.get(key)
        if isinstance(text, str) and 0 < len(text) <= MAX_TEXT and text.isprintable() and text == text.strip():
            out[key] = text
        elif key in value:
            notes.append(f"handover.hardening_handback.{key} is not one printable line: not shown")
    return out


def _question(target, names, dropped=0):
    shown = ", ".join(names[:QUESTION_NAMES]) + (f" and {len(names) - QUESTION_NAMES} more"
                                                 if len(names) > QUESTION_NAMES else "")
    more = f" (HARDEN named {dropped} more that could not be read)" if dropped else ""
    if not names:
        return (f"HARDEN asks that the lift on {target} wait for what replaces the measure, and no name of it could be "
                f"read{more}. Lift it now?")
    return (f"HARDEN asks that the lift on {target} wait until {shown}{more} "
            f"{'is' if len(names) == 1 and not dropped else 'are'} done and a person has seen that it is. Lift it now?")


def _x(text):
    """HARDEN's name for a text that is not plainly an ID: `x-` and 16 hex digits of the hash of the text."""
    return "x-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _fold(text):
    """A lift ID as HARDEN's reader leaves it, compared with the case of its verb and its target folded: nothing else."""
    verb, at, target = text.partition("@")
    return verb.casefold() + at + target.casefold()


def _names(row, sid, target):
    """Whether a row names a lift step: by its ID or its target, exactly, with the case of verb and target folded, or by
    the `x-` form HARDEN gives a text it cannot read as an ID. No other reading is made."""
    if row["lift"] is not None and (row["lift"] in (sid, _x(sid)) or _fold(row["lift"]) == _fold(sid)):
        return True
    return row["target"] is not None and (row["target"] in (target, _x(target))
                                          or row["target"].casefold() == target.casefold())


def lay(plain, rows, notes, digest, library, table=None, extra=None):
    """The plan with a person's decision before each lift step a row names, and a `hardening` block. A pure function of
    the plan and the rows; the plan is copied."""
    maker = fit._Fit(plain, None, library.actions, table)
    lifts = {s["id"]: s for s in maker.steps if s["action"] in library.actions
             and "lift" in library.actions[s["action"]].classes}
    held, unmatched, targets = [], [], set()
    extra = extra or {}
    overflow, unreadable = extra.get("overflow", 0), 0
    for row in rows:
        hits = sorted(sid for sid, s in lifts.items() if _names(row, sid, s["target"]))
        hits = [sid for sid in hits if lifts[sid]["phase"] == "restore" and not lifts[sid]["group"]]
        if not hits:
            unmatched.append({"target": row["target"] or row["lift"], "wait_for": row["wait_for"]})
            if any(isinstance(t, str) and t.startswith("x-") for t in (row["target"], row["lift"])):
                unreadable += 1              # HARDEN could not read the name, and no lift is its: which lift is unknown
            continue
        targets.update(lifts[sid]["target"] for sid in hits)
    for target in sorted(targets):
        # every lift step of the restore phase on a target a row names is held, not only the one the row names
        sids = sorted(sid for sid, s in lifts.items() if s["target"] == target and s["phase"] == "restore"
                      and not s["group"])
        did = PREFIX + target
        mine = [r for r in rows if r["target"] == target or r["lift"] in sids]
        lost = sum(r["dropped"] for r in mine)
        names = sorted({n for r in mine for n in r["wait_for"]})
        if any(d["id"] == did for d in maker.decisions):
            continue
        maker.hold(did, {target}, sids, _question(target, names, lost),
                   "HARDEN asks that this lift wait for the verification of what replaces the measure",
                   "hardening", RULE)
        held.extend({"decision": did, "step": sid, "wait_for": names} | ({"dropped": lost} if lost else {})
                    for sid in sids)
    if overflow or unreadable:
        # Rows past the cap were not read, and a name HARDEN made unreadable and nothing here matches is unknown: which
        # lifts they asked to hold is not known, so every lift of the restore phase waits.
        every = sorted(sid for sid, s in lifts.items() if s["phase"] == "restore" and not s["group"])
        if every:
            lost = f"{overflow} rows were lost" if overflow else f"{unreadable} rows name a lift that cannot be matched"
            maker.hold(OVERFLOW, {lifts[sid]["target"] for sid in every}, every,
                       f"HARDEN asked for holds that CLEAR could not place ({lost}), so which lifts they held is not "
                       "known. Lift anything in the restore phase now?",
                       "hold requests of HARDEN were lost or cannot be matched, and such a row never lets a lift through",
                       "hardening", RULE)
        if unreadable:
            notes.insert(0, f"{unreadable} rows of HARDEN name a lift or target by a form that matches no lift of this "
                            "plan: a lift is lost to the match, so every lift of the restore phase is held by " + OVERFLOW)
    maker.settle()
    out = maker.plan
    out["hardening"] = {"source_sha256": digest, "held": held, "hardening_unmatched": unmatched, "notes": notes[:20]}
    if overflow:
        out["hardening"]["overflow_rows"] = overflow
    if unreadable:
        out["hardening"]["unmatched_unreadable"] = unreadable
    if any(h != plain.get("sha256") for h in extra.get("made_from", ())):
        # Only adds caution: the hold is laid as read, and a person is told the file may be of another plan. The hash
        # itself is never shown.
        out["hardening"]["warnings"] = ["the HARDEN plan was made from a different response plan than this one: its "
                                        "holds are laid as they stand, and a lift it does not name is not held by it"]
    if extra.get("handback"):
        out["hardening"]["handback"] = extra["handback"]
    out["sha256"] = planner.plan_sha256(out)
    return out
