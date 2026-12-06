"""The communications decision points of a declared incident, and the order of recovery by business priority.

Pure: a function of the declaration, the rules and the tables given, with no clock, file or environment. A decision
point is a question for a role. It carries no wording of a message and decides nothing. Its deadline is the declaration
time plus the hours of an obligation in a private table, taken as the share of them that the incident's severity
gives; with no such table it has no deadline and the plan says so. Nothing here is a step, an edge or a gate: it cannot
change what the plan orders.
"""

import datetime

from . import severity as severities

TIME = "%Y-%m-%dT%H:%M:%SZ"
ALLOWED = ("id", "role", "question", "why", "answers", "concerns", "due", "hours", "obligations", "deadline")
# what a business priority is called in the record (a device's criticality), highest first
PRIORITY = ("critical", "high", "medium", "low")
RECOVERY = ("restore", "return")


def _later(at, minutes):
    return (datetime.datetime.strptime(at, TIME) + datetime.timedelta(minutes=minutes)).strftime(TIME)


def _listed(point, category, word, order):
    """Whether a point is for this incident: for every one, or for its category, or from a severity upward."""
    if "categories" not in point and "min_severity" not in point:
        return True
    return category in point.get("categories", ()) \
        or (point.get("min_severity") in order and word in order
            and order.index(word) >= order.index(point["min_severity"]))


def build(declared, word, rules, table, obligations, concerned):
    """(the decision points, the note, the obligations that name no listed point).

    declared: the declaration or None; word: the severity; rules: the parsed comms.toml or None; table: the parsed
    severity.toml or None; obligations: [{"point", "regime", "hours"}] of a private binding; concerned:
    {step class: [step ids]}.
    """
    if declared is None:
        return [], ("not declared: no communications decision points are listed and no deadline can be computed; "
                    "declare the incident to have them"), []
    if rules is None:
        return [], "there is no communications rules file: no decision points are listed", []
    order = severities.words(table) if table else []
    percent = severities.effect(table, word)["deadline_percent"]
    found = []
    for name, point in sorted(rules["point"].items()):
        if not _listed(point, declared["category"], word, order):
            continue
        mine = [o for o in obligations if o["point"] == name]
        rows = []
        for o in sorted(mine, key=lambda o: (o["hours"], o["regime"])):
            minutes = o["hours"] * 60 * percent // 100
            rows.append({"regime": o["regime"], "hours": o["hours"], "minutes": minutes,
                         "due": _later(declared["at"], minutes)})
        first = min(rows, key=lambda r: r["due"]) if rows else None
        if first is None:
            said = "no deadline: " + ("no obligations table was supplied" if not obligations
                               else "the obligations table gives none for this point")
        else:
            said = f"due {first['due']}: {first['regime']}, {first['hours']} hours" \
                   + (f", given {percent} percent of them by severity {word}" if percent != 100 else "")
        found.append({
            "id": f"comms:{name}", "role": point["role"], "question": point["question"], "why": point["why"],
            "answers": list(point["answers"]),
            "concerns": sorted({sid for cls in point.get("concerns", ()) for sid in concerned.get(cls, ())}),
            "due": None if first is None else first["due"], "hours": None if first is None else first["hours"],
            "obligations": rows, "deadline": said})
    listed = {p["id"].removeprefix("comms:") for p in found}
    unmatched = sorted({o["point"] for o in obligations if o["point"] not in listed})
    timed = sum(1 for p in found if p["due"])
    if not obligations:
        note = "no obligations table was supplied: every decision point is listed with no deadline"
    else:
        note = f"{timed} of {len(found)} decision points have a deadline from the obligations table; the rest have none"
    if unmatched:
        note += f"; the table names points not listed for this incident: {', '.join(unmatched)}"
    return found, note, unmatched


def recovery(steps, priorities, wave_of):
    """The restoring and returning steps in the order of business priority within each wave, and the note.

    steps: [(step id, target, class names)]; priorities: {target: the criticality the record states}; wave_of: {step id:
    wave}. The order puts no step before what it waits for, as it moves nothing across a wave, and it changes no edge. Where
    the record states no priority for any of them there is no order by priority and the note says that is a gap.
    """
    mine = [(sid, target) for sid, target, classes in steps if set(classes) & set(RECOVERY)]
    ranked = {target: PRIORITY.index(word.lower()) for target, word in priorities.items()
              if isinstance(word, str) and word.lower() in PRIORITY}
    stated = [(sid, target) for sid, target in mine if target in ranked]
    if not mine:
        return {"stated": False, "order": [], "note": "nothing is restored or returned by this plan"}
    if not stated:
        return {"stated": False, "order": [],
                "note": "gap: the record states no business priority (a criticality of critical, high, medium or low) "
                        "for what is restored or returned, so no order by business priority is given; the order of "
                        "the plan stands"}
    rows = sorted(mine, key=lambda m: (wave_of[m[0]], ranked.get(m[1], len(PRIORITY)), m[0]))
    rest = len(mine) - len(stated)
    return {"stated": True,
            "order": [{"id": sid, "target": target, "priority": PRIORITY[ranked[target]] if target in ranked else None,
                       "wave": wave_of[sid]} for sid, target in rows],
            "note": "within each wave, by the business priority the record states; this changes no rule and no edge"
                    + (f"; {rest} have no priority stated and come last in their wave" if rest else "")}
