"""Severity of a declared incident: data (rules/severity.toml) and pure functions of it.

Severity only adds caution. A stronger word gives every step that changes something a gate at least as strict, and every
communications decision point a deadline at most as long; it never removes a gate, never changes an ordering rule and
never lengthens a deadline. An incident that is not declared gets the file's default word, and says so.
"""

from .model import GATES, RISK

DEFAULT = "LOW"
GATE = {name: rank for rank, name in enumerate(GATES)}


def words(table):
    """The words, weakest first."""
    return [band["word"] for band in sorted(table["band"], key=lambda b: b["from"])]


def default(table):
    return DEFAULT if table is None else table.get("default", DEFAULT)


def effect(table, word):
    """{"gate_floor", "deadline_percent"} of a word; with no table, or none for the word, none: no caution is added."""
    found = (table or {}).get("effect", {}).get(word, {})
    return {"gate_floor": found.get("gate_floor", "none"), "deadline_percent": found.get("deadline_percent", 100)}


def compute(declared, risk, table):
    """{"declared", "severity", "score", "points": {factor: points}, "not_stated": [factors], "note"}.

    declared: the record's declaration or None; risk: its stated factors; table: the parsed severity.toml, or None
    where there is no such file. Nothing is read from a clock or a file.
    """
    if table is None:
        return {"declared": declared is not None, "severity": DEFAULT, "score": 0, "points": {}, "not_stated": [],
                "note": ("not declared; " if declared is None else "")
                        + f"there is no severity rules file: the default {DEFAULT} applies, which adds no caution"}
    base = default(table)
    if declared is None:
        return {"declared": False, "severity": base, "score": 0, "points": {}, "not_stated": [],
                "note": f"not declared; the default {base} applies"
                        + ("" if effect(table, base) != effect(None, base) else ", which adds no caution")
                        + (": risk factors are given but nothing is computed from them until a person declares"
                           if risk else "")}
    points = {name: table["factor"][name]["points"][value] for name, value in sorted(risk.items())
              if name in table.get("factor", {}) and value in table["factor"][name]["points"]}
    score = sum(points.values())
    found = base
    for band in sorted(table["band"], key=lambda b: b["from"]):
        if score >= band["from"]:
            found = band["word"]
    order = words(table)
    # the default is a floor: a declaration never lowers what no declaration would have applied
    found = max(found, base, key=order.index)
    missing = sorted(name for name in RISK if name not in points)
    return {"declared": True, "severity": found, "score": score, "points": points, "not_stated": missing,
            "note": (f"severity {found}, computed from {len(points)} of {len(RISK)} risk factors"
                     + (f"; not stated: {', '.join(missing)}" if missing else ""))}


def raised(gate, effect_, floor):
    """The gate of a step after severity: only a step that changes something is raised, and never lowered."""
    if effect_ == "read-only" or GATE[floor] <= GATE[gate]:
        return gate
    return floor
