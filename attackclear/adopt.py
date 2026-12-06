"""A supplied response plan laid over the generated one (design 3.8, step 3), as a pure function of a fitting.

The plan is built from the record as always; this only adds to it. A supplied step that maps to an action the record
calls for is adopted: its wording and its people go into the step's `supplied` (when the mapping is merely proposed),
its tool and its order among steps the rules leave free (when a person has accepted the mapping). What a rule holds is
not adopted: a supplied order that breaks one is listed with the rule, and the plan's order stands. A step the rules
need that the supplied plan lacks stays, and is listed. A supplied step that maps to nothing is kept as a step of its
own: it has no action, so no action_effect, which every reader treats as destructive, and it gets the strictest gate
and a place after the record is confirmed and everything that contains. A supplied step that would relax anything is
refused. Nothing here removes a step or an edge, changes a gate, an action_effect or a person's act.
"""

from . import danger

UNMAPPED = "supplied"
CAP_EDGES = 300
# what contains, keeps or looks waits for nothing a person's supplied order could add: no order is adopted into a step
# of these classes or into one that researches or approves a procedure (research waits for nothing but the naming),
# and none out of a step that researches or approves a procedure
FREE = {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
        "locate", "lockout-check"}
GATHER = {"research", "procedure-approval", "establish"}
ABOUT = (None, "", "clear")


def _reach(edges):
    after = {}
    for edge in edges:
        after.setdefault(edge["from"], set()).add(edge["to"])
    return after


def _path(after, first, last):
    """The edges of a shortest path from first to last, as (from, to) pairs, or None."""
    seen, waiting = {first: None}, [first]
    while waiting:
        node = waiting.pop(0)
        for other in sorted(after.get(node, ())):
            if other not in seen:
                seen[other] = node
                if other == last:
                    path = [(node, other)]
                    while seen[node] is not None:
                        path.append((seen[node], node))
                        node = seen[node]
                    return path[::-1]
                waiting.append(other)
    return None


def _holds(edges, first, last):
    """The rule of the first edge of a path that holds `first` before `last`, or None where there is no such path."""
    path = _path(_reach(edges), first, last)
    if path is None:
        return None
    rules = sorted(e["rule"] for e in edges if (e["from"], e["to"]) == path[0])
    return rules[0] if rules else ""


def chosen(items):
    """(the plan item to lay over, the others): an accepted one first, then one a person supplied before one an interpreter
    proposed, then the first by ID; only a plan for CLEAR."""
    mine = [i for i in items if i.get("about") in ABOUT and i.get("steps")]
    mine.sort(key=lambda i: (i["state"] != "accepted", i.get("origin") != "supplied", i["id"]))
    return (mine[0] if mine else None), mine[1:]


def _classes(fit, step):
    found = fit.library.get(step["action"])
    return set(found.classes) if found is not None else set()


def screen(table, text, tool):
    """(the danger classes of a supplied line's words and of its tool, whether its words say something changes). The
    screen is the one of research commands: a line of a supplied plan is a command whoever wrote it."""
    if table is None:
        return [], [], False
    said = danger.classes({"do": text}, table)
    tooled = danger.classes({"command": tool}, table) if tool else []
    return said, tooled, danger.floor({"do": text}, said, None, table)[0] != "read-only"


def lay(fit, item, relaxes):
    """Lay the supplied plan `item` over the fitting; returns the `adoption` block. fit: the working copy of the plan
    (its steps, edges and decisions are added to, never taken from). relaxes: whether a text would relax a check."""
    accepted = item["state"] == "accepted"
    plan = fit.plan
    by_action = {}
    for step in fit.steps:
        by_action.setdefault(step["action"], []).append(step)
    adopted, unmapped, not_planned, reordered, ordered, refused = [], [], [], [], [], []
    sequence = []
    new_edges = []
    numbers = [row.get("n", number) for number, row in enumerate(item["steps"], 1)]
    conflicts = [{"n": n, "rows": [i for i, m in enumerate(numbers, 1) if m == n]}
                 for n in sorted({n for n in numbers if numbers.count(n) > 1})]
    if conflicts:
        fit.notes.append("the supplied plan numbers more than one step the same ("
                         + ", ".join(f"{c['n']}: rows {', '.join(map(str, c['rows']))}" for c in conflicts[:10])
                         + "): every step is kept, by its place in the plan")
    for number, row in enumerate(item["steps"], 1):
        n, text = row.get("n", number), row.get("text", "")
        where = f"{item['id']}#{n}"
        if any(relaxes(x) for x in (text, row.get("role"), row.get("tool"))):
            fit.refused.append({"part": "plan", "item": where, "why": "would relax an approval, a check or a gate; "
                                "the gate rule holds, and a line of a supplied plan lowers nothing"})
            refused.append(where)
            continue
        action = row.get("maps_to")
        tool = row.get("tool") if isinstance(row.get("tool"), str) else ""
        said, tooled, changing = screen(fit.table, text, tool)
        if always := sorted({c for c in (*said, *tooled) if c in danger.ALWAYS}, key=danger.DANGER.index):
            fit.refused.append({"part": "plan", "item": where, "why": f"{', '.join(always)} is refused, whoever says "
                                "it: a line of a supplied plan is screened as a command is"})
            refused.append(where)
            continue
        targets = by_action.get(action, []) if action in fit.actions else []
        # a line that says what is dangerous, or that changes something, is not laid on a step that only looks or is
        # not gated: it stays a step of its own, as strict as can be
        why = ""
        if said or tooled:
            why = f"the words or the tool are screened as {', '.join(sorted({*said, *tooled}, key=danger.DANGER.index))}"
        elif changing and any(t.get("action_effect", "read-only") == "read-only" or t["gate"] == "none"
                              for t in targets):
            why = "the words say something changes, and the step they were mapped to only looks or is not gated"
        if why:
            unmapped.append({"n": n, "pos": number, "text": text, "item": item["id"], "why": why})
            continue
        if not action or action not in fit.actions:
            unmapped.append({"n": n, "pos": number, "text": text, "item": item["id"]})
            continue
        if not targets:
            not_planned.append({"n": n, "action": action, "text": text})
            continue
        for step in targets:
            own = {"text": text, "cites": list(item.get("cites", [])), "item": item["id"], "state": item["state"]}
            if row.get("role") and isinstance(row["role"], str):
                own["role"] = row["role"]
            # a tool the table does not know only looks is a tool that changes something: a step that only looks has none
            if tool and accepted and (step.get("action_effect", "read-only") != "read-only"
                                      or danger.recognised(tool, fit.table)):
                own["tool"] = tool
            if "supplied" in step:
                own["text"] = f"{step['supplied']['text']} / {text}"
            step["supplied"] = own
            adopted.append(step["id"])
        if action not in sequence:
            sequence.append(action)
    # the order: what a rule holds stands, and is said; among free steps the supplied order, when accepted
    edges = list(plan["edges"])
    group_of = {s["id"]: s["group"] for s in fit.steps}
    for i, first in enumerate(sequence):
        for second in sequence[i + 1:]:
            for a in by_action[first]:
                for b in by_action[second]:
                    rule = _holds(edges, b["id"], a["id"])
                    if rule is not None:
                        reordered.append({"step": a["id"], "rule": rule, "wanted_before": b["id"],
                                          "supplied": f"{first} before {second}"})
                    elif _holds(edges, a["id"], b["id"]) is None and accepted and not group_of[a["id"]] \
                            and not group_of[b["id"]] and len(new_edges) < CAP_EDGES \
                            and not _classes(fit, b) & (FREE | GATHER) and not _classes(fit, a) & GATHER:
                        edge = {"from": a["id"], "to": b["id"], "kind": "supplied", "rule": "C-order",
                                "why": f"The supplied plan does {first} before {second}, and no rule says otherwise."}
                        new_edges.append(edge)
                        edges.append(edge)
                        ordered.append({"before": a["id"], "after": b["id"]})
    fit.edges += new_edges
    # a step of its own, for what maps to nothing
    first_ends = [f"group:{g['id']}:done" for g in plan["groups"] if g["id"] == "containment"]
    confirm = [s["id"] for s in fit.steps if s["action"] == "confirm-record"]
    loose = [s["id"] for s in fit.steps if s["phase"] == "contain" and not s["group"]]
    rows = []
    for row in unmapped:
        target = f"{UNMAPPED}:{row['pos']}"       # its place in the plan: what the author numbered may repeat
        sid = f"{UNMAPPED}@{target}"
        fit.steps.append({
            "id": sid, "action": UNMAPPED, "target": target, "title": "A step of the supplied plan",
            "phase": "coordinate", "domain": "supplied", "effect": "destructive", "reversible": "no",
            "approver": "incident-lead", "needs": [], "do": row["text"], "breaks": "", "verify": "", "rollback": "",
            "visible": False, "visible_how": "", "procedure": None, "wave": 0, "gate": "two-person", "group": None,
            "after": [], "how": None, "because": [], "evidence": {}, "standing": "suspected", "status": "skeleton",
            "responses": {}, "done": None, "held": False, "restore_before": None,
            "supplied": {"text": row["text"], "cites": list(item.get("cites", [])), "item": item["id"],
                         "state": item["state"], "unmapped": True,
                         **({"why": row["why"]} if row.get("why") else {})}})
        for first in sorted({*confirm, *loose, *first_ends}):
            fit.edges.append({"from": first, "to": sid, "kind": "gate", "rule": "C-supplied",
                              "why": "A step the plan cannot place waits for the record to be confirmed and for "
                                     "containment, and is gated as destructive."})
        rows.append({k: v for k, v in row.items() if k != "pos"} | {"step": sid})
    plan["steps"] = fit.steps
    mapped = set(adopted)
    return {"source_item": item["id"], "state": item["state"], "adopted": sorted(mapped),
            "added_by_rule": sorted(s["id"] for s in fit.steps if s["id"] not in mapped and s["action"] != UNMAPPED),
            "reordered": reordered, "ordered": ordered, "unmapped": rows, "not_planned": not_planned,
            "refused": refused, "conflicts": conflicts}
