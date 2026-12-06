"""What the plan hands on (design 4): to HUNT what to look for, with what and from when; to HARDEN what let it happen
and what is only held for now; to ASSESS what to test again, what to watch and what is still not looked up.

All of it is read from the plan's steps, the record and the responses. Nothing here is new knowledge.
"""

from . import derive

MONITOR_DAYS = 30
EXIT = ("No sign of the attacker on anything watched for the whole period.",
        "Every verification of the plan has passed.",
        "Each temporary measure is lifted, or kept by a named owner.")
# what a hunt can be carried to
HOLDERS = ("device", "user", "resource", "endpoint")
# a technique cited by these alone was not raised by anything watching
SAID_AFTERWARDS = {"hunt-outcome", "report"}


def _live(record, entry):
    """The findings of a technique row that are not refuted, or None where all that showed it is."""
    live, any_finding = derive._of_technique(record.data.get("finding", []), entry)
    return None if any_finding and not live else live


def _observed(entry, live):
    return entry["standing"] == "observed" or any(f["standing"] == "confirmed" for f in live)


def _rows(record):
    """(technique row, its live findings, whether it is observed) of each that still stands."""
    for entry in record.techniques():
        live = _live(record, entry)
        if live is not None:
            yield entry, live, _observed(entry, live)


def _ids(entry, live):
    return {*entry.get("on", []), *(e for f in live for e in f["about"])}


def _targets(record, ids):
    return {record.step_target(e) for e in ids}


def _holders(record, ids):
    """The targets of the devices, accounts, resources and addresses among these, or that they live on."""
    out = set()
    for eid in ids:
        kind, row = record.entity(eid)
        while kind not in HOLDERS:
            holder = row.get("device") or row.get("on") or row.get("held_on")
            if holder is None:
                break
            eid = holder
            kind, row = record.entity(eid)
        if kind in HOLDERS:
            out.add(record.step_target(eid))
    return out


def hunt(plan_steps, record, library, return_to_hunt=False):
    """One row for each hunt of the plan; those that look for the foothold first."""
    seen = {}               # observed technique -> the ids it is on
    for entry, live, observed in _rows(record):
        if observed:
            seen.setdefault(entry["id"], set()).update(_ids(entry, live))
    # a hunt starts from everything the incident is known to hold, wherever the technique was seen
    everything = sorted(record.step_target(row["id"]) for kind in HOLDERS for _, row in record.entities(kind))
    start = derive.earliest(record)
    times = [(derive.moment_of(f["time"]), f["time"]) for f in record.findings() if "time" in f]
    end = max((t for t in times if t[0] is not None), default=(None, None))[1]
    out = []
    for step in plan_steps:
        if not step["target"].startswith("technique:") or step["phase"] != "locate":
            continue
        number = step["target"].removeprefix("technique:")
        carry = {"entities": everything}
        if start is not None:
            carry["from"] = start
        if end is not None:
            carry["to"] = end
        row = {"technique": number, "carry": carry, "why": "locate"}
        if number in seen:
            row.update(why="elsewhere", scope="elsewhere", known_on=sorted(_targets(record, seen[number])))
        elif return_to_hunt:
            row["why"] = "foothold"
        out.append(row)
    return sorted(out, key=lambda r: (r["why"] != "foothold", r["technique"]))


def harden(record, library, steps):
    """(the mitigations of what was observed, those of what is only suspected, the ids of the temporary steps, those of
    them that nothing in the plan lifts)."""
    sure, perhaps = {}, {}
    for entry, live, observed in _rows(record):
        technique = library.technique(entry["id"])
        if technique.response is None:
            continue
        names = {m["id"]: m["name"] for m in technique.mitigations}
        for item in technique.response.harden:
            found = sure if observed else perhaps
            row = found.setdefault(item["mitigation"], {"name": names.get(item["mitigation"], ""), "techniques": set(),
                                                        "where": set(), "weakness": set(), "findings": set()})
            row["techniques"].add(entry["id"])
            row["where"].update(_targets(record, _ids(entry, live)))
            row["weakness"].add(item["weakness"])
            row["findings"].update(f["id"] for f in live)

    def shown(found):
        return [{"mitigation": number, "name": row["name"], "techniques": sorted(row["techniques"]),
                 "where": sorted(row["where"]), "weakness": " ".join(sorted(row["weakness"])),
                 "findings": sorted(row["findings"])} for number, row in sorted(found.items())]

    lifted = {s["target"] for s in steps if "lift" in library.actions[s["action"]].classes}
    temporary = [s for s in steps if "temporary" in library.actions[s["action"]].classes]
    return (shown(sure), shown(perhaps), sorted(s["id"] for s in temporary),
            sorted(s["id"] for s in temporary if s["target"] not in lifted))


def assess(steps, record, library, kinds=None, binding=None, research=()):
    """What to test again, what to watch and for how long, what was seen only afterwards and what is still open.
    kinds: {source id: kind} of the record's sources, or None where they are not to hand."""
    checks = [s for s in steps if "verify" in library.actions[s["action"]].classes]
    def after(target):
        return next((s["id"] for s in sorted(checks, key=lambda s: s["id"])
                     if s["target"] == target or s["target"].endswith("@" + target.partition(":")[2])), None)

    # every verification of the plan, and what each response says to test again
    claims, cited = {(s["target"], s["title"], s["id"]) for s in checks}, {}
    for entry, live, observed in _rows(record):
        if not observed:
            continue
        places = cited.setdefault(entry["id"], set())
        places.update(entry.get("at", []))
        places.update(at for f in live if f.get("technique") == entry["id"] for at in f.get("at", []))
        response = library.technique(entry["id"]).response
        for item in response.assess if response else ():
            for target in _holders(record, _ids(entry, live)) or {"incident"}:
                claims.add((target, item["claim"], after(target)))

    undetected = None if kinds is None else sorted(
        number for number, places in cited.items()
        if places and {kinds.get(at.partition(":")[0]) for at in places} <= SAID_AFTERWARDS)
    watched = {s["target"] for s in steps if "monitor" in library.actions[s["action"]].classes}
    contained = {s["target"] for s in steps if "contain" in library.actions[s["action"]].classes}
    return {
        "claims": [{"claim": claim, "target": target, "after_step": sid}
                   for target, claim, sid in sorted(claims, key=lambda c: (c[0], c[1], c[2] or ""))],
        "undetected": undetected,
        "monitor": {"days": (binding or {}).get("defaults", {}).get("monitor_days", MONITOR_DAYS),
                    "exit": list(EXIT), "watched": sorted(watched),
                    # held by the plan and watched by no step of it
                    "also_watch": sorted(t for t in contained - watched if t.startswith(("user:", "endpoint:")))},
        "open_research": [{"key": r["key"], "steps": r["steps"]} for r in research if r["state"] != "approved"],
    }


def build(steps, record, library, kinds=None, binding=None, research=(), return_to_hunt=False):
    """The plan's "handover"."""
    mitigations, perhaps, temporary, kept = harden(record, library, steps)
    found = assess(steps, record, library, kinds, binding, research)
    open_research = found.pop("open_research")
    return {"hunt": hunt(steps, record, library, return_to_hunt), "harden": mitigations, "if_confirmed": perhaps,
            "temporary": temporary, "temporary_with_no_lift": kept, "assess": found, "open_research": open_research}
