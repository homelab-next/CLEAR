"""What follows from a record by code alone: contradictions, implied findings, the earliest time, the unknowns.

Nothing here settles anything: both sides of a contradiction stay, an unknown stays unknown, an implied finding is
marked inferred with what it came from.
"""

import datetime
import hashlib
import itertools

from .model import ENTITY_KINDS

# done actions that cut a device off: activity on it afterwards does not fit
ISOLATIONS = ("isolate-host",)
_RANK = {"refuted": 0, "suspected": 1, "probable": 2, "confirmed": 3}
# attributes with one value, and what shows two entries to be about one thing
_ATTRIBUTES = {"device": ("os_type", "function"), "user": ("type",), "resource": ("type",)}


def moment_of(text):
    """The time as a comparable value; None for none and for one that does not say its zone."""
    if not isinstance(text, str) or not text.endswith("Z"):
        return None
    try:
        return datetime.datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError:
        return None


def _contradiction(record, kind, members, why):
    findings = {f["id"]: f for f in record.data.get("finding", [])}
    members = sorted(set(members))
    entities = {e for m in members for e in (findings[m]["about"] if m in findings else [m])}
    return {"id": f"c:{kind}:{'+'.join(members)}", "kind": kind, "between": members,
            "entities": sorted(record.step_target(e) for e in entities), "why": why}


def _standing(record, findings):
    for refuted in (f for f in findings if f["standing"] == "refuted"):
        for other in findings:
            if (other["standing"] == "confirmed" and other["kind"] == refuted["kind"]
                    and set(other["about"]) == set(refuted["about"])
                    # one technique ruled out says nothing about another
                    and (not other.get("technique") or not refuted.get("technique")
                         or other["technique"] == refuted["technique"])):
                yield _contradiction(record, "standing", [other["id"], refuted["id"]],
                                     f"{other['kind']} is both confirmed and refuted")


def _time(record, findings):
    kinds = {row["id"]: kind for kind, row in record.entities()}
    # (the member that says something ended, the device, when)
    ended = [(d["target"], d["target"], moment_of(d.get("time"))) for d in record.data.get("done", [])
             if d["action"] in ISOLATIONS and kinds.get(d["target"]) == "device"]
    ended += [(f["id"], e, moment_of(f.get("time_end") or f.get("time"))) for f in findings
              if f.get("ends") and f["standing"] != "refuted" for e in f["about"] if kinds.get(e) == "device"]
    for member, device, when in ended:
        for later in findings:
            at = moment_of(later.get("time"))
            if (when and at and at > when and device in later["about"] and later["standing"] != "refuted"
                    and not later.get("ends")):
                yield _contradiction(record, "time", [member, later["id"]],
                                     f"{record.step_target(device)} had ended activity before {later['id']}")


def _same_thing(kind, a, b):
    def shared(name):
        return a.get(name) and b.get(name) and a[name].casefold() == b[name].casefold()

    if kind == "user" and a.get("domain") and b.get("domain") and not shared("domain"):
        return False
    names = {"device": ("hostname", "uid"), "user": ("name", "uid"), "resource": ("uid",)}[kind]
    return any(shared(name) for name in names)


def _attribute(record):
    for kind in (k for k in ENTITY_KINDS if k in _ATTRIBUTES):
        for (_, a), (_, b) in itertools.combinations(record.entities(kind), 2):
            if _same_thing(kind, a, b):
                differ = [n for n in _ATTRIBUTES[kind] if a.get(n) and b.get(n) and a[n].casefold() != b[n].casefold()]
                if differ:
                    yield _contradiction(record, "attribute", [a["id"], b["id"]],
                                         f"two values for {', '.join(differ)}")


def contradictions(record):
    """{"id", "kind", "between", "entities", "why"}, sorted by id."""
    findings = sorted(record.data.get("finding", []), key=lambda f: f["id"])
    listed = (_contradiction(record, "listed", row["between"], row["why"])
              for row in sorted(record.data.get("contradiction", []), key=lambda r: r["why"]))
    found = {}
    for entry in itertools.chain(_standing(record, findings), _time(record, findings), _attribute(record), listed):
        if entry["id"] in found and entry["why"] not in found[entry["id"]]["why"]:
            found[entry["id"]]["why"] += f"; {entry['why']}"
        found.setdefault(entry["id"], entry)
    return [found[key] for key in sorted(found)]


def _devices(record, ids):
    """The devices among these entities, or that their processes and files are on."""
    out = set()
    for eid in ids:
        kind, row = record.entity(eid)
        if kind == "device":
            out.add(eid)
        elif row.get("device") or row.get("on"):
            other = row.get("device") or row.get("on")
            if record.entity(other)[0] == "device":
                out.add(other)
    return out


def _of_technique(record, entry):
    """(the findings of one [[technique]] that are not refuted, whether it has any at all)."""
    on = set(entry.get("on", []))
    linked = [f for f in record.data.get("finding", []) if f["id"] in entry.get("findings", [])
              or (f.get("technique") == entry["id"] and (not on or on & set(f["about"])))]
    return [f for f in linked if f["standing"] != "refuted"], bool(linked)


def implied(record, library):
    """Findings the response modules say follow from the record's techniques; sorted by id."""
    known = {(f["kind"], e) for f in record.data.get("finding", []) if f["standing"] == "confirmed" for e in f["about"]}
    logons = record.findings(kind="logged-on")
    found = {}
    for entry in record.techniques():
        technique = library.technique(entry["id"])
        technique.refuse_if_rejected()
        if technique.response is None:
            continue
        live, any_finding = _of_technique(record, entry)
        if any_finding and not live:
            continue                # everything that showed it is refuted
        observed = entry["standing"] == "observed" or any(f["standing"] == "confirmed" for f in live)
        standing = "probable" if observed else "suspected"
        on = set(entry.get("on", []))
        about = on | {e for f in live for e in f["about"]}
        for rule in technique.response.implies:
            if rule["given"] == "standing:observed" and not observed:
                continue
            targets = {}            # entity -> what it follows from
            if rule["about"] == "user":
                for eid in about:
                    if record.entity(eid)[0] == "user":
                        targets[eid] = {f["id"] for f in live if eid in f["about"]}
            else:
                for device in _devices(record, about):
                    behind = {f["id"] for f in live if device in _devices(record, f["about"])}
                    if rule["about"] == "device":
                        targets.setdefault(device, set()).update(behind)
                        continue
                    for logon in logons:
                        if device in logon["about"]:
                            for eid in logon["about"]:
                                if record.entity(eid)[0] == "user":
                                    targets.setdefault(eid, set()).update(behind | {logon["id"]})
            for eid, behind in targets.items():
                if (rule["finding"], eid) in known:
                    continue
                target = record.step_target(eid)
                key = f"i:{rule['finding']}:{target}:{technique.id}"
                entry_ = found.setdefault(key, {"id": key, "kind": rule["finding"], "about": [eid], "target": target,
                                                "standing": standing, "basis": "inferred", "from": [],
                                                "rule": technique.id, "technique": technique.id})
                # a technique given by hand with no finding behind it: what it is on is what it follows from
                entry_["from"] = sorted(set(entry_["from"]) | (behind or on or {eid}))
                entry_["standing"] = max(entry_["standing"], standing, key=_RANK.get)
    return [found[key] for key in sorted(found)]


def earliest(record):
    """The earliest time of a finding at least probable, as written; None if no such finding has a comparable time."""
    times = [(moment, f["time"]) for f in record.findings(least="probable")
             if (moment := moment_of(f.get("time"))) is not None]
    return min(times)[1] if times else None


def unknowns(record, consulted):
    """{"id", "what", "matters_for", "resolve"} for each consulted question with no answer, and each the record lists;
    sorted by id."""
    found = {}
    for question in set(consulted):
        if record.answer(question) == "unknown":
            found[f"u:{question}"] = {"id": f"u:{question}", "what": f"no answer to {question}",
                                      "matters_for": question, "resolve": []}
    for row in record.data.get("unknown", []):
        key = f"u:{row['matters_for']}:{hashlib.sha256(row['what'].encode('utf-8')).hexdigest()[:8]}"
        found[key] = {"id": key, "what": row["what"], "matters_for": row["matters_for"],
                      "resolve": sorted(row.get("resolve", []))}
    return [found[key] for key in sorted(found)]


def out_of_order(record):
    """The done actions the rules must plan again. Filled with the rules (Task 17); nothing is judged before."""
    return []
