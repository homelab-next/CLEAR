"""What follows from a record by code alone: contradictions, implied findings, the earliest time, the unknowns.

Nothing here settles anything: both sides of a contradiction stay, an unknown stays unknown, an implied finding is
marked inferred with what it came from.
"""

import datetime
import hashlib
import itertools
import re

from .model import ENTITY_KINDS, FINDING_STATES

# done actions that cut a device off: activity on it afterwards does not fit
ISOLATIONS = ("isolate-host",)
# the kinds of finding that say something was done to the environment: any of them could be where it all began
_COMPROMISE = (*FINDING_STATES, "executed")
_RANK = {"refuted": 0, "suspected": 1, "probable": 2, "confirmed": 3}
# attributes with one value, and what shows two entries to be about one thing
_ATTRIBUTES = {"device": ("os_type", "os_name", "os_version", "os_build", "function"), "user": ("type",), "resource": ("type",)}


# the account of the directory service itself, which a record has no type for: told by its own name (never an alias),
# in ASCII only, and by a domain or the relative id 502
_DIRECTORY_NAME = re.compile(r"krbtgt(_[0-9]+)?", re.ASCII | re.IGNORECASE)
_DIRECTORY_SID = re.compile(r"S-1-5-21(-[0-9]+){3}-502", re.ASCII)


def called_krbtgt(row):
    """Whether an account's own name is krbtgt (or krbtgt_<number>), with or without a domain before it."""
    name = row.get("name")
    return isinstance(name, str) and _DIRECTORY_NAME.fullmatch(name.rpartition("\\")[2]) is not None


def directorys_own(row):
    """Whether it is the directory service's own: so called, and of a domain or of relative id 502. A local account
    (krbtgt@host, .\\krbtgt) is not."""
    if not called_krbtgt(row):
        return False
    before = row["name"].rpartition("\\")[0]
    domain = before or row.get("domain", "")
    return before != "." and (domain not in ("", ".") or _DIRECTORY_SID.fullmatch(row.get("uid", "")) is not None)


def directory_account(row):
    """How an account is handled where it may be the directory service's own, which is never disabled, revoked or reset
    as one account among others (docs/notes.md):
      "writable"  the domain's own: its secret is changed by the rotation of the directory's secrets
      "unplaced"  a read-only controller's (krbtgt_<number>), an account of that name that cannot be placed, or the
                  relative id 502 under another name: nothing here is written for it, a person decides
      None        an ordinary account, a local one of that name included"""
    if directorys_own(row):
        return "unplaced" if "_" in row["name"].rpartition("\\")[2] else "writable"
    local = "." in (row.get("domain"), str(row.get("name", "")).rpartition("\\")[0])
    if (called_krbtgt(row) and not local) or _DIRECTORY_SID.fullmatch(row.get("uid", "")):
        return "unplaced"
    return None


def directory_lost(record, implied=()):
    """{id of the domain's own directory account: the findings, at least probable, that it is compromised or its
    secret exposed}."""
    own = {row["id"] for _, row in record.entities("user") if directory_account(row) == "writable"}
    found = {}
    for finding in (*record.findings(least="probable"),
                    *(f for f in implied if _RANK[f["standing"]] >= _RANK["probable"])):
        if finding["kind"] in ("compromised", "credential-exposed"):
            for eid in own & set(finding["about"]):
                found.setdefault(eid, set()).add(finding["id"])
    return found


def moment_of(text):
    """The time as a comparable value; None for none and for one that does not say its zone."""
    if not isinstance(text, str) or not text.endswith("Z"):
        return None
    try:
        return datetime.datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError:
        return None


def _labelled(record, text):
    """Free text of the record is labelled when a model proposed the record: it is the model's wording, not a finding."""
    return f"(model text) {text}" if record.data.get("proposed_by") else text


def _contradiction(record, findings, kind, members, why):
    """findings: every finding of the record, by id."""
    members = sorted(set(members))
    entities = {e for m in members for e in (findings[m]["about"] if m in findings else [m])}
    return {"id": f"c:{kind}:{'+'.join(members)}", "kind": kind, "between": members,
            "entities": sorted(record.step_target(e) for e in entities), "why": why}


def _standing(record, by_id):
    confirmed = {}
    for finding in by_id.values():
        if finding["standing"] == "confirmed":
            confirmed.setdefault((finding["kind"], frozenset(finding["about"])), []).append(finding)
    for refuted in (f for f in by_id.values() if f["standing"] == "refuted"):
        for other in confirmed.get((refuted["kind"], frozenset(refuted["about"])), []):
            # one technique ruled out says nothing about another
            if not other.get("technique") or not refuted.get("technique") or other["technique"] == refuted["technique"]:
                yield _contradiction(record, by_id, "standing", [other["id"], refuted["id"]],
                                     f"{other['kind']} is both confirmed and refuted")


def _time(record, by_id, data):
    kinds = {row["id"]: kind for kind, row in record.entities()}
    # (the member that says something ended, the device, when)
    ended = [(d["target"], d["target"], moment_of(d.get("time"))) for d in data.get("done", [])
             if d["action"] in ISOLATIONS and kinds.get(d["target"]) == "device"]
    ended += [(f["id"], e, moment_of(f.get("time_end") or f.get("time"))) for f in by_id.values()
              if f.get("ends") and f["standing"] != "refuted" for e in f["about"] if kinds.get(e) == "device"]
    later = {}              # device -> (when, id) of what it did that has not ended
    for finding in by_id.values():
        at = moment_of(finding.get("time"))
        if at and finding["standing"] != "refuted" and not finding.get("ends"):
            for eid in finding["about"]:
                later.setdefault(eid, []).append((at, finding["id"]))
    # one ending per device says it all: the earliest
    first = {}
    for member, device, when in sorted((e for e in ended if e[2]), key=lambda e: (e[2], e[0])):
        first.setdefault(device, (member, when))
    for device, (member, when) in sorted(first.items()):
        for at, other in later.get(device, []):
            if at > when:
                yield _contradiction(record, by_id, "time", [member, other],
                                     f"{record.step_target(device)} had ended activity before {other}")


def _same_thing(kind, a, b):
    def shared(name):
        return a.get(name) and b.get(name) and a[name].casefold() == b[name].casefold()

    if kind == "user" and a.get("domain") and b.get("domain") and not shared("domain"):
        return False
    names = {"device": ("hostname", "uid"), "user": ("name", "uid"), "resource": ("uid",)}[kind]
    return any(shared(name) for name in names)


def _attribute(record, by_id):
    for kind in (k for k in ENTITY_KINDS if k in _ATTRIBUTES):
        for (_, a), (_, b) in itertools.combinations(record.entities(kind), 2):
            if _same_thing(kind, a, b):
                differ = [n for n in _ATTRIBUTES[kind] if a.get(n) and b.get(n) and a[n].casefold() != b[n].casefold()]
                if differ:
                    yield _contradiction(record, by_id, "attribute", [a["id"], b["id"]],
                                         f"two values for {', '.join(differ)}")


def disputed_identity(record, implied=()):
    """{directory device or directory account id: the findings that say it is taken}, where the record also says the
    identity plane is not compromised. A device is compromised when it, or anything living on it, is at least probably so, whether the record
    says it or a technique implies it (implied: from implied())."""
    if record.answer("identity_plane_compromised") != "no":
        return {}
    directories = {eid["id"] for _, eid in record.entities("device") if eid.get("function") == "directory"}
    living = {row["id"]: row.get("device") or row.get("on") or row.get("held_on") for _, row in record.entities()}
    found = directory_lost(record, implied)
    for finding in (*record.findings(least="probable"),
                    *(f for f in implied if _RANK[f["standing"]] >= _RANK["probable"])):
        if finding["kind"] in ("compromised", "malicious", "persistence-present", "executed"):
            for eid in finding["about"]:
                for device in directories & {eid, living.get(eid)}:
                    found.setdefault(device, set()).add(finding["id"])
    return found


def _disputes(record, implied):
    for device, members in disputed_identity(record, implied).items():
        target = record.step_target(device)
        what = "the directory's own account and is taken" if record.entity(device)[0] == "user" \
            else "a directory and is compromised"
        yield {"id": f"c:answer:{target}", "kind": "answer", "between": sorted(members), "entities": [target],
               "why": f"{target} is {what}, yet identity_plane_compromised is answered no"}


def contradictions(record, implied=()):
    """{"id", "kind", "between", "entities", "why"}, sorted by id. implied: what implied() returns, so that a compromise
    only a technique tells of is disputed too."""
    data = record.data
    by_id = {f["id"]: f for f in sorted(data.get("finding", []), key=lambda f: f["id"])}
    listed = (_contradiction(record, by_id, "listed", row["between"], _labelled(record, row["why"]))
              for row in sorted(data.get("contradiction", []), key=lambda r: r["why"]))
    found = {}
    for entry in itertools.chain(_standing(record, by_id), _time(record, by_id, data), _attribute(record, by_id),
                                 listed, _disputes(record, implied)):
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


def _of_technique(findings, entry):
    """(the findings of one [[technique]] that are not refuted, whether it has any at all)."""
    on = set(entry.get("on", []))
    named = set(entry.get("findings", []))
    linked = [f for f in findings if f["id"] in named
              or (f.get("technique") == entry["id"] and (not on or on & set(f["about"])))]
    return [f for f in linked if f["standing"] != "refuted"], bool(linked)


def implied(record, library):
    """Findings the response modules say follow from the record's techniques; sorted by id."""
    findings = record.data.get("finding", [])
    known = {(f["kind"], e) for f in findings if f["standing"] == "confirmed" for e in f["about"]}
    logons = record.findings(kind="logged-on")
    found = {}
    for entry in record.techniques():
        technique = library.technique(entry["id"])
        technique.refuse_if_rejected()
        if technique.response is None:
            continue
        live, any_finding = _of_technique(findings, entry)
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


# how many of year, month, day, hour, minute, second a stated precision vouches for
_PRECISIONS = {"year": 1, "month": 2, "day": 3, "hour": 4, "minute": 5, "second": 6}
_PARTS = re.compile(r"([0-9]{4})(?:-([0-9]{2})(?:-([0-9]{2})(?:[T ]([0-9]{2})(?::([0-9]{2})(?::([0-9]{2}))?)?)?)?)?")


def _earliest_it_can_mean(time, precision):
    """(moment, text) of the earliest a time can mean, or None where that cannot be told."""
    if precision is None:
        moment = moment_of(time)
        return None if moment is None else (moment, time)
    kept = _PRECISIONS.get(precision.strip().lower())
    found = _PARTS.match(time)
    if kept is None or not found:
        return None
    parts = [int(p) for p in found.groups() if p is not None]
    # no zone told, or another than Z: it may be local time anywhere, so only the date is trusted, and the day before
    # what it starts bounds it
    unzoned = not re.fullmatch(r"(\.[0-9]+)?Z", time[found.end():])
    kept = min(kept, 3) if unzoned else kept
    if len(parts) < kept:
        return None
    year, month, day, hour, minute, second = parts[:kept] + [1, 1, 0, 0, 0][kept - 1:]
    try:
        moment = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
        if unzoned:
            moment -= datetime.timedelta(days=1)
    except (ValueError, OverflowError):
        return None
    return moment, moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def earliest(record):
    """What every compromise the record tells of, however weakly (not refuted), is no earlier than: the exact time as
    written, or the start of what a coarser time states. None if there is no time, one that cannot be bounded, or a
    compromise with no time at all (a person then chooses)."""
    found = record.findings(least="suspected")
    times = [_earliest_it_can_mean(f["time"], f.get("time_precision")) for f in found if "time" in f]
    untimed = any("time" not in f and f["kind"] in _COMPROMISE for f in found)
    return None if untimed or not times or None in times else min(times)[1]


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
        found[key] = {"id": key, "what": _labelled(record, row["what"]), "matters_for": row["matters_for"],
                      "resolve": sorted(row.get("resolve", []))}
    return [found[key] for key in sorted(found)]
