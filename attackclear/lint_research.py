"""The invariants of research (design 7.12), written out in code beside lint.py's.

I32: what removes, resets, rebuilds or restores has the binding's runbook, or an approval step directly before it with
research before that. I33: nothing that contains, keeps or looks waits for research or approval, and research waits for
nothing but the naming of what is researched. I39: the plan lists each researched key once, with the request the record
gives, and nothing of the incident is in a request.

Which step needs a procedure and what its key is are worked out here again, without the planner's code for it. The
request's own bytes are rebuilt with request.build from facts whose key must be the one worked out here, and what of
the incident must not be in them is gathered here again.
"""

import re

from . import procedure, request
from .model import ENTITY_KINDS, ModuleRejected

NEEDS = {"remove", "rebuild", "credential-reset", "second-reset", "restore"}
# never wait for research, whatever else they are (design 7.12, I33)
FREE = ("contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
        "locate", "lockout-check")
RESEARCH, APPROVAL, ESTABLISH = "research", "procedure-approval", "establish"
IDENTITY_ROLES = ("identity-provider", "directory")


def _needs(action):
    classes = set(action.classes)
    return action.effect != "read-only" and bool(classes & NEEDS) and not classes & {*FREE, "verify"}


def _slug(text):
    return re.sub(r"[^a-z0-9.]+", "-", str(text or "").lower()).strip("-.")


class _Keys:
    def __init__(self, data):
        self.entities = {row["id"]: (kind, row) for kind in ENTITY_KINDS for row in data.get(kind, [])}
        self.products = sorted(data.get("product", []), key=lambda p: p["id"])

    def about(self, eid):
        return [p for p in self.products if eid in p["about"]]

    def key(self, action, target, eid):
        """"<action>/<product>/<version>[/<of>/<of-version>]" from the record."""
        if target == "incident":
            system = next((p for p in self.about("incident") if p.get("role") in IDENTITY_ROLES), {})
            return f"{action}/{_slug(system.get('name')) or 'unknown'}/{_slug(system.get('version')) or 'unknown'}"
        if eid is None:
            return None
        holder = eid
        while holder is not None and self.entities[holder][0] not in ("device", "user", "resource"):
            row = self.entities[holder][1]
            holder = next((row[k] for k in ("device", "on", "held_on") if row.get(k) in self.entities), None)
        kind, row = self.entities[holder] if holder is not None else (None, {})
        platform = name = version = None
        if kind == "device":
            platform, name, version = row.get("os_type"), row.get("os_name"), row.get("os_version")
        elif kind == "user":
            system = next((p for p in self.about(holder) if p.get("role") in IDENTITY_ROLES), {})
            name, version = system.get("name"), system.get("version")
        elif kind == "resource":
            platform, name = row.get("provider"), row.get("type")
        if str(platform).casefold() == "unknown":
            platform = None
        if kind == "resource" and _slug(name) and platform:
            name = f"{platform} {name}"
        product = _slug(name) or (f"unknown-{_slug(platform)}" if _slug(platform) else "unknown")
        own, planted = self.entities[eid]
        left = {"operating-system", *(IDENTITY_ROLES if own == "user" else ())}
        of = [p for p in self.about(eid) if p.get("role") not in left]
        if not of and own == "persistence" and planted.get("kind") in ("web-shell", "mail-rule") and holder:
            of = [p for p in self.about(holder) if p.get("role") not in left]
        parts = [action, product, _slug(version) or "unknown"]
        if of:
            parts += [_slug(of[0]["name"]) or "unknown", _slug(of[0].get("version")) or "unknown"]
        return "/".join(parts)


def _runbooks(made):
    """{action: {"title", "owner"}} of the binding the plan names, read here."""
    name = made.plan.get("binding")
    if not name:
        return {}
    return {action: {"title": row["runbook"], "owner": row["runbook_owner"]}
            for action, row in made.library.binding(str(name)).get("action", {}).items() if "runbook" in row}


def _directly(made, sid):
    """The nodes directly before a step: its own, and for a member of a group, the group's."""
    group = made.steps[sid].get("group")
    return made.before.get(sid, set()) | (made.before.get(f"group:{group}", set()) if group else set())


def _needing(made):
    """{key: the ids of the steps that wait for it}, and the I32 lines found on the way."""
    keys, out, found = _Keys(made.data), [], {}
    runbooks = _runbooks(made)
    for sid, step in sorted(made.steps.items()):
        action = made.action(sid)
        if action is None or not _needs(action):
            if action is not None and step.get("procedure") is not None:
                out.append(f"I32 {sid} needs no procedure and carries one")
            continue
        if step["action"] in runbooks:
            if step.get("procedure") != {"runbook": runbooks[step["action"]]}:
                out.append(f"I32 {sid} does not carry the binding's runbook as it is")
            continue
        if step.get("procedure") is not None:
            out.append(f"I32 {sid} carries a procedure that nothing here trusts")
        key = keys.key(step["action"], step["target"], made.entity(sid))
        if key is None:
            out.append(f"I32 {sid} needs a procedure and has no key")
        else:
            found.setdefault(key, []).append(sid)
    return found, out


def _of_class(made, name, key):
    return [s for s in made.of_class(name) if made.steps[s]["target"] == f"procedure:{key}"]


def i32(made, needing):
    out = []
    for key, steps in sorted(needing.items()):
        approvals, researched = _of_class(made, APPROVAL, key), _of_class(made, RESEARCH, key)
        for sid in steps:
            waits = [a for a in approvals if a in _directly(made, sid) and not made.done(a)
                     and any(r in made.before[a] for r in researched)]
            if not waits:
                out.append(f"I32 {sid} has no open approval of procedure:{key} directly before it, with research before "
                           f"that, and no runbook")
    for sid in made.of_class(RESEARCH, APPROVAL):
        key = made.steps[sid]["target"].removeprefix("procedure:")
        if key not in needing:
            out.append(f"I32 {sid} is for a procedure that no step needs")
        if made.done(sid):
            out.append(f"I32 {sid} is marked done, and nothing here has an approved procedure")
    return out


def i33(made):
    out = []
    waits = set(made.of_class(RESEARCH, APPROVAL))
    establishing = set(made.of_class(ESTABLISH))
    first = [*made.of_class(*FREE), *(n for n in ("decision:scope-settled", "decision:foothold") if n in made.decisions)]
    for node in sorted(set(first)):
        if late := sorted(waits & made.above(node)):
            out.append(f"I33 {node} waits for research: {', '.join(late)}")
    for sid in made.of_class(RESEARCH):
        step = made.steps[sid]
        if made.action(sid).effect != "read-only" or step.get("gate") != "none":
            out.append(f"I33 {sid}: research reads only, and needs nobody's approval")
        if early := sorted(made.before[sid] - establishing):
            out.append(f"I33 {sid} waits for: {', '.join(early)}")
    return out


def _forbidden(made, bundle):
    """The identity values and aliases of every entity, and the sources' candidates: lower case, letters and digits."""
    values = []
    for _, row in made.entities.values():
        for name in ("hostname", "uid", "ip", "name", "domain", "aliases", "path", "hashes", "url", "location",
                     "account"):
            value = row.get(name)
            values += value if isinstance(value, list) else [value] if value else []
    if bundle is not None:
        values += [c["value"] for c in request.candidates.find(bundle) if c["kind"] != "technique"]
    found = {}
    for value in values:
        words = " ".join(re.findall(r"[a-z0-9]+", str(value).casefold()))
        if len(words) >= 2:
            found.setdefault(words, str(value))
    return found


def i39(made, needing, bundle):
    out = []
    entries = made.plan.get("research")
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and isinstance(e.get("key"), str) and isinstance(e.get("steps"), list)
            for e in entries):
        return ["I39 the plan does not list what is researched"]
    if sorted(e["key"] for e in entries) != sorted(needing):
        out.append(f"I39 the researched keys listed are not those the steps need: {', '.join(sorted(needing))}")
    rules = request.load_rules(made.library.data_dir)
    forbidden = _forbidden(made, bundle)
    versions = "exact"
    if made.plan.get("binding"):
        versions = made.library.binding(str(made.plan["binding"])).get("research", {}).get("versions", "exact")
    keys = _Keys(made.data)
    named = {f["id"]: f.get("technique") for f in made.findings.values()}
    for entry in entries:
        key, steps = entry["key"], needing.get(entry["key"])
        if steps is None:
            continue
        if entry["steps"] != steps:
            out.append(f"I39 {key}: what is listed as waiting for it is not what does")
        if entry.get("request") is None:
            if not entry.get("refused") or entry.get("request_sha256") is not None:
                out.append(f"I39 {key}: no request and no reason why")
            continue
        facts = [procedure.facts(made.record, made.steps[sid]["target"]) for sid in steps]
        if any(procedure.key(made.steps[sid]["action"], f) != key for sid, f in zip(steps, facts)) \
                or any(keys.key(made.steps[sid]["action"], made.steps[sid]["target"], made.entity(sid)) != key
                       for sid in steps) or rules is None:
            out.append(f"I39 {key}: its request cannot be rebuilt from the record")
            continue
        first = dict(facts[0], persistence=sorted({f["persistence"] for f in facts if f["persistence"]}))
        if len({f["platform"] for f in facts}) > 1:
            first["platform"] = None
        numbers = {n for sid in steps for why in made.steps[sid]["because"] for n in (why, named.get(why))
                   if n in made.library.skeletons}
        asked = request.build(key, made.action(steps[0]), first,
                              [{"id": n, "name": made.library.name_of(n)} for n in numbers], rules, versions)
        if (entry["request"], entry.get("request_sha256")) != (asked["id"], asked["sha256"]):
            out.append(f"I39 {key}: the request named is not the one this record gives")
        for table in ("product", "of"):
            for name, text in (asked[table] or {}).items():
                if name == "role" or not text:
                    continue
                said = f" {' '.join(re.findall(r'[a-z0-9]+', text.casefold()))} "
                out += [f"I39 {key}: the request holds {value!r:.80}, which is of the incident"
                        for words, value in sorted(forbidden.items()) if f" {words} " in said]
    return out


def problems(made, bundle=None):
    """made: lint's view of the plan, its record and the library."""
    try:
        needing, out = _needing(made)
        return out + i32(made, needing) + i33(made) + i39(made, needing, bundle)
    except (ModuleRejected, ValueError, LookupError) as error:
        return [f"I32 what research needs cannot be read: {str(error)[:200]}"]
