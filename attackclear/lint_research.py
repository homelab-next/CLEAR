"""The invariants of research (design 7.12), written out in code beside lint.py's.

I32: what removes, resets, rebuilds or restores has the binding's runbook, a procedure approved for it, or an open
approval step directly before it with research before that. I33: nothing that contains, keeps or looks waits for research or approval, and research waits for
nothing but the naming of what is researched. I39: the plan lists each researched key once, with the request the record
gives, and nothing of the incident is in a request.

Which step needs a procedure and what its key is are worked out here again, without the planner's code for it. The
request's own bytes are rebuilt with request.build from facts whose key must be the one worked out here, and what of
the incident must not be in them is gathered here again.

I34 to I38 and I42 are of a procedure a plan carries: the folder is read again here, through answer, trust, danger
and approval and never through the planner's store, and who approved, what the excerpts say, the levels, the labels and
the values are worked out again.
"""

import datetime
import hashlib
import json
import re
import tomllib
import unicodedata
from pathlib import Path

from . import answer, approval, danger, procedure, reference as command_reference, request, sources, trust
from .model import EFFECTS, ENTITY_KINDS, REVERSIBLE, ModuleRejected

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
        if of and own == "persistence" and planted.get("kind") in ("web-shell", "mail-rule") and kind == "user":
            # a mail rule is the mail product's: the identity provider that holds the account is not in its key
            product, version, of = _slug(of[0]["name"]) or "unknown", of[0].get("version"), []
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
        key = keys.key(step["action"], step["target"], made.entity(sid))
        if key is None:
            out.append(f"I32 {sid} needs a procedure and has no key")
        else:
            found.setdefault(key, []).append(sid)
            if step.get("procedure") is not None and key not in made.approved:
                out.append(f"I32 {sid} carries a procedure that nothing here trusts")
            if step.get("procedure") is None and key in made.approved:
                out.append(f"I32 {sid} does not carry the approved procedure of {key}")
    return found, out


def _of_class(made, name, key):
    return [s for s in made.of_class(name) if made.steps[s]["target"] == f"procedure:{key}"]


def i32(made, needing):
    out = []
    for key, steps in sorted(needing.items()):
        approvals, researched = _of_class(made, APPROVAL, key), _of_class(made, RESEARCH, key)
        for sid in steps:
            waits = [a for a in approvals if a in _directly(made, sid) and made.done(a) == (key in made.approved)
                     and any(r in made.before[a] for r in researched)]
            if not waits:
                out.append(f"I32 {sid} has no open approval of procedure:{key} directly before it, with research before "
                           f"that, and no runbook")
    for sid in made.of_class(RESEARCH, APPROVAL):
        key = made.steps[sid]["target"].removeprefix("procedure:")
        if key not in needing:
            out.append(f"I32 {sid} is for a procedure that no step needs")
        if made.done(sid) and key not in made.approved:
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


def _versions(made):
    if not made.plan.get("binding"):
        return "exact"
    return made.library.binding(str(made.plan["binding"])).get("research", {}).get("versions", "exact")


def _asked(made, keys, key, steps, rules, versions):
    """The request this record gives for a key and the steps that wait for it, or None."""
    facts = [procedure.facts(made.record, made.steps[sid]["target"]) for sid in steps]
    if any(procedure.key(made.steps[sid]["action"], f) != key for sid, f in zip(steps, facts)) \
            or any(keys.key(made.steps[sid]["action"], made.steps[sid]["target"], made.entity(sid)) != key
                   for sid in steps) or rules is None:
        return None
    first = dict(facts[0], persistence=sorted({f["persistence"] for f in facts if f["persistence"]}))
    if len({f["platform"] for f in facts}) > 1:
        first["platform"] = None
    named = {f["id"]: f.get("technique") for f in made.findings.values()}
    numbers = {n for sid in steps for why in made.steps[sid]["because"] for n in (why, named.get(why))
               if n in made.library.skeletons}
    return request.build(key, made.library.actions[made.steps[steps[0]]["action"]], first,
                         [{"id": n, "name": made.library.name_of(n)} for n in numbers], rules, versions)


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
    versions = _versions(made)
    keys = _Keys(made.data)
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
        asked = _asked(made, keys, key, steps, rules, versions)
        if asked is None:
            out.append(f"I39 {key}: its request cannot be rebuilt from the record")
            continue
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


# --- what a plan says is approved ---

_name = approval.person


def _holds_all(made, sid, key):
    """Why the record does not say enough of what a step acts on for any version to cover it, or the version it says."""
    eid = made.entity(sid)
    parts = key.split("/")[1:]
    if made.kind(eid) == "resource" or (eid is not None and made.kind(made.host(eid)) == "resource"):
        return None if not parts[0].startswith("unknown") and not parts[2:3] == ["unknown"] else "the product"
    if any(part == "unknown" or part.startswith("unknown-") for part in parts):
        return "the product and its version"
    if made.kind(eid) == "device" or made.kind(made.host(eid)) == "device":
        device = made.entities[eid if made.kind(eid) == "device" else made.host(eid)][1]
        if str(device.get("os_type", "unknown")).casefold() == "unknown":
            return "the platform"
    return None


def _own_values(made, sid, placeholders):
    eid = made.entity(sid)
    if eid is None:
        return {}
    kind, row = made.entities[eid]
    host = made.host(eid)
    device = eid if kind == "device" else host if made.kind(host) == "device" else None
    out = {}
    for name, of_kind, field in (("account", "user", "name"), ("file_path", "file", "path"),
                                 ("persistence_name", "persistence", "name"), ("resource", "resource", "uid"),
                                 ("dataset", "dataset", "name")):
        if kind == of_kind and row.get(field):
            out[name] = f"{row['domain']}\\{row[field]}" if kind == "user" and row.get("domain") else row[field]
    if device is not None:
        found = made.entities[device][1]
        out["device"] = found.get("hostname") or found.get("uid") or next(iter(found.get("ip", [])), None)
    return {name: str(value) for name, value in out.items() if name in placeholders and value}


def _opened(found, checked):
    """The cited web sources of a level that a person must say they opened, from the levels worked out here."""
    cited = {at.partition(":")[0] for _, _, row in answer.rows(found) for at in row.get("at", [])}
    return sorted(sid for sid in cited if checked["levels"].get(sid) in ("vendor", "authority", "established"))


def _foreign(research):
    """The sources one of whose cited spans holds a letter that is not ASCII, found here again."""
    out = set()
    for _, _, row in answer.rows(research.answer):
        for at in row.get("at", []):
            if any(ord(c) > 127 and unicodedata.category(c)[0] in "LMN" for c in answer.excerpt(research, at)):
                out.add(at.partition(":")[0])
    return sorted(out)


def _approved_by(made, research, rows, action, checked, models, unverified=None, record_id=None):
    """I34, stated here again: (the version, the names, the rows that approve it) of the rows that approve this procedure
    for this request; (None, set(), []) where they do not."""
    digest, found = answer.sha256(research), research.answer
    never = {_name(found.get("researcher", "")), *(_name(p.get("retrieved_by", "")) for p in
                                                    research.provenance.values()),
             *(_name(p.get("by", "")) for p in research.provenance.values() if p.get("origin") == "local"),
             *(_name(m) for m in (*models, *made.data.get("proposed_by", []))), ""}
    followed = {c["id"]: c["followed"] for c in found.get("conflict", [])}
    commands = [f"{table}-{row.get('n', number)}" for table in ("step", "verification", "rollback")
                for number, row in enumerate(found.get(table, []), 1) if "command" in row]
    asserted = {row["n"]: row["by"] for row in found.get("step", []) if row.get("basis") == "asserted"}
    unverified = set(commands) if unverified is None else unverified
    said = {*(f"unverified:{n}" for n in commands if n in unverified), *(f"gap:{g['item']}" for g in found.get("gap", [])),
            *checked["danger"], *(f"local:{s}" for s in checked["local"]),
            *(f"opened:{sid}" for sid in _opened(found, checked)), *(f"foreign:{sid}" for sid in _foreign(research)),
            *(f"asserted:step-{n}:{_name(by)}" for n, by in asserted.items()),
            *(f"danger:{c}:step-{n}" for n in asserted for c in checked["classes"].get(n, [])
              if c in danger.DEFENCE)}
    good = [row for row in rows
            if row["procedure_sha256"] == digest and row["request_sha256"] == checked["request_sha256"]
            and row["record_id"] == (made.data["id"] if record_id is None else record_id)
            and _name(row["by"]) not in never and row["role"] in (action.approver, "incident-lead")
            and row["version"] in checked["versions"] and said <= set(row["acknowledged"])
            and set(checked["flagged"]) <= set(row["cleared"])
            and all(f"{c}={p}" in row["chose"] for c, p in followed.items())
            # the one predicate of the planner: a row that it rejects approves nothing here either
            and not approval._row_problems(research, row, action, checked, (*models, *made.data.get("proposed_by", [])))]
    # the same rule as the planner's (approval.counted): a step a person asserts is that person's own act, in a row of
    # their own, and that person is neither of the two who approve the action
    two = bool(unverified or found.get("gap") or checked["danger"] or checked["local"] or asserted or followed) \
        or action.effect == "destructive" or action.reversible != "yes" \
        or any(e == "destructive" or r != "yes" for e, r in checked["floors"].values())
    own = {_name(n) for n in asserted.values()}
    for version in sorted({row["version"] for row in good}):
        these = [row for row in good if row["version"] == version]
        names = {_name(row["by"]) for row in these}
        if not all(any(_name(row["by"]) == _name(by) and f"step-{n}" in row.get("asserted", []) for row in these)
                   for n, by in asserted.items()):
            continue
        routine = [row for row in these if _name(row["by"]) not in own]
        firsts = {_name(row["by"]) for row in routine if row["role"] == action.approver}
        leads = {_name(row["by"]) for row in routine if row["role"] == "incident-lead"}
        enough = any(a != b for a in firsts for b in leads) if two else bool(firsts)
        if enough:
            return version, names, sorted(these, key=lambda r: (r["date"], r["by"], r["role"]))
    return None, set(), []


# --- a library revision, read here again ---

def _in(version, spec):
    """Whether a version is one of a list of exact versions, "12.*" and closed ranges "12.0..12.9", by parts as
    numbers. Written here again, beside the library's own."""
    def parts(text):
        return [int(p) if p.isdigit() else p for p in re.split(r"[.-]", text)] if re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]*", text or "") else None
    have = parts(version) if isinstance(version, str) else None
    if have is None or not isinstance(spec, list):
        return False
    for item in spec:
        if not isinstance(item, str):
            continue
        if ".." in item:
            low, high = (parts(x) for x in item.split("..", 1))
            if low and high and all(isinstance(a, int) for a in low + high + have) and low <= have <= high:
                return True
        elif item.endswith(".*"):
            head = parts(item[:-2])
            if head and have[:len(head)] == head and len(have) > len(head):
                return True
        elif parts(item) == have:
            return True
    return False


def _revision(where, digest):
    """(research, request, key, rev, records dir, records file name) of the library revision that is exactly this
    answer, or None."""
    root = where.get("library")
    folder = Path(root, "procedures") if root is not None else None
    if folder is None or folder.is_symlink() or not folder.is_dir():
        return None
    files = sorted(folder.glob("*.toml"))
    if len(files) > 2000:
        return None
    for file in files:
        if file.is_symlink() or not file.is_file():
            continue
        try:
            data = tomllib.loads(sources.read_regular(file, 400_000).decode("utf-8"))
            key, rev = data.pop("key", None), data.pop("rev", None)
            data.pop("supersedes", None)
            if not isinstance(key, str) or not isinstance(rev, int) or file.stem != f"{key.replace('/', '--')}--r{rev}" \
                    or data.get("schema") != answer.SCHEMA:
                continue
            research = answer.Research(file.with_suffix(""), answer=data)
            if answer.sha256(research) != digest:
                continue
            asked = json.loads(sources.read_regular(file.with_suffix("") / "request.json", 400_000).decode("utf-8"))
            if asked.get("sha256") != data.get("request_sha256") or asked.get("id") != data.get("request"):
                continue
            body = {k: v for k, v in asked.items() if k not in ("id", "sha256")}
            again = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False,
                                              separators=(",", ":")).encode("utf-8")).hexdigest()
            if again != asked.get("sha256"):
                continue            # request.json was edited: what it says is not what was approved
            return research, asked, key, rev, Path(root, "records", "procedures"), f"{key.replace('/', '-')}.toml"
        except (ValueError, OSError, LookupError, TypeError, tomllib.TOMLDecodeError):
            continue
    return None


def _failed_use(where, key, rev, digest):
    """Why this revision is not to be carried because of what was recorded of its use, or None: its own last use failed
    (or broke something unlisted) with no verified use after it, or a higher revision of the family failed in use and
    nobody approved this one again afterwards."""
    root = where.get("library")
    folder = Path(root, "procedures")

    def rows_of(other_key, table):
        path = Path(root, "records", "procedures", f"{other_key.replace('/', '-')}.toml")
        try:
            found = tomllib.loads(sources.read_regular(path, 400_000).decode("utf-8")).get(table, [])
        except (ValueError, OSError, tomllib.TOMLDecodeError):
            return []
        return [r for r in found if isinstance(r, dict)]

    def failed_days(other_key, other_digest):
        return [r.get("date", "") for r in rows_of(other_key, "use")
                if r.get("sha256") == other_digest and r.get("outcome") in ("failed", "broke-unlisted")]

    uses = [r.get("outcome") for r in rows_of(key, "use") if r.get("sha256") == digest]
    bad = max((i for i, o in enumerate(uses) if o in ("failed", "broke-unlisted")), default=-1)
    if bad > max((i for i, o in enumerate(uses) if o == "verified"), default=-1):
        return "its last recorded use failed"
    parts = key.split("/")
    own = [r.get("date", "") for r in rows_of(key, "approval") if r.get("procedure_sha256") == digest]
    for file in sorted(folder.glob("*.toml"))[:2000]:
        try:
            data = tomllib.loads(sources.read_regular(file, 400_000).decode("utf-8"))
            other_key, other_rev = data.pop("key", None), data.pop("rev", None)
            other = other_key.split("/")
            if not isinstance(other_rev, int) or other_rev <= rev or data.get("schema") != answer.SCHEMA \
                    or [other[0], other[1:2], other[3:4]] != [parts[0], parts[1:2], parts[3:4]]:
                continue
            data.pop("supersedes", None)
            days = failed_days(other_key, answer.sha256(answer.Research(file.with_suffix(""), answer=data)))
        except (ValueError, OSError, LookupError, TypeError, AttributeError, tomllib.TOMLDecodeError):
            continue
        if days and not any(day > max(days) for day in own):
            return f"a higher revision (r{other_rev}) failed in use, and nobody approved this one again"
    return None


def _renewed(directory, name, digest):
    """The latest day a re-reading of the sources found nothing changed, from the records file, or None."""
    path = Path(directory, name)
    try:
        rows = tomllib.loads(sources.read_regular(path, 400_000).decode("utf-8")).get("recheck", [])
    except (ValueError, OSError, tomllib.TOMLDecodeError):
        return None
    days = []
    for r in rows:
        if not (isinstance(r, dict) and r.get("sha256") == digest and r.get("changed") == []
                and isinstance(r.get("date"), str)):
            continue
        try:
            day = datetime.date.fromisoformat(r["date"][:10])
            if isinstance(r.get("retrieved"), str):       # it counts only up to the day after its newest capture
                day = min(day, datetime.date.fromisoformat(r["retrieved"][:10]) + datetime.timedelta(days=1))
        except ValueError:
            continue
        days.append(day.isoformat())
    return max(days) if days else None


def _carried(made, sid, taken, research, checked):
    """I35 to I38: what one step carries, against the folder read here."""
    out, found = [], research.answer
    rows = {row["n"]: row for row in found.get("step", [])}
    steps = taken.get("steps", [])
    if [s.get("n") for s in steps] != sorted(rows):
        return [f"I35 {sid}: the steps of the procedure are not the answer's"]
    for shown in steps:
        row = rows[shown["n"]]
        if any(shown.get(k) != row.get(k) for k in ("do", "command", "shell", "basis", "by")) \
                or shown.get("at") != row.get("at", []) \
                or [e.get("at") for e in shown.get("excerpt", [])] != row.get("at", []):
            out.append(f"I35 {sid}: procedure step {shown['n']} is not what the answer says and cites")
            continue
        for excerpt in shown["excerpt"]:
            place = excerpt["at"].partition(":")[0]
            if excerpt.get("text") != answer.excerpt(research, excerpt["at"]):
                out.append(f"I35 {sid}: the excerpt of {excerpt['at']} is not what the capture says")
            if excerpt.get("level") != checked["levels"].get(place) \
                    or excerpt.get("host") != trust.host(research.provenance.get(place, {})):
                out.append(f"I36 {sid}: the level or host of {excerpt['at']} is not what its address gives")
        effect, reversible = checked["floors"][shown["n"]]
        for name, scale, least in (("effect", EFFECTS, effect), ("reversible", REVERSIBLE, reversible)):
            if shown.get(name) not in scale or scale.index(shown[name]) < scale.index(least) \
                    or scale.index(shown[name]) < scale.index(row[name]):
                out.append(f"I37 {sid}: procedure step {shown['n']} says less than the screen does of {name}")
    for name, table in (("verification", "verification"), ("rollback", "rollback"),
                        ("prerequisites", "prerequisite")):
        if [(r.get("text"), r.get("command")) for r in taken.get(name, [])] \
                != [(r.get("text"), r.get("command")) for r in found.get(table, [])]:
            out.append(f"I35 {sid}: its {name} is not the answer's")
    if taken.get("automated") is not False:
        out.append(f"I37 {sid}: a procedure with no verified use is never automated")
    commands = [r.get("command") for name in ("steps", "verification", "rollback") for r in taken.get(name, [])
                if r.get("command")]
    own = [str(row.get(k)) for _, row in made.entities.values() for k in ("hostname", "name", "path", "uid")
           if row.get(k)]
    words = [(value, f" {' '.join(re.findall(r'[a-z0-9]+', value.casefold()))} ") for value in own]
    for command in commands:
        said = f" {' '.join(re.findall(r'[a-z0-9]+', re.sub(r'[{][a-z_]+[}]', ' ', command).casefold()))} "
        out += [f"I38 {sid}: a command holds {value!r:.80}, which is a value of the incident"
                for value, found_ in words if len(found_) > 4 and found_ in said]
    return out


def _excerpts(research, checked, row):
    out = []
    for at in row.get("at", []):
        place = at.partition(":")[0]
        source = research.provenance.get(place, {})
        out.append({"at": at, "text": answer.excerpt(research, at), "level": checked["levels"].get(place),
                    "host": trust.host(source), "url": source.get("url"), "retrieved": source.get("retrieved")})
    return out


def _systems(research, found_, where):
    """{"<product>/<version>": {step label: the result}} of every command of the answer on each distinct system among
    the facts, from the reference as the linter reads it itself."""
    reference = where.get("reference") or command_reference.Reference(None)
    effects = where.get("effects") or command_reference.load_effects()
    out = {}
    for f in found_:
        product, version = f["product"] or "unknown", f["version"] or "unknown"
        out.setdefault(f"{product}/{version}", {label: command_reference.check(
            row["command"], row.get("shell", "other"), product, version, reference, effects)["result"]
            for label, row in command_reference.labels(research.answer)})
    return out


def _expected(research, checked, key, digest, version, used, systems=None, origin="incident", rev=None):
    """What a plan carries of this approved answer, written out from the folder alone: the parts that I35 to I38 do not
    each look at are all in it."""
    found = research.answer
    names = {}
    for row in used:
        names[_name(row["by"])] = row
    chose = dict(item.partition("=")[::2] for item in used[0]["chose"]) if used else {}

    def table(name, *keys):
        return [{**{k: row.get(k) for k in keys}, "excerpt": _excerpts(research, checked, row)}
                for row in found.get(name, [])]

    steps = []
    for row in found.get("step", []):
        effect, reversible = checked["floors"][row["n"]]
        by_system = {name: found_[f"step-{row['n']}"] for name, found_ in sorted((systems or {}).items())} \
            if "command" in row else None
        steps.append({"n": row["n"], "do": row["do"], "command": row.get("command"), "shell": row.get("shell"),
                      "effect": effect, "reversible": reversible, "breaks": row.get("breaks"),
                      "visible": row.get("visible", False), "basis": row.get("basis"), "by": row.get("by"),
                      "at": row.get("at", []), "excerpt": _excerpts(research, checked, row),
                      "danger": checked["classes"].get(row["n"], []),
                      "check": procedure.worst_check(by_system) if by_system else None, "check_by_system": by_system})
    return {
        "key": key, "sha256": digest, "state": "approved", "origin": origin,
        **({"rev": rev} if origin != "incident" else {}),
        "applies": {k: found["applies"].get(k, []) for k in ("product", "versions", "not_for")},
        "approved": {"by": sorted(r["by"] for r in names.values()), "date": max((r["date"] for r in names.values()),
                                                                                   default=None),
                     "version": version},
        "prerequisites": table("prerequisite", "text", "tool", "hash"), "steps": steps,
        "verification": table("verification", "text", "command", "shell"),
        "rollback": table("rollback", "of", "text", "command", "shell"),
        "breaks": table("breaks", "text"), "blind": table("blind", "text"),
        "conflicts": [{"id": c["id"], "about": c["about"], "chosen": chose.get(c["id"]),
                       "positions": [{"id": p["id"], "says": p["says"], "excerpt": _excerpts(research, checked, p)}
                                     for p in found.get("position", []) if p["conflict"] == c["id"]]}
                      for c in found.get("conflict", [])],
        "gaps": [{"item": g["item"], "searched": g["searched"]} for g in found.get("gap", [])],
        "automated": False}


_CODES = {"level": "I36", "host": "I36", "url": "I36", "retrieved": "I36", "effect": "I37", "reversible": "I37",
          "danger": "I37", "check": "I41", "check_by_system": "I41", "automated": "I37", "approved": "I34", "sha256": "I34", "state": "I34",
          "origin": "I34"}


def _whole(sid, taken, wanted, harsher):
    """I34 to I37: every part of what a plan carries against what the folder gives, key by key, down to the fields of
    each row and each excerpt. What a plan adds beside it is the values of its target and whether it is harsher than
    its action, which are judged by themselves."""
    out = []

    def differ(path, got, want, key=None):
        if isinstance(want, dict) and isinstance(got, dict):
            for name in sorted({*want, *got}):
                differ(f"{path} {name}", got.get(name, "(missing)"), want.get(name, "(missing)"), name)
        elif isinstance(want, list) and isinstance(got, list) and len(want) == len(got) \
                and all(isinstance(w, dict) for w in want):
            for number, (g, w) in enumerate(zip(got, want), 1):
                differ(f"{path} {number}", g, w, key)
        elif got != want:
            out.append(f"{'I41' if ' check' in path else _CODES.get(key, 'I35')} {sid}: {path} is not what the folder gives")

    extra = {"values", "harsher_than_action"}
    differ("procedure", {k: v for k, v in taken.items() if k not in extra}, wanted)
    if taken.get("harsher_than_action") is not harsher:
        out.append(f"I37 {sid}: whether the procedure is harsher than its action is not what it is")
    return out


def prepare(made, bundle, where):
    """The approved procedures the plan carries, verified from the folder: fills made.approved ({key: facts}) and
    made.raised ({step id: (effect, reversible)}), and returns the lines of I34 to I38."""
    try:
        return _prepare(made, bundle, where)
    except (ModuleRejected, ValueError, OSError, LookupError, TypeError, AttributeError, RecursionError) as error:
        made.approved, made.raised = {}, {}
        return [f"I34 an approved procedure cannot be verified: {str(error)[:200]}"]


def _prepare(made, bundle, where):
    carrying = {}
    for sid, step in sorted(made.steps.items()):
        taken = step.get("procedure")
        if isinstance(taken, dict) and "runbook" not in taken:
            carrying.setdefault(str(taken.get("key")), []).append(sid)
    marked = {str(step.get("target", "")).removeprefix("procedure:") for step in made.steps.values()
              if str(step.get("target", "")).startswith("procedure:") and step.get("done")}
    out = [f"I34 procedure:{key} is marked approved and no step carries its procedure"
           for key in sorted(marked - set(carrying))]
    if not carrying:
        return out
    if where.get("incident") is None:
        return out + [f"I34 {key}: there is no folder to find its approval in" for key in sorted(carrying)]
    rules = request.load_rules(made.library.data_dir)
    keys, versions = _Keys(made.data), _versions(made)
    table = trust.load_table(made.library.data_dir, where.get("sources"))
    for key, sids in sorted(carrying.items()):
        own = [keys.key(made.steps[s]["action"], made.steps[s]["target"], made.entity(s)) for s in sids]
        action = made.library.actions.get(made.steps[sids[0]]["action"])
        if any(found != key for found in own) or action is None:
            out.append(f"I32 {sids[0]} carries a procedure of another key")
            continue
        asked = _asked(made, keys, key, sids, rules, versions)
        if asked is None or request.leak_problems(asked, made.record, bundle):
            out.append(f"I34 {key}: the request it answers cannot be made from this record")
            continue
        origin = (made.steps[sids[0]].get("procedure") or {}).get("origin")
        models = where.get("models", ())
        if origin == "library":
            held = _revision(where, made.steps[sids[0]]["procedure"].get("sha256"))
            if held is None:
                out.append(f"I34 {key}: no revision in the library is the procedure the plan carries")
                continue
            research, asked_for, rkey, rev, directory, recfile = held
            checked = approval.checks_of(research, asked_for, made.library, None, None, table, models,
                                         reference=where.get("reference"), effects=where.get("effects"))
            checked["record_id"] = "library"
            if why := _failed_use(where, rkey, rev, made.steps[sids[0]]["procedure"].get("sha256")):
                out.append(f"I34 {key}: {why}, so the library does not offer it")
                continue
            root_rows = lambda: approval.read(directory, recfile, also=("recheck", "use", "test"))
        else:
            root = Path(where["incident"], "research")
            if root.is_symlink():
                raise ValueError("the research folder is a link")
            research = answer.Research(root / asked["id"])
            checked = approval.checks_of(research, asked, made.library, made.record, bundle, table,
                                         where.get("models", ()), reference=where.get("reference"),
                                         effects=where.get("effects"))
            rev, asked_for = None, asked
            root_rows = lambda: approval.read(root)
        if checked["problems"]:
            levels = [p for p in checked["problems"] if "level" in p or "refused source" in p]
            out.append(f"{'I36' if levels else 'I35'} {key}: the answer does not pass now: {checked['problems'][0][:200]}")
            continue
        rows = root_rows()
        product = asked_for.get("product") or {}
        reference = where.get("reference") or command_reference.Reference(None)
        own_checks = {label: command_reference.check(
            row["command"], row.get("shell", "other"), product.get("name") or "unknown",
            product.get("version") or "unknown", reference, where.get("effects") or command_reference.load_effects())
            for label, row in command_reference.labels(research.answer)}
        unverified = {label for label, got in own_checks.items()
                      if got["result"] != "validated" or label in checked["overridden"]}
        version, names, used = _approved_by(made, research, rows, action, checked, models, unverified,
                                            "library" if origin == "library" else None)
        if version is None or approval.standing(research, rows, action, checked,
                                                (*models, *made.data.get("proposed_by", []))) != "approved":
            out.append(f"I34 {key}: no approvals of exactly this answer by the people it needs")
            continue
        digest = answer.sha256(research)
        pair = [s for s, step in made.steps.items() if step.get("target") == f"procedure:{key}"]
        if any((made.steps[s].get("done") or {}).get("procedure_sha256") != digest
               or {_name(n) for n in made.steps[s]["done"].get("by", "").split(",")} - names for s in pair):
            out.append(f"I34 {key}: what is marked done does not name this procedure and its approvers")
        applies = research.answer["applies"]["product"]
        for sid in sids:
            if why := _holds_all(made, sid, key):
                out.append(f"I32 {sid}: the record does not say {why}, so no version covers it")
            facts = procedure.facts(made.record, made.steps[sid]["target"])
            if origin == "library":
                of = facts["of"]
                wanted = of.get("version") if of and str(applies).casefold() == of["name"].casefold() else facts["version"]
                held_ = research.answer["applies"]
                if facts["missing"] or (of and not of.get("version")) or (wanted is not None and (
                        not _in(wanted, held_.get("versions", [])) or _in(wanted, held_.get("not_for", [])))):
                    out.append(f"I32 {sid}: the library's procedure does not cover what the record says of it")
            elif procedure.covers(facts, version, applies, versions):
                out.append(f"I32 {sid}: the procedure is not approved for what the record says of it")
        systems = _systems(research, [procedure.facts(made.record, made.steps[s]["target"]) for s in sids], where)
        overridden = set(checked["overridden"])
        for name, results in sorted(systems.items()):
            for label, result in sorted(results.items()):
                if result in ("unknown-command", "unknown-option") and label not in overridden:
                    out.append(f"I41 {key}: {label} is {result} for {name}")
                if result != "validated" and not all(f"unverified:{label}" in row["acknowledged"] for row in used):
                    out.append(f"I41 {key}: {label} is {result} for {name} and is not acknowledged")
        made.approved[key] = sids
        as_of = made.plan.get("as_of")
        if as_of is None and origin == "library":
            out.append(f"I32 {key}: a procedure of the library is carried only for a date, and the plan has none")
        if as_of is not None:
            limits = rules["limits"]
            again = _renewed(directory, recfile, digest) if origin == "library" else None
            for _, _, row in answer.rows(research.answer):
                for place in {at.partition(":")[0] for at in row.get("at", [])}:
                    source = research.provenance[place]
                    if not source.get("retrieved"):
                        out.append(f"I32 {key}: the source {place} has no retrieval date, so it is stale on {as_of}")
                        continue
                    if source["retrieved"][:10] > as_of[:10]:
                        out.append(f"I32 {key}: the source {place} was retrieved after {as_of}")
                    seen = max(source["retrieved"][:10], again or "")
                    age = (datetime.date.fromisoformat(as_of) - datetime.date.fromisoformat(seen)).days
                    if age > limits["advisory_age_days" if source.get("advisory") else "max_age_days"]:
                        out.append(f"I32 {key}: the source {place} is stale on {as_of}")
            if late := [r["date"][:10] for r in rows if r.get("procedure_sha256") == digest
                        and isinstance(r.get("date"), str) and r["date"][:10] > as_of[:10]]:
                out.append(f"I32 {key}: the plan's date, {as_of}, is before an approval of {max(late)}")
        for sid in sids:
            step, taken = made.steps[sid], made.steps[sid]["procedure"]
            own_action = made.library.actions[step["action"]]
            floors = [*checked["floors"].values(), *filter(None, [made.how_floor(sid)])]
            strict = (max([own_action.effect, *(e for e, _ in floors)], key=EFFECTS.index),
                      max([own_action.reversible, *(r for _, r in floors)], key=REVERSIBLE.index))
            made.raised[sid] = strict
            if (step.get("effect"), step.get("reversible")) != strict:
                out.append(f"I37 {sid}: its labels are not the strictest of its action's and its procedure's")
            if taken.get("sha256") != digest:
                out.append(f"I34 {sid}: the procedure it carries is not the one approved")
            wanted = _own_values(made, sid, asked["placeholders"])
            if {n: v.get("value") for n, v in taken.get("values", {}).items()} != wanted \
                    or any(v.get("hazardous") != danger.hazardous(v.get("value")) for v in taken["values"].values()):
                out.append(f"I38 {sid}: its values are not those of its own target")
            out += _carried(made, sid, taken, research, checked)
            out += _whole(sid, taken, _expected(research, checked, key, digest, version, used, systems,
                                                origin or "incident", rev),
                          (own_action.effect, own_action.reversible) != strict)
    return out


def i42(made):
    """A procedure never marks its own homework: what removes by one is still followed by a verification of the
    plan."""
    verifications = made.of_class("verify")
    return [f"I42 {sid}: no verification of the plan follows what its procedure does" for sid in sorted(made.approved
            and [s for sids in made.approved.values() for s in sids])
            if made.action(sid).phase == "eradicate"
            and not any(sid in made.above(v) for v in verifications)]


def problems(made, bundle=None, researched=()):
    """made: lint's view of the plan, its record and the library; researched: what prepare found."""
    try:
        needing, out = _needing(made)
        return [*researched, *out, *i32(made, needing), *i33(made), *i39(made, needing, bundle), *i42(made)]
    except (ModuleRejected, ValueError, LookupError) as error:
        return [*researched, f"I32 what research needs cannot be read: {str(error)[:200]}"]


