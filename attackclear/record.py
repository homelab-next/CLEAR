"""The incident record: reading it, checking its form, its hash and a read-only view of it.

A record comes from a person or a model and quotes hostile sources, so every value is checked for type and size before
anything uses it. Whether the sources show what it says is grounding.py's question.
"""

import copy
import datetime
import hashlib
import json
import re
import tomllib
from pathlib import Path

from .model import (ANSWERS, BASES, CATEGORIES, DECLARED_STATUS, RISK, DATASET_KINDS, DEVICE_FUNCTIONS, ENTITY_KINDS, FINDING_RELATIONS, FINDING_STATES,
                    IDENTITY_ROLES, PERSISTENCE_KINDS, PRODUCT_ROLES, PROTECTED_KINDS, QUESTIONS, STANDINGS, STRATEGIES,
                    USER_TYPES, RecordRejected,
                    nearest_technique)
from . import checks, principal
from .sources import _LOCATOR, MAX_LINES, MAX_SOURCE, read_regular

SCHEMA = "clear-record/1"
MAX_ENTITIES = 2_000
MAX_FINDINGS = 5_000
MAX_ROWS = 5_000        # of each other table
MAX_LIST = 200          # entries of one list
TEXT_CAP = 600
# an entity's name in a step id, which is never cut where it is shown; a Windows path of the system's own limit fits
KEY_CAP = 300
CAPS = {"cmd_line": 400}
FINDING_KINDS = (*FINDING_STATES, *FINDING_RELATIONS)
TECHNIQUE_STANDINGS = ("observed", "suspected")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,9})?)?Z")


def _spec(*text, lists=(), ints=(), bools=()):
    return {**dict.fromkeys(text, "text"), **dict.fromkeys(lists, "list"), **dict.fromkeys(ints, "int"),
            **dict.fromkeys(bools, "bool")}


def _entity(*text, lists=(), ints=()):
    return _spec("id", "basis", "note", "by", *text, lists=("at", "from", *lists), ints=ints)


# every table and its keys, by type
TABLES = {
    "device": _entity("hostname", "uid", "os_type", "os_name", "os_version", "os_build", "function", "criticality",
                      lists=("ip",)),
    "user": _entity("name", "uid", "domain", "type", lists=("aliases",)),
    "process": _entity("name", "path", "device", "cmd_line", "parent", "user", ints=("pid",)),
    "file": _entity("path", "name", "device", lists=("hashes",)),
    "endpoint": _entity("ip", "domain", "url", ints=("port",)),
    "resource": _entity("uid", "type", "provider", "region", "account"),
    "persistence": _entity("kind", "name", "location", "on"),
    "dataset": _entity("name", "held_on", "sensitivity", "kind"),
    # a fact about what runs, never a step's target (design 7.2)
    "product": _spec("id", "basis", "note", "by", "name", "vendor", "version", "edition", "role",
                     lists=("at", "from", "about"), bools=("may_leave",)),
    # a fact about what runs, never a step's target (design 7.2)
    "product": _spec("id", "basis", "note", "by", "name", "vendor", "version", "edition", "role",
                     lists=("at", "from", "about"), bools=("may_leave",)),
    "finding": _spec("id", "kind", "standing", "basis", "by", "time", "time_end", "time_precision", "technique", "note",
                     lists=("about", "at", "from"), bools=("ends",)),
    "technique": _spec("id", "standing", "platform", "basis", "by", "note", lists=("on", "findings", "at", "from")),
    "done": _spec("action", "target", "time", "time_precision", "by", lists=("at",)),
    "unknown": _spec("what", "matters_for", lists=("resolve",)),
    # kind: only "detail" means anything, and only that releases reversible containment (docs/decisions.md)
    "contradiction": _spec("why", "by", "kind", lists=("between", "at")),
    "protected": _spec("kind", "name", "why", "by", lists=("at",)),
    "ignored": _spec("value", "why", lists=("at",)),
}
# an entity needs at least one of these
IDENTITY = {"device": ("hostname", "uid", "ip"), "user": ("name", "uid"), "process": ("name", "path"),
            "file": ("path", "hashes"), "endpoint": ("ip", "domain", "url"), "resource": ("uid",),
            "persistence": ("name", "location"), "dataset": ("name",)}
# what an entity cannot be without
REQUIRED = {"process": ("device",), "persistence": ("kind", "on")}
# a key naming another entity, and the kinds it may name
REFERENCES = {"process": {"device": ("device",), "user": ("user",)}, "file": {"device": ("device", "resource")},
              "persistence": {"on": ("device", "resource", "user")},
              "dataset": {"held_on": ("device", "resource", "user")}}
# a relation is between exactly one of each
RELATIONS = {"on": (("process", "file", "persistence"), ("device", "resource")),
             "logged-on": (("user",), ("device",)), "connected": (("device",), ("endpoint",)),
             "executed": (("process",), ("device",))}
VOCABULARIES = {("device", "function"): DEVICE_FUNCTIONS, ("user", "type"): USER_TYPES,
                ("persistence", "kind"): PERSISTENCE_KINDS, ("finding", "kind"): FINDING_KINDS,
                ("finding", "standing"): STANDINGS, ("technique", "standing"): TECHNIQUE_STANDINGS,
                ("protected", "kind"): PROTECTED_KINDS, ("dataset", "kind"): DATASET_KINDS, ("product", "role"): PRODUCT_ROLES}
# proposed_by: the models whose proposals the record holds; whatever took a model's answer into it names the model
TOP = ("schema", "id", "author", "proposed_by", "strategy", "strategy_by", "strategy_why", "answers", "declared", "risk",
       *TABLES)
DECLARED_KEYS = ("by", "at", "category", "status")
ANSWER_KEYS = tuple(k for q in QUESTIONS for k in (q, f"{q}_at", f"{q}_by"))


def load(path):
    """(the record, None) or (None, why it cannot be read). TOML or JSON by the file's suffix."""
    path = Path(path)
    if path.suffix not in (".toml", ".json"):
        return None, "a record is a .toml or a .json file"
    try:
        text = read_regular(path, MAX_SOURCE).decode("utf-8")
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (ValueError, RecursionError) as error:
        return None, f"not readable: {str(error)[:200]}"
    return (data, None) if isinstance(data, dict) else (None, "not a table")


def key(kind, entity, others=None):
    """The stable name of an entity, used in step ids. others: {id: (kind, table)}, for the device a process runs on
    and the place a persistence lives; without it the id itself is used."""
    def first(*names):
        for name in names:
            value = entity.get(name)
            if isinstance(value, list):
                value = value[0] if value else None
            if value:
                return str(value)
        return ""

    def of(reference):
        found = (others or {}).get(reference)
        return key(*found) if found and found[0] in ("device", "user", "resource") else str(reference or "")

    if kind == "device":
        text = first("hostname", "uid", "ip")
    elif kind == "user":
        text = first("name", "uid")
        if entity.get("name") and entity.get("domain"):
            text = f"{entity['domain']}\\{text}"
    elif kind == "process":
        text = f"{of(entity.get('device'))}/{first('name', 'path')}/{entity.get('pid') or 0}"
    elif kind == "file":
        text = first("path", "hashes")
    elif kind == "endpoint":
        text = first("domain", "ip", "url")
    elif kind == "resource":
        text = first("uid")
    elif kind == "persistence":
        text = f"{entity.get('kind', '')}/{first('name', 'location')}@{of(entity.get('on'))}"
    else:
        text = first("name")
    return re.sub(r"[^a-z0-9._\\/@:-]", "-", text.lower())


def _short(value):
    return repr(value)[:80]


def _encodable(value):
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _typed(row, spec, where, out):
    """The row with only the values of the right type and size; the others are reported and dropped."""
    good = {}
    for name, value in row.items():
        kind = spec.get(name)
        if kind is None:
            out.append(f"unknown key {_short(name)} in {where}")
            continue
        label, cap = f"{where}: {name}", CAPS.get(name, TEXT_CAP)
        if kind == "int":
            if type(value) is not int or not 0 <= value < 2 ** 63:
                out.append(f"{label} must be a whole number")
                continue
        elif kind == "bool":
            if not isinstance(value, bool):
                out.append(f"{label} must be true or false")
                continue
        else:
            texts = [value] if kind == "text" else value
            if not isinstance(texts, list) or not all(isinstance(t, str) and t and _encodable(t) for t in texts):
                out.append(f"{label} must be {'text' if kind == 'text' else 'a list of text'}, not empty")
                continue
            if len(texts) > MAX_LIST:
                out.append(f"{label} has {len(texts)} entries, the cap is {MAX_LIST}")
                continue
            longest = max((len(t) for t in texts), default=0)
            if longest > cap:
                out.append(f"{label} is {longest} characters, the cap is {cap}")
                continue
        good[name] = value
    return good


def _rows(data, table, out):
    """(where, checked row) of one table."""
    value = data.get(table, [])
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        out.append(f"{table} must be a list of tables")
        return []
    return [(f"{table} {n}", _typed(row, TABLES[table], f"{table} {n}", out)) for n, row in enumerate(value, 1)]


def _vocabulary(table, row, name, where, out, values=None):
    values = values or VOCABULARIES[(table, name)]
    if name in row and row[name] not in values:
        out.append(f"{where}: {name} must be one of: {', '.join(values)}")


def _need(row, names, where, out):
    out += [f"{where}: missing {name}" for name in names if name not in row]


def _basis(row, where, out, default="cited"):
    basis = row.get("basis", default)
    if basis not in BASES:
        out.append(f"{where}: basis must be one of: {', '.join(BASES)}")
        return
    needed = {"cited": "at", "asserted": "by", "inferred": "from"}[basis]
    if not row.get(needed):
        out.append(f"{where}: a {basis} entry needs {needed}")


def _locators(row, where, out, name="at"):
    for locator in row.get(name, []):
        match = _LOCATOR.fullmatch(locator)
        if match and match[2]:
            first, last = int(match[2]), int(match[3] or match[2])
            if not first <= last < first + MAX_LINES:
                match = None
        if not match:
            out.append(f"{where}: {_short(locator)} is not a locator")


def _time(row, name, where, out):
    value = row.get(name)
    if value is None or row.get("time_precision"):
        return
    try:
        if not _TIME.fullmatch(value):
            raise ValueError
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        out.append(f"{where}: {name} {_short(value)} is not ISO-8601 with Z; say what it is in time_precision")


def _technique_id(number, where, out, skeletons):
    if number not in skeletons:
        near = nearest_technique(number, skeletons)
        out.append(f"{where}: {_short(number)} is not a live technique ID" + (f"; nearest: {near}" if near else ""))


def _references(row, name, kinds, where, out, found):
    """Every id under a key names something of one of these kinds."""
    values = row.get(name, [])
    for eid in values if isinstance(values, list) else [values]:
        if found.get(eid) not in kinds:
            out.append(f"{where}: {name} names {_short(eid)}, which is no {' or '.join(kinds)} here")


def _top(data, out):
    out += [f"unknown key {_short(name)}" for name in data if name not in TOP]
    for name in ("schema", "id", "author", "strategy", "strategy_by", "strategy_why"):
        value = data.get(name)
        if value is None:
            if name in ("schema", "id", "author"):
                out.append(f"missing {name}")
        elif not isinstance(value, str) or not value or len(value) > TEXT_CAP or not _encodable(value):
            out.append(f"{name} must be text of at most {TEXT_CAP} characters")
    if "proposed_by" in data:
        _typed({"proposed_by": data["proposed_by"]}, {"proposed_by": "list"}, "the record", out)
    if isinstance(data.get("schema"), str) and data["schema"] != SCHEMA:
        out.append(f"schema must be {SCHEMA}")
    if data.get("strategy", "contain-first") not in STRATEGIES:
        out.append(f"strategy must be one of: {', '.join(STRATEGIES)}")
    if data.get("strategy") == "scope-first":
        out += [f"scope-first is a person's choice: missing {name}" for name in ("strategy_by", "strategy_why")
                if not data.get(name)]


def _answers(data, out):
    value = data.get("answers", {})
    if not isinstance(value, dict):
        out.append("answers must be a table")
        return
    spec = {name: "list" if name.endswith("_at") else "text" for name in ANSWER_KEYS}
    row = _typed(value, spec, "answers", out)
    for question in QUESTIONS:
        if question in row:
            if row[question] not in ANSWERS:
                out.append(f"answers: {question} must be one of: {', '.join(ANSWERS)}")
            elif row[question] != "unknown" and not (row.get(f"{question}_at") or row.get(f"{question}_by")):
                out.append(f"answers: {question} needs {question}_at or {question}_by")
        _locators(row, "answers", out, f"{question}_at")
    if data.get("strategy") == "scope-first" and row.get("active_harm") == "yes":
        out.append("strategy scope-first is refused while active_harm is yes")


def _declaration(data, out):
    """The declaration (who, when, what kind, where it stands) and the risk factors: both optional, and nothing is
    required because of them."""
    declared = data.get("declared")
    if declared is not None:
        if not isinstance(declared, dict):
            out.append("declared must be a table")
        else:
            row = _typed(declared, _spec(*DECLARED_KEYS), "declared", out)
            _need(row, ("by", "at", "category"), "declared", out)
            if "by" in row and (not principal.sound(row["by"]) or principal.kind_of(row["by"]) == "model"):
                out.append("declared: by is a person's name; a model does not declare an incident")
            if "at" in row and not _utc(row["at"]):
                out.append(f"declared: at {_short(row['at'])} is not ISO-8601 UTC with Z")
            _vocabulary("declared", row, "category", "declared", out, CATEGORIES)
            _vocabulary("declared", row, "status", "declared", out, DECLARED_STATUS)
    risk = data.get("risk")
    if risk is not None:
        if not isinstance(risk, dict):
            out.append("risk must be a table")
        else:
            row = _typed(risk, _spec(*RISK), "risk", out)
            for name, value in row.items():
                _vocabulary("risk", row, name, "risk", out, RISK[name])


def _utc(value):
    try:
        if not _TIME.fullmatch(value):
            raise ValueError
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
        return True
    except (ValueError, TypeError):
        return False


def _unrowed(rows, skeletons, out):
    """A technique named on a finding that still stands, and by no [[technique]] row: no response of it would be read.
    The problem holds the row to add."""
    named = {row["id"] for _, row in rows["technique"] if isinstance(row.get("id"), str)}
    devices = {row["id"]: row for _, row in rows["device"] if isinstance(row.get("id"), str)}
    places = {row["id"]: row.get("device") or row.get("on") for table in ENTITY_KINDS for _, row in rows[table]
              if isinstance(row.get("id"), str)}
    for _, row in rows["finding"]:
        number, about, fid = row.get("technique"), row.get("about"), row.get("id")
        if not (isinstance(number, str) and number in skeletons and number not in named) \
                or row.get("standing") == "refuted" or not isinstance(fid, str) \
                or not (isinstance(about, list) and all(isinstance(e, str) for e in about)):
            continue
        on = [devices.get(e) or devices.get(places.get(e) if isinstance(places.get(e), str) else None) for e in about]
        platform = next((d["os_type"] for d in on if d and isinstance(d.get("os_type"), str)), "unknown")
        new = {"id": number, "standing": "suspected" if row.get("standing") == "suspected" else "observed",
               "platform": platform, "on": about, "findings": [fid]}
        # on what the finding itself rests on
        new.update({"basis": "inferred", "from": [fid]} if row.get("basis") == "inferred" else
                   {name: row[name] for name in ("basis", "by", "at") if name in row})
        lines = "\n".join(f"{key} = {_compact(value)}" for key, value in new.items())
        out.append(f"finding {fid} names {number} and no [[technique]] row does; add:\n[[technique]]\n{lines}")


def problems(data, skeletons, actions):
    """What is wrong with the form of a record. skeletons: by technique ID; actions: the known action ids."""
    if not isinstance(data, dict):
        return ["a record is a table"]
    out, actions = [], set(actions)
    _top(data, out)
    for cap, tables, what in ((MAX_ENTITIES, ENTITY_KINDS, "entities"), (MAX_FINDINGS, ("finding",), "findings"),
                              *((MAX_ROWS, (t,), f"{t} entries") for t in TABLES
                                if t not in (*ENTITY_KINDS, "finding"))):
        count = sum(len(data[t]) for t in tables if isinstance(data.get(t), list))
        if count > cap:
            return [*out, f"{count} {what}, the cap is {cap}"]
    rows = {table: _rows(data, table, out) for table in TABLES}

    # what each local id names: an entity kind, or "finding"
    found, entities = {}, {}
    for table in (*ENTITY_KINDS, "finding", "product"):
        for where, row in rows[table]:
            eid = row.get("id")
            if eid is None:
                out.append(f"{where}: missing id")
            elif not _ID.fullmatch(eid) or eid == "incident":
                out.append(f"{where}: the id {_short(eid)} must be up to 40 of letters, digits, - and _")
            elif eid in found:
                out.append(f"{where}: the id {_short(eid)} is used twice")
            else:
                found[eid] = table
                if table in ENTITY_KINDS:
                    entities[eid] = (table, row)
    everything = (*ENTITY_KINDS, "finding")

    keys = {}
    for kind in ENTITY_KINDS:
        for where, row in rows[kind]:
            if not any(row.get(name) for name in IDENTITY[kind]):
                out.append(f"{where}: needs one of: {', '.join(IDENTITY[kind])}")
            _need(row, REQUIRED.get(kind, ()), where, out)
            for name, values in ((n, v) for (t, n), v in VOCABULARIES.items() if t == kind):
                _vocabulary(kind, row, name, where, out, values)
            for name, kinds in REFERENCES.get(kind, {}).items():
                _references(row, name, kinds, where, out, found)
            _basis(row, where, out)
            _locators(row, where, out)
            _references(row, "from", everything, where, out, found)
            if any(row.get(name) for name in IDENTITY[kind]):
                stable = key(kind, row, entities)
                if (kind, stable) in keys:
                    out.append(f"{where}: the same key {_short(stable)} as {keys[(kind, stable)]}; one entity, one entry")
                keys.setdefault((kind, stable), where)

    for where, row in rows["product"]:
        _need(row, ("name", "about"), where, out)
        _vocabulary("product", row, "role", where, out)
        _basis(row, where, out)
        _locators(row, where, out)
        _references(row, "from", everything, where, out, found)
        about = row.get("about", [])
        if "about" in row and not about:
            out.append(f"{where}: about names at least one entity, or incident")
        if about != ["incident"]:
            _references(row, "about", ENTITY_KINDS, where, out, found)
        if row.get("may_leave") and not row.get("by"):
            out.append(f"{where}: may_leave needs by: only a named person lets a family's name leave")

    for where, row in rows["finding"]:
        _need(row, ("kind", "about", "standing", "basis"), where, out)
        for name in ("kind", "standing"):
            _vocabulary("finding", row, name, where, out)
        if "basis" in row:
            _basis(row, where, out)
        _locators(row, where, out)
        _references(row, "about", ENTITY_KINDS, where, out, found)
        _references(row, "from", everything, where, out, found)
        if "about" in row and not row["about"]:
            out.append(f"{where}: about names at least one entity")
        sides = RELATIONS.get(row.get("kind"))
        if sides:
            kinds = [found.get(eid) for eid in row.get("about", [])]
            if len(kinds) != 2 or not any(a in sides[0] and b in sides[1] for a, b in (kinds, kinds[::-1])):
                out.append(f"{where}: about of {row['kind']} is one {' or '.join(sides[0])} and one "
                           f"{' or '.join(sides[1])}")
        for name in ("time", "time_end"):
            _time(row, name, where, out)
        if "technique" in row:
            _technique_id(row["technique"], where, out, skeletons)

    for where, row in rows["technique"]:
        _need(row, ("id", "standing", "platform"), where, out)
        if "id" in row:
            _technique_id(row["id"], where, out, skeletons)
        _vocabulary("technique", row, "standing", where, out)
        _basis(row, where, out)
        _locators(row, where, out)
        _references(row, "on", ENTITY_KINDS, where, out, found)
        _references(row, "findings", ("finding",), where, out, found)
        _references(row, "from", everything, where, out, found)

    if not out:
        for table in ENTITY_KINDS:
            for where, row in rows[table]:
                length = len(key(table, row, entities))
                if length > KEY_CAP:
                    out.append(f"{where}: its name in a step id is {length} characters, the cap is {KEY_CAP}")

    _unrowed(rows, skeletons, out)

    for where, row in rows["done"]:
        _need(row, ("action", "target"), where, out)
        if "action" in row and row["action"] not in actions:
            out.append(f"{where}: unknown action {_short(row['action'])}")
        if row.get("target") != "incident":
            _references(row, "target", ENTITY_KINDS, where, out, found)
        if not (row.get("at") or row.get("by")):
            out.append(f"{where}: needs at or by")
        _locators(row, where, out)
        _time(row, "time", where, out)

    for where, row in rows["unknown"]:
        _need(row, ("what", "matters_for"), where, out)
        if row.get("matters_for") not in (None, *QUESTIONS):
            _references(row, "matters_for", ENTITY_KINDS, where, out, found)
        for number in row.get("resolve", []):
            _technique_id(number, where, out, skeletons)

    for where, row in rows["contradiction"]:
        _need(row, ("between", "why"), where, out)
        _references(row, "between", everything, where, out, found)
        _locators(row, where, out)

    for where, row in rows["protected"]:
        _need(row, ("kind", "name", "why"), where, out)
        _vocabulary("protected", row, "kind", where, out)
        if not (row.get("at") or row.get("by")):
            out.append(f"{where}: needs at or by")
        _locators(row, where, out)

    for where, row in rows["ignored"]:
        _need(row, ("value", "why"), where, out)
        _locators(row, where, out)

    _answers(data, out)
    _declaration(data, out)
    return out


def _compact(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False, default=str)


def canonical(data):
    """The bytes a record's hash is of: tables sorted by id, keys sorted, compact JSON."""
    ordered = {name: sorted(value, key=lambda row: (str(row.get("id", "")), _compact(row)))
               if isinstance(value, list) and all(isinstance(row, dict) for row in value) else value
               for name, value in data.items()}
    return _compact(ordered).encode("utf-8")


def sha256(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def template():
    """A record to fill in by hand. Everything optional is commented out."""
    return f'''# An incident record. A locator names a place in a source: "S1:L4", "S3:L2-4", "S2:R1#/device/hostname".
# Every entry says where it is from: at = [locators], or basis = "asserted" with by = "your name".
schema = "{SCHEMA}"
id = "INC-0000"
author = "your name"
# proposed_by = ["a model"]       # the models whose proposals are in it; it is then held to their rules
# strategy = "contain-first"      # "scope-first" needs strategy_by and strategy_why

# [[device]]                      # hostname, uid or ip
# id = "d1"
# hostname = "WS-0000"
# function = "workstation"        # {", ".join(DEVICE_FUNCTIONS)}
# at = ["S1:L1"]

# [[user]]                        # name or uid; domain, type ({", ".join(USER_TYPES)}), aliases
# [[process]]                     # name or path, and device = "d1"; pid, cmd_line, parent, user
# [[file]]                        # path or hashes; name, device
# [[endpoint]]                    # ip, domain or url; port
# [[resource]]                    # uid; type, provider, region, account
# [[persistence]]                 # kind and name or location, and on = "d1"
#                                 # kind: {", ".join(PERSISTENCE_KINDS)}
# [[dataset]]                     # name; held_on, sensitivity

# a device may also say os_name, os_version, os_build
# [[product]]                     # name, about = ["d1"] or ["incident"]; vendor, version, edition
# id = "o1"                       # role: {", ".join(PRODUCT_ROLES)}
# may_leave = true                # for a malware family only; needs by

# [[finding]]
# id = "f1"
# kind = "compromised"            # {", ".join(FINDING_KINDS)}
# about = ["d1"]
# standing = "suspected"          # {", ".join(STANDINGS)}
# basis = "cited"
# at = ["S1:L1"]
# time = "2026-01-01T00:00:00Z"   # otherwise say what it is in time_precision

# [[technique]]                   # id, standing ({", ".join(TECHNIQUE_STANDINGS)}), platform, on, findings, at
# [[done]]                        # action, target, time, at or by
# [[unknown]]                     # what, matters_for, resolve
# [[contradiction]]               # between, why
#                                 # kind = "detail": only for a time, a size or the like, never for which machine or
#                                 # account, or whether it happened; counts once a person confirms the record
# [[protected]]                   # kind ({", ".join(PROTECTED_KINDS)}), name, why, at or by
# [[ignored]]                     # value, why, at: something in a source that is not part of the incident

# [declared]                      # a person declares the incident; nothing else needs it
# by = "your name"
# at = "2026-01-01T00:00:00Z"     # UTC
# category = "other"              # {", ".join(CATEGORIES)}
# status = "declared"             # {", ".join(DECLARED_STATUS)}
# [risk]                          # what the severity is computed from (rules/severity.toml); state any of them
{chr(10).join(f"# {name} = " + chr(34) + words[0] + chr(34) + f"   # {', '.join(words)}" for name, words in RISK.items())}

# [answers]                       # yes, no or unknown (the default); yes and no need <question>_at or <question>_by
{chr(10).join(f"# {question} = " + chr(34) + "unknown" + chr(34) for question in QUESTIONS)}
'''


class Record:
    """A read-only view. Build it only from data with no problem."""

    def __init__(self, data):
        self._data = copy.deepcopy(data)
        self.id, self.author = data["id"], data["author"]
        self.strategy = data.get("strategy", "contain-first")
        self._targets = None
        self._entities = {row["id"]: (kind, row) for kind in ENTITY_KINDS for row in self._data.get(kind, [])}

    @property
    def data(self):
        return copy.deepcopy(self._data)

    def entity(self, eid):
        return copy.deepcopy(self._entities[eid])

    def _key(self, eid):
        return key(*self._entities[eid], self._entities)

    def eid_of(self, target):
        """The id of the entity a step target names, or None."""
        if self._targets is None:
            self._targets = {self.step_target(eid): eid for eid in self._entities}
        return self._targets.get(target)

    def entities(self, kind=None):
        chosen = [eid for eid, (found, _) in self._entities.items() if kind in (None, found)]
        return [self.entity(eid) for eid in sorted(chosen, key=lambda e: (self._key(e), self._entities[e][0], e))]

    def findings(self, kind=None, about=None, least="suspected"):
        """The findings, sorted by id, of at least this standing; never a refuted one."""
        ranks = {"suspected": 1, "probable": 2, "confirmed": 3}
        return [copy.deepcopy(f) for f in sorted(self._data.get("finding", []), key=lambda f: f["id"])
                if ranks.get(f["standing"], 0) >= ranks[least] and kind in (None, f["kind"])
                and (about is None or about in f["about"])]

    def products(self, eid=None):
        """The products about an entity, or about "incident", sorted by id; without one, all of them."""
        return copy.deepcopy(sorted((p for p in self._data.get("product", []) if eid is None or eid in p["about"]),
                                    key=lambda p: p["id"]))

    def platform_of(self, eid):
        """{"platform", "product", "version", "build"} an entity runs on, None where the record does not say: a
        device's own, the identity system's of an account, a resource's provider and type, and for what lives on one of
        these, that one's."""
        kind, row = self._entities[eid]
        host = next((row[k] for k in ("device", "on", "held_on") if row.get(k) in self._entities), None)
        if kind == "device":
            found = (row.get("os_type"), row.get("os_name"), row.get("os_version"), row.get("os_build"))
        elif kind == "user":
            system = next((p for p in self.products(eid) if p.get("role") in IDENTITY_ROLES), {})
            found = (None, system.get("name"), system.get("version"), None)
        elif kind == "resource":
            found = (row.get("provider"), row.get("type"), None, None)
        elif host is not None:
            return self.platform_of(host)
        else:
            found = (None, None, None, None)
        return dict(zip(("platform", "product", "version", "build"), found))

    def answer(self, question):
        if question not in QUESTIONS:
            raise ValueError(f"unknown question {question!r}")
        return self._data.get("answers", {}).get(question, "unknown")

    @property
    def declared(self):
        """The declaration {"by", "at", "category", "status"} (status "declared" where it says none), or None."""
        found = self._data.get("declared")
        return None if found is None else {"status": "declared", **copy.deepcopy(found)}

    @property
    def risk(self):
        """The risk factors that are stated, {factor: word}."""
        return copy.deepcopy(self._data.get("risk", {}))

    def techniques(self):
        return copy.deepcopy(sorted(self._data.get("technique", []), key=lambda t: (t["id"], t["platform"], _compact(t))))

    def step_target(self, eid):
        return f"{self._entities[eid][0]}:{self._key(eid)}"


MAX_CONFIRMATIONS = 1_000_000


def record_path(folder):
    """The record of an incident folder: record.toml, or record.json. None for none; both raise ValueError."""
    found = [path for name in ("record.toml", "record.json")
             if (path := Path(folder, name)).exists() or path.is_symlink()]
    if len(found) > 1:
        raise ValueError("both record.toml and record.json are there; keep one")
    return found[0] if found else None


def confirmations(folder):
    """The entries of confirmations.toml; [] for no file. A file that cannot be read raises ValueError."""
    path = Path(folder, "confirmations.toml")
    if not (path.exists() or path.is_symlink()):
        return []
    try:
        rows = tomllib.loads(read_regular(path, MAX_CONFIRMATIONS).decode("utf-8")).get("confirmation", [])
    except RecursionError:
        raise ValueError("confirmations.toml is not readable") from None
    if not isinstance(rows, list) or not all(
            isinstance(row, dict) and all(isinstance(row.get(k), str) for k in ("record_sha256", "by", "date"))
            for row in rows):
        raise ValueError("confirmations.toml does not hold confirmations")
    return rows


def confirmation(data, by, date, proposers=(), model_author=None):
    """The row that confirms this record as it is: {"record_sha256", "by", "date"}. It writes nothing and reads no
    clock, environment or file: the person is the principal the host passes in (person:NAME, or a bare name).

    A model does not confirm a record: not one named as a model (model:NAME, or --model-author), and not one whose
    proposals the record holds. The record's own checks (form, grounding) are the caller's, as they read the folder.
    """
    name = confirming(by, date, model_author)
    if name in [principal.name_of(p) for p in proposers]:
        raise RecordRejected("a model does not confirm a record: a person does")
    return {"record_sha256": sha256(data), "by": str(by).strip(), "date": date}


def confirming(by, date, model_author=None):
    """The bare name of whoever confirms, once the principal and the date are sound; else the reason, raised."""
    if not principal.sound(by) or not principal.name_of(by):
        raise ValueError("--by is a person's name")
    if checks.as_date(date) is None:
        raise ValueError("--date is a real calendar date, YYYY-MM-DD")
    name = principal.name_of(by)
    if principal.kind_of(by) == "model" or (model_author is not None and name == model_author):
        raise RecordRejected("a model does not confirm a record: a person does")
    return name


def confirmed(folder):
    """The latest confirmation naming the hash the record has now, or None. Whatever cannot be read counts for
    nothing."""
    try:
        path = record_path(folder)
        data = load(path)[0] if path else None
        if data is None:
            return None
        current = sha256(data)
        return next((row for row in reversed(confirmations(folder)) if row["record_sha256"] == current), None)
    except (ValueError, TypeError, RecursionError):
        return None
