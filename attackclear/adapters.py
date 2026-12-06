"""The two sources code reads without a model: events of the Open Cybersecurity Schema Framework and a hunt's outcome.

An event is hostile data: only the listed attributes are taken, each with the place it came from, what has another
shape or is over a cap is left out with a note, and what looks like a credential is cut. Code never concludes
"compromised" from an event; only a hunt outcome carries a confirmed finding.
"""

import copy
import datetime
import re
import tomllib
from pathlib import Path

from . import checks, grounding
from .library import DATA
from .model import ENTITY_KINDS, load_attack, nearest_technique
from .record import CAPS, KEY_CAP, MAX_LIST, SCHEMA, TEXT_CAP, key
from .sources import _step

PREFIX = {"device": "d", "user": "u", "process": "pr", "file": "x", "endpoint": "e", "resource": "r",
          "persistence": "p", "dataset": "s", "finding": "f"}
_PLATFORMS = {100: "Windows", 101: "Windows", 200: "Linux", 300: "macOS"}
_USER_TYPES = {1: "person", 2: "admin", 4: "service"}
_FAILURE = 2                    # status_id
# places cited for one entry before only a new value adds more
_ENOUGH = 50
_ONE_VALUE = ("hostname", "uid", "domain", "os_type", "os_name", "os_version", "os_build", "function", "type",
              "criticality")
_REFERENCES = ("device", "user", "on", "held_on")


def load_table(data_dir=None):
    """data/intake/ocsf.toml of a data folder, or the package's; one with a fault raises ValueError."""
    path = Path(data_dir or DATA, "intake", "ocsf.toml")
    if not path.is_file():
        path = DATA / "intake" / "ocsf.toml"
    data, broken = checks.load(path)
    problems = [broken] if broken else checks.intake_problems(data)
    if problems:
        raise ValueError(f"the intake table is rejected: {'; '.join(problems[:3])}")
    return data


class _Event:
    """The parts of one record."""

    def __init__(self, number, source_id, record, notes):
        self.base = f"{source_id}:R{number}#"
        self.record, self.notes, self.parts, self.count = record, notes, {}, 0

    def text(self, holder, name, pointer, cap=TEXT_CAP):
        """(value, locator) of a piece of text of an object, or None. What cannot be recorded whole is left out."""
        value = holder.get(name)
        if not isinstance(value, str) or not value:
            return None
        locator = self.base + _step(pointer, name)
        if len(value) > cap:
            self.notes.append(f"{locator}: over {cap} characters, left out")
        elif grounding.secrets({name: value}):
            self.notes.append(f"{locator}: looks like a secret, left out")
        else:
            return value, locator
        return None

    def take(self, row, holder, pointer, *names):
        """Put the named attributes into the row, each with its place. names: "attribute" or ("attribute", "key")."""
        for name in names:
            name, into = name if isinstance(name, tuple) else (name, name)
            found = self.text(holder, name, pointer)
            if found and into not in row:
                row[into] = found[0]
                row["at"].append(found[1])

    def add(self, kind, row, *identity):
        """Keep the row if it has one of the identity keys; its id, else None."""
        if not any(row.get(name) for name in identity):
            return None
        others = {other["id"]: (table, other) for table, listed in self.parts.items() for other in listed}
        if len(key(kind, row, others)) > KEY_CAP:
            self.notes.append(f"{row['at'][0] if row.get('at') else self.base}: a {kind} too long to name in a step, "
                              "left out")
            return None
        self.count += 1
        row["id"] = f"{PREFIX[kind]}{self.count}"
        self.parts.setdefault(kind, []).append(row)
        return row["id"]

    def device(self, value, pointer):
        if not isinstance(value, dict):
            return None
        row = {"at": []}
        self.take(row, value, pointer, "hostname", "uid")
        address = self.text(value, "ip", pointer)
        if address:
            row["ip"] = [address[0]]
            row["at"].append(address[1])
        system = value.get("os")
        if isinstance(system, dict) and type(system.get("type_id")) is int and system["type_id"] in _PLATFORMS:
            row["os_type"] = _PLATFORMS[system["type_id"]]
        if isinstance(system, dict):
            self.take(row, system, _step(pointer, "os"), ("name", "os_name"), ("version", "os_version"),
                      ("build", "os_build"))
        return self.add("device", row, "hostname", "uid", "ip")

    def user(self, value, pointer):
        if not isinstance(value, dict):
            return None
        row = {"at": []}
        self.take(row, value, pointer, "name", "uid", "domain")
        if type(value.get("type_id")) is int and value["type_id"] in _USER_TYPES:
            row["type"] = _USER_TYPES[value["type_id"]]
        return self.add("user", row, "name", "uid")

    def hashes(self, value, pointer):
        """[(hash, locator)] of a file object."""
        listed = value.get("hashes")
        found = [self.text(item, "value", f"{pointer}/hashes/{n}")
                 for n, item in enumerate(listed if isinstance(listed, list) else []) if isinstance(item, dict)]
        return [f for f in found if f][:MAX_LIST]

    def file(self, value, pointer, device):
        if not isinstance(value, dict):
            return None
        row = {"at": []}
        self.take(row, value, pointer, "path", "name")
        for digest, locator in self.hashes(value, pointer):
            row.setdefault("hashes", []).append(digest)
            row["at"].append(locator)
        if device:
            row["device"] = device
        return self.add("file", row, "path", "hashes")

    def command_line(self, row, value, pointer):
        text = value.get("cmd_line")
        if not isinstance(text, str) or not text:
            return
        locator = self.base + _step(pointer, "cmd_line")
        cut = grounding.cut_secrets(text)
        if cut != text:
            self.notes.append(f"{locator}: something that looks like a secret was cut")
        cap = CAPS["cmd_line"]
        if len(cut) > cap:
            kept = cut[:cap - len(grounding.CUT)]
            cut = (kept.rsplit(" ", 1)[0] or kept) + grounding.CUT
            self.notes.append(f"{locator}: over {cap} characters, the rest is cut and marked")
        row["cmd_line"] = cut
        row["at"].append(locator)

    def process(self, value, pointer, device):
        if not isinstance(value, dict):
            return None
        if not device:
            self.notes.append(f"{self.base}{pointer}: a process of no named device, left out")
            return None
        row = {"at": [], "device": device}
        self.take(row, value, pointer, "name", "path")
        image = value.get("file")
        if isinstance(image, dict):
            if "path" not in row:
                self.take(row, image, f"{pointer}/file", "path")
            if self.hashes(image, f"{pointer}/file"):
                self.file(image, f"{pointer}/file", device)
        parent = value.get("parent_process")
        if isinstance(parent, dict):
            self.take(row, parent, f"{pointer}/parent_process", ("name", "parent"))
        if type(value.get("pid")) is int and 0 <= value["pid"] < 2 ** 32:
            row["pid"] = value["pid"]
            row["at"].append(self.base + _step(pointer, "pid"))
        self.command_line(row, value, pointer)
        return self.add("process", row, "name", "path")

    def endpoint(self, value, pointer):
        if not isinstance(value, dict):
            return None
        row = {"at": []}
        self.take(row, value, pointer, "ip", ("hostname", "domain"), "domain")
        if type(value.get("port")) is int and 0 <= value["port"] < 65536:
            row["port"] = value["port"]
        return self.add("endpoint", row, "ip", "domain")

    def resource(self, value, pointer):
        if not isinstance(value, dict):
            return None
        row = {"at": []}
        self.take(row, value, pointer, "uid", "type", "region", "provider")
        return self.add("resource", row, "uid")

    def job(self, value, pointer, device):
        if not isinstance(value, dict):
            return None
        if not device:
            self.notes.append(f"{self.base}{pointer}: a job of no named device, left out")
            return None
        row = {"at": [], "kind": "scheduled-task", "on": device}
        self.take(row, value, pointer, "name")
        if isinstance(value.get("file"), dict):
            self.take(row, value["file"], f"{pointer}/file", ("path", "location"))
        return self.add("persistence", row, "name", "location")

    def when(self):
        """The time keys of a finding."""
        for name in ("time_dt", "time"):
            value = self.record.get(name)
            if type(value) is int and name == "time":       # milliseconds since 1970, UTC
                try:
                    moment = datetime.datetime(1970, 1, 1) + datetime.timedelta(milliseconds=value)
                except OverflowError:
                    continue
                return {"time": moment.isoformat(timespec="milliseconds" if value % 1000 else "seconds") + "Z"}
            if isinstance(value, str) and 0 < len(value) <= TEXT_CAP and not grounding.secrets({name: value}):
                if value.endswith("Z"):
                    try:
                        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
                        return {"time": value}
                    except ValueError:
                        pass
                return {"time": value, "time_precision": "as written"}
        return {}


def _objects(record):
    """(object, pointer) of the record and of each of its evidences."""
    yield record, ""
    listed = record.get("evidences")
    for position, item in enumerate(listed if isinstance(listed, list) else []):
        if isinstance(item, dict):
            yield item, f"/evidences/{position}"


def _meaning(event, table):
    """The table entry for the record, and the standing its finding may have; (None, None) for none."""
    record = event.record
    entry = next((c for c in table["class"] if c["uid"] == record.get("class_uid")
                  and c.get("activity", record.get("activity_id")) == record.get("activity_id")), None)
    if entry is None:
        return None, None
    status = record.get("status_id")
    if status == _FAILURE:
        event.notes.append(f"{event.base[:-1]}: the event is a failure, so it is no {entry['finding']}")
        return None, None
    standing = entry["standing"]
    # a logon that does not say it succeeded may be an attempt
    if entry["finding"] == "logged-on" and status != 1:
        standing = "suspected"
    return entry, standing


def _techniques(event, skeletons):
    """[(ID, locator)] of the record's attacks, each only as MITRE spells it."""
    found = []
    listed = event.record.get("attacks")
    for position, attack in enumerate(listed if isinstance(listed, list) else []):
        if not isinstance(attack, dict):
            continue
        name = "sub_technique" if isinstance(attack.get("sub_technique"), dict) else "technique"
        holder = attack.get(name)
        value = event.text(holder, "uid", f"/attacks/{position}/{name}", 20) if isinstance(holder, dict) else None
        if not value:
            continue
        if value[0] in skeletons:
            found.append(value)
        else:
            near = nearest_technique(value[0], skeletons)
            event.notes.append(f"{value[1]}: {value[0]!r} is not a live technique ID"
                               + (f"; nearest: {near}" if near else ""))
    return found


def _read(event, table, skeletons):
    record, parts = event.record, event.parts
    meaning, standing = _meaning(event, table)
    roles = {}                  # what a finding can be about -> id
    reported = event.device(record.get("device"), "/device")

    def role(name, eid):
        """The first of each is what the event's finding is about; every one is an entity."""
        if eid and name not in roles:
            roles[name] = eid

    for holder, pointer in _objects(record):
        device = reported if not pointer else event.device(holder.get("device"), f"{pointer}/device") or reported
        role("device", device)
        role("user", event.user(holder.get("user"), f"{pointer}/user"))
        actor = holder.get("actor")
        if isinstance(actor, dict):
            event.user(actor.get("user"), f"{pointer}/actor/user")
            event.process(actor.get("process"), f"{pointer}/actor/process", device)
        role("process", event.process(holder.get("process"), f"{pointer}/process", device))
        role("file", event.file(holder.get("file"), f"{pointer}/file", device))
        event.endpoint(holder.get("src_endpoint"), f"{pointer}/src_endpoint")
        destination = holder.get("dst_endpoint")
        if meaning and "host" in meaning["about"] and not pointer and isinstance(destination, dict):
            # where one logged on to is a device, not a far end
            role("host", event.device(destination, "/dst_endpoint"))
        else:
            role("dst_endpoint", event.endpoint(destination, f"{pointer}/dst_endpoint"))
        listed = holder.get("resources")
        for position, item in enumerate(listed if isinstance(listed, list) else []):
            event.resource(item, f"{pointer}/resources/{position}")
        role("job", event.job(holder.get("job"), f"{pointer}/job", device))

    finding = None
    if meaning:
        about = list(meaning["about"])
        if "host" in about and not roles.get("host") and roles.get("device"):
            # the device that reported it may not be the one logged on to
            roles["host"], standing = roles["device"], "suspected"
        ids = [roles.get(role) for role in about]
        if all(ids):
            rows = {row["id"]: row for table_, listed in parts.items() for row in listed}
            at = list(dict.fromkeys(locator for eid in ids for locator in rows[eid]["at"]))
            finding = {"id": "f", "kind": meaning["finding"], "about": ids, "standing": standing, "basis": "cited",
                       "at": at[:MAX_LIST], **event.when()}
            parts["finding"] = [finding]
        else:
            event.notes.append(f"{event.base[:-1]}: no {meaning['finding']}, an entity it is about is not named")

    devices = [row for row in parts.get("device", []) if row["id"] == roles.get("device")]
    for number, locator in _techniques(event, skeletons):
        listed = skeletons[number]["platforms"]
        platform = devices[0].get("os_type") if devices else None
        entry = {"id": number, "standing": "observed",
                 "platform": platform or (listed[0] if len(listed) == 1 else "unknown"), "at": [locator]}
        if devices:
            entry["on"] = [devices[0]["id"]]
        if finding:
            entry["findings"] = [finding["id"]]
        parts.setdefault("technique", []).append(entry)
    return parts


def from_ocsf(bundle, source_id, table, skeletons=None):
    """The record parts of one source of events: entity tables, findings, techniques, and "notes" on what was left
    out."""
    skeletons = skeletons or load_attack(DATA)
    notes, parts = [], []
    for number, record in enumerate(bundle.data(source_id), 1):
        if isinstance(record, dict):
            parts.append(_read(_Event(number, source_id, record, notes), table, skeletons))
    merged = merge(parts)
    return {**merged, "notes": notes + merged.get("notes", [])}


def _line(lines, pattern, after=0):
    return next((n for n, line in enumerate(lines, 1) if n > after and re.match(pattern, line)), None)


def from_hunt(bundle, source_id, skeletons=None):
    """The record parts of a hunt outcome: the carried host, one finding about it and, unless refuted, the technique."""
    skeletons = skeletons or load_attack(DATA)
    lines = bundle.data(source_id)

    def nothing(why):
        return {"notes": [f"{source_id}: {why}; nothing is taken from this outcome"]}

    try:
        outcome = tomllib.loads("\n".join(lines))
    except (ValueError, RecursionError):
        return nothing("not readable")
    number, disposition, carry = outcome.get("technique"), outcome.get("disposition"), outcome.get("carry")
    if not isinstance(number, str) or number not in skeletons:
        return nothing("the technique is not a live technique ID as MITRE spells it")
    if disposition not in ("confirm", "refute", "open"):
        return nothing("the disposition is not confirm, refute or open")
    host = carry.get("host") if isinstance(carry, dict) else None
    if not isinstance(host, str) or not host or len(host) > TEXT_CAP or grounding.secrets({"host": host}):
        return nothing("no carried host")
    table = _line(lines, r"\s*\[carry\]")
    where = {"technique": _line(lines, r"\s*technique\s*="), "disposition": _line(lines, r"\s*disposition\s*="),
             "host": table and _line(lines, r"\s*host\s*=", table)}
    if not all(where.values()) or host.casefold() not in lines[where["host"] - 1].casefold():
        return nothing("technique, disposition and [carry] host must each be on a line of their own")
    at = {name: f"{source_id}:L{line}" for name, line in where.items()}
    platform = outcome.get("platform")
    if not isinstance(platform, str) or not 0 < len(platform) <= 40:
        platform = "unknown"
    finding = {"id": "f", "kind": "compromised", "about": ["d"], "basis": "cited", "technique": number,
               "standing": {"confirm": "confirmed", "refute": "refuted", "open": "suspected"}[disposition],
               "at": [at["technique"], at["host"], at["disposition"]]}
    time = carry.get("time")
    line = _line(lines, r"\s*time\s*=", table)
    if isinstance(time, datetime.datetime) and time.utcoffset() == datetime.timedelta(0):
        time = time.isoformat().replace("+00:00", "Z")
    if line and isinstance(time, str) and 0 < len(time) <= 40:
        finding["time"] = time
        if not (time.endswith("Z") and "T" in time):
            finding["time_precision"] = "as written"
        finding["at"].append(f"{source_id}:L{line}")
    parts = {"device": [{"id": "d", "hostname": host, "at": [at["host"]]}], "finding": [finding], "notes": []}
    if disposition != "refute":
        parts["technique"] = [{"id": number, "standing": "observed" if disposition == "confirm" else "suspected",
                               "platform": platform, "on": ["d"], "findings": ["f"],
                               "at": [at["technique"], at["host"]]}]
    return parts


def _union(into, more, limit=MAX_LIST):
    """Add what is not there, up to limit; whether all of it is there now."""
    for item in more:
        if item not in into:
            if len(into) >= limit:
                return False
            into.append(item)
    return True


class _Merge:
    def __init__(self, base):
        self.record = copy.deepcopy(base) if base else {}
        self.notes = []
        self.ids, self.entities, self.keys = set(), {}, {}
        for kind in (*ENTITY_KINDS, "finding"):
            for row in self.record.get(kind, []):
                self.ids.add(row["id"])
                if kind != "finding":
                    self.entities[row["id"]] = (kind, row)
        for kind in ENTITY_KINDS:
            for row in self.record.get(kind, []):
                self.keys[(kind, key(kind, row, self.entities))] = row
        self.findings = {self._same_finding(f): f for f in self.record.get("finding", [])}
        self.techniques = {(t["id"], t["platform"]): t for t in self.record.get("technique", [])}
        self.number = {}
        self.disagreements = {(tuple(c["between"]), c["why"]) for c in self.record.get("contradiction", [])}

    def new_id(self, kind):
        number = self.number.get(kind, 0) + 1
        while f"{PREFIX[kind]}{number}" in self.ids:
            number += 1
        self.number[kind] = number
        self.ids.add(f"{PREFIX[kind]}{number}")
        return f"{PREFIX[kind]}{number}"

    @staticmethod
    def _same_finding(f):
        return (f["kind"], tuple(f["about"]), f["standing"], f.get("technique"), f.get("time"), f.get("time_end"))

    def entity(self, kind, row, mapping):
        old = row["id"]
        for name in _REFERENCES:
            if row.get(name) in mapping:
                row[name] = mapping[row[name]]
        stable = (kind, key(kind, row, self.entities))
        there = self.keys.get(stable)
        if there is None:
            row["id"] = self.new_id(kind)
            self.record.setdefault(kind, []).append(row)
            self.keys[stable] = row
            self.entities[row["id"]] = (kind, row)
            mapping[old] = row["id"]
            return
        mapping[old] = there["id"]
        new = False
        for name, value in row.items():
            if name in ("id", "at"):
                continue
            if name not in there:
                there[name], new = value, True
            elif isinstance(value, list):
                before = len(there[name])
                if not _union(there[name], value):
                    self.notes.append(f"{there['id']}: more than {MAX_LIST} values of {name}; not all are listed")
                new = new or len(there[name]) > before
            elif str(value).casefold() != str(there[name]).casefold() and name not in _REFERENCES:
                if name in _ONE_VALUE:
                    self.disagreement(there, name, value, row)
                else:
                    self.notes.append(f"{there['id']}: also seen with another {name}, at {row.get('at', ['?'])[0]}")
        there.setdefault("at", [])
        _union(there["at"], row.get("at", []), MAX_LIST if new else _ENOUGH)

    def disagreement(self, there, name, value, row):
        why = f"{name}: {str(there[name])[:200]!r} and {str(value)[:200]!r}"
        listed = self.record.setdefault("contradiction", [])
        if ((there["id"],), why) not in self.disagreements:
            self.disagreements.add(((there["id"],), why))
            at = list(dict.fromkeys([*there.get("at", [])[:2], *row.get("at", [])[:2]]))
            listed.append({"between": [there["id"]], "why": why, **({"at": at} if at else {})})

    def part(self, part):
        part, mapping = copy.deepcopy(part), {}

        def moved(ids):
            return [mapping.get(i, i) for i in ids]

        for kind in ENTITY_KINDS:
            for row in part.get(kind, []):
                self.entity(kind, row, mapping)
        for finding in part.get("finding", []):
            finding["about"] = moved(finding["about"])
            if "from" in finding:
                finding["from"] = moved(finding["from"])
            there = self.findings.get(self._same_finding(finding))
            if there is None:
                old, finding["id"] = finding["id"], self.new_id("finding")
                mapping[old] = finding["id"]
                self.record.setdefault("finding", []).append(finding)
                self.findings[self._same_finding(finding)] = finding
            else:
                mapping[finding["id"]] = there["id"]
                _union(there.setdefault("at", []), finding.get("at", []), _ENOUGH)
        for technique in part.get("technique", []):
            for name in ("on", "findings"):
                if name in technique:
                    technique[name] = moved(technique[name])
            there = self.techniques.get((technique["id"], technique["platform"]))
            if there is None:
                self.record.setdefault("technique", []).append(technique)
                self.techniques[(technique["id"], technique["platform"])] = technique
                continue
            if technique["standing"] == "observed":
                there["standing"] = "observed"
            for name, limit in (("on", MAX_LIST), ("findings", MAX_LIST), ("at", _ENOUGH)):
                if name in technique and not _union(there.setdefault(name, []), technique[name], limit) \
                        and name != "at":
                    self.notes.append(f"technique {technique['id']}: more than {limit} {name}; not all are listed")
        for row in part.get("contradiction", []):
            row["between"] = moved(row["between"])
            self.record.setdefault("contradiction", []).append(row)
        self.notes += part.get("notes", [])


def merge(parts, base=None):
    """One record from parts (and a record already written): entities of one key are one entry, citing every place."""
    merged = _Merge(base)
    for part in parts:
        merged.part(part)
    return {**merged.record, **({"notes": merged.notes} if merged.notes else {})}


def draft_record(bundle, record_id, author, data_dir=None, notes=None):
    """A record of every event and hunt-outcome source. notes: a list that gets what was left out."""
    skeletons, table = load_attack(data_dir or DATA), load_table(data_dir)
    parts = []
    for source_id in sorted(bundle.sources, key=lambda s: int(s[1:])):
        kind = bundle.sources[source_id]["kind"]
        if kind == "ocsf":
            parts.append(from_ocsf(bundle, source_id, table, skeletons))
        elif kind == "hunt-outcome":
            parts.append(from_hunt(bundle, source_id, skeletons))
    merged = merge(parts, {"schema": SCHEMA, "id": record_id, "author": author})
    left = merged.pop("notes", [])
    if notes is not None:
        notes += left
    return merged
