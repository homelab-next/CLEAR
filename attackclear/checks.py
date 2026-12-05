"""Mechanical checks of the written files. A file with a problem is not served."""

import datetime
import re
import tomllib
from pathlib import Path

from .model import CLASSES, DOMAINS, EFFECTS, ENTITY_KINDS, PHASES, REVERSIBLE, ROLES

# written text names evidence, never a security product, a SIEM or a vendor's field. Operating-system artefacts and
# attacker tools are allowed. An entry ending in "." or "_" is a field prefix.
DENIED = (
    "splunk", "sourcetype", "elasticsearch", "elastic security", "elastic stack", "kibana", "logstash", "winlogbeat",
    "opensearch", "wazuh", "qradar", "arcsight", "logrhythm", "sumo logic", "graylog", "exabeam", "securonix",
    "datadog", "chronicle", "microsoft sentinel", "azure sentinel", "fortisiem", "insightidr",
    "crowdstrike", "sentinelone", "carbon black", "cortex xdr", "cybereason", "tanium", "trellix", "mcafee",
    "symantec", "sophos", "trend micro", "kaspersky", "rapid7", "palo alto", "fortinet",
    "microsoft defender", "windows defender", "defender for endpoint", "defender for identity",
    "defender for office", "defender for cloud", "sysmon", "osquery", "zeek", "suricata", "snort", "ocsf",
    "deviceprocessevents", "devicenetworkevents", "devicelogonevents", "devicefileevents",
    "data.win.", "win.eventdata.", "win.system.", "winlog.", "_source.", "data_json",
)
_DENIED = [(term, re.compile(r"(?<![a-z0-9])" + re.escape(term) + (r"(?![a-z0-9])" if term[-1].isalnum() else "")))
           for term in DENIED]

# written text says what is done; the commands of one environment belong to its private binding
COMMAND = re.compile(r"(?m)(^\s*[$#>] )|(\s-{1,2}[A-Za-z][\w-]*[ =]\S)|(\|\s*\w)|(;\s*\w+ )|`")

ACTION_NAME = re.compile(r"[a-z][a-z0-9-]{2,39}")
ACTION_KEYS = ("author", "title", "phase", "domain", "target", "classes", "effect", "reversible", "rollback",
               "approver", "needs", "do", "breaks", "verify", "visible", "visible_how", "platforms")
# an action applies to an entity, to the incident as a whole or (a hunt) to a technique
ACTION_TARGETS = (*ENTITY_KINDS, "incident", "technique")
ACTION_CAPS = {"author": 100, "title": 80, "do": 600, "breaks": 400, "verify": 400, "rollback": 400,
               "visible_how": 300, "needs": 200}
NEEDS = 6


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _denied(data):
    found = {term for text in _strings(data) for term, pattern in _DENIED if pattern.search(text.lower())}
    return [f"denied term {term!r}" for term in sorted(found)]


def _unknown(table, keys, where, out):
    out += [f"unknown key {key!r}{where}" for key in table if key not in keys]


def _text(table, key, out, label=None, cap=None, required=True):
    """The text under a key, checked; '' when it is not there or not text."""
    label = label or key
    value = table.get(key)
    if value is None or value == "":
        if required:
            out.append(f"missing {label}")
        return ""
    if not isinstance(value, str):
        out.append(f"{label} must be text")
        return ""
    if cap is not None and len(value) > cap:
        out.append(f"{label} is {len(value)} characters, the cap is {cap}")
    return value


def _tables(data, key, out):
    value = data.get(key, [])
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    out.append(f"{key} must be a list of tables")
    return []


def as_date(value):
    """The calendar date a value says (a TOML date, or text YYYY-MM-DD), or None."""
    if isinstance(value, datetime.date):
        return None if isinstance(value, datetime.datetime) else value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def load(path):
    """(the file's content, None) or (None, the problem)."""
    try:
        return tomllib.loads(Path(path).read_bytes().decode("utf-8")), None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as error:
        return None, f"not readable TOML: {str(error)[:200]}"


def _one_of(table, key, values, out, label=None):
    label = label or key
    value = table.get(key)
    if value is None:
        out.append(f"missing {label}")
    elif not isinstance(value, str) or value not in values:
        out.append(f"{label} must be one of: {', '.join(values)}")


def _commands(table, keys, out, label=""):
    out += [f"{label}{key}: write what is done, not the command" for key in keys
            if isinstance(table.get(key), str) and COMMAND.search(table[key])]


def _strings_list(table, key, out, label=None):
    """The list of non-empty text under a key; [] when it is not there or not such a list."""
    label = label or key
    value = table.get(key, [])
    if isinstance(value, list) and all(isinstance(item, str) and item for item in value):
        return value
    out.append(f"{label} must be a list of text")
    return []


def action_problems(name, data, platforms):
    """What is wrong with data/actions/<name>.toml. platforms: every platform a technique has."""
    out = []
    if not ACTION_NAME.fullmatch(name):
        out.append("the id (the file name) must be 3 to 40 of a-z, 0-9 and -, starting with a letter")
    _unknown(data, ACTION_KEYS, "", out)
    for key in ("author", "title", "do"):
        _text(data, key, out, cap=ACTION_CAPS[key])
    for key, values in (("phase", PHASES), ("domain", DOMAINS), ("target", ACTION_TARGETS), ("effect", EFFECTS),
                        ("reversible", REVERSIBLE), ("approver", ROLES)):
        _one_of(data, key, values, out)
    effect, reversible = data.get("effect"), data.get("reversible")
    classes = data.get("classes")
    if "classes" not in data:
        out.append("missing classes")
        classes = []
    elif not isinstance(classes, list) or not classes or not all(c in CLASSES for c in classes):
        out.append(f"classes must be a list of: {', '.join(CLASSES)}")
        classes = []
    changing = effect != "read-only"
    for key in ("breaks", "verify"):
        _text(data, key, out, cap=ACTION_CAPS[key], required=changing)
    _text(data, "rollback", out, cap=ACTION_CAPS["rollback"], required=reversible != "no")
    if effect == "read-only":
        if reversible != "yes":
            out.append("reversible must be yes for a read-only action")
        out += [f"classes: {c} cannot be read-only" for c in classes if c in ("destroys-volatile", "destroys-disk")]
    if effect == "destructive" and reversible == "yes":
        out.append("reversible cannot be yes for a destructive action")

    visible = data.get("visible")
    if visible is None:
        out.append("missing visible")
    elif not isinstance(visible, bool):
        out.append("visible must be true or false")
    seen = "attacker-visible" in classes
    if seen and visible is not True:
        out.append("visible must be true for an attacker-visible action")
    _text(data, "visible_how", out, cap=ACTION_CAPS["visible_how"], required=seen)

    needs = _strings_list(data, "needs", out)
    if len(needs) > NEEDS:
        out.append(f"needs has {len(needs)} entries, the cap is {NEEDS}")
    out += [f"needs entry is {len(n)} characters, the cap is {ACTION_CAPS['needs']}"
            for n in needs if len(n) > ACTION_CAPS["needs"]]

    if "platforms" not in data:
        out.append("missing platforms")
    else:
        named = _strings_list(data, "platforms", out)
        if data["platforms"] == []:
            out.append("platforms must name at least one platform")
        out += [f"platforms: no technique has {p!r}" for p in named if p.lower() not in platforms]
    _commands(data, ("do", "verify", "rollback"), out)
    return out + _denied(data)
