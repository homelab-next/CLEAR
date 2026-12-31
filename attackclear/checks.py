"""Mechanical checks of the written files. A file with a problem is not served."""

import datetime
import functools
import re
import tomllib
import unicodedata
from collections import Counter
from pathlib import Path

from .principal import CONFUSABLE
from .model import (ANSWERS, CLASSES, DANGER, DEVICE_FUNCTIONS, DOMAINS, EFFECTS, ENTITY_KINDS, FINDING_RELATIONS, FINDING_STATES, PERSISTENCE_KINDS,
                    PHASES, PROTECTED_KINDS, QUESTIONS, REVERSIBLE,
                    ROLES, STRATEGIES, TRUST, USER_TYPES, is_external, load_attack, same)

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
# the same terms with the letters apart: "Crowd Strike", "c-r-o-w-d-s-t-r-i-k-e"
_APART = [(term, "".join(term.split()), re.compile(r"(?<![a-z0-9])" + r"[\s\-_.]*".join(re.escape(c) for c in term if not c.isspace())
                            + (r"(?![a-z0-9])" if term[-1].isalnum() else ""))) for term in DENIED]


def _folded(text):
    """Lower case, with letters of other scripts that look like ours turned into ours and invisible characters gone."""
    text = unicodedata.normalize("NFKC", text).casefold().translate(CONFUSABLE)
    return "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf") or c.isspace())


# written text says what is done; the commands of one environment belong to its private binding
# (a Windows switch, /s or /q, beside another or beside a drive or share path)
_SWITCH = r"(?<![^\s(])/[A-Za-z]{1,2}(?![\w/])"
_PATH = r"(?:[A-Za-z]:\\|\\\\)"
COMMAND = re.compile(r"(?m)(^\s*[$#>] )|(\s-{1,2}[A-Za-z][\w-]*[ =]\S)|(\|\s*\w)|(;\s*\w+ )|`"
                     rf"|({_SWITCH}\s+(?:{_SWITCH}|{_PATH}))|({_PATH}\S*\s+{_SWITCH})")

ACTION_NAME = re.compile(r"[a-z][a-z0-9-]{2,39}")
ACTION_KEYS = ("author", "title", "phase", "domain", "target", "classes", "effect", "reversible", "rollback",
               "approver", "needs", "do", "breaks", "verify", "visible", "visible_how", "platforms")
# an action applies to an entity, to the incident as a whole or (a hunt) to a technique
# "procedure": a procedure by its key (design 7.9), which only research and its approval apply to
ACTION_TARGETS = (*ENTITY_KINDS, "incident", "technique", "procedure")
ACTION_CAPS = {"author": 100, "title": 80, "do": 600, "breaks": 400, "verify": 400, "rollback": 400,
               "visible_how": 300, "needs": 200}
NEEDS = 6
IDENTITY_TIER_ACTIONS = ("revoke-cloud-key", "disable-cloud-identity")

RESPONSE_KEYS = ("author", "residue", "blind", "locate", "external", "uses", "implies", "harden", "assess", "triage")
USE_KEYS = ("action", "target", "when", "platform", "why", "basis")
IMPLIES_KEYS = ("finding", "about", "given", "why")
HARDEN_KEYS = ("mitigation", "weakness")
ASSESS_KEYS = ("claim",)
TRIAGE_KEYS = ("if", "then")
USE_TARGETS = ("device", "user", "process", "file", "endpoint", "resource", "dataset",
               *(f"persistence:{kind}" for kind in PERSISTENCE_KINDS), "incident")
IMPLIES_ABOUT = ("users-logged-on", "device", "user")
GIVEN = ("standing:observed", "standing:suspected")
# every condition a use's "when" may state; there is no other syntax
CONDITIONS = frozenset((
    *GIVEN, *(f"answer:{q}={a}" for q in QUESTIONS for a in ANSWERS),
    *(f"function:{f}" for f in DEVICE_FUNCTIONS), *(f"type:{t}" for t in USER_TYPES),
    "kind:recovery", "not-kind:recovery"))
RESPONSE_CAP = 600
USES = 16
# the classes of action that are due whether or not harm is still being done
AFTER_THE_HARM = frozenset(("remove", "verify", "lift", "return", "handover"))
LOCATE = 12
# a basis "ref:<source>:<id>" names a public reference, as in HUNT
REF_BASIS = re.compile(r"ref:(sigma|splunk|atomic|car|hearth):[A-Za-z0-9._-]+")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


@functools.lru_cache(maxsize=65536)
def _denied_in(text):
    """The denied terms in one text. Remembered: a plan reads the same responses again for every technique it looks at,
    and the time of a plan must not grow with the library."""
    folded = _folded(text)
    squeezed = re.sub(r"[\s\-_.]+", "", folded)
    return frozenset(
        {term for term, pattern in _DENIED if pattern.search(text.lower()) or pattern.search(folded)}
        | {term for term, bare, pattern in _APART
           if re.sub(r"[\s\-_.]+", "", bare) in squeezed and pattern.search(folded)})


def _denied(data):
    found = set().union(*map(_denied_in, _strings(data)))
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


RECORD_REVIEW_KEYS = ("sha256", "reviewer", "date", "verdict", "notes")
RECORD_TEST_KEYS = ("sha256", "platform", "binding", "binding_sha256", "data_build", "runner", "date", "removed",
                    "residue_found", "broke_unlisted", "rollback_ok")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def record_problems(data, tests=True):
    """A record file: reviews and, for a response, test runs. tests: whether test runs are allowed."""
    out = []
    _unknown(data, ("review", "test") if tests else ("review",), "", out)
    kinds = [("review", RECORD_REVIEW_KEYS)] + ([("test", RECORD_TEST_KEYS)] if tests else [])
    for kind, keys in kinds:
        for where, entry in _rows(data, kind, keys, out):
            for key in keys:
                label = f"{where} {key}"
                if key == "date":
                    if entry.get(key) in (None, ""):
                        out.append(f"missing {label}")
                    elif as_date(entry[key]) is None:
                        out.append(f"{label}: date must be a real calendar date, YYYY-MM-DD")
                elif key in ("removed", "residue_found", "broke_unlisted"):
                    if not isinstance(entry.get(key), bool):
                        out.append(f"{label} must be true or false")
                elif key == "verdict":
                    _one_of(entry, key, ("pass", "fail"), out, label)
                elif key == "rollback_ok":
                    _one_of(entry, key, ("yes", "no", "n/a"), out, label)
                elif key.endswith("sha256"):
                    value = _text(entry, key, out, label)
                    if value and not _SHA256.fullmatch(value):
                        out.append(f"{label} must be a SHA-256 in lower case")
                else:
                    _text(entry, key, out, label, required=key != "notes")
    return out + _denied(data)


BINDING_KEYS = ("action", "protected", "defaults", "research", "obligation")
OBLIGATION_KEYS = ("point", "regime", "hours")
MAX_HOURS = 24 * 366
BOUND_KEYS = ("how", "approver", "automated", "window", "runbook", "runbook_owner")
# how much of a product's version a research request may say
VERSIONS = ("exact", "major", "none")
PROTECTED_KEYS = ("kind", "name", "why")
DEFAULTS_KEYS = ("monitor_days",)
# a binding is private: "how" may hold commands and product names, so neither is looked for here
BINDING_CAPS = {"how": 2000, "approver": 100, "window": 200, "name": 200, "why": 600, "runbook": 200,
                "runbook_owner": 100}


def binding_problems(data, actions):
    """What is wrong with data/bindings/<name>.toml. actions: the ids of the sound action files."""
    out = []
    _unknown(data, BINDING_KEYS, "", out)
    bound = data.get("action", {})
    if not isinstance(bound, dict):
        out.append("action must be a table")
        bound = {}
    for name, entry in bound.items():
        if name not in actions:
            out.append(f"unknown or rejected action {name!r}")
        if not isinstance(entry, dict):
            out.append(f"action {name} must be a table")
            continue
        _unknown(entry, BOUND_KEYS, f" in action {name}", out)
        for key in ("how", "approver", "window"):
            _text(entry, key, out, f"action {name} {key}", BINDING_CAPS[key], required=key != "window")
        if not isinstance(entry.get("automated"), bool):
            out.append(f"action {name} automated must be true or false")
        if ("runbook" in entry) != ("runbook_owner" in entry):
            out.append(f"action {name}: runbook and runbook_owner go together")
        for key in ("runbook", "runbook_owner"):
            if key in entry:
                _text(entry, key, out, f"action {name} {key}", BINDING_CAPS[key])
    for where, row in _rows(data, "protected", PROTECTED_KEYS, out):
        _one_of(row, "kind", PROTECTED_KINDS, out, f"{where} kind")
        for key in ("name", "why"):
            _text(row, key, out, f"{where} {key}", BINDING_CAPS[key])
    # the private table of how soon a communications decision point must be decided: optional, and never shipped
    for where, row in _rows(data, "obligation", OBLIGATION_KEYS, out):
        if not isinstance(row.get("point"), str) or not _NAME.fullmatch(row["point"]):
            out.append(f"{where} point must be the name of a communications point")
        _text(row, "regime", out, f"{where} regime", BINDING_CAPS["name"])
        if type(row.get("hours")) is not int or not 1 <= row["hours"] <= MAX_HOURS:
            out.append(f"{where} hours must be a whole number from 1 to {MAX_HOURS}")
    research = data.get("research", {})
    if not isinstance(research, dict):
        out.append("research must be a table")
    else:
        _unknown(research, ("versions",), " in research", out)
        if "versions" in research:
            _one_of(research, "versions", VERSIONS, out, "research versions")
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        return [*out, "defaults must be a table"]
    _unknown(defaults, DEFAULTS_KEYS, " in defaults", out)
    days = defaults.get("monitor_days")
    if days is not None and (type(days) is not int or days < 1):
        out.append("defaults monitor_days must be a whole number of days, at least 1")
    return out


INTAKE_KEYS = ("uid", "activity", "finding", "about", "standing")
OCSF_VERSION = "1.10.0"
INTAKE_ABOUT = ("user", "host", "device", "process", "dst_endpoint", "job", "file")
# code never concludes more than probable
INTAKE_STANDINGS = ("suspected", "probable")


def intake_problems(data):
    """What is wrong with data/intake/ocsf.toml."""
    out = []
    _unknown(data, ("version", "class"), "", out)
    if data.get("version") != OCSF_VERSION:
        out.append(f"version must be {OCSF_VERSION}")
    for where, row in _rows(data, "class", INTAKE_KEYS, out):
        for key in ("uid", "activity"):
            if (key == "uid" or key in row) and type(row.get(key)) is not int:
                out.append(f"{where} {key} must be a whole number")
        _one_of(row, "finding", (*FINDING_STATES, *FINDING_RELATIONS), out, f"{where} finding")
        _one_of(row, "standing", INTAKE_STANDINGS, out, f"{where} standing")
        about = _strings_list(row, "about", out, f"{where} about")
        if not about or any(a not in INTAKE_ABOUT for a in about):
            out.append(f"{where} about must name some of: {', '.join(INTAKE_ABOUT)}")
    return out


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
    # a key is a way into an identity: it is revoked in the first tier of a containment done in parts (R07)
    if name in IDENTITY_TIER_ACTIONS and data.get("domain") != "identity":
        out.append(f"{name} must have domain identity, whatever it is revoked from")
    return out + _denied(data)


def _without_refs(data):
    """The response without its well-formed ref bases: a source's name in one is not the text naming a product."""
    uses = data.get("uses")
    if not isinstance(uses, list):
        return data
    return {**data, "uses": [
        {key: value for key, value in use.items()
         if not (key == "basis" and isinstance(value, str) and REF_BASIS.fullmatch(value))}
        if isinstance(use, dict) else use for use in uses]}


def _prose(table, key, out, label=None):
    """A required piece of written text: capped, and no command."""
    _text(table, key, out, label, RESPONSE_CAP)
    _commands(table, (key,), out, "" if label is None else label[:-len(key)])


def _rows(data, key, keys, out):
    """(where, table) of each table under key, its unknown keys reported."""
    for position, table in enumerate(_tables(data, key, out), 1):
        where = f"{key} {position}"
        _unknown(table, keys, f" in {where}", out)
        yield where, table


def _never_together(when):
    """The pairs of conditions of one step of which only one can hold: two answers to one question, two functions or
    types of one target, kind and not-kind. A step that names both is in no plan, or leaves it with the answer."""
    given = sorted({c for c in when if c in CONDITIONS and not c.startswith("standing:")}
                   if isinstance(when, list) and all(isinstance(c, str) for c in when) else ())
    about = [c.removeprefix("not-").partition("=" if c.startswith("answer:") else ":")[0] for c in given]
    return [(one, other) for i, one in enumerate(given) for j, other in enumerate(given)
            if i < j and about[i] == about[j]]


def _use_problems(where, use, number, skeleton, actions, out):
    action = _text(use, "action", out, f"{where} action")
    _one_of(use, "target", USE_TARGETS, out, f"{where} target")
    platform = _text(use, "platform", out, f"{where} platform")
    _prose(use, "why", out, f"{where} why")
    if platform and not any(same(platform, p) for p in skeleton["platforms"]):
        out.append(f"{where} platform: {number} does not list {platform!r}")
    if action and action not in actions:
        out.append(f"{where}: unknown or rejected action {action!r}")
    elif action:
        target, wanted = use.get("target"), actions[action]["target"]
        if target in USE_TARGETS and target.partition(":")[0] != wanted:
            out.append(f"{where} target: {action} applies to {wanted}, not {target}")
        if platform and not any(same(platform, p) for p in actions[action]["platforms"]):
            out.append(f"{where}: the action {action} does not apply to {platform}")
    for condition in _strings_list(use, "when", out, f"{where} when"):
        if condition not in CONDITIONS:
            out.append(f"{where} when: {condition!r} is not a condition")
    out += [f"{where} when: {' and '.join(pair)} never hold together (all conditions of a step must hold)"
            for pair in _never_together(use.get("when"))]
    if action in actions and AFTER_THE_HARM & set(actions[action].get("classes", ())) and isinstance(use.get("when"), list) \
            and "answer:active_harm=yes" in use["when"]:
        out.append(f"{where} when: {action} may not wait for answer:active_harm=yes: the plan would lose it once the harm "
                   "is over, and what the attacker left would stay")
    basis = _text(use, "basis", out, f"{where} basis")
    listed = {f"mitigation:{m['id']}" for m in skeleton["mitigations"]}
    if basis and basis != "writer" and basis not in listed and not REF_BASIS.fullmatch(basis):
        out.append(f"{where} basis: {basis!r} is not writer, ref:<source>:<id> or mitigation:<id> with an id MITRE "
                   f"lists for {number}")


def response_problems(number, data, skeletons, actions):
    """What is wrong with data/responses/<number>.toml. actions: the sound action files, by id."""
    skeleton = skeletons.get(number)
    if skeleton is None:
        return [f"{number!r} is not a live technique ID"]
    out = []
    _unknown(data, RESPONSE_KEYS, "", out)
    _text(data, "author", out, cap=ACTION_CAPS["author"])
    out += _denied(_without_refs(data))
    if is_external(skeleton["tactics"]):
        _prose(data, "external", out)
        if set(data) & set(RESPONSE_KEYS) - {"author", "external"}:
            out.append("an external technique has only author and external")
        return out
    if "external" in data:
        out.append("external is only for a reconnaissance or resource-development technique")
    for key in ("residue", "blind"):
        _prose(data, key, out)

    locate = _strings_list(data, "locate", out)
    if len(locate) > LOCATE:
        out.append(f"locate has {len(locate)} entries, the cap is {LOCATE}")
    for other in locate:
        if other == number:
            out.append("locate names the technique itself")
        elif other not in skeletons:
            out.append(f"locate: {other!r} is not a live technique ID")

    uses = list(_rows(data, "uses", USE_KEYS, out))
    # by platform: a reader sees the uses of one, so a response for three platforms may hold three times as many
    counted = Counter(str(use.get("platform")).lower() for _, use in uses)
    out += [f"uses has {count} entries for {name[:40]}, the cap is {USES}"
            for name, count in sorted(counted.items()) if count > USES]
    for where, use in uses:
        _use_problems(where, use, number, skeleton, actions, out)

    for where, row in _rows(data, "implies", IMPLIES_KEYS, out):
        for key, values in (("finding", FINDING_STATES), ("about", IMPLIES_ABOUT), ("given", GIVEN)):
            _one_of(row, key, values, out, f"{where} {key}")
        _prose(row, "why", out, f"{where} why")
    listed = {m["id"] for m in skeleton["mitigations"]}
    for where, row in _rows(data, "harden", HARDEN_KEYS, out):
        mitigation = _text(row, "mitigation", out, f"{where} mitigation")
        if mitigation and mitigation not in listed:
            out.append(f"{where} mitigation: MITRE does not list {mitigation!r} for {number}")
        _text(row, "weakness", out, f"{where} weakness", RESPONSE_CAP)
    for where, row in _rows(data, "assess", ASSESS_KEYS, out):
        _prose(row, "claim", out, f"{where} claim")

    triage = list(_rows(data, "triage", TRIAGE_KEYS, out))
    for where, row in triage:
        _text(row, "if", out, f"{where} if", RESPONSE_CAP)
        then = _text(row, "then", out, f"{where} then")
        if then and then not in skeleton["subtechniques"]:
            out.append(f"{where} then: {then!r} is not a sub-technique of {number}")
    if skeleton["subtechniques"] and not triage and any(use.get("target") != "incident" for _, use in uses):
        out.append("a technique with sub-techniques needs triage, or uses of the incident only")
    return out


def _folder(data_dir, folder, names, wrong, problems_of, subfolders=()):
    """The problems of every file of one folder, each starting with the file."""
    out = []
    directory = Path(data_dir, folder)
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        label = f"{folder}/{path.name}"
        if path.is_dir() and path.name in subfolders:
            continue
        if path.suffix != ".toml" or not path.is_file() or (names is not None and path.stem not in names):
            out.append(f"{label}: {wrong}")
            continue
        data, broken = load(path)
        out += [f"{label}: {p}" for p in ([broken] if broken else problems_of(path.stem, data))]
    return out


def platforms_of(skeletons):
    """Every platform a technique or one of its analytics names, in lower case."""
    return {p.lower() for s in skeletons.values()
            for p in [*s["platforms"], *(p for a in s["detection"]["analytics"] for p in a["platforms"])]}


def sound_actions(data_dir, platforms):
    """The action files that pass their checks, by id."""
    found = {}
    for path in sorted(Path(data_dir, "actions").glob("*.toml")):
        data, broken = load(path)
        if not broken and not action_problems(path.stem, data, platforms):
            found[path.stem] = data
    return found


def _record_files(data_dir, skeletons):
    names = {path.stem for path in Path(data_dir, "actions").glob("*.toml")}
    return [
        *_folder(data_dir, "records", {*skeletons, "rules"}, "not a live technique ID",
                 lambda name, data: record_problems(data, tests=name != "rules"), subfolders=("actions",)),
        *_folder(data_dir, "records/actions", names, "no such action",
                 lambda _, data: record_problems(data, tests=False)),
    ]


def check(data_dir):
    """"<file>: <problem>" for every fault in the written files; an empty list is clean. An absent folder is clean."""
    data_dir = Path(data_dir)
    skeletons = load_attack(data_dir)
    if not skeletons:
        return ["attack: no skeletons"]
    platforms = platforms_of(skeletons)
    actions = sound_actions(data_dir, platforms)
    return [
        *_folder(data_dir, "actions", None, "not a TOML file",
                 lambda name, data: action_problems(name, data, platforms)),
        *_folder(data_dir, "responses", skeletons, "not a live technique ID",
                 lambda number, data: response_problems(number, data, skeletons, actions)),
        *_record_files(data_dir, skeletons),
        *rules_problems(data_dir, actions),
        *reference_problems(data_dir),
        *_folder(data_dir, "intake", ("ocsf",), "not the intake table", lambda _, data: intake_problems(data)),
        *_folder(data_dir, "bindings", None, "not a TOML file", lambda _, data: binding_problems(data, actions)),
        *procedure_problems(data_dir),
    ]


REFERENCE_SHELLS = ("posix", "cmd", "powershell", "aws", "az", "gcloud", "other")
REFERENCE_ROWS = {"verb": ("shell", "verb", "effect"), "method": ("method", "effect"),
                  "command": ("shell", "name", "sub", "effect"), "option": ("shell", "name", "sub", "option", "effect"),
                  "review": ("reviewer", "date", "verdict")}


def reference_problems(data_dir):
    """"reference/<file>: <problem>" for data/reference/core.toml and effects.toml, read here and not by the engine's
    own reader; a folder that is not there has none."""
    out = []
    for name in ("core", "effects"):
        path = Path(data_dir, "reference", f"{name}.toml")
        if not path.is_file():
            continue
        data, broken = load(path)
        found = [broken] if broken else []
        if data is not None:
            keys = ("author", "platform", "package") if name == "core" else ("author", *REFERENCE_ROWS)
            _unknown(data, keys, "", found)
            _text(data, "author", found, cap=100)
            if name == "effects":
                for table, needs in REFERENCE_ROWS.items():
                    rows = data.get(table, [])
                    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                        found.append(f"{table} is a list of tables")
                        continue
                    for number, row in enumerate(rows, 1):
                        found += [f"{table} {number}: {k} is needed" for k in needs if not isinstance(row.get(k), str)
                                  or (k != "sub" and not row[k])]
                        found += [f"{table} {number}: unknown key {k!r}" for k in row if k not in needs]
                        if "effect" in row and row["effect"] not in EFFECTS:
                            found.append(f"{table} {number}: effect must be one of: {', '.join(EFFECTS)}")
                        if "shell" in row and row["shell"] not in REFERENCE_SHELLS:
                            found.append(f"{table} {number}: shell is none of them")
            else:
                listed = {r.get("name") for r in data.get("platform", []) if isinstance(r, dict)}
                if not listed:
                    found.append("no platform")
                for number, row in enumerate(data.get("package", []), 1):
                    if not isinstance(row, dict) or row.get("platform") not in listed or not isinstance(
                            row.get("name"), str) or not isinstance(row.get("kinds"), list):
                        found.append(f"package {number}: needs a listed platform, a name and kinds")
            found += _denied(data)
        out += [f"reference/{name}.toml: {p}" for p in found]
    return out


RULE_FILES = ("order", "select", "roles", "questions")
# what a research request asks and how an answer is judged (design 7.3): needed only where a step needs a procedure
RESEARCH = "research"
MUST_ANSWER = ("applies", "prerequisites", "steps", "verify", "rollback", "breaks", "blind", "conflicts")
EFFECT_LEVELS = ("read-only", "changes", "irreversible")
LIMITS = ("max_age_days", "advisory_age_days", "span_lines", "span_chars", "excerpt_public", "per_source_public")
_PLACEHOLDER = re.compile(r"[a-z][a-z_]{1,39}")
# the table of source hosts (design 7.6): which hosts are trusted, and how far
SOURCES = "sources"
HOST_LEVELS = ("vendor", "authority", "established", "community")
_SUFFIX = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
# the danger screen and the tripwire (design 7.7)
DANGER_TABLE = "danger"
APPLIES_TO = ("command", "text", "both")
RULE_KINDS = ("before", "together", "gate")
# procedure: the first step is on the procedure the then step needs
RELATE = ("same", "incident", "procedure", *FINDING_RELATIONS)
# (required, optional) keys of a rule of each kind, besides the ones every rule has
_RULE_SHARED = ("id", "kind", "why", "risk"), ("where", "when")
_RULE_KEYS = {"before": (("first", "then", "relate"), ("ensure",)),
              "together": (("then", "group", "window"), ("fallback", "warning", "partial_when", "doubtful")),
              "gate": (("first", "then", "decider", "question"), ("informed_by", "one_step_when_small"))}
_RULE_ID = re.compile(r"R\d{2}")
_NAME = re.compile(r"[a-z][a-z0-9-]{1,39}")
_WHEN = re.compile(r"answer:([a-z_]+)(=|!=)(yes|no)")
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
# then: filters; "eradication" is every action of the eradicate phase
WHERE = (*(f"then:{f}" for f in (*FINDING_STATES, "protected", "weak-identity", "unconfirmed", "irreversible",
                                 "changing", "contradicted", "eradication", "procedural", "tenant-wide")),)
# first:identity-plane: the first step acts in the identity plane (its action's domain is identity, or its target, or
# what that lives on, is a directory)
FIRST_WHERE = (*(f"first:{f}" for f in FINDING_STATES), "first:identity-plane")
# docs/decisions.md, R07: the order when containment cannot all happen at once, and what is said about it
TIERS = ["identity", "network", "machines"]
NOTICE = "attacker may notice"
# design 2.6: when what is certain goes at once, and what holds a containment step out for a person's decision
PARTIAL_WHEN = ["answer:active_harm=yes"]
DOUBTFUL = ("then:contradicted", "then:weak-identity", "then:irreversible", "then:tenant-wide")
CAUTIOUS = ("yes", "no")
SELECT_KEYS = ("author", "default", "always")
DEFAULT_KEYS = ("finding", "target", "action", "when")
ROLE_KEYS = ("title", "decides")
QUESTION_KEYS = ("ask", "cautious")


def _when_problems(row, where, out):
    for condition in _strings_list(row, "when", out, f"{where} when"):
        match = _WHEN.fullmatch(condition)
        name = condition.partition(":")[2]
        if not (match and match[1] in QUESTIONS) and not (condition.startswith("strategy:") and name in STRATEGIES):
            out.append(f"{where} when: {condition!r} is not answer:<question>=yes|no, !=, or strategy:<name>")


def _waits_on_evidence(row, actions):
    """Whether a rule would make containment, or all that the attacker sees, wait for a capture or a hunt."""
    reaches = row.get("then") in ("contain", "attacker-visible") or (
        row.get("then") == "any" and "then:eradication" not in row.get("where", []))
    if not reaches:
        return False
    if row.get("kind") == "before":
        return row.get("first") in ("preserve-volatile", "locate")
    if row.get("kind") != "gate" or "then:contradicted" in row.get("where", []):
        return False
    return any(_TECHNIQUE.fullmatch(name)
               or {"locate", "preserve-volatile"} & set(actions.get(name, {}).get("classes", []))
               for name in row.get("informed_by", []) if isinstance(name, str))


def _rule_problems(where, row, actions, skeletons, out):
    kind = row.get("kind")
    if kind not in RULE_KINDS:
        out.append(f"{where}: missing kind" if kind is None
                   else f"{where} kind must be one of: {', '.join(RULE_KINDS)}")
    required, optional = _RULE_KEYS.get(kind if isinstance(kind, str) else None, ((), ()))
    required = (*_RULE_SHARED[0], *required)
    allowed = (*required, *_RULE_SHARED[1], *optional)
    if kind in RULE_KINDS:
        _unknown(row, allowed, f" in {where}", out)
    out += [f"{where}: missing {key}" for key in required if key != "kind" and row.get(key) in (None, "")]
    for key in ("why", "risk", "question", "window", "warning"):
        _text(row, key, out, f"{where} {key}", RESPONSE_CAP, required=False)
    rid = row.get("id")
    if rid is not None and (not isinstance(rid, str) or not _RULE_ID.fullmatch(rid)):
        out.append(f"{where} id must be R and two digits")

    for key in ("first", "then"):
        if kind not in RULE_KINDS or key not in row or (kind == "gate" and key == "first"):
            continue
        values = CLASSES if key == "first" or kind == "together" else (*CLASSES, "any")
        _one_of(row, key, values, out, f"{where} {key}")
    if "relate" in row:
        _one_of(row, "relate", RELATE, out, f"{where} relate")
    allowed_where = (*WHERE, *FIRST_WHERE) if kind == "before" else WHERE
    out += [f"{where} where: {v!r} is not a filter" for v in _strings_list(row, "where", out, f"{where} where")
            if v not in allowed_where]
    _when_problems(row, where, out)

    ensure = row.get("ensure")
    if kind == "before" and ensure is not None:
        if not isinstance(ensure, str) or ensure not in actions:
            out.append(f"{where} ensure: unknown action {ensure!r}")
        elif row.get("first") not in actions[ensure]["classes"]:
            out.append(f"{where} ensure: {ensure} is not of class {row.get('first')}")

    if kind == "together":
        group = _text(row, "group", out, f"{where} group", 40, required=False)
        if group and not _NAME.fullmatch(group):
            out.append(f"{where} group must be a name of a-z, 0-9 and -")
        if (row.get("then") == "contain") != (group == "containment"):
            out.append(f"{where}: containment is one group: the group must be 'containment' exactly when then is contain")
        if group == "containment":
            out += [f"{where}: missing {key}" for key in ("fallback", "warning", "partial_when", "doubtful")
                    if key not in row]
            if "partial_when" in row and row["partial_when"] != PARTIAL_WHEN:
                out.append(f"{where} partial_when must be {PARTIAL_WHEN}")
            doubtful = row.get("doubtful")
            if "doubtful" in row and not (isinstance(doubtful, list) and doubtful
                                          and all(d in DOUBTFUL for d in doubtful)):
                out.append(f"{where} doubtful must list some of: {', '.join(DOUBTFUL)}")
            if "fallback" in row and row["fallback"] != TIERS:
                out.append(f"{where} fallback must be, in this order: {', '.join(TIERS)}")
            if "warning" in row and NOTICE not in str(row["warning"]):
                out.append(f"{where} warning must say that the {NOTICE}")
        else:
            out += [f"{where}: {key} is for the containment group"
                    for key in ("fallback", "warning", "partial_when", "doubtful") if key in row]

    if kind == "gate":
        first = row.get("first")
        if first is not None and (not isinstance(first, str) or not _NAME.fullmatch(first)):
            out.append(f"{where} first must name the decision: a-z, 0-9 and -")
        if "decider" in row:
            _one_of(row, "decider", ROLES, out, f"{where} decider")
        if first == "scope-settled":
            if row.get("decider") != "incident-lead":
                out.append(f"{where}: scope-settled is decided by the incident-lead")
            if row.get("then") in ("contain", "attacker-visible"):
                out.append(f"{where}: scope is never settled before containment")
        if "one_step_when_small" in row:
            if not isinstance(row["one_step_when_small"], bool):
                out.append(f"{where} one_step_when_small must be true or false")
            if first != "scope-settled":
                out.append(f"{where}: one_step_when_small is for scope-settled only")
        for name in _strings_list(row, "informed_by", out, f"{where} informed_by"):
            if _TECHNIQUE.fullmatch(name):
                if name not in skeletons:
                    out.append(f"{where} informed_by: {name!r} is not a live technique ID")
                if "hunt" not in actions:
                    out.append(f"{where} informed_by: unknown action 'hunt'")
            elif name not in actions:
                out.append(f"{where} informed_by: unknown action {name!r}")
            elif actions[name]["effect"] != "read-only":
                out.append(f"{where} informed_by: {name} must be read-only")

    if not any(p.startswith(where) for p in out) and _waits_on_evidence(row, actions) \
            and "answer:active_harm=no" not in row.get("when", []):
        out.append(f"{where}: containment waits for a capture or a hunt only when answer:active_harm=no")


def _order_problems(data, actions, skeletons):
    out = []
    _unknown(data, ("author", "rule"), "", out)
    seen = set()
    for position, row in enumerate(_tables(data, "rule", out), 1):
        rid = row.get("id")
        where = f"rule {rid if isinstance(rid, str) else position}"
        if isinstance(rid, str) and rid in seen:
            out.append(f"{where}: the id {rid} is used twice")
        seen.add(str(rid))
        _rule_problems(where, row, actions, skeletons, out)
    return out


def _select_problems(data, actions):
    out = []
    _unknown(data, SELECT_KEYS, "", out)
    # "persistence" with no kind: a persistence of every kind
    targets = (*(t for t in USE_TARGETS if t != "incident"), "persistence")
    kinds = (*FINDING_STATES, *FINDING_RELATIONS)
    for where, row in _rows(data, "default", DEFAULT_KEYS, out):
        if isinstance(row.get("finding"), list):
            if not row["finding"] or not all(isinstance(k, str) and k in kinds for k in row["finding"]):
                out.append(f"{where} finding must be one of, or a list of: {', '.join(kinds)}")
        else:
            _one_of(row, "finding", kinds, out, f"{where} finding")
        _one_of(row, "target", targets, out, f"{where} target")
        name = _text(row, "action", out, f"{where} action")
        if name and name not in actions:
            out.append(f"{where}: unknown action {name!r}")
        elif name and row.get("target") in targets and row["target"].partition(":")[0] != actions[name]["target"]:
            out.append(f"{where}: {name} applies to {actions[name]['target']}, not {row['target']}")
        elif name and row.get("target") == "persistence" and {"remove", "rebuild"} & set(actions[name]["classes"]):
            out.append(f"{where}: {name} removes: say which kind of persistence, persistence:<kind>")
        out += [f"{where} when: {c!r} is not a condition"
                for c in _strings_list(row, "when", out, f"{where} when") if c not in CONDITIONS]
    for where, row in _rows(data, "always", ("action", "when"), out):
        out += [f"{where} when: {c!r}: an always action may only ask for an answer"
                for c in _strings_list(row, "when", out, f"{where} when")
                if not (c in CONDITIONS and c.startswith("answer:"))]
        name = _text(row, "action", out, f"{where} action")
        if name and name not in actions:
            out.append(f"{where}: unknown action {name!r}")
        elif name and actions[name]["target"] != "incident":
            out.append(f"{where}: {name}: its target must be incident")
    return out


def _tables_by_name(data, key, keys, out):
    """(name, table) of [<key>.<name>] tables."""
    _unknown(data, ("author", key), "", out)
    value = data.get(key, {})
    if not isinstance(value, dict) or not all(isinstance(v, dict) for v in value.values()):
        out.append(f"{key} must hold tables")
        return
    for name, table in sorted(value.items()):
        _unknown(table, keys, f" in {key} {name}", out)
        yield name, table


def _role_problems(data):
    out = []
    for name, table in _tables_by_name(data, "role", ROLE_KEYS, out):
        if name not in ROLES:
            out.append(f"{name!r} is not a role")
        for key in ROLE_KEYS:
            _text(table, key, out, f"role {name} {key}", RESPONSE_CAP)
    return out


def _question_problems(data):
    out = []
    for name, table in _tables_by_name(data, "question", QUESTION_KEYS, out):
        if name not in QUESTIONS:
            out.append(f"{name!r} is not a question")
        _text(table, "ask", out, f"question {name} ask", RESPONSE_CAP)
        _one_of(table, "cautious", CAUTIOUS, out, f"question {name} cautious")
        if name == "active_harm" and table.get("cautious") == "no":
            out.append("question active_harm must be cautious 'yes': unsure whether harm is active means it is")
    return out


SEVERITY = "severity"
_SEVERITY_WORD = re.compile(r"[A-Z][A-Z0-9-]{1,19}")


def severity_problems(data):
    """What is wrong with rules/severity.toml. Severity only adds caution, so a file whose stronger word has a lower
    gate floor or a longer deadline than a weaker one is refused."""
    from .model import GATES, RISK
    out = []
    _unknown(data, ("author", "default", "factor", "band", "effect"), "", out)
    factors = data.get("factor", {})
    if not isinstance(factors, dict):
        return ["factor must be a table"]
    for name in RISK:
        points = factors.get(name, {}).get("points") if isinstance(factors.get(name), dict) else None
        if not isinstance(points, dict) or sorted(points) != sorted(RISK[name]):
            out.append(f"factor {name} points must score exactly: {', '.join(RISK[name])}")
        elif not all(type(v) is int and 0 <= v <= 100 for v in points.values()):
            out.append(f"factor {name} points must be whole numbers from 0 to 100")
        elif [points[w] for w in RISK[name]] != sorted(points.values()):
            out.append(f"factor {name}: a more worrying word never scores fewer points")
    out += [f"unknown factor {name!r}" for name in factors if name not in RISK]
    bands = [row for _, row in _rows(data, "band", ("word", "from"), out)]
    words = [row.get("word") for row in bands]
    if not bands:
        return [*out, "no band"]
    if not all(isinstance(w, str) and _SEVERITY_WORD.fullmatch(w) for w in words) or len(set(words)) != len(words):
        out.append("band word must be upper case, up to 20 characters, each different")
    starts = [row.get("from") for row in bands]
    if not all(type(v) is int and v >= 0 for v in starts) or starts != sorted(set(starts)) or starts[0] != 0:
        out.append("band from must be whole numbers, rising, the first 0")
    effects = data.get("effect", {})
    if not isinstance(effects, dict) or sorted(effects) != sorted(w for w in words if isinstance(w, str)):
        return [*out, "there must be one effect for each word"]
    if data.get("default") not in words:
        out.append("default must be one of the words")
    floor, percent = 0, 100
    for word in words:
        row = effects[word]
        if not isinstance(row, dict):
            out.append(f"effect {word} must be a table")
            continue
        _unknown(row, ("gate_floor", "deadline_percent"), f" in effect {word}", out)
        _one_of(row, "gate_floor", GATES, out, f"effect {word} gate_floor")
        if type(row.get("deadline_percent")) is not int or not 1 <= row["deadline_percent"] <= 100:
            out.append(f"effect {word} deadline_percent must be a whole number from 1 to 100")
            continue
        if row.get("gate_floor") in GATES:
            if GATES.index(row["gate_floor"]) < floor:
                out.append(f"effect {word}: a stronger word never has a lower gate floor")
            floor = max(floor, GATES.index(row["gate_floor"]))
        if row["deadline_percent"] > percent:
            out.append(f"effect {word}: a stronger word never has a longer deadline")
        percent = min(percent, row["deadline_percent"])
    return out


COMMS = "comms"
POINT_KEYS = ("role", "question", "why", "answers", "categories", "min_severity", "concerns")


def comms_problems(data, severity=None):
    """What is wrong with rules/comms.toml. severity: the parsed severity.toml, to know the words min_severity may be."""
    from .model import CATEGORIES
    out = []
    for name, table in _tables_by_name(data, "point", POINT_KEYS, out):
        if not _NAME.fullmatch(name):
            out.append(f"point {name!r} is not a name")
        _one_of(table, "role", ROLES, out, f"point {name} role")
        _prose(table, "question", out, f"point {name} question")
        _prose(table, "why", out, f"point {name} why")
        answers = table.get("answers")
        if not isinstance(answers, list) or not 2 <= len(answers) <= 4 \
                or not all(isinstance(a, str) and _NAME.fullmatch(a.replace(" ", "-")) for a in answers) \
                or len(set(answers)) != len(answers):
            out.append(f"point {name} answers must be two to four different short words")
        for key, valid in (("categories", CATEGORIES), ("concerns", CLASSES)):
            found = table.get(key, [])
            if not isinstance(found, list) or not all(isinstance(v, str) and v in valid for v in found):
                out.append(f"point {name} {key} must be a list of: {', '.join(valid)}")
        word = table.get("min_severity")
        if word is not None and (not isinstance(word, str) or (
                severity is not None and word not in [b["word"] for b in severity.get("band", [])])):
            out.append(f"point {name} min_severity must be one of the severity words")
    if not data.get("point"):
        out.append("no point")
    return out


def _research_problems(data):
    out = []
    _unknown(data, ("author", "handling", "must_answer", "placeholders", "least", "limits"), "", out)
    _text(data, "handling", out, cap=2000)
    rows = list(_rows(data, "must_answer", ("id", "ask"), out))
    for where, row in rows:
        _text(row, "ask", out, f"{where} ask", RESPONSE_CAP)
    if tuple(row.get("id") for _, row in rows) != MUST_ANSWER:
        out.append(f"must_answer must hold, in this order: {', '.join(MUST_ANSWER)}")
    names = data.get("placeholders")
    if not isinstance(names, dict):
        out.append("missing placeholders")
    else:
        for kind, listed in names.items():
            if kind not in ACTION_TARGETS:
                out.append(f"placeholders: {kind!r} is no target of an action")
            if not isinstance(listed, list) or not all(isinstance(n, str) and _PLACEHOLDER.fullmatch(n)
                                                       for n in listed):
                out.append(f"placeholders {kind} must list names of a-z and _")
    for table, keys in (("least", EFFECT_LEVELS), ("limits", LIMITS)):
        value = data.get(table)
        if not isinstance(value, dict):
            out.append(f"missing {table}")
            continue
        _unknown(value, keys, f" in {table}", out)
        for key in keys:
            if table == "least":
                _one_of(value, key, TRUST[:-1], out, f"least {key}")
            elif type(value.get(key)) is not int or value[key] < 1:
                out.append(f"limits {key} must be a whole number, at least 1")
    return out


def sources_problems(data):
    out = []
    _unknown(data, ("author", "host", "deny"), "", out)
    for name, required, optional in (("host", ("host", "level", "added_by", "added"), ("vendor", "subdomains", "path")),
                                     ("deny", ("host", "why"), ())):
        rows = data.get(name, [])
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return [*out, f"{name} is a list of tables"]
        for number, row in enumerate(rows, 1):
            where = f"{name} {number}"
            out += [f"{where}: needs {key}" for key in required if not isinstance(row.get(key), str) or not row[key]]
            out += [f"{where}: unknown key {key!r}" for key in row if key not in (*required, *optional)]
            if not _SUFFIX.fullmatch(str(row.get("host", ""))) or "." not in str(row.get("host", "")):
                out.append(f"{where}: host is a host name of at least two labels, in lower case")
            if "subdomains" in row and not isinstance(row["subdomains"], bool):
                out.append(f"{where}: subdomains is true or false")
            if "path" in row and not (isinstance(row["path"], str) and re.fullmatch(r"/[!-~]*", row["path"])):
                out.append(f"{where}: path starts with / and is printable ASCII")
            if name == "host":
                if row.get("level") not in HOST_LEVELS:
                    out.append(f"{where}: level is one of: {', '.join(HOST_LEVELS)}")
                if (row.get("level") == "vendor") != isinstance(row.get("vendor"), str):
                    out.append(f"{where}: vendor names whose host it is, for level vendor and no other")
                if as_date(row.get("added")) is None:
                    out.append(f"{where}: added is a date, YYYY-MM-DD")
    return out


def danger_problems(data):
    out = []
    _unknown(data, ("author", "pattern", "instruction", "readonly"), "", out)
    for name, required, optional in (("pattern", ("class", "regex", "why", "applies_to"), ("obtain",)),
                                     ("readonly", ("regex", "why"), ()),
                                     ("instruction", ("regex",), ())):
        rows = data.get(name)
        if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
            out.append(f"{name} is a list of tables")
            continue
        for number, row in enumerate(rows, 1):
            where = f"{name} {number}"
            out += [f"{where}: needs {key}" for key in required if not isinstance(row.get(key), str) or not row[key]]
            out += [f"{where}: unknown key {key!r}" for key in row if key not in (*required, *optional)]
            try:
                re.compile(str(row.get("regex", "")))
            except (re.error, RecursionError):
                out.append(f"{where}: regex does not compile")
            if name == "pattern" and (row.get("class") not in DANGER or row.get("applies_to") not in APPLIES_TO):
                out.append(f"{where}: class or applies_to is none of them")
    if not out:
        missing = sorted(set(DANGER) - {row["class"] for row in data["pattern"]})
        out += [f"no pattern for the class {name}" for name in missing]
    return out


def research_rules_problems(data_dir):
    """"rules/research.toml: <problem>" for each fault of it; an absent file has none."""
    path = Path(data_dir, "rules", f"{RESEARCH}.toml")
    if not path.is_file():
        return []
    data, broken = load(path)
    found = [broken] if broken else _research_problems(data) + _denied(data)
    return [f"rules/{path.name}: {p}" for p in found]


def _severity_of(data_dir):
    path = Path(data_dir, "rules", "severity.toml")
    return load(path)[0] if path.is_file() else None


def rules_problems(data_dir, actions):
    """"rules/<file>: <problem>" for the rules folder. actions: the sound action files, by id."""
    data_dir = Path(data_dir)
    skeletons = load_attack(data_dir)
    problems_of = {"order": lambda d: _order_problems(d, actions, skeletons),
                   "select": lambda d: _select_problems(d, actions), "roles": _role_problems,
                   "questions": _question_problems}
    problems_of[RESEARCH] = _research_problems
    problems_of[SOURCES] = sources_problems
    problems_of[SEVERITY] = severity_problems
    problems_of[COMMS] = lambda data: comms_problems(data, _severity_of(data_dir))
    problems_of[DANGER_TABLE] = danger_problems
    out = _folder(data_dir, "rules", (*RULE_FILES, RESEARCH, SOURCES, DANGER_TABLE, SEVERITY, COMMS),
                  "not a rules file",
                  lambda name, data: problems_of[name](data) + _denied(data))
    order, _ = load(data_dir / "rules" / "order.toml") if (data_dir / "rules" / "order.toml").is_file() else ({}, None)
    path = data_dir / "rules" / "questions.toml"
    # once there are rules, every question needs its cautious answer
    if path.is_file() or (order or {}).get("rule"):
        data, _ = load(path) if path.is_file() else ({}, None)
        listed = (data or {}).get("question", {})
        out += [f"rules/questions.toml: no entry for {q}" for q in QUESTIONS
                if not isinstance(listed, dict) or q not in listed]
    return out


def procedure_problems(data_dir):
    """"procedures/<file>: <problem>" for every fault in the public library: a lead, never a procedure. It holds no
    command and no capture, excerpts of at most the limits' length, a name that is its key and rev, no word of the
    denied list and invented products only."""
    from . import proclib
    out, folder = [], Path(data_dir, "procedures")
    if not folder.is_dir():
        return out
    limits = {"excerpt": 300, "source": 2000}
    for path in sorted(folder.iterdir()):
        label = f"procedures/{path.name}"
        if path.suffix != ".toml" or not path.is_file() or path.is_symlink():
            out.append(f"{label}: not a lead file")
            continue
        entry = proclib.Entry(data_dir, path)
        out += [f"{label}: {p}" for p in entry.problems]
        if entry.problems:
            continue
        out += [f"{label}: {p}" for p in proclib.lead_problems(entry, limits)]
    return out
