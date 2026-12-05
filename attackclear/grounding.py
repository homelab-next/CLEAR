"""Whether the sources show what a record says: no invented entity, no relation no source mentions, nothing left out,
no credential copied.

All of it is code over the text of the cited places; nothing in a source can instruct it. Give it only a record with no
record.problems. A message never repeats a value that looks like a secret.
"""

import re
import tomllib

from . import candidates
from .model import ENTITY_KINDS, BadLocator
from .record import IDENTITY, TABLES

CUT = "[cut]"
# a technique may be named without its ID only in what is read as prose or as an unparsed log
_UNPARSED = ("log", "report", "json")
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,60}-----.*", re.DOTALL)
_ASSIGNED = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*(?!\[cut\])\S{6,}")
_IN_URL = re.compile(r"(?<=://)(?!\[cut\])[^/\s:@\"']{1,200}:[^/\s@\"']{1,500}@")
_ENCODED = re.compile(r"[A-Za-z0-9+/=]{40,}")
_ANYWHERE = (_PEM, _ASSIGNED, _IN_URL)
# every key of an entity whose value must be in a cited span
_VALUES = {"device": ("hostname", "uid", "ip"), "user": ("name", "uid", "domain", "aliases"),
           "process": ("name", "path", "parent", "cmd_line"), "file": ("path", "name", "hashes"),
           "endpoint": ("ip", "domain", "url"), "resource": ("uid", "account"), "persistence": ("name", "location"),
           "dataset": ("name",)}
# compared with both slash directions equal
_PATHS = ("path", "location", "name", "parent", "cmd_line")


def cut_secrets(text):
    """The text of a command line or an address with what looks like a credential taken out."""
    for pattern in (*_ANYWHERE, _ENCODED):
        text = pattern.sub(CUT, text)
    return text


def _looks_secret(text, key=""):
    return any(p.search(text) for p in _ANYWHERE) or (key == "cmd_line" and bool(_ENCODED.search(text)))


def _shown(value):
    return "(a value that looks like a secret)" if _looks_secret(value, "cmd_line") else repr(value)[:100]


def _fold(text, path=False):
    text = candidates.refang(text).casefold()
    return re.sub(r"[\\/]+", "/", text) if path else text


def _mentions(span, value):
    """Whether the folded value is in the folded span as a whole token."""
    return bool(re.search(rf"(?<![^\W_]){re.escape(value)}(?![^\W_])", span))


def _values(row, names):
    for name in names:
        value = row.get(name)
        for item in value if isinstance(value, list) else [value]:
            if item:
                yield name, item


class _Spans:
    """The cited text, folded once per place and way of comparing."""

    def __init__(self, bundle):
        self.bundle, self.found = bundle, {}

    def __call__(self, locators, path=False):
        out = []
        for locator in locators:
            if (locator, path) not in self.found:
                try:
                    self.found[(locator, path)] = _fold(self.bundle.span(locator), path)
                except BadLocator:      # reported once, where the locators are walked
                    self.found[(locator, path)] = ""
            out.append(self.found[(locator, path)])
        return out

    def hold(self, locators, name, value):
        path = name in _PATHS
        spans = self(locators, path)
        if name == "cmd_line":
            pieces = [" ".join(p.split()) for p in _fold(value, True).split(CUT)]
            return all(any(p in " ".join(s.split()) for s in spans) for p in pieces if p)
        return any(_mentions(span, _fold(value, path)) for span in spans)


def _rows(record):
    """(where, table, row) of every row of every table."""
    for table in TABLES:
        for position, row in enumerate(record.get(table, []), 1):
            yield f"{table} {row.get('id') or position}", table, row


def _is_asserted(row):
    return row.get("basis") == "asserted" or (not row.get("at") and "basis" not in row and bool(row.get("by")))


def asserted(record):
    """How many entries a person asserts: nothing here checks them."""
    return sum(1 for _, _, row in _rows(record) if row.get("basis") == "asserted")


def _locator_problems(record, bundle):
    out = []
    answers = record.get("answers", {})
    cited = [(where, row.get("at", [])) for where, _, row in _rows(record)]
    cited += [(f"answers {key}", value) for key, value in sorted(answers.items()) if key.endswith("_at")]
    for where, locators in cited:
        for locator in locators:
            try:
                bundle.span(locator)
            except BadLocator as error:
                out.append(f"{where}: {error}")
    return out


def _technique_problem(number, row, spans, bundle, model_author):
    """Why a technique ID on a finding or a [[technique]] is not carried by its sources; None when it is."""
    if _is_asserted(row):
        return None
    allowed = not model_author or row.get("standing") == "suspected"
    locators = row.get("at", [])
    if not locators:
        return None if allowed else "no source names it, and a model may only suspect it"
    named = re.compile(rf"(?<![^\W_]){re.escape(number.casefold())}(?![^\W_]|\.[0-9])")
    if any(named.search(span) for span in spans(locators)):
        return None
    for locator in locators:
        source = locator.partition(":")[0]
        if source not in bundle.sources:
            continue
        kind = bundle.sources[source]["kind"]
        if kind == "hunt-outcome" and _hunt(bundle, source).get("technique") == number:
            return None
        if kind in _UNPARSED and allowed:
            return None
    return f"the ID is in no cited span ({', '.join(locators)[:200]})"


def problems(record, bundle, model_author=True):
    """What the record says that its cited places do not show. model_author=False: a person wrote it, who may name a
    technique that a log or a report only describes."""
    out = _locator_problems(record, bundle)
    spans = _Spans(bundle)
    entities = {row["id"]: (kind, row) for kind in ENTITY_KINDS for row in record.get(kind, [])}
    for kind in ENTITY_KINDS:
        for row in record.get(kind, []):
            if row.get("basis") == "asserted":
                continue
            at = row.get("at", [])
            for name, value in _values(row, _VALUES[kind]):
                if not spans.hold(at, name, value):
                    out.append(f"{kind} {row['id']}: {name} {_shown(value)} is in no cited span "
                               f"({', '.join(at)[:200] or 'none cited'})")

    findings = {f["id"]: f for f in record.get("finding", [])}
    for eid, finding in findings.items():
        basis = finding.get("basis")
        if basis == "cited":
            at = finding.get("at", [])
            for other in finding.get("about", []):
                kind, row = entities[other]
                if not any(spans.hold(at, name, value) for name, value in _values(row, (*IDENTITY[kind], "aliases"))):
                    out.append(f"finding {eid}: {other} is mentioned in no cited span ({', '.join(at)[:200]})")
        elif basis == "inferred":
            behind = set(finding.get("from", []))
            behind |= {a for f in finding.get("from", []) if f in findings for a in findings[f].get("about", [])}
            out += [f"finding {eid}: {other} is in nothing it is inferred from"
                    for other in finding.get("about", []) if other not in behind]

    for where, table, row in _rows(record):
        number = row.get("technique") if table == "finding" else row.get("id") if table == "technique" else None
        if number:
            why = _technique_problem(number, row, spans, bundle, model_author)
            if why:
                out.append(f"{where.split()[0]} {where.split()[1]}: technique {number}: {why}")
        if table == "protected" and row.get("at") and not spans.hold(row["at"], "name", row["name"]):
            out.append(f"{where}: name {_shown(row['name'])} is in no cited span ({', '.join(row['at'])[:200]})")
    return out


def _accounted(record):
    values = set()
    for kind in ENTITY_KINDS:
        for row in record.get(kind, []):
            values |= {value for _, value in _values(row, (*IDENTITY[kind], "aliases"))}
    values |= {row.get("id") for row in record.get("technique", [])}
    values |= {row.get("technique") for row in record.get("finding", [])}
    values |= {row.get("value") for row in record.get("ignored", []) if row.get("why")}
    return {_fold(value, True) for value in values if value}


def unaccounted(record, bundle):
    """The candidates of the sources that are no entity's value and not ignored with a reason."""
    known = _accounted(record)
    return [c for c in candidates.find(bundle) if _fold(c["value"], True) not in known]


def secrets(record):
    """Where a value looks like a password, a key or a token. The value is not repeated."""
    out = []

    def walk(value, where, key):
        if isinstance(value, str):
            if _looks_secret(value, key):
                out.append(f"{where}: looks like a secret; cite its place in the source instead of copying it")
        elif isinstance(value, list):
            for item in value:
                walk(item, where, key)
        elif isinstance(value, dict):
            for name, item in value.items():
                walk(item, f"{where}: {str(name)[:40]}" if where else str(name)[:40], name)

    for name, value in record.items():
        if isinstance(value, list):
            for position, row in enumerate(value, 1):
                walk(row, f"{name} {row.get('id', position) if isinstance(row, dict) else position}", name)
        else:
            walk(value, name, name)
    return out


def _hunt(bundle, source_id):
    return tomllib.loads("\n".join(bundle.data(source_id)))


def _carried(record, bundle, finding):
    """Whether a confirmed finding is what a cited hunt outcome says: its disposition confirm, its technique, its
    host."""
    if bundle is None or finding.get("kind") != "compromised" or len(finding.get("about", [])) != 1:
        return False
    hosts = [row for row in record.get("device", []) if row.get("id") == finding["about"][0]]
    if not hosts:
        return False
    names = {_fold(v) for _, v in _values(hosts[0], ("hostname", "uid"))}
    for source in {locator.partition(":")[0] for locator in finding.get("at", [])}:
        if source in bundle.sources and bundle.sources[source]["kind"] == "hunt-outcome":
            outcome = _hunt(bundle, source)
            carry = outcome.get("carry")
            host = carry.get("host") if isinstance(carry, dict) else None
            if (outcome.get("disposition") == "confirm" and outcome.get("technique") == finding.get("technique")
                    and isinstance(host, str) and _fold(host) in names):
                return True
    return False


def model_authored_problems(record, bundle=None):
    """What only a person or a hunt may say, found in a model's record. Without the bundle no hunt outcome can be read,
    so every confirmed finding is reported."""
    out = []
    if record.get("strategy") == "scope-first" or record.get("strategy_by"):
        out.append("strategy: only a person chooses scope-first")
    out += [f"answers {key}: a model asserts nothing; cite the place" for key in sorted(record.get("answers", {}))
            if key.endswith("_by")]
    for where, table, row in _rows(record):
        if row.get("basis") == "asserted" or row.get("by"):
            out.append(f"{where}: asserted: a model asserts nothing; cite the place")
        elif row.get("basis") == "inferred":
            out.append(f"{where}: inferred: only code infers")
        elif row.get("ends"):
            out.append(f"{where}: ends: only a person says that something ended")
        elif table == "finding" and row.get("standing") == "confirmed" and not _carried(record, bundle, row):
            out.append(f"{where}: confirmed: only a hunt outcome that carries it, or a person, confirms")
    return out
