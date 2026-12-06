"""Whether the sources show what a record says: no invented entity, no relation no source mentions, nothing left out,
no credential copied.

All of it is code over the text of the cited places; nothing in a source can instruct it. Give it only a record with no
record.problems. A message never repeats a value that looks like a secret.
"""

import re
import tomllib

from . import candidates
from .model import CAUTIOUS, ENTITY_KINDS, QUESTIONS, BadLocator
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
_VALUES = {"device": ("hostname", "uid", "ip", "os_name", "os_version", "os_build"), "user": ("name", "uid", "domain", "aliases"),
           "process": ("name", "path", "parent", "cmd_line"), "file": ("path", "name", "hashes"),
           "endpoint": ("ip", "domain", "url"), "resource": ("uid", "account"), "persistence": ("name", "location"),
           "dataset": ("name",)}

# what kind of value each key holds: it decides what would make an occurrence a part of a longer value
_KIND = {("device", "ip"): "address", ("endpoint", "ip"): "address", ("endpoint", "url"): "url",
         ("user", "name"): "account", ("user", "aliases"): "account", ("user", "uid"): "account",
         ("user", "domain"): "account-domain", ("process", "path"): "path", ("file", "path"): "path",
         ("persistence", "location"): "path", ("device", "uid"): "uid", ("resource", "uid"): "uid"}
# every other key is a "name": a host, a domain, a file, process or task name, a hash
# compared with both slash directions equal
_SLASHES = ("path", "name")

_A = r"[^\W_]"              # a letter or a digit
# kind: (what before an occurrence, what after it, shows the value goes on). Quotes, brackets, spaces, "=", a final
# full stop and, where it cannot continue the value, ":" or a slash are none of these.
_CONTINUES = {kind: (re.compile(rf"(?:{before})\Z"), re.compile(rf"(?:{after})")) for kind, (before, after) in {
    # not a label of a longer name, and not the domain or the local part of an e-mail address
    "name": (rf"{_A}|{_A}[.\-_]+|@", rf"{_A}|[.\-_]+{_A}|@{_A}"),
    # "DOMAIN\name" names the account; a folder of a path does not
    "account": (rf"{_A}|{_A}[.\-_]+|@|{_A}/", rf"{_A}|[.\-_]+{_A}|@{_A}|\\+{_A}|/{_A}"),
    "account-domain": (rf"{_A}|{_A}[.\-_]+|@|{_A}/", rf"{_A}|[.\-_]+{_A}|@{_A}|/{_A}"),
    "uid": (rf"{_A}|{_A}[.\-_/\\:]+|@", rf"{_A}|[.\-_/\\:]+{_A}|@{_A}"),
    # a space goes on with a path when the next word runs into a slash ("Program Files\...")
    "path": (rf"{_A}|{_A}[.\-_]+|{_A}/|(?<!{_A})[a-z]:",
             rf"{_A}|[.\-_~$]+{_A}|/+[^/\s\"']| [^\s/=:\"']+/"),
    "url": (rf"{_A}", rf"{_A}|[.\-_~%+,;:@!$*]+{_A}|[/?#&=]+[^\s\"'<>)\]}}]"),
    # IPv4: not inside a longer number or an IPv6 address, and not the network of a prefix
    "ipv4": (rf"{_A}|{_A}[.\-_]+|::[0-9a-f:]*:|(?:[0-9a-f]{{1,4}}:){{2,}}",
             rf"{_A}|[.\-_]+{_A}|/[0-9]{{1,2}}(?![./]|{_A})"),
    "ipv6": (rf"{_A}|{_A}[.\-_]+|::|(?<!{_A})[0-9a-f]{{1,4}}:",
             rf"{_A}|:[0-9a-f:]|\.[0-9]|%|/[0-9]{{1,3}}(?![./]|{_A})"),
}.items()}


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


def _mentions(span, value, kind):
    """Whether the folded value is somewhere in the folded span as itself, not as a part of a longer one."""
    if kind == "address":
        kind = "ipv6" if ":" in value else "ipv4"
    before, after = _CONTINUES[kind]
    start = span.find(value)
    while start >= 0:
        end = start + len(value)
        if not before.search(span[max(0, start - 60):start]) and not after.match(span, end):
            return True
        start = span.find(value, start + 1)
    return False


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

    def cut(self, locators):
        """The cited text with what looks like a credential cut, folded as a path is."""
        out = []
        for locator in locators:
            if (locator, "cut") not in self.found:
                try:
                    self.found[(locator, "cut")] = _fold(cut_secrets(self.bundle.span(locator)), True)
                except BadLocator:
                    self.found[(locator, "cut")] = ""
            out.append(self.found[(locator, "cut")])
        return out

    def hold(self, locators, table, name, value):
        if name == "cmd_line":
            # as the sources show it with a secret cut, in one cited span and in order: pieces that each occur
            # somewhere do not make a command line
            # (a value that was cut short for its length ends in [cut]: what is before that is held in the span)
            line = " ".join(_fold(value, True).removesuffix(CUT).split())
            return any(line in " ".join(span.split()) for span in self.cut(locators))
        kind = _KIND.get((table, name), "name")
        path = kind in _SLASHES
        return any(_mentions(span, _fold(value, path), kind) for span in self(locators, path))


def _rows(record):
    """(where, table, row) of every row of every table."""
    for table in TABLES:
        for position, row in enumerate(record.get(table, []), 1):
            yield f"{table} {row.get('id') or position}", table, row


FREE_TEXT = ("note", "why", "what")
FREE_TEXT_CAP = 300


def free_text(record):
    """(where, key, text) of every free-text field (note, why, what) of every row."""
    for where, _, row in _rows(record):
        for key in FREE_TEXT:
            if isinstance(row.get(key), str):
                yield where, key, row[key]


def _free_text_problems(record, vouched):
    out = []
    for where, _, row in _rows(record):
        if _mine(vouched, row.get("by")):
            continue
        for key in FREE_TEXT:
            text = row.get(key)
            if not isinstance(text, str):
                continue
            if len(text) > FREE_TEXT_CAP:
                out.append(f"{where}: {key} is over {FREE_TEXT_CAP} characters; say it shorter")
            elif not text.isprintable():
                out.append(f"{where}: {key} must be one printable line, with no newline, control or invisible character")
    return out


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


def _mine(vouched, by):
    """Whether this is what the person who vouches for the record asserts: by is exactly their name."""
    return vouched is not None and by == vouched


def _technique_problem(number, row, spans, bundle, model_author, vouched=None):
    """Why a technique ID on a finding or a [[technique]] is not carried by its sources; None when it is."""
    if _is_asserted(row):
        return None
    allowed = not model_author or row.get("standing") == "suspected" or _mine(vouched, row.get("by"))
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


def _stitched(finding, at, mentioned):
    """Whether a finding about several entities has no one source that names them all."""
    about = finding.get("about", [])
    if len(about) < 2 or not all(mentioned(eid, at) for eid in about):
        return False
    sources = sorted({locator.partition(":")[0] for locator in at})
    return not any(all(mentioned(eid, [l for l in at if l.partition(":")[0] == source]) for eid in about)
                   for source in sources)


def strict(record, person_authored=False, confirmed=False):
    """Whether the record is held to a model's rules. It is, unless a person has confirmed exactly this record, or
    someone declares for this run that a person wrote it and the record names no model's proposal. The record's own
    author field is never a reason."""
    return not (confirmed or (person_authored and not record.get("proposed_by")))


def problems(record, bundle, person_authored=False, confirmed=False, vouched=None):
    """What the record says that its cited places do not show and, unless strict() says otherwise, what in it only a
    person may say. confirmed: the caller found a person's confirmation of this record's hash."""
    model_author = strict(record, person_authored, confirmed)
    out = _locator_problems(record, bundle)
    spans = _Spans(bundle)
    entities = {row["id"]: (kind, row) for kind in ENTITY_KINDS for row in record.get(kind, [])}
    for kind in ENTITY_KINDS:
        for row in record.get(kind, []):
            if row.get("basis") == "asserted":
                continue
            at = row.get("at", [])
            for name, value in _values(row, _VALUES[kind]):
                if not spans.hold(at, kind, name, value):
                    out.append(f"{kind} {row['id']}: {name} {_shown(value)} is in no cited span "
                               f"({', '.join(at)[:200] or 'none cited'})")

    for row in record.get("product", []):
        if row.get("basis") == "asserted":
            continue
        at = row.get("at", [])
        for name, value in _values(row, ("name", "version")):
            if not spans.hold(at, "product", name, value):
                out.append(f"product {row['id']}: {name} {_shown(value)} is in no cited span "
                           f"({', '.join(at)[:200] or 'none cited'})")

    def mentioned(eid, at):
        kind, row = entities[eid]
        return any(spans.hold(at, kind, name, value) for name, value in _values(row, (*IDENTITY[kind], "aliases")))

    for position, row in enumerate(record.get("ignored", []), 1):
        at, value = row.get("at", []), row.get("value")
        if isinstance(value, str) and any(spans(at)) and not (spans.hold(at, "ignored", "value", value)
                                                  or spans.hold(at, "file", "path", value)):
            out.append(f"ignored {position}: value {_shown(value)} is in no cited span ({', '.join(at)[:200]})")

    for position, row in enumerate(record.get("done", []), 1):
        at, target = row.get("at"), row.get("target")
        if at and target in entities and not mentioned(target, at):
            out.append(f"done {position}: {target} is mentioned in no cited span ({', '.join(at)[:200]})")

    findings = {f["id"]: f for f in record.get("finding", [])}
    for eid, finding in findings.items():
        basis = finding.get("basis")
        if basis == "cited":
            at = finding.get("at", [])
            for other in finding.get("about", []):
                if not mentioned(other, at):
                    out.append(f"finding {eid}: {other} is mentioned in no cited span ({', '.join(at)[:200]})")
            if model_author and finding.get("standing") != "suspected" and not _mine(vouched, finding.get("by")) \
                    and _stitched(finding, at, mentioned):
                out.append(f"finding {eid}: its entities are named only in different sources; a model may only suspect "
                           "what it joins across sources")
        elif basis == "inferred":
            behind = set(finding.get("from", []))
            behind |= {a for f in finding.get("from", []) if f in findings for a in findings[f].get("about", [])}
            out += [f"finding {eid}: {other} is in nothing it is inferred from"
                    for other in finding.get("about", []) if other not in behind]

    for where, table, row in _rows(record):
        number = row.get("technique") if table == "finding" else row.get("id") if table == "technique" else None
        if number:
            why = _technique_problem(number, row, spans, bundle, model_author, vouched)
            if why:
                out.append(f"{where.split()[0]} {where.split()[1]}: technique {number}: {why}")
        if table == "protected" and row.get("at") and not spans.hold(row["at"], row["kind"], "name", row["name"]):
            out.append(f"{where}: name {_shown(row['name'])} is in no cited span ({', '.join(row['at'])[:200]})")
    if model_author:
        out += model_authored_problems(record, bundle, vouched)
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


def _carried(record, bundle, finding, disposition="confirm"):
    """Whether a confirmed (or, with disposition "refute", a refuted) finding is what a cited hunt outcome says: its
    disposition, its technique, its host."""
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
            if (outcome.get("disposition") == disposition and outcome.get("technique") == finding.get("technique")
                    and isinstance(host, str) and _fold(host) in names):
                return True
    return False


def model_authored_problems(record, bundle=None, vouched=None):
    """What only a person or a hunt may say, found in a model's record. Without the bundle no hunt outcome can be read,
    so every confirmed finding is reported. vouched: the confirming person's name; what is asserted by exactly that name
    passes, save what only code may write."""
    out = _free_text_problems(record, vouched)
    if (record.get("strategy") == "scope-first" or record.get("strategy_by")) \
            and not _mine(vouched, record.get("strategy_by")):
        out.append("strategy: only a person chooses scope-first")
    answers = record.get("answers", {})
    for question in sorted(QUESTIONS):
        value, by = answers.get(question), answers.get(f"{question}_by")
        if _mine(vouched, by):
            continue
        if by is not None:
            out.append(f"answers {question}_by: a model asserts nothing; cite the place")
        elif value not in (None, "unknown", CAUTIOUS[question]):
            out.append(f"answers {question}: a model says only unknown or {CAUTIOUS[question]}; "
                       f"{value} is for a person to say")
    for where, table, row in _rows(record):
        if row.get("basis") == "inferred":
            out.append(f"{where}: inferred: only code infers")
        elif _mine(vouched, row.get("by")):
            continue
        elif row.get("basis") == "asserted" or row.get("by"):
            out.append(f"{where}: asserted: a model asserts nothing; cite the place")
        elif table == "ignored":
            out.append(f"{where}: ignored: only a person sets a value aside; a model adds the entity or leaves a gap")
        elif table == "done":
            out.append(f"{where}: done: only a person says that a step was done")
        elif row.get("ends"):
            out.append(f"{where}: ends: only a person says that something ended")
        elif table == "finding" and row.get("standing") == "refuted" and not _carried(record, bundle, row, "refute"):
            out.append(f"{where}: refuted: only a hunt outcome that carries it, or a person, refutes; a model's proposal can "
                       "only add")
        elif table == "finding" and row.get("standing") == "confirmed" and not _carried(record, bundle, row):
            out.append(f"{where}: confirmed: only a hunt outcome that carries it, or a person, confirms")
    return out
