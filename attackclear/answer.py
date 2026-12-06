"""A research answer (design 7.4): the folder a researcher returns, taken as data from outside.

Everything here may have been written by whoever wants a responder to run something. It is bounded, read and never
followed: no URL is fetched, nothing is run, no file outside the folder is read, and a link is not read.

    DIR/research/<request id>/  manifest.json, sources/S<n>.<ext>, provenance.toml, answer.toml
"""

import datetime
import hashlib
import json
import re
import tomllib
import unicodedata
from pathlib import Path

from . import request, sources, tomlout
from .checks import MUST_ANSWER
from .model import EFFECTS, REVERSIBLE, SHELLS, ProcedureRejected

SCHEMA = "clear-answer/1"
REQUEST_ID = re.compile(r"rq-[0-9a-f]{12}")
MAX_CAPTURES = 40
MAX_CAPTURE = 2_000_000
MAX_ANSWER = 256_000                # bytes of answer.toml
MAX_PROVENANCE = 128_000
MAX_STEPS = 60                      # and rows of any one table
TEXT = 600                          # characters of any text
COMMAND = 400
RESULTS = ("found", "partly", "not-found")
ORIGINS = ("web", "local")
BASES = ("asserted",)

TOP = ("schema", "request", "request_sha256", "researcher", "result", "applies", "prerequisite", "step",
       "verification", "rollback", "breaks", "blind", "conflict", "position", "gap")
APPLIES = ("product", "versions", "not_for", "at")
# table -> (keys that must be there, keys that may be)
ROWS = {
    "prerequisite": (("text",), ("at", "tool", "hash")),
    "step": (("n", "do", "effect", "reversible"),
             ("command", "shell", "breaks", "visible", "at", "basis", "by")),
    "verification": (("text",), ("at", "command", "shell")),
    "rollback": (("of", "text"), ("at", "command", "shell")),
    "breaks": (("text",), ("at",)),
    "blind": (("text",), ("at",)),
    "conflict": (("id", "about", "followed"), ()),
    "position": (("id", "conflict", "says"), ("at",)),
    "gap": (("item", "searched"), ()),
}
# the keys whose value is not text
NUMBERS, FLAGS, LISTS = ("n", "of"), ("visible",), ("at", "versions", "not_for")
# the keys whose text a person reads as the answer's own words
PROSE = ("do", "breaks", "text", "about", "says", "searched")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
PROVENANCE = ("id", "url", "retrieved", "retrieved_by", "publisher", "title", "version", "changed", "origin", "by",
              "advisory", "kind")
# https, a host name of at least two labels ending in letters, no user, no port; nothing but printable ASCII after it
_URL = re.compile(r"(?i:https)://((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,20}[A-Za-z]{2,24})"
                  r"(?:[/?#][!-\[\]-~]*)?")


# --- hidden text ---

def hidden(text):
    """Whether a text holds a control, zero-width or direction-changing character (a line break and a tab are none)."""
    return any(unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp") and c not in "\n\t"
               for c in text)


def foreign_letter(text):
    """A letter outside ASCII: it can look like one of ours and slip a word past the screen."""
    return any(ord(c) > 127 and unicodedata.category(c)[0] in "LMN" for c in text)


# --- the folder ---

def _toml(path, cap):
    """The table of a TOML file of at most cap bytes, or None where there is none."""
    if not (path.exists() or path.is_symlink()):
        return None
    try:
        return tomllib.loads(sources.read_regular(path, cap).decode("utf-8"))
    except RecursionError:
        raise ValueError(f"{path.name}: nested too deeply") from None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"{path.name}: not TOML ({str(error)[:200]})") from None


def _no_links(folder):
    for path in (folder, folder / "sources", folder / "manifest.json", folder / "provenance.toml",
                 folder / "answer.toml"):
        if path.is_symlink():
            raise ValueError(f"{path.name}: a link is not read")


def _entries(folder):
    """The manifest's entries; [] for a folder with none. All of them are captures, at most MAX_CAPTURES."""
    path = folder / "manifest.json"
    if not (path.exists() or path.is_symlink()):
        return []
    entries = sources._manifest(folder)
    if len(entries) > MAX_CAPTURES:
        raise ValueError(f"more than {MAX_CAPTURES} captures")
    if any(entry["kind"] != "capture" for entry in entries):
        raise ValueError("every source of a research folder is a capture")
    return entries


def _capture_bytes(data, name):
    if not data:
        raise ValueError(f"{name}: empty")
    if b"\0" in data:
        raise ValueError(f"{name}: not text")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{name}: not UTF-8 text") from None


def _rows_of(table):
    rows = (table or {}).get("source", [])
    if set(table or {}) - {"source"} or not isinstance(rows, list) or len(rows) > MAX_CAPTURES * 2 \
            or not all(isinstance(row, dict) and isinstance(row.get("id"), str) for row in rows):
        raise ValueError("provenance.toml holds [[source]] rows, each with an id")
    found = {}
    for row in rows:
        if row["id"] in found:
            raise ValueError(f"provenance.toml: {row['id'][:20]!r} twice")
        found[row["id"]] = row
    return found


def capture(folder, file, url, retrieved, by, publisher="", title="", origin="web"):
    """Take one local text file into a research folder and record where it came from; its source id. Nothing is
    contacted: the file is read as it is."""
    folder, file = Path(folder), Path(file)
    _no_links(folder)
    data = sources.read_regular(file, MAX_CAPTURE)
    _capture_bytes(data, file.name)
    entries = _entries(folder)
    digest = hashlib.sha256(data).hexdigest()
    if any(entry["sha256"] == digest for entry in entries):
        raise ValueError(f"{file.name}: these bytes are already a source of this folder")
    if len(entries) >= MAX_CAPTURES:
        raise ValueError(f"a research folder holds at most {MAX_CAPTURES} captures")
    sid = f"S{len(entries) + 1}"
    name = "".join(c if c.isprintable() else "_" for c in file.name)[:sources.MAX_NAME]
    rows = _rows_of(_toml(folder / "provenance.toml", MAX_PROVENANCE))
    row = {"id": sid, "url": url, "retrieved": retrieved, "retrieved_by": by, "publisher": publisher, "title": title}
    if origin == "local":
        row = {"id": sid, "origin": "local", "by": by, "retrieved": retrieved, "retrieved_by": by,
               "publisher": publisher, "title": title}
    row = {key: value for key, value in row.items() if value}
    if found := _row_problems(row):
        raise ValueError("; ".join(found))
    entries.append({"id": sid, "name": name, "kind": "capture", "sha256": digest, "bytes": len(data),
                    "items": len(sources.lines_of(data))})
    (folder / "sources").mkdir(parents=True, exist_ok=True)
    with open(folder / "sources" / sources._stored(sid, name), "xb") as handle:
        handle.write(data)
    manifest = {"schema": sources.SCHEMA, "sources": entries}
    (folder / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    rows[sid] = row
    (folder / "provenance.toml").write_text(tomlout.dumps({"source": list(rows.values())}), encoding="utf-8")
    return sid


class _NoSources:
    sources, _content = {}, {}


class Research:
    """One DIR/research/<request id>/, read once. A folder that cannot be taken raises ProcedureRejected."""

    def __init__(self, folder, answer=None):
        """answer: the answer's rows where they are kept beside the folder (a library file), not in it."""
        folder = Path(folder)
        self.folder = folder
        try:
            _no_links(folder)
            if not folder.is_dir():
                raise ValueError("there is no research folder")
            self.entries = _entries(folder)
            for entry in self.entries:
                path = folder / "sources" / sources._stored(entry["id"], entry["name"])
                _capture_bytes(sources.read_regular(path, MAX_CAPTURE), entry["id"])
            self.bundle = sources.Bundle(folder) if self.entries else _NoSources()
            self.provenance = _rows_of(_toml(folder / "provenance.toml", MAX_PROVENANCE))
            self.answer = _toml(folder / "answer.toml", MAX_ANSWER) if answer is None else answer
        except (ValueError, OSError, LookupError, TypeError) as error:
            raise ProcedureRejected(f"{folder.name}: {str(error)[:300]}") from None

    def lines(self, sid):
        return self.bundle.data(sid)


def sha256(research):
    """Of the procedure: the answer, the manifest and the provenance. Any change to one leaves an approval behind."""
    body = {"answer": research.answer,
            "manifest": sorted([e["id"], e["sha256"]] for e in research.entries),
            "provenance": [research.provenance[sid] for sid in sorted(research.provenance)]}
    text = json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# --- provenance ---

def host_of(url):
    """The host name of an https URL that a person could go back to, in lower case; None for anything else. A user, a
    port, an address, a punycode or non-ASCII name and a backslash are all refused: each can make one host look like
    another."""
    if not isinstance(url, str) or len(url) > TEXT or not url.isascii():
        return None
    found = _URL.fullmatch(url)
    if found is None:
        return None
    host = found[1].lower()
    return None if any(label.startswith("xn--") for label in host.split(".")) else host


def _time(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?Z", value, re.ASCII):
        return False
    try:
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _row_problems(row):
    where, out = f"source {str(row.get('id'))[:20]}", []
    out += [f"{where}: unknown key {key[:40]!r}" for key in sorted(row) if key not in PROVENANCE]
    for key, value in sorted(row.items()):
        if key == "advisory":
            if not isinstance(value, bool):
                out.append(f"{where}: advisory is true or false")
        elif key in PROVENANCE and (not isinstance(value, str) or not value or len(value) > TEXT or hidden(value)
                                    or "\n" in value):
            out.append(f"{where}: {key} is one line of at most {TEXT} characters, with nothing hidden in it")
    if "kind" in row and row["kind"] != "reference":
        out.append(f"{where}: kind is reference, for a page of command documentation, or not there")
    origin = row.get("origin", "web")
    if origin not in ORIGINS:
        out.append(f"{where}: origin is one of: {', '.join(ORIGINS)}")
    if origin == "local":
        if not row.get("by"):
            out.append(f"{where}: a local source names who placed it, as by")
        if "url" in row:
            out.append(f"{where}: a local source has no url")
    else:
        if host_of(row.get("url")) is None:
            out.append(f"{where}: url is https with a host name: no address, user, port or look-alike letter")
        if not row.get("retrieved_by"):
            out.append(f"{where}: retrieved_by says who retrieved it")
        if not _time(row.get("retrieved")):
            out.append(f"{where}: retrieved is a time in UTC, YYYY-MM-DDTHH:MM:SSZ")
    if origin == "local" and "retrieved" in row and not _time(row["retrieved"]):
        out.append(f"{where}: retrieved is a time in UTC, YYYY-MM-DDTHH:MM:SSZ")
    return out


def provenance_problems(research):
    ids = {entry["id"] for entry in research.entries}
    out = [f"source {sid}: it has no provenance" for sid in sorted(ids - set(research.provenance))]
    out += [f"source {sid[:20]}: provenance of a source that is not there"
            for sid in sorted(set(research.provenance) - ids)]
    for sid in sorted(research.provenance):
        out += _row_problems(research.provenance[sid])
    return out


# --- the form of an answer ---

def label(table, row, number):
    """How a row is named in a problem."""
    if table == "step" and type(row.get("n")) is int:
        return f"step {row['n']}"
    return f"{table} {number}"


def _value_problems(where, key, value):
    if key in NUMBERS:
        return [] if type(value) is int and 0 <= value <= MAX_STEPS else [f"{where}: {key} is a whole number"]
    if key in FLAGS:
        return [] if isinstance(value, bool) else [f"{where}: {key} is true or false"]
    if key in LISTS:
        if not isinstance(value, list) or len(value) > MAX_STEPS or not all(isinstance(v, str) for v in value):
            return [f"{where}: {key} is a list of text"]
        if key == "at" and len(value) > MAX_AT:
            return [f"{where}: at names {len(value)} places, and {MAX_AT} are the most a row cites"]
        return [p for item in value for p in _value_problems(where, f"{key} entry", item)]
    cap = COMMAND if key == "command" else TEXT
    if not isinstance(value, str) or not value.strip():
        return [f"{where}: {key} is text"]
    if len(value) > cap:
        return [f"{where}: {key} is over {cap} characters"]
    if hidden(value) or "\n" in value or "\t" in value:
        return [f"{where}: {key} holds a control, zero-width or direction-changing character"]
    if key in PROSE and foreign_letter(value):
        return [f"{where}: {key} holds a letter that is not ASCII"]
    return []


def _row_form(where, row, required, optional):
    out = [f"{where}: needs {key}" for key in required if key not in row]
    out += [f"{where}: unknown key {key[:40]!r}" for key in sorted(row) if key not in (*required, *optional)]
    for key, value in sorted(row.items()):
        if key in (*required, *optional):
            out += _value_problems(where, key, value)
    return out


_VALUE_CHARS = re.compile(r"""[^\s"'<>|;&]*""")


def _placeholder_problems(where, command):
    """A command that cannot be matched in a line at a cost that is its own: too many placeholders, or two with nothing
    between them that a value could not also be."""
    found = list(PLACEHOLDER.finditer(command))
    out = [f"{where}: a command holds at most {MAX_PLACEHOLDERS} placeholders"] if len(found) > MAX_PLACEHOLDERS else []
    if any(_VALUE_CHARS.fullmatch(command[a.end():b.start()]) for a, b in zip(found, found[1:])):
        out.append(f"{where}: two placeholders need something between them that a value is not (a space)")
    return out


def _vocabulary(where, row, key, values):
    return [f"{where}: {key} is one of: {', '.join(values)}"] if key in row and row[key] not in values else []


def format_problems(answer, request):
    """What is wrong with the form of an answer to this request; [] where nothing is."""
    if not isinstance(answer, dict):
        return ["there is no answer"]
    out = [f"unknown key {key[:40]!r}" for key in sorted(answer) if key not in TOP]
    if answer.get("schema") != SCHEMA:
        out.append(f"schema is {SCHEMA}")
    for key, wanted in (("request", request["id"]), ("request_sha256", request["sha256"])):
        if answer.get(key) != wanted:
            out.append(f"{key}: this is an answer to another question")
    out += _value_problems("answer", "researcher", answer.get("researcher"))
    out += _vocabulary("answer", answer, "result", RESULTS)
    if "result" not in answer:
        out.append("answer: needs result")
    if "applies" in answer:
        if isinstance(answer["applies"], dict):
            out += _row_form("applies", answer["applies"], ("product", "versions", "at"), ("not_for",))
        else:
            out.append("applies is a table")
    rows = {}
    for table, (required, optional) in ROWS.items():
        found = answer.get(table, [])
        if not isinstance(found, list) or not all(isinstance(row, dict) for row in found):
            out.append(f"{table} is a list of tables")
            found = []
        if len(found) > MAX_STEPS:
            out.append(f"{table}: more than {MAX_STEPS}")
            found = found[:MAX_STEPS]
        rows[table] = found
        for number, row in enumerate(found, 1):
            where = label(table, row, number)
            out += _row_form(where, row, required, optional)
            out += _vocabulary(where, row, "effect", EFFECTS) + _vocabulary(where, row, "reversible", REVERSIBLE)
            out += _vocabulary(where, row, "shell", SHELLS) + _vocabulary(where, row, "basis", BASES)
            out += _vocabulary(where, row, "item", MUST_ANSWER)
            if "command" in row:
                if "shell" not in row:
                    out.append(f"{where}: a command names its shell")
                if isinstance(row["command"], str) and not row["command"].isascii():
                    out.append(f"{where}: command is ASCII")
                if isinstance(row["command"], str):
                    out += _placeholder_problems(where, row["command"])
            if table == "step" and ("by" in row) != (row.get("basis") == "asserted"):
                out.append(f"{where}: an asserted step has basis and by, and no other step has either")
    if out:
        return out
    numbers = [row["n"] for row in rows["step"]]
    if numbers != list(range(1, len(numbers) + 1)):
        out.append("step: n counts 1, 2, 3 in the order written")
    out += [f"rollback {k}: of names a step, or 0 for the whole" for k, row in enumerate(rows["rollback"], 1)
            if row["of"] and row["of"] not in numbers]
    conflicts = [row["id"] for row in rows["conflict"]]
    positions = [(row["conflict"], row["id"]) for row in rows["position"]]
    out += [f"conflict {c[:40]!r}: a short id of lower case letters, digits and -"
            for c in (*conflicts, *(p for _, p in positions)) if not _SLUG.fullmatch(c)]
    if len(set(conflicts)) != len(conflicts) or len(set(positions)) != len(positions):
        out.append("conflict: an id twice")
    out += [f"position {p}: no conflict {c[:40]!r}" for c, p in positions if c not in conflicts]
    for row in rows["conflict"]:
        held = [p for c, p in positions if c == row["id"]]
        if len(held) < 2:
            out.append(f"conflict {row['id']}: needs two positions")
        if row["followed"] not in held:
            out.append(f"conflict {row['id']}: followed names the position the steps follow")
    return out


def template(request):
    """A commented answer to fill in by hand; it loads as it is."""
    return f'''# An answer to research request {request["id"]}. Cite lines of the captures: "S1:L4-6".
# Write instance values only as: {", ".join("{" + p + "}" for p in request["placeholders"]) or "none"}
# Where the sources do not say, write a [[gap]]. An invented answer is not an answer.
schema = "{SCHEMA}"
request = "{request["id"]}"
request_sha256 = "{request["sha256"]}"
researcher = ""
result = "partly"          # found, partly, not-found

# [applies]
# product = ""
# versions = [""]
# not_for = []
# at = ["S1:L1"]

# [[prerequisite]]
# text = ""
# at = ["S1:L1"]
# tool = ""                # a tool to obtain: from the vendor, with the hash the vendor publishes
# hash = ""

# [[step]]
# n = 1
# do = ""
# command = ""
# shell = "posix"          # {", ".join(SHELLS)}
# effect = "changes"       # {", ".join(EFFECTS)}
# reversible = "partly"    # {", ".join(REVERSIBLE)}
# breaks = ""
# visible = false
# at = ["S1:L1"]

# [[verification]]
# text = ""
# at = ["S1:L1"]

# [[rollback]]
# of = 1                   # a step's n, or 0 for the whole
# text = ""
# at = ["S1:L1"]

# [[breaks]]
# text = ""
# at = ["S1:L1"]

# [[blind]]
# text = ""
# at = ["S1:L1"]

# [[conflict]]
# id = "one"
# about = ""
# followed = "a"           # the position the steps follow

# [[position]]
# id = "a"
# conflict = "one"
# says = ""
# at = ["S1:L1"]

# [[gap]]
# item = ""                # {", ".join(MUST_ANSWER)}
# searched = ""
'''


# --- grounding (design 7.5) ---

SPAN_LINES, SPAN_CHARS = 12, 1200
PLACEHOLDER = re.compile(r"\{([a-z][a-z_]{1,39})\}")
_LINES = re.compile(r"S[1-9][0-9]{0,5}:L([1-9][0-9]{0,8})(?:-([1-9][0-9]{0,8}))?")
# the rows that must cite a source; a blind spot may, and one that names a detail has to
CITED = ("prerequisite", "step", "verification", "rollback", "breaks", "position")
# a [[gap]] item -> the table that answers it
ANSWERS_ITEM = {"prerequisites": "prerequisite", "steps": "step", "verify": "verification", "rollback": "rollback",
                "breaks": "breaks", "blind": "blind", "conflicts": "conflict", "applies": "applies"}
# what a statement says that has to be in a source it cites: an address, a path, a registry key, an option, a file or
# dotted name, an identifier, a number with its unit, a version
TECHNICAL = tuple(re.compile(pattern) for pattern in (
    r"[A-Za-z][A-Za-z0-9+.-]{1,20}://\S+",
    r"(?<![\w])[A-Za-z]:\\[^\s,;\"']*",
    r"\\\\[\w$.-]+\\[^\s,;\"']*",
    r"\bHK(?:LM|CU|CR|CC|U|EY_[A-Z_]+)\\[^\s,;\"']*",
    r"(?<![\w-])(?:--?|/)[A-Za-z][\w./-]*",
    r"(?<![\w.-])[A-Za-z_][\w-]*(?:\.[A-Za-z0-9_-]{2,})+",
    r"\b[A-Za-z0-9]+_[A-Za-z0-9_]+\b",
    r"\b\d+(?:\.\d+)?\s?(?:ms|seconds?|minutes?|hours?|days?|weeks?|months?|[KMGT]i?B|%)(?![\w])",
    r"(?<![\w.])\d+(?:\.\d+)+(?![\w])",
))
# the value a source shows where a placeholder stands: one word, one quoted name or one <name>
_BARE = re.compile(r"""[^\s"'<>|;&]""")
_QUOTED = {'"': ('"', 100), "'": ("'", 100), "<": (">", 60)}
_TAIL = re.compile(r"""(?=$|[\s`'")]|[.,:;](?:\s|$))(?![ \t]+(?:-|/|\||>|<|;|&))""")
_HEAD = r"""(?<![^\s`'"(:])"""
# a command holds at most this many placeholders, and no two of them with nothing but value characters between
MAX_PLACEHOLDERS = 6
# the steps that all the matching of one pass over one answer may take, shared by every command, line and row of it,
# before it is given up: a folder cannot make this program wait, however many rows and places it has
WORK = 2_000_000
# the places one row may cite
MAX_AT = 12


def _norm(text):
    return " ".join(str(text).split()).casefold()


def lines_cited(research, locator):
    """The lines a locator names; ValueError where it is none, or over the caps of a citation."""
    found = _LINES.fullmatch(locator) if isinstance(locator, str) else None
    if found is None:
        raise ValueError(f"{str(locator)[:40]!r} is not a locator of lines")
    first, last = int(found[1]), int(found[2] or found[1])
    if last - first >= SPAN_LINES:
        raise ValueError(f"{locator}: over {SPAN_LINES} lines")
    text = research.bundle.span(locator) if research.entries else None
    if text is None:
        raise ValueError(f"{locator}: there is no such source")
    if len(text) > SPAN_CHARS:
        raise ValueError(f"{locator}: over {SPAN_CHARS} characters")
    return text.split("\n")


def excerpt(research, locator):
    """The text a locator names, read out of the capture: nobody writes an excerpt."""
    return "\n".join(lines_cited(research, locator))


def locate(research, text):
    """The locators of the lines that hold a pasted excerpt, whatever its runs of space."""
    wanted, out = _norm(text), []
    if not wanted:
        return out
    for entry in research.entries:
        lines = research.lines(entry["id"])
        words, at = [], []
        for number, line in enumerate(lines, 1):
            found = _norm(line)
            if found:
                at.append((sum(len(w) + 1 for w in words), number))
                words.append(found)
        joined, start = " ".join(words), 0
        while len(out) < 20 and (start := joined.find(wanted, start)) >= 0:
            first = max(n for offset, n in at if offset <= start)
            last = max(n for offset, n in at if offset < start + len(wanted))
            out.append(f"{entry['id']}:L{first}" + (f"-{last}" if last > first else ""))
            start += len(wanted)
    return out


def technical(text):
    """The details a statement states, placeholders aside."""
    text, found = PLACEHOLDER.sub(" ", text), set()
    for pattern in TECHNICAL:
        found.update(word.rstrip(".,:;)(") for word in pattern.findall(text))
    return sorted(word for word in found if word)


def holds_word(text, word):
    return re.search(rf"(?<![\w-]){re.escape(_norm(word))}(?![\w]|\.\w)", _norm(text)) is not None


def _value_ends(line, at):
    """Where a value that starts at `at` may end: one word of up to 100 characters, a quoted name or a <name>."""
    if at >= len(line):
        return []
    first = line[at]
    if first in _QUOTED:
        close, longest = _QUOTED[first]
        stop = line.find(close, at + 1, at + 2 + longest)
        return [stop + 1] if stop > at + 1 and not (first == "<" and "<" in line[at + 1:stop]) else []
    ends = []
    for end in range(at, min(len(line), at + 100)):
        if _BARE.fullmatch(line[end]) is None:
            break
        ends.append(end + 1)
    return ends


def _holds(line, pieces, budget):
    """Whether one line holds the pieces in order with a value between each; the positions reached are kept as a set,
    so that the work is that of the line's length times the pieces, and never of the ways to divide it."""
    reached = set()
    budget[0] -= len(line)
    for start in range(len(line)):
        if (found := pieces[0].match(line, start)) is not None:
            reached.add(found.end())
    for piece in pieces[1:]:
        following = set()
        for at in reached:
            for end in _value_ends(line, at):
                budget[0] -= 1
                if budget[0] < 0:
                    return False
                if (found := piece.match(line, end)) is not None:
                    following.add(found.end())
        reached = following
        if not reached:
            return False
    return any(_TAIL.match(line, end) for end in reached)


def command_in(command, lines, budget=None):
    """Whether one line holds this command: every piece in order, each placeholder standing for one value, nothing of a
    longer word cut away, and no option, redirect or further command left off its end. The work is bounded: what would
    take longer is no match. budget: [steps left], shared by the caller's whole pass; below 0 it is spent."""
    pieces = PLACEHOLDER.split(command.strip())[::2]
    parts = [re.compile(r"[ \t]+".join(re.escape(word) for word in re.split(r"[ \t]+", piece))) for piece in pieces]
    parts[0] = re.compile(_HEAD + parts[0].pattern)
    budget = [WORK] if budget is None else budget
    return any(budget[0] >= 0 and _holds(line, parts, budget) for line in lines)


def rows(answer):
    """(table, where, row) of every row of a well formed answer, applies among them."""
    if "applies" in answer:
        yield "applies", "applies", answer["applies"]
    for table in ROWS:
        for number, row in enumerate(answer.get(table, []), 1):
            yield table, label(table, row, number), row


def _citations(research, where, row, out):
    """The lines a row cites, one list for each locator; the problems go to out."""
    found = []
    for locator in row.get("at", []):
        try:
            lines = lines_cited(research, locator)
        except ValueError as error:
            out.append(f"{where}: {str(error)[:200]}")
            continue
        if any(hidden(line) for line in lines):
            out.append(f"{where}: {locator} holds a hidden, control or direction-changing character")
        found.append(lines)
    return found


def _same_name(one, other):
    return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", str(one)).casefold()) \
        == re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", str(other)).casefold())


def _row_grounding(research, request_, table, where, row, out, budget):
    asserted = table == "step" and row.get("basis") == "asserted"
    if asserted and _same_name(row["by"], research.answer["researcher"]):
        out.append(f"{where}: the researcher asserts nothing: a step no source gives is a person's own")
    needs = (table in CITED or table == "applies") and not asserted
    if needs and not row.get("at"):
        out.append(f"{where}: cites nothing")
        return
    before = len(out)
    cited = _citations(research, where, row, out)
    if len(out) > before:
        return          # what a bad citation holds up is not judged
    command = row.get("command")
    if command:
        if unknown := sorted(set(PLACEHOLDER.findall(command)) - set(request_["placeholders"])):
            out.append(f"{where}: command uses {', '.join('{' + n + '}' for n in unknown)}, which the request does "
                       f"not name")
        elif not asserted and not any(command_in(command, lines, budget) for lines in cited):
            out.append(f"{where}: command is in no span it cites, as it is written")
    if asserted:
        return
    words = set()
    for key in PROSE:
        if key in row and not (table == "gap") and not (table == "conflict"):
            words.update(technical(row[key]))
            if unknown := sorted(set(PLACEHOLDER.findall(row[key])) - set(request_["placeholders"])):
                out.append(f"{where}: {key} uses a placeholder the request does not name: {unknown[0]}")
    text = "\n".join(line for lines in cited for line in lines)
    if missing := sorted(word for word in words if not holds_word(text, word)):
        out.append(f"{where}: not in what it cites: {', '.join(missing)[:200]}")


def _applies(research, request_, out):
    applies = research.answer.get("applies")
    if applies is None:
        return
    text = []
    for locator in applies.get("at", []):
        try:
            text.append(excerpt(research, locator))
        except ValueError:
            return          # already said
    text = "\n".join(text)
    out += [f"applies: version {v[:40]} is in no span it cites" for v in applies["versions"] if not holds_word(text, v)]
    if not holds_word(text, applies["product"]):
        out.append(f"applies: the product {applies['product'][:60]!r} is in no span it cites")
    named = [p for p in (request_["of"], request_["product"]) if p]
    product = next((p for p in named if _norm(p["name"]) == _norm(applies["product"])), None)
    if named and product is None:
        out.append(f"applies: {applies['product'][:60]!r} is not a product of the request")
        return
    version = product and product["version"]
    if version and version not in applies["versions"] and research.answer["result"] != "partly":
        out.append(f"applies: the request's version {version} is not among the versions, and result is not partly")
    if version and version in applies.get("not_for", []):
        out.append(f"applies: the request's version {version} is listed as one it does not apply to")


def _completeness(answer, out):
    gaps = {row["item"] for row in answer.get("gap", [])}
    if answer["result"] == "not-found":
        if answer.get("step"):
            out.append("result is not-found and there are steps")
        else:
            out.append("result is not-found: there is no procedure here")
        return
    if not answer.get("step"):
        out.append("steps: an answer with no step is no procedure")
    undone = {row["of"] for row in answer.get("rollback", [])}
    short = len(out)
    for step in answer.get("step", []):
        if step["effect"] == "read-only" or step["n"] in undone or 0 in undone:
            continue
        if step["reversible"] == "yes":
            out.append(f"step {step['n']}: says it can be undone, and no rollback says how")
        elif "rollback" not in gaps:
            out.append(f"step {step['n']}: no rollback of it and no [[gap]] for rollback")
    short = len(out) > short
    for item, table in ANSWERS_ITEM.items():
        if not answer.get(table) and item not in gaps and item != "steps" and not (item == "rollback" and short):
            out.append(f"{item}: neither answered nor a [[gap]]")


def notes(research):
    """What a reader must be told of a well formed answer that is no problem of it."""
    answer = research.answer or {}
    undone = {row["of"] for row in answer.get("rollback", [])}
    return [f"step {s['n']}: not fully reversible, no rollback found" for s in answer.get("step", [])
            if s["effect"] != "read-only" and s["n"] not in undone and 0 not in undone]


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _instance_values(research, record, bundle, out):
    """Nothing of the incident is in an answer: the researcher was never given any of it."""
    forbidden = request._of_the_incident(record, bundle)
    for where, table, found in [("answer", None, {k: v for k, v in research.answer.items()
                                                  if k not in ("schema", "request", "request_sha256")}),
                                ("provenance", None, list(research.provenance.values()))]:
        hits = {value for text in _strings(found) for words, value in forbidden.items() if request._holds(text, words)}
        out += [f"{where}: holds {value[:100]!r}, which is of the incident" for value in sorted(hits)]


def grounding_problems(research, request_, record=None, bundle=None, limits=None):
    """Why this answer to this request is not offered for approval; [] where nothing says so. The form and the
    provenance first: what is not well formed is not read further."""
    out = format_problems(research.answer, request_) + provenance_problems(research)
    if out:
        return out
    budget = [WORK]
    for table, where, row in rows(research.answer):
        if table != "gap" and table != "conflict":
            _row_grounding(research, request_, table, where, row, out, budget)
    if budget[0] < 0:
        return out + ["grounding work over its bound: too many commands, places and long lines to match them all"]
    _applies(research, request_, out)
    _completeness(research.answer, out)
    if record is not None:
        _instance_values(research, record, bundle, out)
    return out
