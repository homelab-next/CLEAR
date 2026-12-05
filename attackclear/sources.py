"""The source bundle: copies of the inputs, hashed, and a locator for every piece of them.

Everything in a source is data from outside, possibly written by the attacker: it is bounded here, never executed, and
a bundle never reads outside its own folder. A size over a cap refuses the file; nothing is cut.
"""

import hashlib
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from .model import SOURCE_KINDS, BadLocator

MAX_SOURCE = 8_000_000; MAX_ITEMS = 200_000; MAX_SPAN = 20_000      # bytes, items, characters
MAX_SOURCES = 100
MAX_TOTAL = 64_000_000                                              # bytes, all sources together
MAX_NAME = 200
MAX_LINES = 50                                                      # in one locator
MAX_DEPTH = 64                                                      # of a JSON record
MAX_POINTER = 2_000                                                 # characters
MAX_MANIFEST = 1_000_000
SCHEMA = "clear-sources/1"
HUNT_SCHEMA = "hunt-outcome/1"
# the kinds addressed by record; the others by line
RECORD_KINDS = ("ocsf", "json")

_LOCATOR = re.compile(r"S([1-9][0-9]{0,5}):(?:L([1-9][0-9]{0,8})(?:-([1-9][0-9]{0,8}))?|R([1-9][0-9]{0,8})(#.*)?)",
                      re.DOTALL)
_INDEX = re.compile(r"0|[1-9][0-9]{0,8}")
# a key like this names a field; any other key is data from the source, and part of its text
_FIELD = re.compile(r"[A-Za-z_@][A-Za-z0-9_@ -]*")

try:
    _FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK
except AttributeError:      # a system without them; the link test below still holds
    _FLAGS = 0


def read_regular(path, cap):
    """The bytes of a plain file of at most cap bytes. A link, anything else and a larger file raise ValueError."""
    path = Path(path)
    try:
        if path.is_symlink():
            raise ValueError(f"{path.name}: a link is not read")
        if not path.is_file():
            raise ValueError(f"{path.name}: not a file")
        with os.fdopen(os.open(path, os.O_RDONLY | _FLAGS), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError(f"{path.name}: not a file")
            data = handle.read(cap + 1)
    except OSError as error:
        raise ValueError(f"{path.name}: cannot be read ({error.strerror})") from None
    if len(data) > cap:
        raise ValueError(f"{path.name}: over {cap} bytes")
    return data


def _text(data):
    return data.decode("utf-8-sig", "replace")


def lines_of(data):
    lines = _text(data).replace("\r", "").split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines


def _records(data):
    """The JSON records of a file (a top-level array's elements, the one object, or JSON lines), or None."""
    text = _text(data)
    try:
        value = json.loads(text)
        if isinstance(value, list):
            return value
        return [value] if isinstance(value, dict) else None
    except (ValueError, RecursionError):
        pass
    found = []
    for line in text.split("\n"):
        if line.strip():
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                return None
            if not isinstance(value, dict):
                return None
            found.append(value)
    return found or None


def is_hunt(data):
    """Whether the bytes are in the form of a hunt outcome. Anyone can write a file of that form: it is never a reason
    to take it as one."""
    if HUNT_SCHEMA.encode() not in data:
        return False
    try:
        return tomllib.loads(_text(data)).get("schema") == HUNT_SCHEMA
    except (ValueError, RecursionError):
        return False


def sniff(data):
    """ocsf | json | report. Never hunt-outcome: that is what a person declares at intake."""
    records = _records(data)
    if records is not None:
        return "ocsf" if any(isinstance(r, dict) and "class_uid" in r for r in records) else "json"
    return "report"


def _step(pointer, key):
    return f"{pointer}/{str(key).replace('~', '~0').replace('/', '~1')}"


def _too_deep(records):
    """Why the records cannot be addressed, or None."""
    stack = [(record, 0, 0) for record in records]
    while stack:
        value, depth, length = stack.pop()
        if not isinstance(value, (dict, list)):
            continue
        if depth >= MAX_DEPTH:
            return f"nested deeper than {MAX_DEPTH}"
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            longer = length + len(str(key)) + 1
            if longer > MAX_POINTER:
                return f"a path of keys over {MAX_POINTER} characters"
            stack.append((item, depth + 1, longer))
    return None


def _clean(value):
    """Without halves of characters, which no output could hold. Only after the depth is checked."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return value


def _leaves(value, pointer):
    """(pointer, text) of every value under value, in order; a key that is data is text of the table holding it."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not _FIELD.fullmatch(key):
                yield pointer, key
            yield from _leaves(item, _step(pointer, key))
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _leaves(item, _step(pointer, position))
    elif isinstance(value, str):
        yield pointer, value
    elif value is not None:
        yield pointer, json.dumps(value)


def _content(name, data, kind):
    """The lines or the records of a source of this kind; ValueError says why it cannot be one."""
    if kind in RECORD_KINDS:
        records = _records(data)
        if records is None:
            raise ValueError(f"{name}: not JSON, so it cannot be {kind}")
        wrong = _too_deep(records)
        if wrong:
            raise ValueError(f"{name}: {wrong}")
        content = _clean(records)
    else:
        if kind == "hunt-outcome" and not is_hunt(data):
            raise ValueError(f"{name}: not a {HUNT_SCHEMA} file")
        content = lines_of(data)
    if len(content) > MAX_ITEMS:
        raise ValueError(f"{name}: over {MAX_ITEMS} items")
    return content


def _stored(sid, name):
    """The file name of a source inside the bundle: nothing of the original name but a plain extension."""
    _, dot, tail = name.rpartition(".")
    tail = tail.lower()
    return f"{sid}.{tail if dot and re.fullmatch(r'[a-z0-9]{1,8}', tail) else 'dat'}"


def intake(paths, out, kinds=None):
    """Copy each file to out/sources/S<n>.<ext>, write out/manifest.json and return it. Nothing is written unless
    every file is accepted. kinds: {file name: source kind} for what is not to be sniffed."""
    paths, out, kinds = [Path(p) for p in paths], Path(out), dict(kinds or {})
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise ValueError("the output must be a new or an empty folder, not a link")
    if not 0 < len(paths) <= MAX_SOURCES:
        raise ValueError(f"give 1 to {MAX_SOURCES} files")
    unused = sorted(set(kinds) - {p.name for p in paths})
    if unused:
        raise ValueError(f"a kind is given for {unused[0]!r}, which is not among the files")
    entries, copies, total = [], [], 0
    for number, path in enumerate(paths, 1):
        if len(path.name) > MAX_NAME:
            raise ValueError(f"a file name is over {MAX_NAME} characters")
        data = read_regular(path, MAX_SOURCE)
        total += len(data)
        if total > MAX_TOTAL:
            raise ValueError(f"{path.name}: the files together are over {MAX_TOTAL} bytes")
        kind = kinds.get(path.name) or sniff(data)
        if kind not in SOURCE_KINDS:
            raise ValueError(f"{path.name}: the kind must be one of: {', '.join(SOURCE_KINDS)}")
        name = "".join(c if c.isprintable() else "_" for c in path.name)
        sid = f"S{number}"
        entries.append({"id": sid, "name": name, "kind": kind, "sha256": hashlib.sha256(data).hexdigest(),
                        "bytes": len(data), "items": len(_content(name, data, kind))})
        copies.append((_stored(sid, name), data))
    manifest = {"schema": SCHEMA, "sources": entries}
    (out / "sources").mkdir(parents=True, exist_ok=True)
    for name, data in copies:
        with open(out / "sources" / name, "xb") as handle:
            handle.write(data)
    with open(out / "manifest.json", "xb") as handle:
        handle.write((json.dumps(manifest, sort_keys=True, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    return manifest


def _manifest(folder):
    try:
        manifest = json.loads(read_regular(folder / "manifest.json", MAX_MANIFEST).decode("utf-8"))
        if manifest["schema"] != SCHEMA or not 0 < len(manifest["sources"]) <= MAX_SOURCES:
            raise ValueError
        for entry in manifest["sources"]:
            if (not re.fullmatch(r"S[1-9][0-9]{0,5}", entry["id"]) or entry["kind"] not in SOURCE_KINDS
                    or not isinstance(entry["name"], str) or not isinstance(entry["sha256"], str)):
                raise ValueError
        if len({e["id"] for e in manifest["sources"]}) != len(manifest["sources"]):
            raise ValueError
        return manifest["sources"]
    except (KeyError, TypeError, RecursionError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("manifest.json is not a source manifest") from None
    except ValueError as error:
        raise ValueError(str(error) or "manifest.json is not a source manifest") from None


class Bundle:
    """The sources of one incident folder, read once; a source that no longer matches its hash is refused."""

    def __init__(self, folder):
        folder = Path(folder)
        if (folder / "sources").is_symlink():
            raise ValueError("the sources folder is a link")
        self.sources, self._content, total = {}, {}, 0
        for entry in _manifest(folder):
            sid = entry["id"]
            data = read_regular(folder / "sources" / _stored(sid, entry["name"]), MAX_SOURCE)
            total += len(data)
            if total > MAX_TOTAL:
                raise ValueError(f"the sources together are over {MAX_TOTAL} bytes")
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError(f"source {sid} has changed since intake: a changed source is a new source")
            content = _content(sid, data, entry["kind"])
            self.sources[sid] = {**entry, "bytes": len(data), "items": len(content)}
            self._content[sid] = content

    def kind(self, locator):
        """The kind of the source a good locator names."""
        return self.sources[locator.partition(":")[0]]["kind"]

    def data(self, source_id):
        """The records or the lines of a source."""
        if source_id not in self._content:
            raise BadLocator(f"unknown source {source_id!r}")
        return self._content[source_id]

    def _parse(self, locator):
        """(source id, first line, last line, None) or (source id, record, record, pointer)."""
        def bad(why):
            return BadLocator(f"bad locator {repr(locator)[:200]}: {why}")

        match = _LOCATOR.fullmatch(locator) if isinstance(locator, str) and len(locator) <= MAX_POINTER + 40 else None
        if match is None:
            raise bad("not S<n>:L<a>, S<n>:L<a>-<b>, S<n>:R<i> or S<n>:R<i>#<pointer>")
        sid = f"S{match[1]}"
        if sid not in self.sources:
            raise bad("unknown source")
        records = self.sources[sid]["kind"] in RECORD_KINDS
        if records != (match[4] is not None):
            raise bad("this source is addressed by record" if records else "this source is addressed by line")
        count = len(self._content[sid])
        if records:
            number = int(match[4])
            if number > count:
                raise bad(f"the source has {count} records")
            return sid, number, number, "" if match[5] is None else match[5][1:]
        first = int(match[2])
        last = first if match[3] is None else int(match[3])
        if last < first or last > count:
            raise bad(f"not a range of lines of a source of {count} lines")
        if last - first >= MAX_LINES:
            raise bad(f"more than {MAX_LINES} lines")
        return sid, first, last, None

    def _at(self, locator, sid, number, pointer):
        value = self._content[sid][number - 1]
        if pointer and not pointer.startswith("/"):
            raise BadLocator(f"bad locator {repr(locator)[:200]}: a pointer starts with /")
        for part in pointer.split("/")[1:]:
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and key in value:
                value = value[key]
            elif isinstance(value, list) and _INDEX.fullmatch(key) and int(key) < len(value):
                value = value[int(key)]
            else:
                raise BadLocator(f"bad locator {repr(locator)[:200]}: the record has nothing there")
        return value

    def value(self, locator):
        """For S2:R1#/a/b: the JSON value there."""
        sid, number, _, pointer = self._parse(locator)
        if pointer is None:
            raise BadLocator(f"bad locator {repr(locator)[:200]}: lines have no value, only text")
        return self._at(locator, sid, number, pointer)

    def span(self, locator):
        """The text a locator names: the lines, or the values of the record, one per line."""
        sid, first, last, pointer = self._parse(locator)
        if pointer is None:
            text = "\n".join(self._content[sid][first - 1:last])
        else:
            text = "\n".join(t for _, t in _leaves(self._at(locator, sid, first, pointer), ""))
        if len(text) > MAX_SPAN:
            raise BadLocator(f"bad locator {repr(locator)[:200]}: over {MAX_SPAN} characters; cite a smaller part")
        return text

    def items(self, source_id):
        """(locator, text) of every line, or of every value of every record."""
        content = self.data(source_id)
        if self.sources[source_id]["kind"] not in RECORD_KINDS:
            for number, line in enumerate(content, 1):
                yield f"{source_id}:L{number}", line
            return
        for number, record in enumerate(content, 1):
            for pointer, text in _leaves(record, ""):
                yield f"{source_id}:R{number}" + (f"#{pointer}" if pointer else ""), text
