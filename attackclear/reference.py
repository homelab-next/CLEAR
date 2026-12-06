"""The command reference: reading the index, the lexers and the check (design 8).

The index is a file that somebody built from public documentation and that sits in a folder of the owner's, so it is
read as data: bounded, shape-checked and never executed. A command is looked up in it, as written, for exactly one
product and version. Nothing here fetches, runs or evaluates anything.
"""

import hashlib
import json
import re
import tomllib
from pathlib import Path

from . import trust

SCHEMA = "clear-reference/1"
COMMAND_CHECKS = ("validated", "unknown-command", "unknown-option", "not-checkable", "no-reference")
SHELLS = ("posix", "cmd", "powershell", "aws", "az", "gcloud", "other")
EFFECT_ORDER = ("read-only", "changes", "destructive", "unknown")
LEVELS = ("core", "on-demand")
MAX_INDEX = 40_000_000          # bytes of one index file
MAX_ENTRIES = 60_000            # commands and sub-commands in one index
MAX_DEPTH = 5
MAX_TEXT = 4_000
DATA = Path(__file__).parent / "data" / "reference"
_PLACEHOLDER = re.compile(r"\{[a-z_]{2,40}\}")
_CASEFOLD = ("cmd", "powershell")
_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "csh", "fish", "python", "python2", "python3", "perl",
                           "ruby", "node", "php", "lua", "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta",
                           "eval", "iex", "invoke-expression", "source", "."})
_STRING_OPTIONS = frozenset({"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e", "-ec", "-e", "-encoded",
                             "-r", "/r", "-x"})
_ENCODED = frozenset({"-encodedcommand", "-enc", "-ec", "-encoded"})

LIMITS = {
    "always": "validated means this command and these options exist on that system and are labelled so; it never "
              "means that the command is correct or safe",
    "whole": "pipelines, sequences, redirections, substitutions, script blocks and anything handed to another "
             "interpreter as a string are not checked as a whole; only their simple parts are",
    "expansion": "what the shell makes of the text once real values are in it is not checked",
    "alias": "an alias that is defined on the host and a shortened option name are not recognised: full names are "
             "required",
    "values": "option values, options that exclude each other, positional arguments and required privileges are not "
              "checked",
    "none": "no reference exists for this product and version, so nothing says whether the command exists",
    "cloud": "the cloud models change often: an option absent from the pinned release may be newer than the "
             "pinned reference, which a refresh settles",
    "unknown": "an effect that nothing labels is treated as destructive when the gate is computed",
}


def _higher(a, b):
    return a if EFFECT_ORDER.index(a) >= EFFECT_ORDER.index(b) else b


# ----------------------------------------------------------------------------------------------------------- tables

def _plain(value, cap=200):
    return isinstance(value, str) and 0 < len(value) <= cap and value.isprintable()


def effects_problems(data):
    """What is wrong with data/reference/effects.toml; [] where nothing is."""
    out = []
    if not isinstance(data, dict):
        return ["not a table"]
    if not _plain(data.get("author"), 100):
        out.append("missing author")
    allowed = {"author", "verb", "method", "command", "option", "review"}
    out += [f"unknown key {k!r}" for k in data if k not in allowed]
    shapes = {"verb": ("shell", "verb", "effect"), "method": ("method", "effect"),
              "command": ("shell", "name", "sub", "effect"), "option": ("shell", "name", "sub", "option", "effect"),
              "review": ("reviewer", "date", "verdict")}
    for name, keys in shapes.items():
        rows = data.get(name, [])
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            out.append(f"{name} is a list of tables")
            continue
        for number, row in enumerate(rows, 1):
            where = f"{name} {number}"
            out += [f"{where}: {k} is needed" for k in keys if not (isinstance(row.get(k), str) and
                                                                      (k == "sub" or row[k]))]
            out += [f"{where}: unknown key {k!r}" for k in row if k not in keys]
            if "effect" in row and row.get("effect") not in EFFECT_ORDER[:3]:
                out.append(f"{where}: effect is one of read-only, changes, destructive")
            if "shell" in row and row.get("shell") not in SHELLS:
                out.append(f"{where}: shell is one of {', '.join(SHELLS)}")
    return out


def core_problems(data):
    """What is wrong with data/reference/core.toml; [] where nothing is."""
    out = []
    if not isinstance(data, dict):
        return ["not a table"]
    if not _plain(data.get("author"), 100):
        out.append("missing author")
    out += [f"unknown key {k!r}" for k in data if k not in ("author", "platform", "package")]
    names = set()
    for number, row in enumerate(data.get("platform", []), 1):
        ok = isinstance(row, dict) and _plain(row.get("name"), 60) and isinstance(row.get("shells"), list) \
            and row["shells"] and all(s in SHELLS for s in row["shells"])
        if not ok:
            out.append(f"platform {number}: needs name and shells (of {', '.join(SHELLS)})")
        else:
            names.add(row["name"])
    if not names:
        out.append("no platform")
    for number, row in enumerate(data.get("package", []), 1):
        ok = isinstance(row, dict) and row.get("platform") in names and _plain(row.get("name"), 100) \
            and isinstance(row.get("kinds"), list) and all(_plain(k, 40) for k in row["kinds"]) \
            and not set(row) - {"platform", "name", "kinds"}
        if not ok:
            out.append(f"package {number}: needs a platform that is listed, a name and kinds")
    return out


def shipped(name):
    """data/reference/<name>.toml as a table."""
    return tomllib.loads((DATA / f"{name}.toml").read_text(encoding="utf-8"))


def effects_from(data):
    """The labels of a sound effects table in the form check reads. A table with a fault raises ValueError."""
    if found := effects_problems(data):
        raise ValueError("; ".join(found[:5]))
    out = {"verb": {}, "method": {}, "command": {}, "option": {}}
    for row in data.get("verb", []):
        out["verb"][(row["shell"], row["verb"].casefold())] = row["effect"]
    for row in data.get("method", []):
        out["method"][row["method"].upper()] = row["effect"]
    for row in data.get("command", []):
        out["command"][(row["shell"], row["name"].casefold(), row["sub"].casefold())] = row["effect"]
    for row in data.get("option", []):
        out["option"][(row["shell"], row["name"].casefold(), row["sub"].casefold(), row["option"].casefold())] \
            = row["effect"]
    return out


def load_effects(path=None):
    path = Path(path) if path else DATA / "effects.toml"
    return effects_from(tomllib.loads(path.read_bytes().decode("utf-8")))


# ------------------------------------------------------------------------------------------------------------ index

def _entry_problems(entry, where, depth, count):
    out = []
    if depth > MAX_DEPTH or not isinstance(entry, dict):
        return [f"{where}: not a command entry or too deep"]
    count[0] += 1
    if count[0] > MAX_ENTRIES:
        return [f"{where}: too many entries"]
    if not _plain(entry.get("name"), 200):
        out.append(f"{where}: name")
    if entry.get("shell", "x") not in SHELLS:
        out.append(f"{where}: shell")
    if entry.get("effect", "unknown") not in EFFECT_ORDER or entry.get("effect_by", "unknown") not in (
            "rule", "table", "unknown"):
        out.append(f"{where}: effect")
    for key in ("wrapper", "options_known", "runnable"):
        if key in entry and not isinstance(entry[key], bool):
            out.append(f"{where}: {key} is true or false")
    if entry.get("level", "core") not in LEVELS:
        out.append(f"{where}: level")
    if not isinstance(entry.get("aliases", []), list) or not all(_plain(a) for a in entry.get("aliases", [])):
        out.append(f"{where}: aliases")
    options = entry.get("options", [])
    if not isinstance(options, list) or not all(
            isinstance(o, dict) and _plain(o.get("name")) and isinstance(o.get("takes_value", False), bool)
            and isinstance(o.get("aliases", []), list) and all(_plain(a) for a in o.get("aliases", []))
            and o.get("effect", "read-only") in EFFECT_ORDER[:3] for o in options):
        out.append(f"{where}: options")
    subs = entry.get("sub", [])
    if not isinstance(subs, list):
        out.append(f"{where}: sub")
    else:
        for sub in subs:
            if len(out) > 5 or count[0] > MAX_ENTRIES:
                break
            out += _entry_problems(sub, f"{where}/{sub.get('name') if isinstance(sub, dict) else '?'}",
                                   depth + 1, count)
    return out


def index_problems(index):
    """Why a parsed index file is not one; [] where it is."""
    if not isinstance(index, dict) or index.get("schema") != SCHEMA:
        return ["not a clear-reference/1 index"]
    out = [f"header: {k}" for k in ("platform", "product", "version", "built_with")
           if not _plain(index.get(k), 200)]
    if index.get("level") not in LEVELS:
        out.append("header: level")
    if not isinstance(index.get("source"), dict) or not isinstance(index.get("source_sha256"), str):
        out.append("header: source")
    if not isinstance(index.get("commands"), list):
        return out + ["commands is a list"]
    count = [0]
    for entry in index["commands"]:
        out += _entry_problems(entry, entry.get("name", "?") if isinstance(entry, dict) else "?", 1, count)
        if len(out) > 5 or count[0] > MAX_ENTRIES:
            break
    return out[:6]


def slug(text):
    return re.sub(r"[^a-z0-9.]+", "-", str(text).lower()).strip("-.")


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _same(shell, a, b):
    return a.casefold() == b.casefold() if shell in _CASEFOLD else a == b


def _named(entry, name, shell):
    return any(_same(shell, n, name) for n in (entry["name"], *entry.get("aliases", [])))


class Reference:
    """The indexes of a folder: <folder>/<product>/<version>.json, for a folder that is None or has none, level none."""

    def __init__(self, folder):
        self.folder = Path(folder) if folder is not None else None
        self.problems = []
        self._seen = {}

    def _path(self, product, version):
        if self.folder is None or not slug(product) or not slug(version):
            return None
        return self.folder / slug(product) / f"{slug(version)}.json"

    def get(self, product, version):
        """The parsed index of exactly this product and version, or None."""
        key = (slug(product), slug(version))
        if key not in self._seen:
            self._seen[key] = self._read(self._path(product, version))
        return self._seen[key]

    def _read(self, path):
        if path is None or path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_INDEX:
            return None
        try:
            index = json.loads(path.read_bytes().decode("utf-8"))
        except (ValueError, RecursionError):
            self.problems.append(f"{path.name}: not JSON")
            return None
        try:
            found = index_problems(index)
        except Exception:               # whatever the file holds, a broken index counts for nothing and says so
            found = ["not an index: it is not shaped as one"]
        if found:
            self.problems.append(f"{path.parent.name}/{path.name}: {'; '.join(found)[:300]}")
            return None
        return index

    def has(self, product, version):
        return self.get(product, version) is not None

    def entry(self, product, version, shell, names):
        """The entry named by a chain (command, sub, ...) of an index, or None."""
        index = self.get(product, version)
        found, pool = None, index["commands"] if index else []
        for name in names:
            found = next((e for e in pool if e.get("shell", "other") == shell and _named(e, name, shell)), None) \
                if found is None else next((e for e in pool if _named(e, name, shell)), None)
            if found is None:
                return None
            pool = found.get("sub", [])
        return found

    def adopt(self, index, private_dir):
        """Keep an on-demand index in the private cache: one file per product and version, in which a command of the same
        name is replaced and the others are kept. The same capture adopted twice changes nothing. Returns the file."""
        if found := index_problems(index):
            raise ValueError("; ".join(found))
        path = Path(private_dir) / slug(index["product"]) / f"{slug(index['version'])}.json"
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("the private cache holds a link where an index belongs")
        old = None
        if path.is_file():
            try:
                old = json.loads(path.read_bytes().decode("utf-8"))
            except (ValueError, RecursionError):
                raise ValueError(f"{path.name} in the private cache is not an index") from None
            if index_problems(old):
                raise ValueError(f"{path.name} in the private cache is not an index")
        merged = dict(old or index)
        by = {(e["shell"], e["name"].casefold()): e for e in merged["commands"]}
        for entry in index["commands"]:
            by[(entry["shell"], entry["name"].casefold())] = {"level": "on-demand", **entry}
        merged["commands"] = [by[k] for k in sorted(by)]
        merged["source_sha256"] = hashlib.sha256(_canonical(sorted(
            (e["name"], e.get("source_at", "")) for e in merged["commands"]))).hexdigest()
        data = json.dumps(merged, sort_keys=True, indent=1).encode("utf-8") + b"\n"
        if not path.is_file() or path.read_bytes() != data:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self._seen.clear()
        return path

    def sha256(self, used):
        """Over the entries named: (product, version, shell, name, sub...) tuples, in any order."""
        parts = []
        for item in sorted({tuple(u) for u in used}):
            product, version, shell, *names = item
            index = self.get(product, version)
            parts.append([list(item), None if index is None else {
                "source_sha256": index["source_sha256"], "entry": self.entry(product, version, shell, names)}])
        return hashlib.sha256(_canonical(parts)).hexdigest()


# ------------------------------------------------------------------------------------------------------------ lexer

_SEPARATORS = {"|": "pipeline", ";": "sequence", "&": "sequence", "\n": "sequence", "\r": "sequence"}
_ESCAPE = {"posix": "\\", "powershell": "`", "cmd": "^"}


def _expansion(char, nxt, shell, quote):
    if shell in ("posix", "aws", "az", "gcloud", "other"):
        return char == "`" or (char == "$" and (nxt == "(" or nxt.isalnum() or nxt in "{_@*?!#$-"))
    if shell == "powershell":
        return char == "$" and nxt != "" and (nxt in "({_?^$:" or nxt.isalnum()) or (char == "@" and nxt in "({")
    if shell == "cmd":
        return char == "%" and nxt != "" or char == "!" and nxt.isalnum()
    return False


def _tokens(text, shell):
    """(parts as lists of (text, quoted), why) of a text; the parts are what the separators split."""
    why, parts, tokens, cur, has, quote = [], [], [], [], False, None
    posix = shell not in ("cmd", "powershell")
    escape = _ESCAPE.get(shell, "\\")
    i, n = 0, len(text)

    def note(reason):
        if reason not in why:
            why.append(reason)

    def end():
        nonlocal cur, has
        if has:
            tokens.append(("".join(cur), quoted_any[0]))
        cur, has = [], False
        quoted_any[0] = False

    quoted_any = [False]
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "\x00" or (not c.isprintable() and not c.isspace()):
            note("a control or invisible character")
        if quote:
            if c == quote:
                quote = None
            elif quote == '"' and c == escape and shell != "cmd" and nxt in ('"', escape, "$"):
                cur.append(nxt)
                i += 1
            elif quote == '"' and _expansion(c, nxt, shell, quote):
                note("a variable or substitution")
                cur.append(c)
            elif quote == '"' and shell == "powershell" and c == "$":
                cur.append(c)
            else:
                cur.append(c)
            i += 1
            continue
        if c in ('"', "'") and (c == '"' or shell != "cmd"):
            quote, has = c, True
            quoted_any[0] = True
            i += 1
            continue
        if c.isspace() and c not in "\n\r":
            end()
        elif c in _SEPARATORS and not (shell == "cmd" and c == ";"):
            end()
            note("a pipeline" if c == "|" and nxt != "|" else "a sequence of commands")
            if tokens:
                parts.append(tokens)
            tokens = []
            i += 1 if c not in "|&" or nxt != c else 2
            continue
        elif c == ";":
            end()
            note("a sequence of commands")
            if tokens:
                parts.append(tokens)
            tokens = []
        elif c in "<>":
            note("a redirection")
            end()
        elif c == escape and nxt and shell != "cmd" or (c == "^" and shell == "cmd" and nxt):
            cur.append(nxt)
            has = True
            i += 2
            continue
        elif _expansion(c, nxt, shell, None):
            note("a substitution or expansion" if c in "`$%!" else "a substitution")
            cur.append(c)
            has = True
        elif c in "()" and shell in ("posix", "cmd", "powershell"):
            note("a group or subshell")
            end()
        elif c == "#" and not has and posix:
            note("a comment")
            end()
            break
        else:
            cur.append(c)
            has = True
        i += 1
    if quote:
        note("a quote that is not closed")
    end()
    if tokens:
        parts.append(tokens)
    return parts, why


def _is_option(text, shell, quoted=False):
    if len(text) < 2:
        return False
    if shell == "cmd":
        return text[0] == "/" and text[1].isalpha() and "/" not in text[1:] and "\\" not in text or (
            text[0] == "-" and text[1].isalpha())
    return text[0] == "-" and not re.fullmatch(r"-\d[\d.]*", text)


def _part(raw, shell, why):
    """{"command", "sub", "options", "args", "tokens"} of the tokens of one part, and why it is not simple."""
    command = raw[0][0]
    base = re.split(r"[\\/]", command)[-1].casefold()
    base = base[:-4] if base.endswith(".exe") else base
    words, options, args, rest, ended = [], [], [], [], False
    for text, quoted in raw[1:]:
        if text == "--" and not ended and not quoted and shell not in ("cmd",):
            ended = True
            continue
        if not ended and _is_option(text, shell, quoted):
            name, sep, value = text.partition(":" if shell == "powershell" else "=")
            if shell == "cmd" and text[0] == "/":
                name, sep, value = text.partition(":")
            rest.append(("opt", name, value if sep else None))
            options.append({"name": name, "value": value if sep else None})
        else:
            rest.append(("word", text, None))
            args.append(text)
    lowered = {o["name"].casefold() for o in options}
    if base in _INTERPRETERS and (base in ("eval", "iex", "invoke-expression", "source", ".")
                                  or lowered & _STRING_OPTIONS or lowered & _ENCODED):
        if lowered & _ENCODED:
            why.append("an encoded command")
        why.append("a string handed to an interpreter")
    elif lowered & _ENCODED:
        why.append("an encoded command")
    return {"command": command, "sub": None, "options": options, "args": args, "tokens": rest}


def lex(text, shell):
    """{"simple": bool, "parts": [{"command","sub","options","args","tokens"}], "why": [...]}: what a command line is
    made of. simple: one command and nothing that a shell would make something else of. Never raises."""
    if not isinstance(text, str) or not text.strip():
        return {"simple": False, "parts": [], "why": ["there is no command"]}
    shell = shell if shell in SHELLS else "other"
    text = text[:20_000]
    raw, why = _tokens(text, shell)
    parts = []
    for tokens in raw:
        if not tokens:
            continue
        # a script block or a brace expansion: braces that are not a placeholder
        if any(re.sub(_PLACEHOLDER, "", t).count("{") + re.sub(_PLACEHOLDER, "", t).count("}")
               for t, quoted in tokens if not quoted):
            why.append("a script block or a brace expansion")
        if tokens[0][0] == "&" or (tokens[0][1] is False and tokens[0][0] == "."):
            why.append("a call operator")
        parts.append(_part(tokens, shell, why))
    why = list(dict.fromkeys(why))
    return {"simple": len(parts) == 1 and not why, "parts": parts, "why": why}


# ------------------------------------------------------------------------------------------------------------ check

def _lookup_option(entries, token, shell):
    """(option, entry it belongs to) of the innermost entry that lists it, full name or listed alias."""
    for entry in reversed(entries):
        for option in entry.get("options", []):
            if any(_same(shell, n, token) for n in (option["name"], *option.get("aliases", []))):
                return option, entry
    return None, None


def _effect_of(entry, chain, shell, effects):
    """(effect, by) of one entry: its own label, else the table's, else the verb's, else nothing says."""
    if entry.get("effect", "unknown") != "unknown":
        return entry["effect"], entry.get("effect_by", "rule") if entry.get("effect_by") != "unknown" else "rule"
    key = (shell, chain[0].casefold(), (chain[1] if len(chain) > 1 else "").casefold())
    if key in effects["command"]:
        return effects["command"][key], "table"
    if len(chain) == 1 and (shell, chain[0].casefold(), "") in effects["command"]:
        return effects["command"][(shell, chain[0].casefold(), "")], "table"
    verb = chain[0].partition("-")[0].casefold()
    if shell == "powershell" and "-" in chain[0] and (shell, verb) in effects["verb"]:
        return effects["verb"][(shell, verb)], "rule"
    return "unknown", "unknown"


def _resolve(part, index, shell, effects, product, version):
    """One part against an index: {"result", "command", "sub", "options", "effect", "effect_by", "unknown", "entry",
    "notes"}."""
    out = {"command": part["command"], "sub": None, "options": [o["name"] for o in part["options"]], "args": [],
           "result": "validated", "effect": "unknown", "effect_by": "unknown", "unknown": [], "entry": None,
           "notes": []}
    tokens = list(part["tokens"])
    pool = [e for e in index["commands"] if e.get("shell", "other") == shell]
    entry = next((e for e in pool if _named(e, part["command"], shell)), None)
    wrappers = 0
    while entry is not None and entry.get("wrapper") and wrappers < 3:
        wrappers += 1
        out["notes"].append(f"{entry['name']} is a wrapper and was stepped over")
        i = 0
        while i < len(tokens) and tokens[i][0] == "opt":
            option, _ = _lookup_option([entry], tokens[i][1], shell)
            if option is None:
                out.update(result="unknown-option", unknown=[tokens[i][1]])
                return out
            i += 1 + (1 if option.get("takes_value") and tokens[i][2] is None and i + 1 < len(tokens)
                      and tokens[i + 1][0] == "word" else 0)
        if i >= len(tokens):
            out.update(result="unknown-command", unknown=[part["command"]])
            return out
        out["command"] = part["command"] = tokens[i][1]
        tokens = tokens[i + 1:]
        entry = next((e for e in pool if _named(e, part["command"], shell)), None)
    if entry is None:
        out.update(result="unknown-command", unknown=[part["command"]])
        return out
    chain, entries, unknown, args = [entry["name"]], [entry], [], []
    if entry.get("options_known") is False:
        # a page that could not be read says nothing of its options
        out.update(result="not-checkable", entry=[product, version, shell, entry["name"]],
                   effect=_effect_of(entry, chain, shell, effects)[0], effect_by=_effect_of(entry, chain, shell, effects)[1],
                   notes=out["notes"] + [f"the options of {entry['name']} are not known"])
        return out
    worst, by = _effect_of(entry, chain, shell, effects)
    i = 0
    while i < len(tokens):
        kind, text, inline = tokens[i]
        i += 1
        if kind == "word":
            sub = None
            if not args and entries[-1].get("sub"):
                sub = next((s for s in entries[-1]["sub"] if _named(s, text, shell)), None)
            if sub is not None:
                chain.append(sub["name"])
                entries.append(sub)
                if sub.get("effect", "unknown") != "unknown" or (shell, chain[0].casefold(), sub["name"].casefold()) \
                        in effects["command"]:
                    worst, by = _effect_of(sub, chain, shell, effects)
            elif not args and entries[-1].get("sub") and not entries[-1].get("runnable"):
                out.update(result="unknown-command", unknown=[text[:100]])
                return out
            else:
                args.append(text)
            continue
        option, owner = _lookup_option(entries, text, shell)
        if option is None and shell == "posix" and re.fullmatch(r"-[A-Za-z]{2,}", text) and inline is None:
            letters = [f"-{c}" for c in text[1:]]
            found = [(_lookup_option(entries, letter, shell), letter) for letter in letters]
            if all(f[0][0] for f in found):
                for number, ((one, _), letter) in enumerate(found):
                    last = number == len(found) - 1
                    if one.get("takes_value") and last and i < len(tokens) and tokens[i][0] == "word":
                        i += 1
                continue
            unknown += [letter for (one, _), letter in found if one is None]
            continue
        if option is None:
            unknown.append(text[:100])
            continue
        if inline is not None and not option.get("takes_value"):
            unknown.append(text[:100])
            continue
        label = option.get("effect") or effects["option"].get(
            (shell, chain[0].casefold(), (chain[1] if len(chain) > 1 else "").casefold(), option["name"].casefold()))
        if label:
            worst, by = (label, "table") if EFFECT_ORDER.index(label) > EFFECT_ORDER.index(worst) \
                and worst != "unknown" else (worst, by)
        if option.get("takes_value") and inline is None and i < len(tokens) and tokens[i][0] == "word":
            i += 1
    out.update(sub=chain[1] if len(chain) > 1 else None, args=args, entry=[product, version, shell, *chain],
               effect=worst, effect_by=by)
    if unknown:
        out.update(result="unknown-option", unknown=list(dict.fromkeys(unknown)))
    elif any(e.get("options_known") is False for e in entries):
        out.update(result="not-checkable", notes=out["notes"] + [f"the options of {chain[0]} are not known"])
    return out


def check(command, shell, product, version, reference, effects):
    """{"result", "effect", "effect_by", "unknown", "parts", "entries", "limits", "why", "notes"} of a command line
    for exactly this product and version. A result for one version says nothing for another."""
    shell = shell if shell in SHELLS else "other"
    lexed = lex(command, shell)
    index = reference.get(product, version)
    limits = [LIMITS["always"]]
    out = {"result": "no-reference", "effect": "unknown", "effect_by": "unknown", "unknown": [], "parts": [],
           "entries": [], "limits": limits, "why": lexed["why"], "notes": [], "level": "none",
           "shell": shell, "product": product, "version": version}
    if index is None:
        limits.append(LIMITS["none"])
        out["parts"] = [{"command": p["command"], "result": "no-reference"} for p in lexed["parts"]]
        return out
    resolved = [_resolve(p, index, shell, effects, product, version) for p in lexed["parts"]]
    out["parts"] = [{k: r[k] for k in ("command", "sub", "options", "args", "result", "effect", "effect_by",
                                        "unknown")} for r in resolved]
    out["entries"] = [r["entry"] for r in resolved if r["entry"]]
    out["level"] = "on-demand" if any(
        (reference.entry(*e[:2], e[2], e[3:]) or {}).get("level", index["level"]) == "on-demand"
        for e in out["entries"]) else index["level"]
    out["notes"] = [n for r in resolved for n in r["notes"]]
    out["unknown"] = [u for r in resolved for u in r["unknown"]]
    worst, by = "read-only", "table"
    for r in resolved:
        if r["effect"] == "unknown" or worst == "unknown":
            worst, by = "unknown", "unknown"
        elif EFFECT_ORDER.index(r["effect"]) > EFFECT_ORDER.index(worst) or by == "table" and r["effect_by"] == "rule":
            worst, by = _higher(worst, r["effect"]), r["effect_by"] if r["effect"] == _higher(worst, r["effect"]) \
                else by
    if not resolved:
        worst, by = "unknown", "unknown"
    out["effect"], out["effect_by"] = worst, by
    if not lexed["simple"]:
        out["result"] = "not-checkable"
        limits += [LIMITS["whole"], LIMITS["expansion"]]
    elif resolved[0]["result"] != "validated":
        out["result"] = resolved[0]["result"]
        if out["result"] == "not-checkable":
            out["why"] = resolved[0]["notes"]
    else:
        out["result"] = "validated"
        limits += [LIMITS["alias"], LIMITS["values"]]
    if shell in ("aws", "az", "gcloud") and out["result"] == "unknown-option":
        limits.append(LIMITS["cloud"])
        out["notes"].append("newer than the pinned reference, if the tool is newer than the index")
    if worst == "unknown":
        limits.append(LIMITS["unknown"])
    return out


# ----------------------------------------------------------------------------------------------- on-demand entries

_OPTION = r"(?:--?[A-Za-z0-9?][\w-]*|/[A-Za-z0-9?][\w-]*)"
_TAG = re.compile(rf"^\s{{0,16}}({_OPTION}(?:\s*,\s*{_OPTION})*)"
                  r"(\s*(?:=|\s)\s*(<[\w .|-]+>|\{[\w .|-]+\}|[A-Z][A-Z_0-9]+|\[[=\w .<>|-]+\]))?(\s{2,}.*)?\s*$")
_NAME = re.compile(r"^\s*([A-Za-z][\w.+-]{0,60})(?:\(\d[a-z]?\))?\s+(?:-|\u2013|\u2014)\s+\S")
_HEADING = re.compile(r"^#{1,2}\s+([A-Za-z][\w.+-]{0,60})\s*$")
MAX_PAGE_LINES = 20_000
# an option's tag is short: a longer line is cut before it is matched, so that matching takes linear time
MAX_TAG_LINE = 400


def parse_page(lines, shell=None):
    """(command entry, why) of the lines of a captured page of command documentation: the command's name and its
    options, read by their conventional layout (a tag line such as `-a, --all`, `--name=NAME` or `/s <computer>`).
    The entry has options_known = false where no option was found. Nothing but names and flags is kept. A page
    that does not say which command it is about raises ValueError."""
    lines = [str(line) for line in lines[:MAX_PAGE_LINES]]
    name, aliases = None, []
    for number, line in enumerate(lines):
        if line.strip().upper() == "NAME":
            later = next((x for x in lines[number + 1:number + 4] if x.strip()), "")
            head = re.split(r"\s+(?:-|\u2013|\u2014)\s+", later.strip(), maxsplit=1)[0]
            names = [n for n in re.split(r"[\s,]+", head) if re.fullmatch(r"[A-Za-z][\w.+-]{0,60}", n)]
            if names:
                name, aliases = names[0], names[1:]
            break
        if heading := _HEADING.match(line):
            name = heading.group(1)
            break
        if found := _NAME.match(line):
            name = found.group(1)
            break
    if name is None:
        raise ValueError("the page does not say which command it is about")
    options, seen = [], set()
    for line in lines:
        tag = _TAG.match(line[:MAX_TAG_LINE])
        if not tag:
            continue
        names = [n.strip() for n in tag.group(1).split(",")]
        if names[0].casefold() in seen:
            continue
        value = tag.group(3) or ""
        takes = bool(value) and not value.startswith("[")
        seen.add(names[0].casefold())
        options.append({"name": names[0], "aliases": sorted(set(names[1:])), "takes_value": takes})
    slashed = sum(o["name"].startswith("/") for o in options)
    found_shell = shell or ("cmd" if options and slashed * 2 > len(options) else "posix")
    entry = {"name": name, "shell": found_shell, "aliases": sorted(set(aliases)), "effect": "unknown",
             "effect_by": "unknown", "options": sorted(options, key=lambda o: o["name"]), "sub": []}
    if not options:
        entry["options_known"] = False
    return entry, []


def from_capture(research, source_id, product, version, vendor=None, table=None, shell=None):
    """An on-demand index from one captured source of kind reference (a manual page or a vendor's command page, as the
    executor captured it): level on-demand, the capture's URL, retrieval time and hash as its source. Its trust level
    must be vendor, authority or local; anything else raises ValueError and nothing is built."""
    row = research.provenance.get(source_id)
    entry = next((e for e in research.entries if e["id"] == source_id), None)
    if row is None or entry is None:
        raise ValueError(f"there is no captured source {str(source_id)[:20]}")
    if row.get("kind") != "reference":
        raise ValueError(f"{source_id} is not marked kind = reference in the provenance")
    table = table or trust.load_table(DATA.parent)
    level = trust.level(row, table, vendor)
    if level not in ("vendor", "authority", "local"):
        raise ValueError(f"{source_id} is of level {level}: a reference comes from the vendor, an authority or "
                         f"this environment's own documentation")
    page, _ = parse_page(research.lines(source_id), shell)
    where = {"url": row.get("url"), "retrieved": row.get("retrieved"), "sha256": entry["sha256"]}
    page["level"] = "on-demand"
    page["source_at"] = " ".join(str(v) for v in (where["url"] or f"local:{row.get('by')}", where["retrieved"],
                                                  where["sha256"]))[:600]
    return {"schema": SCHEMA, "platform": slug(product), "product": product, "version": str(version),
            "source": where, "source_sha256": entry["sha256"], "level": "on-demand",
            "built_with": "clear/on-demand", "trust": level, "commands": [page]}




COMMAND_ROWS = ("step", "verification", "rollback")


def labels(found):
    """[(label, row)] of every command of an answer: step-1, verification-1, rollback-1."""
    return [(f"{name}-{row.get('n', number)}", row) for name in COMMAND_ROWS
            for number, row in enumerate(found.get(name, []), 1) if isinstance(row, dict) and "command" in row]


def check_answer(found, product, version, reference, effects):
    """{label: check} of every command of an answer, for one product and version."""
    return {label: check(row["command"], row.get("shell", "other"), product, version, reference, effects)
            for label, row in labels(found)}


def result_effect(result):
    """The effect the reference adds to a command, or None where it adds nothing: only a validated command speaks, and
    what nothing labels is destructive when the gate is computed."""
    if result["result"] != "validated":
        return None
    return "destructive" if result["effect"] == "unknown" else result["effect"]
