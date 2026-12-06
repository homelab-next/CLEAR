"""How far a source of a procedure is trusted (design 7.6): computed from the host of its capture against a table that
people keep, never from anything the researcher says of it.

The address itself is the researcher's word: nothing here fetches it. An approver opens it."""

import re
from pathlib import Path

from . import answer, checks, sources
from .model import TRUST, ModuleRejected

RANK = {name: rank for rank, name in enumerate(reversed(TRUST))}        # refused 0 .. local 5
STRONG = ("local", "vendor", "authority")
MAX_TABLE = 1_000_000
_SEARCH = re.compile(r"(?i)/(?:search|results)(?:[/?#.]|$)|[?&#](?:q|query|search)=")
_HASH = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")


def load_table(data_dir, private=None):
    """{"host": [...], "deny": [...]} of the shipped table and, read after it, the private one. A table with a fault
    raises ModuleRejected (a ValueError)."""
    out = {"host": [], "deny": []}
    shipped = Path(data_dir, "rules", "sources.toml")
    for path in (*([shipped] if shipped.is_file() else []), *([Path(private)] if private else [])):
        try:
            sources.read_regular(path, MAX_TABLE)
        except ValueError as error:
            raise ModuleRejected(str(error)) from None
        data, broken = checks.load(path)
        found = [broken] if broken else checks.sources_problems(data)
        if found:
            raise ModuleRejected(f"{path.name}: {'; '.join(found[:5])[:600]}")
        for name in out:
            out[name] += data.get(name, [])
    return out


# an address that carries another address, or says where to go next: what it shows is not what the page holds
_REDIRECT = re.compile(r"(?i)[?&#;/](?:url|uri|to|u|redirect\w*|redir|goto|next|dest\w*|target|return\w*|continue|link)=|"
                       r"=\s*(?:https?|ftps?)(?::|%3a)|=(?:%2f|/){2}|(?:%2f){2}|/redirect|/redir/|/goto/|"
                       r"/(?:link|out|external|exit|away|leave|r|l)/|/https?(?:[/?#]|$)|"
                       # a query value that is a host name with a dot and a top-level domain
                       r"[?&#][^=&#]*=[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:[/:&#]|$)")
# the base64 of "http", in any place
_BASE64 = re.compile(r"aHR0c")


def _carries(rest):
    """Whether what follows the host holds another address: as written and decoded again, up to three times."""
    for _ in range(4):
        if _REDIRECT.search(rest) or _BASE64.search(rest):
            return True
        decoded = unquote(rest)
        if decoded == rest:
            return False
        rest = decoded
    return True


def _under(host, suffix):
    """Whether a host is the name or under it, by whole labels: how a deny row reads."""
    return host == suffix.lower() or host.endswith("." + suffix.lower())


def unquote(text):
    """Each %XX escape read once as the character of that byte (the package imports nothing that reaches a network)."""
    return re.sub(r"%([0-9a-fA-F]{2})", lambda found: chr(int(found[1], 16)), text)


def _path_of(url):
    """The path of an address as the server reads it: decoded once. None where it cannot be told what the path is: an
    encoded dot, slash or backslash, a second encoding, or a dot segment (`.` or `..`, which climb out of a prefix)."""
    raw = "/" + url.partition("://")[2].partition("/")[2].partition("?")[0].partition("#")[0]
    if re.search(r"(?i)%(?:2e|2f|5c)", raw):
        return None
    path = unquote(raw)
    if "%" in path or any(part in (".", "..") for part in re.split(r"[/\\]", path)):
        return None
    return path


def _covers(row, name, url):
    """Whether a host row is about this address: the host exactly (or under it, where the row says so), and the path
    prefix it names, whole segments."""
    if name != row["host"].lower() and not (row.get("subdomains") is True and name.endswith("." + row["host"].lower())):
        return False
    prefix = row.get("path")
    path = _path_of(url)
    return prefix is None or (path is not None
                              and (path == prefix or path.startswith(prefix.rstrip("/") + "/")))


def host(row):
    return None if row.get("origin") == "local" else answer.host_of(row.get("url"))


def level(row, table, product_vendor):
    """The level of one provenance row. product_vendor: the vendor of the product, a set of them, or None."""
    if row.get("origin") == "local":
        return "local" if row.get("by") else "refused"
    name = host(row)
    if name is None or any(_under(name, d["host"]) for d in table["deny"]) or _SEARCH.search(row["url"]) \
            or _path_of(row["url"]) is None \
            or _carries("/" + row["url"].partition("://")[2].partition("/")[2]):
        return "refused"
    found = [h for h in table["host"] if _covers(h, name, row["url"])]
    if not found:
        return "community"
    # the most exact row is the one about this address; of two the same, the later table's
    best = max(enumerate(found), key=lambda pair: (len(pair[1]["host"]), len(pair[1].get("path", "")),
                                                   pair[1].get("subdomains") is not True, pair[0]))[1]
    if best["level"] != "vendor":
        return best["level"]
    vendors = {product_vendor} if isinstance(product_vendor, str) else set(product_vendor or ())
    return "vendor" if best["vendor"].casefold() in {str(v).casefold() for v in vendors if v} else "established"


def vendors(request_):
    return {p["vendor"] for p in (request_["product"], request_["of"]) if p and p.get("vendor")}


def levels(research, table, vendor):
    return {sid: level(row, table, vendor) for sid, row in sorted(research.provenance.items())}


def _needed_level(request_, effect, reversible, least):
    if effect == "read-only":
        return least["read-only"]
    return least["irreversible" if effect == "destructive" or reversible != "yes" else "changes"]


def _strictest(least, *names):
    return max((_needed_level(None, e, r, least) for e, r in names), key=RANK.get)


def _cited(research, row):
    """{source id: the lines a row cites of it}."""
    found = {}
    for locator in row.get("at", []):
        try:
            found.setdefault(locator.partition(":")[0], []).append(answer.lines_cited(research, locator))
        except ValueError:
            continue        # grounding says so
    return found


def _bears(spans, command, words, budget):
    text = "\n".join(line for lines in spans for line in lines)
    return (command is None or any(answer.command_in(command, lines, budget) for lines in spans)) \
        and all(answer.holds_word(text, word) for word in words)


def _enough(research, cited, found, need, command, words, budget):
    """Whether what a row says is borne out by sources of the level it needs. A weaker source cited beside a strong one
    carries nothing: the command and every detail have to be in the strong ones."""
    if RANK[need] <= RANK["community"]:
        return any(found.get(sid, "refused") != "refused" for sid in cited)
    strong = [span for sid, spans in cited.items() if found.get(sid) in STRONG for span in spans]
    if strong and _bears(strong, command, words, budget):
        return True
    if RANK[need] > RANK["established"]:
        return False
    # two publishers on two hosts, each of which says it alike
    alike = [research.provenance[sid] for sid, spans in cited.items()
             if found.get(sid) == "established" and _bears(spans, command, words, budget)]
    return any(host(a) != host(b) and a.get("publisher", "").casefold() != b.get("publisher", "").casefold()
               for a in alike for b in alike)


def need_of(request_, table_name, row, least, floor=None):
    """The least level a row of an answer has to be borne out at. A command that nothing checks may change something,
    whatever the answer calls it; and no step of an action asks less than the action itself does."""
    action = (request_["action"]["effect"], request_["action"]["reversible"])
    if table_name == "step":
        effect, reversible = floor or (row["effect"], row["reversible"])
        if effect == "read-only" and not row.get("command"):
            return least["read-only"]
        if effect == "read-only":
            return least["changes"]
        return _strictest(least, (effect, reversible), action)
    if table_name == "applies":
        return _strictest(least, action)
    if table_name == "rollback" or (table_name == "verification" and row.get("command")):
        return least["changes"]
    return least["read-only"]


def problems(research, request_, table, least, floors=None):
    """Why the sources of a well formed answer do not carry it. floors: {step n: (effect, reversible)} as the danger
    screen raised them."""
    found = levels(research, table, vendors(request_))
    out, budget = [], [answer.WORK]
    for name, where, row in answer.rows(research.answer):
        if name in ("conflict", "gap") or row.get("basis") == "asserted":
            continue
        cited = _cited(research, row)
        out += [f"{where}: {sid} is a refused source and grounds nothing"
                for sid in sorted(cited) if found.get(sid, "refused") == "refused"]
        # a position is what one source says, and is shown as that: it carries nothing
        if name == "position" or not cited:
            continue
        if row.get("tool") or row.get("hash"):
            spans = [line for sid, spans in cited.items() if found.get(sid) in ("local", "vendor")
                     for lines in spans for line in lines]
            digest = str(row.get("hash", ""))
            if not (row.get("tool") and _HASH.fullmatch(digest) and digest.lower() in "\n".join(spans).lower()):
                out.append(f"{where}: a tool to obtain is the vendor's: named, with the hash the vendor publishes")
            continue
        need = need_of(request_, name, row, least, (floors or {}).get(row.get("n")))
        words = [w for key in answer.PROSE if key in row for w in answer.technical(row[key])]
        if not _enough(research, cited, found, need, row.get("command"), words, budget):
            levels_cited = ", ".join(f"{sid} {found.get(sid, 'refused')}" for sid in sorted(cited))
            out.append(f"{where}: needs a source of level {need} that bears it out; cited: {levels_cited}")
    if budget[0] < 0:
        out.append("matching work over its bound: too many commands, places and long lines to match them all")
    return out
