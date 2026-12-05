"""What in the sources looks like an address, a name, a hash, a path or a technique ID, and where.

The patterns over-report on purpose; the coverage check asks for each to be an entity of the record or ignored with a
reason. Source text is hostile: every pattern starts only where a run starts, so none of them backtracks over a long
line again and again.
"""

import ipaddress
import re
import tomllib

# a name ending in one of these is a file, not a domain
FILE_ENDINGS = ("exe", "dll", "log", "txt", "toml", "json", "ps1", "sh", "py", "doc", "docx", "pdf", "zip")

_REFANG = (("[.]", "."), ("(.)", "."), ("[:]", ":"))

_URL = re.compile(r"(?<![A-Za-z0-9])(?:https?|ftp)://[^\s\"'<>`|]+", re.IGNORECASE)
_LABEL = r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\."
_NAME = rf"(?:{_LABEL}){{1,30}}[A-Za-z]{{2,63}}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_])"
_EMAIL = re.compile(rf"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{{1,64}}@{_NAME}")
_DOMAIN = re.compile(rf"(?<![A-Za-z0-9_.@-]){_NAME}")
# a folder name may hold spaces ("Program Files (x86)") only when none of its words holds a dot
_PART = r"[^\\/:*?\"<>|\s]"
_WORD = r"[^\\/:*?\"<>|\s.]"
_FOLDER = rf"(?:(?:{_WORD}+(?: {_WORD}+){{0,3}}|{_PART}+)\\{{1,4}})"
_WINDOWS = re.compile(rf"(?:(?<![A-Za-z0-9])[A-Za-z]:\\{{1,4}}|(?<![\\A-Za-z0-9:])\\\\[A-Za-z0-9._$-]{{1,255}}\\)"
                      rf"{_FOLDER}*{_PART}+")
_UNIX = re.compile(r"(?<![\w./~:\\-])/(?:[\w.+@-]+/)+[\w.+@-]*")
_IPV4 = re.compile(r"(?<![\w.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![\w]|\.[0-9])")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_HASH = re.compile(r"(?<![A-Za-z0-9])[A-Fa-f0-9]{32,64}(?![A-Za-z0-9])")
_TECHNIQUE = re.compile(r"(?<![A-Za-z0-9_])[Tt][0-9]{4}(?:\.[0-9]{3})?(?![A-Za-z0-9])")
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
# what ends a sentence or a bracket, not a path or a URL
_TRAILING = ".,;:)]}'\""


def refang(text):
    """The text with "defanged" spellings written out."""
    for fanged, plain in _REFANG:
        text = text.replace(fanged, plain)
    text = re.sub("hxxp", "http", text, flags=re.IGNORECASE)
    return re.sub(r"\[at\]", "@", text, flags=re.IGNORECASE)


def _trim(value):
    value = value.rstrip(_TRAILING)
    # a closing bracket belongs to the value when the value opened it
    return value + ")" * max(0, value.count("(") - value.count(")"))


def _address(text, kind):
    try:
        return isinstance(ipaddress.ip_address(text), kind)
    except ValueError:
        return False


def _in_text(text):
    """(kind, value) of everything in one piece of text, repeats and all."""
    text = refang(text)
    for match in _IPV4.finditer(text):
        if _address(match[0], ipaddress.IPv4Address):
            yield "ipv4", match[0]
    for match in _IPV6.finditer(text):
        if any(c in "0123456789abcdefABCDEF" for c in match[0]) and _address(match[0], ipaddress.IPv6Address):
            yield "ipv6", match[0].lower()
    for match in _HASH.finditer(text):
        if len(match[0]) in _HASHES:
            yield _HASHES[len(match[0])], match[0].lower()
    for match in _TECHNIQUE.finditer(text):
        yield "technique", match[0]
    # what is found next is blanked, so that its inside is not taken for a domain
    rest = text
    for kind, pattern in (("url", _URL), ("email", _EMAIL), ("windows-path", _WINDOWS), ("unix-path", _UNIX)):
        for match in pattern.finditer(rest):
            value = _trim(match[0])
            if kind == "windows-path":
                # as written inside quotes of JSON or TOML the backslashes are doubled
                lead = "\\\\" if value.startswith("\\\\") else ""
                value = lead + re.sub(r"\\{2,}", lambda _: "\\", value[len(lead):])
            else:
                value = value if kind == "unix-path" else value.lower()
            if value:
                yield kind, value
        rest = pattern.sub(" ", rest)
    for match in _DOMAIN.finditer(rest):
        value = match[0].lower()
        if value.rpartition(".")[2] not in FILE_ENDINGS:
            yield "domain", value


def _plan_hash(bundle, source_id):
    """The plan hash a hunt outcome carries names HUNT's plan, nothing of the incident."""
    if bundle.sources[source_id]["kind"] != "hunt-outcome":
        return None
    value = tomllib.loads("\n".join(bundle.data(source_id))).get("plan_sha256")
    return value.lower() if isinstance(value, str) else None


def find(bundle):
    """{"kind", "value", "at", "count"} per distinct (kind, value), with its first place; sorted."""
    found = {}
    for source_id in sorted(bundle.sources, key=lambda s: int(s[1:])):
        plan = _plan_hash(bundle, source_id)
        for locator, text in bundle.items(source_id):
            for kind, value in _in_text(text):
                if kind == "sha256" and value == plan and "plan_sha256" in text:
                    continue
                entry = found.setdefault((kind, value), {"kind": kind, "value": value, "at": locator, "count": 0})
                entry["count"] += 1
    return [found[key] for key in sorted(found)]
