"""The research request (design 7.3): what is handed to whoever looks a procedure up, and the only thing that is.

It is assembled from a closed list of fields and from no free text of the record, so that it could be shown to the
whole internet. The product facts are the one open-text input: each must be plain product text and hold nothing the
record or its sources name. Nothing here sends it anywhere.
"""

import hashlib
import json
import re

from . import candidates, checks, grounding
from .model import ENTITY_KINDS, TRUST, ModuleRejected

SCHEMA = "clear-request/1"
PRODUCT_TEXT = re.compile(r"[A-Za-z0-9 ._+()-]{1,60}")
# the action's classes -> what is to be looked up
GOALS = (("credential-reset", "reset"), ("second-reset", "reset"), ("rebuild", "rebuild"), ("restore", "restore"),
         ("return", "return"), ("remove", "remove"))
ACTION_FIELDS = ("id", "title", "do", "classes", "effect", "reversible")
PRODUCT_FIELDS = ("vendor", "name", "version", "edition")
# what of an entity says which thing of this incident it is; the product facts are not among them
IDENTIFYING = ("hostname", "uid", "ip", "name", "domain", "aliases", "path", "parent", "cmd_line", "hashes", "url",
               "location", "account")
_WORDS = re.compile(r"[a-z0-9]+")


def load_rules(data_dir):
    """rules/research.toml of a data folder, or None where there is none; one with a fault raises ModuleRejected."""
    if problems := checks.research_rules_problems(data_dir):
        raise ModuleRejected(f"the research rules are rejected: {'; '.join(problems[:5])[:800]}")
    path = data_dir / "rules" / "research.toml"
    return checks.load(path)[0] if path.is_file() else None


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def recomputed(asked):
    """Whether a request that says its own id and sha256 is what those say: the hash over everything else."""
    if not isinstance(asked, dict) or not {"id", "sha256"} <= set(asked):
        return False
    body = {k: v for k, v in asked.items() if k not in ("id", "sha256")}
    digest = hashlib.sha256(_canonical(body)).hexdigest()
    return asked["sha256"] == digest and asked["id"] == f"rq-{digest[:12]}"


def _coarse(version, versions):
    if not version or versions == "none":
        return None
    return version.split(".")[0] if versions == "major" else version


def _product(found, versions):
    if not found.get("name"):
        return None
    return {**{name: found.get(name) for name in PRODUCT_FIELDS}, "version": _coarse(found.get("version"), versions),
            "role": found.get("role") or "other"}


def _level(action):
    if action.effect == "destructive" or action.reversible != "yes":
        return "irreversible"
    return "read-only" if action.effect == "read-only" else "changes"


def build(key, action, found, techniques, rules, versions="exact"):
    """The request for one key. found: procedure.facts; techniques: {"id", "name"} of ATT&CK; versions: how much of a
    version may be said. Nothing of the key itself is in it."""
    if found["kind"] == "resource":
        own = {"vendor": found["platform"], "name": found["product"]}
    else:
        own = {name: found.get(name) for name in ("vendor", "edition", "version", "role")}
        own["name"] = found["product"]
    of = found["of"]
    # a family's name can be unique to one intrusion, and looking for it can tell its author it was found
    if of and of["role"] == "malware-family" and not of.get("may_leave"):
        of = None
    planted = found.get("persistence")
    platform = next((p for p in action.platforms if p.casefold() == str(found["platform"]).casefold()), "unknown")
    asked = {
        "schema": SCHEMA,
        "goal": next((goal for name, goal in GOALS if name in action.classes), "remove"),
        "action": {name: getattr(action, name) for name in ACTION_FIELDS},
        "subject": {"kind": action.target,
                    "persistence": sorted(planted) if isinstance(planted, (list, set)) else [planted] if planted else [],
                    "techniques": sorted(({"id": t["id"], "name": t["name"]} for t in techniques),
                                         key=lambda t: t["id"])},
        "platform": platform,
        "product": _product(own, versions),
        "of": None if of is None else _product(of, versions),
        "must_answer": [{"id": row["id"], "ask": row["ask"]} for row in rules["must_answer"]],
        "sources_wanted": {"order": list(TRUST[:-1]), "least": rules["least"][_level(action)]},
        "placeholders": list(rules["placeholders"].get(action.target, [])),
        "handling": rules["handling"],
    }
    digest = hashlib.sha256(_canonical(asked)).hexdigest()
    return {**asked, "id": f"rq-{digest[:12]}", "sha256": digest}


def _words(text):
    return _WORDS.findall(candidates.refang(str(text)).casefold())


def _parts(value):
    """A value and what of it says the same on its own: the name a path ends in, without its ending, whose profile or
    share it is in, the two sides of a qualified account or address, a host's own label."""
    out = [value]
    if "\\" in value or "/" in value:
        pieces = [p for p in re.split(r"[\\/]+", value) if p]
        if pieces:
            out += [pieces[-1], pieces[-1].rpartition(".")[0]]
            out += [after for before, after in zip(pieces, pieces[1:]) if before.casefold() in ("users", "home")]
            if value.startswith("\\\\") or (len(pieces) == 2 and "." not in pieces[0]):
                out.append(pieces[0])
    elif "@" in value:
        out += value.split("@", 1)
    return out


def _of_the_incident(record, bundle):
    """{words: the value} of everything that says which incident, which thing of it or whose it is."""
    data = record.data
    found = []
    for kind in ENTITY_KINDS:
        for row in data.get(kind, []):
            for name in IDENTIFYING:
                value = row.get(name)
                for item in value if isinstance(value, list) else [value] if value else []:
                    found += _parts(str(item))
                    if kind == "device" and name == "hostname" and "." in str(item):
                        label, _, rest = str(item).partition(".")
                        found += [label, rest]
    for candidate in candidates.find(bundle) if bundle is not None else ():
        if candidate["kind"] != "technique":
            found += _parts(candidate["value"])
    # the people and the names the record itself is known by
    people = [data.get("id"), data.get("author"), data.get("strategy_by"), *data.get("proposed_by", [])]
    people += [value for key, value in data.get("answers", {}).items() if key.endswith("_by")]
    for value in data.values():
        if isinstance(value, list):
            people += [row.get("by") for row in value if isinstance(row, dict)]
    people += [row["name"] for row in data.get("protected", [])]
    people += [row["value"] for row in data.get("ignored", [])]
    found += [p for p in people if isinstance(p, str) and len(p) >= 3]
    out = {}
    for value in found:
        words = tuple(_words(value))
        if len("".join(words)) >= 2:
            out.setdefault(words, value)
    return out


def _holds(text, words):
    """Whether a text holds these words, written apart or together, never as a part of a longer word."""
    said, joined = _words(text), "".join(words)
    for start in range(len(said)):
        run = ""
        for word in said[start:]:
            run += word
            if run == joined:
                return True
            if not joined.startswith(run):
                break
    return False


def _open_text(asked):
    """(field, text) of every part of a request that comes from the record; the rest is the library's."""
    yield "platform", asked.get("platform")
    for table in ("product", "of"):
        for name in PRODUCT_FIELDS:
            yield f"{table} {name}", (asked.get(table) or {}).get(name)


def leak_problems(asked, record, bundle=None):
    """Why this request must not leave; [] where it may."""
    forbidden = _of_the_incident(record, bundle)
    out, said = [], []
    for field, text in _open_text(asked):
        if text is None or (field == "platform" and text == "unknown"):
            continue
        shown = repr(grounding.cut_secrets(str(text)))[:100]
        if not PRODUCT_TEXT.fullmatch(str(text)):
            out.append(f"request {field}: {shown} is not plain product text")
            continue
        said.append(str(text))
        hit = next((value for words, value in sorted(forbidden.items()) if _holds(text, words)), None)
        if hit is not None:
            out.append(f"request {field}: {shown} holds {repr(grounding.cut_secrets(hit))[:100]}, which is of the "
                       f"incident")
    if not out:
        # a value written across two fields
        together = " ".join(said)
        out += [f"request: its product fields together hold {repr(grounding.cut_secrets(value))[:100]}, which is of "
                f"the incident" for words, value in sorted(forbidden.items())
                if len(words) > 1 and _holds(together, words)]
    return out


def dumps(asked):
    return json.dumps(asked, sort_keys=True, ensure_ascii=False, indent=1) + "\n"


def markdown(asked):
    """The form a person fills in (design 7.11)."""
    def product(found):
        return "none" if found is None else "; ".join(f"{name}: {found[name] or 'unknown'}"
                                                      for name in (*PRODUCT_FIELDS, "role"))

    action, subject = asked["action"], asked["subject"]
    lines = [f"# Research request {asked['id']}", "", f"sha256: {asked['sha256']}", f"goal: {asked['goal']}",
             f"action: {action['title']} ({action['id']}; {action['effect']}; reversible: {action['reversible']})",
             f"what: {action['do']}",
             f"subject: {subject['kind']} {', '.join(subject['persistence'])}".rstrip(),
             f"techniques: {', '.join(t['id'] + ' ' + t['name'] for t in subject['techniques']) or 'none'}",
             f"platform: {asked['platform']}", f"product: {product(asked['product'])}", f"of: {product(asked['of'])}",
             f"sources, strongest first: {', '.join(asked['sources_wanted']['order'])}; at least "
             f"{asked['sources_wanted']['least']}",
             f"write instance values as: {', '.join('{' + p + '}' for p in asked['placeholders']) or 'none'}",
             "", "## Handling", "", asked["handling"], "", "## Answer each, citing a source, or say it is a gap"]
    for number, row in enumerate(asked["must_answer"], 1):
        lines += ["", f"### {number}. {row['id']}", "", row["ask"]]
    return "\n".join(lines) + "\n"


def recheck(key, research):
    """The request that asks for new captures of what a stale procedure cites: its key and, of each web page it cites,
    the address and the hash it had. Both are of public documents; nothing of any incident and no statement of the
    procedure is in it."""
    cited = sorted({at.partition(":")[0] for table in ("applies", "prerequisite", "step", "verification", "rollback",
                                                          "breaks", "blind", "position")
                    for row in ([research.answer["applies"]] if table == "applies" else research.answer.get(table, []))
                    for at in row.get("at", [])})
    hashes = {e["id"]: e["sha256"] for e in research.entries}
    pages = [{"url": research.provenance[sid]["url"], "sha256": hashes[sid]} for sid in cited
             if sid in hashes and research.provenance.get(sid, {}).get("url")]
    asked = {"schema": SCHEMA, "mode": "recheck", "key": key, "sources": pages}
    digest = hashlib.sha256(_canonical(asked)).hexdigest()
    return {**asked, "id": f"rq-{digest[:12]}", "sha256": digest}
