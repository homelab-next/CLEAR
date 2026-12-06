"""The hand-off record `improvement/1`: what an incident taught about a library's content (docs/contract.md, 16).

A person fills the TOML template that code prints, and code checks it. It names the plan it rests on by hash and the
steps and ledger lines it comes from; it says what the plan lacked, what was learned and what is proposed for the
content of CLEAR, HUNT or HARDEN. It never holds an absolute path, and a plan that has changed since is a note.
"""

import re

SCHEMA = "improvement/1"
LIBRARIES = ("clear", "hunt", "harden")
# where in the lifecycle it was learned, for a lessons repository that receives them from every phase
PHASES = ("hunt", "clear", "harden", "assess", "other")
KINDS = ("plan-defect", "order-defect", "procedure-defect", "detection-gap", "control-gap", "comms-gap")
KEYS = ("schema", "id", "author", "library", "kind", "phase", "subject", "plan_sha256", "steps", "ledger", "evidence", "lessons",
        "lacked", "proposal")
PROPOSAL_KEYS = ("library", "change")
CAP = 1_000
LIST_CAP = 100
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")
_HASH = re.compile(r"[0-9a-f]{64}")
# a place on a disk: nothing of one belongs in a record that is handed to another library
_PATH = re.compile(r"(?:^|[\s\"'=(])(?:/[A-Za-z0-9_.~-]|~/|[A-Za-z]:[\\/]|\\\\)")


def _text(value, where, out, required=True):
    if value is None:
        if required:
            out.append(f"missing {where}")
        return
    if not isinstance(value, str) or not value.strip():
        out.append(f"{where} must be text")
    elif len(value) > CAP:
        out.append(f"{where} is {len(value)} characters, the cap is {CAP}")
    elif _PATH.search(value):
        out.append(f"{where} names a path on a disk: say where by a locator or an id")


def _list(value, where, out, kind):
    if value is None:
        return
    if not isinstance(value, list) or len(value) > LIST_CAP or not all(
            (type(x) is int and x >= 1) if kind == "int" else isinstance(x, str) and x.strip() for x in value):
        out.append(f"{where} must be a list of {'line numbers' if kind == 'int' else 'text'}, at most {LIST_CAP}")
        return
    if kind == "text":
        for entry in value:
            _text(entry, where, out)


def problems(data):
    """What is wrong with a record of improvement/1; [] for none."""
    if not isinstance(data, dict):
        return ["an improvement record is a table"]
    out = [f"unknown key {str(name)[:40]!r}" for name in data if name not in KEYS]
    if data.get("schema") != SCHEMA:
        out.append(f"schema must be {SCHEMA}")
    if not isinstance(data.get("id"), str) or not _ID.fullmatch(data["id"]):
        out.append("id must be up to 40 of letters, digits, . - and _")
    _text(data.get("author"), "author", out)
    for name, values in (("library", LIBRARIES), ("kind", KINDS)):
        if data.get(name) not in values:
            out.append(f"{name} must be one of: {', '.join(values)}")
    if "phase" in data and data["phase"] not in PHASES:
        out.append(f"phase must be one of: {', '.join(PHASES)}")
    _text(data.get("subject"), "subject", out)
    _text(data.get("lessons"), "lessons", out)
    _text(data.get("lacked"), "lacked", out, required=False)
    if "plan_sha256" in data and not (isinstance(data["plan_sha256"], str) and _HASH.fullmatch(data["plan_sha256"])):
        out.append("plan_sha256 must be a sha256 in lower-case hex")
    _list(data.get("steps"), "steps", out, "text")
    _list(data.get("evidence"), "evidence", out, "text")
    _list(data.get("ledger"), "ledger", out, "int")
    proposals = data.get("proposal", [])
    if not isinstance(proposals, list) or len(proposals) > LIST_CAP or not all(isinstance(p, dict) for p in proposals):
        out.append("proposal must be a list of tables")
    else:
        for number, row in enumerate(proposals, 1):
            where = f"proposal {number}"
            out += [f"unknown key {str(name)[:40]!r} in {where}" for name in row if name not in PROPOSAL_KEYS]
            if row.get("library") not in LIBRARIES:
                out.append(f"{where}: library must be one of: {', '.join(LIBRARIES)}")
            _text(row.get("change"), f"{where} change", out)
    return out


def notes(data, plan_sha256=None):
    """What is worth saying and is no fault: a plan that has changed since, nothing proposed, nothing cited."""
    out = []
    if plan_sha256 is not None and data.get("plan_sha256") not in (None, plan_sha256):
        out.append("stale: the plan it rests on has changed since; read it against the plan it names")
    if "plan_sha256" not in data:
        out.append("it names no plan: nothing says what it rests on")
    if not data.get("proposal"):
        out.append("it proposes no change of content: it is a lesson only")
    if not (data.get("steps") or data.get("ledger") or data.get("evidence")):
        out.append("it cites no step, ledger line or evidence")
    return out


def template(library="clear", kind="plan-defect"):
    """A record to fill in by hand."""
    return f'''# An improvement: what one incident taught about a library's content. One subject to a file.
# Name places by step id, ledger line number or locator, never by a path on a disk.
schema = "{SCHEMA}"
id = "IMP-0001"
author = "your name"
library = "{library}"            # whose content the subject belongs to: {", ".join(LIBRARIES)}
kind = "{kind}"                  # {", ".join(KINDS)}
# phase = "{library if library in PHASES else "other"}"  # optional: where it was learned: {", ".join(PHASES)}
subject = "a technique, action, rule or section id"
# plan_sha256 = ""               # the plan it rests on
# steps = []                     # the steps it comes from
# ledger = []                    # the ledger lines it comes from, by number
# evidence = []                  # locators in the incident's sources
lessons = "what was learned"
# lacked = "what the plan did not have"

# [[proposal]]                   # a change of content, for each library it concerns
# library = "{library}"
# change = "what to change, in words"
'''
