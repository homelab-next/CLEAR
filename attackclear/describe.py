"""What CLEAR emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, context, contract
from .model import (CATEGORIES, DECLARED_STATUS, EFFECTS, GATES, PHASES, RISK, REVERSIBLE, ROLES, SECTIONS,
                    STANDINGS)
from .record import TECHNIQUE_STANDINGS

# weakest first: (word, tier, what it means); the words are model.STATUSES
STATUS = (
    ("skeleton", "none", "MITRE's structure only: nothing is written for it"),
    ("external", "none", "happens outside the defender's own systems: reconnaissance or resource development"),
    ("drafted", "draft", "written; no review of this version by someone other than its author has passed"),
    ("reviewed", "checked", "someone other than its author passed this version; no recorded run has proven it"),
    ("tested", "proven", "a recorded run in a real environment did what it said and left nothing behind"),
)
TITLES = {"summary": "Summary", "mitigations": "MITRE mitigations", "residue": "Residue", "uses": "Actions",
          "implies": "What it implies", "locate": "Where else to look", "harden": "Hardening", "assess": "Assessment",
          "blind": "Blind spots", "sources": "Sources"}

INCIDENT = "attackclear/data/scenarios/phished-workstation"
# a plan that carries an approved procedure, so that the shape of a procedure's steps is held too
PLANNED = "attackclear/data/scenarios/unknown-removal"
CONTEXT_GOOD = "tests/fixtures/context/good"
# an invented hand-off record
IMPROVEMENT = "attackclear/data/improvements/example.toml"

SCHEMAS = {
    "library-catalogue/1": {"private": False, "maps": ["items[].status"],
                            "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    # "private" here is of the schema; each answer says its own
    contract.ANSWER: {"private": False, "hash": None,
                      "maps": ["trust.status", "data.items[].status"]},
    "clear-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]},
                     "maps": ["steps[].evidence", "steps[].responses", "standing.counts"],
                     "legacy_keys": ["steps[].effect", "steps[].procedure.steps[].effect"]},
    "clear-record/1": {"private": True, "form": "toml", "hash": None},
    # the files an incident folder and an executor hold or exchange: none is public, whatever it is called
    "clear-request/1": {"private": True, "form": "json", "hash": {"field": "sha256", "without": ["id", "sha256"]}},
    "clear-answer/1": {"private": True, "form": "toml", "hash": None},
    "clear-lead/1": {"private": False, "form": "toml", "hash": None},
    "clear-sources/1": {"private": True, "form": "json", "hash": None},
    "clear-reference/1": {"private": True, "form": "json", "hash": None},
    "clear-ledger/1": {"private": True, "form": "jsonl", "hash": None},
    "clear-afteraction/1": {"private": True, "form": "json", "hash": None},
    "hunt-outcome/1": {"private": True, "form": "toml", "hash": None},
    context.CONTEXT: {"private": True, "form": "toml", "hash": None},
    context.BRIEF: {"private": True, "hash": {"field": "brief_sha256", "without": ["brief_sha256"]}},
    context.PROPOSAL: {"private": True, "form": "toml", "hash": None},
}

# What each part of a context pack is to CLEAR, what it gives and what is used without it. Nothing is required. A
# pack only adds caution or annotates: it never lowers a status, an ordering rule, a gate or a person-only rule,
# changes an action_effect, or skips the danger screen. "reads": [] is a part nothing reads yet.
CONTEXT_PARTS = (
    {"part": "people", "reads": ["role", "holder", "party", "may_act"],
     "with": "a step shows who holds the approving role (steps[].approver_holder); with an accepted item that names "
             "what a party may do, steps[].by_party; a role nobody holds becomes a question",
     "without": "a step names the role's title only, and no party", "default": "role titles",
     "applies": "proposed: annotates, labelled; may_act only when accepted", "strengthens_only": True},
    {"part": "constraints", "reads": ["kind", "applies_to", "text", "to", "approver_role"],
     "with": "a window or a freeze is shown on the steps it applies to, and a step inside a freeze waits for a "
             "decision; an approval constraint can make a gate stricter",
     "without": "the binding's window, or none, and the library's gates", "default": "windows: none",
     "applies": "proposed: adds caution, labelled; a constraint that would relax anything is refused",
     "strengthens_only": True},
    {"part": "tools", "reads": ["name", "stance", "for", "why"],
     "with": "a step whose binding or procedure names a forbidden tool waits for a decision; an accepted preferred "
             "tool is named on the steps of its action (steps[].tool_hint)",
     "without": "the binding's how", "default": "no tool is preferred or forbidden",
     "applies": "forbidden: proposed, adds caution; preferred: accepted only", "strengthens_only": True},
    {"part": "inventory", "reads": ["name", "criticality", "protected"],
     "with": "a target listed as protected gets the two-person gate; an accepted criticality is recorded on its steps",
     "without": "only what the record says is protected", "default": "protected: only what the record says",
     "applies": "protected: proposed, adds caution; criticality: accepted only", "strengthens_only": True},
    {"part": "plan", "reads": ["title", "about", "maps_to", "steps"],
     "with": "plan --adopt plan lays a supplied response plan over the generated one: its wording, people, tools and "
             "free order are adopted where its mapping is accepted; a rule-held order, a gate and an action_effect "
             "never are; an unmapped step is kept and gated as destructive. A runbook for one action can be "
             "offered to the procedure library as proposed (context promote)",
     "without": "CLEAR's own plan", "default": "CLEAR's own plan",
     "applies": "wording and people: proposed; order and tools: accepted only", "strengthens_only": True},
    {"part": "guidance", "reads": ["title", "authority", "rules"],
     "with": "a rule of a policy shows beside the steps of the action it applies to (steps[].guidance)",
     "without": "library rules only", "default": "library rules only",
     "applies": "proposed: annotates, labelled", "strengthens_only": True},
    {"part": "severity", "reads": [], "with": "not read yet", "without": "the library's severity words",
     "default": "the library's severity words", "applies": "not read", "strengthens_only": True},
    {"part": "obligations", "reads": [], "with": "not read yet", "without": "one decision about notification (R20)",
     "default": "R20", "applies": "not read", "strengthens_only": True},
)
CONTEXT_MODES = tuple(row["part"] for row in CONTEXT_PARTS)
READ_PARTS = tuple(row["part"] for row in CONTEXT_PARTS if row["reads"])

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": "library-catalogue/1", "arguments": ["date"], "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "platform", "binding"],
     "example": ["get", "T1003.001", "--section", "summary", "--json"], "unknown": ["get", "T9999", "--json"]},
    {"name": "action", "emits": contract.ANSWER, "arguments": ["name"],
     "example": ["action", "isolate-host", "--json"], "unknown": ["action", "no-such-action", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["tactic", "platform", "status", "action"],
     "example": ["list", "--tactic", "persistence", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": ["tactic", "platform", "status", "action", "limit"],
     "example": ["gaps", "--json"]},
    {"name": "hash", "emits": contract.ANSWER, "arguments": ["id", "binding", "rules", "action"],
     "example": ["hash", "T1003.001", "--json"], "unknown": ["hash", "T9999", "--json"]},
    # the examples below are run from the repository's folder, over its invented incident
    {"name": "candidates", "emits": contract.ANSWER, "arguments": ["folder"],
     "example": ["candidates", INCIDENT, "--json"]},
    {"name": "record check", "emits": contract.ANSWER, "arguments": ["folder", "person-authored", "model-author"],
     "example": ["record", "check", INCIDENT, "--person-authored", "--json"]},
    {"name": "record show", "emits": contract.ANSWER, "arguments": ["folder", "timeline"],
     "example": ["record", "show", INCIDENT, "--json"]},
    {"name": "improvement check", "emits": contract.ANSWER, "arguments": ["file", "plan"],
     "example": ["improvement", "check", IMPROVEMENT, "--json"]},
    {"name": "plan", "emits": "clear-plan/1",
     "arguments": ["folder", "binding", "min-status", "as-of", "sources", "model", "person-authored", "model-author",
                   "context", "adopt", "hardening"],
     "example": ["plan", PLANNED, "--json", "--person-authored"]},
    {"name": "context new", "emits": contract.ANSWER, "arguments": ["mode"], "example": ["context", "new", "--json"]},
    {"name": "context candidates", "emits": contract.ANSWER, "arguments": ["dir"],
     "example": ["context", "candidates", CONTEXT_GOOD, "--json"]},
    {"name": "context brief", "emits": context.BRIEF, "arguments": ["dir", "mode", "page"],
     "example": ["context", "brief", CONTEXT_GOOD, "--mode", "people", "--json"]},
    {"name": "context check", "emits": contract.ANSWER, "arguments": ["dir", "file"],
     "example": ["context", "check", CONTEXT_GOOD, "tests/fixtures/context/good-proposal.toml", "--json"]},
    {"name": "context show", "emits": contract.ANSWER, "arguments": ["dir"],
     "example": ["context", "show", CONTEXT_GOOD, "--json"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("approval", "context_brief", "context_check", "context_show", "describe", "find", "gaps", "get", "lint",
         "list", "next", "plan", "research_request", "research_show")

LIMITS = {"text": 60_000, "list": 200}


def build():
    return {
        "schema": contract.DESCRIBE, "contract": contract.CONTRACT, "library": contract.TOKEN,
        "version": __version__, "title": "Response plans for MITRE ATT&CK techniques",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{contract.TOKEN}_{command}", "command": command} for command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": "platform",
            "sections": [{"name": name, "title": TITLES[name], "per_platform": name == "uses"} for name in SECTIONS],
            "kinds": ["response", "action"],
            "action_effect": list(EFFECTS),
            "reversible": list(REVERSIBLE),
            "gates": list(GATES),
            "phases": list(PHASES),
            "finding_standing": list(STANDINGS),
            "technique_standing": list(TECHNIQUE_STANDINGS),
            "incident_category": list(CATEGORIES),
            "declared_status": list(DECLARED_STATUS),
            "risk_factors": {name: list(words) for name, words in RISK.items()},
            "roles": list(ROLES),
        },
        "context": {"schema": context.CONTEXT, "parts": [dict(row) for row in CONTEXT_PARTS],
                    "fit": list(context.FITS),
                    "folder": "--context DIR, else FAMILY_PRIVATE_DIR: the top level and clear/ are read, nothing else",
                    "precedence": "a flag, or CLEAR_SOURCES of the server, wins over clear/ of the folder; "
                                  "clear/binding.toml, clear/procedures/, clear/sources.toml and "
                                  "clear/hardening.json stand for --binding, --procedures, --sources and --hardening "
                                  "when the flag is absent",
                    "interpreter": {"brief": ["context", "brief"], "check": ["context", "check"],
                                    "modes": list(CONTEXT_MODES)},
                    "remote_models": "forbidden unless the pack's context.toml says forbid_remote_models = false"},
        # no value of an incident folder or a table of hosts is ever an argument of a reading command's answer
        "private_inputs": ["--data", "--sources", "--hardening", "--context", "FAMILY_PRIVATE_DIR", "an incident folder"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, incomplete"},
        "limits": dict(LIMITS),
    }
