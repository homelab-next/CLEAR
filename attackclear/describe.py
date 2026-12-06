"""What CLEAR emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, contract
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
}

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": "library-catalogue/1", "arguments": ["date"], "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "platform", "binding"],
     "example": ["get", "T1003.001", "--section", "summary", "--json"], "unknown": ["get", "T9999", "--json"]},
    {"name": "action", "emits": contract.ANSWER, "arguments": ["name"],
     "example": ["action", "isolate-host", "--json"], "unknown": ["action", "no-such-action", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["tactic", "platform", "status", "action"],
     "example": ["list", "--tactic", "persistence", "--json"]},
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
     "arguments": ["folder", "binding", "min-status", "as-of", "sources", "model", "person-authored", "model-author"],
     "example": ["plan", PLANNED, "--json", "--person-authored"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("approval", "describe", "find", "get", "lint", "list", "next", "plan", "research_request", "research_show")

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
        # no value of an incident folder or a table of hosts is ever an argument of a reading command's answer
        "private_inputs": ["--data", "--sources", "an incident folder"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, incomplete"},
        "limits": dict(LIMITS),
    }
