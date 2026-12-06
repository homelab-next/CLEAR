"""The ordering rules: reading them, and whether a rule applies to a record.

An unknown answer is never turned into a fact: here, and only to decide whether a rule applies, it takes the cautious
branch its question names, and the question is returned so the plan can say that it was unknown. Harm that cannot be
told from the record is always treated as active (docs/decisions.md, R04).
"""

import re
from dataclasses import dataclass
from pathlib import Path

from . import checks, derive
from .model import QUESTIONS, ModuleRejected, PlanConflict

_ANSWER = re.compile(r"answer:([a-z_]+)(=|!=)(yes|no)")
# whatever questions.toml says
OWNER_CAUTIOUS = {"active_harm": "yes"}


@dataclass
class Rules:
    order: list         # each rule with "cautious": {question: answer}, sorted by id
    defaults: list
    always: list
    questions: dict
    roles: dict
    severity: dict = None   # rules/severity.toml, or None where there is none
    comms: dict = None      # rules/comms.toml, or None


def load(data_dir):
    """The rules of a data folder. Any fault, a missing file or no rule at all raises ModuleRejected: a plan is never
    made from a part of them."""
    data_dir = Path(data_dir)
    actions = checks.sound_actions(data_dir, checks.platforms_of(checks.load_attack(data_dir)))
    problems = [f"rules/{name}.toml: missing" for name in checks.RULE_FILES
                if not (data_dir / "rules" / f"{name}.toml").is_file()]
    problems += checks.rules_problems(data_dir, actions)
    files = {}
    if not problems:
        files = {name: checks.load(data_dir / "rules" / f"{name}.toml")[0] for name in checks.RULE_FILES}
        if not files["order"].get("rule"):
            problems = ["rules/order.toml: no rule"]
    if problems:
        raise ModuleRejected(f"the rules are rejected, run clearplan check: {'; '.join(problems[:5])[:800]}")
    questions = files["questions"]["question"]
    cautious = {name: entry["cautious"] for name, entry in questions.items()}
    order = [{**row, "cautious": cautious} for row in sorted(files["order"]["rule"], key=lambda r: r["id"])]
    always = sorted(files["select"].get("always", []), key=lambda r: r["action"])
    # one row of each finding, however the file writes them
    defaults = sorted(({**row, "finding": kind} for row in files["select"].get("default", [])
                       for kind in (row["finding"] if isinstance(row["finding"], list) else [row["finding"]])),
                      key=lambda r: (r["finding"], r["target"], r["action"], r.get("when", [])))
    optional = data_dir / "rules" / "severity.toml"
    severity = checks.load(optional)[0] if optional.is_file() else None
    optional = data_dir / "rules" / "comms.toml"
    comms = checks.load(optional)[0] if optional.is_file() else None
    return Rules(order, defaults, always, questions, files["roles"].get("role", {}), severity, comms)


def holds(rule, record, implied=()):
    """(whether every "when" of the rule holds, the questions it looked at, sorted).

    A condition that cannot be decided raises PlanConflict: a rule is never silently passed over.
    """
    result, consulted = True, set()
    for condition in rule.get("when", []):
        match = _ANSWER.fullmatch(condition)
        name = condition.removeprefix("strategy:")
        if match and match[1] in QUESTIONS:
            question, operator, wanted = match.groups()
            consulted.add(question)
            answer = record.answer(question)
            # a "no" the record itself disputes is not known
            if question == "identity_plane_compromised" and derive.disputed_identity(record, implied):
                answer = "unknown"
            if answer == "unknown":
                answer = OWNER_CAUTIOUS.get(question) or rule.get("cautious", {}).get(question)
                if answer not in ("yes", "no"):
                    raise PlanConflict(f"rule {rule.get('id')}: {question} is unknown and has no cautious value")
            result &= (answer == wanted) == (operator == "=")
        elif condition.startswith("strategy:"):
            result &= record.strategy == name
        else:
            raise PlanConflict(f"rule {rule.get('id')}: the condition {condition!r} cannot be decided")
    return result, sorted(consulted)
