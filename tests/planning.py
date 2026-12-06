"""Invented actions and rules for the planner's tests. Not the shipped content: that is written later."""

import json
from pathlib import Path

import attackclear

from attackclear import procedure, request
from attackclear.library import Library
from attackclear.model import QUESTIONS, ROLES
from support import IDS, make_data

PLATFORMS = '["Windows", "Linux"]'


def action(title, phase, domain, target, classes, effect="read-only", reversible="yes", approver="incident-lead",
           visible=False):
    lines = [f'author = "writer-model"', f"title = {json.dumps(title)}", f'phase = "{phase}"', f'domain = "{domain}"',
             f'target = "{target}"', f"classes = {json.dumps(classes)}", f'effect = "{effect}"',
             f'reversible = "{reversible}"', f'approver = "{approver}"', f"do = {json.dumps(title + '.')}",
             f"visible = {'true' if visible else 'false'}", f"platforms = {PLATFORMS}"]
    if reversible != "no":
        lines.append('rollback = "Undo it, or nothing to undo."')
    if effect != "read-only":
        lines += ['breaks = "Whoever depends on it."', 'verify = "It is seen to hold."']
    if "attacker-visible" in classes:
        lines.append('visible_how = "The attacker loses it."')
    return "\n".join(lines) + "\n"


def _change(title, phase, domain, target, classes, reversible="yes", effect="changes", approver="system-owner"):
    return action(title, phase, domain, target, classes, effect, reversible, approver, "attacker-visible" in classes)


SEEN = "attacker-visible"
ACTIONS = {
    "open-responder-channel": action("Open the channel", "coordinate", "coordination", "incident",
                                     ["coordinate", "responder-access"]),
    "test-responder-access": action("Test access", "coordinate", "coordination", "incident", ["responder-access"]),
    "confirm-record": action("Confirm the record", "coordinate", "coordination", "incident", ["confirm-record"]),
    "lockout-check": action("Check for lock-out", "coordinate", "coordination", "incident", ["lockout-check"]),
    "decide-sub-technique": action("Decide the sub-technique", "coordinate", "coordination", "incident",
                                   ["coordinate"]),
    "hunt": action("Hunt", "locate", "coordination", "technique", ["locate"]),
    "check-network": action("Check the network", "locate", "network", "device", ["locate"]),
    "capture-volatile": action("Capture memory", "preserve", "endpoint", "device", ["preserve-volatile"]),
    "image-disk": action("Image the disk", "preserve", "endpoint", "device", ["preserve-durable"]),
    "preserve-artefact": action("Keep the artefact", "preserve", "endpoint", "persistence", ["preserve-durable"]),
    "isolate-host": _change("Isolate", "contain", "endpoint", "device", ["contain", SEEN, "temporary"]),
    "disable-account": _change("Disable", "contain", "identity", "user", ["contain", SEEN, "temporary"],
                               approver="identity-admin"),
    "revoke-sessions": _change("Revoke sessions", "contain", "identity", "user", ["contain", "revoke-sessions", SEEN],
                               approver="identity-admin"),
    "block-endpoint": _change("Block", "contain", "network", "endpoint", ["contain", SEEN, "temporary"],
                              approver="network-admin"),
    "reset-credential": _change("Reset", "eradicate", "identity", "user", ["credential-reset", "revoke-sessions", SEEN],
                                "no", approver="identity-admin"),
    "remove-scheduled-task": _change("Remove task", "eradicate", "endpoint", "persistence", ["remove", SEEN],
                                     "partly"),
    "rebuild-host": _change("Rebuild", "eradicate", "endpoint", "device",
                            ["rebuild", "destroys-volatile", "destroys-disk", SEEN], "no", "destructive"),
    "choose-restore-point": action("Choose a restore point", "restore", "data", "device", ["restore-point"]),
    "restore-data": _change("Restore", "restore", "data", "device", ["restore"], "partly"),
    "return-to-service": _change("Return", "restore", "endpoint", "device", ["return"]),
    "rotate-directory-secrets": _change("Rotate directory secrets", "eradicate", "identity", "incident",
                                        ["credential-reset", SEEN], "no", approver="identity-admin"),
    "rotate-directory-secrets-again": _change("Change the directory account secret again", "eradicate", "identity",
                                              "incident", ["second-reset", SEEN], "no", approver="identity-admin"),
    "lift-isolation": _change("Lift isolation", "restore", "endpoint", "device", ["lift"]),
    "verify-credential-dead": action("Verify the credential is dead", "verify", "identity", "user", ["verify"]),
    "verify-clean-host": action("Verify the host is clean", "verify", "endpoint", "device", ["verify"]),
    "verify-rotation": action("Verify the rotation", "verify", "identity", "incident", ["verify"]),
    "preserve-logs": action("Keep the logs", "preserve", "endpoint", "device", ["preserve-logs"]),
    "preserve-service-logs": action("Keep the service logs", "preserve", "data", "incident", ["preserve-logs"]),
    "check-clean-admin-path": action("Check the administrative path", "coordinate", "identity", "incident",
                                     ["clean-path"]),
    "establish-data-left": action("Establish what left", "locate", "data", "incident", ["data-loss"]),
    "rotate-exposed-secrets": _change("Rotate exposed secrets", "eradicate", "data", "incident",
                                      ["credential-reset", SEEN], "no"),
    "hand-over": action("Hand over", "handover", "coordination", "incident", ["handover"]),
    "verify-absent": action("Verify absent", "verify", "endpoint", "persistence", ["verify"]),
    "monitor-entity": action("Monitor", "monitor", "endpoint", "device", ["monitor"]),
    "research-procedure": action("Research it", "locate", "coordination", "procedure", ["research"]),
    "approve-procedure": action("Approve it", "coordinate", "coordination", "procedure", ["procedure-approval"]),
    "establish-product": action("Name the product", "locate", "endpoint", "device", ["establish"]),
    "establish-product-of-account": action("Name the identity system", "locate", "identity", "user", ["establish"]),
    "establish-product-of-incident": action("Name the system", "locate", "identity", "incident", ["establish"]),
    "establish-product-of-resource": action("Name the resource", "locate", "cloud", "resource", ["establish"]),
}

_FIELDS = ("id", "kind", "first", "then", "relate", "where", "when", "ensure", "group", "window", "fallback",
           "warning", "partial_when", "doubtful", "decider", "question", "informed_by", "one_step_when_small", "why", "risk")


def rule(**fields):
    return {"why": "Because.", "risk": "Harm.", **fields}


def toml_rules(rows):
    out = []
    for row in rows:
        out.append("[[rule]]")
        out += [f"{key} = {json.dumps(row[key])}" for key in sorted(row, key=_FIELDS.index)]
        out.append("")
    return "\n".join(out)


def before(rid, first, then, relate, **more):
    return rule(id=rid, kind="before", first=first, then=then, relate=relate, **more)


def gate(rid, first, then, decider="incident-lead", **more):
    return rule(id=rid, kind="gate", first=first, then=then, decider=decider, question=f"{first}?", **more)


RULES = [
    before("R01", "confirm-record", "any", "incident", where=["then:changing"], ensure="confirm-record"),
    before("R02", "responder-access", "contain", "incident", ensure="test-responder-access"),
    before("R03", "preserve-volatile", "destroys-volatile", "same", ensure="capture-volatile"),
    before("R04", "preserve-volatile", "contain", "same", when=["answer:active_harm=no"], ensure="capture-volatile"),
    before("R05", "preserve-durable", "remove", "same", ensure="preserve-artefact"),
    before("R06", "contain", "attacker-visible", "incident"),
    rule(id="R07", kind="together", then="contain", group="containment", window="one change window",
         fallback=["identity", "network", "machines"],
         warning="If this is not done at once the attacker may notice.", partial_when=["answer:active_harm=yes"],
         doubtful=["then:contradicted", "then:weak-identity", "then:irreversible"]),
    before("R08", "contain", "credential-reset", "logged-on", where=["first:compromised"], ensure="isolate-host"),
    gate("R10", "identity-plane", "credential-reset", when=["answer:identity_plane_compromised!=no"],
         informed_by=["T1003"]),
    rule(id="R11", kind="together", then="credential-reset", group="resets", window="one window"),
    gate("R12", "scope-settled", "any", where=["then:eradication"], one_step_when_small=True),
    before("R13", "remove", "return", "on"),
    gate("R14", "restore-point", "restore", "system-owner", when=["answer:backups_clean!=yes"]),
    before("R15", "remove", "verify", "same"),
    before("R16", "return", "monitor", "same"),
    before("R17", "lockout-check", "any", "incident", where=["then:protected"], ensure="lockout-check"),
    gate("R18", "unconfirmed", "any", where=["then:unconfirmed", "then:irreversible"]),
    gate("R19", "identify", "any", where=["then:weak-identity", "then:changing"]),
    before("R20", "preserve-durable", "destroys-disk", "same", ensure="image-disk"),
    before("R21", "locate", "contain", "incident", when=["strategy:scope-first", "answer:active_harm=no"]),
    gate("R22", "contradiction", "any", where=["then:contradicted", "then:changing"], informed_by=["check-network"]),
    before("R23", "rebuild", "return", "same"),
    before("R24", "remove", "credential-reset", "incident", when=["answer:identity_plane_compromised=yes"]),
    before("R25", "rebuild", "credential-reset", "incident", when=["answer:identity_plane_compromised=yes"]),
    before("R26", "credential-reset", "verify", "same"),
    before("R27", "rebuild", "verify", "same"),
    before("R28", "verify", "return", "incident"),
    before("R29", "contain", "lift", "same"),
    before("R32", "preserve-logs", "remove", "on", ensure="preserve-logs"),
    before("R33", "preserve-logs", "destroys-disk", "same", ensure="preserve-logs"),
    before("R34", "clean-path", "credential-reset", "incident", ensure="check-clean-admin-path"),
    before("R35", "verify", "lift", "incident"),
    gate("R36", "notification", "handover", "legal", when=["answer:data_left!=no"],
         informed_by=["establish-data-left"]),
    before("R38", "credential-reset", "second-reset", "same"),
    before("R37", "preserve-logs", "data-loss", "incident", ensure="preserve-service-logs"),
    before("R73", "verify", "return", "logged-on"),
    before("R75", "verify", "lift", "logged-on"),
    gate("R77", "scope-settled", "return", where=["then:compromised"], one_step_when_small=True),
    gate("R78", "scope-settled", "lift", where=["then:compromised"], one_step_when_small=True),
    gate("R79", "identity-plane", "return", where=["then:compromised", ], when=["answer:identity_plane_compromised!=no"],
         informed_by=["T1003"]),
    gate("R80", "identity-plane", "lift", where=["then:compromised"], when=["answer:identity_plane_compromised!=no"],
         informed_by=["T1003"]),
    before("R90", "procedure-approval", "any", "procedure", where=["then:procedural"], ensure="approve-procedure"),
    before("R91", "research", "procedure-approval", "same", ensure="research-procedure"),
]

ORDER = toml_rules(RULES)


def _default(finding, target, act):
    return f'[[default]]\nfinding = "{finding}"\ntarget = "{target}"\naction = "{act}"\n'


SELECT = "".join(f'[[always]]\naction = "{a}"\n' for a in ("open-responder-channel", "test-responder-access", "hand-over")) + "".join(
    f'[[always]]\naction = "{a}"\nwhen = ["answer:data_left=yes"]\n'
    for a in ("rotate-exposed-secrets", "verify-rotation")) + "".join(
    f'[[always]]\naction = "{a}"\nwhen = ["answer:identity_plane_compromised=yes"]\n'
    for a in ("rotate-directory-secrets", "rotate-directory-secrets-again", "verify-rotation")) + "".join(
    _default(*row) for row in (
        ("compromised", "device", "isolate-host"),
        ("compromised", "device", "capture-volatile"),
        ("compromised", "device", "return-to-service"),
        ("compromised", "device", "monitor-entity"),
        ("compromised", "device", "verify-clean-host"),
        ("compromised", "device", "lift-isolation"),
        ("persistence-present", "device", "lift-isolation"),
        ("compromised", "user", "revoke-sessions"),
        ("credential-exposed", "user", "verify-credential-dead"),
        ("compromised", "user", "disable-account"),
        ("credential-exposed", "user", "disable-account"),
        ("credential-exposed", "user", "revoke-sessions"),
        ("credential-exposed", "user", "reset-credential"),
        ("persistence-present", "device", "isolate-host"),
        ("persistence-present", "device", "capture-volatile"),
        ("persistence-present", "device", "return-to-service"),
        ("persistence-present", "device", "monitor-entity"),
        ("persistence-present", "persistence:scheduled-task", "preserve-artefact"),
        ("persistence-present", "persistence:scheduled-task", "remove-scheduled-task"),
        ("persistence-present", "persistence:scheduled-task", "verify-absent"),
        ("malicious", "endpoint", "block-endpoint"),
    ))

ROLES_FILE = "".join(f'[role.{r}]\ntitle = "{r}"\ndecides = "What falls to the {r}."\n' for r in ROLES)
QUESTIONS_FILE = "".join(
    f'[question.{q}]\nask = "{q}?"\ncautious = "{"no" if q == "backups_clean" else "yes"}"\n'
    for q in QUESTIONS)
RESEARCH_FILE = (Path(attackclear.__file__).parent / "data" / "rules" / "research.toml").read_text(encoding="utf-8")
RULE_FILES = {"order": ORDER, "select": SELECT, "roles": ROLES_FILE, "questions": QUESTIONS_FILE,
              "research": RESEARCH_FILE}


def research(plan, made, library):
    """Draw again, in a plan changed by hand, the research and approval of each key its steps need: as R24 would, by
    hand and not by the engine."""
    pair = ("research-procedure", "approve-procedure")
    gone = {s["id"] for s in plan["steps"] if s["action"] in pair}
    plan["steps"] = [s for s in plan["steps"] if s["id"] not in gone]
    plan["edges"] = [e for e in plan["edges"] if e["from"] not in gone and e["to"] not in gone]
    rules_ = request.load_rules(library.data_dir)
    needing = {}
    for step in plan["steps"]:
        if step["action"] in library.actions and procedure.procedural(library.actions[step["action"]]):
            facts = procedure.facts(made, step["target"])
            needing.setdefault(procedure.key(step["action"], facts), []).append((step, facts))
    plan["research"] = []
    for key, found in sorted(needing.items()):
        found.sort(key=lambda row: row[0]["id"])
        waiting, facts = [s for s, _ in found], found[0][1]
        for name, wave in zip(pair, (0, 1)):
            action = library.actions[name]
            plan["steps"].append({
                "id": f"{name}@procedure:{key}", "action": name, "target": f"procedure:{key}", "wave": wave,
                "phase": action.phase, "domain": action.domain,
                "effect": action.effect, "action_effect": action.effect,
                "reversible": action.reversible, "visible": action.visible, "approver": action.approver,
                "gate": "none", "group": None, "after": [], "needs": [], "do": action.do, "how": None, "breaks": "",
                "verify": "", "rollback": action.rollback, "done": None, "restore_before": None,
                "because": sorted({why for s in waiting for why in s["because"]}), "standing": "confirmed"})
        look, approve = (f"{name}@procedure:{key}" for name in pair)
        into = {f"group:{s['group']}" if s.get("group") else s["id"] for s in waiting}
        plan["edges"] += [{"from": first, "to": then, "kind": "rule", "rule": "R24", "why": "Because."}
                          for first, then in [(look, approve), *((approve, node) for node in sorted(into))]]
        asked = request.build(key, library.actions[waiting[0]["action"]],
                              dict(facts, persistence=sorted({f["persistence"] for _, f in found if f["persistence"]})),
                              [], rules_)
        plan["research"].append({"key": key, "steps": [s["id"] for s in waiting], "state": "needed",
                                 "request": asked["id"], "request_sha256": asked["sha256"],
                                 "missing": sorted({m for _, f in found for m in f["missing"]}), "refused": []})
    for step in plan["steps"]:
        step["after"] = sorted({e["from"] for e in plan["edges"] if e["to"] == step["id"]})


def response(uses=(), locate=(), implies=(), triage=()):
    lines = ['author = "writer-model"', 'residue = "What it leaves."', 'blind = "What is not seen."',
             f"locate = {json.dumps(list(locate))}"]
    for use in uses:
        action, target, *when = use
        lines += ["[[uses]]", f'action = "{action}"', f'target = "{target}"', 'platform = "Windows"',
                  'why = "It answers this."', 'basis = "writer"', f"when = {json.dumps(when)}"]
    for finding, about, given in implies:
        lines += ["[[implies]]", f'finding = "{finding}"', f'about = "{about}"', f'given = "{given}"',
                  'why = "It was in memory."']
    for condition, then in triage:
        lines += ["[[triage]]", f'if = "{condition}"', f'then = "{then}"']
    return "\n".join(lines) + "\n"


RESPONSES = {
    "T1003.001": response(uses=[("isolate-host", "device", "standing:observed"),
                                ("rebuild-host", "device", "standing:observed"),
                                ("verify-clean-host", "device", "standing:observed")],
                          locate=["T1003", "T1021.001"],
                          implies=[("credential-exposed", "users-logged-on", "standing:observed")]),
    "T1059.001": response(uses=[("block-endpoint", "endpoint")], locate=["T1021.001"]),
}


def library(tmp, actions=None, responses=None, bindings=None, records=None, **rules):
    """A data folder with these actions, responses and rule files (RULE_FILES, any replaced by name)."""
    files = {**RULE_FILES, **rules}
    return Library(make_data(tmp, ids=[*IDS, "T1098", "T1556", "T1484", "T1558", "T1003.006", "T1558.001",
                                            "T1558.002"], actions=ACTIONS if actions is None else actions,
                             responses=RESPONSES if responses is None else responses,
                             rules={k: v for k, v in files.items() if v is not None},
                             bindings=bindings, records=records))
