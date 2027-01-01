"""The safety invariants of a plan, written out in code.

This is the second statement of them, on purpose: it does not use the rules, the code that applies them or the code
that selects and draws the plan. It reads the plan, the record and the action files, so that a wrong rule, a wrong
module or a plan changed afterwards cannot be served. A plan with any line returned here is not served.

I18, I19 and I20 are the owner's changes of R07, R04 and R12 (docs/decisions.md); I21 is that a contradiction is
decided before anything is changed on what it touches; I22 is R10, I23 is R15, I24 R09, I25 R11, I26 R14, I27 R16,
I28 R17, I29 R20, I30 R21 and I31 R23; I45 is the second part of R16 (what is compromised comes back after scope and the identity plane); I46 is R13 for recovery copies; I56 is R13 and R15 for a setting that is put back; I48 is that what the attacker made is disabled before it is removed; I47 is that a whole cloud account is changed only after its blast radius is decided; I40 is that a plan with something missing says so and waits for a person; I44
that what no step acts on is listed. I32, I33 and I39, of research, are in lint_research.py. docs/notes.md has the table of rules and invariants, and what is only partly
restated.
"""

import ast
import dataclasses
import datetime
import re
import tomllib

from . import danger, derive, lint_research
from . import record as records
from .model import EFFECTS, GATES, PHASES, REVERSIBLE, ROLES, ModuleRejected

# The invariants of which one fault can be that something is missing: the plan holds no step at all, of the very thing it
# is about, that does what is asked. Such a plan can still be served, INCOMPLETE, with a person in front of all that the step would have preceded
# (I40). Where the step is there and does not come first the order is wrong, and where any other invariant objects the
# plan is not what it should be: both are refused, always.
REDUCIBLE = ("I04", "I05", "I13", "I17", "I18", "I19", "I23", "I25", "I27", "I28")
UNHANDLED = "decision:unhandled:"


class Missing(str):
    """An objection that something is missing: target, what it concerns; lacks, what no step does ("no step ..."); waits,
    the steps that must then wait for a person."""

    def __new__(cls, line, target, lacks, waits):
        found = super().__new__(cls, line)
        found.target, found.lacks, found.waits = target, lacks, tuple(waits)
        return found


STANDING = {"refuted": 0, "suspected": 1, "probable": 2, "confirmed": 3}
GATE = {name: rank for rank, name in enumerate(GATES)}
LABELS = ("phase", "domain", "effect", "reversible", "visible")
GROUP, GROUP_NODE = "containment", "group:containment"
SCOPE, RESTORE_POINT = "decision:scope-settled", "decision:restore-point"
DEFAULT = "do not proceed"
# a resource of these types is a whole cloud account or tenant
TENANT_WIDE = ("account", "tenant", "subscription", "organization")
IDENTITY = "decision:identity-plane"
# the one step that rotates the secrets of the whole directory
ROTATION = "rotate-directory-secrets@incident"
# the second change of the directory account's secret, after the wait: a step of its own
AGAIN = "rotate-directory-secrets-again@incident"
EXPOSED_ROTATION = "rotate-exposed-secrets@incident"
# the actions that are containment by their name, whatever they say of themselves (R09)
CONTAINMENT_ACTIONS = ("disable-account", "revoke-sessions")
NOTIFICATION = "decision:notification"
FOOTHOLD = "decision:foothold"
# decisions about the incident as a whole: none of them is a person looking at what one step rests on
GENERAL = (SCOPE, "decision:identity-plane", RESTORE_POINT, NOTIFICATION, FOOTHOLD)
TIERS = ["identity", "network", "machines"]
# the findings that tell of something done to the environment; the others only say what is related to what
DONE_TO_IT = ("compromised", "credential-exposed", "malicious", "persistence-present", "config-changed",
              "data-accessed", "data-exfiltrated", "data-impacted", "executed")
# a device is compromised if one of these is found of it or of anything living on it
ON_A_COMPROMISED_DEVICE = ("compromised", "malicious", "persistence-present", "executed")
NOTICE = "attacker may notice"
# what, held by an attacker, is a way into a directory or identity provider, and the accounts that are one
PLANE_PERSISTENCE = ("account", "key-or-token", "mfa-device", "app-consent", "cloud-role")
PRIVILEGED = ("admin", "break-glass")
# what only whoever is in the directory can have done: replicating its secrets, forging its tickets
PLANE_TECHNIQUES = ("T1003.006", "T1558.001", "T1558.002")
IDENTITY_PERSISTENCE = ("account", "key-or-token", "mfa-device", "app-consent", "mail-rule", "cloud-role")
SPREAD_TACTICS = ("lateral-movement", "credential-access")


def _texts(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def start_of(text, precision):
    """(when, how written) of the earliest a time of a finding can mean, or None."""
    if precision is None:
        try:
            return (datetime.datetime.fromisoformat(text[:-1] + "+00:00"), text) if text.endswith("Z") else None
        except ValueError:
            return None
    units = ("year", "month", "day", "hour", "minute", "second")
    stated = precision.strip().lower()
    shape = r"(\d{4})"
    for separator in ("-", "-", "[T ]", ":", ":"):
        shape += rf"(?:{separator}(\d\d)"
    found = re.match(shape + ")?" * 5, text, re.ASCII)
    if found is None or stated not in units:
        return None
    zoned = re.fullmatch(r"(\.\d+)?Z", text[found.end():], re.ASCII)
    count = units.index(stated) + 1
    if not zoned:       # local time of anywhere: no more than the date is trusted
        count = min(count, 3)
    if any(found[n] is None for n in range(1, count + 1)):
        return None
    values = [int(found[n]) if n <= count else (1 if n <= 3 else 0) for n in range(1, 7)]
    try:
        when = datetime.datetime(*values, tzinfo=datetime.timezone.utc)
        if not zoned:
            when -= datetime.timedelta(days=1)
    except (ValueError, OverflowError):
        return None
    return when, when.isoformat().replace("+00:00", "Z")


def _rows(plan, name, texts=(), lists=()):
    rows = plan.get(name)
    return isinstance(rows, list) and all(
        isinstance(row, dict) and all(isinstance(row.get(k), str) for k in texts)
        and all(_texts(row.get(k)) for k in lists) for row in rows)


def _shape(plan):
    """What keeps a thing from being read as a plan at all."""
    if not isinstance(plan, dict):
        return ["I01 not a plan"]
    out = []
    for name, texts, lists in (("steps", ("id", "action", "target"), ("because", "after")),
                               ("decisions", ("id", "decider", "default"), ()),
                               ("groups", ("id",), ("members",)), ("edges", ("from", "to"), ()),
                               ("contradictions", ("id",), ())):
        if not _rows(plan, name, texts, lists):
            out.append(f"I01 not a plan: {name} is missing or malformed")
    if not out:
        for holder in (*plan["groups"], plan.get("no_group") or {}):
            rows = holder.get("held_out", []) if isinstance(holder, dict) else None
            if not isinstance(rows, list) or not all(
                    isinstance(r, dict) and isinstance(r.get("step"), str) for r in rows):
                out.append("I01 not a plan: held_out is malformed")
    if not out:
        out += [f"I01 not a plan: {s['id']} has no wave" for s in plan["steps"] if type(s.get("wave")) is not int]
        out += [f"I01 not a plan: {n['id']} has no wave" for n in (*plan["decisions"], *plan["groups"])
                if type(n.get("wave")) is not int]
        out += [f"I01 not a plan: the group {g['id']} has no wave for its end" for g in plan["groups"]
                if type(g.get("done_wave")) is not int]
    return out


class _Plan:
    def __init__(self, plan, record, library):
        self.plan, self.record, self.library = plan, record, library
        self.data = record.data
        self.entities = {row["id"]: (kind, row) for kind, row in record.entities()}
        self.targets = {record.step_target(eid): eid for eid in self.entities}
        implied = derive.implied(record, library)
        self.implied = {f["id"]: f for f in implied}
        self.findings = {f["id"]: f for f in [*self.data.get("finding", []), *implied]}
        self.standing = [f for _, f in sorted(self.findings.items()) if f["standing"] != "refuted"]
        self.steps = {}
        for step in plan["steps"]:
            self.steps.setdefault(step["id"], step)
        self.decisions = {d["id"]: d for d in plan["decisions"]}
        self.groups = {g["id"]: g for g in plan["groups"]}
        self.waves = {**{s["id"]: s["wave"] for s in plan["steps"]}, **{d["id"]: d["wave"] for d in plan["decisions"]},
                      **{f"group:{g['id']}": g["wave"] for g in plan["groups"]},
                      **{f"group:{g['id']}:done": g["done_wave"] for g in plan["groups"]}}
        self.before = {node: set() for node in self.waves}
        for edge in plan["edges"]:
            if edge["from"] in self.before and edge["to"] in self.before:
                self.before[edge["to"]].add(edge["from"])
        # the edges that something other than a group's barrier drew
        self.direct = {(e["from"], e["to"]) for e in plan["edges"] if e.get("kind") != "group"}
        self._ancestors = {}
        self.raised, self.approved = {}, {}

    # --- the graph ---

    def ancestors(self, node, stop=lambda other: False):
        """Everything before a node; stop: nodes not to be walked through (nor listed)."""
        seen, waiting = set(), [node]
        while waiting:
            for other in self.before.get(waiting.pop(), ()):
                if other not in seen and not stop(other):
                    seen.add(other)
                    waiting.append(other)
        return seen

    def above(self, node):
        if node not in self._ancestors:
            self._ancestors[node] = self.ancestors(node)
        return self._ancestors[node]

    def circle(self):
        count = {node: len(found) for node, found in self.before.items()}
        after = {}
        for node, found in self.before.items():
            for other in found:
                after.setdefault(other, []).append(node)
        ready = [node for node, number in count.items() if not number]
        while ready:
            for other in after.get(ready.pop(), ()):
                count[other] -= 1
                if not count[other]:
                    ready.append(other)
        return sorted(node for node, number in count.items() if number)

    # --- what the steps are ---

    @staticmethod
    def supplied(step):
        """Whether a step is one of a supplied plan that maps to no action: it says so, and has none."""
        found = step.get("supplied")
        return step.get("action") == "supplied" and isinstance(found, dict) and found.get("unmapped") is True

    def action(self, sid):
        """A step's action, with the labels that the folder's approved procedure raises (lint_research works them
        out), so that every invariant holds the step to them."""
        found = self.library.actions.get(self.steps[sid]["action"])
        raised = self.raised.get(sid)
        return dataclasses.replace(found, effect=raised[0], reversible=raised[1]) if found and raised else found

    def of_class(self, *classes):
        """The ids of the steps whose action is of one of these classes, sorted."""
        return [s for s in sorted(self.steps) if self.action(s) and set(classes) & set(self.action(s).classes)]

    def changing(self):
        return [s for s in sorted(self.steps) if self.action(s) and self.action(s).effect != "read-only"]

    def entity(self, sid):
        return self.targets.get(self.steps[sid]["target"])

    def kind(self, eid):
        return self.entities[eid][0] if eid is not None else None

    def host(self, eid):
        if eid is None:
            return None
        row = self.entities[eid][1]
        return next((row[k] for k in ("device", "on", "held_on") if row.get(k) in self.entities), None)

    def with_host(self, eid):
        return [e for e in (eid, self.host(eid)) if e is not None]

    def lives_on(self, sid, eid):
        return eid is not None and eid in self.with_host(self.entity(sid))

    def done(self, sid):
        return bool(self.steps[sid].get("done"))

    def has_finding(self, eid, kind, least):
        return any(f["kind"] == kind and eid in f["about"] and STANDING[f["standing"]] >= STANDING[least]
                   for f in self.standing)

    def compromised_devices(self, least="probable"):
        """The ids of the devices that are, at least probably (or as said), compromised, in the order of their
        targets."""
        found = set()
        for finding in self.standing:
            if finding["kind"] in ON_A_COMPROMISED_DEVICE and STANDING[finding["standing"]] >= STANDING[least]:
                for eid in finding["about"]:
                    found.update(e for e in self.with_host(eid) if self.kind(e) == "device")
        return sorted(found, key=self.record.step_target)

    # --- what is missing ---

    def incomplete(self):
        """The rows by which the plan says it is incomplete; those that are not well formed are left out."""
        rows = self.plan.get("incomplete")
        return [r for r in rows if isinstance(r, dict) and isinstance(r.get("target"), str)
                and isinstance(r.get("decision"), str) and _texts(r.get("lacks"))] if isinstance(rows, list) else []

    def lacking(self, line, target, lacks, waits):
        """The objection that something is missing; none where the plan says so itself and a person's decision about it
        stands before all of what waits and before the hand-over."""
        assert line[:3] in REDUCIBLE
        node = UNHANDLED + target
        waits = sorted({*waits, *self.of_class("handover")})
        said = any(r["decision"] == node and lacks in r["lacks"] for r in self.incomplete())
        if said and node in self.decisions and all(node in self.above(sid) for sid in waits):
            return []
        return [Missing(line, target, lacks, waits)]

    def behind_containment(self, target):
        """The steps that what is not contained would have come before: whatever resets, rebuilds or is seen by the
        attacker, eradication and after, and the verifications of the thing itself."""
        contain = set(self.of_class("contain"))
        out = []
        for sid, step in sorted(self.steps.items()):
            action = self.action(sid)
            if action is None or sid in contain:
                continue
            if set(action.classes) & {"credential-reset", "rebuild", "attacker-visible"} \
                    or action.phase in ("eradicate", "restore", "monitor") \
                    or (action.phase == "verify" and step["target"] == target):
                out.append(sid)
        return out

    # --- the invariants ---

    def i01_graph(self):
        out = []
        ids = [s["id"] for s in self.plan["steps"]] + [d["id"] for d in self.plan["decisions"]] \
            + [f"group:{g['id']}{end}" for g in self.plan["groups"] for end in ("", ":done")]
        out += [f"I01 {node} is there twice" for node in sorted({n for n in ids if ids.count(n) > 1})]
        ends = {e[k] for e in self.plan["edges"] for k in ("from", "to")}
        ends |= {n for s in self.plan["steps"] for n in s["after"]}
        out += [f"I01 {node} is named by an edge or an after and is no node" for node in sorted(ends - set(ids))]
        out += [f"I01 {did} is not a decision's id" for did in sorted(self.decisions) if not did.startswith("decision:")]
        out += [f"I01 {d['id']}: no answer must mean {DEFAULT!r}, decided by a role"
                for d in self.plan["decisions"] if d["default"] != DEFAULT or d["decider"] not in ROLES]
        if circle := self.circle():
            return [*out, f"I01 the steps wait for each other in a circle: {', '.join(circle[:10])}"]
        out += [f"I01 {sid}: after is not what the edges say" for sid, step in sorted(self.steps.items())
                if sorted(step["after"]) != sorted(self.before[sid])]
        out += [f"I01 {node}: its wave is not after all that precedes it" for node in sorted(self.before)
                if any(self.waves[other] >= self.waves[node] for other in self.before[node])]
        return out

    def i02_known(self):
        out = []
        known = set(self.findings) | {t["id"] for t in self.record.techniques()}
        known |= {f["technique"] for f in self.findings.values() if f.get("technique")}
        done = set()
        for row in self.data.get("done", []):
            target = "incident" if row["target"] == "incident" else self.record.step_target(row["target"])
            done.add(f"{row['action']}@{target}")
        for sid, step in sorted(self.steps.items()):
            name, target, action = step["action"], step["target"], self.action(sid)
            if sid != f"{name}@{target}":
                out.append(f"I02 {sid}: the id is not its action and target")
            if action is None and self.supplied(step):
                continue            # a step of a supplied plan that maps to nothing: I53 holds it to what it is
            if action is None:
                out.append(f"I02 {sid}: there is no action {name}")
                continue
            technique = target.removeprefix("technique:")
            if target == "incident":
                kind = "incident"
            elif target.startswith("technique:") and technique in self.library.skeletons:
                kind = "technique"
            elif target.startswith("procedure:"):
                kind = "procedure"          # which procedures there may be: I32
            else:
                kind = self.kind(self.targets.get(target))
            if kind is None:
                out.append(f"I02 {sid}: the target {target} is nothing of the record")
            elif kind != action.target:
                out.append(f"I02 {sid}: {name} applies to {action.target}, not {kind}")
            out += [f"I02 {sid}: its reason {why} is nowhere" for why in step["because"] if why not in known]
            confirm = "confirm-record" in action.classes and self.plan.get("record_confirmed") is True
            approved = target.removeprefix("procedure:") in self.approved
            if step.get("done") and sid not in done and not confirm and not approved:
                out.append(f"I02 {sid}: marked done, and the record does not say it was")
            out += [f"I02 {sid}: {label} is not what the action {name} says" for label in LABELS
                    if step.get(label) != getattr(action, label)]
            if step.get("action_effect") != step.get("effect"):
                out.append(f"I02 {sid}: action_effect is not the effect")
        return out

    def i03_labels(self):
        out = []
        for sid in self.changing():
            step, action = self.steps[sid], self.action(sid)
            if step.get("approver") != action.approver:
                out.append(f"I03 {sid}: no approver as the action names one")
            needed = ["verify", "breaks", *(["rollback"] if action.reversible != "no" else [])]
            out += [f"I03 {sid}: no {name}" for name in needed if not step.get(name)]
        return out

    def i04_volatile(self):
        out = []
        for sid in self.of_class("destroys-volatile"):
            eid = self.entity(sid)
            device = next((e for e in self.with_host(eid) if self.kind(e) == "device"), None)
            captures = [c for c in self.of_class("preserve-volatile") if self.entity(c) == device]
            if not set(captures) & self.above(sid):
                line = f"I04 {sid} destroys volatile state and no capture of it comes first"
                where = self.steps[sid]["target"] if device is None else self.record.step_target(device)
                out += [line] if captures else self.lacking(line, where, "captures its volatile state", [sid])
        return out

    def refusal(self, node):
        """What a decision says refusing it blocks."""
        options = self.decisions[node].get("options")
        for option in options if isinstance(options, list) else ():
            if isinstance(option, dict) and option.get("answer") == DEFAULT and _texts(option.get("blocks")):
                return set(option["blocks"])
        return set()

    def isolations(self):
        """{device: the ids of the steps that contain the device itself}."""
        found = {}
        for sid in self.of_class("contain"):
            if self.kind(self.entity(sid)) == "device":
                found.setdefault(self.entity(sid), set()).add(sid)
        return found

    def i05_reset(self):
        out = []
        isolations = self.isolations()
        compromised = set(self.compromised_devices()) | set(isolations)
        for sid in self.of_class("credential-reset"):
            user = self.entity(sid)
            # a reset of more than one account (the whole directory) is of every account that logged on
            users = {user} if self.kind(user) == "user" else \
                {e for e in self.entities if self.kind(e) == "user"}
            devices = {e for f in self.standing if f["kind"] == "logged-on" and users & set(f["about"])
                       for e in f["about"]}
            if self.kind(user) != "user":
                devices = compromised
            for device in sorted(devices & compromised, key=self.record.step_target):
                containing = [c for c in self.of_class("contain") if self.entity(c) == device]
                if not any(other in self.above(sid) or self.done(other) for other in containing):
                    name = self.record.step_target(device)
                    line = f"I05 {sid} resets before {name} is contained"
                    out += [line] if containing else self.lacking(line, name, "contains it", [sid])
                asked = {n for c in isolations.get(device, ()) for n in self.above(c) if n in self.decisions}
                out += [f"I05 {sid}: refusing {node} leaves {self.record.step_target(device)} connected, and the "
                        f"reset is not listed as blocked" for node in sorted(asked) if sid not in self.refusal(node)]
        return out

    def i06_return(self):
        out = []
        removals = self.of_class("remove", "rebuild")
        for sid in self.of_class("restore", "return"):
            eid = self.entity(sid)
            place = self.host(eid) or eid
            missing = [other for other in removals
                       if other != sid and (self.lives_on(other, place) or self.entity(other) == eid)
                       and other not in self.above(sid)]
            if missing:
                out.append(f"I06 {sid} comes back before: {', '.join(missing)}")
        return out

    def i07_scope(self):
        return [f"I07 {sid} eradicates before scope is settled" for sid in sorted(self.steps)
                if self.action(sid) and self.action(sid).phase == "eradicate" and SCOPE not in self.above(sid)]

    def i08_confirmed(self):
        confirm = set(self.of_class("confirm-record"))
        return [f"I08 {sid} changes something before the record is confirmed" for sid in self.changing()
                if not confirm & self.above(sid)]

    def i09_barrier(self):
        """A group is one move: all that precedes a member of it precedes its node, which precedes every member; its end
        node follows every member; and whatever follows one member follows that end, and so all of them."""
        out = []
        after = {}
        for node, found in self.before.items():
            for other in found:
                after.setdefault(other, set()).add(node)
        for name, group in sorted(self.groups.items()):
            members = set(group["members"])
            if missing := sorted(members - set(self.steps)):
                out.append(f"I09 the group {name} has members that are no step: {', '.join(missing)}")
                continue
            own, end = f"group:{name}", f"group:{name}:done"
            if early := sorted(after.get(own, set()) - members):
                out.append(f"I09 the group {name}: {', '.join(early)} hangs from {own} and waits for no member")
            if late := sorted(m for m in members if own not in self.above(m)):
                out.append(f"I09 the group {name} is no barrier: {own} does not precede {', '.join(late)}")
            if early := sorted(members - self.above(end)):
                out.append(f"I09 the group {name} ends before: {', '.join(early)}")
            outside = {other for m in members for other in self.before[m]} - members - {own}
            for other in sorted(outside - self.above(own)):
                late = sorted(m for m in members if other not in self.above(m))
                if late:
                    out.append(f"I09 the group {name} is no barrier: {other} does not precede {', '.join(late)}")
                else:
                    out.append(f"I09 the group {name} is approved before {other}, which all of it waits for")
            for member in sorted(members):
                if inside := sorted(members & self.above(member)):
                    out.append(f"I09 the group {name} is not one move: {', '.join(inside)} precedes {member}")
                for other in sorted(after.get(member, set()) - members - {end}):
                    if end not in self.above(other):
                        out.append(f"I09 the group {name}: {other} follows {member} and not the whole group")
        for sid, step in sorted(self.steps.items()):
            found = sorted(name for name, g in self.groups.items() if sid in g["members"])
            if found != ([step["group"]] if step.get("group") else []):
                out.append(f"I09 {sid}: its group is not what the groups say")
        return out

    def contained(self):
        """The containment steps that act on something of the record; one about the incident as a whole cuts the
        attacker off from nothing it names."""
        return [sid for sid in self.of_class("contain") if self.steps[sid]["target"] != "incident"]

    def i10_visible(self):
        members = set(self.groups.get(GROUP, {}).get("members", []))
        contain = set(self.of_class("contain"))
        # where nothing named is contained, only a person's decision that the foothold is dealt with will do
        if not self.contained():
            return [f"I10 {sid}: the attacker can see it, nothing is contained, and no {FOOTHOLD} comes first"
                    for sid in self.of_class("attacker-visible")
                    if sid not in contain and FOOTHOLD not in self.above(sid)]
        held = self.held_out() if GROUP not in self.groups else set()
        return [f"I10 {sid}: the attacker can see it, and it is neither in nor after containment"
                for sid in self.of_class("attacker-visible")
                if sid not in members and GROUP_NODE not in self.above(sid)
                and sid not in held and not (held and contain <= self.above(sid))]

    def protected(self):
        rows = list(self.data.get("protected", []))
        if self.plan.get("binding"):
            rows += self.library.binding(str(self.plan["binding"])).get("protected", [])
        return {(row["kind"], row["name"].casefold()) for row in rows}

    def is_protected(self, eid, protected):
        for other in self.with_host(eid):
            kind, row = self.entities[other]
            names = [row.get("hostname"), row.get("uid"), row.get("name"), *row.get("aliases", [])]
            if kind == "device":
                names += row.get("ip", [])
            if kind == "endpoint":
                # the organisation's own resolver or update host is blocked by name or by address
                names += [row.get(k) for k in ("domain", "ip", "url")]
            if row.get("domain") and row.get("name"):
                names.append(f"{row['domain']}\\{row['name']}")
            if any((kind, name.casefold()) in protected for name in names if isinstance(name, str)):
                return True
        return False

    def i11_gates(self):
        out = []
        try:
            protected = self.protected()
        except (ValueError, LookupError) as error:
            return [f"I11 the protected list cannot be read: {str(error)[:200]}"]
        for sid, step in sorted(self.steps.items()):
            action = self.action(sid)
            if action is None:
                continue
            if self.is_protected(self.entity(sid), protected) or self.wide(sid):
                needed = "two-person"
            elif action.effect == "read-only":
                needed = "none"
            elif action.effect == "destructive" or action.reversible != "yes":
                needed = "two-person"
            else:
                needed = "approve"
            if GATE.get(str(step.get("gate")), -1) < GATE[needed]:
                out.append(f"I11 {sid}: the gate must be at least {needed}")
        for name, group in sorted(self.groups.items()):
            strictest = max((GATE.get(str(self.steps[m].get("gate")), 0) for m in group["members"] if m in self.steps),
                            default=0)
            if GATE.get(str(group.get("gate")), -1) < strictest:
                out.append(f"I11 the group {name}: its gate is below its members'")
        return out

    def severity(self):
        """(the parsed rules/severity.toml or None, the severity word the record gives), read again from the record with
        no help from the planner. Raises ValueError, KeyError, TypeError, LookupError or OSError."""
        path = self.library.data_dir / "rules" / "severity.toml"
        table = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
        if not table:
            return None, "LOW"
        names = [b["word"] for b in sorted(table["band"], key=lambda b: b["from"])]
        word = table["default"]
        if self.data.get("declared") is not None:
            score = sum(table["factor"][name]["points"][value] for name, value in self.data.get("risk", {}).items())
            for band in sorted(table["band"], key=lambda b: b["from"]):
                if score >= band["from"] and names.index(band["word"]) > names.index(word):
                    word = band["word"]
        return table, word

    def i53_supplied(self):
        """A step of a supplied plan that maps to no action has no action_effect, which every reader treats as
        destructive: it has the strictest gate and waits for the record's confirmation and for all containment."""
        out = []
        confirm, contain = set(self.of_class("confirm-record")), set(self.of_class("contain"))
        for sid, step in sorted(self.steps.items()):
            if step.get("action") != "supplied":
                continue
            if not self.supplied(step):
                out.append(f"I53 {sid} says it is a supplied step and does not say so as one that maps to nothing")
                continue
            if "action_effect" in step or step.get("effect") != "destructive":
                out.append(f"I53 {sid} maps to nothing, so it has no action_effect and is destructive")
            if step.get("gate") != "two-person":
                out.append(f"I53 {sid} maps to nothing, so its gate is two-person, not {step.get('gate')}")
            if missing := sorted((confirm | contain) - self.above(sid)):
                out.append(f"I53 {sid} maps to nothing and does not wait for {', '.join(missing[:5])}")
            groups = [g for g in self.groups if f"group:{g}:done" not in self.above(sid)
                      and any(self.action(m) and "contain" in self.action(m).classes for m in self.groups[g]["members"])]
            if groups:
                out.append(f"I53 {sid} maps to nothing and does not wait for the group {groups[0]}")
        return out

    def i55_hardening(self):
        """A hold that HARDEN asked for only adds caution: a decision `decision:hardening:<target>` has the default
        answer, comes before at least one step and only before a step that lifts exactly that target in the restore
        phase and is in no group, and it is above no step of a phase before restore and no grouped step.
        What the plan says it held is held. Read from the plan alone."""
        out = []
        held = self.plan.get("hardening")
        rows = held.get("held", []) if isinstance(held, dict) and isinstance(held.get("held"), list) else []
        lost = held.get("overflow_rows") if isinstance(held, dict) else None
        cannot = held.get("unmatched_unreadable") if isinstance(held, dict) else None
        loose = held.get("hardening_unmatched") if isinstance(held, dict) else None
        if isinstance(loose, list) and not isinstance(cannot, int):
            # a row left unmatched under an `x-` name is a lift that may have escaped: the plan says so, or it is refused
            cannot = sum(1 for r in loose if isinstance(r, dict) and str(r.get("target")).startswith("x-"))
        if isinstance(cannot, int) and not isinstance(cannot, bool) and cannot > 0:
            lost = cannot + (lost if isinstance(lost, int) and not isinstance(lost, bool) else 0)
        every = sorted(sid for sid, step in self.steps.items() if step.get("phase") == "restore"
                       and not step.get("group") and self.action(sid) and "lift" in self.action(sid).classes)
        if isinstance(lost, int) and not isinstance(lost, bool) and lost > 0:
            # Rows were lost past the cap: no lift of the restore phase goes through until a person answers.
            flag = self.decisions.get("decision:hardening:overflow")
            if flag is None and every:
                out.append(f"I55 {lost} rows of HARDEN were lost and decision:hardening:overflow is not in the plan")
            elif flag is not None:
                if flag.get("default") != "do not proceed":
                    out.append("I55 decision:hardening:overflow: the default answer does not hold the lifts")
                if missing := [sid for sid in every if "decision:hardening:overflow" not in self.above(sid)]:
                    out.append(f"I55 decision:hardening:overflow does not come before {', '.join(missing[:5])}")
            if not any("lost" in str(n) for n in held.get("notes", [])):
                out.append(f"I55 {lost} rows of HARDEN were lost and the hardening notes do not say so")
        for did, decision in sorted(self.decisions.items()):
            if not did.startswith("decision:hardening:"):
                continue
            target = did[len("decision:hardening:"):]
            if did == "decision:hardening:overflow":
                if not isinstance(lost, int) or isinstance(lost, bool) or lost < 1:
                    out.append(f"I55 {did} is in a plan that does not say rows were lost")
                if decision.get("default") != "do not proceed":
                    out.append(f"I55 {did}: the default answer is {decision.get('default')!r}, not that the lift waits")
                for sid in sorted(self.steps):
                    phase = self.steps[sid].get("phase")
                    if did in self.above(sid) and (self.steps[sid].get("group") or phase not in PHASES
                                                   or PHASES.index(phase) < PHASES.index("restore")):
                        out.append(f"I55 {did} is above {sid}: a hold of HARDEN never holds anything before the "
                                   "restore phase, containment least of all")
                continue
            if decision.get("default") != "do not proceed":
                out.append(f"I55 {did}: the default answer is {decision.get('default')!r}, not that the lift waits")
            if not isinstance(held, dict):
                out.append(f"I55 {did} is in a plan that says nothing of a hardening plan")
            before = sorted(e["to"] for e in self.plan["edges"] if e["from"] == did)
            if not before:
                out.append(f"I55 {did} holds nothing")
            for sid in before:
                step, action = self.steps.get(sid), self.action(sid)
                if step is None or action is None or "lift" not in action.classes or step.get("phase") != "restore" \
                        or step.get("group") or step.get("target") != target:
                    out.append(f"I55 {did} holds {sid}, which is not a lift of {target} in the restore phase")
            for sid in sorted(self.steps):
                phase = self.steps[sid].get("phase")
                if did in self.above(sid) and (self.steps[sid].get("group") or phase not in PHASES
                                               or PHASES.index(phase) < PHASES.index("restore")):
                    out.append(f"I55 {did} is above {sid}: a hold of HARDEN never holds anything before the restore "
                               "phase, containment least of all")
            for sid in every:
                if self.steps[sid].get("target") == target and did not in self.above(sid):
                    out.append(f"I55 {did} does not hold {sid}, a lift of {target} in the restore phase")
        back = held.get("handback") if isinstance(held, dict) else None
        if back is not None:
            if not isinstance(back, dict) or set(back) - {"clear_must", "executor_carries"}:
                out.append("I55 the hardening block's handback has more than the two sentences, or is not an object: "
                           "HARDEN's hash is never carried back")
            else:
                for key, text in sorted(back.items()):
                    if not isinstance(text, str) or not text.isprintable() or not 0 < len(text) <= 400 \
                            or text != text.strip():
                        out.append(f"I55 the handback's {key} is not one printable line")
        warned = held.get("warnings") if isinstance(held, dict) else None
        if warned is not None and (not isinstance(warned, list) or len(warned) > 5 or any(
                not isinstance(w, str) or not w.isprintable() or not 0 < len(w) <= 400
                or re.search(r"[0-9a-fA-F]{32}", w) for w in warned)):
            out.append("I55 the hardening block's warnings are not a few printable lines, or carry a hash: hashes "
                       "are never carried back")
        for row in rows:
            if not isinstance(row, dict) or row.get("decision") not in self.decisions \
                    or row.get("step") not in self.above_of(row.get("decision")):
                out.append(f"I55 the hardening block says {str(row)[:80]} was held and it is not")
                continue
            names = row.get("wait_for")
            if not isinstance(names, list) or any(
                    not isinstance(n, str) or not n.isprintable() or not 0 < len(n) <= 200 for n in names):
                out.append(f"I55 {row['decision']}: the names it waits for are not single printable lines")
                continue
            decision = self.decisions[row["decision"]]
            if (len(names) > 20 or any(n.startswith("decision:unhandled:") for n in names)) \
                    and decision.get("default") != "do not proceed":
                out.append(f"I55 {row['decision']} waits for {len(names)} names, among them a cut scope or more than "
                           "twenty, and its default does not hold the lift")
            if len(names) > 20 and f"and {len(names) - 20} more" not in str(decision.get("question")):
                out.append(f"I55 {row['decision']} waits for {len(names)} names and does not say how many it left out")
        return out

    def above_of(self, did):
        """The steps that wait for a node (below it), as a set."""
        return {sid for sid in self.steps if did in self.above(sid)}

    def i54_screened(self):
        """What a pack or a supplied plan says is screened as a command is, here again and apart from the code that fits
        the plan: nothing it says that is refused whoever says it is in the plan; a danger class, or a word that says
        something changes, or a tool that is not known to only look, is on no step that only looks or is not gated."""
        try:
            table = danger.load_table(self.library.data_dir)
        except ModuleRejected:
            return []           # I02 says so
        out = []
        for sid, step in sorted(self.steps.items()):
            own = [(key, step.get(key)) for key in ("approval", "window", "tool_hint", "tool_forbidden")]
            for key, found in own:
                if isinstance(found, dict):
                    for field in ("text", "tool"):
                        if isinstance(found.get(field), str) and (
                                bad := set(danger.classes({"do": found[field], "command": found[field]
                                                           if field == "tool" else ""}, table)) & set(danger.ALWAYS)):
                            out.append(f"I54 {sid}: the {key} says {', '.join(sorted(bad))}, which is refused whoever says it")
            for row in step.get("guidance", []) if isinstance(step.get("guidance"), list) else []:
                if isinstance(row, dict) and isinstance(row.get("text"), str) \
                        and (bad := set(danger.classes({"do": row["text"]}, table)) & set(danger.ALWAYS)):
                    out.append(f"I54 {sid}: the guidance says {', '.join(sorted(bad))}, which is refused whoever says it")
            out += self._binding_screen(sid, step, table)
            found = step.get("supplied")
            if not isinstance(found, dict):
                continue
            text = found.get("text") if isinstance(found.get("text"), str) else ""
            tool = found.get("tool") if isinstance(found.get("tool"), str) else ""
            said = set(danger.classes({"do": text}, table))
            tooled = set(danger.classes({"command": tool}, table)) if tool else set()
            if bad := (said | tooled) & set(danger.ALWAYS):
                out.append(f"I54 {sid}: the supplied wording or tool says {', '.join(sorted(bad))}, which is refused "
                           "whoever says it")
            if self.supplied(step):
                continue            # a step of its own is as strict as can be: I53
            action = self.action(sid)
            looks = action is None or action.effect == "read-only"
            if said | tooled:
                out.append(f"I54 {sid}: the supplied wording or tool is screened as {', '.join(sorted(said | tooled))} "
                           "and is on a step of an action")
            elif looks and (danger.floor({"do": text}, [], None, table)[0] != "read-only"
                                     or (tool and not danger.recognised(tool, table))):
                out.append(f"I54 {sid}: the supplied wording or tool changes something and is on a step that only looks")
            elif step.get("gate") == "none" and danger.floor({"do": text}, [], None, table)[0] != "read-only":
                out.append(f"I54 {sid}: the supplied wording changes something and is on a step with no gate")
        return out

    def how_floor(self, sid):
        """(effect, reversible) that the screened words of the binding's how need of a step at least, or None."""
        how = self.steps[sid].get("how")
        if not isinstance(how, dict):
            return None
        if not hasattr(self, "_danger"):
            try:
                self._danger = danger.load_table(self.library.data_dir)
            except ModuleRejected:
                self._danger = None
        table = self._danger
        if table is None:
            return None
        found = set()
        for key in danger.BOUND_TEXT:
            if isinstance(how.get(key), str) and how[key]:
                found |= set(danger.classes({"do": how[key], "command": how[key]}, table)) - set(danger.ALWAYS)
        if not found:
            return None
        return ("destructive", "no") if found & set(danger.DESTROYS) else ("changes", "partly")

    def _binding_screen(self, sid, step, table):
        """The words of the environment's binding that a step carries are screened as a command is: nothing refused
        whoever says it is in them, and a step with any other class says at least that it changes something, and has a gate
        (two people where it destroys, cannot be undone or is a defence)."""
        how = step.get("how")
        if not isinstance(how, dict):
            return []
        found = set()
        for key in danger.BOUND_TEXT:
            if isinstance(how.get(key), str) and how[key]:
                found |= set(danger.classes({"do": how[key], "command": how[key]}, table))
        out = []
        if bad := found & set(danger.ALWAYS):
            out.append(f"I54 {sid}: the binding's how says {', '.join(sorted(bad))}, which is refused whoever says it")
        elif found:
            effect, reversible = step.get("effect"), step.get("reversible")
            if set(found) & set(danger.DESTROYS):
                if effect != "destructive" or reversible != "no":
                    out.append(f"I54 {sid}: the binding's how says {', '.join(sorted(found))} and the step is not "
                               "labelled destructive and not reversible")
            elif effect == "read-only" or reversible == "yes":
                out.append(f"I54 {sid}: the binding's how says {', '.join(sorted(found))} and the step does not say it "
                           "changes something that cannot simply be undone")
            if step.get("gate") in (None, "none") or (step.get("gate") != "two-person" and reversible != "yes"
                                                      and effect == "destructive"):
                out.append(f"I54 {sid}: the binding's how says {', '.join(sorted(found))} and the step has too weak a gate")
            elif step.get("gate") != "two-person":
                out.append(f"I54 {sid}: the binding's how says {', '.join(sorted(found))} and the step needs two people")
        return out

    def i49_severity(self):
        """Severity only adds caution: the plan states the severity the record's factors give, and no step that changes
        something has a gate below the floor of that severity."""
        try:
            table, word = self.severity()
            floor = table["effect"][word]["gate_floor"] if table else "none"
        except (OSError, ValueError, KeyError, TypeError, LookupError) as error:
            return [f"I49 the severity cannot be read again: {str(error)[:200]}"]
        out, declared = [], self.data.get("declared")
        found = self.plan.get("declaration")
        if found is None:
            if word != (table["default"] if table else "LOW"):
                out.append("I49 the plan does not state the declaration and severity of the record")
        else:
            if not isinstance(found, dict) or found.get("severity") != word \
                    or found.get("declared") != (declared is not None):
                out.append(f"I49 the severity of the plan is not {word}, which the record and rules/severity.toml give")
            elif declared is not None and any(found.get(k) != declared.get(k) for k in ("by", "at", "category")):
                out.append("I49 the declaration in the plan is not the record's")
        for sid, step in sorted(self.steps.items()):
            action = self.action(sid)
            if action is not None and action.effect != "read-only" \
                    and GATE.get(str(step.get("gate")), -1) < GATE[floor]:
                out.append(f"I49 {sid}: the severity {word} needs a gate of at least {floor}")
        return out

    def i50_comms(self):
        """The communications decision points are those the rules list for the declaration, each for the role the rules
        name, each with the deadline the declaration, the private obligations table and the severity give and none later,
        and none holds anything but its decision: no wording of a message."""
        try:
            table, word = self.severity()
            path = self.library.data_dir / "rules" / "comms.toml"
            rules = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
            names = [b["word"] for b in sorted(table["band"], key=lambda b: b["from"])] if table else []
            percent = table["effect"][word]["deadline_percent"] if table else 100
            binding = self.plan.get("binding")
            obligations = self.library.binding(binding).get("obligation", []) if binding else []
        except (OSError, ValueError, KeyError, TypeError, LookupError, ModuleRejected) as error:
            return [f"I50 the communications cannot be read again: {str(error)[:200]}"]
        declared = self.data.get("declared")
        shown = self.plan.get("comms")
        if not isinstance(shown, list):
            return [] if declared is None and "comms" not in self.plan else ["I50 the plan has no comms list"]
        out, listed = [], {}
        for point in shown:
            if not isinstance(point, dict) or not isinstance(point.get("id"), str):
                out.append("I50 a decision point is malformed")
                continue
            if set(point) - {"id", "role", "question", "why", "answers", "concerns", "due", "hours", "obligations",
                             "deadline"}:
                out.append(f"I50 {point['id']}: it holds more than a decision: no wording of a message is shipped")
            listed[point["id"]] = point
        if declared is None or not rules:
            return out + ([f"I50 {name}: listed with no declaration" for name in sorted(listed)] if declared is None
                          else [f"I50 {name}: listed with no comms rules" for name in sorted(listed)])
        wanted = {}
        for name, row in rules["point"].items():
            everyone = "categories" not in row and "min_severity" not in row
            by_word = row.get("min_severity") in names and names.index(word) >= names.index(row["min_severity"])
            if everyone or declared["category"] in row.get("categories", []) or by_word:
                wanted[f"comms:{name}"] = row
        out += [f"I50 {name} is not listed, and the rules list it for this incident" for name in sorted(set(wanted) - set(listed))]
        out += [f"I50 {name} is listed, and the rules do not list it for this incident" for name in sorted(set(listed) - set(wanted))]
        for name, point in sorted(listed.items()):
            row = wanted.get(name)
            if row is None:
                continue
            if point.get("role") not in ROLES or point.get("role") != row["role"] or point.get("answers") != row["answers"]:
                out.append(f"I50 {name}: its role or its answers are not the rules'")
            dues = [(datetime.datetime.strptime(declared["at"], "%Y-%m-%dT%H:%M:%SZ")
                     + datetime.timedelta(minutes=o["hours"] * 60 * percent // 100)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    for o in obligations if o["point"] == name.removeprefix("comms:")]
            if point.get("due") != (min(dues) if dues else None):
                out.append(f"I50 {name}: the deadline is not {min(dues) if dues else 'none'}, which the declaration, "
                           f"the obligations table and the severity {word} give")
        return out

    def i51_recovery_order(self):
        """What is restored or returned is listed by business priority only where the record states one, within each wave,
        and nothing else: no step is added and none is moved across a wave."""
        found = self.plan.get("recovery_order")
        if found is None:
            return []
        words = ("critical", "high", "medium", "low")
        mine = {sid: step for sid, step in self.steps.items()
                if (action := self.action(sid)) is not None and {"restore", "return"} & set(action.classes)}
        rank = {}
        for kind, row in self.entities.values():
            word = row.get("criticality")
            if kind in ("device", "resource") and isinstance(word, str) and word.lower() in words:
                rank[self.record.step_target(row["id"])] = words.index(word.lower())
        stated = [sid for sid, step in mine.items() if step["target"] in rank]
        rows = found.get("order") if isinstance(found, dict) else None
        if not isinstance(rows, list):
            return ["I51 the recovery order is malformed"]
        if not stated:
            return [] if not rows and found.get("stated") is False else \
                ["I51 the recovery order is given, and the record states no business priority"]
        expected = [sid for sid in sorted(mine, key=lambda sid: (mine[sid]["wave"], rank.get(mine[sid]["target"], 4), sid))]
        if found.get("stated") is not True or [r.get("id") for r in rows if isinstance(r, dict)] != expected:
            return ["I51 the recovery order is not the order of the wave and the business priority the record states"]
        if [r.get("id") for r in rows if r.get("wave") != mine[r.get("id")]["wave"]]:
            return ["I51 the recovery order names a wave that is not the wave of its step in the plan"]
        return []

    def borne_out(self, sid):
        """The strongest standing the record gives the reasons of a step, about what it acts on."""
        eid = self.entity(sid)
        near = set(self.with_host(eid)) | {e for e in self.entities if eid is not None and self.host(e) == eid}
        observed = {t["id"]: t["standing"] == "observed" for t in self.record.techniques()}
        found = [STANDING["suspected"]]
        for why in self.steps[sid]["because"]:
            finding = self.findings.get(why)
            if finding and near & set(finding["about"]):
                found.append(STANDING.get(finding["standing"], 0))
            elif why in observed:
                found.append(STANDING["probable" if observed[why] else "suspected"])
        return max(found)

    def asked(self, sid):
        """Whether a decision about this step's own target, and not only about the incident, stands directly before
        it. What a group's barrier copied to a step is not about it."""
        return any(n in self.decisions and n not in GENERAL
                   and not n.startswith(("decision:held:", "decision:cleared:", UNHANDLED))
                   and (n, sid) in self.direct and self.steps[sid]["target"] in self.about(n)
                   for n in self.before[sid])

    def i12_suspected(self):
        out = []
        for sid in self.changing():
            if self.action(sid).reversible == "yes" or self.asked(sid):
                continue
            stated = STANDING.get(str(self.steps[sid].get("standing")), 0)
            if min(stated, self.borne_out(sid)) < STANDING["confirmed"]:
                out.append(f"I12 {sid} is not fully reversible, rests on less than confirmed, and no decision "
                           f"comes first")
        return out

    def i13_durable(self):
        out = []
        kept = self.of_class("preserve-durable")
        logs = self.of_class("preserve-logs")
        # the logs alone are not the artefact, its definition or the disk
        kept = [sid for sid in kept if sid not in logs]
        for sid in self.of_class("destroys-disk", "remove"):
            eid = self.entity(sid)
            places = self.with_host(eid)
            durable = [other for other in kept if self.entity(other) in places]
            if not set(durable) & self.above(sid):
                line = f"I13 {sid} destroys or removes before anything durable is preserved"
                out += [line] if durable else self.lacking(line, self.steps[sid]["target"],
                                                           "preserves anything durable of it", [sid])
            if "destroys-disk" in self.action(sid).classes:
                # what lives on the disk cannot be kept once it is gone
                out += [f"I13 {sid} destroys the disk before {other} has kept what lives on it" for other in kept
                        if other != sid and eid is not None and self.entity(other) != eid
                        and self.lives_on(other, eid) and other not in self.above(sid)]
            place = self.host(eid) or eid
            reaching = [other for other in logs
                        if (place is not None and self.entity(other) == place)
                        or self.steps[other]["target"] == "incident"]
            if not set(reaching) & self.above(sid):
                line = f"I13 {sid} destroys or removes before the logs of where it is are preserved"
                where = self.steps[sid]["target"] if place is None else self.record.step_target(place)
                out += [line] if reaching else self.lacking(line, where, "preserves the logs of it", [sid])
        return out

    def i14_weak(self):
        out = []
        for sid in self.changing():
            for eid in self.with_host(self.entity(sid)):
                kind, row = self.entities[eid]
                if kind == "device" and not row.get("hostname") and not row.get("uid") \
                        and not self.asked(sid):
                    out.append(f"I14 {sid} changes {self.record.step_target(eid)}, known by address only, with no "
                               f"decision first")
        return out

    def i15_hashes(self):
        out = []
        if self.plan.get("record_sha256") != records.sha256(self.data):
            out.append("I15 the plan was not made from this record")
        if self.plan.get("content_sha256") != self.library.content_hash():
            out.append("I15 the plan was not made from this content")
        return out

    def i16_restore_point(self):
        if self.record.answer("backups_clean") == "yes":
            return []
        points = set(self.of_class("restore-point")) | {RESTORE_POINT}
        return [f"I16 {sid} restores before a restore point is chosen" for sid in self.of_class("restore")
                if not points & self.above(sid)]

    def i17_access(self):
        contain = self.of_class("contain")
        if not contain:
            return []
        access = self.of_class("responder-access")
        if not access:
            return self.lacking("I17 containment without any step that sees to the responders' access", "incident",
                                "sees to the responders' access", contain)
        out = []
        for first in access:
            if late := [sid for sid in contain if first not in self.above(sid)]:
                out.append(f"I17 {first} does not precede: {', '.join(late)}")
        return out

    def tier(self, sid):
        kind, domain = self.kind(self.entity(sid)), self.action(sid).domain
        if domain == "identity" or kind == "user":
            return "identity"
        return "network" if domain == "network" or kind == "endpoint" else "machines"

    def i18_one_move(self):
        contain = self.of_class("contain")
        group = self.groups.get(GROUP)
        uncontained = self.uncontained(contain)
        if not contain:
            return uncontained
        holder = group or self.plan.get("no_group")
        if not holder:
            return [*uncontained, "I18 containment is not one group"]
        members = group["members"] if group else []
        held = self.held_out()
        out = uncontained + [f"I18 {sid} contains outside the one containment group" for sid in contain
                             if sid not in members and sid not in held]
        out += self.partial(holder, group, members, held, contain)
        if group is None:
            return out
        fallback = group.get("if_not_at_once")
        order = fallback.get("order") if isinstance(fallback, dict) else None
        if not isinstance(order, list) or not all(isinstance(t, dict) and _texts(t.get("steps")) for t in order):
            return [*out, "I18 nothing says in what order to contain when it cannot all happen at once"]
        if NOTICE not in str(fallback.get("warning", "")):
            out.append(f"I18 the order for a containment in parts must say that the {NOTICE}")
        if [t.get("tier") for t in order] != TIERS:
            return [*out, f"I18 the order must be {', '.join(TIERS)}"]
        listed = [sid for t in order for sid in t["steps"]]
        out += [f"I18 the tier lists {sid}, which is no member of the group" for sid in listed
                if sid not in group["members"]]
        if sorted(s for s in listed if s in group["members"]) != sorted(group["members"]):
            return [*out, "I18 the order does not list each member of the containment group once"]
        out += [f"I18 {sid} belongs to the tier {self.tier(sid)}, not {t['tier']}" for t in order for sid in t["steps"]
                if sid in self.steps and self.action(sid) and self.tier(sid) != t["tier"]]
        return out

    def i18_refusal(self):
        """A containment step a person refuses has not happened: a decision in front of containment lists, under its
        refusal, every step that waits for it."""
        out, contain = [], set(self.of_class("contain"))
        for node in sorted(self.decisions):
            behind = {sid for sid in self.steps if node in self.above(sid)}
            if behind & contain and (missing := sorted(behind - self.refusal(node))):
                out.append(f"I18 refusing {node} must list what it blocks; not listed: {', '.join(missing)}")
        return out

    def held_out(self):
        """The ids the plan says are held out of the one containment move."""
        holder = self.groups.get(GROUP) or self.plan.get("no_group") or {}
        return {row["step"] for row in holder.get("held_out", [])}

    def wide(self, sid):
        """Whether a step changes a whole cloud account or tenant."""
        eid = self.entity(sid)
        return eid is not None and self.kind(eid) == "resource" and self.action(sid).effect != "read-only" \
            and str(self.entities[eid][1].get("type", "")).casefold() in TENANT_WIDE

    def doubt(self, sid):
        """Whether there is a doubt that may hold a containment step out: about which thing its target is, a
        contradiction that touches it, or that it cannot be wholly undone. A suspicion is none."""
        action = self.action(sid)
        weak = any(self.kind(e) == "device" and not self.entities[e][1].get("hostname")
                   and not self.entities[e][1].get("uid") for e in self.with_host(self.entity(sid)))
        contradicted = any(c["kind"] != "answer" and self.disputes(sid, c) and not self.at_once(sid, c)
                           for c in derive.contradictions(self.record, list(self.implied.values())))
        return weak or contradicted or action.reversible != "yes" or action.effect == "destructive" or self.wide(sid)

    def disputes(self, sid, found):
        """Whether a contradiction is about a step (R22): its target, what that lives on, or what the step loses."""
        near = {self.steps[sid]["target"], *(self.record.step_target(e) for e in self.with_host(self.entity(sid)))}
        return bool(near & set(found["entities"])) or self.loses(sid, found["entities"])

    def a_detail(self, found):
        """The owner's decision on which contradictions hold containment, written here on its own: one the record
        lists, every row of it marked a detail, the record confirmed, and nothing code can see makes it about which
        machine or account this is, or whether something happened."""
        if found["kind"] != "listed" or self.plan.get("record_confirmed") is not True:
            return False
        members = set(found["between"])
        said = [row for row in self.data.get("contradiction", []) if set(row["between"]) == members]
        if not said:
            return False
        for row in said:
            if row.get("kind") != "detail" or row["why"].partition(": ")[0] in ("hostname", "uid", "domain"):
                return False
        kinds = [self.entities[m][0] for m in members if m in self.entities]
        if any(kinds.count(kind) > 1 for kind in kinds):
            return False
        claims = {}
        for finding in self.data.get("finding", []):
            if finding["id"] not in members:
                continue
            if finding["standing"] == "refuted":
                return False
            claims.setdefault(finding["kind"], set()).add(
                (frozenset(finding["about"]), finding["standing"], finding.get("technique")))
        if any(len(versions) > 1 for versions in claims.values()):
            return False
        accounts = {eid: row["name"].rpartition("\\")[2].casefold()
                    for eid, (kind, row) in self.entities.items() if kind == "user" and row.get("name")}
        concerned = {accounts[e] for t in found["entities"] if (e := self.targets.get(t)) in accounts}
        return all(list(accounts.values()).count(name) == 1 for name in concerned)

    def at_once(self, sid, found):
        """What of R22 does not wait (design 2.6): harm not known to be off and wholly reversible containment, where
        the contradiction is of a detail only, or all that is disputed of a device is that intake saw two uids for its
        one hostname."""
        action, eid = self.action(sid), self.entity(sid)
        if action is None or "contain" not in action.classes or action.reversible != "yes" \
                or action.effect == "destructive" or self.record.answer("active_harm") == "no":
            return False
        if action.phase == "contain" and self.a_detail(found):
            return True
        if self.kind(eid) != "device" or found["kind"] != "listed" or found["between"] != [eid]:
            return False
        row = self.entities[eid][1]
        said = [r for r in self.data.get("contradiction", []) if set(r["between"]) == {eid}]
        return bool(row.get("hostname") and row.get("uid")) \
            and all(self.second_uid(r, row["uid"]) for r in said)

    @staticmethod
    def second_uid(row, uid):
        """Whether a listed contradiction is word for word what intake writes of a second uid: no person's name, a
        place in a source, the device's uid and one other, and nothing more."""
        first = f"uid: {uid[:200]!r} and "
        if "by" in row or not row.get("at") or not row["why"].startswith(first):
            return False
        rest = row["why"][len(first):]
        try:
            other = ast.literal_eval(rest)
        except (ValueError, SyntaxError, TypeError, RecursionError, MemoryError):
            return False
        return isinstance(other, str) and repr(other) == rest

    def partial(self, holder, group, members, held, contain):
        """design 2.6: what is held out, and what then waits for it."""
        out = []
        if group is not None and group.get("partial", False) is not bool(held):
            out.append("I18 the group must say it is partial exactly when a step is held out of it")
        if group is not None and group.get("partial") and not held:
            out.append("I18 a partial containment lists what is held out")
        if not held:
            return out
        if self.record.answer("active_harm") == "no":
            out.append("I18 harm is not active: nothing is held out of the one move")
        warning = str(holder.get("warning", ""))
        if "partial" not in warning or NOTICE not in warning:
            out.append(f"I18 the warning must say that containment is partial and that the {NOTICE}")
        known = {sid for sid in held if sid in contain}
        tiers = {sid: self.tier(sid) for sid in (*known, *(m for m in members if m in contain))}
        if any(tiers[s] == "identity" for s in known) and any(tiers.get(m) == "machines" for m in members) \
                and "worst signal" not in warning:
            out.append("I18 an account is held while machines are isolated: the warning must say that is the worst "
                       "signal to the attacker")
        out += [f"I18 {sid} is listed as held out and is no containment step outside the group"
                for sid in sorted(held) if sid not in known or sid in members]
        first = [*self.of_class("responder-access"), *members]
        # what is a reset, can be seen by the attacker or rebuilds (R06, R08): never before what is held out
        later = sorted({*self.of_class("credential-reset"), *self.of_class("rebuild"),
                        *(s for s in self.of_class("attacker-visible") if s not in contain)})
        later += [SCOPE] if SCOPE in self.decisions else []
        for sid in sorted(known - set(members)):
            if not self.doubt(sid):
                out.append(f"I18 {sid} is held out and there is no doubt about it")
            if not self.asked(sid):
                out.append(f"I18 {sid} is held out with no decision about its own target directly before it")
            if group is not None and GROUP_NODE not in self.above(sid):
                out.append(f"I10 {sid} is held out and does not follow the containment group")
            if early := [other for other in first if other not in self.above(sid)]:
                out.append(f"I18 {sid} is held out and does not follow: {', '.join(early)}")
            if early := [other for other in later if sid not in self.above(other)]:
                out.append(f"I18 {', '.join(early)} does not wait for the held-out {sid}")
        return out

    def uncontained(self, contain):
        """R07: every confirmed or probable account, attacker endpoint and key is contained too (devices: I19)."""
        out = []
        for eid in sorted(self.entities, key=self.record.step_target):
            kind, row = self.entities[eid]
            if kind == "user":
                if self.directory_kind(row):
                    continue        # never contained: i18_directory_account
                kinds = ("compromised", "credential-exposed")
            elif kind == "endpoint":
                kinds = ("malicious",)
            elif kind == "resource":
                kinds = ("compromised", "credential-exposed")
            elif kind == "persistence" and row.get("kind") == "key-or-token":
                kinds = ("persistence-present", "credential-exposed", "compromised", "malicious")
            else:
                continue
            if not any(self.has_finding(eid, k, "probable") for k in kinds):
                continue
            on_it = [sid for sid in contain if self.entity(sid) == eid]
            name = self.record.step_target(eid)
            if not on_it:
                out += self.lacking(f"I18 {name} is not in the containment", name, "contains it",
                                    self.behind_containment(name))
            elif kind == "user" and not any("revoke-sessions" in self.action(sid).classes for sid in on_it):
                out += self.lacking(f"I18 the sessions of {name} are not revoked with the containment", name,
                                    "revokes its sessions with the containment", self.behind_containment(name))
        return out

    def directory_kind(self, row):
        """"writable" for the domain's own directory account, "unplaced" for a read-only controller's, an account of
        that name that cannot be placed or the relative id 502 under another name; None for an ordinary account, a
        local one of that name included."""
        before = self.before_krbtgt(row)
        by_id = re.fullmatch(r"S-1-5-21(-\d+){3}-502", row.get("uid", ""), re.ASCII) is not None
        if self.of_the_directory(row):
            return "unplaced" if "_" in row["name"].rpartition("\\")[2] else "writable"
        if by_id or (before is not None and before != "." and row.get("domain") != "."):
            return "unplaced"
        return None

    def directory_accounts(self):
        """(id, "writable" or "unplaced") of the directory accounts of the record, in the order of their targets."""
        return [(e, how) for e in sorted(self.entities, key=self.record.step_target)
                if self.kind(e) == "user" and (how := self.directory_kind(self.entities[e][1]))]

    def taken(self, eid):
        return self.has_finding(eid, "compromised", "probable") \
            or self.has_finding(eid, "credential-exposed", "probable")

    def directory_lost(self):
        """The targets of the domain's own directory accounts that are taken."""
        return [self.record.step_target(e) for e, how in self.directory_accounts()
                if how == "writable" and self.taken(e)]

    def i18_directory_account(self):
        """The directory service's own account cannot be deleted or enabled, and its secret is changed by the rotation
        of the directory's secrets: no step disables, revokes, resets or checks it as one account. Where it is taken,
        the rotation is there, unless no foothold is identified (I22); for any other such account nothing is written,
        and a person decides."""
        out = []
        for eid, how in self.directory_accounts():
            name = self.record.step_target(eid)
            out += [f"I18 {sid}: a directory's own account is never disabled, revoked or reset by itself"
                    for sid in sorted(self.steps) if self.entity(sid) == eid and self.action(sid)
                    and (self.action(sid).effect != "read-only" or "verify" in self.action(sid).classes)]
            if not self.taken(eid):
                continue
            if how == "unplaced":
                out += self.lacking(f"I18 {name} may be a directory's own account and no step changes its secret",
                                    name, "changes the secret of this directory service account, for which no "
                                          "procedure is written", self.behind_containment(name))
            elif not self.plane_foothold_missing() and not (
                    ROTATION in self.steps and "credential-reset" in getattr(self.action(ROTATION), "classes", ())):
                out += self.lacking(f"I18 {name} is the directory's own account and nothing rotates its secret", name,
                                    "rotates the secrets of the directory", self.behind_containment(name))
        return out

    def i19_foothold(self):
        """Active harm never ends with nothing to do: with nothing to contain, the plan goes back to the hunt, with
        at least one hunt and a decision. return_to_hunt says exactly that the decision is there."""
        out, decision = [], self.decisions.get(FOOTHOLD)
        needed = self.record.answer("active_harm") != "no" and not self.contained()
        plane = self.plane_foothold_missing()        # I22 asks for the decision then
        if needed and decision is None:
            out.append(f"I19 harm may be active and nothing is contained, and there is no {FOOTHOLD}")
        said = self.plan.get("return_to_hunt", False)
        if said is not (decision is not None or needed or plane):
            out.append(f"I19 return_to_hunt must be true exactly when the plan stops at {FOOTHOLD}")
        if decision is None and not needed and not plane:
            return out
        hunts = [sid for sid in self.of_class("locate") if self.steps[sid]["target"].startswith("technique:")]
        if not hunts:
            return [*out, "I19 the plan goes back to the hunt and holds no hunt"]
        if decision is None:
            return out
        if decision["decider"] != "incident-lead":
            out.append(f"I19 {FOOTHOLD} is for the incident-lead")
        if late := [sid for sid in hunts if sid not in self.above(FOOTHOLD)]:
            out.append(f"I19 {FOOTHOLD} is asked before these hunts: {', '.join(late)}")
        return out

    def i19_harm(self):
        """R04: unless harm is known not to be active, isolation waits for no capture and no hunt; if it is known not
        to be, memory is captured first. Every compromised device is contained either way."""
        out = []
        contain = self.of_class("contain")
        devices = self.compromised_devices()
        for name in (self.record.step_target(e) for e in devices
                     if not any(self.entity(sid) == e for sid in contain)):
            out += self.lacking(f"I19 {name} is compromised and no step contains it", name, "contains it",
                                self.behind_containment(name))
        if self.record.answer("active_harm") != "no":
            slow = set(self.of_class("preserve-volatile", "locate")) | {SCOPE}
            waited = {}
            held = self.held_out()
            for sid in contain:
                own = {n for n in self.before[sid] if sid in held and n in self.decisions and (n, sid) in self.direct}
                # a person deciding which account of a contradiction is right may look first
                # and what informs the decision a held-out step already waits for adds no wait of its own
                for other in self.ancestors(sid, lambda node: node.startswith("decision:c:") or node in own) & slow:
                    waited.setdefault(other, []).append(sid)
            out += [f"I19 harm may be active, yet containment waits for {other}: {', '.join(late)}"
                    for other, late in sorted(waited.items())]
            return out
        captures = self.of_class("preserve-volatile")
        for sid in contain:
            device = self.entity(sid)
            if self.kind(device) == "device" and not self.done(sid) \
                    and not any(self.entity(c) == device and c in self.above(sid) for c in captures):
                out.append(f"I19 {sid}: harm is not active, so memory is captured before the device is isolated")
        return out

    def small(self):
        """R12: one machine, no sign of spread, no identity involvement; an unanswered identity question is not
        a no."""
        kinds = [kind for kind, _ in self.entities.values()]
        numbers = {t["id"] for t in self.record.techniques()} | {f.get("technique") for f in self.standing}
        spread = any(set(self.library.skeletons.get(n, {}).get("tactics", [])) & set(SPREAD_TACTICS)
                     for n in numbers if n)
        identity = "user" in kinds \
            or any(row.get("kind") in IDENTITY_PERSISTENCE for kind, row in self.entities.values()
                   if kind == "persistence") \
            or any(f["kind"] in ("logged-on", "credential-exposed") for f in self.standing) \
            or self.identity_plane() != "no" \
            or self.record.answer("privileged_credential_exposed") != "no"
        return kinds.count("device") == 1 and "resource" not in kinds and not spread and not identity \
            and self.record.answer("management_plane_compromised") == "no" \
            and not any(row.get("function") in ("directory", "management")
                        for kind, row in self.entities.values() if kind == "device")

    def i20_settling(self):
        decision = self.decisions.get(SCOPE)
        if decision is None:
            return []       # I07 refuses an eradication without it
        out = []
        if decision["decider"] != "incident-lead":
            out.append("I20 only the incident-lead settles scope")
        if self.small():
            return out
        if decision.get("one_step") is not False:
            out.append("I20 scope cannot be settled in one step: this is more than one machine with no sign of "
                       "spread and no identity involvement")
        if open_ := [sid for sid in self.of_class("locate") if sid not in self.above(SCOPE)]:
            out.append(f"I20 scope is settled before these are closed: {', '.join(open_)}")
        return out

    def i21_contradictions(self):
        out = []
        listed = {c["id"]: c for c in self.plan["contradictions"]}
        for found in derive.contradictions(self.record, list(self.implied.values())):
            if found["kind"] == "answer":
                continue        # judged below, from the record alone
            if found["id"] not in listed:
                out.append(f"I21 the plan does not show the contradiction {found['id']}")
            node = f"decision:{found['id']}"
            if late := [sid for sid in self.changing() if node not in self.above(sid)
                        and self.disputes(sid, found) and not self.at_once(sid, found)]:
                out.append(f"I21 changed before {node} is decided: {', '.join(late)}")
            row = listed.get(found["id"])
            if row is not None and row.get("detail", False) is not self.a_detail(found):
                out.append(f"I21 the plan says wrongly whether {found['id']} is of a detail only")
            # where nothing waits for it (a detail), it is still asked
            if not late and node not in self.decisions and any(self.disputes(sid, found) for sid in self.changing()):
                out.append(f"I21 {found['id']} touches what is changed and nobody is asked: there is no {node}")
        return out + self.disputed()

    def loses(self, sid, targets):
        """Whether a step rebuilds or destroys what one of these targets lives on."""
        eid = self.entity(sid)
        return eid is not None and bool({"rebuild", "destroys-disk", "destroys-volatile"}
                                        & set(self.action(sid).classes)) and any(
            self.host(e) == eid and self.record.step_target(e) in targets for e in self.entities)

    def disputed_directories(self):
        """The targets of the compromised directory devices and taken directory accounts, where the identity plane is
        answered clean."""
        if self.record.answer("identity_plane_compromised") != "no":
            return []
        return [self.record.step_target(e) for e in self.compromised_devices()
                if self.entities[e][1].get("function") == "directory"] + self.directory_lost()

    def identity_plane(self):
        """The answer, or "unknown" where the record disputes its own "no"."""
        return "unknown" if self.disputed_directories() else self.record.answer("identity_plane_compromised")

    def disputed(self):
        out = []
        for target in self.disputed_directories():
            nodes = [f"decision:{c['id']}" for c in self.plan["contradictions"]
                     if c["id"].startswith("c:answer:") and target in (c.get("entities") or ())]
            if not nodes:
                out.append(f"I21 {target} is a taken part of the directory and the identity plane is said to be clean; "
                           f"the plan does not show the contradiction")
                continue
            touched = set(self.of_class("credential-reset")) | {
                sid for sid in self.changing() if "contain" not in self.action(sid).classes
                and target in {self.record.step_target(e) for e in self.with_host(self.entity(sid))}}
            if late := sorted(sid for sid in touched if nodes[0] not in self.above(sid)):
                out.append(f"I21 {target} is disputed, and these change before {nodes[0]}: {', '.join(late)}")
        return out

    def plane_foothold_missing(self):
        """design 2.6: the identity plane is answered compromised, or the directory's own account is taken, and nothing
        identifies something on it to contain."""
        if (self.record.answer("identity_plane_compromised") != "yes" and not self.directory_lost()) \
                or self.named_and_contained():
            return False
        directories = any(self.entities[e][1].get("function") in ("directory", "management")
                          for e in self.compromised_devices())
        accounts = any(self.has_finding(e, "compromised", "probable")
                       or self.has_finding(e, "credential-exposed", "probable")
                       for e, (kind, row) in self.entities.items()
                       if kind == "user" and row.get("type") in PRIVILEGED and self.before_krbtgt(row) is None)
        planted = any(kind == "persistence" and row.get("kind") in PLANE_PERSISTENCE
                      and self.kind(self.host(e)) in ("user", "resource")
                      and any(self.has_finding(e, k, "probable")
                              for k in ("persistence-present", "compromised", "malicious"))
                      for e, (kind, row) in self.entities.items())
        return not (directories or accounts or planted)

    def named_and_contained(self):
        """Replication, a forged ticket or the loss of the directory's own account counts only where it names an
        account other than that one, or a directory device, that a step of the plan contains."""
        names = []
        for finding in self.data.get("finding", []):
            if STANDING[finding["standing"]] < STANDING["probable"]:
                continue
            own = finding["kind"] in ("compromised", "credential-exposed") and any(
                self.kind(e) == "user" and self.of_the_directory(self.entities[e][1]) for e in finding["about"])
            if own or finding.get("technique") in PLANE_TECHNIQUES:
                names += finding["about"]
        for technique in self.record.techniques():
            if technique["id"] in PLANE_TECHNIQUES and technique["standing"] == "observed" \
                    and self.not_all_refuted(technique):
                names += technique.get("on", [])
                names += [e for f in self.linked(technique) if f["standing"] != "refuted" for e in f["about"]]
        for sid in self.of_class("contain"):
            eid = self.entity(sid)
            if eid is None or not any(eid in self.with_host(name) for name in names):
                continue
            kind, row = self.entities[eid]
            if (kind == "user" and self.before_krbtgt(row) is None) \
                    or (kind == "device" and row.get("function") == "directory"):
                return True
        return False

    def before_krbtgt(self, row):
        """What stands before the backslash in an account's own name, where the rest is krbtgt or krbtgt_<number> in
        ASCII; else None. An alias says nothing."""
        name = row.get("name")
        if not isinstance(name, str):
            return None
        before, _, short = name.rpartition("\\")
        if not short.isascii():         # some other letters lower to these
            return None
        head, mark, number = short.lower().partition("_")
        return before if head == "krbtgt" and (not mark or number.isdigit()) else None

    def of_the_directory(self, row):
        """The directory service's own account: so called, and of a domain or of relative id 502, not a local one."""
        before = self.before_krbtgt(row)
        if before is None or before == ".":
            return False
        return (before or row.get("domain", "")) not in ("", ".") \
            or re.fullmatch(r"S-1-5-21(-\d+){3}-502", row.get("uid", ""), re.ASCII) is not None

    def linked(self, technique):
        """The recorded findings behind one technique of the record."""
        on, named = set(technique.get("on", [])), set(technique.get("findings", []))
        return [f for f in self.data.get("finding", []) if f["id"] in named
                or (f.get("technique") == technique["id"] and (not on or on & set(f["about"])))]

    def not_all_refuted(self, technique):
        """Whether a technique has no finding behind it, or one that still stands."""
        linked = self.linked(technique)
        return not linked or any(f["standing"] != "refuted" for f in linked)

    def i22_identity_plane(self):
        """R10: while the identity plane is not known to be clean, a decision with its hunts precedes every reset;
        if it is compromised, it is cleaned first and the directory's secrets are rotated behind that decision."""
        answer = self.identity_plane()
        resets = self.of_class("credential-reset")
        if self.plane_foothold_missing():
            # the rotations are not given up: they wait for the foothold (a forged ticket stays valid until they are done)
            held = (EXPOSED_ROTATION, ROTATION, AGAIN)
            out = [f"I22 {sid} resets, and no foothold on the identity plane is identified" for sid in resets
                   if sid not in held]
            if FOOTHOLD not in self.decisions:
                out.append(f"I22 no foothold on the identity plane is identified and there is no {FOOTHOLD}")
            out += [f"I22 {sid} resets, and no foothold on the identity plane is identified"
                    for sid in self.of_class("second-reset") if sid not in held]
            reset = {self.steps[sid]["target"] for sid in resets}
            out += [f"I22 {sid} verifies a reset that is not planned, and does not wait for {FOOTHOLD}"
                    for sid in self.of_class("verify") if self.kind(self.entity(sid)) == "user"
                    and self.steps[sid]["target"] not in reset and FOOTHOLD not in self.above(sid)]
            out += [f"I22 {sid} rotates before {node}" for sid in (*resets, *self.of_class("second-reset"))
                    if sid in held for node in (FOOTHOLD, IDENTITY) if node not in self.above(sid)]
            out += [f"I22 the identity plane may be held and there is no held step {sid}, which a forged ticket "
                    f"needs" for sid in (ROTATION, AGAIN) if sid not in self.steps]
            return out + self.twice()
        twice = self.twice()
        if answer == "no" or (answer != "yes" and not resets):
            return twice
        out = twice + [f"I22 {sid} resets before {IDENTITY}" for sid in resets if IDENTITY not in self.above(sid)]
        decision = self.decisions.get(IDENTITY)
        if decision is not None:
            before = self.above(IDENTITY)
            hunts = [sid for sid in self.of_class("locate") if self.steps[sid]["target"].startswith("technique:")]
            if not before & set(hunts):
                return [*out, f"I22 no hunt that would answer it precedes {IDENTITY}"]
            named = decision.get("informed_by")
            named = named if _texts(named) else []
            if open_ := sorted(set(named) - before):
                out.append(f"I22 {IDENTITY} does not wait for what informs it: {', '.join(open_)}")
        if answer != "yes":
            return out
        rotation = self.steps.get(ROTATION)
        if rotation is None or "credential-reset" not in getattr(self.action(ROTATION), "classes", ()):
            out.append(f"I22 the identity plane is compromised and there is no step {ROTATION}")
        elif rotation.get("gate") != "two-person":
            out.append(f"I22 {ROTATION} must be gated for two people")
        cleaning = [sid for sid in self.of_class("remove", "rebuild") if self.of_the_identity_plane(sid)]
        for first in cleaning:
            if early := [sid for sid in resets if first not in self.above(sid)]:
                out.append(f"I22 the identity plane is cleaned first: {first} does not precede {', '.join(early)}")
        return out

    def twice(self):
        """The directory account's secret is changed twice: the second change is a step of its own, gated for two,
        after the first and never in one move with it (the wait between them is long)."""
        if ROTATION not in self.steps:
            return [f"I22 {AGAIN} is a second change with no first one"] if AGAIN in self.steps else []
        again = self.steps.get(AGAIN)
        if again is None or "second-reset" not in getattr(self.action(AGAIN), "classes", ()):
            return [f"I22 the directory's secrets are rotated and there is no second change, {AGAIN}"]
        out = []
        if ROTATION not in self.above(AGAIN):
            out.append(f"I22 {AGAIN} does not come after {ROTATION}")
        if again.get("gate") != "two-person":
            out.append(f"I22 {AGAIN} must be gated for two people")
        if any(AGAIN in g["members"] for g in self.groups.values()):
            out.append(f"I22 {AGAIN} is a step of its own, in no group")
        return out

    def of_the_identity_plane(self, sid):
        return self.action(sid).domain == "identity" or any(
            self.entities[e][1].get("function") == "directory" for e in self.with_host(self.entity(sid)))

    def lookers(self, sid):
        """The verify steps that look at what a step acts on: at its target, at what that lives on, or, for a step on
        the incident, at the incident."""
        target, eid = self.steps[sid]["target"], self.entity(sid)
        places = {self.record.step_target(e) for e in self.with_host(eid)} | {target}
        return [v for v in self.of_class("verify") if self.steps[v]["target"] in places]

    def verifications(self, sid):
        """Those of them that come after the step."""
        return [v for v in self.lookers(sid) if sid in self.above(v)]

    def waiting_on(self, first):
        """What would wait for the verification of an eradication."""
        eid, found = self.entity(first), []
        for sid in sorted(self.steps):
            action = self.action(sid)
            if action is None or not (set(action.classes) & {"return", "lift"} or action.phase == "monitor"):
                continue
            place = self.host(self.entity(sid)) or self.entity(sid)
            if self.steps[first]["target"] == "incident" or (eid is not None and (
                    eid == self.entity(sid) or self.lives_on(first, place))):
                found.append(sid)
        return found

    def i23_verified(self):
        """R15: every eradication is followed by a verification, and return to service (or lifting a measure) waits
        for it."""
        out, verified = [], {}
        for sid in sorted(self.steps):
            if self.action(sid) and self.action(sid).phase == "eradicate":
                verified[sid] = self.verifications(sid)
                if not verified[sid]:
                    line = f"I23 {sid} is followed by no verification"
                    out += [line] if self.lookers(sid) else self.lacking(
                        line, self.steps[sid]["target"], "verifies what was removed from it", self.waiting_on(sid))
        for sid in self.of_class("return", "lift"):
            eid = self.entity(sid)
            place = self.host(eid) or eid
            waits = {v for first, found in verified.items()
                     if self.steps[first]["target"] == "incident" or self.entity(first) == eid
                     or self.lives_on(first, place) for v in found}
            if late := sorted(waits - self.above(sid) - {sid}):
                out.append(f"I23 {sid} comes back before these have verified: {', '.join(late)}")
        return out + self.uncleaned()

    def compromised_resources(self):
        """The ids of the resources that anything not refuted says are compromised, or something living on them."""
        return {e for finding in self.standing if finding["kind"] in ON_A_COMPROMISED_DEVICE
                for about in finding["about"] for e in self.with_host(about) if self.kind(e) == "resource"}

    def uncleaned(self):
        """A device or resource that is compromised, however weakly suspected, or that the plan isolates or restricts
        comes back, or a measure on it is lifted, only after it is contained, something has cleaned it (or a person has
        decided about it), and a verification of it has followed both. Where nothing contains it, that is something
        missing."""
        out, compromised = [], set(self.compromised_devices("suspected")) | self.compromised_resources()
        isolations = self.isolations()
        for sid in self.of_class("contain"):
            if self.kind(self.entity(sid)) == "resource":
                isolations.setdefault(self.entity(sid), set()).add(sid)
        for sid in self.of_class("return", "lift"):
            device = next((e for e in self.with_host(self.entity(sid)) if self.kind(e) in ("device", "resource")),
                          None)
            if device not in compromised and device not in isolations:
                continue
            name, before = self.record.step_target(device), self.above(sid)
            contains = isolations.get(device, set()) & before
            if late := sorted(isolations.get(device, set()) - before - {sid}):
                out.append(f"I23 {sid} comes back before its containment: {', '.join(late)}")
            cleaned = {e for e in before if e in self.steps and self.action(e) and self.action(e).phase == "eradicate"
                       and self.lives_on(e, device)}
            named = f"decision:cleared:{name}"
            if named in before and name in self.about(named):
                cleaned.add(named)
            if not contains:
                line = f"I23 {sid}: {name} is compromised or isolated and is not contained first"
                out += [line] if device in isolations else self.lacking(line, name, "contains it", [sid])
            if not cleaned:
                out.append(f"I23 {sid}: nothing removes anything from {name} or rebuilds it, and no decision about "
                           f"that comes first")
            elif not any(self.lives_on(v, device) and (not contains or contains & self.above(v))
                         and cleaned & self.above(v) for v in self.of_class("verify") if v in before):
                out.append(f"I23 {sid}: no verification of {name} follows both its containment and its cleaning")
        return out

    def about(self, node):
        """The targets a decision says it is about."""
        about = self.decisions.get(node, {}).get("about")
        return set(about) if _texts(about) else set()

    def i24_containment_or_eradication(self):
        """R09: disabling and revoking are containment; a reset is eradication, and so waits for scope (I07)."""
        out = []
        for sid in sorted(self.steps):
            action = self.action(sid)
            if action is None:
                continue
            if action.id in CONTAINMENT_ACTIONS and ("contain" not in action.classes or action.phase != "contain"):
                out.append(f"I24 {sid}: disabling and revoking are containment")
            if "credential-reset" in action.classes and (action.phase != "eradicate" or "contain" in action.classes):
                out.append(f"I24 {sid}: a reset is eradication, never containment")
        return out

    def identity_system(self, sid):
        """The domain of the account a reset is of, or None where the record does not tell."""
        eid = self.entity(sid)
        domain = self.entities[eid][1].get("domain") if self.kind(eid) == "user" else None
        return domain.casefold() if domain else None

    def i25_resets(self):
        """R11: the resets of one identity system are one group, from a clean administrative path, and the sessions
        end with them."""
        out = []
        resets = self.of_class("credential-reset")
        group_of = {sid: name for name, g in self.groups.items() if name != GROUP for sid in g["members"]}
        allowed = set(resets) | set(self.of_class("revoke-sessions"))
        clean = set(self.of_class("clean-path"))
        for sid in resets:
            if sid not in group_of:
                out.append(f"I25 {sid} is reset outside a group of resets")
            if not clean & self.above(sid):
                line = f"I25 {sid}: no clean administrative path is checked first"
                out += [line] if clean else self.lacking(line, "incident", "checks a clean administrative path", [sid])
            eid = self.entity(sid)
            if self.kind(eid) == "user" and "revoke-sessions" not in self.action(sid).classes and not any(
                    self.entity(other) == eid and group_of.get(other) == group_of.get(sid, "")
                    for other in self.of_class("revoke-sessions")):
                line = f"I25 {sid}: the sessions and tokens are not revoked in the same window"
                revoked = any(self.entity(other) == eid for other in self.of_class("revoke-sessions"))
                out += [line] if revoked else self.lacking(
                    line, self.steps[sid]["target"], "revokes its sessions and tokens", [sid])
        for name in sorted(set(group_of.get(sid) for sid in resets) - {None}):
            if other := sorted(set(self.groups[name]["members"]) - allowed):
                out.append(f"I25 the group {name} mixes resets with {', '.join(other)}")
        systems = {sid: self.identity_system(sid) for sid in resets if sid in group_of}
        if None in systems.values():        # any of them may be of one system
            systems = dict.fromkeys(systems, "")
        for system in sorted(set(systems.values())):
            groups = sorted({group_of[sid] for sid, found in systems.items() if found == system})
            if len(groups) > 1:
                out.append(f"I25 the resets of one identity system are one group, not {', '.join(groups)}")
        return out

    def bound(self):
        """What every restore point must be earlier than, or None where a person has to choose: no time at all, one
        that cannot be bounded, or something done with no time said, which may be earlier than all of them. A suspicion
        counts: only what is refuted does not. A coarse time bounds by the start of what it states."""
        starts = []
        for finding in self.standing:
            if finding["id"] in self.implied:
                continue
            if "time" in finding:
                starts.append(start_of(finding["time"], finding.get("time_precision")))
            elif finding["kind"] in DONE_TO_IT:
                return None
        return None if not starts or None in starts else min(starts)[1]

    def i26_restore_bound(self):
        """R14: the plan says what a chosen restore point must be earlier than; where nothing says, a person chooses
        before every restore."""
        out, earliest = [], self.bound()
        if self.plan.get("earliest_compromise", "") != earliest:
            out.append(f"I26 the earliest known compromise is {earliest}, and the plan does not say so")
        out += [f"I26 {sid} does not say its restore point is earlier than {earliest}"
                for sid in self.of_class("restore") if self.steps[sid].get("restore_before", "") != earliest]
        if earliest is None:
            out += [f"I26 {sid} has no time its restore point must be earlier than, and no {RESTORE_POINT} comes first"
                    for sid in self.of_class("restore") if RESTORE_POINT not in self.above(sid)]
        return out

    def i27_return_and_lift(self):
        """R16: return precedes monitoring; a temporary measure is lifted only after verification, by its own step."""
        out = []
        returns, lifts = self.of_class("return"), self.of_class("lift")
        for sid in self.of_class("monitor"):
            eid = self.entity(sid)
            if late := [r for r in returns if (self.steps[sid]["target"] == "incident"
                                               or self.lives_on(r, eid)) and r not in self.above(sid)]:
                out.append(f"I27 {sid} starts before the return: {', '.join(late)}")
        measures = [sid for sid in self.of_class("contain") if "temporary" in self.action(sid).classes]
        verifications = set(self.of_class("verify"))
        for sid in lifts:
            target = self.steps[sid]["target"]
            own = [m for m in measures if self.steps[m]["target"] == target]
            if not any(m in self.above(sid) or self.done(m) for m in own):
                line = f"I27 {sid} lifts no measure that comes before it"
                out += [line] if own else self.lacking(line, target, "puts in place the measure to be lifted", [sid])
            if not verifications & self.above(sid):
                out.append(f"I27 {sid} lifts before any verification")
            if self.kind(self.entity(sid)) == "user" and not any(
                    self.steps[r]["target"] == target and (r in self.above(sid) or self.done(r))
                    for r in self.of_class("credential-reset")):
                out.append(f"I27 {sid} enables an account whose credential nothing has reset first")
        lifted = {self.steps[sid]["target"] for sid in lifts}
        back = {self.steps[sid]["target"] for sid in returns}
        out += [f"I27 {sid}: what it is on returns to service, and no step of its own lifts it" for sid in measures
                if self.steps[sid]["target"] in back - lifted]
        return out

    def i45_back_after_scope(self):
        """R16: what is compromised, however weakly, is released or returned only after scope is settled and, unless the
        identity plane is said to be clean, after the decision about it."""
        out, taken = [], set(self.compromised_devices("suspected"))
        said_clean = self.record.answer("identity_plane_compromised") == "no"
        for sid in self.of_class("return", "lift"):
            eid = self.entity(sid)
            if self.done(sid) or not (eid in taken or (self.kind(eid) != "device" and self.has_finding(
                    eid, "compromised", "suspected"))):
                continue
            if SCOPE not in self.above(sid):
                out.append(f"I45 {sid} brings back what is compromised before scope is settled")
            if not said_clean and IDENTITY not in self.above(sid):
                out.append(f"I45 {sid} brings back what is compromised before {IDENTITY} is decided")
            place = self.host(eid) or eid
            users = {u for f in self.standing if f["kind"] == "logged-on" and place in f["about"]
                     for u in f["about"] if self.kind(u) == "user"}
            out += [f"I45 {sid} comes back before {v} has verified an account used on it"
                    for v in self.of_class("verify") if self.entity(v) in users and v not in self.above(sid)]
        return out

    def i46_recovery(self):
        """R13: deleted recovery copies are set up again, never restored from a chosen copy; and that waits for the
        verification and the return of the very host that holds them, not another's."""
        out = []
        for sid in self.of_class("restore"):
            eid = self.entity(sid)
            if eid is not None and self.kind(eid) == "dataset" and self.entities[eid][1].get("kind") == "recovery":
                out.append(f"I46 {sid} restores recovery copies: they are set up again on a clean host, not restored")
        for sid in self.of_class("reestablish"):
            eid = self.entity(sid)
            holder = self.host(eid)
            if holder is None:
                continue
            for other in self.of_class("verify", "return"):
                if self.done(other) or other == sid or self.entity(other) != holder:
                    continue
                if other not in self.above(sid):
                    out.append(f"I46 {sid} comes before {other}, of the host that holds the recovery copies")
        return out

    def i56_put_back(self):
        """R13, R15: a changed setting is put back only after what would change it again is gone (what is removed from
        the thing or from what lives on it, and its rebuild), and before the thing is verified and comes back."""
        out = []
        for sid in self.of_class("put-back"):
            eid = self.entity(sid)
            if eid is None:
                continue
            if early := [other for other in self.of_class("remove", "rebuild")
                         if self.lives_on(other, eid) and other not in self.above(sid)]:
                out.append(f"I56 {sid} puts the setting back before these have run: {', '.join(early)}")
            out += [f"I56 {other} comes before {sid} has put the setting back"
                    for other in self.of_class("verify", "return", "lift")
                    if self.entity(other) == eid and sid not in self.above(other)]
        return out

    def i47_blast_radius(self):
        """R07: a whole cloud account or tenant is changed only after a decision that names what it cuts off."""
        out = []
        for sid in self.changing():
            if self.wide(sid) and not self.done(sid):
                node = "decision:blast-radius"
                if node not in self.above(sid):
                    out.append(f"I47 {sid} changes a whole cloud account or tenant, and no {node} comes first")
                elif self.steps[sid]["target"] not in self.about(node):
                    out.append(f"I47 {node} does not say it is about {self.steps[sid]['target']}")
        return out

    def i48_made_by_the_attacker(self):
        """R09: an account or a key the attacker made is disabled or revoked in containment before it is removed:
        removal is eradication and comes later."""
        out = []
        for sid in self.of_class("remove"):
            eid = self.entity(sid)
            if eid is None or self.kind(eid) != "persistence" or self.entities[eid][1].get("kind") not in (
                    "account", "key-or-token") or self.done(sid):
                continue
            target = self.steps[sid]["target"]
            held = [c for c in self.of_class("contain") if self.steps[c]["target"] == target]
            if not held:
                out.append(f"I48 {sid} removes what the attacker made, and nothing disables or revokes it in containment")
            elif late := [c for c in held if c not in self.above(sid) and not self.done(c)]:
                out.append(f"I48 {sid} removes it before containment has: {', '.join(late)}")
        return out

    def i28_lock_out(self):
        """R17: a change on a protected entity gets a lock-out check (and I11 the second approver)."""
        try:
            protected = self.protected()
        except (ValueError, LookupError):
            return []       # I11 says so
        checks = set(self.of_class("lockout-check"))
        out = []
        for sid in self.changing():
            if sid not in checks and self.is_protected(self.entity(sid), protected) and not checks & self.above(sid):
                line = f"I28 {sid} changes a protected entity with no lock-out check first"
                out += [line] if checks else self.lacking(
                    line, self.steps[sid]["target"], "checks that responders are not locked out", [sid])
        return out

    def i29_data_left(self):
        """R20: while data may have left: keep the evidence of it, establish what left, decide on telling before
        handover; secrets in what left are rotated."""
        answer = self.record.answer("data_left")
        if answer == "no":
            return []
        out = []
        established, logs = self.of_class("data-loss"), set(self.of_class("preserve-logs"))
        if not established:
            out.append("I29 data may have left and no step establishes what")
        out += [f"I29 {sid} comes before the evidence of the transfer is kept" for sid in established
                if not logs & self.above(sid)]
        decision = self.decisions.get(NOTIFICATION)
        if decision is None:
            out.append(f"I29 data may have left and there is no {NOTIFICATION}")
        else:
            if decision["decider"] != "legal":
                out.append(f"I29 {NOTIFICATION} is for legal")
            if not set(established) & self.above(NOTIFICATION):
                out.append(f"I29 {NOTIFICATION} is asked before it is known what left")
        handovers = self.of_class("handover")
        if not handovers:
            out.append("I29 data may have left and no handover waits for the notification decision")
        out += [f"I29 {sid} hands over before {NOTIFICATION}" for sid in handovers
                if decision is not None and NOTIFICATION not in self.above(sid)]
        if answer == "yes" and (EXPOSED_ROTATION not in self.steps
                                or "credential-reset" not in getattr(self.action(EXPOSED_ROTATION), "classes", ())):
            out.append(f"I29 data left and there is no step {EXPOSED_ROTATION}")
        return out

    def i30_scope_first(self):
        """R21: scope-first is refused while harm is active; where it applies, every locate step precedes
        containment. While harm is unknown it does not apply (I19)."""
        if self.plan.get("strategy") != self.record.strategy:
            return ["I30 the plan does not say the strategy of the record"]
        if self.record.strategy != "scope-first":
            return []
        answer = self.record.answer("active_harm")
        if answer == "yes":
            return ["I30 scope-first is refused while harm is active"]
        if answer != "no":
            return []
        contain, out = self.of_class("contain"), []
        for first in self.of_class("locate"):
            if early := [sid for sid in contain if first not in self.above(sid)]:
                out.append(f"I30 scope-first, yet {first} does not precede: {', '.join(early)}")
        return out

    def i40_incomplete(self):
        """A plan with something missing says so: one row for each decision about it, each such decision the
        incident-lead's, and its refusal blocks all that waits for it."""
        rows = self.plan.get("incomplete", [])
        said = sorted(r["decision"] for r in self.incomplete())
        found = sorted(node for node in self.decisions if node.startswith(UNHANDLED))
        out = []
        if not isinstance(rows, list) or len(rows) != len(said) or said != found \
                or any(r["decision"] != UNHANDLED + r["target"] for r in self.incomplete()):
            out.append("I40 what the plan lists as incomplete is not what its decisions say is missing")
        confirm = set(self.of_class("confirm-record"))
        for node in found:
            if self.decisions[node]["decider"] != "incident-lead":
                out.append(f"I40 {node} is for the incident-lead")
            if not confirm & self.above(node):
                out.append(f"I40 {node} is asked before the record is confirmed")
            if missing := sorted({sid for sid in self.steps if node in self.above(sid)} - self.refusal(node)):
                out.append(f"I40 refusing {node} must list what it blocks; not listed: {', '.join(missing)}")
        return out

    def i44_untouched(self):
        """What the record names and no step is on is listed with why: nothing is passed over in silence."""
        on = {step["target"] for step in self.steps.values()}
        expected = {}
        for eid in self.entities:
            name = self.record.step_target(eid)
            if name in on:
                continue
            standings = [f["standing"] for f in [*self.data.get("finding", []), *self.implied.values()]
                         if eid in f["about"]]
            host = self.host(eid)
            if standings and set(standings) == {"refuted"}:
                expected[name] = "every finding refuted"
            elif host is not None and any(self.entity(sid) == host for sid in self.of_class("rebuild")):
                expected[name] = f"covered by the rebuild of {self.record.step_target(host)}"
            elif not standings:
                expected[name] = "no finding says what it is"
            else:
                expected[name] = "the finding kind selects no action"
        said = self.plan.get("untouched")
        if said != [{"target": name, "why": expected[name]} for name in sorted(expected)]:
            return [f"I44 what no step acts on is not listed as it is: {', '.join(sorted(expected)) or 'nothing'}"]
        return []

    def said_done(self):
        """The step ids the record's [[done]] entries name."""
        return {f"{row['action']}@" + ("incident" if row["target"] == "incident"
                                        else self.record.step_target(row["target"]))
                for row in self.data.get("done", [])}

    def i31_done(self):
        """R23: what the record says was done is kept as done only where all that comes before it is done too;
        otherwise the plan says it is to be done again."""
        out = []
        listed = {name: self.plan.get(name) if _texts(self.plan.get(name)) else []
                  for name in ("repeated", "done_unmatched")}
        for sid in sorted(self.said_done()):
            if sid not in self.steps:
                if sid not in listed["done_unmatched"]:
                    out.append(f"I31 {sid} is said done, has no step and is not listed")
            elif not self.done(sid) and sid not in listed["repeated"]:
                out.append(f"I31 {sid} is said done and is neither kept so nor listed to be done again")
        # what a group's barrier added is not an order of the rules
        ordered = {}
        for edge in self.plan["edges"]:
            if edge.get("kind") != "group" and not edge["from"].startswith("group:"):
                ordered.setdefault(edge["to"], set()).add(edge["from"])
        for sid in sorted(self.said_done() & set(self.steps)):       # one the record does not say so: I02
            action = self.action(sid)
            if action is None or not self.done(sid):
                continue
            open_ = sorted(n for n in ordered.get(sid, ()) if n not in self.steps or not self.done(n))
            # whatever the edges say: no eradication was in order, since scope is never recorded as settled
            if action.phase == "eradicate" or open_:
                out.append(f"I31 {sid} is kept as done and was done too early: {', '.join(open_) or SCOPE}")
        return out


# none < approve < two-person; a word that is none of them is the strictest (D3)
_STRICT = {"none": 0, "approve": 1, "two-person": 2}


def _strictness(word):
    return _STRICT.get(word, len(_STRICT)) if isinstance(word, str) else len(_STRICT)


# what an item that no person accepted may hold or gate: what eradicates and what restores, never what contains, keeps
# evidence, opens a channel, looks or verifies
_HOLDABLE = ("eradicate", "restore")
_DECISIONS = ("decision:freeze:", "decision:tool-forbidden:", "decision:hardening:")


def _held_by_a_person(plan, plain, steps, was):
    """I52, part of it: containment is never held, delayed or gated by an item that no person accepted. A decision a pack
    put before a step is before a step of eradication or restoration, or its item is accepted (the plan's own context
    block says which items were, and every acceptance is a person's); a gate stricter than the plain plan's on any other
    step is the gate of an accepted item. A freeze or a hold applies to emergency steps only when a person accepted it."""
    used = plan.get("context", {}).get("used", []) if isinstance(plan.get("context"), dict) else []
    accepted = {row.get("item") for row in used if isinstance(row, dict) and row.get("state") == "accepted"}
    out = []
    had = {(e["from"], e["to"]) for e in plain["edges"]}
    for edge in plan["edges"]:
        source = edge["from"] if isinstance(edge["from"], str) else ""
        # a hold of a hardening plan is never an accepted item's: it holds a lift of the restore phase, nothing else
        if not source.startswith(_DECISIONS) or (edge["from"], edge["to"]) in had \
                or (not source.startswith("decision:hardening:") and source.partition(":")[2].partition(":")[2] in accepted):
            continue
        step = steps.get(edge["to"])
        if step is None or step.get("phase") not in _HOLDABLE or step.get("group"):
            out.append(f"I52 {edge['from']} holds {edge['to']}, and no person accepted what holds it: only a step of "
                       "eradication or restoration waits for that")
    for sid in sorted(set(was) & set(steps)):
        now, before = steps[sid], was[sid]
        if before.get("phase") in _HOLDABLE or _strictness(now.get("gate")) <= _strictness(before.get("gate")):
            continue
        said = [now.get(k) for k in ("approval", "protected_by")]
        if not any(isinstance(row, dict) and row.get("state") == "accepted" for row in said):
            out.append(f"I52 {sid}: the gate {now.get('gate')} is stricter than {before.get('gate')}, and no person "
                       "accepted what raised it: a step of containment is gated only by an accepted item")
    return out


def monotonic(plan, plain):
    """I52: a plan made with a context is at least as strict as the plan made without it, which is built here again and
    never taken from the plan's own context block. Every step, edge, decision, group member and stop condition of the
    plain plan is in the plan, and no step's gate or group's gate is weaker, no action_effect, effect or reversibility
    different, and nothing a step waited for is dropped. It reads two plans; it is written apart from the code that fits
    a plan to a context."""
    if out := _shape(plan):
        return out
    if out := _shape(plain):
        return ["I52 the plan made without the context cannot be read"]
    out = []
    steps, was = {s["id"]: s for s in plan["steps"]}, {s["id"]: s for s in plain["steps"]}
    for sid in sorted(set(was) - set(steps)):
        out.append(f"I52 {sid} is in the plan made without the context and not in this one")
    for sid in sorted(set(was) & set(steps)):
        now, before = steps[sid], was[sid]
        if _strictness(now.get("gate")) < _strictness(before.get("gate")):
            out.append(f"I52 {sid}: the gate {now.get('gate')} is weaker than {before.get('gate')}")
        for key in ("action_effect", "effect", "reversible"):
            if now.get(key) != before.get(key):
                out.append(f"I52 {sid}: {key} is {now.get(key)!r}, not {before.get(key)!r}")
        if lost := sorted(set(before["after"]) - set(now["after"])):
            out.append(f"I52 {sid} no longer waits for {', '.join(lost)}")
    have = {(e["from"], e["to"], e.get("kind"), e.get("rule")) for e in plan["edges"]}
    for edge in plain["edges"]:
        if (edge["from"], edge["to"], edge.get("kind"), edge.get("rule")) not in have:
            out.append(f"I52 the edge {edge['from']} before {edge['to']} ({edge.get('rule')}) is not in the plan")
    for did in sorted({d["id"] for d in plain["decisions"]} - {d["id"] for d in plan["decisions"]}):
        out.append(f"I52 the decision {did} is not in the plan")
    groups = {g["id"]: g for g in plan["groups"]}
    for group in plain["groups"]:
        now = groups.get(group["id"])
        if now is None:
            out.append(f"I52 the group {group['id']} is not in the plan")
            continue
        if lost := sorted(set(group["members"]) - set(now["members"])):
            out.append(f"I52 the group {group['id']} lost {', '.join(lost)}")
        if _strictness(now.get("gate")) < _strictness(group.get("gate")):
            out.append(f"I52 the group {group['id']}: the gate {now.get('gate')} is weaker than {group.get('gate')}")
    out += _held_by_a_person(plan, plain, steps, was)
    stops = plan.get("stop")
    for row in plain.get("stop", []):
        if not isinstance(stops, list) or row not in stops:
            out.append(f"I52 the stop condition {str(row.get('when'))[:60]!r} is not in the plan")
    return out


def problems(plan, record, library, bundle=None, where=None):
    """What is wrong with a plan, each line starting with its invariant; an empty list is clean. where: {"incident": the
    folder, "sources": a private trust table, "models": names}, for what a plan says is approved; without it nothing
    that says so is believed."""
    if out := _shape(plan):
        return out
    try:
        made = _Plan(plan, record, library)
    except ModuleRejected as error:
        return [f"I02 the content cannot be read: {str(error)[:300]}"]
    researched = lint_research.prepare(made, bundle, where or {})
    for sid in sorted(made.steps):
        if (floor := made.how_floor(sid)) and made.library.actions.get(made.steps[sid].get("action")):
            own = made.raised.get(sid) or (lambda a: (a.effect, a.reversible))(made.library.actions[made.steps[sid]["action"]])
            made.raised[sid] = (max((own[0], floor[0]), key=EFFECTS.index), max((own[1], floor[1]), key=REVERSIBLE.index))
    out = made.i01_graph()
    if made.circle():
        return out          # nothing can be said to precede anything
    for name in sorted(n for n in dir(made) if n[:1] == "i" and n[1:3].isdigit() and n[1:3] != "01"):
        out += getattr(made, name)()
    return out + lint_research.problems(made, bundle, researched)
