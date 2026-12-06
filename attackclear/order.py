"""The order of the steps: the rules applied to what a record calls for.

First every step a rule needs is added, until nothing more is added; then the edges are drawn, so that an added step is
held to the same rules as any other. A group is one move: nothing of it starts before all that precedes any member of
it. A decision is a node before what waits for it. A circle, or a rule that cannot be kept, raises PlanConflict; a step
a rule asks for that cannot exist is returned in `unmet`. Nothing here depends on the order of the steps or the rules.

Owner changes (docs/decisions.md): R04 is in rules.holds; R07 is the group's "if_not_at_once"; R12 is small().
"""

import itertools
import re
from collections import Counter
from dataclasses import dataclass, field, replace

from . import derive, procedure
from . import rules as rule_book
from .graph import Graph
from .model import PlanConflict
from .select import HOSTILE, RANK, Step, View, done_rows, strongest

SCOPE = "scope-settled"
# a resource of these types is a whole cloud account or tenant: everything that uses it is in it
TENANT_WIDE = ("account", "tenant", "subscription", "organization")
# what follows the first uid where intake writes that one device was seen with two (adapters: a quoted string, whole)
_SECOND_UID = re.compile(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*\"""")
DEFAULT = "do not proceed"
# how intake's "one thing seen under two names" begins: always about which thing it is
_TWO_NAMES = ("hostname: ", "uid: ", "domain: ")
DETAIL_ASK = (" It is marked as a difference of detail: containment that can wholly be undone does not wait for the "
              "answer.")
# a step of one of these loses what lives on its target
DESTROYING = ("rebuild", "destroys-disk", "destroys-volatile")
# a device or resource brought back (R13, R15): its containment, its cleaning, a verification of both, then the way
# back
BACK = ("return", "lift")
CLEARED = ("Nothing in this plan removes anything from this or rebuilds it. Which is it: it was cleaned or "
           "rebuilt by other means, what was found is to be added to the record and the plan made again, or neither?")
# what each answer means for its question: (proceed, plan again or None where there is nothing to correct)
MEANS = {
    "cleared": ("it was cleaned or rebuilt by other means: say how", "add what was found to the record and plan again"),
    SCOPE: ("every locate step is closed and the record holds all it found: eradicate",
            "a hunt found more: add it to the record and plan again"),
    "identity-plane": ("the foothold, if any, is in the record and this plan deals with it: change the credentials",
                       "a foothold the record does not hold: add it and plan again"),
    "unconfirmed": ("the evidence is enough: do what cannot be wholly undone",
                    "the record is wrong or short: correct it and plan again"),
    "contradiction": ("neither version changes what waits for this: proceed",
                      "the record is wrong: correct it and plan again"),
    "identify": ("it is the device the plan means: proceed", "add its name to the record and plan again"),
    "foothold": ("a person takes it on that no foothold is to be found: do what waits",
                 "a foothold was found: add it to the record and plan again"),
    "restore-point": ("a point earlier than anything the attacker did is chosen: restore from it", None),
    "blast-radius": ("the blast radius is named and accepted: restrict the whole account",
                     "scope the restriction to the credential or the resource, and plan again"),
    "notification": ("who must be told, and by when, is decided: hand over", None),
}
# a refusal, or no answer at all
KEPT_BLOCKED = "nothing that waits for this is done"


NO_DATA = "no data involved"
NO_DATA_MEANS = ("the incident lead says that no data was involved, so nobody is to be told: hand over without legal "
                 "(say what shows it)")


def options(about, unblocks=()):
    """The answers of a decision, each with what it means for its question; about: a key of MEANS."""
    proceed, again = MEANS.get(about, ("yes: do what waits for this", None))
    return [{"answer": "proceed", "means": proceed, "unblocks": list(unblocks)},
            # the incident lead may close a notification that nothing calls for, without legal
            *([{"answer": NO_DATA, "means": NO_DATA_MEANS, "unblocks": list(unblocks), "by": "incident-lead"}]
              if about == "notification" else []),
            *([{"answer": "plan again", "means": again, "unblocks": []}] if again else []),
            {"answer": DEFAULT, "means": KEPT_BLOCKED, "unblocks": []}]
CLEARED_WHY = "What was compromised comes back only once something has cleaned it and that has been verified."
# the decision that nothing holding the attacker's foothold has been found yet, and the hunts that look for it when
# the record names none: dumped credentials, valid accounts, account changes, changed authentication, changed trust and
# policy, forged or stolen tickets
FOOTHOLD = "decision:foothold"
FALLBACK_HUNTS = ("T1003", "T1078", "T1098", "T1556", "T1484", "T1558")
FOOTHOLD_ASK = ("The attacker's foothold has not been identified. Is one found (then add it to the record and plan "
                "again), or none (then keep hunting, or a person adds what they know to the record)?")
FOOTHOLD_WHY = "What the attacker would see from a foothold nobody has found can be undone from it."
# what, held by an attacker, is a way into a directory or identity provider
PLANE_PERSISTENCE = ("account", "key-or-token", "mfa-device", "app-consent", "cloud-role")
PRIVILEGED = ("admin", "break-glass")
# replication of the directory's secrets, and forged tickets: only whoever is in the directory can have done them. They
# are a foothold only where they name something to contain
PLANE_TECHNIQUES = ("T1003.006", "T1558.001", "T1558.002")
# R24 (design 7.9): the research looked up and approved before what removes, resets, rebuilds or restores
RESEARCH, APPROVAL, ESTABLISH = "research", "procedure-approval", "establish"
PROCEDURE = "procedure:"
ESTABLISH_WHY = "R24: What is researched is first named: its product and version."
# the rotation of what the data that left holds: never dropped, it waits for the foothold
EXPOSED_ROTATION = "rotate-exposed-secrets@incident"
# the rotations of the directory's own secrets (forged tickets stay valid until they are rotated twice), likewise never
# dropped: they wait for the foothold decision
HELD_ROTATIONS = (EXPOSED_ROTATION, "rotate-directory-secrets@incident", "rotate-directory-secrets-again@incident")
RESTORE_POINT = "decision:restore-point"
NO_BOUND_ASK = ("No time bounds when the compromise began. Which restore point is earlier than anything the attacker "
                "did?")
NO_BOUND_WHY = "With nothing to bound it, only a person can say that a restore point holds none of the attacker's work."
KEPT_WHY = "What is destroyed or removed cannot be kept afterwards."
CHECKED_WHY = "A verification that does not follow an eradication does not verify it."
NO_FOOTHOLD = "no foothold on the identity plane is identified: nothing is reset until one is"
NOT_ONE_ACCOUNT = ("a directory service's own account is never disabled, revoked or reset as one account among "
                   "others")
# design 2.6
PARTIAL = "Containment is partial: the attacker may notice."
HELD_ACCOUNT = (" An account is held while machines are isolated: that is the worst signal to the attacker, who can "
                "use the account the moment a machine drops.")
REOPENS = ("A hunt result showing spread (another machine, an account or an identity) reopens it: add it to the "
           "record and plan again; scope is then settled only when every locate step is closed.")
# kinds of persistence that are a way into an identity
IDENTITY_PERSISTENCE = ("account", "key-or-token", "mfa-device", "app-consent", "mail-rule", "cloud-role")
SPREAD_TACTICS = ("lateral-movement", "credential-access")


@dataclass
class Ordered:
    steps: list = field(default_factory=list)          # with those the rules added
    decisions: list = field(default_factory=list)
    groups: list = field(default_factory=list)
    no_group: dict | None = None                        # {"held_out", "warning"}: every containment step is held out
    graph: Graph = None                                 # step ids, "decision:<id>", "group:<id>"
    consulted: list = field(default_factory=list)       # questions looked at
    repeated: list = field(default_factory=list)        # step ids planned again although done
    unmet: list = field(default_factory=list)           # {"rule", "step", "why"}: what no step can do
    protected: set = field(default_factory=set)         # step ids on a protected entity
    wide: set = field(default_factory=set)              # step ids on a whole cloud account or tenant
    said_done: set = field(default_factory=set)         # step ids the record says are done
    procedures: dict = field(default_factory=dict)      # {key: the ids of the steps that wait for its approval}
    details: set = field(default_factory=set)           # ids of the contradictions that are of a detail only


def small(record, findings, library):
    """(whether this is one machine with no sign of spread and no identity involvement, the questions looked at).

    An identity question without an answer is not a "no": the incident is then not known to be small.
    """
    consulted = ["identity_plane_compromised", "management_plane_compromised", "privileged_credential_exposed"]
    entities = record.entities()
    numbers = {t["id"] for t in record.techniques()} | {f.get("technique") for f in findings}
    held = (
        sum(kind == "device" for kind, _ in entities) == 1,
        not any(kind in ("user", "resource") for kind, _ in entities),
        not any(kind == "persistence" and row.get("kind") in IDENTITY_PERSISTENCE for kind, row in entities),
        not any(f["kind"] in ("logged-on", "credential-exposed") for f in findings),
        not any(set(library.skeletons.get(n, {}).get("tactics", [])) & set(SPREAD_TACTICS) for n in numbers if n),
        record.answer("identity_plane_compromised") == "no",
        record.answer("privileged_credential_exposed") == "no",
        record.answer("management_plane_compromised") == "no",
        not any(row.get("function") in ("directory", "management") for kind, row in entities if kind == "device"),
    )
    return all(held), consulted


class _Order:
    def __init__(self, steps, record, library, rules, implied, contradictions, protected, store=None,
                 labels=None):
        self.labels = labels or {}
        self.store = procedure.Store() if store is None else store
        self.facts, self.establishing = {}, set()
        self.confirmed_by = None        # set by apply: a person's confirmation of exactly this record
        self.view = View(record, implied)
        self.record, self.library = record, library
        self.implied = implied
        self.contradictions = sorted(contradictions, key=lambda c: c["id"])
        self.protected = {(p["kind"], p["name"].casefold()) for p in protected}
        self.steps = {s.id: replace(s, because=list(s.because)) for s in steps}
        self.done = dict(reversed(done_rows(self.view)))
        self.consulted, self.unmet, self.ensured = set(), set(), set()
        self.asked_each = set()     # the decisions that are about one thing each
        self.rules = []
        for rule in sorted(rules.order, key=lambda r: r["id"]):
            holds, asked = rule_book.holds(rule, record, implied)
            self.consulted.update(asked)
            if holds:
                self.rules.append(rule)

    # --- what a step and a rule's filters say ---

    def facts_of(self, target):
        if target not in self.facts:
            self.facts[target] = procedure.facts(self.record, target)
        return self.facts[target]

    def key_of(self, step):
        """The key of the procedure a step has to wait for; None where it needs none or the binding has a runbook."""
        if not procedure.procedural(self.action(step)) or self.store.runbook(step.action):
            return None
        return procedure.key(step.action, self.facts_of(step.target))

    def action(self, step):
        """A step's action, with the labels its approved procedure raised, so that every rule sees them."""
        found = self.library.actions[step.action]
        if step.id in self.labels:
            effect, reversible = self.labels[step.id]
            return replace(found, effect=effect, reversible=reversible)
        return found

    def entity(self, step):
        return self.view.ids.get(step.target)

    def about(self, eid, kind):
        if kind == "compromised" and self.view.kind(eid) == "device":
            return self.view.compromise(eid)        # R08: of it or of anything living on it
        return [f for f in self.view.findings if f["kind"] == kind and eid in f["about"]]

    def _with_host(self, eid):
        return [e for e in (eid, self.view.host(eid)) if e] if eid else []

    def _is_protected(self, eid):
        for other in self._with_host(eid):
            kind, row = self.view.entities[other]
            names = [row.get("hostname"), row.get("uid"), row.get("name"), *row.get("aliases", []),
                     *(row.get("ip", []) if kind == "device" else [])]
            if kind == "endpoint":
                names += [row.get("domain"), row.get("ip"), row.get("url")]
            if row.get("domain") and row.get("name"):
                names.append(f"{row['domain']}\\{row['name']}")
            if any((kind, n.casefold()) in self.protected for n in names if isinstance(n, str)):
                return True
        return False

    def _is_weak(self, eid):
        return any(self.view.kind(e) == "device" and not self.view.entities[e][1].get("hostname")
                   and not self.view.entities[e][1].get("uid") for e in self._with_host(eid))

    def touches(self, contradiction, step):
        """Whether a contradiction stands in the way of a step: it is about the step's target or what that lives on,
        or the step destroys what a disputed thing lives on (R22). A disputed "the identity plane is clean" stands in the
        way of every reset, and of changing the directory (device or account) or what lives on it, but not of cutting
        it off."""
        if contradiction["kind"] != "answer":
            near = {step.target, *(self.view.targets[e] for e in self._with_host(self.entity(step)))}
            return bool(near & set(contradiction["entities"])) or self.destroys(step, contradiction["entities"])
        classes = self.action(step).classes
        on_it = any(self.view.targets[e] in contradiction["entities"] for e in self._with_host(self.entity(step)))
        return "credential-reset" in classes or (on_it and "contain" not in classes)

    def two_uids(self, contradiction):
        """The target of the device where all a contradiction says is what intake derived: one hostname was seen with
        two uids. None for anything else, whatever a person says of that device included."""
        if contradiction["kind"] != "listed" or len(contradiction["between"]) != 1:
            return None
        (eid,) = contradiction["between"]
        kind, row = self.view.entities.get(eid, (None, {}))
        if kind != "device" or not (row.get("hostname") and row.get("uid")):
            return None
        first = f"uid: {row['uid'][:200]!r} and "
        derived = all("by" not in said and said.get("at") and said["why"].startswith(first)
                      and _SECOND_UID.fullmatch(said["why"][len(first):])
                      for said in self.record.data.get("contradiction", []) if set(said["between"]) == {eid})
        return self.view.targets[eid] if derived else None

    def is_detail(self, contradiction):
        """Whether a contradiction is about a detail only (a time, a size), by the owner's decision: every row of it
        says kind = "detail", a person confirmed this record, and nothing here shows it to be about which machine or
        account it is, or whether something happened. Anything else holds everything."""
        if self.confirmed_by is None or contradiction["kind"] != "listed":
            return False
        between = contradiction["between"]
        rows = [r for r in self.record.data.get("contradiction", []) if sorted(set(r["between"])) == between]
        if not rows or any(r.get("kind") != "detail" or r["why"].startswith(_TWO_NAMES) for r in rows):
            return False
        # two machines, two accounts: which one
        direct = [self.view.kind(e) for e in between if e in self.view.entities]
        if len(direct) != len(set(direct)):
            return False
        members = [f for f in self.view.recorded if f["id"] in between]
        if any(f["standing"] == "refuted" for f in members):
            return False
        # two findings of one kind that differ in what they are about, how sure they are or how it was done
        for a, b in itertools.combinations(members, 2):
            if a["kind"] == b["kind"] and (set(a["about"]) != set(b["about"]) or a["standing"] != b["standing"]
                                           or a.get("technique") != b.get("technique")):
                return False
        # an account whose name another account also has
        names = {eid: str(row.get("name", "")).rpartition("\\")[2].casefold()
                 for eid, (kind, row) in self.view.entities.items() if kind == "user" and row.get("name")}
        shared = Counter(names.values())
        return not any(shared[names[eid]] > 1 for target in contradiction["entities"]
                       if (eid := self.view.ids.get(target)) in names)

    def goes_at_once(self, contradiction, step):
        """What of R22 does not wait (design 2.6), while harm may be active and only for containment that is wholly
        reversible: where the contradiction is of a detail only, any containment-phase step; and a device intake saw
        under two uids for one hostname is isolated."""
        action = self.action(step)
        if "contain" not in action.classes or action.reversible != "yes" or action.effect == "destructive":
            return False
        if not ((action.phase == "contain" and self.is_detail(contradiction))
                or step.target == self.two_uids(contradiction)):
            return False
        for rule in self.rules:
            if rule["kind"] == "together" and "partial_when" in rule and "then:contradicted" in rule["doubtful"] \
                    and rule["then"] in action.classes:
                holds, asked = rule_book.holds({**rule, "when": rule["partial_when"]}, self.record, self.implied)
                self.consulted.update(asked)
                if holds:
                    return True
        return False

    def waits_for(self, contradiction, step):
        """Whether the contradiction's decision stands before the step (R22)."""
        return self.touches(contradiction, step) and not self.goes_at_once(contradiction, step)

    def destroys(self, step, targets):
        """Whether a step rebuilds or destroys what one of these targets lives on."""
        eid = self.entity(step)
        return eid is not None and bool(set(DESTROYING) & set(self.action(step).classes)) and any(
            self.view.host(e) == eid and self.view.targets[e] in targets for e in self.view.entities)

    def _passes(self, name, step):
        if name == "procedural":
            return self.key_of(step) is not None
        eid, action = self.entity(step), self.action(step)
        if name == "protected":
            return self._is_protected(eid)
        if name == "weak-identity":
            return self._is_weak(eid)
        if name == "unconfirmed":
            return RANK[step.standing] < RANK["confirmed"]
        if name == "irreversible":
            return action.reversible != "yes" or action.effect == "destructive"
        if name == "changing":
            return action.effect != "read-only"
        if name == "contradicted":
            return any(self.waits_for(c, step) for c in self.contradictions)
        if name == "eradication":
            return action.phase == "eradicate"
        if name == "tenant-wide":
            return eid is not None and self.view.kind(eid) == "resource" \
                and str(self.view.entities[eid][1].get("type", "")).casefold() in TENANT_WIDE
        return eid is not None and bool(self.about(eid, name))

    def then_steps(self, rule):
        filters = [w[len("then:"):] for w in rule.get("where", []) if w.startswith("then:")]
        return [step for _, step in sorted(self.steps.items())
                if (rule["then"] == "any" or rule["then"] in self.action(step).classes)
                and all(self._passes(name, step) for name in filters)]

    def _first_findings(self, rule):
        return [w[len("first:"):] for w in rule.get("where", []) if w.startswith("first:")]

    def _first_passes(self, rule, target, action=None):
        eid = self.view.ids.get(target)

        def passes(name):
            if name == "identity-plane":
                return (action is not None and action.domain == "identity") or any(
                    self.view.entities[e][1].get("function") == "directory" for e in self._with_host(eid))
            return eid is not None and bool(self.about(eid, name))

        return all(passes(name) for name in self._first_findings(rule))

    # --- before ---

    def related(self, rule, step):
        """The targets a first step may be on, sorted. None: any target (the relation is the incident)."""
        relate = rule["relate"]
        if relate == "incident":
            return None
        if relate == "same":
            return [step.target]
        if relate == "procedure":
            key = self.key_of(step)
            return [] if key is None else [PROCEDURE + key]
        eid = self.entity(step)
        if eid is None:
            return []
        found = {e for f in self.about(eid, relate) for e in f["about"]}
        if relate == "on":
            found |= {self.view.host(eid)} | {e for e in self.view.entities if self.view.host(e) == eid}
        return sorted(self.view.targets[e] for e in found - {eid, None})

    def firsts(self, rule, step, targets):
        return [other for _, other in sorted(self.steps.items())
                if other.id != step.id and rule["first"] in self.action(other).classes
                and (targets is None or other.target in targets)
                and self._first_passes(rule, other.target, self.action(other))]

    def before_pairs(self, rule):
        for step in self.then_steps(rule):
            # what is itself of the first class is not made to wait for others of it
            if rule["first"] not in self.action(step).classes:
                yield step, self.related(rule, step)

    # --- adding what the rules need ---

    def forbidden(self, action, target):
        """Whether a step would act on, or check, a directory service's own account by itself."""
        eid, found = self.view.ids.get(target), self.library.actions[action]
        return eid is not None and self.view.kind(eid) == "user" \
            and derive.directory_account(self.view.entities[eid][1]) is not None \
            and (found.effect != "read-only" or "verify" in found.classes)

    def leave_the_directory_account(self):
        for key, step in sorted(self.steps.items()):
            if self.forbidden(step.action, step.target):
                self.unmet.add(("R10", key, NOT_ONE_ACCOUNT))
                del self.steps[key]

    def _add(self, action, target, because, standing):
        key = f"{action}@{target}"
        if self.forbidden(action, target):
            self.unmet.add(("R10", key, NOT_ONE_ACCOUNT))
            return False
        if key in self.steps:
            return False
        self.steps[key] = Step(key, action, target, sorted(because), standing, self.done.get(key))
        return True

    def _fits(self, action, target):
        eid = self.view.ids.get(target)
        kind = self.view.kind(eid) if eid is not None else target.partition(":")[0]
        return kind == self.library.actions[action].target

    def _needed(self, rule, name):
        if name not in self.library.actions:
            raise PlanConflict(f"rule {rule['id']} needs the action {name}, which is not available")

    def _ensure(self, rule):
        name, added = rule["ensure"], False
        for step, targets in self.before_pairs(rule):
            if targets is None:
                missing = [] if self.firsts(rule, step, None) else ["incident"]
            else:
                missing = [t for t in targets if self._first_passes(rule, t) and not self.firsts(rule, step, [t])]
            for target in missing:
                self._needed(rule, name)
                if not self._fits(name, target):
                    self.unmet.add((rule["id"], step.id, f"{name} does not apply to {target}"))
                    continue
                eid = self.view.ids.get(target)
                behind = [f for kind in self._first_findings(rule) if kind != "identity-plane"
                          for f in self.about(eid, kind)] if eid else []
                if self._add(name, target, {*step.because, *(f["id"] for f in behind)},
                             strongest([f["standing"] for f in behind], step.standing)):
                    self.ensured.add(f"{name}@{target}")
                    added = True
        return added

    def details_to_ask(self):
        """The contradictions of a detail that stand before nothing a rule gates, and so would be asked of nobody
        though something is changed on what they touch."""
        changing = [s for s in self.steps.values() if self.action(s).effect != "read-only"]
        return [c for c in self.contradictions if self.is_detail(c) and any(self.touches(c, s) for s in changing)
                and not any(self.waits_for(c, s) for s in changing)]

    def asked_of(self, rule):
        """The steps a gate is asked for: those it stands before; for contradictions of a detail alone, the
        hand-over."""
        gated = self.then_steps(rule)
        if "then:contradicted" in rule.get("where", []) and self.details_to_ask():
            return [*gated, *(self.steps[sid] for sid in self.of_class("handover"))]
        return gated

    def informants(self, rule, gated):
        """(action, target) of each step that informs a gate's decision; what can be no step is noted as unmet."""
        found = []
        for name in sorted(rule.get("informed_by", [])):
            if name[:1] == "T" and name[1:5].isdigit():
                self._needed(rule, "hunt")
                found.append(("hunt", f"technique:{name}"))
                continue
            self._needed(rule, name)
            if self.library.actions[name].target == "incident":
                found.append((name, "incident"))
                continue
            if "then:contradicted" in rule.get("where", []):
                wanted = {t for c in self.contradictions if any(self.touches(c, s) for s in self.steps.values())
                          and (c in self.details_to_ask() or any(self.waits_for(c, s) for s in gated))
                          for t in c["entities"]}
            else:
                wanted = {s.target for s in gated}
            targets = sorted(t for t in wanted if self._fits(name, t))
            if not targets:
                self.unmet.add((rule["id"], gated[0].id, f"{name} applies to nothing that this decision is about"))
            found += [(name, target) for target in targets]
        return found

    def add_all(self):
        self.leave_the_directory_account()
        if self.plane_foothold_missing():
            self._hold_resets()
        self._add_needed()
        if self.foothold():
            self._add_hunts()
            self._add_needed()
        self.drop_enabling_unreset()

    def _add_needed(self):
        added = True
        while added:
            added = False
            for rule in self.rules:
                if rule["kind"] == "before" and rule.get("ensure"):
                    added |= self._ensure(rule)
                elif rule["kind"] == "gate" and (gated := self.asked_of(rule)):
                    for name, target in self.informants(rule, gated):
                        added |= self._add(name, target, [], "suspected")
            added |= self._establish()

    # --- research (design 7.9) ---

    def waiting(self):
        """{key: the steps that wait for its approval, sorted by id}, of the keys the plan researches."""
        researched = {self.steps[sid].target for sid in self.of_class(RESEARCH)}
        found = {}
        for sid, step in sorted(self.steps.items()):
            key = self.key_of(step)
            if key is not None and PROCEDURE + key in researched:
                found.setdefault(key, []).append(step)
        return found

    def _establish(self):
        """For what a request would have to leave unknown, the read-only step that asks, before the research."""
        added = False
        for key, steps in sorted(self.waiting().items()):
            research = [sid for sid in self.of_class(RESEARCH) if self.steps[sid].target == PROCEDURE + key]
            for step in steps:
                found = self.facts_of(step.target)
                if not found["missing"]:
                    continue
                target = found["establish"]
                name = next((n for n, a in sorted(self.library.actions.items()) if ESTABLISH in a.classes
                             and target is not None and self._fits(n, target)), None)
                if name is None:
                    self.unmet.add(("R24", step.id, f"no step can establish: {', '.join(found['missing'])}"))
                    continue
                added |= self._add(name, target, [], "suspected")
                if f"{name}@{target}" in self.steps:
                    self.establishing |= {(f"{name}@{target}", sid) for sid in research}
        return added

    def research_reasons(self):
        """A research step, its approval and what establishes for it rest on what the steps that wait for them rest
        on."""
        waiting = self.waiting()
        for key, steps in waiting.items():
            for sid in [*self.of_class(RESEARCH), *self.of_class(APPROVAL)]:
                if self.steps[sid].target == PROCEDURE + key:
                    self.steps[sid] = replace(
                        self.steps[sid], because=sorted({why for s in steps for why in s.because}),
                        standing=strongest([s.standing for s in steps]))

    # --- the foothold ---

    def _plane_named(self):
        """The ids named by what only whoever is in the directory can have done (observed, or found at least
        probably) and by a finding that the directory's own account is taken: where the account that did it, or a
        directory device, would be."""
        named = set()
        for entry in self.record.techniques():
            if entry["id"] in PLANE_TECHNIQUES and entry["standing"] == "observed":
                live, any_finding = derive._of_technique(self.view.recorded, entry)
                if live or not any_finding:
                    named.update(entry.get("on", []), *(f["about"] for f in live))
        for finding in self.view.recorded:
            if RANK.get(finding["standing"], 0) < RANK["probable"]:
                continue
            taken = finding["kind"] in ("compromised", "credential-exposed") and any(
                self.view.kind(e) == "user" and derive.directorys_own(self.view.entities[e][1])
                for e in finding["about"])
            if taken or finding.get("technique") in PLANE_TECHNIQUES:
                named.update(finding["about"])
        return named

    def _contained_on_the_plane(self, named):
        """Whether one of these names an account, other than the directory's own, or a directory device that a step of
        the plan contains. Only that is something to contain on the identity plane."""
        contained = {self.entity(self.steps[key]) for key in self.of_class("contain")}
        for eid in named:
            for other in self._with_host(eid):
                kind, row = self.view.entities[other]
                if other in contained and ((kind == "user" and not derive.called_krbtgt(row))
                                           or (kind == "device" and row.get("function") == "directory")):
                    return True
        return False

    def plane_foothold_missing(self):
        """design 2.6: the identity plane is answered compromised, or the directory's own account is taken, and nothing
        says where the attacker is in it: no
        compromised directory or management device, no privileged account taken over or its credential exposed,
        nothing planted that gives a way in, and no replication, forged ticket or loss of the directory's own account
        that names an account or a directory device to contain."""
        if (self.record.answer("identity_plane_compromised") != "yes"
                and not derive.directory_lost(self.record, self.implied)) \
                or self._contained_on_the_plane(self._plane_named()):
            return False
        for eid, (kind, row) in self.view.entities.items():
            if kind == "device" and row.get("function") in ("directory", "management"):
                found = self.view.compromise(eid)
            elif kind == "user" and row.get("type") in PRIVILEGED and not derive.called_krbtgt(row):
                found = [*self.about(eid, "compromised"), *self.about(eid, "credential-exposed")]
            elif kind == "persistence" and row.get("kind") in PLANE_PERSISTENCE \
                    and self.view.kind(self.view.host(eid)) in ("user", "resource"):
                found = [f for f in self.view.findings
                         if f["kind"] in ("persistence-present", "compromised", "malicious") and eid in f["about"]]
            else:
                continue
            if any(RANK[f["standing"]] >= RANK["probable"] for f in found):
                return False
        return True

    def _hold_resets(self):
        """No credential is reset: each is named as not planned, and so are the verifications of the whole incident's
        resets, which would then verify nothing. The rotation of what the data that left holds stays, behind the
        foothold decision."""
        resets = [key for key in self.of_class("credential-reset") if key not in HELD_ROTATIONS]
        for key in (*resets, *(k for k in self.of_class("second-reset") if k not in HELD_ROTATIONS)):
            self.unmet.add(("R10", key, NO_FOOTHOLD))
            del self.steps[key]
        if not any(step.target == "incident" and self.action(step).phase == "eradicate"
                   for step in self.steps.values()):
            for key in self.of_class("verify"):
                if self.steps[key].target == "incident":
                    del self.steps[key]

    def drop_enabling_unreset(self):
        """An account's disabling is not lifted where nothing resets its credential."""
        reset = {self.steps[key].target for key in self.of_class("credential-reset")}
        for key in self.of_class("lift"):
            step = self.steps[key]
            if step.target.startswith("user:") and step.target not in reset:
                self.unmet.add(("R16", key, "no step resets its credential, so nothing enables it again"))
                del self.steps[key]

    def of_class(self, name):
        return [key for key, step in sorted(self.steps.items()) if name in self.action(step).classes]

    def contained(self):
        """The containment steps that act on something of the record. What is done about the incident as a whole (moving
        a message out of reach) is containment, and cuts the attacker off from nothing the record names."""
        return [key for key in self.of_class("contain") if self.steps[key].target != "incident"]

    def unseen_containment(self):
        """What the attacker can see and no containment can come before, because nothing is contained."""
        return [] if self.contained() else \
            [key for key in self.of_class("attacker-visible") if key not in self.of_class("contain")]

    def foothold(self):
        """Whether the plan has to stop and go back to the hunt: the attacker would see a step and nothing is
        contained, or harm may be active and there is nothing to contain."""
        return bool(self.unseen_containment()) or self.plane_foothold_missing() \
            or (self.record.answer("active_harm") != "no" and not self.contained())

    def hunts(self):
        return [key for key, step in sorted(self.steps.items())
                if step.target.startswith("technique:") and "locate" in self.action(step).classes]

    def _add_hunts(self):
        """The hunts that look for the foothold: those the record's unknowns name, and if the record leads to none at
        all, a fixed list."""
        numbers = {n for row in self.record.data.get("unknown", []) for n in row.get("resolve", [])}
        # looking elsewhere for a technique the record already holds is not looking for the foothold
        seen = {t["id"] for t in self.record.techniques() if t["standing"] == "observed"}
        looking = [key for key in self.hunts() if (number := self.steps[key].target.removeprefix("technique:"))
                   not in seen and self.steps[key].because != [number]]
        if not numbers and not looking:
            numbers = {n for n in FALLBACK_HUNTS if n in self.library.skeletons}
        if self.plane_foothold_missing():
            # the hunts that would have informed the decision before a reset
            numbers |= {n for rule in self.rules if rule["kind"] == "gate" and rule["first"] == "identity-plane"
                        for n in rule.get("informed_by", []) if n[:1] == "T"}
        for number in sorted(numbers):
            if "hunt" not in self.library.actions:
                raise PlanConflict("the action hunt is needed to find the foothold and is not available")
            self._add("hunt", f"technique:{number}", [], "suspected")
        if not self.hunts():
            raise PlanConflict("nothing is identified to contain and there is no hunt to look for it with")

    def verifying_no_reset(self):
        """With no foothold nothing is reset, so a check that an account's credential is dead checks nothing yet."""
        if not self.plane_foothold_missing():
            return []
        reset = {self.steps[key].target for key in self.of_class("credential-reset")}
        return [key for key in self.of_class("verify")
                if self.steps[key].target not in reset and self.steps[key].target.startswith("user:")]

    def foothold_decision(self, graph):
        if not self.foothold():
            return []
        gated = sorted({*self.unseen_containment(),
                        *(key for key in self.steps if key in HELD_ROTATIONS and self.plane_foothold_missing()),
                        *self.verifying_no_reset(),
                        *(key for key, step in self.steps.items()
                          if self.action(step).phase in ("eradicate", "restore", "handover"))})
        graph.add(FOOTHOLD)
        for hunt in self.hunts():
            graph.edge(hunt, FOOTHOLD, "gate", "R10", FOOTHOLD_WHY)
        for key in gated:
            graph.edge(FOOTHOLD, key, "gate", "R10", FOOTHOLD_WHY)
        return [{"id": FOOTHOLD, "question": FOOTHOLD_ASK, "decider": "incident-lead", "why": FOOTHOLD_WHY,
                 "rules": ["R10"], "default": DEFAULT, "informed_by": self.hunts(),
                 "about": sorted({self.steps[key].target for key in gated}),
                 "options": options("foothold", gated)}]

    # --- what is restored ---

    def restore_point(self, graph, decisions):
        """With no bound on when the compromise began, a person chooses before every restore, whatever is said of the
        backups. Adds to the decision a rule made, or makes it."""
        restores = self.of_class("restore")
        if not restores or derive.earliest(self.record) is not None:
            return
        decision = next((d for d in decisions if d["id"] == RESTORE_POINT), None)
        if decision is None:
            graph.add(RESTORE_POINT)
            decision = {"id": RESTORE_POINT, "question": NO_BOUND_ASK, "decider": "system-owner", "why": NO_BOUND_WHY,
                        "rules": ["R14"], "default": DEFAULT, "informed_by": [], "about": [],
                        "options": options("restore-point")}
            decisions.append(decision)
        for key in restores:
            graph.edge(RESTORE_POINT, key, "gate", "R14", NO_BOUND_WHY)
        decision["options"][0]["unblocks"] = sorted({*decision["options"][0]["unblocks"], *restores})
        decision["about"] = sorted({*decision["about"], *(self.steps[key].target for key in restores)})

    # --- what comes back ---

    def device_of(self, step):
        return next((e for e in self._with_host(self.entity(step)) if self.view.kind(e) == "device"), None)

    def place_of(self, step):
        """The device or resource a step is on, or what it is on lives on."""
        return next((e for e in self._with_host(self.entity(step))
                     if self.view.kind(e) in ("device", "resource")), None)

    def on_place(self, place, chosen):
        """The ids of the chosen steps on a device or resource or on anything living on it."""
        return [key for key, step in sorted(self.steps.items()) if self.place_of(step) == place and chosen(step)]

    def isolated(self, place):
        """Whether a step of the plan contains the device or resource itself."""
        return any("contain" in self.action(step).classes and self.entity(step) == place
                   for step in self.steps.values())

    def taken(self, place):
        """Whether anything, however weakly, says the device or resource, or something living on it, is compromised."""
        return any(f["kind"] in HOSTILE and any(e == place or self.view.host(e) == place for e in f["about"])
                   for f in self.view.findings)

    def coming_back(self):
        """(step id, device or resource) of each return or lift on one that is isolated or restricted, or suspected,
        or more, of being compromised."""
        return [(key, place) for key, step in sorted(self.steps.items())
                if set(BACK) & set(self.action(step).classes) and (place := self.place_of(step))
                and (self.isolated(place) or self.taken(place))]

    def drop_unverifiable(self):
        """An isolated or suspected device or resource that nothing verifies is not brought back and nothing on it is
        lifted; what was left out is said."""
        for key, place in self.coming_back():
            if not self.on_place(place, lambda s: "verify" in self.action(s).classes):
                self.unmet.add(("R15", key, f"no step verifies {self.view.targets[place]}, so nothing brings it "
                                            f"back or lifts a measure on it"))
                del self.steps[key]

    def come_back(self, graph):
        """The edges to each return and lift, and a decision where nothing in the plan cleans what comes back."""
        found = {}
        for key, device in self.coming_back():
            contains = self.on_place(device, lambda s: "contain" in self.action(s).classes)
            cleaned = self.on_place(device, lambda s: self.action(s).phase == "eradicate")
            checks = self.on_place(device, lambda s: "verify" in self.action(s).classes)
            if not cleaned:
                node = f"decision:cleared:{self.view.targets[device]}"
                cleaned = [node]
                graph.add(node)
                decision = found.setdefault(node, {
                    "id": node, "question": CLEARED, "decider": "incident-lead", "why": CLEARED_WHY,
                    "rules": ["R13"], "default": DEFAULT, "informed_by": [], "about": [self.view.targets[device]],
                    "options": options("cleared")})
                decision["options"][0]["unblocks"] = sorted({*decision["options"][0]["unblocks"], key, *checks})
                for first in contains:
                    graph.edge(first, node, "rule", "R13", CLEARED_WHY)
                graph.edge(node, key, "gate", "R13", CLEARED_WHY)
            for check in checks:
                for first in (*contains, *cleaned):
                    graph.edge(first, check, "gate" if first in found else "rule", "R15", CLEARED_WHY)
                graph.edge(check, key, "rule", "R15", CLEARED_WHY)
            for first in contains:
                graph.edge(first, key, "rule", "R16", CLEARED_WHY)
        return list(found.values())

    # --- partial containment ---

    def gated(self):
        """The ids of the steps a rule's gate puts a decision directly before."""
        return {step.id for rule in self.rules if rule["kind"] == "gate" for step in self.then_steps(rule)}

    def doubts(self, rule):
        """{step id: its doubt} for each member of a together rule that is held out: harm may be active, a decision
        stands in front of the step, and what the decision is about is a doubt the rule names. A suspicion alone is
        not one; neither is content below a minimum status, nor protection: the whole move waits for those."""
        if "partial_when" not in rule:
            return {}
        holds, asked = rule_book.holds({**rule, "when": rule["partial_when"]}, self.record, self.implied)
        self.consulted.update(asked)
        if not holds:
            return {}
        gated, out = self.gated(), {}
        for step in self.then_steps(rule):
            found = sorted(name.removeprefix("then:") for name in rule["doubtful"]
                           if self._passes(name.removeprefix("then:"), step))
            if found and step.id in gated:
                out[step.id] = ", ".join(found)
        return out

    def shown_held(self, held, members):
        warning = PARTIAL
        if any(self.tier(self.steps[s]) == "identity" for s in held) \
                and any(self.tier(self.steps[m]) == "machines" for m in members):
            warning += HELD_ACCOUNT
        return [{"step": sid, "doubt": held[sid]} for sid in sorted(held)], warning

    def hold_out(self, graph, groups, held):
        """A held-out step follows the whole group; every reset, every other step the attacker can see, every rebuild
        and the settling of scope wait for it."""
        later = sorted({*self.of_class("credential-reset"), *self.of_class("rebuild"),
                        *(s for s in self.of_class("attacker-visible") if s not in self.of_class("contain"))})
        if f"decision:{SCOPE}" in graph.nodes():
            later.append(f"decision:{SCOPE}")
        for sid in sorted(held):
            for other in later:
                graph.edge(sid, other, "rule", "R07", PARTIAL)

    def after_the_group(self, graph, groups, held):
        group = groups.get("containment")
        for sid in sorted(held):
            for member in sorted(group["members"] if group else ()):
                graph.edge(member, sid, "group", group["rule"], group["why"])

    # --- the graph ---

    def groups(self, graph, held):
        groups, member_of = {}, {}
        for rule in (r for r in self.rules if r["kind"] == "together"):
            doubts = self.doubts(rule)
            held.update(doubts)
            members = [s.id for s in self.then_steps(rule) if s.id not in doubts]
            if not members:
                continue
            name = rule["group"]
            group = groups.setdefault(name, {"members": set(), "window": rule["window"], "why": rule["why"],
                                             "rule": rule["id"]})
            if "fallback" in rule:
                group["fallback"] = (rule["fallback"], rule["warning"])
            for member in members:
                if member_of.setdefault(member, name) != name:
                    raise PlanConflict(f"{member} is in two groups, {member_of[member]} and {name} "
                                       f"(rule {rule['id']})")
            group["members"].update(members)
        for name, group in sorted(groups.items()):
            graph.add(f"group:{name}")
            for member in sorted(group["members"]):
                graph.edge(f"group:{name}", member, "group", group["rule"], group["why"])
        return groups, member_of

    def before_edges(self, graph, member_of):
        for first, then in sorted(self.establishing):
            if first in self.steps and then in self.steps:
                graph.edge(first, then, "rule", "R24", ESTABLISH_WHY)
        for rule in (r for r in self.rules if r["kind"] == "before"):
            for step, targets in self.before_pairs(rule):
                for first in self.firsts(rule, step, targets):
                    group = member_of.get(step.id)
                    if group is not None and member_of.get(first.id) == group:
                        raise PlanConflict(f"rule {rule['id']} orders {first.id} before {step.id}, which are one "
                                           f"move in the group {group}")
                    kind = "ensure" if first.id in self.ensured else "rule"
                    graph.edge(first.id, step.id, kind, rule["id"], rule["why"])

    def keep_and_check(self, graph):
        """What would keep or verify comes before or after what it keeps or verifies, whether or not a rule says so
        (R05, R15): before a removal or the destroying of a disk, whatever preserves anything durable of its target or
        of what that lives on, and the logs of there or of the incident; before a disk is destroyed, also what
        preserves anything living on it; after an eradication, every verification of its target or of what it lives
        on."""
        def reached(key):
            step = self.steps[key]
            return {step.target, *(self.view.targets[e] for e in self._with_host(self.entity(step)))}

        for key, step in sorted(self.steps.items()):
            action, eid = self.action(step), self.entity(step)
            if {"remove", "destroys-disk"} & set(action.classes):
                places, place = self._with_host(eid), self.view.host(eid) or eid
                for first, other in sorted(self.steps.items()):
                    classes, on = self.action(other).classes, self.entity(other)
                    logs = "preserve-logs" in classes and (other.target == "incident" or (on and on == place))
                    durable = "preserve-durable" in classes and "preserve-logs" not in classes and (
                        on in places or ("destroys-disk" in action.classes and eid in self._with_host(on)))
                    if first != key and (logs or (durable and on is not None)):
                        graph.edge(first, key, "rule", "R05", KEPT_WHY)
            if set(BACK) & set(action.classes):
                # a verification of the whole incident's changes is of everything that comes back (R15)
                for check in self.of_class("verify"):
                    if self.steps[check].target == "incident":
                        graph.edge(check, key, "rule", "R15", CHECKED_WHY)
            if action.phase == "eradicate":
                for check in self.of_class("verify"):
                    if check != key and self.steps[check].target in reached(key):
                        graph.edge(key, check, "rule", "R15", CHECKED_WHY)

    def _kept_of(self, target):
        """The steps that keep something of a target or of what it lives on."""
        places = {target, *(self.view.targets[e] for e in self._with_host(self.view.ids.get(target)))}
        return [key for key, step in sorted(self.steps.items()) if step.target in places
                and {"preserve-volatile", "preserve-durable", "preserve-logs"} & set(self.action(step).classes)]

    def _rests_on(self, steps):
        """What the steps rest on, in ids and standings: no text of a source is quoted."""
        findings = {f["id"]: f for f in self.view.findings}
        found = set()
        for why in {why for step in steps for why in step.because}:
            finding = findings.get(why)
            if finding is None:
                continue
            if finding["basis"] == "inferred" and why not in {f["id"] for f in self.view.recorded}:
                found.add(f"an implied {finding['kind']} ({finding['standing']}) from {', '.join(finding['from'])}")
            else:
                found.add(f"{why} ({finding['standing']})")
        return "; ".join(sorted(found)) or "no finding, only a technique of the record"

    def _places(self, rule, gated, informants):
        """(decision node, contradiction or None, the steps behind it, what informs it) for one gate."""
        if "then:unconfirmed" in rule.get("where", []) and "then:contradicted" not in rule.get("where", []):
            # one question for each thing, so that it can be answered when its own evidence is in
            for target in sorted({s.target for s in gated}):
                yield (f"decision:{rule['first']}:{target}", None, [s for s in gated if s.target == target],
                       [*(f"{a}@{t}" for a, t in informants), *self._kept_of(target)])
            return
        if "then:contradicted" not in rule.get("where", []):
            yield f"decision:{rule['first']}", None, gated, [f"{a}@{t}" for a, t in informants]
            return
        alone = self.details_to_ask()
        for contradiction in self.contradictions:
            entities = contradiction["entities"]
            if contradiction in alone:
                # asked before the hand-over, so that it is not closed over in silence
                steps = [self.steps[sid] for sid in self.of_class("handover")]
            else:
                steps = [s for s in gated if self.waits_for(contradiction, s)]
            if steps or contradiction in alone:
                yield (f"decision:{contradiction['id']}", contradiction, steps,
                       [f"{a}@{t}" for a, t in informants if a == "hunt" or t in (*entities, "incident")])

    def decisions(self, graph):
        found = {}
        for rule in (r for r in self.rules if r["kind"] == "gate"):
            gated = self.asked_of(rule)
            if not gated:
                continue
            for node, contradiction, steps, informed in self._places(rule, gated, self.informants(rule, gated)):
                question = rule["question"] if contradiction is None else \
                    f"The record contradicts itself. {rule['question']}" \
                    f"{DETAIL_ASK if self.is_detail(contradiction) else ''}"
                if contradiction is None and node.startswith(f"decision:{rule['first']}:"):
                    self.asked_each.add(node)
                    question += f" It rests on: {self._rests_on(steps)}."
                decision = found.setdefault(node, {
                    "question": question, "decider": rule["decider"], "why": rule["why"], "rules": set(),
                    "unblocks": set(), "informed_by": set(), "one_step": [], "contradiction": contradiction,
                    "first": rule["first"]})
                decision["rules"].add(rule["id"])
                decision["unblocks"].update(s.id for s in steps)
                decision["informed_by"].update(informed)
                decision["one_step"].append(rule.get("one_step_when_small", False))
                graph.add(node)
                for step in steps:
                    graph.edge(node, step.id, "gate", rule["id"], rule["why"])

        out = []
        for node, decision in sorted(found.items()):
            scope, one_step = node == f"decision:{SCOPE}", False
            if scope:
                is_small, asked = small(self.record, self.view.findings, self.library)
                self.consulted.update(asked)
                one_step = is_small and all(decision["one_step"])
                if not one_step:
                    # scope is settled when every locate step is closed
                    decision["informed_by"].update(key for key, step in self.steps.items()
                                                   if "locate" in self.action(step).classes)
            if not one_step:
                for informant in sorted(decision["informed_by"]):
                    graph.edge(informant, node, "gate", min(decision["rules"]), decision["why"])
            about = {self.steps[sid].target for sid in decision["unblocks"]}
            if decision["contradiction"] in self.details_to_ask():
                about = set(decision["contradiction"]["entities"])
            shown = {"id": node, "question": decision["question"], "decider": decision["decider"],
                     "about": sorted(about),
                     "why": decision["why"], "rules": sorted(decision["rules"]), "default": DEFAULT,
                     "informed_by": sorted(decision["informed_by"]),
                     "options": options("contradiction" if decision["contradiction"] else decision["first"],
                                        sorted(decision["unblocks"]))}
            if scope:
                shown["one_step"] = one_step
                if one_step:
                    shown["reopens_on"] = REOPENS
            if decision["contradiction"]:
                shown["contradiction"] = decision["contradiction"]["id"]
            out.append(shown)
        return out

    def ask_last(self, graph, decisions):
        """A question about an eradication or a restore on what is not confirmed comes after scope is settled, when the
        evidence is in. One that stands before a containment step keeps its early place: scope waits for what is held
        out, and would wait for itself."""
        scope = f"decision:{SCOPE}"
        if scope not in graph.nodes():
            return
        for decision in decisions:
            if decision["id"] not in self.asked_each:
                continue
            phases = {self.action(self.steps[sid]).phase for sid in decision["options"][0]["unblocks"]}
            if phases & {"eradicate", "restore"} and "contain" not in phases:
                graph.edge(scope, decision["id"], "gate", min(decision["rules"]), decision["why"])

    def tier(self, step):
        """Where a containment step comes when containment cannot all happen at once (R07)."""
        eid = self.entity(step)
        kind = self.view.kind(eid) if eid is not None else None
        domain = self.action(step).domain
        if domain == "identity" or kind == "user":
            return "identity"
        if domain == "network" or kind == "endpoint":
            return "network"
        return "machines"

    def shown_groups(self, groups, held):
        out = []
        for name, group in sorted(groups.items()):
            shown = {"id": name, "members": sorted(group["members"]), "window": group["window"], "why": group["why"],
                     "rule": group["rule"], "partial": False, "held_out": []}
            if name == "containment" and held:
                shown["partial"] = True
                shown["held_out"], shown["warning"] = self.shown_held(held, shown["members"])
            if "fallback" in group:
                order, warning = group["fallback"]
                shown["if_not_at_once"] = {"warning": warning, "order": [
                    {"tier": tier, "steps": [m for m in shown["members"] if self.tier(self.steps[m]) == tier]}
                    for tier in order]}
            out.append(shown)
        return out

    def confirm(self, confirmed):
        """The record's confirmation is the doing of the step that asks for it."""
        for step in self.steps.values():
            if "confirm-record" in self.action(step).classes:
                step.done = None if confirmed is None else dict(confirmed)

    def repeat(self, graph, drawn):
        """Done steps that something not done should have preceded: they are planned again (R23)."""
        before = {}
        for first, then in drawn:
            before.setdefault(then, set()).add(first)
        repeated = []
        for node in graph.order():
            step = self.steps.get(node)
            if step is None or step.done is None:
                continue
            if any(other not in self.steps or self.steps[other].done is None for other in before.get(node, ())):
                step.done = None
                repeated.append(node)
        return sorted(repeated)


def end_of(name):
    """The node a group is left by."""
    return f"group:{name}:done"


def close_groups(graph, groups, said_done=()):
    """Make every group one move without writing every pair: what precedes any member precedes the group's node, which
    precedes each member; each member precedes the group's end node, and what follows any member hangs from there. Kept
    beside that: a decision directly before a member, which is about that step, and what a rule drew before a step the
    record says is done, which is how it is judged whether it was done in order (R23). A circle this makes is left for
    the caller to find. groups: {name: the member ids}. Calling it again, after more edges, is safe."""
    member_of = {member: name for name, members in groups.items() for member in members}
    for name, members in sorted(groups.items()):
        graph.add(end_of(name))
        for member in sorted(members):
            rule, _, why = graph.why(f"group:{name}", member)[0]
            graph.edge(member, end_of(name), "group", rule, why)
    for first, then in graph.pairs():
        source, target = member_of.get(first), member_of.get(then)
        if (source is None and target is None) or first == f"group:{target}" or then == f"group:{source}:done" \
                or (source is not None and source == target):
            continue
        start = first if source is None else end_of(source)
        end = then if target is None else f"group:{target}"
        if start != end:
            for rule, kind, why in graph.why(first, then):
                graph.edge(start, end, kind, rule, why)
        if then not in said_done and not (target is not None and first.startswith("decision:")):
            graph.drop(first, then)


def apply(steps, record, library, rules, implied, contradictions, protected, confirmed=None, store=None,
          labels=None):
    """Ordered. The steps handed in are not changed. A circle raises PlanConflict. confirmed: what is said of the
    record's confirmation, or None. store: where a trusted procedure comes from (None: nowhere). labels: {step id:
    (effect, reversible)} as approved procedures raised them."""
    work = _Order(steps, record, library, rules, implied, contradictions, protected, store, labels)
    work.confirmed_by = confirmed
    work.add_all()
    work.drop_unverifiable()
    work.research_reasons()
    graph = Graph()
    for key in sorted(work.steps):
        graph.add(key)
    held = {}
    groups, member_of = work.groups(graph, held)
    work.before_edges(graph, member_of)
    decisions = sorted([*work.decisions(graph), *work.come_back(graph), *work.foothold_decision(graph)],
                       key=lambda d: d["id"])
    work.ask_last(graph, decisions)
    work.restore_point(graph, decisions)
    work.keep_and_check(graph)
    decisions.sort(key=lambda d: d["id"])
    work.hold_out(graph, groups, held)
    # the edges the rules themselves drew, before a group made them everyone's
    drawn = {(e["from"], e["to"]) for e in graph.edges() if not e["from"].startswith("group:")}
    work.after_the_group(graph, groups, held)
    if cycle := graph.cycle():
        raise graph.conflict(cycle)
    close_groups(graph, {name: group["members"] for name, group in groups.items()}, work.done)
    if cycle := graph.cycle():
        raise graph.conflict(cycle)
    if confirmed is not None:
        work.confirm(confirmed)
    repeated = work.repeat(graph, drawn)
    return Ordered(steps=[work.steps[key] for key in sorted(work.steps)], decisions=decisions,
                   groups=work.shown_groups(groups, held),
                   no_group=None if "containment" in groups or not held else
                   dict(zip(("held_out", "warning"), work.shown_held(held, []))), graph=graph, consulted=sorted(work.consulted),
                   repeated=repeated, said_done=set(work.done),
                   unmet=[{"rule": r, "step": s, "why": w} for r, s, w in sorted(work.unmet)],
                   protected={key for key, step in work.steps.items() if work._is_protected(work.entity(step))},
                   wide={key for key, step in work.steps.items() if work._passes("tenant-wide", step)},
                   procedures={key: [s.id for s in found] for key, found in work.waiting().items()},
                   details={c["id"] for c in work.contradictions if work.is_detail(c)})
