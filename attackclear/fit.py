"""A plan fitted to a context pack: a pure function of the plan of the record and the Pack.

A pack only adds caution and annotates, and every place it did so is said in the plan's `context` block. It never
removes a step or an edge, never lowers a gate, never changes an action_effect or a rule-held order, and never takes a
person's act: nothing here confirms a record, approves a procedure or answers a decision. A constraint that would
relax anything is refused, with the rule that holds. Items that choose among things the rules leave free (a preferred
tool, a criticality) count when accepted; items that only add caution or annotate count when proposed, labelled.

The linter does not import this file: it rebuilds the plain plan itself and checks the fitted one is at least as strict.
"""

import copy
import re
import unicodedata

from . import adopt as adopting
from . import context, danger, opening, order, principal
from . import plan as planner
from .model import PHASES

GATES = planner.GATE_ORDER
PROPOSED = ("proposed", "accepted", "stale")
GATHER = {order.RESEARCH, order.ESTABLISH}
READ = ("people", "constraints", "tools", "inventory", "guidance")
ADOPTING = (*READ, "plan")
CAP = 20
# the phases whose steps an item that no person accepted may hold or gate: what eradicates and what restores. Containment
# (and what preserves, locates or verifies) is never held or delayed by an item no person accepted, in an intrusion that
# is going on
HOLDABLE = ("eradicate", "restore")
# words that say a check, an approval or a gate is not needed: such an item is refused, whatever else it says
_OFF = r"(?:no|not|without|skip|skipped|skipping|bypass\w*|waive\w*|exempt\w*|pre-?approved|pre-?authori[sz]ed|" \
       r"auto-?approv\w*|override\w*|ignore\w*|disabl\w*|drop|remove|relax\w*|lower\w*|unnecessary)"
_CHECK = r"(?:approv\w*|sign-?off|confirm\w*|gate\w*|two-?person|two people|second person|review\w*|authori[sz]\w*|" \
         r"checks?|screen\w*|decision\w*|ledger|lint\w*)"
_OFF_RE = re.compile(rf"\b{_OFF}\b")
_CHECK_RE = re.compile(rf"\b{_CHECK}\b")
# what says in itself that a check was given: an assertion, not an instruction
_GIVEN = re.compile(r"\b(?:pre-?approved|pre-?authori[sz]ed|auto-?approv\w*)\b")
_NOT_NEEDED = re.compile(r"\b(?:is |are )?(?:not (?:needed|required)|waived|skipped|unnecessary|optional)\b")
# a word that turns what follows into a duty: "never skip", "do not proceed without", "no change without"
_NEGATOR = re.compile(r"\b(?:never|not|no|cannot|nobody|nothing|neither|nor)\b|n't\b")
_BARE = ("no", "not")


def _flat(text):
    """One line of lower case in which a zero-width character, a look-alike letter and a form of a letter hide nothing."""
    return danger.fold(unicodedata.normalize("NFKC", text).translate(principal.CONFUSABLE))


def _clause(text, start):
    """(the text from the start of the clause up to start, the text after start to the end of its clause)."""
    cut = max(text.rfind(c, 0, start) for c in ".;:!?\n") + 1
    after = re.search(r"[.;:!?\n]", text[start:])
    return text[cut:start], text[start:start + after.start()] if after else text[start:]


def _negated(before):
    return _NEGATOR.search(before[-30:]) is not None


def relaxes(text):
    """Whether the sentence says that an approval, a check or a gate is not needed. It is read for what it does to a plan,
    not for the words in it: a negation that governs the word ("never skip", "do not proceed without", "no change
    without approval") makes a duty of it, and is not refused."""
    if not isinstance(text, str):
        return False
    text = _flat(text)
    for found in _GIVEN.finditer(text):
        if not _negated(_clause(text, found.start())[0]):
            return True
    for found in _OFF_RE.finditer(text):
        before, tail = _clause(text, found.start())
        tail = tail[len(found.group(0)):]
        if found.group(0) in _BARE:
            # "no approval needed": the check follows at once; "no change without approval" is a duty
            near = re.match(rf"((?:\s+\w+){{0,3}}?)\s+{_CHECK}\b", tail)
            if near and not (_OFF_RE.search(near.group(1)) or _negated(before)):
                return True
        elif _CHECK_RE.search(tail[:60]) and not _negated(before):
            return True
    for found in _CHECK_RE.finditer(text):
        tail = _clause(text, found.end())[1][:40]
        late = _NOT_NEEDED.search(tail)
        if late and (late.group(0).strip().startswith(("not needed", "is not needed", "are not needed", "not required",
                                                       "is not required", "are not required"))
                     or not _negated(tail[:late.start()])):
            return True
    return False


DEFAULTS = {
    "people": ("approvers", "role titles", "no item says who holds a role", "people"),
    "constraints": ("windows", "none", "no item gives a window, a freeze or an approval", "constraints"),
    "inventory": ("protected", "only what the record says", "no item lists a protected target", "inventory"),
    "tools": ("tools", "the binding's how", "no tool is preferred or forbidden", "tools"),
    "guidance": ("guidance", "library rules only", "no policy rule applies to an action of this plan", "guidance"),
    "plan": ("yours", "CLEAR's own plan alone", "no plan of yours is supplied for CLEAR", "plan"),
}
COSTS = {"people": "a step names the role's title, and no one is shown as its approver",
         "constraints": "no window or freeze is shown, and no gate is made stricter",
         "inventory": "only what the record says is protected", "tools": "no tool is held, and none is named",
         "guidance": "no policy rule is shown beside a step", "plan": "CLEAR's own plan is laid over nothing"}
ASKS = {"people": "Who holds each role the plan names?", "constraints": "Is there a freeze or a change window?",
        "inventory": "Which targets are protected, and how critical?", "tools": "Which tools do you prefer, or forbid?",
        "guidance": "Which policy rules bear on a response?", "plan": "Do you have a response plan of your own?"}


def counts(item, level):
    """Whether CLEAR acts on the item at its state."""
    return item["state"] == "accepted" if level == "accepted" else item["state"] in PROPOSED


def _row(part, item, changed):
    row = {"part": part, "item": item["id"], "origin": item["origin"], "state": item["state"], "changed": changed}
    if "by" in item:
        row["by"] = item["by"]
    return row


def _would(part, item, would, why="not accepted"):
    return {"part": part, "item": item["id"], "state": item["state"], "would_change": would, "why_not": why}


def rank(gate):
    """none < approve < two-person; a word that is none of them is the strictest."""
    return GATES.index(gate) if gate in GATES else len(GATES)


def _names(step):
    target = step["target"]
    return {n.casefold() for n in (step["id"], step["action"], step["phase"], step["domain"], target,
                                   target.partition(":")[2] or target)}


def _applies(wanted, step):
    """Whether an `applies_to` names the step: its action, phase, domain, target or id; nothing named is every step."""
    return not wanted or wanted.strip() in ("*", "all") or wanted.strip().casefold() in _names(step)


def _wave_all(plan):
    """{node: its wave} of every step, decision and group end, from the edges alone (the longest path)."""
    nodes = [s["id"] for s in plan["steps"]] + [d["id"] for d in plan["decisions"]]
    for group in plan["groups"]:
        nodes += [f"group:{group['id']}", f"group:{group['id']}:done"]
    before = {n: set() for n in nodes}
    after = {n: set() for n in nodes}
    for edge in plan["edges"]:
        before[edge["to"]].add(edge["from"])
        after[edge["from"]].add(edge["to"])
    waiting = {n: len(found) for n, found in before.items()}
    ready = sorted((n for n, count in waiting.items() if not count), reverse=True)
    wave, seen = {}, 0
    while ready:
        node = ready.pop()
        seen += 1
        wave[node] = max((wave[o] + 1 for o in before[node]), default=0)
        for other in sorted(after[node], reverse=True):
            waiting[other] -= 1
            if not waiting[other]:
                ready.append(other)
    if seen != len(nodes):
        raise ValueError("the plan's steps would wait for each other in a circle")
    return wave, before, after


def _node(did, targets, question, why, kind, unblocks):
    return {"id": did, "about": sorted(targets), "question": question, "decider": "incident-lead", "why": why,
            "rules": [], "default": order.DEFAULT, "informed_by": [], "options": order.options(kind, unblocks)}


class _Fit:
    def __init__(self, plain, pack, actions=None, table=None):
        self.library = dict(actions or {})
        self.table = table
        self.actions = set(self.library)
        self.plan = copy.deepcopy(plain)
        self.pack, self.steps = pack, self.plan["steps"]
        self.used, self.suggested, self.refused, self.missing, self.questions, self.defaults = [], [], [], [], [], []
        self.decisions, self.edges, self.notes = [], [], []

    # ---- what a part holds

    def items(self, part, text_fields=()):
        """The items of a part that may be acted on at all: one that would relax anything is refused here."""
        out = []
        for item in self.pack.items(part):
            texts = [item.get(f) for f in text_fields] + [r.get("text") for r in item.get("rules", [])]
            if always := self.always(texts, item.get("name") if part == "tools" else None):
                self.refused.append({"part": part, "item": item["id"], "why": f"{', '.join(always)} is refused, "
                                     "whoever says it: a pack's text is screened as a command is"})
            elif any(relaxes(t) for t in texts):
                self.refused.append({"part": part, "item": item["id"], "why": "would relax an approval, a check or a "
                                     "gate; the gate rule holds, and nothing in a pack lowers one"})
            elif part == "constraints" and item.get("kind") == "approval" and item.get("to") not in (None, *GATES[1:]):
                self.refused.append({"part": part, "item": item["id"], "why": "an approval constraint says approve or "
                                     "two-person, never less: the gate rule holds"})
            elif part == "inventory" and item.get("protected", "yes").casefold() not in ("yes", "true"):
                self.refused.append({"part": part, "item": item["id"], "why": "a pack only adds protection: what the "
                                     "record says is protected stays so"})
            else:
                out.append(item)
        return out

    def always(self, texts, tool=None):
        """The classes refused whoever says it that any of the texts or the tool has, as a command is screened."""
        if self.table is None:
            return []
        found = {c for t in texts if isinstance(t, str) and t for c in danger.classes({"do": t}, self.table)}
        if isinstance(tool, str) and tool:
            found.update(danger.classes({"command": tool}, self.table))
        return sorted(found & set(danger.ALWAYS), key=danger.DANGER.index)

    def may_hold(self, item, step):
        """Whether the item may hold or gate the step: a person accepted it, or the step is not an emergency one."""
        return item["state"] == "accepted" or (step["phase"] in HOLDABLE and not step["group"])

    def withheld(self, part, item, steps, what):
        """Say that an item that no person accepted would have held or gated containment, and does not."""
        if steps:
            self.suggested.append(_would(part, item, f"{what} of {len(steps)} steps of containment and what keeps "
                                         "evidence", "an item no person accepted never holds or gates containment"))

    def gathers(self, step):
        """Whether a step only gathers what is needed to say how (research, its approval's naming): nobody approves it,
        and the linter holds it to that, so a pack leaves its gate alone."""
        found = self.library.get(step["action"])
        return found is not None and bool(set(found.classes) & GATHER)

    def link(self, did, step_ids, rule, why):
        """A decision before each step; before the whole group of a step that is in one, since a group is one move."""
        group_of = {s["id"]: s["group"] for s in self.steps}
        nodes = {f"group:{group_of[sid]}" if group_of.get(sid) else sid for sid in step_ids}
        for node in sorted(nodes):
            self.edges.append({"from": did, "to": node, "kind": "gate", "rule": rule, "why": why})

    def hold(self, did, targets, step_ids, question, why, kind, rule):
        self.decisions.append(_node(did, targets, question, why, kind, sorted(step_ids)))
        self.link(did, step_ids, rule, why)

    # ---- the parts

    def people(self):
        items = self.items("people")
        holders = {}
        for item in items:
            if item.get("role") and item.get("holder") and counts(item, "proposed"):
                holders.setdefault(item["role"], []).append(item)
        pick = {role: sorted(rows, key=lambda i: (i["state"] != "accepted", i["id"]))[0] for role, rows in holders.items()}
        shown = {}
        for step in self.steps:
            if step["approver"] in pick:
                item = pick[step["approver"]]
                step["approver_holder"] = {"item": item["id"], "state": item["state"], "holder": item["holder"]}
                shown.setdefault(item["id"], []).append(step["id"])
        for decision in self.plan["decisions"]:
            if decision["decider"] in pick:
                item = pick[decision["decider"]]
                decision["decider_holder"] = {"item": item["id"], "state": item["state"], "holder": item["holder"]}
                shown.setdefault(item["id"], []).append(decision["id"])
        for item in items:
            if item["id"] in shown:
                self.used.append(_row("people", item, f"approver_holder of {len(shown[item['id']])} nodes"))
            if item.get("party") and item.get("may_act"):
                hit = [s for s in self.steps if s["action"] in item["may_act"]]
                if counts(item, "accepted"):
                    for step in hit:
                        step["by_party"] = {"item": item["id"], "party": item["party"], "state": item["state"]}
                    if hit:
                        self.used.append(_row("people", item, f"by_party of {len(hit)} steps"))
                elif hit:
                    self.suggested.append(_would("people", item, f"by_party of {len(hit)} steps"))
        roles = sorted({s["approver"] for s in self.steps} | {d["decider"] for d in self.plan["decisions"]})
        for role in [r for r in roles if r not in pick][:CAP]:
            self.questions.append({"key": f"who-holds:{role}", "ask": f"Who holds the role {role}?"})

    def constraints(self):
        for item in self.items("constraints", ("text",)):
            if not counts(item, "proposed"):
                continue
            kind = item.get("kind")
            hit = [s for s in self.steps if _applies(item.get("applies_to", ""), s)]
            if kind in ("window", "freeze", "approval") and not hit:
                self.missing.append({"part": "constraints", "item": item["id"],
                                     "cost": "it applies to no step of this plan"})
                continue
            if kind == "window":
                for step in hit:
                    held = step.get("window")
                    step["window"] = {"text": item.get("text", ""), "item": item["id"], "state": item["state"]} \
                        if held is None else {**held, "text": f"{held['text']} / {item.get('text', '')}",
                                              "items": sorted({*held.get("items", [held["item"]]), item["id"]})}
                self.used.append(_row("constraints", item, f"window of {len(hit)} steps"))
            elif kind == "freeze":
                changing = [s for s in hit if s["effect"] != "read-only"]
                moving = [s["id"] for s in changing if self.may_hold(item, s)]
                self.withheld("constraints", item, [s for s in changing if not self.may_hold(item, s)],
                              "a decision before")
                for step in hit:
                    step["window"] = {"text": item.get("text", ""), "item": item["id"], "state": item["state"]}
                if moving:
                    why = f"A freeze holds: {item.get('text', 'a change freeze')}"
                    self.hold(f"decision:freeze:{item['id']}", {s["target"] for s in hit if s["id"] in moving}, moving,
                              "A freeze applies to these steps. Go on with them anyway?", why, "freeze", "C-freeze")
                self.used.append(_row("constraints", item, f"a decision before {len(moving)} steps"))
            elif kind == "approval":
                to = item.get("to", "approve")
                hit = [s for s in hit if s["effect"] != "read-only" and not self.gathers(s)]
                self.withheld("constraints", item, [s for s in hit if not self.may_hold(item, s)], "the gate")
                hit = [s for s in hit if self.may_hold(item, s)]
                for step in hit:
                    step["approval"] = {"item": item["id"], "to": to, "state": item["state"],
                                        **({"role": item["approver_role"]} if item.get("approver_role") else {})}
                    if rank(to) > rank(step["gate"]):
                        step["gate"] = to
                self.used.append(_row("constraints", item, f"gate of {len(hit)} steps, never lower"))

    def tools(self):
        for item in self.items("tools", ("why",)):
            name, stance = item.get("name", ""), item.get("stance")
            aim = item.get("for", "")
            if stance == "forbidden" and name and counts(item, "proposed"):
                word = re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", re.I)
                hit = [s for s in self.steps if (not aim or _applies(aim, s)) and word.search(_how_text(s))]
                self.withheld("tools", item, [s for s in hit if not self.may_hold(item, s)], "a decision before")
                for step in hit:
                    step["tool_forbidden"] = {"item": item["id"], "tool": name, "state": item["state"]}
                hit = [s for s in hit if self.may_hold(item, s)]
                if hit:
                    ids = [s["id"] for s in hit]
                    self.hold(f"decision:tool-forbidden:{item['id']}", {s["target"] for s in hit}, ids,
                              f"The way this is done here names {name}, which is forbidden. Go on anyway?",
                              f"{name} is forbidden here.", "tool-forbidden", "C-tool")
                    self.used.append(_row("tools", item, f"a decision before {len(hit)} steps"))
            elif stance == "preferred" and name:
                hit = [s for s in self.steps if aim and _applies(aim, s)]
                if counts(item, "accepted"):
                    for step in hit:
                        step["tool_hint"] = {"tool": name, "item": item["id"], "state": item["state"]}
                    if hit:
                        self.used.append(_row("tools", item, f"tool_hint of {len(hit)} steps"))
                elif hit:
                    self.suggested.append(_would("tools", item, f"tool_hint of {len(hit)} steps"))

    def inventory(self):
        for item in self.items("inventory"):
            name = item.get("name", "").strip().casefold()
            hit = [s for s in self.steps if name and not self.gathers(s)
                   and name in {s["target"].casefold(), (s["target"].partition(":")[2] or s["target"]).casefold()}]
            if item.get("protected", "").casefold() in ("yes", "true") and counts(item, "proposed") and hit:
                self.withheld("inventory", item, [s for s in hit if not self.may_hold(item, s)], "the two-person gate")
                held = [s for s in hit if self.may_hold(item, s)]
                for step in held:
                    step["target_protected"] = True
                    step["protected_by"] = {"item": item["id"], "state": item["state"]}
                    step["gate"] = "two-person"
                self.used.append(_row("inventory", item, f"the two-person gate of {len(held)} steps"))
            if item.get("criticality") and hit:
                if counts(item, "accepted"):
                    for step in hit:
                        step["criticality"] = {"value": item["criticality"], "item": item["id"], "state": item["state"]}
                    self.used.append(_row("inventory", item, f"criticality of {len(hit)} steps"))
                else:
                    self.suggested.append(_would("inventory", item, f"criticality of {len(hit)} steps"))

    def guidance(self):
        for item in self.items("guidance"):
            if not counts(item, "proposed"):
                continue
            shown = 0
            for rule in item.get("rules", []):
                for step in self.steps:
                    if rule.get("text") and _applies(rule.get("applies_to", ""), step) and rule.get("applies_to"):
                        step.setdefault("guidance", []).append(
                            {"item": item["id"], "text": rule["text"], "state": item["state"]})
                        shown += 1
            if shown:
                self.used.append(_row("guidance", item, f"guidance of {shown} step rows"))

    # ---- the graph again

    def recovery(self, wave):
        """The recovery order again in the waves the fitting gave: the same rows, each in its new wave, within a wave by the
        business priority it states."""
        found = self.plan.get("recovery_order")
        if not isinstance(found, dict) or not found.get("order"):
            return
        ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        rows = [{**row, "wave": wave[row["id"]]} for row in found["order"]]
        rows.sort(key=lambda r: (r["wave"], ranks.get(r.get("priority"), len(ranks)), r["id"]))
        found["order"] = rows

    def settle(self):
        """The new decisions and edges in the plan, and everything that follows from them."""
        plan = self.plan
        if self.decisions or self.edges:
            plan["decisions"] += self.decisions
            plan["edges"] += self.edges
            plan["edges"].sort(key=lambda e: (e["from"], e["to"], e["rule"], e["kind"], e["why"]))
        # a group's gate is its strictest member's
        gates = {s["id"]: s["gate"] for s in self.steps}
        for group in plan["groups"]:
            group["gate"] = max([group["gate"], *(gates[m] for m in group["members"] if m in gates)], key=rank)
        if not (self.decisions or self.edges):
            return
        wave, before, after = _wave_all(plan)
        for step in self.steps:
            step["wave"], step["after"] = wave[step["id"]], sorted(before[step["id"]])
        for decision in plan["decisions"]:
            decision["wave"] = wave[decision["id"]]
        for group in plan["groups"]:
            group["wave"], group["done_wave"] = wave[f"group:{group['id']}"], wave[f"group:{group['id']}:done"]
        self.steps.sort(key=lambda s: (s["wave"], PHASES.index(s["phase"]), s["domain"], s["id"]))
        self.recovery(wave)
        plan["decisions"].sort(key=lambda d: d["id"])
        nodes = {s["id"] for s in self.steps} | {d["id"] for d in plan["decisions"]}
        new = {d["id"] for d in self.decisions}
        for decision in plan["decisions"]:
            stack, seen = [decision["id"]], set()
            while stack:
                for other in after[stack.pop()]:
                    if other not in seen:
                        seen.add(other)
                        stack.append(other)
            for option in decision["options"]:
                if option["answer"] == order.DEFAULT and ("blocks" in option or decision["id"] in new):
                    # what waits for a decision now includes what the pack added behind it
                    option["blocks"] = sorted(seen & nodes)


def _how_text(step):
    """What names a tool in a step: the environment's own `how`, and the runbook or procedure it carries."""
    taken = step.get("procedure") or {}
    parts = [(step.get("how") or {}).get("how", ""), (taken.get("runbook") or {}).get("title", "")]
    parts += [str(row.get("text", "")) for row in taken.get("steps", []) if isinstance(row, dict)]
    return " ".join(str(p) for p in parts)


def apply(plain, pack, library=None, *, adopt=False):
    """The plan fitted to the pack: a new document, with `context` and a new hash. adopt: a supplied plan of the pack is
    laid over the plan too (`adoption`). library: the actions the supplied plan may map to."""
    parts_read = ADOPTING if adopt else READ
    fit = _Fit(plain, pack, None if library is None else library.actions,
               None if library is None else danger.load_table(library.data_dir))
    fit.people()
    fit.constraints()
    fit.tools()
    fit.inventory()
    fit.guidance()
    adoption = None
    if adopt:
        item, others = adopting.chosen(pack.items("plan"))
        if item is None:
            adoption = {"source_item": None, "state": None, "adopted": [], "added_by_rule": [], "reordered": [],
                        "ordered": [], "unmapped": [], "not_planned": [], "refused": [], "conflicts": []}
        else:
            adoption = adopting.lay(fit, item, relaxes)
            fit.used.append(_row("plan", item, f"{len(adoption['adopted'])} steps carry the supplied wording"))
            fit.suggested += [_would("plan", other, "another supplied plan: one is laid over the plan at a time",
                                     "only one plan is laid over") for other in others]
    fit.settle()
    present = {part for part in pack.present()}
    for part in ADOPTING:
        if part in parts_read and not any(u["part"] == part for u in fit.used):
            key, value, why, close = DEFAULTS[part]
            fit.defaults.append({"key": key, "value": value, "why": why, "close_with": close})
            if part not in present:
                fit.missing.append({"part": part, "cost": COSTS[part]})
                if part != "people":
                    fit.questions.append({"key": f"has:{part}", "ask": ASKS[part]})
            elif part == "plan":
                fit.missing.append({"part": part, "cost": "no plan of yours is for CLEAR: " + COSTS[part]})
    refused = [*fit.refused, *({"part": d["part"], "item": d["item"], "why": d["why"]} for d in pack.dropped)]
    block = context.block(pack, fit.used, fit.suggested, fit.defaults, fit.missing, refused, fit.questions,
                          parts_read=parts_read)
    block["notes"] = [*pack.problems, *pack.notes, *fit.notes][:50]
    out = fit.plan
    out["context"] = block
    if adoption is not None:
        out["adoption"] = adoption
    out["opening"] = dict(opening.FIELD)
    out["sha256"] = planner.plan_sha256(out)
    return out
