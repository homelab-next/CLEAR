"""One plan from one record and one library: derive, select, order, label, lint.

The same record and library give the same bytes: there is no model, clock, chance or environment here, and nothing of
the machine that made the plan is written into it. A plan the linter does not pass is not returned.

Where all the linter objects to is that something is missing (lint.Missing), the plan is not thrown away: each place
gets a decision for a person in front of all that the missing step would have preceded, the plan is marked incomplete
and goes through the linter once more. Nothing is taken out and no edge is dropped, so this only adds waiting.
"""

import dataclasses
import hashlib
import json
import re

from . import (__version__, comms, danger, derive, handover, lint, opening, order, procedure, request, rules, select,
               severity, status)
from . import record as records
from .model import PHASES, ModuleRejected, PlanRejected, same

SCHEMA = "clear-plan/1"
RANK = {"external": 0, "skeleton": 0, "drafted": 1, "reviewed": 2, "tested": 3}
MINIMUM = ("drafted", "reviewed", "tested")
GATE_ORDER = ("none", "approve", "two-person")
# what the linter says of research alone (design 7.12)
RESEARCHED = re.compile(r"I(?:3[2-9]|42) ")
LABELS = ("phase", "domain", "effect", "reversible", "approver", "needs", "do", "breaks", "verify", "rollback",
          "visible", "visible_how")
AGAIN = "Add it to the record and plan again."
UNHANDLED_ASK = ("The plan holds no step for what is missing here. Has a person done it by other means, or decided to go "
                 "on without it?")
# design 2.5, and the owner's reopening of a scope settled in one step (R12)
STOP = tuple({"when": when, "halts": halts, "then": then} for when, halts, then in (
    ("A new compromised entity or technique is found.", "Every step not yet started.", AGAIN),
    ("A step is refused, dropped or fails, a containment step above all.",
     "Everything that waits for it: it has not happened, so nothing it precedes starts.", AGAIN),
    ("A hunt result shows spread: another machine, an account or an identity.",
     "Eradication, and a scope settled in one step is open again.", AGAIN),
    ("A verification fails.", "Everything that waits for that step.", AGAIN),
    ("The identity plane, the management plane or the backups are shown to be compromised.",
     "Resets, restores and every step through the affected plane.", AGAIN),
    ("The attacker is active after containment.", "Eradication and restore.", AGAIN),
    ("A step breaks more than it said it would.", "That step and what waits for it.", AGAIN),
    ("A protected entity turns out to be compromised.", "Every step that depends on it.", AGAIN),
    ("A researched procedure fails, its source changes or it is withdrawn.",
     "Every step that waits for its approval.", "Research it again, then plan again."),
))


def gate(action, target_protected, wide=False):
    """Who must say yes before a step, from its labels alone. wide: it changes a whole cloud account or tenant."""
    if target_protected or (wide and action.effect != "read-only"):
        return "two-person"
    if action.effect == "read-only":
        return "none"
    return "two-person" if action.effect == "destructive" or action.reversible != "yes" else "approve"


def dumps(plan):
    return json.dumps(plan, sort_keys=True, ensure_ascii=False, indent=1) + "\n"


def plan_sha256(plan):
    body = {key: value for key, value in plan.items() if key != "sha256"}
    text = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _attack_version(library):
    path = library.data_dir / "attack" / "_meta.json"
    return json.loads(path.read_text(encoding="utf-8")).get("attack_version", "") if path.is_file() else ""


def _places(record, implied):
    """{finding or technique id: the places in the sources that show it}, once for the whole plan."""
    findings = {f["id"]: f.get("at", []) for f in record.data.get("finding", [])}
    findings.update({f["id"]: sorted({at for other in f["from"] for at in findings.get(other, [])}) for f in implied})
    techniques = {}
    for row in record.techniques():
        techniques.setdefault(row["id"], set()).update(row.get("at", []))
    return {**{name: sorted(places) for name, places in techniques.items()},
            **{name: sorted(places) for name, places in findings.items()}}


def _statuses(library, record, because):
    """{technique id: the lowest status of its response on the platforms the record names it for}."""
    found = {}
    for entry in record.techniques():
        technique = library.technique(entry["id"])
        if entry["id"] in because and technique.response is not None:
            platform = next((p for p in technique.platforms if same(p, entry["platform"])), entry["platform"])
            value = status.of(technique, platform)
            if entry["id"] not in found or RANK[value] < RANK[found[entry["id"]]]:
                found[entry["id"]] = value
    return found


def _hold(ordered, library, record, minimum):
    """A decision in front of each step that rests on content below the minimum. Returns the ids held."""
    held = []
    for step in ordered.steps:
        # research waits for nothing but the naming of what is researched (design 7.9)
        if step.done is not None or {order.RESEARCH, order.ESTABLISH} & set(library.actions[step.action].classes):
            continue
        responses = _statuses(library, record, step.because).values()
        if RANK[status.of_action(library, step.action)] < RANK[minimum] \
                or (responses and all(RANK[value] < RANK[minimum] for value in responses)):
            held.append(step.id)
    for sid in held:
        node = f"decision:held:{sid}"
        why = f"It rests on content below the status {minimum}."
        ordered.graph.add(node)
        ordered.graph.edge(node, sid, "gate", "min-status", why)
        ordered.decisions.append({
            "id": node, "about": [sid.partition("@")[2]], "question": f"This step rests on content below the status {minimum}. Run it anyway?",
            "decider": "incident-lead", "why": why, "rules": [], "default": order.DEFAULT, "informed_by": [],
            "options": order.options("held", [sid])})
    order.close_groups(ordered.graph, {g["id"]: g["members"] for g in ordered.groups}, ordered.said_done)
    if cycle := ordered.graph.cycle():
        raise ordered.graph.conflict(cycle)
    ordered.decisions.sort(key=lambda d: d["id"])
    return set(held)


def _blocks(ordered):
    """What each decision's refusal blocks: every step and decision that waits for it. A step a person refuses has not
    happened, so it satisfies nothing."""
    nodes = {s.id for s in ordered.steps} | {d["id"] for d in ordered.decisions}
    for decision in ordered.decisions:
        for option in decision["options"]:
            if option["answer"] == order.DEFAULT:
                option["blocks"] = sorted(ordered.graph.descendants(decision["id"]) & nodes)


CONFIRM_WHY = "Nothing is decided about a record nobody has confirmed."


def _confirmation(ordered, library, confirmed):
    """The ids of the steps that confirm the record, adding one where no other rule asked for it."""
    found = [s.id for s in ordered.steps if "confirm-record" in library.actions[s.action].classes]
    if found:
        return found
    for name, action in sorted(library.actions.items()):
        if "confirm-record" in action.classes and action.target == "incident":
            step = select.Step(f"{name}@incident", name, "incident", [], "suspected",
                               None if confirmed is None else {"by": str(confirmed.get("by", ""))})
            ordered.steps = sorted([*ordered.steps, step], key=lambda s: s.id)
            ordered.graph.add(step.id)
            return [step.id]
    return []               # the linter refuses the plan


def _leave_to_a_person(ordered, missing, library, confirmed):
    """For each place where something is missing, one decision before everything that would have come after it, and
    after the record is confirmed. Returns the plan's "incomplete" rows. Steps and edges are only added; what was done
    behind such a decision is to be done again."""
    confirm = _confirmation(ordered, library, confirmed)
    places = {}
    for line in missing:
        places.setdefault(line.target, []).append(line)
    rows = []
    for target, lines in sorted(places.items()):
        node = f"{lint.UNHANDLED}{target}"
        lacks = sorted({line.lacks for line in lines})
        why = f"No step of the plan {'; no step of the plan '.join(lacks)}."
        waits = sorted({sid for line in lines for sid in line.waits})
        ordered.graph.add(node)
        for first in confirm:
            ordered.graph.edge(first, node, "gate", "R01", CONFIRM_WHY)
        for line in sorted(lines):
            for sid in line.waits:
                ordered.graph.edge(node, sid, "gate", line[:3], why)
        ordered.decisions.append({
            "id": node, "about": [target], "question": UNHANDLED_ASK, "decider": "incident-lead", "why": why,
            "rules": [], "default": order.DEFAULT, "informed_by": [],
            "options": order.options("unhandled", waits)})
        rows.append({"target": target, "decision": node, "lacks": lacks})
    order.close_groups(ordered.graph, {g["id"]: g["members"] for g in ordered.groups}, ordered.said_done)
    if cycle := ordered.graph.cycle():
        raise ordered.graph.conflict(cycle)
    ordered.decisions.sort(key=lambda d: d["id"])
    behind = {sid for row in rows for sid in ordered.graph.descendants(row["decision"])}
    for step in ordered.steps:
        if step.id in behind and step.done is not None:
            step.done = None
            ordered.repeated = sorted({*ordered.repeated, step.id})
    return rows


def _untouched(record, library, implied, steps):
    """The entities that no step is on, each with the reason code can give: nothing in the record is left out in
    silence."""
    targets = {s.target for s in steps}
    rebuilt = {s.target for s in steps if "rebuild" in library.actions[s.action].classes}
    findings = [*record.data.get("finding", []), *implied]
    out = []
    for _, row in record.entities():
        target = record.step_target(row["id"])
        if target in targets:
            continue
        about = [f for f in findings if row["id"] in f["about"]]
        host = row.get("device") or row.get("on") or row.get("held_on")
        host = None if host is None else record.step_target(host)
        if about and all(f["standing"] == "refuted" for f in about):
            why = "every finding refuted"
        elif host in rebuilt:
            why = f"covered by the rebuild of {host}"
        elif not about:
            why = "no finding says what it is"
        else:
            why = "the finding kind selects no action"
        out.append({"target": target, "why": why})
    return sorted(out, key=lambda r: r["target"])


def _techniques(library, record, implied, steps):
    """The techniques the waiting steps rest on, with MITRE's names: a closed vocabulary."""
    named = {f["id"]: f.get("technique") for f in (*record.data.get("finding", []), *implied)}
    found = {number for step in steps for why in step.because
             for number in (why, named.get(why)) if number in library.skeletons}
    return [{"id": number, "name": library.name_of(number)} for number in sorted(found)]


def _research(library, record, implied, ordered, store, bundle, requests):
    """One entry for each key that is researched. A request that would carry something of the incident is not written:
    the entry says why, and the steps go on waiting. The rest of the plan is never held up by it."""
    found, rules_ = [], request.load_rules(library.data_dir)
    steps = {s.id: s for s in ordered.steps}
    for key, waiting in sorted(ordered.procedures.items()):
        facts = [procedure.facts(record, steps[sid].target) for sid in waiting]
        asked, refused = None, ["there are no research rules"]
        if rules_ is not None:
            first = dict(facts[0], persistence=sorted({f["persistence"] for f in facts if f["persistence"]}))
            if len({f["platform"] for f in facts}) > 1:
                first["platform"] = None
            made = request.build(key, library.actions[steps[waiting[0]].action], first,
                                 _techniques(library, record, implied, [steps[sid] for sid in waiting]), rules_,
                                 store.versions())
            refused = request.leak_problems(made, record, bundle)
            asked = None if refused else made
            if asked is not None:
                requests[key] = asked
        judged = store.judge(key, asked, library.actions[steps[waiting[0]].action], record, bundle, library, facts)
        found.append({
            "key": key, "steps": waiting, "state": judged["state"], "why": judged["why"],
            "sha256": judged["procedure"]["sha256"] if judged["procedure"] else None,
            "request": None if asked is None else asked["id"],
            "request_sha256": None if asked is None else asked["sha256"],
            "missing": sorted({name for f in facts for name in f["missing"]}), "refused": refused,
            **({"lead": judged["lead"]} if judged.get("lead") else {})})
    return found


def _raised(library, ordered, store, research):
    """{step id: (effect, reversible)} of the steps whose approved procedure says more than their action does."""
    steps, out = {s.id: s for s in ordered.steps}, {}
    for entry in research:
        if entry["state"] != "approved":
            continue
        for sid in entry["steps"]:
            action = library.actions[steps[sid].action]
            pair = procedure.strictest(action, store.floors(entry["key"]))
            if pair != (action.effect, action.reversible):
                out[sid] = pair
    return out


def _approved(library, ordered, store, research):
    """Mark the research and the approval of each approved procedure done, by the approvals that name its hash, and
    return {step id: the procedure} of the steps that were waiting."""
    taken = {e["key"]: (e["steps"], store.trusted(e["key"], None)) for e in research if e["state"] == "approved"}
    for step in ordered.steps:
        key = step.target.removeprefix(order.PROCEDURE)
        classes = set(library.actions[step.action].classes)
        if step.target.startswith(order.PROCEDURE) and key in taken and classes & {order.RESEARCH, order.APPROVAL}:
            found = taken[key][1]
            step.done = {"by": ", ".join(found["approved"]["by"]), "date": found["approved"]["date"],
                         "procedure_sha256": found["sha256"]}
    return {sid: found for steps, found in taken.values() for sid in steps}


def _taken(step, library, record, found, requests, action):
    """The procedure as one step carries it: with the values of its own target, beside the commands and never in
    them."""
    own = library.actions[step.action]
    return {**found, "values": procedure.values(record, step.target, requests[found["key"]]["placeholders"]),
            "harsher_than_action": (action.effect, action.reversible) != (own.effect, own.reversible)}


def _answers_for(step, library):
    """The action whose approver answers for a step: its own, but for the approval of a procedure the action the
    procedure is for, since whoever may approve that approves how it is done (design 7.8)."""
    if order.APPROVAL in library.actions[step.action].classes and step.target.startswith(order.PROCEDURE):
        keyed = step.target.removeprefix(order.PROCEDURE).partition("/")[0]
        if keyed in library.actions:
            return keyed
    return step.action


def _step(step, library, record, places, binding, ordered, waves, held, group_of, earliest, store, labels,
          procedures, requests, floor="none", raised=None):
    action = library.actions[step.action]
    if step.id in labels:
        action = dataclasses.replace(action, effect=labels[step.id][0], reversible=labels[step.id][1])
    base = gate(action, step.id in ordered.protected, step.id in ordered.wide)
    final = severity.raised(base, action.effect, floor)
    if final != base and raised is not None:
        raised.append(step.id)
    bindings = (binding or {}).get("action", {})
    bound, theirs = bindings.get(step.action), bindings.get(_answers_for(step, library))
    if bound and theirs:
        bound = {**bound, "approver": theirs["approver"]}
    return {
        "id": step.id, "action": step.action, "target": step.target, "title": action.title,
        **{name: getattr(action, name) for name in LABELS},
        # the shared name of effect (the library contract, D8); effect itself leaves at clear-plan/2
        "action_effect": action.effect,
        "approver": library.actions[_answers_for(step, library)].approver,
        # how it is done, where something is trusted to say: the binding's own runbook, or an approved procedure
        "procedure": {"runbook": store.runbook(step.action)}
        if procedure.procedural(action) and store.runbook(step.action)
        else _taken(step, library, record, procedures[step.id], requests, action) if step.id in procedures else None,
        "wave": waves[step.id],
        "gate": final, "group": group_of.get(step.id),
        "after": ordered.graph.before(step.id), "how": dict(bound) if bound else None, "because": step.because,
        "evidence": {why: list(places.get(why, ())) for why in step.because}, "standing": step.standing,
        "status": status.of_action(library, step.action), "responses": _statuses(library, record, step.because),
        "done": step.done, "held": step.id in held,
        # R14: whatever point is chosen to restore from must be earlier than this; null: not known
        "restore_before": earliest if "restore" in action.classes else None,
    }


def _declaration(record, found, effects, raised):
    """The header's account of the declaration, the severity and what the severity added."""
    declared = record.declared or {}
    return {"declared": found["declared"], "by": declared.get("by"), "at": declared.get("at"),
            "category": declared.get("category"), "status": declared.get("status"),
            "severity": found["severity"], "score": found["score"], "points": found["points"],
            "not_stated": found["not_stated"], "gate_floor": effects["gate_floor"],
            "deadline_percent": effects["deadline_percent"], "raised_gates": sorted(raised), "note": found["note"]}


def _standing(library, steps):
    """The weakest status among the modules and rules the plan uses."""
    used = {("action", s["action"]): s["status"] for s in steps}
    used.update({("response", number): value for s in steps for number, value in s["responses"].items()})
    used[("rules", "rules")] = status.of_rules(library)
    counts = {}
    for value in used.values():
        counts[value] = counts.get(value, 0) + 1
    return {"weakest": min(sorted(counts), key=RANK.get), "counts": counts, "rules": used[("rules", "rules")]}


def _assumptions(record, implied, loaded, consulted):
    out = [{"kind": "inferred", "id": f["id"], "finding": f["kind"], "target": f["target"],
            "standing": f["standing"], "from": f["from"], "technique": f["technique"]} for f in implied]
    for question in sorted(consulted):
        if record.answer(question) == "unknown":
            assumed = rules.OWNER_CAUTIOUS.get(question) or loaded.questions[question]["cautious"]
            out.append({"kind": "cautious", "question": question, "assumed": assumed})
    if record.strategy == "scope-first" and record.answer("active_harm") != "no":
        out.append({"kind": "strategy", "why": "scope-first is not applied: harm may be active, so containment does "
                                               "not wait for the hunts."})
    return out


def build(record, library, binding_name=None, confirmed=None, min_status=None, store=None, bundle=None,
          requests=None):
    """The plan of a checked record. confirmed: the confirmation of exactly this record, or None.

    Raises PlanConflict for rules that cannot be kept, PlanRejected for a plan the linter refuses, ModuleRejected for
    content that fails its checks. store: where a trusted procedure comes from (None: the binding's runbooks only).
    bundle: the record's sources, so that nothing in them goes into a research request. requests: a dict that is
    filled with {key: the request that may leave}.
    """
    if min_status is not None and min_status not in MINIMUM:
        raise ValueError(f"unknown status {min_status!r}; valid: {', '.join(MINIMUM)}")
    data = record.data
    record_sha256 = records.sha256(data)
    if confirmed is not None and confirmed.get("record_sha256") != record_sha256:
        raise PlanRejected("the confirmation is of another record")
    loaded = library.ruleset()
    binding = None if binding_name is None else library.binding(binding_name)
    try:
        table = danger.load_table(library.data_dir) if binding is not None else None
    except ModuleRejected as error:
        raise PlanRejected(f"a binding is screened by the danger table, and it does not load: {str(error)[:300]}") from None
    binding, bound_floors = danger.screen_binding(binding, table)
    store = procedure.Store(binding=binding) if store is None else store
    implied = derive.implied(record, library)
    contradictions = derive.contradictions(record, implied)
    steps, not_planned = select.steps(record, library, loaded, implied)
    protected = [{"kind": row["kind"], "name": row["name"]}
                 for row in (*data.get("protected", []), *(binding or {}).get("protected", []))]
    requests = {} if requests is None else requests
    said = None if confirmed is None else {"by": str(confirmed.get("by", ""))}
    labels = {}
    # an approved procedure can raise a step's labels, and the rules must then see them: ordered again until the
    # labels the order was made with are those its procedures give
    for attempt in range(3):
        if attempt == 2:
            store = procedure.Store(binding=binding, as_of=store.as_of)        # believe nothing rather than guess
            labels = {}
        requests.clear()
        ordered = order.apply(steps, record, library, loaded, implied, contradictions, protected, confirmed=said,
                              store=store, labels=labels)
        research = _research(library, record, implied, ordered, store, bundle, requests)
        found = _raised(library, ordered, store, research)
        for step in ordered.steps:
            if step.action in bound_floors:
                action = library.actions[step.action]
                pair = procedure.strictest(action, [bound_floors[step.action], *([found[step.id]] if step.id in found else [])])
                if pair != (action.effect, action.reversible):
                    found[step.id] = pair
        if found == labels:
            break
        labels = found
    procedures = _approved(library, ordered, store, research)
    held = set() if min_status is None else _hold(ordered, library, record, min_status)

    # of the whole record, so once for the plan
    earliest = derive.earliest(record)
    where = {"incident": store.incident, "sources": store.sources, "models": store.models,
             "reference": store.reference, "effects": store.effects, "library": store.library}

    declaration = severity.compute(record.declared, record.risk, loaded.severity)
    effects = severity.effect(loaded.severity, declaration["severity"])

    def assemble(incomplete):
        _blocks(ordered)
        waves = ordered.graph.waves()
        group_of = {member: g["id"] for g in ordered.groups for member in g["members"]}
        raised = []
        places = _places(record, implied)
        made = [_step(s, library, record, places, binding, ordered, waves, held, group_of, earliest, store, labels,
                      procedures, requests, effects["gate_floor"], raised)
                for s in ordered.steps]
        made.sort(key=lambda s: (s["wave"], PHASES.index(s["phase"]), s["domain"], s["id"]))
        gates = {s["id"]: s["gate"] for s in made}
        groups = [{**g, "wave": waves[f"group:{g['id']}"], "done_wave": waves[order.end_of(g["id"])],
                   "gate": max((gates[m] for m in g["members"]), key=GATE_ORDER.index)} for g in ordered.groups]
        planned = {s.id for s in ordered.steps}
        consulted = {*ordered.consulted, *select.consulted(record, library, loaded)}

        concerned = {}
        for s in made:
            for name in library.actions[s["action"]].classes:
                concerned.setdefault(name, []).append(s["id"])
        points, comms_note, _ = comms.build(record.declared, declaration["severity"], loaded.comms, loaded.severity,
                                            (binding or {}).get("obligation", []), concerned)
        priorities = {record.step_target(eid): row for kind, row in record.entities() for eid in [row["id"]]
                      if kind in ("device", "resource") and row.get("criticality")}
        found = {
            "schema": SCHEMA,
            "library": "clear",
            "version": __version__,
            "incomplete": incomplete,
            "record_id": record.id,
            "record_sha256": record_sha256,
            "record_confirmed": confirmed is not None,
            "content_sha256": library.content_hash(),
            "attack_version": _attack_version(library),
            "binding": binding_name,
            "binding_sha256": None if binding_name is None else library.binding_hash(binding_name),
            "strategy": record.strategy,
            "declaration": _declaration(record, declaration, effects, raised),
            "comms": points,
            "comms_note": comms_note,
            "recovery_order": comms.recovery(
                [(s["id"], s["target"], library.actions[s["action"]].classes) for s in made],
                {t: row.get("criticality") for t, row in priorities.items()}, {s["id"]: s["wave"] for s in made}),
            "earliest_compromise": earliest,
            "min_status": min_status,
            "standing": _standing(library, made),
            # the hunt has to find what to act on: the plan stops at decision:foothold
            "return_to_hunt": any(d["id"] == order.FOOTHOLD for d in ordered.decisions),
            "assumptions": _assumptions(record, implied, loaded, consulted),
            "unknowns": derive.unknowns(record, consulted),
            "contradictions": [{**c, "detail": c["id"] in ordered.details} for c in contradictions],
            "repeated": ordered.repeated,
            "unmet": ordered.unmet,
            "done_unmatched": sorted({key for key, _ in select.done_rows(select.View(record, implied))} - planned),
            "not_planned": not_planned,
            "untouched": _untouched(record, library, implied, ordered.steps),
            "research": research,
            "procedures_sha256": store.sha256(),
            "reference_sha256": store.reference_sha256(),
            "as_of": store.as_of,
            "missing_here": [] if binding is None else library.missing(binding, [s["action"] for s in made]),
            "steps": made,
            "decisions": [{**d, "wave": waves[d["id"]]} for d in ordered.decisions],
            "groups": groups,
            "no_group": ordered.no_group,
            "edges": ordered.graph.edges(),
            "stop": [dict(entry) for entry in STOP],
            "handover": {},
        }
        found["handover"] = handover.build(
            made, record, library, None if bundle is None else {sid: e["kind"] for sid, e in bundle.sources.items()},
            binding, research, found["return_to_hunt"])
        # the fixed opening that stands before step 1: a field of its own, never a step of the plan (opening.py)
        found["opening"] = opening.FIELD
        found["sha256"] = plan_sha256(found)
        return found

    found = assemble([])
    problems = lint.problems(found, record, library, bundle=bundle, where=where)
    if problems and store.incident is not None and any(RESEARCHED.match(line) for line in problems):
        # (what else the linter says of a plan that carried the procedure goes with it: it is that plan's)
        # the folder is not what the linter finds it to be: nothing of it is believed, and what waits for research goes
        # on waiting. A plan is never refused for what research says: containment does not wait for it.
        return build(record, library, binding_name, confirmed, min_status,
                     procedure.Store(binding=binding, as_of=store.as_of, set_aside=sorted(problems, key=lambda line: not RESEARCHED.match(line))), bundle,
                     requests)
    if problems and all(isinstance(line, lint.Missing) for line in problems):
        found = assemble(_leave_to_a_person(ordered, problems, library, confirmed))
        problems = lint.problems(found, record, library, bundle=bundle, where=where)
    if problems:
        raise PlanRejected("\n".join(problems))
    return found
