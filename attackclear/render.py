"""A plan as Markdown for people, and the text shown to whoever approves one step or group.

A plan quotes sources an attacker may have written. Everything that can come from a source is shown as inline code on
one line, capped, with nothing in it that ends the code or a table cell; the written text of the library is escaped.
"""

from . import opening

CAP = 200
# an excerpt is the evidence an approver reads, so it is shown whole: its cap is that of a citation
EXCERPT = 1200
COLUMNS = ("step", "target", "effect", "gate", "approver", "done", "after")


def _printable(text):
    text = " ".join(str(text).splitlines())
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)


def _cell(text):
    return text.replace("\\|", "|").replace("|", "\\|").replace("`", "'")


def inert(text, cap=CAP):
    """Text that may come from a source: inline code, at most cap of its characters (None: all of it), and what is left
    out is said."""
    text = str(text)
    shown = text if cap is None else text[:cap]
    more = f" [{len(text) - len(shown)} more characters not shown]" if len(shown) < len(text) else ""
    return f"`{_cell(_printable(shown)) or ' '}`{more}"


def ident(text):
    """The id of a step, a decision, a target or a place: never cut, so that no two of them read the same."""
    return inert(text, None)


def plain(text):
    """Written text of the library or a binding, as one harmless line."""
    return _cell(_printable(text)).replace("<", "&lt;").replace("[", "\\[")


def _listed(values):
    return ", ".join(ident(v) for v in values) or "none"


def _numbers(plan):
    """The short name of every node, for the "after" column."""
    found = {s["id"]: f"#{n}" for n, s in enumerate(plan["steps"], 1)}
    found.update({d["id"]: f"D{n}" for n, d in enumerate(plan["decisions"], 1)})
    found.update({f"group:{g['id']}": f"group {g['id']}" for g in plan["groups"]})
    found.update({f"group:{g['id']}:done": f"all of group {g['id']}" for g in plan["groups"]})
    return found


def _before(plan):
    found = {}
    for edge in plan["edges"]:
        found.setdefault(edge["to"], set()).add(edge["from"])
    return found


def _incomplete(plan):
    """What a reader must see before anything else of a plan that has something missing."""
    rows = plan.get("incomplete")
    if not rows:
        return []
    return ["**INCOMPLETE PLAN: something it needs is missing. A person decides; until then what waits for it stays "
            "blocked.**", "",
            *(f"- {ident(r['target'])}: no step of the plan {'; nor '.join(plain(v) for v in r['lacks'])} "
              f"(see {ident(r['decision'])})" for r in rows), ""]


def _declaration(plan):
    found = plan.get("declaration")
    if not found:
        return []
    if not found["declared"]:
        return [f"- incident: {plain(found['note'])}"]
    raised = len(found["raised_gates"])
    return [f"- incident: declared by {inert(found['by'])} at {inert(found['at'])}, {plain(found['category'])}, "
            f"{plain(found['status'])}",
            f"- severity: {plain(found['severity'])} ({plain(found['note'])}); gates raised: {raised}"]


def _context(plan):
    """One line and what the pack could not say, where the plan was made with a private folder; nothing otherwise."""
    block = plan.get("context")
    if not isinstance(block, dict):
        return []
    count = lambda name: len(block.get(name, []))
    out = [f"- context: {block['fit']} ({count('used')} used, {count('suggested')} suggested, "
           f"{count('defaults')} defaults, {count('refused')} refused)"]
    out += [f"  - {plain(d['key'])}: {plain(d['value'])} (default): {plain(d['why'])}" for d in block.get("defaults", [])]
    out += [f"  - not used, {plain(r['item'])}: {plain(r['why'])}" for r in block.get("refused", [])]
    out += [f"  - suggested, {plain(r['item'])} ({r['state']}): {plain(r['would_change'])}; {plain(r['why_not'])}"
            for r in block.get("suggested", [])]
    said = plan.get("adoption")
    if isinstance(said, dict):
        out.append(f"  - your plan {inert(said['source_item'] or 'none')} ({plain(str(said['state']))}): "
                   f"{len(said['adopted'])} steps carry its wording, {len(said['ordered'])} orders adopted, "
                   f"{len(said['reordered'])} orders kept as the rules hold them, {len(said['unmapped'])} steps kept "
                   f"and gated as destructive, {len(said['not_planned'])} not planned, {len(said['added_by_rule'])} "
                   "steps added by the rules")
    return out


def _hardening(plan):
    """What was said of the HARDEN plan laid over this plan, where it said something that needs a person's eye."""
    block = plan.get("hardening")
    warnings = block.get("warnings") if isinstance(block, dict) else None
    return [f"- hardening: {plain(w)}" for w in warnings] if isinstance(warnings, list) else []


def _fitted(step):
    """What a pack said of one step, each with the item and its state: a proposed item is labelled so."""
    def said(row):
        return f"{inert(row['item'])}, {row['state']}"

    lines = []
    if "approver_holder" in step:
        row = step["approver_holder"]
        lines.append(f"who: {inert(row['holder'])} holds {step['approver']} ({said(row)})")
    if "by_party" in step:
        lines.append(f"may be done by: {inert(step['by_party']['party'])} ({said(step['by_party'])})")
    if "window" in step:
        lines.append(f"window: {inert(step['window']['text'])} ({said(step['window'])})")
    if "approval" in step:
        row = step["approval"]
        lines.append(f"also asked for: {plain(row['to'])}" + (f" with {plain(row['role'])}" if row.get("role") else "")
                     + f" ({said(row)})")
    if "target_protected" in step:
        lines.append("protected here: the two-person gate (the context says so)")
    if "tool_forbidden" in step:
        lines.append(f"tool forbidden here: {inert(step['tool_forbidden']['tool'])} ({said(step['tool_forbidden'])})")
    if "tool_hint" in step:
        lines.append(f"tool preferred here: {inert(step['tool_hint']['tool'])} ({said(step['tool_hint'])})")
    if "criticality" in step:
        lines.append(f"criticality: {inert(step['criticality']['value'])} ({said(step['criticality'])})")
    lines += [f"policy: {inert(row['text'])} ({said(row)})" for row in step.get("guidance", [])]
    if "supplied" in step:
        row = step["supplied"]
        lines.append(f"your plan says: {inert(row['text'])} ({said(row)})"
                     + (f"; for: {inert(row['role'])}" if row.get("role") else "")
                     + (f"; with: {inert(row['tool'])}" if row.get("tool") else ""))
        if row.get("unmapped"):
            lines.append("this step maps to no action of the library: it is gated as destructive and waits for "
                         "the record's confirmation and for all containment")
    return lines


def _header(plan):
    standing = plan["standing"]
    counts = ", ".join(f"{n} {name}" for name, n in sorted(standing["counts"].items()))
    binding = "none" if plan["binding"] is None else f"{plain(plan['binding'])} ({plan['binding_sha256']})"
    return [
        f"# Response plan {ident(plan['record_id'])}", "", *_incomplete(plan),
        f"- record: {plan['record_sha256']}",
        f"- record confirmed by a person: {'yes' if plan['record_confirmed'] else 'NO'}",
        f"- library content: {plan['content_sha256']}",
        f"- ATT&CK: {plain(plan['attack_version'])}",
        f"- binding: {binding}",
        f"- strategy: {plain(plan['strategy'])}",
        *_declaration(plan),
        f"- earliest known compromise: {inert(plan['earliest_compromise'] or 'not known')}",
        f"- rests on: {counts}; weakest: {standing['weakest']}; rules: {standing['rules']}",
        f"- plan: {plan['sha256']}", *_context(plan), *_hardening(plan), "",
        "This is a plan. Nothing has been done by making it.", ""]


def _said_done(done):
    """Who or where the record says it from."""
    return "; ".join(f"{name} {_listed(done[name]) if isinstance(done[name], list) else inert(done[name])}"
                     for name in ("by", "at", "time", "time_precision") if name in done) or "no one named"


def _before_you_start(plan):
    out = ["## Before you start", ""]

    def part(title, lines):
        if lines:
            out.extend([f"### {title}", "", *(f"- {line}" for line in lines), ""])

    if plan.get("return_to_hunt"):
        part("Go back to the hunt", [
            "The attacker's foothold has not been identified. Run these hunts, add what they find to the record and "
            "plan again.",
            *(ident(s["id"]) for s in plan["steps"] if s["target"].startswith("technique:"))])
    for holder in [g for g in plan["groups"] if g.get("held_out")] + [plan.get("no_group")]:
        if holder:
            alone = [] if "members" in holder else ["Nothing is contained at once: every containment step waits "
                                                     "for a decision."]
            part("Containment is partial", [plain(holder["warning"]), *alone,
                                            *(f"held out for a decision: {ident(r['step'])} ({plain(r['doubt'])})"
                                              for r in holder["held_out"])])
    part("Unknowns", [f"{inert(u['what'])} (matters for {inert(u['matters_for'])})" for u in plan["unknowns"]])
    part("Contradictions", [f"{ident(c['id'])}: {inert(c['why'])}; about {_listed(c['entities'])}"
                            + ("; marked a detail: wholly reversible containment does not wait for it"
                               if c.get("detail") else "")
                            for c in plan["contradictions"]])
    lines = []
    for a in plan["assumptions"]:
        if a["kind"] == "inferred":
            lines.append(f"inferred, {a['standing']}: {a['finding']} of {ident(a['target'])} from {_listed(a['from'])}")
        elif a["kind"] == "cautious":
            lines.append(f"{a['question']} is unknown; planned as {a['assumed']}")
        else:
            lines.append(plain(a["why"]))
    part("Assumptions", lines)
    # where a false "done" would hide: said before anything else is read as settled
    part("Taken as done, on the record's word",
         [f"{ident(s['id'])}: {_said_done(s['done'])}" for s in plan["steps"]
          if s["done"] and "procedure_sha256" not in s["done"]])
    part("Procedures taken as approved, on the word of the approvals file",
         [f"{ident(s['id'])}: {inert(s['done']['by'])}" for s in plan["steps"]
          if s["done"] and "procedure_sha256" in s["done"]])
    part("Done already, and to be done again", [ident(s) for s in plan["repeated"]])
    part("Said to be done, and no step of this plan", [ident(s) for s in plan["done_unmatched"]])
    part("Not available here", [plain(a) for a in plan["missing_here"]])
    part("Nothing in this plan acts on", [f"{ident(r['target'])}: {plain(r['why'])}" for r in plan["untouched"]])
    part("Not planned", [f"{n['technique']}: {inert(n['why'])}; mitigations: "
                         f"{', '.join(m['id'] for m in n['mitigations']) or 'none'}" for n in plan["not_planned"]])
    part("What a rule asked for and no step can do",
         [f"{u['rule']}: {inert(u['why'])} (for {inert(u['step'])})" for u in plan["unmet"]])
    return out


def _to_research(plan):
    """What has to be looked up before what waits for it, and what a request would have to leave open."""
    if not plan.get("research"):
        return []
    out = ["## To research", "",
           "Each of these is looked up from source documentation and approved by a person before what waits for it. "
           "Research waits for nothing, and nothing that contains, keeps or looks waits for research.", ""]
    for entry in plan["research"]:
        out.append(f"- {ident(entry['key'])} ({plain(entry['state'])})")
        if entry["request"] is None:
            out.append("  - NO REQUEST IS WRITTEN: "
                       + "; ".join(inert(why) for why in entry["refused"]))
        else:
            out.append(f"  - request: {plain(entry['request'])}")
        out.append(f"  - {'approved for' if entry['state'] == 'approved' else 'waits on it'}: "
                   f"{_listed(entry['steps'])}")
        out += [f"  - why not approved: {inert(why)}" for why in entry.get("why", [])[:10]]
        if entry.get("lead"):
            out.append(f"  - a lead in the public library, never a procedure: revision r{int(entry['lead']['rev'])}, "
                       f"{ident(entry['lead']['sha256'])}")
        if entry["missing"]:
            out.append(f"  - not known and to be established: {', '.join(plain(m) for m in entry['missing'])}")
    return [*out, ""]


def _waves(plan):
    names, before = _numbers(plan), _before(plan)

    def row(node, wave, *cells):
        after = ", ".join(names[n] for n in sorted(before.get(node, ()), key=names.get)) or "-"
        return wave, "| " + " | ".join([*cells, after]) + " |"

    rows = [row(s["id"], s["wave"], ident(s["id"]), ident(s["target"]), s["effect"], s["gate"], s["approver"],
                "done" if s["done"] else "-")
            for s in plan["steps"]]
    rows += [row(d["id"], d["wave"], f"{names[d['id']]} decision {ident(d['id'])}", "-", "-", "decision",
                 d["decider"], "-") for d in plan["decisions"]]
    rows += [row(f"group:{g['id']}", g["wave"], f"approve the group {ident(g['id'])}", "-", "-", g["gate"], "-", "-")
             for g in plan["groups"]]
    rows += [row(f"group:{g['id']}:done", g["done_wave"], f"the group {ident(g['id'])} is done", "-", "-", "-", "-",
                 "-") for g in plan["groups"]]
    out = []
    for wave in sorted({wave for wave, _ in rows}):
        out += [f"## Wave {wave}", "", "| " + " | ".join(COLUMNS) + " |", "|" + "---|" * len(COLUMNS),
                *(line for found, line in rows if found == wave), ""]
    return out


def _why(plan, node):
    # a member waits, through its group's node, for what the group waits for
    nodes = {node} | {e["from"] for e in plan["edges"] if e["to"] == node and e["from"].startswith("group:")}
    return sorted({f"{e['rule']}: {plain(e['why'])}" for e in plan["edges"] if e["to"] in nodes})


def _evidence(step):
    return [f"{ident(why)}" + (f" at {_listed(places)}" if places else " (no source line)")
            for why, places in sorted(step["evidence"].items())]


def _sources(excerpts):
    """Each cited place with its host, level and time, and the words of the capture themselves."""
    return [f"  - {ident(e['at'])} from {inert(e['host'] or 'this environment')} ({plain(str(e['level']))}, "
            f"retrieved {inert(e['retrieved'] or 'not said')}): {inert(e['text'], EXCERPT)}" for e in excerpts]


def _shown(checked, name, row, number):
    found = checked.get("commands", {}).get(f"{name}-{row.get('n', number)}")
    if not found:
        return "no-reference (unverified)"
    return f"{found['result']}{'' if found['result'] == 'validated' else ' (unverified)'}; the reference's effect: " \
           f"{found['effect']} by {found['effect_by']}; " + " ".join(found["limits"][:1])


def _procedure(taken):
    """An approved procedure: what was approved, statement beside excerpt, every word of it inert. The "- " of the
    first line is added by whoever lists it."""
    applies = taken["applies"]
    out = [f"procedure: approved {ident(taken['sha256'])} by {inert(', '.join(taken['approved']['by']))} on "
           f"{inert(taken['approved']['date'])} for {inert(applies['product'])} {inert(taken['approved']['version'])}"
           f"{'; harsher than its action' if taken['harsher_than_action'] else ''}"
           f"{'; from the library, revision r' + str(int(taken['rev'])) if taken.get('origin') == 'library' else ''}"
           f"; never automated"]
    out += [f"pass as data, never inside a command line: {{{name}}} = {inert(v['value'], None)}"
            + (" (holds characters a command line would read as its own)" if v["hazardous"] else "")
            for name, v in sorted(taken["values"].items())]
    for row in taken["prerequisites"]:
        out += [f"first: {inert(row['text'], EXCERPT)}", *_sources(row["excerpt"])]
    for row in taken["steps"]:
        out.append(f"procedure step {row['n']}: {inert(row['do'], EXCERPT)} ({row['effect']}; reversible: "
                   f"{row['reversible']}; danger: {', '.join(row['danger']) or 'none found'})"
                   + (f"; asserted by {inert(row['by'])}, with no source" if row["basis"] == "asserted" else ""))
        if row["command"]:
            out.append(f"  - command ({plain(row['shell'])}; reference check: "
                       + "; ".join(f"{inert(k)} {inert(v)}" for k, v in sorted(row["check_by_system"].items()))
                       + "; validated means it exists and is labelled, never that it is right): "
                       f"{inert(row['command'], EXCERPT)}")
        out += _sources(row["excerpt"])
    for name, label in (("verification", "the procedure checks"), ("rollback", "the procedure rolls back"),
                        ("breaks", "the procedure breaks"), ("blind", "it does not show")):
        for row in taken[name]:
            out.append(f"{label}: {inert(row['text'], EXCERPT)}"
                       + (f"; command {inert(row['command'], EXCERPT)}" if row.get("command") else ""))
            out += _sources(row["excerpt"])
    for conflict in taken["conflicts"]:
        out.append(f"sources disagree ({ident(conflict['id'])}): {inert(conflict['about'])}; chosen: "
                   f"{inert(conflict['chosen'])}")
        for position in conflict["positions"]:
            out.append(f"  - position {ident(position['id'])}: {inert(position['says'])}")
            out += _sources(position["excerpt"])
    out += [f"the sources do not say ({plain(g['item'])}): {inert(g['searched'])}" for g in taken["gaps"]]
    return out


WITHHELD = "shown to a person by the command line only"


def procedure(plan, research, key, checked, to_a_person=True):
    """The approver's view of one answer: statement, excerpt, host, level, retrieval time, danger and command check
    side by side. research: the folder as read (answer.Research); checked: approval.checks_of. to_a_person: where
    False (a model's client) the hash to approve by and the list of what each approver acknowledges are not given:
    they are all that `research approve` needs, and a person is shown them by the command line."""
    waiting = next((r["steps"] for r in plan.get("research", []) if r["key"] == key), [])
    found = research.answer

    def shown(row):
        out = []
        for locator in row.get("at", []):
            sid = locator.partition(":")[0]
            source = research.provenance.get(sid, {})
            try:
                text = "\n".join(research.bundle.span(locator).split("\n")[:12])
            except (ValueError, AttributeError):
                text = "(this place is not in the captures)"
            note = " HOLDS LETTERS THAT ARE NOT ASCII;" if sid in checked.get("foreign", ()) and \
                any(ord(c) > 127 for c in text) else ""
            out.append(f"  - {ident(locator)}{note} ({plain(str(checked['levels'].get(sid)))}, retrieved "
                       f"{inert(source.get('retrieved', 'not said'))}) address as the researcher gives it: "
                       f"{inert(source.get('url', 'none: a local source'), EXCERPT)}: {inert(text, EXCERPT)}")
        return out

    out = [f"# Procedure for {ident(key)}", "",
           f"- procedure_sha256: {checked.get('procedure_sha256') or 'none'}" if to_a_person
           else f"- procedure_sha256: {WITHHELD}",
           f"- request_sha256: {checked['request_sha256']}",
           f"- steps that wait for it: {_listed(waiting)}",
           f"- researcher: {inert(found.get('researcher', 'not said'))}; result: {inert(found.get('result', ''))}",
           "- Open each address yourself: nothing here has fetched it. Whether a statement means what its source "
           "says is yours to judge.", ""]
    out += [f"- PROBLEM, so it cannot be approved: {inert(p, EXCERPT)}" for p in checked["problems"]]
    out += [f"- source {ident(sid)} holds text addressed to a model: it grounds nothing until you clear it"
            for sid in checked["flagged"]]
    out += [f"- {plain(note)}" for note in checked["notes"]]
    if not checked["levels"]:       # not well formed: nothing of it is read out
        return "\n".join(out) + "\n"
    applies = found.get("applies")
    if isinstance(applies, dict):
        out += ["", "## Applies to", "",
                f"- product: {inert(applies.get('product'))}; versions: "
                f"{inert(', '.join(map(str, applies.get('versions', []))) or 'none')}; not for: "
                f"{inert(', '.join(map(str, applies.get('not_for', []))) or 'none')}"]
        out += shown(applies)
    for name in ("prerequisite", "step", "verification", "rollback", "breaks", "blind", "position"):
        rows = found.get(name, [])
        for number, row in enumerate(rows if isinstance(rows, list) else [], 1):
            if not isinstance(row, dict):
                continue
            title = f"{name} {row.get('n', row.get('id', number))}"
            if name == "rollback":
                title = f"rollback of step {row['of']}" if row.get("of") else "rollback of the whole procedure"
            said = row.get("do") or row.get("text") or row.get("says") or ""
            out += ["", f"## {inert(title)}", "", f"- statement: {inert(said, EXCERPT)}"]
            if "command" in row:
                out.append(f"- command ({plain(row.get('shell', 'shell not said'))}): {inert(row['command'], EXCERPT)}; "
                           f"check: {_shown(checked, name, row, number)}; "
                           + ("UNRECOGNISED: not known to only look, so not read-only whatever the answer says"
                              if f"{name}-{row.get('n', number)}" in checked.get("unrecognised", ())
                              else "recognised as only looking"))
            if name == "prerequisite" and (row.get("tool") or row.get("hash")):
                out.append(f"- tool to obtain: {inert(row.get('tool'))}; hash: {inert(row.get('hash'))}")
            if name == "step" and row.get("basis") == "asserted":
                out.append(f"- ASSERTED by {inert(row.get('by'))}: no source; {inert(row.get('by'))} approves it in a row "
                           f"of their own (--assert step-{row.get('n')}) and is neither of the two who approve the "
                           f"action")
            if name == "step":
                floor = checked["floors"].get(row.get("n"), ("not judged", "not judged"))
                out.append(f"- effect: {floor[0]}; reversible: {floor[1]}; danger: "
                           f"{', '.join(checked['classes'].get(row.get('n'), [])) or 'none found'}")
                out.append(f"- the answer says effect: {inert(row.get('effect'))}; reversible: "
                           f"{inert(row.get('reversible'))}; visible to the attacker: "
                           f"{inert(row.get('visible', False))}; breaks: {inert(row.get('breaks', 'not said'))}; "
                           f"basis: {inert(row.get('basis', 'a source'))}")
            out += shown(row)
    out += ["", "## Conflicts", ""]
    out += [f"- {inert(c.get('id'))}: {inert(c.get('about'))}; the steps follow {inert(c.get('followed'))}"
            for c in found.get("conflict", []) if isinstance(c, dict)] or ["- none"]
    out += ["", "## Where the sources say nothing", ""]
    out += [f"- gap {inert(g.get('item'))}: {inert(g.get('searched'))}" for g in found.get("gap", [])
            if isinstance(g, dict)] or ["- none"]
    out += ["", "## Each approver acknowledges", ""]
    if not to_a_person:
        return "\n".join([*out, f"- the list is {WITHHELD}"]) + "\n"
    out += [f"- {inert(item)}" for item in sorted({
        *(f"unverified:{n}" for n in checked["unverified"]), *(f"gap:{g}" for g in checked["gaps"]),
        *checked["danger"], *(f"local:{s}" for s in checked["local"]),
        *(f"opened:{s}" for s in checked["opened"]), *(f"foreign:{s}" for s in checked["foreign"]),
        *checked["asserted_items"]})] or ["- nothing"]
    return "\n".join(out) + "\n"


def _step(plan, step):
    lines = [f"what: {plain(step['title'])}. {plain(step['do'])}", f"on: {ident(step['target'])}",
             f"effect: {step['effect']}; reversible: {step['reversible']}; gate: {step['gate']}; "
             f"approver: {step['approver']}",
             f"phase: {step['phase']}; wave: {step['wave']}; group: {step['group'] or 'none'}",
             f"rests on: {step['standing']}; module: {step['status']}",
             f"evidence: {'; '.join(_evidence(step)) or 'in every plan'}"]
    if step["restore_before"]:
        lines.append(f"restore only from a point earlier than: {inert(step['restore_before'])}")
    lines += [f"needs: {plain(n)}" for n in step["needs"]]
    how = step["how"]
    lines.append("how here: not said" if how is None else
                 f"how here: {ident(how['how'])}; approver here: {ident(how['approver'])}")
    taken = step.get("procedure")
    if taken and "runbook" in taken:
        lines.append(f"procedure: this environment's runbook {ident(taken['runbook']['title'])}, owned by "
                     f"{ident(taken['runbook']['owner'])}")
    elif taken:
        lines += _procedure(taken)
    for name, label in (("breaks", "breaks"), ("verify", "verify"), ("rollback", "roll back"),
                        ("visible_how", "the attacker sees")):
        if step[name]:
            lines.append(f"{label}: {plain(step[name])}")
    if step["done"] and "procedure_sha256" in step["done"]:
        lines.append(f"done by approval of the procedure {ident(step['done']['procedure_sha256'])}: "
                     f"{inert(step['done']['by'])}, {inert(step['done']['date'])}")
    elif step["done"]:
        lines.append("done, as the record says: " +
                     "; ".join(f"{k} {inert(v)}" for k, v in sorted(step["done"].items())))
    if step["held"]:
        lines.append("held until a decision: it rests on content below the status asked for")
    lines += _fitted(step)
    if "context" in plan and "approver_holder" not in step:
        lines.append(f"who: the role's title (default); no item says who holds {step['approver']}")
    lines += [f"why now: {why}" for why in _why(plan, step["id"])]
    return [f"- {line}" for line in lines]


def _decision(plan, decision):
    options = "; ".join(f"{o['answer']}" + (f" ({plain(o['means'])})" if o.get("means") else "")
                        + f" unblocks {_listed(o['unblocks'])}" for o in decision["options"])
    lines = [f"- question: {plain(decision['question'])}", f"- decider: {decision['decider']}",
             f"- options: {options}", f"- informed by: {_listed(decision['informed_by'])}",
             f"- if nobody decides: {decision['default']}", f"- why: {plain(decision['why'])}"]
    lines += [f"- if refused, blocked until the record changes and the plan is made again: {_listed(o['blocks'])}"
              for o in decision["options"] if o.get("blocks")]
    if decision.get("one_step"):
        lines.append(f"- one step: a small incident. {plain(decision['reopens_on'])}")
    if decision.get("contradiction"):
        why = next(c["why"] for c in plan["contradictions"] if c["id"] == decision["contradiction"])
        lines.append(f"- the contradiction: {inert(why)}")
    return lines


def _communications(plan):
    """The decision points of communication of a declared incident, and the order of recovery where the record states
    priorities. Nothing for a plan that has neither."""
    out = []
    if plan.get("comms"):
        out += ["## Communications decisions", "", plain(plan["comms_note"]), ""]
        for point in plan["comms"]:
            out += [f"- {ident(point['id'])}: decided by {point['role']}: {plain(point['question'])} "
                    f"Answers: {', '.join(point['answers'])}. Deadline: {plain(point['deadline'])}."
                    + (f" About: {_listed(point['concerns'])}." if point["concerns"] else "")]
        out.append("")
    order = plan.get("recovery_order") or {}
    if not order.get("stated") and order.get("note", "").startswith("gap") and plan.get("declaration", {}).get("declared"):
        out += ["## Recovery by business priority", "", plain(order["note"]), ""]
    if order.get("stated"):
        out += ["## Recovery by business priority", "", plain(order["note"]), "",
                *(f"- {ident(row['id'])}: {plain(row['priority'] or 'no priority stated')}, wave {row['wave']}"
                  for row in order["order"]), ""]
    return out


def _fallback(group):
    fallback = group["if_not_at_once"]
    return [plain(fallback["warning"]), "",
            *(f"{n}. {t['tier']}: {_listed(t['steps'])}" for n, t in enumerate(fallback["order"], 1))]


def _handover(plan):
    over = plan.get("handover") or {}
    if not over:
        return ["Not written."]

    def mitigation(row):
        return (f"- {plain(row['mitigation'])} {plain(row['name'])} ({', '.join(plain(n) for n in row['techniques'])}) "
                f"on {_listed(row['where'])}: {plain(row['weakness'])}")

    out = ["### To HUNT", ""]
    for row in over["hunt"]:
        carry = row["carry"]
        window = f"from {inert(carry.get('from', 'not known'))}" + (f" to {inert(carry['to'])}" if "to" in carry else "")
        known = f"; known on {_listed(row['known_on'])}, look elsewhere" if row.get("known_on") else ""
        out.append(f"- {plain(row['technique'])} ({plain(row['why'])}): {_listed(carry['entities'])}; {window}{known}")
    out += ["", "### To HARDEN", "", *map(mitigation, over["harden"])]
    if over["if_confirmed"]:
        out += ["", "Only if what is suspected is confirmed:", "", *map(mitigation, over["if_confirmed"])]
    if over["temporary"]:
        left = set(over["temporary_with_no_lift"])
        out += ["", "Temporary measures, still in force until lifted or kept:", "",
                *(f"- {ident(sid)}" + (" (nothing in this plan lifts it: someone must own it)" if sid in left else "")
                  for sid in over["temporary"])]
    found = over["assess"]
    out += ["", "### To ASSESS", ""]
    out += [f"- test again on {ident(r['target'])}: {plain(r['claim'])}"
            + (f" (after {ident(r['after_step'])})" if r["after_step"] else "") for r in found["claims"]]
    if found["undetected"] is None:
        out.append("- which techniques nothing raised cannot be told without the sources")
    elif found["undetected"]:
        out.append(f"- shown only by a hunt or a report, so no detection raised it: "
                   f"{', '.join(plain(n) for n in found['undetected'])}")
    monitor = found["monitor"]
    out.append(f"- monitor for {int(monitor['days'])} days: {_listed(monitor['watched'])}"
               + (f"; watch as well, though no step does: {_listed(monitor['also_watch'])}"
                  if monitor["also_watch"] else ""))
    out += [f"- monitoring ends only when: {plain(line)}" for line in monitor["exit"]]
    out += [f"- still to be researched: {ident(r['key'])}, which blocks {_listed(r['steps'])}"
            for r in over["open_research"]]
    return out


# The opening, as it stands before step 1 wherever the steps of a response are shown (opening.py). It is not a step:
# no number, no heading of its own and no place in the graph, so a step's number, its wave and its hash are as they
# were. Plain text, since no word of it comes from a source.
OPENING = [opening.TRUSTED, "", *opening.OPENING]


def markdown(plan):
    names = _numbers(plan)
    out = _header(plan) + _before_you_start(plan) + _to_research(plan)
    if plan["steps"]:
        out += OPENING + [""]
    out += _waves(plan) + ["## Steps", ""]
    for step in plan["steps"]:
        out += [f"### {names[step['id']]} {ident(step['id'])}", "", *_step(plan, step), ""]
    out += ["## Decisions", ""]
    for decision in plan["decisions"]:
        out += [f"### {names[decision['id']]} {ident(decision['id'])}", "", *_decision(plan, decision), ""]
    out += _communications(plan)
    out += ["## Groups", ""]
    for group in plan["groups"]:
        out += [f"- {ident(group['id'])}: one move in {plain(group['window'])}; gate {group['gate']}; "
                f"{_listed(group['members'])}"]
    for group in plan["groups"]:
        if "if_not_at_once" in group:
            out += ["", "## Containment that cannot happen at once", "", *_fallback(group)]
    out += ["", "## Stop conditions", "",
            *(f"- {plain(s['when'])} Halts: {plain(s['halts'])} {plain(s['then'])}" for s in plan["stop"]), "",
            "## Handover", ""]
    out += _handover(plan)
    return "\n".join(out) + "\n"


def approval(plan, node_id):
    """What an approver is shown for one step or group. Anything else raises ValueError."""
    steps = {s["id"]: s for s in plan["steps"]}
    if node_id in steps:
        return "\n".join([*_incomplete(plan), f"# Approve {ident(node_id)}", "",
                          *_step(plan, steps[node_id])]) + "\n"
    group = next((g for g in plan["groups"] if f"group:{g['id']}" == node_id), None)
    if group is None:
        raise ValueError(f"no step or group {node_id!r} in this plan")
    out = [*_incomplete(plan), f"# Approve the group {ident(group['id'])} as one", "",
           f"- window: {plain(group['window'])}",
           f"- gate: {group['gate']}", f"- why: {plain(group['why'])}", ""]
    if group.get("held_out"):
        out += [plain(group["warning"]), "",
                *(f"- not part of this approval, held out: {ident(r['step'])} ({plain(r['doubt'])})"
                  for r in group["held_out"]), ""]
    if "if_not_at_once" in group:
        out += ["## If it cannot all be done at once", "", *_fallback(group), ""]
    for member in group["members"]:
        out += [f"## {ident(member)}", "", *_step(plan, steps[member]), ""]
    return "\n".join(out) + "\n"
