"""The clearplan command.

Content: get a technique's response or one section of it, show an action, list techniques, check the written files,
print the hashes for a record. Input: take sources into an incident folder, list their candidates, draft, check, show
and confirm the incident record. Planner: plan, lint a plan, say what is next by an executor's ledger, what a new plan
changes, what an approver is shown, the handover, and write the research requests. It reads and writes files; it never
acts.

Exit 0, or 1 for a failed check or a rejected file, record or plan, or 2 for input it does not know, or 3 for a plan
that is served and is incomplete.
"""

import argparse
import contextlib
import datetime
import difflib
import io
import json
import re
import sys
import traceback
from pathlib import Path

from . import adapters, afteraction, answer, answers, candidates, catalogue, checks, context_cli, contract, danger, derive, describe
from . import fit, grounding, hardening, ledger, opening
from . import improvement, lint, proclib, procedure, record
from . import approval as approving
from . import reference as reference_
from . import render, request, scenarios, sources, status, tomlout, trust
from . import plan as planner
from .library import DATA, Library
from .model import (QUESTIONS, SECTIONS, SOURCE_KINDS, STATUSES, ModuleRejected, PlanConflict, PlanRejected,
                    ProcedureRejected, RecordRejected, UnknownAction, UnknownBinding, UnknownPlatform, UnknownSection,
                    UnknownTechnique, nearest_technique)

# the sections of a whole response, in order; MITRE's mitigations are shown only when asked for. Of these, `uses`
# lists the steps to do and so carries the fixed opening before its first step (opening.py)
WHOLE = ("residue", "uses", "implies", "locate", "harden", "assess", "blind", "sources")
# the section that lists the steps to do: the one a --json answer carries the opening beside
STEPS = ("uses",)
# the section read before the opening is asked, so its --json answer carries what the opening holds beside its text
IMPLIED = ("implies",)


def status_line(technique, platform=None):
    if technique.external:
        return "status: external"
    if platform:
        return f"status: {status.of(technique, platform)} ({platform.lower()})"
    return "status: " + ", ".join(f"{p}={status.of(technique, p)}" for p in technique.platforms)


def whole_response(technique, platform=None, binding=None):
    """A whole response. The section `implies` shows the opening's line first, through model.implies_lines."""
    blocks = [technique.section("summary", platform)]
    texts = [(name, technique.section(name, platform, binding)) for name in WHOLE]
    if technique.response is not None and technique.response.external:
        blocks.append(f"## external\n{technique.response.external}")
    elif len({text for _, text in texts}) == 1:
        # no response, or nothing for the platform: say it once
        blocks.append(texts[0][1])
    else:
        blocks += [f"## {name}\n{text}" for name, text in texts]
    return "\n\n".join(blocks)


def read(library, name, section=None, platform=None, binding_name=None):
    """(the technique, the platform in lower case or None, the actions the binding lacks, the text asked for)."""
    technique = library.technique(name)
    platform = technique.resolve_platform(platform)
    binding = None if binding_name is None else library.binding(binding_name)
    body = technique.section(section, platform, binding) if section else whole_response(technique, platform, binding)
    missing = [] if binding is None else \
        library.missing(binding, [use["action"] for use in technique.uses_for(platform)])
    return technique, platform, missing, body


def get(library, args):
    technique, platform, missing, body = read(library, args.id, args.section, args.platform, args.binding)
    if missing:
        # before everything else: this environment cannot do all of it
        print(f"missing actions here: {', '.join(missing)}")
    print(status_line(technique, platform))
    print(body)
    return 0


def action_lines(library, name):
    """The text of `action`: its status line, then what it says."""
    found = library.action(name)
    lines = [f"status: {status.of_action(library, name)}", f"{found.id} {found.title}"]
    for field in ("phase", "domain", "target", "classes", "effect", "reversible", "approver", "platforms", "needs",
                  "do", "breaks", "verify", "rollback", "visible", "visible_how"):
        value = getattr(found, field)
        if field == "visible":
            value = "yes" if value else "no"
        elif field == "needs":
            value = " / ".join(value)
        elif isinstance(value, list):
            value = ", ".join(value)
        if value:
            lines.append(f"{field}: {value}")
    return lines


def action(library, args):
    print("\n".join(action_lines(library, args.name)))
    return 0


def hashes(library, args):
    """What whoever writes a record puts in it."""
    if [args.id is not None, args.rules, args.action is not None].count(True) != 1:
        raise ValueError("give one of: a technique ID, --rules, --action NAME")
    if args.binding is not None and args.id is None:
        raise ValueError("--binding goes with a technique ID: only a response has test runs")
    if args.rules:
        if not library.rules_files():
            raise ValueError("there are no rules files")
        lines = [f'sha256 = "{library.rules_hash()}"']
    elif args.action is not None:
        lines = [f'sha256 = "{library.action(args.action).sha256}"']
    else:
        technique = library.technique(args.id)
        technique.refuse_if_rejected()
        if technique.response is None:
            raise ValueError(f"no response module for {technique.id}")
        lines = [f'sha256 = "{technique.response.sha256}"']
        if args.binding is not None:
            library.binding(args.binding)
            lines.append(f'binding_sha256 = "{library.binding_hash(args.binding)}"')
    print("\n".join(lines))
    return 0


def listing(library, args):
    for number in library.list(args.tactic, args.platform, args.status, args.action):
        print(f"{number} {library.name_of(number)}")
    return 0


def _missing_sections(technique):
    """Section names a written, non-external response lacks. Of WHOLE, all but `sources` are attributes of the
    response; `sources` is made of its uses (model.py `_sources`), so it is missing only where no use says what it
    rests on."""
    response = technique.response
    if response is None or response.external:
        return []
    missing = [name for name in WHOLE if name != "sources" and not getattr(response, name)]
    if not any(use["basis"] for use in response.uses):
        missing.append("sources")
    return missing


def _gap_item(library, number, platform=None):
    """The gap entry for one technique, or None if it has no gaps."""
    technique = library.technique(number)
    if technique.external and technique.response is None:
        return None  # it happens outside the reader's machines: there is nothing to write here
    words = status.words_of(technique, platform)
    flags, reasons = [], []
    if technique.external:
        flags.append("external")
    if technique.rejected:
        flags.append("rejected")
        reasons.append("rejected response")
        state = "rejected"
    elif technique.response is None:
        reasons.append("no written response")
        state = "skeleton"
    else:
        written = [w for w in words.values() if w not in ("skeleton", "external")]
        order = {w: i for i, w in enumerate(STATUSES)}
        if technique.external or technique.response.external:
            state = "external"
        else:
            state = min(written, key=lambda w: order.get(w, 0)) if written else "skeleton"
            for name in _missing_sections(technique):
                reasons.append(f"missing section {name}")
            folded = platform.casefold() if platform is not None else None
            target = [folded] if folded is not None else list(technique.platforms)
            all_uses = technique.uses_for(None)
            for p in target:
                if words.get(p.casefold()) == "skeleton" or (all_uses and not technique.uses_for(p)):
                    reasons.append(f"missing platform {p}")
    if not reasons:
        return None
    return {"id": number, "title": library.name_of(number), "kind": "response", "state": state,
            "flags": flags, "gaps": reasons}


def gap_items(library, tactic=None, platform=None, wanted=None, action=None):
    """The techniques with gaps, in `list` order."""
    found = library.list(tactic, platform, wanted, action)
    items = []
    for number in found:
        item = _gap_item(library, number, platform)
        if item is not None:
            items.append(item)
    return items


def _check_limit(limit):
    if limit is not None and limit < 1:
        raise ValueError("--limit must be a positive whole number")
    return limit


def gaps_answer(items, limit=None, private=False):
    _check_limit(limit)
    shown = items if limit is None else items[:limit]
    more = len(items) - len(shown)
    return contract.answer("gaps", {"total": len(items), "items": shown, "more": more},
                           cut=more > 0, private=private)


def gaps(library, args):
    # the numbers of gaps_answer: one computation of the limit, the shown items and `more` for both forms
    said = gaps_answer(gap_items(library, args.tactic, args.platform, args.status, args.action), args.limit)["data"]
    shown, more, total = said["items"], said["more"], said["total"]
    for item in shown:
        print(f"{item['id']} {item['title']} | {item['state']} | {', '.join(item['gaps'])}")
    print(f"total: {total}" + (f" ({more} more not shown)" if more else ""))
    return 0


NOTES = 50          # printed of one kind; the rest are counted
SHOWN = 300         # characters of one value of a source; the rest are counted
MAX_PLAN = 64_000_000


def _safe(text):
    """Text from a source or a record, fit for a terminal: no control character reaches it."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))
    return text if len(text) <= 2000 else text[:2000] + "..."


def _say(text):
    print(_safe(text))


def _problems(found):
    """A problem that holds lines to paste shows them indented, so that none of them reads as a line of the program's."""
    for problem in found:
        first, *rest = problem.split("\n")
        _say(first)
        for line in rest:
            _say(f"    {line}")


def _notes(notes):
    for note in notes[:NOTES]:
        _say(f"note: {note}")
    if len(notes) > NOTES:
        _say(f"note: and {len(notes) - NOTES} more")


def _capped(text):
    text = str(text)
    return text if len(text) <= SHOWN else f"{text[:SHOWN]} [{len(text) - SHOWN} more characters not shown]"


def _bundle(folder):
    if not Path(folder, "manifest.json").is_file():
        raise ValueError(f"no incident folder (no manifest.json) at {str(folder)!r}")
    try:
        return sources.Bundle(folder)
    except ValueError as error:
        raise RecordRejected(str(error)) from None


def _record(folder):
    """(the path, the data) of the folder's record."""
    path = record.record_path(folder)
    if path is None:
        raise ValueError(f"no record.toml or record.json in {str(folder)!r}")
    data, why = record.load(path)
    if data is None:
        raise RecordRejected(f"{path.name}: {why}")
    return path, data


def _formed(library, data):
    return record.problems(data, library.skeletons, library.actions)


def intake(args):
    kinds = {}
    for given in args.kind or []:
        name, equals, kind = given.rpartition("=")
        if not equals or kind not in SOURCE_KINDS:
            raise ValueError(f"--kind is NAME=KIND, KIND one of: {', '.join(SOURCE_KINDS)}")
        kinds[name] = kind
    out = Path(args.out).resolve()
    if any((parent / ".git").exists() for parent in (out, *out.parents)):
        print("clearplan: warning: an incident folder belongs outside every repository", file=sys.stderr)
    entries = sources.intake(args.files, args.out, kinds)["sources"]
    bundle = sources.Bundle(args.out)
    for entry in entries:
        _say(f"{entry['id']} {entry['kind']} {entry['name']} ({entry['items']} items)")
        if entry["kind"] in ("report", "log") and sources.is_hunt("\n".join(bundle.data(entry["id"])).encode("utf-8")):
            _say(f"note: {entry['name']} looks like a hunt outcome and is not taken as one; if it is HUNT's, take the "
                 f"files again with --kind {entry['name']}=hunt-outcome")
    return 0


def _candidates(folder):
    """[{kind, value, at, count}] of an incident folder, a url with its secrets cut and every value capped."""
    return [{"kind": found["kind"],
             "value": _capped(grounding.cut_secrets(found["value"]) if found["kind"] == "url" else found["value"]),
             "at": found["at"], "count": found["count"]} for found in candidates.find(_bundle(folder))]


def listed_candidates(args):
    for found in _candidates(args.folder):
        _say(f"{found['kind']} {found['value']}  {found['at']}  x{found['count']}")
    return 0


def new_record(args):
    if args.folder is None:
        print(record.template(), end="")
        return 0
    if not Path(args.folder).is_dir():
        raise ValueError(f"no folder at {args.folder!r}")
    _write_record(args.folder, record.template())
    return 0


def _write_record(folder, text):
    refused = "there is a record already; it is not overwritten"
    if record.record_path(folder) is not None:
        raise RecordRejected(refused)
    try:
        with open(Path(folder, "record.toml"), "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError:
        raise RecordRejected(refused) from None
    _say(f"wrote {Path(folder, 'record.toml')}")


def draft(args):
    library = Library(args.data)
    bundle, notes = _bundle(args.folder), []
    data = adapters.draft_record(bundle, args.id, args.author, library.data_dir, notes)
    _write_record(args.folder, tomlout.dumps(data))
    _notes(notes)
    found = _formed(library, data)
    _problems(found)
    return 1 if found else 0


def _proposers(data):
    value = data.get("proposed_by")
    return [m for m in value if isinstance(m, str)] if isinstance(value, list) else []


def _check(library, folder, model_author, person_authored, confirming=None):
    """(data, problems, notes) of the folder's record. It is held to a model's rules unless a person has confirmed
    exactly this record or --person-authored declares it, for this run, a person's (grounding.strict). confirming: the
    name of the person confirming it now; they, or whoever confirmed it as it is, vouch for what is asserted by their
    name."""
    _, data = _record(folder)
    bundle = _bundle(folder)
    found = _formed(library, data)
    if found:
        return data, found, []
    # a model named on the command line as this record's: no confirmation and no declaration lifts the rules
    named = model_author is not None and model_author in (data["author"], *_proposers(data))
    if named and person_authored:
        raise ValueError("--person-authored contradicts --model-author: the record is that model's")
    confirmation = record.confirmed(folder)
    confirmed = not named and confirmation is not None
    person = person_authored and not named
    vouched = confirming or (confirmation["by"] if confirmation else None)
    if vouched in (model_author, *_proposers(data)):
        vouched = None
    found = grounding.problems(data, bundle, person, confirmed, vouched) + grounding.secrets(data)
    if not grounding.strict(data, person, confirmed):
        held = "confirmed by a person as it is" if confirmed else "declared a person's for this run"
    elif _proposers(data):
        held = f"held to the rules for a model: it holds proposals of {', '.join(_proposers(data))}"
    else:
        held = "held to the rules for a model (--person-authored if a person wrote it)"
    notes = [f"not accounted for: {c['kind']} {_capped(grounding.cut_secrets(c['value']))} ({c['at']})"
             for c in grounding.unaccounted(data, bundle)]
    made = record.Record(data)
    notes += [f"contradiction {c['id']}: {c['why']}"
              for c in derive.contradictions(made, derive.implied(made, library))]
    skipped = grounding.asserted(data)
    if skipped:
        notes.append(f"{skipped} asserted entries are a person's word; no source was checked for them")
    return data, found, [held, *notes]


def check_record(args):
    _, found, notes = _check(Library(args.data), args.folder, args.model_author, args.person_authored)
    _problems(found)
    _notes(notes)
    if not found:
        print("clean")
    return 1 if found else 0


def _timeline(view):
    def when(finding):
        moment = derive.moment_of(finding.get("time"))
        return (moment is None, moment.isoformat() if moment else "", finding["id"])

    for finding in sorted(view.data.get("finding", []), key=when):
        unknown = when(finding)[0]
        targets = ", ".join(view.step_target(e) for e in finding["about"])
        written = f": {finding['time']} as written" if unknown and finding.get("time") else ""
        _say(f"{'-' if unknown else finding['time']}  {finding['id']}  {finding['kind']} {finding['standing']}  "
             f"{targets}" + (f"  (unknown time{written})" if unknown else ""))


def show(args):
    library = Library(args.data)
    _, data = _record(args.folder)
    found = _formed(library, data)
    if found:
        _problems(found)
        return 1
    view = record.Record(data)
    by = record.confirmed(args.folder)
    state = f"confirmed by {by['by']} on {by['date']}" if by else "not confirmed"
    _say(f"{view.id}  author: {view.author}  strategy: {view.strategy}  {state}")
    if args.timeline:
        _timeline(view)
        return 0
    for kind, row in view.entities():
        _say(f"entity {row['id']}  {view.step_target(row['id'])}")
    for finding in sorted(data.get("finding", []), key=lambda f: f["id"]):
        targets = ", ".join(view.step_target(e) for e in finding["about"])
        _say(f"finding {finding['id']}  {finding['kind']} {finding['standing']}  {targets}")
    for technique in view.techniques():
        _say(f"technique {technique['id']}  {technique['standing']}  {technique['platform']}")
    for question in QUESTIONS:
        _say(f"answer {question}: {view.answer(question)}")
    for contradiction in derive.contradictions(view, derive.implied(view, library)):
        _say(f"contradiction {contradiction['id']}: {contradiction['why']}")
    return 0


def _timeline_key(finding):
    moment = derive.moment_of(finding.get("time"))
    return (moment is None, moment.isoformat() if moment else "", finding["id"])


def shown_answer(library, args):
    """`record show` as an answer; a record that fails its form is refused with its problems."""
    _, data = _record(args.folder)
    found = _formed(library, data)
    if found:
        return contract.failure("record show", "rejected", "the record fails its check", problems=found,
                                        private=True), 1
    view = record.Record(data)
    findings = sorted(data.get("finding", []), key=_timeline_key if args.timeline else lambda f: f["id"])
    return answers.record_show_answer(
        view, data, record.confirmed(args.folder),
        [{"id": row["id"], "target": view.step_target(row["id"])} for _, row in view.entities()],
        [{"id": f["id"], "kind": f["kind"], "standing": f["standing"], "time": f.get("time"),
          "about": [view.step_target(e) for e in f["about"]]} for f in findings],
        [{"id": row["id"], "standing": row["standing"], "platform": row["platform"]} for row in view.techniques()],
        [{"id": c["id"], "why": c["why"]} for c in derive.contradictions(view, derive.implied(view, library))],
        args.timeline), 0


def checked_answer(library, args):
    data, found, notes = _check(library, args.folder, args.model_author, args.person_authored)
    return answers.record_check_answer(data.get("id"), found, notes), 1 if found else 0


# a plan that is served with something missing: neither whole nor refused
INCOMPLETE = 3


def _models(args):
    """The names that are a model's: --model-author and each --model."""
    return [*([args.model_author] if getattr(args, "model_author", None) else []), *(getattr(args, "model", None) or [])]


def binding_commands(library, args):
    """Lines saying what the reference finds of each `command` (in backticks) of a binding's `how` entries."""
    ref = _reference(args)
    if ref is None:
        return ["binding: no --reference, so its commands are not checked"]
    effects = reference_.load_effects()
    out = []
    for name, entry in sorted(library.binding(args.binding).get("action", {}).items()):
        for command in re.findall(r"`([^`\n]{1,300})`", str(entry.get("how", ""))):
            got = reference_.check(command, args.shell, args.os_product, args.os_version, ref, effects)
            out.append(f"binding {name}: {got['result']}"
                       + (f" ({', '.join(got['unknown'])[:100]})" if got["unknown"] else "")
                       + f"; effect {got['effect']} by {got['effect_by']}: {command[:100]}")
    return out or ["binding: no command in backticks in any `how`"]


def _reference(args):
    """The command reference of --reference DIR, or None; a folder that is not there is an error."""
    folder = getattr(args, "reference", None)
    if folder is None:
        return None
    if not Path(folder).is_dir():
        raise ValueError(f"--reference {Path(folder).name}: not a folder")
    return reference_.Reference(folder)


def _misses(args, judged):
    """Append each command that the reference did not find to DIR/misses.toml: the command's name, the shell, the
    product and the version, nothing else (design 8.1)."""
    folder = getattr(args, "reference", None)
    if folder is None:
        return
    path = Path(folder, "misses.toml")
    have = path.read_text(encoding="utf-8") if path.is_file() else ""
    added = []
    for _, _, _, checked, _ in judged:
        for found in checked["commands"].values():
            if found["result"] == "unknown-command" and found["parts"]:
                row = found["parts"][0]
                lines = f'[[miss]]\ncommand = {tomlout.quote(row["command"][:100])}\nshell = {tomlout.quote(found["shell"])}\n' \
                        f'product = {tomlout.quote(found["product"])}\nversion = {tomlout.quote(found["version"])}\n\n'
                if lines not in have and lines not in added:
                    added.append(lines)
    if added:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("".join(added))


def _planned(args, requests=None, parts=None):
    """The plan of the folder's record, or None where the record fails its check. parts: a dict that is filled with the
    library, the record and the sources it was made from."""
    library = Library(args.data)
    # local_only: a server whose client's model may not see the private folder lays none of it over the plan
    family = None if getattr(args, "local_only", False) else context_cli.family_dir(getattr(args, "context", None))
    if family is not None:
        # the private folder gives only what a flag did not
        context_cli.attach(library, family)
        for name, value in context_cli.defaults(family, args, library).items():
            setattr(args, name, value)
    data, found, notes = _check(library, args.folder, args.model_author, args.person_authored)
    if found:
        # what `record check` refuses is not planned: a read-only step may run before anyone has confirmed it
        _problems(found)
        _notes(notes[:1])
        return None
    binding = None if args.binding is None else library.binding(args.binding)
    as_of = getattr(args, "as_of", None)
    if as_of is not None and checks.as_date(as_of) is None:
        raise ValueError("--as-of is a real calendar date, YYYY-MM-DD")
    # the sources too: nothing in them goes into a research request
    bundle, made = _bundle(args.folder), record.Record(data)
    if parts is not None:
        parts.update(library=library, record=made, bundle=bundle, binding=binding)
    store = procedure.Store(incident=args.folder, binding=binding, as_of=as_of,
                            library=getattr(args, "procedures", None), sources=getattr(args, "sources", None),
                            models=_models(args), reference=_reference(args))
    plain = planner.build(made, library, args.binding, record.confirmed(args.folder),
                          getattr(args, "min_status", None), store=store, bundle=bundle, requests=requests)
    said = [f"--binding {args.binding} is the binding used, and clear/obligations.toml of the folder is added to its "
            "obligations"] if library.obligations_added(args.binding) else []
    made_plan = plain if family is None else _fitted(plain, family, library, made, bundle, store,
                                                     getattr(args, "adopt", None) == "plan", said)
    return made_plan if getattr(args, "hardening", None) is None else _hardened(
        made_plan, args.hardening, library, made, bundle, store)


def _hardened(plan, path, library, made, bundle, store):
    """The plan with HARDEN's hold requests laid over it as decisions before lifts. A plan the linter refuses is not
    returned."""
    rows, notes, digest, extra = hardening.read(path)
    laid = hardening.lay(plan, rows, notes, digest, library, danger.load_table(library.data_dir), extra)
    where = {"incident": store.incident, "sources": store.sources, "models": store.models,
             "reference": store.reference, "effects": store.effects, "library": store.library}
    if problems := lint.problems(laid, made, library, bundle=bundle, where=where):
        raise PlanRejected("the plan with the hardening laid over it breaks what the plan keeps:\n" + "\n".join(problems))
    return laid


def _fitted(plain, family, library, made, bundle, store, adopt=False, said=()):
    """The plan laid over with the pack of the private folder. A fitted plan the linter refuses is not returned."""
    pack = context_cli.load_pack(family, context_cli.vocab_of(library))
    pack.notes += [*library.private_notes, *said]
    fitted = fit.apply(plain, pack, library, adopt=adopt)
    where = {"incident": store.incident, "sources": store.sources, "models": store.models,
             "reference": store.reference, "effects": store.effects, "library": store.library}
    if problems := lint.problems(fitted, made, library, bundle=bundle, where=where):
        raise PlanRejected("the plan fitted to the context breaks what the plan keeps:\n" + "\n".join(problems))
    return fitted


def planned(args):
    made = _planned(args)
    if made is None:
        return 1
    text = planner.dumps(made) if args.format == "json" else render.markdown(made)
    if args.out is None:
        print(text, end="")
    else:
        _write(Path(args.out), text)
    return INCOMPLETE if made["incomplete"] else 0


def _write(path, text):
    """Write a file of ours: a link is not written through."""
    if path.is_symlink():
        raise ValueError(f"{path.name}: a link is not written to")
    path.write_text(text, encoding="utf-8", newline="\n")


def research_request(args):
    """The requests of what the plan researches: the only thing a researcher is given. Nothing is sent anywhere."""
    asked = {}
    made = _planned(args, asked)
    if made is None:
        return 1
    entries = [r for r in made["research"] if args.key in (None, r["key"])]
    if args.key is not None and not entries:
        raise ValueError(f"nothing in the plan researches {args.key!r}; keys: "
                         f"{', '.join(r['key'] for r in made['research']) or 'none'}")
    # one request that would carry something of the incident, and none is written
    if refused := [f"{r['key']}: {why}" for r in entries for why in r["refused"]]:
        for line in refused:
            _say(line)
        print("clearplan: no request is written", file=sys.stderr)
        return 1
    form = request.markdown if args.format == "md" else request.dumps
    texts = {f"{asked[r['key']]['id']}.{args.format}": form(asked[r["key"]]) for r in entries}
    if args.show:
        print("".join(texts[name] for name in sorted(texts)), end="")
        return 0
    out = Path(args.out) if args.out else Path(args.folder, "research", "requests")
    for part in (out, *([] if args.out else [out.parent])):
        if part.is_symlink():
            raise ValueError(f"{part.name}: a link is not written to")
    out.mkdir(parents=True, exist_ok=True)
    for name, text in sorted(texts.items()):
        _write(out / name, text)
        _say(f"wrote {out / name}")
    return 0


# --- research: the folder a researcher returns, and what is done with it ---

def _rid(text):
    if not answer.REQUEST_ID.fullmatch(text):
        raise ValueError("a request id is rq- and twelve hex digits")
    return text


def _research_folder(args, must_exist=True):
    root = Path(args.folder, "research")
    if root.is_symlink():
        raise ValueError("research is a link")
    folder = root / _rid(args.id)
    if must_exist and not folder.is_dir():
        raise ValueError(f"no folder {folder.name} in {root.name}")
    return root, folder


def _asked(args):
    """(plan, {request id: (key, request)}, parts) of the incident folder."""
    asked, parts = {}, {}
    made = _planned(args, asked, parts)
    if made is None:
        return None
    return made, {r["id"]: (key, r) for key, r in asked.items()}, parts


def _one(args, found):
    made, asked, parts = found
    if args.id not in asked:
        raise ValueError(f"the plan asks no request {args.id}; it asks: {', '.join(sorted(asked)) or 'none'}")
    key, request_ = asked[args.id]
    entry = next(r for r in made["research"] if r["key"] == key)
    step = next(s for s in made["steps"] if s["id"] == entry["steps"][0])
    return key, request_, parts["library"].actions[step["action"]]


def _judge(args, found, root, ids=None):
    """[(request id, key, research, checked, action)] for the folders that hold an answer."""
    made, asked, parts = found
    table = trust.load_table(parts["library"].data_dir, getattr(args, "sources", None))
    out = []
    for rid in sorted(ids or asked):
        if rid not in asked or not (root / rid).is_dir():
            continue
        key, request_ = asked[rid]
        args.id = rid
        _, _, action = _one(args, found)
        research = answer.Research(root / rid)
        checked = approving.checks_of(research, request_, parts["library"], parts["record"], parts["bundle"], table,
                                     [*_models(args), *parts["record"].data.get("proposed_by", [])],
                                     reference=_reference(args), extra_overrides=getattr(args, "override", None) or ())
        out.append((rid, key, research, checked, action))
    return out


def research_capture(args):
    root, folder = _research_folder(args, must_exist=False)
    if "://" in str(args.file):
        raise ValueError("capture takes a local file: nothing here fetches anything")
    if args.local == bool(args.url):
        raise ValueError("a capture has --url, or --local and no url")
    folder.mkdir(parents=True, exist_ok=True)
    sid = answer.capture(folder, args.file, args.url, args.retrieved, args.by, args.publisher or "",
                         args.title or "", "local" if args.local else "web")
    _say(f"{sid} captured into {folder.name}")
    return 0


def research_new_answer(args):
    found = _asked(args)
    if found is None:
        return 1
    _, request_, _ = _one(args, found)
    root, folder = _research_folder(args, must_exist=False)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "answer.toml"
    if path.exists() or path.is_symlink():
        raise ValueError("there is an answer already; it is not overwritten")
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(answer.template(request_))
    _say(f"wrote {path}")
    return 0


def research_locate(args):
    _, folder = _research_folder(args)
    for found in answer.locate(answer.Research(folder), args.text) or ["nothing holds that text"]:
        _say(found)
    return 0


def research_check(args):
    found = _asked(args)
    if found is None:
        return 1
    root = Path(args.folder, "research")
    judged = _judge(args, found, root, [args.id] if args.id else None)
    if args.id and not judged:
        raise ValueError(f"no folder {args.id} in research")
    failed = 0
    _misses(args, judged)
    for rid, key, research, checked, action in judged:
        _say(f"{rid} {key}")
        _problems(checked["problems"])
        failed += bool(checked["problems"])
        if research.answer is not None and not checked["problems"]:
            wanted = approving.needed(research, action, checked)
            for note in checked["notes"]:
                _say(f"note: {note}")
            for sid in checked["flagged"]:
                _say(f"note: source {sid} holds text addressed to a model; it grounds nothing until cleared by name")
            _say(f"note: roles: {', '.join(wanted['roles'])}; to choose: {', '.join(wanted['choose']) or 'none'}; to "
                 f"acknowledge: {', '.join(wanted['acknowledge']) or 'nothing'}")
            _say(f"{rid}: {approving.standing(research, approving.read(root), action, checked, _models(args))}")
    if not judged:
        _say("nothing to check")
    return 1 if failed else 0


def research_show(args):
    found = _asked(args)
    if found is None:
        return 1
    key, request_, action = _one(args, found)
    root, folder = _research_folder(args)
    (_, _, research, checked, _), = _judge(args, found, root, [args.id])
    for line in render.procedure(found[0], research, key, checked).splitlines():
        _say(line)
    return 0


def research_compare(args):
    root, folder = _research_folder(args)
    first = answer.Research(folder).answer or {}
    other = answer._toml(Path(args.other), answer.MAX_ANSWER)
    if other is None:
        raise ValueError("there is no answer to compare with")
    rows, positions = [], []
    keep = lambda text: str(text)[:200]                                                 # noqa: E731
    checks_ = (("steps", lambda a: [s.get("n") for s in a.get("step", [])]),
               ("commands", lambda a: [s.get("command") for s in a.get("step", [])]),
               ("effects", lambda a: [(s.get("effect"), s.get("reversible")) for s in a.get("step", [])]),
               ("versions", lambda a: a.get("applies", {}).get("versions", [])),
               ("not_for", lambda a: a.get("applies", {}).get("not_for", [])),
               ("rollbacks", lambda a: [(r.get("of"), r.get("command")) for r in a.get("rollback", [])]))
    for name, take in checks_:
        one, two = take(first), take(other)
        if one != two:
            rows.append({"id": f"differs-{name}", "about": f"The two answers differ in their {name}.",
                         "followed": "a"})
            positions += [{"id": "a", "conflict": f"differs-{name}", "says": keep(one)},
                          {"id": "b", "conflict": f"differs-{name}", "says": keep(two)}]
    if not rows:
        _say("no difference in steps, commands, effects, versions or rollbacks")
        return 0
    print("# paste into the answer, give each position the places it cites, and set followed to the position the "
          "steps follow")
    print(_safe(tomlout.dumps({"conflict": rows, "position": positions})), end="")
    return 0


def research_approve(args):
    found = _asked(args)
    if found is None:
        return 1
    key, request_, action = _one(args, found)
    root, folder = _research_folder(args)
    (_, _, research, checked, _), = _judge(args, found, root, [args.id])
    models = [*_models(args), *found[2]["record"].data.get("proposed_by", [])]
    approving.approve(root, research, args.by, args.role, args.date, args.version, args.choose or [], args.ack or [],
                     args.clear or [], models, action, checked, sha256=args.sha256,
                     asserted=args.assert_ or [], overridden=args.override or [])
    state = approving.standing(research, approving.read(root), action, checked, models)
    _say(f"approved {args.id} ({key}) procedure_sha256 {args.sha256} by {args.by.strip()} on {args.date}: now {state}")
    return 0


def research_status(args):
    found = _asked(args)
    if found is None:
        return 1
    for entry in found[0]["research"]:
        _say(f"{entry['key']}  {entry['request'] or 'no request'}  {entry['state']}  waits: "
             f"{len(entry['steps'])} step(s)")
        for why in entry["why"][:5]:
            _say(f"  {why}")
        for why in entry["refused"]:
            _say(f"  no request: {why}")
    return 0


# --- the library of approved procedures ---

def research_promote(args):
    found = _asked(args)
    if found is None:
        return 1
    key, request_, _ = _one(args, found)
    root, _ = _research_folder(args)
    (_, _, research, checked, _), = _judge(args, found, root, [args.id])
    parts = found[2]
    forbidden = request._of_the_incident(parts["record"], parts["bundle"])
    made = proclib.promote(research, request_, key, forbidden, parts["record"].id, [s["id"] for s in found[0]["steps"]],
                           parts["library"], Path(args.to), public=args.public, problems_of_answer=checked["problems"])
    _say(f"promoted {args.id} ({key}) to {made.name} sha256 {made.sha256}: "
         + ("a lead, never a procedure" if args.public else "not approved: approving for a library is its own act"))
    return 0


def _library_entries(args, key=None):
    root = Path(args.libdir)
    if not root.is_dir():
        raise ValueError(f"{root.name}: not a folder")
    return root, proclib.entries(root, key)


def research_library(args):
    library = Library(args.data)
    root, found = _library_entries(args, args.key)
    table = trust.load_table(library.data_dir, getattr(args, "sources", None))
    for entry in found:
        rows = proclib.records(root, entry.key) if not entry.problems else None
        judged = proclib.judge(entry, rows, library, getattr(args, "as_of", None), _models(args), table) if rows else None
        _say(f"{entry.name}  sha256 {entry.sha256}  {'lead' if entry.public else (judged or {}).get('state', 'refused')}")
        for why in (judged["why"] if judged else entry.problems)[:5]:
            _say(f"  {why}")
        if judged and judged["checked"] and not entry.public:
            wanted = approving.needed(entry.research, library.actions[proclib.family(entry.key)[0]], judged["checked"])
            _say(f"  approvers: {', '.join(wanted['roles'])}; acknowledge: {', '.join(wanted['acknowledge']) or 'nothing'}")
    return 0


def research_approve_library(args):
    library = Library(args.data)
    root, found = _library_entries(args, args.key)
    entry = next((e for e in found if e.sha256 == args.sha256), None)
    if entry is None:
        raise ProcedureRejected("no revision of that key has that sha256: run `research library` and read it again")
    proclib.approve(root, entry, library, args.by, args.role, args.date, args.version, args.choose or [],
                    args.ack or [], args.clear or [], _models(args), sha256=args.sha256)
    judged = proclib.judge(entry, proclib.records(root, entry.key), library, getattr(args, "as_of", None), _models(args))
    _say(f"approved {entry.name} by {args.by.strip()} on {args.date}: now {judged['state']}")
    return 0


def research_recheck(args):
    root, found = _library_entries(args, args.key)
    found = [e for e in found if not e.public and not e.problems]
    if not found:
        raise ValueError(f"the library holds no procedure of {args.key}")
    asked = request.recheck(args.key, max(found, key=lambda e: e.rev).research)
    text = request.dumps(asked)
    if args.out is None:
        print(text, end="")
    else:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        _write(out / f"{asked['id']}.json", text)
        _say(f"wrote {asked['id']}.json: addresses and hashes only")
    return 0


def research_renew(args):
    root, found = _library_entries(args, args.key)
    found = [e for e in found if not e.public and not e.problems]
    if not found:
        raise ValueError(f"the library holds no procedure of {args.key}")
    entry = max(found, key=lambda e: e.rev)
    limits = request.load_rules(Library(args.data).data_dir)["limits"]
    proclib.renew(root, entry, Path(args.captures), args.by, args.date, limit=limits["advisory_age_days"],
                  today=datetime.date.today())
    _say(f"renewed {entry.name} on {args.date}: nothing it cites has changed")
    return 0


def research_used(args):
    library = Library(args.data)
    top = proclib.used(Path(args.libdir), args.key, library, args.outcome, args.date, args.version,
                        sha256=args.sha256)
    _say(f"recorded: {top.name} {args.outcome} on {args.date} for version {args.version}")
    return 0


def _plan_file(path):
    """A plan as clearplan wrote it: one changed since is not read."""
    try:
        made = json.loads(sources.read_regular(path, MAX_PLAN).decode("utf-8"))
        if not isinstance(made, dict) or made.get("schema") != planner.SCHEMA:
            raise ValueError
        same_ = made.get("sha256") == planner.plan_sha256(made)
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise PlanRejected(f"{Path(path).name}: not a plan ({str(error)[:200] or 'wrong schema'})") from None
    if not same_:
        raise PlanRejected(f"{Path(path).name}: its sha256 is not that of its content: it was changed")
    return made


def write_catalogue(args):
    found, rejected = catalogue.build(Library(args.data), args.date)
    print(catalogue.dumps(found))
    if rejected:
        print(f"clearplan: parts rejected and not listed, run clearplan check: {', '.join(rejected)}", file=sys.stderr)
        return INCOMPLETE   # served, with something left out
    return 0


def emit(document):
    """Printed as UTF-8 whatever the locale says."""
    text, binary = contract.dumps(document), getattr(sys.stdout, "buffer", None)
    if binary is None:
        sys.stdout.write(text)
    else:
        sys.stdout.flush()
        binary.write(text.encode("utf-8"))
        binary.flush()


def _json(value):
    # ASCII: nothing of a source reaches a terminal as it was written
    print(json.dumps(value, sort_keys=True, indent=1))


def _plain_again(args, library, data, made):
    """The plan of the record with no context laid over it, from the folder: the plan's own words are not trusted for
    anything but the name of the binding and the date it was made for."""
    name = made.get("binding")
    binding = None if name is None else library.binding(name)
    store = procedure.Store(incident=args.record, binding=binding, as_of=made.get("as_of"),
                            library=getattr(args, "procedures", None), sources=getattr(args, "sources", None),
                            models=[], reference=_reference(args))
    return planner.build(record.Record(data), library, name, record.confirmed(args.record), made.get("min_status"),
                         store=store, bundle=_bundle(args.record))


def linted(args):
    library = Library(args.data)
    family = context_cli.family_dir(getattr(args, "context", None))
    if family is not None:
        context_cli.attach(library, family)
        args.procedures = args.procedures or context_cli.defaults(family, args, library).get("procedures")
    _, data = _record(args.record)
    found = _formed(library, data)
    if not found:
        try:
            made = json.loads(sources.read_regular(args.plan, MAX_PLAN).decode("utf-8"))
        except (RecursionError, ValueError) as error:
            raise PlanRejected(f"not a plan: {str(error)[:200]}") from None
        try:
            if not isinstance(made, dict) or made.get("sha256") != planner.plan_sha256(made):
                found = ["the plan's sha256 is not that of its content: it was changed"]
            found += lint.problems(made, record.Record(data), library, bundle=_bundle(args.record),
                                   where={"incident": args.record, "reference": _reference(args),
                                          "library": getattr(args, "procedures", None)})
            # what a confirmation releases is released only where the folder holds one
            if made.get("record_confirmed") is True and record.confirmed(args.record) is None:
                found.append("I08 the plan says the record is confirmed and the folder holds no confirmation of it")
            # a plan made with a context is held to the plan of the same record without one, built here again
            if isinstance(made.get("context"), dict) or "hardening" in made:
                found += lint.monotonic(made, _plain_again(args, library, data, made))
        except (TypeError, KeyError, AttributeError) as error:
            found += [f"I01 not a plan: {type(error).__name__}"]
    _problems(found)
    if not found:
        print("clean")
    return 1 if found else 0


def next_steps(args):
    made = _plan_file(args.plan)
    state, problems = ledger.load(args.ledger, made)
    if problems:
        _problems(problems)
        return 1
    if halted := ledger.halted(made, state):
        _say("HALTED: nothing more starts")
        for line in halted:
            _say(line)
        return 1
    found = {s["id"]: s for s in made["steps"]}
    decisions = {d["id"]: d for d in made["decisions"]}
    ready = ledger.ready(made, state)
    for node in ready:
        if node in found:
            _say(f"{node}  gate={found[node]['gate']}  approver={found[node]['approver']}  {found[node]['effect']}")
        else:
            _say(f"{node}  decided by {decisions[node]['decider']}")
    if not ready:
        _say("nothing is ready")
    return 0


def after_action(args):
    made = _plan_file(args.plan)
    state, problems = ledger.load(args.ledger, made)
    if problems:
        _problems(problems)
        return 1
    sha = None
    if args.record is not None:
        _, data = _record(args.record)
        sha = record.sha256(data)
    print(afteraction.dumps(afteraction.build(made, state, sha)), end="")
    return 0


def differences(args):
    _json(ledger.diff(_plan_file(args.old), _plan_file(args.new)))
    return 0


def approval(args):
    print(render.approval(_plan_file(args.plan), args.node), end="")
    return 0


HANDED = {"hunt": ("hunt",), "harden": ("harden", "if_confirmed", "temporary", "temporary_with_no_lift"),
          "assess": ("assess", "open_research")}


def handed_over(args):
    over = _plan_file(args.plan)["handover"]
    _json({name: over[name] for name in HANDED[args.to]})
    return 0


def run_scenarios(args):
    library = Library(args.data)
    folders = sorted(p for p in (library.data_dir / "scenarios").glob("*") if p.is_dir())
    family = context_cli.family_dir(getattr(args, "context", None))
    pack = None if family is None else context_cli.load_pack(family, context_cli.vocab_of(library))
    failed = 0
    for folder in folders:
        found = scenarios.run(folder, library)
        failed += bool(found)
        line = f"{folder.name}: {'clean' if not found else f'{len(found)} problems'}"
        if pack is not None:
            # the column of the pack: the plan fitted to it passes every invariant, and is at least as strict
            fitted = scenarios.with_pack(folder, library, pack)
            failed += bool(fitted)
            line += f", pack: {'clean' if not fitted else f'{len(fitted)} problems'}"
            _say(line)
            _problems(found)
            _problems([f"pack: {text}" for text in fitted])
            continue
        _say(line)
        _problems(found)
    if not folders:
        print("there are no scenarios")
    return 1 if failed or not folders else 0


def confirm(args):
    # the checks of the principal, the date and a model come first, as the function makes them; the record's own after
    name = record.confirming(args.by, args.date, args.model_author)
    data, found, notes = _check(Library(args.data), args.folder, args.model_author, args.person_authored, name)
    row = record.confirmation(data, args.by, args.date, _proposers(data), args.model_author)
    if found:
        _problems(found)
        _notes(notes[:1])
        raise RecordRejected("the record fails its check, so it is not confirmed")
    try:
        rows = record.confirmations(args.folder)
    except ValueError as error:
        raise RecordRejected(str(error)) from None
    path = Path(args.folder, "confirmations.toml")
    if path.is_symlink():
        raise RecordRejected("confirmations.toml is a link")
    path.write_text(tomlout.dumps({"confirmation": [*rows, row]}), encoding="utf-8")
    _notes(notes)
    _say(f"confirmed {row['record_sha256']} by {row['by']} on {args.date}")
    return 0


def improvement_new(args):
    print(improvement.template(args.library, args.kind), end="")
    return 0


def _improvement_read(args):
    data, why = record.load(args.file)
    if why is not None:
        raise ValueError(f"the improvement record: {why}")
    return data, improvement.problems(data), improvement.notes(
        data, None if args.plan is None else _plan_file(args.plan)["sha256"])


def improvement_check(args):
    data, found, notes = _improvement_read(args)
    _problems(found)
    _notes(notes)
    if not found:
        print("clean")
    return 1 if found else 0


def _improvement_json(library, args, private):
    if args.step == "new":
        raise ValueError("improvement new prints a template: it has no --json")
    data, found, notes = _improvement_read(args)
    if found:
        return contract.failure("improvement check", "rejected", "the improvement record fails its check",
                                problems=found, notes=notes, private=True), 1
    return contract.answer("improvement check", {"record": data, "problems": []}, notes=notes, private=True), 0


# --json: the same questions, each answered as one library-answer/1. The MCP server answers with these too.

def _get_json(library, args, private):
    technique, platform, missing, body = read(library, args.id, args.section, args.platform, args.binding)
    # the opening is given only where the steps are shown: the uses section, or a whole response, which shows it. It
    # is a field of its own, so that no step number or wave moves. `implies` is read before them, so it says what the
    # opening holds, as a field of its own beside `text` and not a step of it.
    shown = args.section in STEPS if args.section is not None else True
    holds = args.section in IMPLIED and opening.HOLDS in body
    return answers.get_answer(technique, args.section, platform, body, missing, status_line(technique, platform),
                              private, opening=dict(opening.FIELD) if shown else None,
                              condition=opening.HOLDS if holds else None), 0


def _action_json(library, args, private):
    return answers.action_answer(library, args.name, private), 0


def _list_json(library, args, private):
    found = library.list(args.tactic, args.platform, args.status, args.action)
    return answers.list_answer(library, found, args.platform, private=private), 0


def _gaps_json(library, args, private):
    limit = _check_limit(args.limit)
    items = gap_items(library, args.tactic, args.platform, args.status, args.action)
    return gaps_answer(items, limit, private=private), 0


def _hash_json(library, args, private):
    if [args.id is not None, args.rules, args.action is not None].count(True) != 1:
        raise ValueError("give one of: a technique ID, --rules, --action NAME")
    if args.binding is not None and args.id is None:
        raise ValueError("--binding goes with a technique ID: only a response has test runs")
    if args.rules:
        if not library.rules_files():
            raise ValueError("there are no rules files")
        return answers.hash_answer("rules", library.rules_hash(), private=private), 0
    if args.action is not None:
        return answers.hash_answer("action", library.action(args.action).sha256, private=private), 0
    technique = library.technique(args.id)
    technique.refuse_if_rejected()
    if technique.response is None:
        raise ValueError(f"no response module for {technique.id}")
    bound = None
    if args.binding is not None:
        library.binding(args.binding)
        bound = library.binding_hash(args.binding)
    return answers.hash_answer("response", technique.response.sha256, bound, private), 0


def _candidates_json(library, args, private):
    return answers.candidates_answer(_candidates(args.folder)), 0


def _record_json(library, args, private):
    return (shown_answer if args.step == "show" else checked_answer)(library, args)


ANSWERS = {"get": _get_json, "action": _action_json, "list": _list_json, "gaps": _gaps_json,
           "hash": _hash_json, "candidates": _candidates_json, "record": _record_json,
           "improvement": _improvement_json}


def command_name(args):
    return f"{args.command} {args.step}" if args.command in ("record", "improvement") else args.command


def wants_answer(args):
    """Whether a --json was given to a command that answers with a library-answer/1."""
    return getattr(args, "json", False) and (args.command in ANSWERS and (
        args.command not in ("record", "improvement") or args.step in ("check", "show")))


def _paths_of(args):
    """What the caller typed for a folder or a file: the answer never repeats one."""
    names = ("data", "folder", "record", "plan", "ledger", "out", "sources", "file", "old", "new", "context", "dir")
    return sorted({str(v) for n in names if isinstance(v := getattr(args, n, None), str) and len(v) > 1},
                  key=len, reverse=True)


def _without_paths(text, args):
    for path in _paths_of(args):
        text = text.replace(path, "the path given")
    return text


def _nearest_action(library, name):
    return difflib.get_close_matches(name, list(library.actions), n=1, cutoff=0.5)


def answering(args, work, private):
    """Print what work(library, args, private) gives, or why there is none; the exit code.

    work gives (a document, the exit code); no document prints nothing.
    """
    command = command_name(args)
    library = None

    def refuse(code, message, **more):
        emit(contract.failure(command, code, _without_paths(message, args)[:2000], private=private, **more))
        return contract.ERRORS[code]

    try:
        library = Library(args.data)
        document, code = work(library, args, private)
        if document is not None:
            emit(document)
        return code
    except (ModuleRejected, RecordRejected, PlanRejected, PlanConflict, ProcedureRejected) as error:
        # as the text of the refusal; a file can hold any number of problems
        return refuse("rejected", str(error).splitlines()[0] if str(error) else "refused",
                      problems=[_without_paths(line, args)[:300] for line in str(error).splitlines()[:20]])
    except UnknownTechnique as error:
        near = nearest_technique(args.id, library.skeletons)
        return refuse("unknown-id", str(error), nearest=[near] if near else [])
    except UnknownAction as error:
        return refuse("unknown-id", str(error), nearest=_nearest_action(library, getattr(args, "name", None)
                                                                       or getattr(args, "action", None) or ""))
    except UnknownSection as error:
        return refuse("unknown-section", str(error))
    except UnknownPlatform as error:
        return refuse("unknown-platform", str(error))
    except OSError:
        return refuse("bad-input", "a file could not be read")      # its path is not repeated
    except ValueError as error:
        return refuse("bad-input", str(error))
    except Exception:   # a program still gets an answer; the detail is not for it
        traceback.print_exc()
        return refuse("internal", "the files could not be read; standard error has the detail")


def _plan_json(library, args, private):
    """`plan --json`: the plan, bare, as the document it is; a record that is not planned is an answer."""
    args.format = "json"
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        made = _planned(args)
    if made is None:
        lines = said.getvalue().splitlines()
        return contract.failure("plan", "rejected", "the record fails its check",
                                problems=[line[:300] for line in lines if not line.startswith("note: ")][:50],
                                notes=[line[6:] for line in lines if line.startswith("note: ")][:NOTES],
                                private=True), 1
    if args.out is not None:
        _write(Path(args.out), planner.dumps(made))
        return None, INCOMPLETE if made["incomplete"] else 0
    return made, INCOMPLETE if made["incomplete"] else 0


def answer_json(args):
    # an answer is public only when everything in it can only be the package's own
    private = args.data is not None or args.command in ("candidates", "record", "improvement") \
        or getattr(args, "sources", None) is not None
    return answering(args, ANSWERS[args.command], private)


class BadArguments(Exception):
    """A command line that cannot be read, where the answer is to be JSON."""


class AnsweringParser(argparse.ArgumentParser):
    def error(self, message):
        raise BadArguments(message)


def without_values(message):
    """argparse's sentence without what the caller typed as a value, which may be a private path."""
    head = "unrecognized arguments: "
    if message.startswith(head):
        flags = [word.split("=", 1)[0] for word in message[len(head):].split() if word.startswith("-")]
        return head + (" ".join(flags) or "a value that nothing takes")
    message = re.sub(r"(?s)invalid choice: .* \(choose", "invalid choice (choose", message)
    message = re.sub(r"(?s)ignored explicit argument .*", "ignored explicit argument", message)
    return re.sub(r"(?s)(ambiguous option: [^=\s]+)=.* (could match)", r"\1 \2", message)


def refuse_arguments(argv, message):
    """Print the unknown-argument answer; the exit code."""
    words = [word for word, before in zip(argv, ["", *argv]) if before != "--data" and not word.startswith("-")]
    command = words[0] if words and words[0] in COMMANDS else "unknown"
    if command in ("record", "improvement") and words[1:2] in (["check"], ["show"]):
        command = f"{command} {words[1]}"
    if command == "context" and f"context {words[1:2] and words[1]}" in {c["name"] for c in describe.COMMANDS}:
        command = f"context {words[1]}"
    flags = [word.split("=", 1)[0] for word in argv if word.startswith("--") and len(word) > 2]
    # a flag may be shortened, so any beginning of a private one counts
    private = command.startswith(("record", "improvement", "context")) or command == "candidates" \
        or any(name.startswith(flag) for flag in flags for name in ("--data", "--sources"))
    emit(contract.failure(command, "unknown-argument", without_values(message)[:600], private=private))
    return contract.ERRORS["unknown-argument"]


COMMANDS = ("get", "action", "list", "gaps", "check", "describe", "catalogue", "hash", "intake", "candidates", "plan", "lint",
            "next", "diff", "approval", "handover", "scenarios", "research", "record", "improvement", "afteraction",
            "context")


CONTEXT_HELP = ("your one private folder (also FAMILY_PRIVATE_DIR): its pack and its clear/ subfolder only; it adds "
                "caution and annotation and never lowers a status, a gate or an order")


def parser(kind=argparse.ArgumentParser):
    top = kind(prog="clearplan",
                                  description="Response modules for MITRE ATT&CK techniques. It plans; it never acts.")
    top.add_argument("--data", help="a data folder other than the package's")
    top.add_argument("--context", help=CONTEXT_HELP)
    # --data is taken before or after the command; the command's own must not overwrite one given before it
    shared = kind(add_help=False)
    shared.add_argument("--data", default=argparse.SUPPRESS, help="a data folder other than the package's")
    shared.add_argument("--context", default=argparse.SUPPRESS, help=CONTEXT_HELP)
    commands = top.add_subparsers(dest="command", required=True)

    def command(name, **kwargs):
        return commands.add_parser(name, parents=[shared], **kwargs)

    one = command("get", help="one technique's response")
    one.add_argument("id")
    one.add_argument("--section", help=", ".join(SECTIONS))
    one.add_argument("--platform")
    one.add_argument("--binding", help="show how each action is done in an environment")
    shown = command("action", help="one action")
    shown.add_argument("name")
    many = command("list", help="the techniques that match")
    many.add_argument("--tactic")
    many.add_argument("--platform")
    many.add_argument("--status", help=", ".join(STATUSES))
    many.add_argument("--action", help="whose response uses this action")
    of_gaps = command("gaps", help="techniques with no response, missing sections or missing platforms")
    of_gaps.add_argument("--tactic")
    of_gaps.add_argument("--platform")
    of_gaps.add_argument("--status", help=", ".join(STATUSES))
    of_gaps.add_argument("--action", help="whose response uses this action")
    of_gaps.add_argument("--limit", type=int, help="at most this many items")
    of_check = command("check", help="check the written files")
    of_check.add_argument("--binding", help="also report what the reference says of its commands")
    of_check.add_argument("--reference", help="a folder of command reference indexes")
    of_check.add_argument("--shell", default="posix", help="for --binding: the shell its commands are for")
    of_check.add_argument("--os-product", default="unknown", help="for --binding: the product they run on")
    of_check.add_argument("--os-version", default="unknown", help="for --binding: and its version")
    said = command("describe", help="what this library emits, for a program that has never seen it")
    said.add_argument("--json", action="store_true", required=True, help="as library-describe/1")
    shot = command("catalogue", help="every response and action, for another library to match against")
    shot.add_argument("--json", action="store_true", required=True, help="as library-catalogue/1")
    shot.add_argument("--date", help="the day the snapshot is taken, YYYY-MM-DD; without it none is written")
    of = command("hash", help="the hashes a review or test record names")
    of.add_argument("id", nargs="?")
    of.add_argument("--binding", help="also the hash of the binding a test run went through")
    of.add_argument("--rules", action="store_true", help="the hash of the rules files")
    of.add_argument("--action", help="the hash of an action file")
    taken = command("intake", help="copy sources into a new incident folder")
    taken.add_argument("files", nargs="+")
    taken.add_argument("--out", required=True, help="a new or empty folder, outside every repository")
    taken.add_argument("--kind", action="append", metavar="NAME=KIND", help=", ".join(SOURCE_KINDS))
    found = command("candidates", help="what in the sources looks like an entity or a technique")
    found.add_argument("folder")
    of_plan = command("plan", help="the plan of an incident folder's record; exit 3 if it is incomplete")
    of_plan.add_argument("folder")
    of_plan.add_argument("--binding", help="an environment")
    of_plan.add_argument("--adopt", choices=("plan",), help="with --context: lay the pack's supplied response plan over "
                         "the plan; its wording, people, tools and free order are adopted, and no gate, effect or rule")
    of_plan.add_argument("--hardening", help="a HARDEN plan (harden-plan/1): where it asks that a lift wait for its "
                         "verification, a person's decision is put before that lift; it only adds caution")
    of_plan.add_argument("--format", choices=("md", "json"), default="md")
    of_plan.add_argument("--json", action="store_true", help="the plan as JSON, as --format json")
    of_plan.add_argument("--min-status", help="hold steps resting on content below this status")
    of_plan.add_argument("--out", help="write the plan to this file instead of standard output")
    of_plan.add_argument("--as-of", help="the date the plan is made for, YYYY-MM-DD; no clock is read")
    of_plan.add_argument("--sources", help="a private table of trusted hosts, read after the shipped one")
    of_plan.add_argument("--reference", help="a folder of command reference indexes")
    of_plan.add_argument("--procedures", help="the environment's own library of approved procedures (a folder)")
    of_plan.add_argument("--model", action="append", metavar="NAME", help="a name that is a model's")
    of_lint = command("lint", help="check a plan file against its record")
    of_lint.add_argument("plan")
    of_lint.add_argument("--record", required=True, help="the incident folder")
    of_lint.add_argument("--reference", help="a folder of command reference indexes")
    of_lint.add_argument("--procedures", help="the environment's own library of approved procedures (a folder)")
    of_next = command("next", help="what may start now, by a plan and the executor's ledger")
    of_next.add_argument("plan")
    of_next.add_argument("--ledger", required=True)
    of_diff = command("diff", help="what a new plan changes")
    of_diff.add_argument("old")
    of_diff.add_argument("new")
    of_approval = command("approval", help="what is shown to whoever approves a step or a group")
    of_approval.add_argument("plan")
    of_approval.add_argument("node")
    of_handover = command("handover", help="one part of a plan's handover")
    of_handover.add_argument("plan")
    of_handover.add_argument("--to", required=True, choices=sorted(HANDED))
    command("scenarios", help="run every shipped scenario")
    of_research = command("research", help="what has to be looked up")
    asks = of_research.add_subparsers(dest="step", required=True)
    asked = asks.add_parser("request", parents=[shared], help="write the research requests of a folder's plan")
    asked.add_argument("folder")
    asked.add_argument("--key", help="one key of the plan")
    asked.add_argument("--out", help="a folder; default: DIR/research/requests")
    asked.add_argument("--format", choices=("json", "md"), default="json")
    asked.add_argument("--show", action="store_true", help="print the exact bytes and write nothing")
    asked.add_argument("--binding", help="an environment: its runbooks need no research")
    asked.add_argument("--sources", help=argparse.SUPPRESS)
    for name, text in (("capture", "take one saved page into the folder of a request"),
                       ("new-answer", "write a commented template for the answer"),
                       ("locate", "the locators of a pasted excerpt"),
                       ("check", "the checks of an answer: form, grounding, levels, danger, tripwire"),
                       ("show", "what an approver is shown"),
                       ("compare", "the differences of two answers to one request, as conflicts to paste"),
                       ("approve", "a person approves an answer, as it is now"),
                       ("status", "what has become of each request of the plan")):
        one_ = asks.add_parser(name, parents=[shared], help=text)
        one_.add_argument("folder")
        if name not in ("status",):
            one_.add_argument("id", nargs="?" if name == "check" else None)
        if name == "capture":
            one_.add_argument("file")
            one_.add_argument("--url")
            one_.add_argument("--local", action="store_true", help="a document of this environment: no url")
            one_.add_argument("--retrieved", required=True, help="UTC, YYYY-MM-DDTHH:MM:SSZ")
            one_.add_argument("--by", required=True)
            one_.add_argument("--publisher")
            one_.add_argument("--title")
        if name == "locate":
            one_.add_argument("text")
        if name == "compare":
            one_.add_argument("other", help="the other answer.toml")
        if name == "approve":
            one_.add_argument("--by", required=True)
            one_.add_argument("--role", required=True)
            one_.add_argument("--date", required=True, help="YYYY-MM-DD")
            one_.add_argument("--version", required=True)
            one_.add_argument("--sha256", required=True, help="the procedure_sha256 that show printed")
            one_.add_argument("--choose", action="append", metavar="CONFLICT=POSITION")
            one_.add_argument("--ack", action="append", metavar="WHAT")
            one_.add_argument("--clear", action="append", metavar="SOURCE")
            one_.add_argument("--override", action="append", metavar="LABEL",
                              help="say that the reference is incomplete here for this command (step-1, "
                                   "verification-1, rollback-1): it becomes unverified")
            one_.add_argument("--assert", dest="assert_", action="append", metavar="STEP-N",
                              help="the step you assert yourself, no source giving it: your own act, in a row of your "
                                   "own, and you are neither of the two who approve the action")
        if name in ("check", "show", "approve", "status", "new-answer"):
            one_.add_argument("--sources", help="a private table of trusted hosts, read after the shipped one")
            one_.add_argument("--binding", help="an environment")
            one_.add_argument("--person-authored", action="store_true")
            one_.add_argument("--model-author")
            one_.add_argument("--as-of", help="YYYY-MM-DD")
            one_.add_argument("--reference", help="a folder of command reference indexes")
            one_.add_argument("--procedures", help="the environment's own library of approved procedures (a folder)")
        if name in ("check", "approve"):
            one_.add_argument("--model", action="append", metavar="NAME", help="a name that is a model's")
    promoted = asks.add_parser("promote", parents=[shared], help="put an answer into a library, stripped of the incident")
    promoted.add_argument("folder")
    promoted.add_argument("id")
    promoted.add_argument("--to", required=True, help="the library folder: the environment's own, or with --public the data folder")
    promoted.add_argument("--public", action="store_true", help="a lead: no command, no capture, invented products only")
    for name, text in (("library", "what a library holds of a key, and what an approver is shown"),
                       ("approve-library", "a person approves a revision for the library, as it is now"),
                       ("recheck", "the request that asks for new captures of what a stale procedure cites"),
                       ("renew", "renew a procedure: new captures say nothing it cites has changed"),
                       ("used", "record a use of a procedure: verified, failed, broke-unlisted or rolled-back")):
        one_ = asks.add_parser(name, parents=[shared], help=text)
        one_.add_argument("libdir")
        one_.add_argument("key", nargs="?" if name == "library" else None)
        one_.add_argument("--as-of", help="YYYY-MM-DD")
        one_.add_argument("--sources", help="a private table of trusted hosts, read after the shipped one")
        one_.add_argument("--model", action="append", metavar="NAME", help="a name that is a model's")
        if name == "approve-library":
            one_.add_argument("--by", required=True)
            one_.add_argument("--role", required=True)
            one_.add_argument("--date", required=True, help="YYYY-MM-DD")
            one_.add_argument("--version", required=True)
            one_.add_argument("--sha256", required=True, help="the sha256 that `research library` printed")
            one_.add_argument("--choose", action="append", metavar="CONFLICT=POSITION")
            one_.add_argument("--ack", action="append", metavar="WHAT")
            one_.add_argument("--clear", action="append", metavar="SOURCE")
        if name == "recheck":
            one_.add_argument("--out", help="a folder to write the request to; default: standard output")
        if name == "renew":
            one_.add_argument("captures", help="a research folder holding the new captures of the same addresses")
            one_.add_argument("--by", required=True)
            one_.add_argument("--date", required=True, help="YYYY-MM-DD")
        if name == "used":
            one_.add_argument("--sha256", required=True, help="the hash of the revision the plan carried and was used")
            one_.add_argument("--outcome", required=True, choices=proclib.OUTCOMES)
            one_.add_argument("--date", required=True, help="YYYY-MM-DD")
            one_.add_argument("--version", required=True)
    gathered = command("context", help="bring what you have: a private folder of plans, lists and guidance")
    parts = gathered.add_subparsers(dest="action", required=True)
    for name, text in (("new", "print the commented template of a context file, or of a proposal for one part"),
                       ("intake", "copy text and Markdown into DIR/sources/ with a manifest and locators"),
                       ("candidates", "what code finds in the sources: technique IDs"),
                       ("brief", "a library-brief/1 for an interpreter, for one part"),
                       ("check", "check context.toml, or a proposal FILE, item by item"),
                       ("show", "the pack as CLEAR reads it"),
                       ("accept", "a person's act: record an acceptance of items, by hash"),
                       ("promote", "offer a supplied runbook to a procedure library, to be approved by hash")):
        part = parts.add_parser(name, parents=[shared], help=text)
        part.add_argument("--json", action="store_true", help="as a library-answer/1")
        if name == "new":
            part.add_argument("--mode", help="a proposal for one part: " + ", ".join(describe.CONTEXT_MODES))
            continue
        part.add_argument("dir", help="the context folder")
        if name == "intake":
            part.add_argument("files", nargs="+")
        elif name == "brief":
            part.add_argument("--mode", required=True, help=", ".join(describe.CONTEXT_MODES))
            part.add_argument("--page", type=int, default=1)
        elif name == "check":
            part.add_argument("file", nargs="?", help="a proposal, or a context file; default: the folder's own")
        elif name == "promote":
            part.add_argument("item")
            part.add_argument("--to", required=True, help="the library folder: the environment's own")
            part.add_argument("--product", help="the product the runbook is for")
            part.add_argument("--version", help="and its version")
            part.add_argument("--platform", help="the ATT&CK platform, where it matters")
            part.add_argument("--by", required=True, help="who offers it: a person's name")
            part.add_argument("--date", required=True, help="YYYY-MM-DD")
        elif name == "accept":
            part.add_argument("items", nargs="+")
            part.add_argument("--by", required=True, help="person:name")
            part.add_argument("--date", required=True, help="YYYY-MM-DD")
    of_record = command("record", help="the incident record")
    steps = of_record.add_subparsers(dest="step", required=True)

    def step(name, **kwargs):
        return steps.add_parser(name, parents=[shared], **kwargs)

    step("new", help="a template to fill in by hand").add_argument("folder", nargs="?")
    drafted = step("draft", help="a record from the events and hunt outcomes")
    drafted.add_argument("folder")
    drafted.add_argument("--id", required=True)
    drafted.add_argument("--author", required=True)
    checked = step("check", help="form, grounding, secrets; coverage and contradictions as notes")
    checked.add_argument("folder")
    shown_record = step("show", help="the record in short")
    shown_record.add_argument("folder")
    shown_record.add_argument("--timeline", action="store_true", help="the findings in time order")
    confirmed = step("confirm", help="a person confirms the record as it is now")
    confirmed.add_argument("folder")
    confirmed.add_argument("--by", required=True)
    confirmed.add_argument("--date", required=True, help="YYYY-MM-DD")
    of_after = command("afteraction", help="the skeleton of an after-action report, from a plan and its ledger")
    of_after.add_argument("--plan", required=True)
    of_after.add_argument("--ledger", required=True)
    of_after.add_argument("--record", help="the incident folder: only to say that it is the record of the plan")
    of_after.add_argument("--json", action="store_true", help="as JSON (it always is)")
    of_improvement = command("improvement", help="the hand-off record of what an incident taught about a library")
    parts = of_improvement.add_subparsers(dest="step", required=True)
    made = parts.add_parser("new", parents=[shared], help="a template to fill in by hand")
    made.add_argument("--library", choices=improvement.LIBRARIES, default="clear")
    made.add_argument("--kind", choices=improvement.KINDS, default="plan-defect")
    looked = parts.add_parser("check", parents=[shared], help="the form of an improvement record")
    looked.add_argument("file")
    looked.add_argument("--plan", help="the plan it rests on: a plan that has changed since is a note")
    looked.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
    for one_ in (checked, confirmed, of_plan, asked):
        one_.add_argument("--person-authored", action="store_true",
                          help="a person wrote it: lifts the rules for a model, for this run")
        one_.add_argument("--model-author", help="a model's name: if the record is its, nothing lifts its rules")
    for one_ in (one, shown, many, of_gaps, of, found, checked, shown_record):
        one_.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
    return top


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    wants_json = any(word.split("=", 1)[0] == "--json" for word in argv)
    try:
        args = parser(AnsweringParser if wants_json else argparse.ArgumentParser).parse_args(argv)
    except BadArguments as error:
        return refuse_arguments(argv, str(error))
    if wants_answer(args):
        return answer_json(args)
    if args.command == "plan" and args.json:
        return answering(args, _plan_json, True)
    try:
        if args.command == "check":
            problems = checks.check(args.data or DATA)
            print("\n".join(problems) or "clean")
            if args.binding is not None:
                # what the reference says of the commands a binding's "how" holds: a report, never a failure
                for line in binding_commands(Library(args.data), args):
                    print(line)
            return 1 if problems else 0
        if args.command == "context":
            return context_cli.run(args, emit)
        if args.command == "describe":
            # before a library: it reads no data folder
            emit(describe.build())
            return 0
        if args.command == "catalogue":
            return write_catalogue(args)
        if args.command == "intake":
            return intake(args)
        if args.command == "candidates":
            return listed_candidates(args)
        if args.command == "plan":
            return planned(args)
        if args.command == "research":
            return {"request": research_request, "capture": research_capture, "new-answer": research_new_answer,
                    "locate": research_locate, "check": research_check, "show": research_show,
                    "compare": research_compare, "approve": research_approve, "status": research_status,
                    "promote": research_promote, "library": research_library,
                    "approve-library": research_approve_library, "recheck": research_recheck,
                    "renew": research_renew, "used": research_used}[args.step](args)
        others = {"lint": linted, "next": next_steps, "diff": differences, "approval": approval,
                  "handover": handed_over, "scenarios": run_scenarios, "afteraction": after_action}
        if args.command in others:
            return others[args.command](args)
        if args.command == "improvement":
            return {"new": improvement_new, "check": improvement_check}[args.step](args)
        if args.command == "record":
            return {"new": new_record, "draft": draft, "check": check_record, "show": show,
                    "confirm": confirm}[args.step](args)
        run = {"get": get, "action": action, "list": listing, "gaps": gaps, "hash": hashes}[args.command]
        return run(Library(args.data), args)
    # a rejected file or record is a ValueError too, so these are caught first
    except (ModuleRejected, RecordRejected, PlanRejected, PlanConflict, ProcedureRejected) as error:
        for line in str(error).splitlines():
            print(f"clearplan: {_safe(line)}", file=sys.stderr)
        return 1
    except (UnknownTechnique, UnknownAction, UnknownSection, UnknownPlatform, UnknownBinding, ValueError, OSError) as error:
        print(f"clearplan: {_safe(error)}", file=sys.stderr)
        return 2
