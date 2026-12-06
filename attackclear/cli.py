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
import json
import sys
from pathlib import Path

from . import adapters, candidates, checks, derive, grounding, ledger, lint, procedure, record, render, request
from . import scenarios, sources, status, tomlout
from . import plan as planner
from .library import DATA, Library
from .model import (QUESTIONS, SECTIONS, SOURCE_KINDS, STATUSES, ModuleRejected, PlanConflict, PlanRejected,
                    RecordRejected, UnknownAction, UnknownBinding, UnknownPlatform, UnknownSection, UnknownTechnique)

# the sections of a whole response, in order; MITRE's mitigations are shown only when asked for
WHOLE = ("residue", "uses", "implies", "locate", "harden", "assess", "blind", "sources")


def status_line(technique, platform=None):
    if technique.external:
        return "status: external"
    if platform:
        return f"status: {status.of(technique, platform)} ({platform.lower()})"
    return "status: " + ", ".join(f"{p}={status.of(technique, p)}" for p in technique.platforms)


def whole_response(technique, platform=None, binding=None):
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


def get(library, args):
    technique = library.technique(args.id)
    platform = technique.resolve_platform(args.platform)
    binding = None if args.binding is None else library.binding(args.binding)
    body = technique.section(args.section, platform, binding) if args.section \
        else whole_response(technique, platform, binding)
    missing = [] if binding is None else \
        library.missing(binding, [use["action"] for use in technique.uses_for(platform)])
    if missing:
        # before everything else: this environment cannot do all of it
        print(f"missing actions here: {', '.join(missing)}")
    print(status_line(technique, platform))
    print(body)
    return 0


def action(library, args):
    found = library.action(args.name)
    lines = [f"status: {status.of_action(library, args.name)}", f"{found.id} {found.title}"]
    for name in ("phase", "domain", "target", "classes", "effect", "reversible", "approver", "platforms", "needs",
                 "do", "breaks", "verify", "rollback", "visible", "visible_how"):
        value = getattr(found, name)
        if name == "visible":
            value = "yes" if value else "no"
        elif name == "needs":
            value = " / ".join(value)
        elif isinstance(value, list):
            value = ", ".join(value)
        if value:
            lines.append(f"{name}: {value}")
    print("\n".join(lines))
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


NOTES = 50          # printed of one kind; the rest are counted
SHOWN = 300         # characters of one value of a source; the rest are counted
MAX_PLAN = 64_000_000


def _safe(text):
    """Text from a source or a record, fit for a terminal: no control character reaches it."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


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


def listed_candidates(args):
    for found in candidates.find(_bundle(args.folder)):
        value = grounding.cut_secrets(found['value']) if found['kind'] == 'url' else found['value']
        _say(f"{found['kind']} {_capped(value)}  {found['at']}  x{found['count']}")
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


# a plan that is served with something missing: neither whole nor refused
INCOMPLETE = 3


def _planned(args, requests=None):
    """(the plan of the folder's record or None where the record fails its check, the problems' exit code)."""
    library = Library(args.data)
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
    return planner.build(record.Record(data), library, args.binding, record.confirmed(args.folder),
                         getattr(args, "min_status", None),
                         store=procedure.Store(incident=args.folder, binding=binding, as_of=as_of,
                                               models=[args.model_author] if args.model_author else []),
                         bundle=_bundle(args.folder), requests=requests)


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


def _json(value):
    # ASCII: nothing of a source reaches a terminal as it was written
    print(json.dumps(value, sort_keys=True, indent=1))


def linted(args):
    library = Library(args.data)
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
                                   where={"incident": args.record})
            # what a confirmation releases is released only where the folder holds one
            if made.get("record_confirmed") is True and record.confirmed(args.record) is None:
                found.append("I08 the plan says the record is confirmed and the folder holds no confirmation of it")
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
    failed = 0
    for folder in folders:
        found = scenarios.run(folder, library)
        failed += bool(found)
        _say(f"{folder.name}: {'clean' if not found else f'{len(found)} problems'}")
        _problems(found)
    if not folders:
        print("there are no scenarios")
    return 1 if failed or not folders else 0


def confirm(args):
    name = args.by.strip()
    if not name or len(name) > 100 or not name.isprintable():
        raise ValueError("--by is a person's name")
    if checks.as_date(args.date) is None:
        raise ValueError("--date is a real calendar date, YYYY-MM-DD")
    if args.model_author is not None and name == args.model_author:
        raise RecordRejected("a model does not confirm a record: a person does")
    data, found, notes = _check(Library(args.data), args.folder, args.model_author, args.person_authored, name)
    if name in _proposers(data):
        raise RecordRejected("a model does not confirm a record: a person does")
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
    row = {"record_sha256": record.sha256(data), "by": name, "date": args.date}
    path.write_text(tomlout.dumps({"confirmation": [*rows, row]}), encoding="utf-8")
    _notes(notes)
    _say(f"confirmed {row['record_sha256']} by {name} on {args.date}")
    return 0


def parser():
    top = argparse.ArgumentParser(prog="clearplan",
                                  description="Response modules for MITRE ATT&CK techniques. It plans; it never acts.")
    top.add_argument("--data", help="a data folder other than the package's")
    # --data is taken before or after the command; the command's own must not overwrite one given before it
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--data", default=argparse.SUPPRESS, help="a data folder other than the package's")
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
    command("check", help="check the written files")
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
    of_plan.add_argument("--format", choices=("md", "json"), default="md")
    of_plan.add_argument("--min-status", help="hold steps resting on content below this status")
    of_plan.add_argument("--out", help="write the plan to this file instead of standard output")
    of_plan.add_argument("--as-of", help="the date the plan is made for, YYYY-MM-DD; no clock is read")
    of_lint = command("lint", help="check a plan file against its record")
    of_lint.add_argument("plan")
    of_lint.add_argument("--record", required=True, help="the incident folder")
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
    for one_ in (checked, confirmed, of_plan, asked):
        one_.add_argument("--person-authored", action="store_true",
                          help="a person wrote it: lifts the rules for a model, for this run")
        one_.add_argument("--model-author", help="a model's name: if the record is its, nothing lifts its rules")
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "check":
            problems = checks.check(args.data or DATA)
            print("\n".join(problems) or "clean")
            return 1 if problems else 0
        if args.command == "intake":
            return intake(args)
        if args.command == "candidates":
            return listed_candidates(args)
        if args.command == "plan":
            return planned(args)
        if args.command == "research":
            return research_request(args)
        others = {"lint": linted, "next": next_steps, "diff": differences, "approval": approval,
                  "handover": handed_over, "scenarios": run_scenarios}
        if args.command in others:
            return others[args.command](args)
        if args.command == "record":
            return {"new": new_record, "draft": draft, "check": check_record, "show": show,
                    "confirm": confirm}[args.step](args)
        run = {"get": get, "action": action, "list": listing, "hash": hashes}[args.command]
        return run(Library(args.data), args)
    # a rejected file or record is a ValueError too, so these are caught first
    except (ModuleRejected, RecordRejected, PlanRejected, PlanConflict) as error:
        for line in str(error).splitlines():
            print(f"clearplan: {_safe(line)}", file=sys.stderr)
        return 1
    except (UnknownTechnique, UnknownAction, UnknownSection, UnknownPlatform, UnknownBinding, ValueError, OSError) as error:
        print(f"clearplan: {_safe(error)}", file=sys.stderr)
        return 2
