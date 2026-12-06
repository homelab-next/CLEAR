"""What an answer passes, who must approve it and whether they have (design 7.8).

An approval names the hash of the procedure and of the request, so that nothing changed afterwards is approved by it.
It is written by a person: never by the researcher, never by a model, never by this program on its own. The file that
holds approvals can be written by whoever can write the incident folder, so every row is judged again each time it is
read, as the command judged it.
"""

import re
import tomllib
import unicodedata
from pathlib import Path

from . import answer, checks, danger, principal, reference as command_reference, request, sources, tomlout, trust
from .model import ROLES, ProcedureRejected

MAX_APPROVALS = 1_000_000
LEAD = "incident-lead"
# the levels of a web source that a person says they opened: the address is the researcher's word
OPENED = ("vendor", "authority", "established")
ROW_TEXT = ("procedure_sha256", "request_sha256", "record_id", "by", "role", "date", "version")
ROW_LISTS = ("chose", "acknowledged", "cleared", "asserted", "overridden")
# the rows of an answer that can hold a command, with how each is numbered
_COMMANDS = ("step", "verification", "rollback")


def person(name):
    """A name as one person's, however it is written: letters and digits, whatever the case. Of a principal
    (person:NAME), the name."""
    return principal.identity(name)


def overrides(research, asked, models=()):
    """The commands that a person said the reference is incomplete for: {step label}, from the rows of this procedure
    and this request that are not the researcher's or a model's."""
    try:
        rows = read(Path(research.folder).parent)
    except ProcedureRejected:
        return set()
    digest = answer.sha256(research)
    names = {person(research.answer.get("researcher", "")), *(person(m) for m in models)}
    return {label for row in rows if row["procedure_sha256"] == digest and row["request_sha256"] == asked["sha256"]
            and person(row["by"]) and person(row["by"]) not in names and principal.kind_of(row["by"]) in (None, "person")
            for label in row["overridden"]}


def checks_of(research, asked, library, record=None, bundle=None, table=None, models=(), reference=None,
              effects=None, extra_overrides=()):
    """What this answer passes against this request: {"problems", "levels", "flagged", "floors": {step n: (effect,
    reversible)}, "classes": {step n: [danger]}, "unverified", "gaps", "danger", "local", "asserted": {step n: name},
    "opened": [S<n> of a cited web source of a level a person must have opened], "foreign": [S<n> of a source whose cited span holds a letter that is not ASCII], "conflicts": {id: the position followed}, "commands": {label: the reference's check}, "overridden", "versions", "request_sha256", "procedure_sha256", "record_id": the incident, "notes"}. table: the trust table (None:
    the shipped one); models: names that are a model's."""
    rules = request.load_rules(library.data_dir)
    if rules is None:
        raise ProcedureRejected("there are no research rules")
    table = table or trust.load_table(library.data_dir)
    screen = danger.load_table(library.data_dir)
    out = {"problems": [], "levels": {}, "flagged": [], "floors": {}, "classes": {}, "unverified": [], "unrecognised": [], "gaps": [],
           "danger": [], "local": [], "opened": [], "foreign": [], "asserted": {}, "asserted_items": [], "conflicts": {}, "versions": [], "notes": [],
           "commands": {}, "overridden": [], "reference_entries": [],
           "request_sha256": asked["sha256"], "procedure_sha256": None,
           "record_id": record.id if record is not None else None}
    if research.answer is None:
        out["problems"] = ["there is no answer"]
        return out
    out["procedure_sha256"] = answer.sha256(research)
    out["problems"] = answer.grounding_problems(research, asked, record, bundle, rules["limits"])
    if answer.format_problems(research.answer, asked) or answer.provenance_problems(research):
        return out          # what is not well formed is not read further
    found = research.answer
    levels = out["levels"] = trust.levels(research, table, trust.vendors(asked))
    for name, _, row, classes in danger.screened(research, screen):
        if name == "step":
            out["classes"][row["n"]] = classes
    product = asked.get("product") or {}
    if reference is not None:
        effects = effects or command_reference.load_effects()
        out["commands"] = command_reference.check_answer(found, product.get("name") or "unknown",
                                                         product.get("version") or "unknown", reference, effects)
    said = {*overrides(research, asked, models), *extra_overrides}
    for row in found.get("step", []):
        classes = out["classes"].get(row["n"], [])
        # the reference adds to the floor where it recognises the command; it never lowers it
        shown = out["commands"].get(f"step-{row['n']}")
        out["floors"][row["n"]] = danger.floor(row, classes, command_reference.result_effect(shown) if shown else None,
                                               table=screen)
        if row.get("basis") == "asserted":
            out["asserted"][row["n"]] = row["by"]
    if out["asserted"] and person(found["researcher"]) in {person(m) for m in models}:
        out["problems"].append("a model's answer asserts nothing: an asserted step is a person's own")
    work = [danger.WORK]
    out["problems"] += danger.problems(research, levels, screen, work)
    out["problems"] += trust.problems(research, asked, table, rules["least"], out["floors"])
    cited = {locator.partition(":")[0] for _, _, row in answer.rows(found) for locator in row.get("at", [])}
    out["flagged"] = [sid for sid in danger.flagged(research, screen) if sid in cited]
    out["local"] = sorted(sid for sid in cited if levels.get(sid) == "local")
    out["opened"] = sorted(sid for sid in cited if levels.get(sid) in OPENED)
    out["foreign"] = foreign_in(research, found)
    for label, _ in command_reference.labels(found):
        shown = out["commands"].get(label)
        if shown and shown["result"] in ("unknown-command", "unknown-option"):
            if label in said:
                out["overridden"].append(label)
            else:
                out["problems"].append(
                    f"{label}: the reference has no {'command' if shown['result'] == 'unknown-command' else 'option'}"
                    f" {', '.join(shown['unknown'])[:100]} for {product.get('name')} {product.get('version')}; a "
                    f"person may override with --override {label} if the reference is incomplete here")
        if not shown or shown["result"] != "validated" or label in said:
            out["unverified"].append(label)
        out["reference_entries"] += shown["entries"] if shown else []
    out["unrecognised"] = [f"{name}-{row.get('n', number)}" for name in _COMMANDS
                           for number, row in enumerate(found.get(name, []), 1)
                           if "command" in row and not danger.recognised(row["command"], screen)]
    out["gaps"] = sorted({row["item"] for row in found.get("gap", [])})
    out["danger"] = danger.acknowledge(research, screen, work)
    if work[0] < 0:
        out["problems"].append("the cited pages are too long to screen: too many places and long lines to read them "
                               "all, so the danger screen cannot vouch for the answer")
    out["conflicts"] = {row["id"]: row["followed"] for row in found.get("conflict", [])}
    out["versions"] = [v for v in found.get("applies", {}).get("versions", [])
                       if v not in found.get("applies", {}).get("not_for", [])]
    out["notes"] = answer.notes(research)
    out["asserted_items"] = asserted_items(out)
    return out


def foreign_in(research, found):
    """The sources one of whose cited spans holds a letter that is not ASCII: it can look like one of ours."""
    out = set()
    for _, _, row in answer.rows(found):
        for locator in row.get("at", []):
            try:
                if answer.foreign_letter(answer.excerpt(research, locator)):
                    out.add(locator.partition(":")[0])
            except ValueError:
                continue        # grounding says so
    return sorted(out)


def asserted_items(checked):
    """What each approver says of a step that a person asserts: whose it is, and by name every defence class it is
    screened for."""
    return [*(f"asserted:step-{n}:{person(by)}" for n, by in checked["asserted"].items()),
            *(f"danger:{c}:step-{n}" for n in checked["asserted"] for c in checked["classes"].get(n, [])
              if c in danger.DEFENCE)]


def needed(research, action, checked):
    """{"roles", "two", "choose", "acknowledge", "clear"}: who must approve, and what each of them must say."""
    acknowledge = sorted({
        *(f"unverified:{name}" for name in checked["unverified"]),
        *(f"gap:{item}" for item in checked["gaps"]),
        *checked["danger"],
        *(f"local:{sid}" for sid in checked["local"]),
        *(f"opened:{sid}" for sid in checked["opened"]),
        *(f"foreign:{sid}" for sid in checked["foreign"]),
        *asserted_items(checked),
    })
    two = (action.effect == "destructive" or action.reversible != "yes"
           or any(effect == "destructive" or reversible != "yes" for effect, reversible in checked["floors"].values())
           # the same rule as the linter's (lint_research._approved_by): what is said, followed or not found
           or bool(checked["danger"] or checked["unverified"] or checked["conflicts"] or checked["local"]
                   or checked["asserted"] or checked["gaps"]))
    roles = [action.approver, *([LEAD] if two else [])]
    return {"roles": roles, "two": two, "choose": sorted(checked["conflicts"]), "acknowledge": acknowledge,
            "clear": sorted(checked["flagged"])}


def read(folder, name="approvals.toml", also=()):
    """The rows of folder/approvals.toml; [] for no file. A file that is not one raises ProcedureRejected. also: the
    other tables a file of this name may hold (a library's records), which are not read here."""
    path = Path(folder, name)
    if not (path.exists() or path.is_symlink()):
        return []
    try:
        data = tomllib.loads(sources.read_regular(path, MAX_APPROVALS).decode("utf-8"))
        rows = data.get("approval", [])
        # a row written before a person could assert a step says no step
        rows = [{"asserted": [], "overridden": [], **row} if isinstance(row, dict) else row for row in rows] \
            if isinstance(rows, list) else rows
        if set(data) - {"approval", *also} or not isinstance(rows, list) or not all(
                isinstance(row, dict) and all(isinstance(row.get(k), str) for k in ROW_TEXT)
                and all(isinstance(row.get(k), list) and all(isinstance(v, str) for v in row[k]) for k in ROW_LISTS)
                for row in rows):
            raise ValueError("approvals.toml does not hold approvals")
    except (ValueError, RecursionError) as error:
        raise ProcedureRejected(str(error)[:200]) from None
    return rows


def _row_problems(research, row, action, checked, models):
    """Why one row approves nothing; [] where it does."""
    out = []
    name = row["by"]
    if not person(name) or len(name) > 100 or not name.isprintable():
        out.append("the name of a person is needed")
    researchers = {person(research.answer.get("researcher", "")),
                   *(person(p.get("retrieved_by", "")) for p in research.provenance.values()),
                   *(person(p.get("by", "")) for p in research.provenance.values() if p.get("origin") == "local")}
    if person(name) in researchers:
        out.append(f"{name[:100]} did the research, and whoever looked does not approve")
    kind = principal.kind_of(name)
    if kind == "model":
        out.append(f"{name[:100]} is a model: a model approves nothing")
    if kind == "persona":
        out.append(f"{name[:100]} is a simulated seat: a simulated seat approves nothing outside an exercise")
    if kind == "invalid":
        out.append(f"{name[:100]} is not a name: a prefix before a colon is person, model or persona")
    if principal.mixed_script(name):
        out.append(f"{name[:100]} mixes letters of more than one script, which is how one name is written two ways")
    if person(name) in {person(m) for m in models}:
        out.append(f"{name[:100]} is a model's name: a model approves nothing")
    if row["role"] not in ROLES or row["role"] not in (action.approver, LEAD):
        out.append(f"the role must be {action.approver} or {LEAD}")
    if checks.as_date(row["date"]) is None:
        out.append("the date is a real calendar date, YYYY-MM-DD")
    if row["version"] not in checked["versions"]:
        out.append(f"the answer does not apply to version {row['version'][:40]!r}: it names "
                   f"{', '.join(checked['versions']) or 'none'}")
    own = {f"step-{n}" for n, by in checked["asserted"].items() if person(by) == person(name)}
    if extra := sorted(set(row.get("asserted", [])) - own):
        out.append(f"{', '.join(extra)[:80]} is not a step that {name[:100]} asserted")
    if extra := sorted(set(row.get("overridden", [])) - set(checked.get("overridden", []))):
        out.append(f"{', '.join(extra)[:80]}: nothing for the reference to be overridden on")
    wanted = needed(research, action, checked)
    chosen = dict(item.partition("=")[::2] for item in row["chose"])
    for conflict in wanted["choose"]:
        followed = checked["conflicts"][conflict]
        if conflict not in chosen:
            out.append(f"the conflict {conflict} has no chosen position")
        elif chosen[conflict] != followed:
            out.append(f"the conflict {conflict}: the steps follow {followed}, not {chosen[conflict][:40]!r}; for "
                       f"another position the answer is written again")
    out += [f"not acknowledged: {item}" for item in wanted["acknowledge"] if item not in row["acknowledged"]]
    out += [f"the source {sid} holds text addressed to a model and is not cleared"
            for sid in wanted["clear"] if sid not in row["cleared"]]
    return out


def counted(research, approvals, action, checked, models=()):
    """{"approved", "by": [names], "date", "version", "chose", "why": [why not]} of the rows that name this procedure
    and this request."""
    out = {"approved": False, "by": [], "date": None, "version": None, "chose": [], "why": []}
    if research.answer is None or checked["problems"]:
        out["why"] = ["the answer does not pass its checks"]
        return out
    digest = answer.sha256(research)
    good = []
    for row in approvals:
        if row["procedure_sha256"] != digest or row["request_sha256"] != checked["request_sha256"] \
                or row["record_id"] != checked["record_id"]:
            continue            # an approval is of one incident: what moves to another goes through the library
        if found := _row_problems(research, row, action, checked, models):
            out["why"] += found
        else:
            good.append(row)
    wanted = needed(research, action, checked)
    asserters = {n: person(name) for n, name in checked["asserted"].items()}
    for version in sorted({row["version"] for row in good}):
        rows = sorted((r for r in good if r["version"] == version), key=lambda r: (r["date"], r["by"], r["role"]))
        # a step that a person asserts is that person's own act, in a row of their own, and that person is neither of
        # the two who approve the action
        missing = [n for n, who in asserters.items()
                   if not any(person(r["by"]) == who and f"step-{n}" in r.get("asserted", []) for r in rows)]
        if missing:
            out["why"].append("whoever asserted a step approves it in a row of their own, saying --assert step-"
                              + ", step-".join(str(n) for n in missing))
            continue
        routine = [r for r in rows if person(r["by"]) not in set(asserters.values())]
        firsts = [r for r in routine if r["role"] == action.approver]
        pairs = [(a, b) for a in firsts for b in routine
                 if b["role"] == LEAD and person(a["by"]) != person(b["by"])]
        if (wanted["two"] and pairs) or (not wanted["two"] and firsts):
            used = {person(r["by"]): r for r in rows}
            return {"approved": True, "by": sorted(r["by"] for r in used.values()),
                    "date": max(r["date"] for r in used.values()), "version": version, "chose": rows[0]["chose"],
                    "why": []}
    if good and not out["why"]:
        out["why"] = ["two people are needed, the second the incident lead"] if wanted["two"] \
            else [f"the approver is the {action.approver}"]
    return out


def standing(research, approvals, action, checked, models=()):
    """proposed (no answer to judge), refused (it fails its checks), checked, or approved."""
    if research.answer is None or research.answer.get("result") == "not-found":
        return "proposed"
    if checked["problems"]:
        return "refused"
    return "approved" if counted(research, approvals, action, checked, models)["approved"] else "checked"


def approve(folder, research, by, role, date, version, chose, acknowledged, cleared, models, action, checked, *,
            sha256, asserted=(), overridden=()):
    """Append one person's approval to folder/approvals.toml. sha256: the hash of the procedure that the approver was
    shown; the folder as it is now must hash to it. Anything that would approve nothing raises ProcedureRejected and
    writes nothing."""
    if research.answer is None or sha256 != answer.sha256(research):
        # no hash is printed: what is printed can be pasted back by someone who has not read the folder
        raise ProcedureRejected("the procedure is not the one that was shown: the folder changed since show; run "
                                "show again and read it again")
    if checked["problems"]:
        raise ProcedureRejected("the answer fails its checks, so it is not approved: "
                                + "; ".join(checked["problems"][:10]))
    if not checked["record_id"]:
        raise ProcedureRejected("an approval is of one incident, and there is no record to name")
    row = {"procedure_sha256": answer.sha256(research), "request_sha256": checked["request_sha256"],
           "record_id": checked["record_id"], "by": by.strip(),
           "role": role, "date": date, "version": version, "chose": sorted(chose),
           "acknowledged": sorted(acknowledged), "cleared": sorted(cleared), "asserted": sorted(asserted),
           "overridden": sorted(overridden)}
    if found := _row_problems(research, row, action, checked, models):
        raise ProcedureRejected("; ".join(found))
    rows = read(folder)
    path = Path(folder, "approvals.toml")
    if path.is_symlink():
        raise ProcedureRejected("approvals.toml is a link")
    path.write_text(tomlout.dumps({"approval": [*rows, row]}), encoding="utf-8")


def approved_after(rows, digest, as_of):
    """The day the newest approval of this very answer was given when it is after the date given, else None: nobody
    approved on a day that had not come."""
    days = [str(r.get("date", ""))[:10] for r in rows if r.get("procedure_sha256") == digest]
    late = max((d for d in days if d), default=None)
    return late if as_of is not None and late is not None and late > as_of[:10] else None
