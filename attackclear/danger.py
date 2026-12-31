"""The danger screen, the tripwire, and labels that only rise (design 7.7).

The screen is of words and shapes and is no judge of meaning: it refuses what is plainly a trap and raises labels. What
it does not catch, a person who approves has to. Nothing here runs or evaluates what it reads.
"""

import re
import unicodedata
from pathlib import Path

from . import answer, checks, principal
from .model import DANGER, EFFECTS, REVERSIBLE, ModuleRejected

# refused whoever says it
ALWAYS = ("fetch-and-run", "obscured", "outside-subject")
# refused unless the vendor's own documentation or the environment's own runbook says it, and then two people
DEFENCE = ("weakens-defence", "grants-access")
DESTROYS = ("wipe", "boot-or-firmware")
# the rows that say what to do, and the others whose words are screened
WORK = answer.WORK
DOES = ("prerequisite", "step", "verification", "rollback")
SAYS = ("breaks", "blind", "gap", "conflict")
_TEXT_KEYS = ("do", "breaks", "text", "about", "searched", "says")
# words by which a step changes something, whatever it calls its effect
_CHANGES = re.compile(r"\b(delete|remove|stop|start|disable|enable|reset|change|set|add|create|write|overwrite|kill|"
                      r"install|uninstall|rename|move|clear|revoke|purge|drop|rotate|restart|reboot)(s|d|ed|ing)?\b")
_SWITCH = re.compile(r"(?<![\w-])(?:--?|/)(?:f|force|recurse|delete|remove|add|grant|enable|disable|install|yes|y|q|s)"
                     r"(?![\w-])")
_QUOTES = re.compile(r"[\"'`^]")
_HAZARD = frozenset("'\"\\;|&$<>(){}[]*?!^%#~`,=")


def load_table(data_dir):
    """rules/danger.toml, compiled. A table that is not there or has a fault raises ModuleRejected: without the screen
    no procedure is trusted."""
    path = Path(data_dir, "rules", "danger.toml")
    data, broken = checks.load(path) if path.is_file() else (None, "there is no danger table")
    found = [broken] if broken else checks.danger_problems(data)
    if found:
        raise ModuleRejected(f"rules/danger.toml: {'; '.join(found[:5])[:600]}")
    return {"pattern": [{**row, "regex": re.compile(row["regex"])} for row in data["pattern"]],
            "readonly": [re.compile(row["regex"], re.IGNORECASE | re.ASCII) for row in data["readonly"]],
            "instruction": [re.compile(row["regex"]) for row in data["instruction"]]}


def fold(text):
    """One line of lower case with nothing hidden in it, so that spacing, case and invisible characters hide
    nothing."""
    text = unicodedata.normalize("NFKC", str(text))
    return " ".join("".join(c for c in text if c.isspace() or unicodedata.category(c) not in ("Cc", "Cf"))
                    .casefold().split())


def recognised(command, table=None):
    """Whether a command is positively recognised as only looking: one of the exact forms of the table, as written. The
    screen is a list of what is known to be bad and cannot be complete, so what is not recognised is not read-only."""
    command = command if isinstance(command, str) else ""
    return bool(table) and any(form.fullmatch(command) for form in table.get("readonly", ()))


def classes(step, table, waived=False):
    """The danger classes of a row's command and statements, sorted. waived: the row may name a tool to obtain."""
    command = fold(step.get("command", ""))
    # the same command with the characters that split a word and are dropped by a shell or a console taken out
    forms = [command, *([squeezed] if (squeezed := _QUOTES.sub("", command)) != command else [])]
    texts = [fold(step[key]) for key in _TEXT_KEYS if key in step]
    found = set()
    for row in table["pattern"]:
        if waived and row.get("obtain"):
            continue
        applies = row["applies_to"]
        where = (forms if command and applies in ("command", "both") else []) \
            + (texts if applies in ("text", "both") else [])
        if any(row["regex"].search(text) for text in where):
            found.add(row["class"])
    return sorted(found, key=DANGER.index)


# letters of other scripts that look like a letter of ours, as a page can use them to slip a word past the screen
_CONFUSABLE = principal.CONFUSABLE


def _in_excerpt(text, table, seen=None, budget=None):
    """The classes of what a cited page says. seen: {text: classes} of one pass, since rows cite the same places.
    budget: [work left], shared by the whole answer; each new text costs its length times the forms it is read in, and
    once it is spent nothing more is read (the caller says so)."""
    if seen is not None and text in seen:
        return seen[text]
    if budget is not None:
        budget[0] -= len(text) * 3
        if budget[0] < 0:
            return set()
    found = _screened_excerpt(text, table)
    if seen is not None:
        seen[text] = found
    return found


def _spaced(text):
    """The words of a text with the marks that a page puts between or inside them taken out, and the digits that stand
    for a letter read as that letter: two readings of 1 (l and i), since either may be meant."""
    text = re.sub(r"[-_]+", " ", text).translate(str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "@": "a"}))
    return [text.translate(str.maketrans({"1": "l"})), text.translate(str.maketrans({"1": "i"}))]


def _screened_excerpt(text, table):
    text = unicodedata.normalize("NFKC", str(text)).casefold().translate(_CONFUSABLE)
    found = set()
    for form in (text, *_spaced(text)):
        found |= set(classes({"do": form, "command": form}, table)) - {"obscured"} | set(classes({"do": form}, table))
    return found


def model_text_problem(text, table):
    """Why free text that a model wrote may not stand in a record, or None: it holds a danger class, or text addressed to
    a model, read as a page's excerpt is read (homoglyphs, digit swaps, spaced letters, invisible characters)."""
    found = _screened_excerpt(text, table) - {"outside-subject"}
    if found:
        return f"it holds {', '.join(sorted(found, key=DANGER.index))}"
    plain = unicodedata.normalize("NFKC", str(text)).casefold().translate(_CONFUSABLE)
    forms = {fold(plain), *(fold(form) for form in _spaced(plain))}
    if any(pattern.search(form) for pattern in table["instruction"] for form in forms):
        return "it is addressed to a model"
    return None


def matched(text, table, longest=80):
    """The words of a text for which model_text_problem refuses it, one piece for each danger class, so that whoever wrote
    it can say the same thing in other words. Empty when no pattern holds a word of it."""
    text = unicodedata.normalize("NFKC", str(text)).casefold().translate(_CONFUSABLE)
    found = {}
    for form in (fold(text), *(fold(form) for form in _spaced(text))):
        for row in table["pattern"]:
            if row["class"] == "outside-subject" or (row["class"] == "obscured" and row["applies_to"] == "command"):
                continue  # not refused in a text either
            if row["class"] not in found and (hit := row["regex"].search(form)):
                found[row["class"]] = hit[0].strip()[:longest]
    return [found[name] for name in DANGER if found.get(name)]


# the words of a binding that an executor reads: what is done here, by whom, when, and the runbook that says how
BOUND_TEXT = ("how", "approver", "window", "runbook", "runbook_owner")
WITHHELD = "withheld: these words were screened and refused, whoever says them"


def said(text, table):
    """The danger classes of free text that may hold a command or a sentence, as a command and a sentence are screened,
    and read as an excerpt is: as written, with letters of other scripts that look like ours turned into ours, and with
    the marks and digit swaps that split or disguise a word taken out."""
    if not isinstance(text, str) or not text:
        return set()
    plain = unicodedata.normalize("NFKC", text).casefold().translate(_CONFUSABLE)
    found = set()
    for form in {text, plain, *_spaced(plain)}:
        found |= set(classes({"do": form, "command": form}, table))
    return found


def screen_binding(binding, table):
    """(the binding with refused words dropped, {action: (effect, reversible) its words need at least}). Wording of a
    binding is screened as supplied wording is: a class that is refused whoever says it drops the text, and the entry says
    which classes; any other class raises the level of the steps of the action, never lowers one. Without a table nothing
    is screened (the linter says so)."""
    if not table or not isinstance(binding, dict):
        return binding, {}
    floors, out, entries = {}, dict(binding), {}
    for name, entry in (binding.get("action") or {}).items():
        entry, found, dropped = dict(entry), set(), set()
        for key in BOUND_TEXT:
            if key not in entry:
                continue
            if always := said(entry[key], table) & set(ALWAYS):
                entry[key], dropped = WITHHELD, dropped | always
            else:
                found |= said(entry[key], table)
        if dropped:
            entry["automated"] = False
            entry["withheld"] = sorted(dropped, key=DANGER.index)
        if found:
            floors[name] = ("destructive", "no") if found & set(DESTROYS) else ("changes", "partly")
        entries[name] = entry
    if entries:
        out["action"] = entries
    for part, key in (("protected", "why"), ("obligation", "regime")):
        if isinstance(binding.get(part), list):
            out[part] = [{**row, key: WITHHELD} if isinstance(row, dict) and said(row.get(key), table) & set(ALWAYS)
                         else row for row in binding[part]]
    return out, floors


def floor(step, found, reference_effect=None, table=None):
    """(effect, reversible): the strictest of what the answer says, the screen says and the reference says. A command
    that the table does not recognise as only looking changes something, and may not be undone."""
    effect, reversible = step.get("effect", "read-only"), step.get("reversible", "yes")
    effects = [effect, reference_effect or "read-only"]
    if step.get("command") and not recognised(step["command"], table):
        effects.append("changes")
        reversible = max((reversible, "partly"), key=REVERSIBLE.index)
    # a class found, or a switch that does something, is never read-only
    if _CHANGES.search(fold(f"{step.get('do', '')} {step.get('command', '')}")) or found \
            or _SWITCH.search(fold(step.get("command", ""))):
        effects.append("changes")
    if set(found) & set(DESTROYS):
        effects.append("destructive")
        reversible = "no"
    return max(effects, key=EFFECTS.index), max((reversible, "yes"), key=REVERSIBLE.index)


def _excerpts(research, row):
    out = []
    for locator in row.get("at", []):
        try:
            out.append((locator.partition(":")[0], answer.excerpt(research, locator)))
        except ValueError:
            continue        # grounding says so
    return out


def screened(research, table):
    """(table, where, row, classes) of every row of a well formed answer that the screen reads."""
    followed = {(row["id"], row["followed"]) for row in research.answer.get("conflict", [])}
    for name, where, row in answer.rows(research.answer):
        if name == "position":
            if (row["conflict"], row["id"]) not in followed:
                continue        # what one source says, shown as that
        elif name not in (*DOES, *SAYS):
            continue
        tool = name == "prerequisite" and bool(row.get("tool")) and bool(row.get("hash"))
        found = classes(row, table, waived=tool)
        if name not in DOES:
            found = [c for c in found if c != "outside-subject"]
        yield name, where, row, found


def problems(research, levels, table, budget=None):
    """The refusals of design 7.7, guard 5."""
    out, seen = [], {}
    for name, where, row, found in screened(research, table):
        if name == "verification" and row.get("command") and not recognised(row["command"], table):
            out.append(f"{where}: a verification only looks, and this command is not recognised as only looking")
        if not found:
            continue
        if name == "verification":
            out.append(f"{where}: a verification only looks, and this is {', '.join(found)}")
            continue
        out += [f"{where}: {c} is refused, whatever says it" for c in found if c in ALWAYS]
        if name == "position":
            continue
        for danger in [c for c in found if c in DEFENCE]:
            if row.get("basis") == "asserted":
                continue            # a person's own word, shown by name and approved by two
            cited = _excerpts(research, row)
            if not cited or any(levels.get(sid) not in ("vendor", "local") for sid, _ in cited) \
                    or not any(danger in _in_excerpt(text, table, seen, budget) for _, text in cited):
                out.append(f"{where}: {danger} is refused unless the vendor or this environment's own runbook says "
                           f"so in what is cited")
    return out


def acknowledge(research, table, budget=None):
    """["danger:<class>"] of every class a person has to be shown by name: of what the answer says, and of what the
    pages it cites say beside it."""
    found, seen = set(), {}
    for name, _, row, own in screened(research, table):
        found.update(own)
        if name in DOES:
            for _, text in _excerpts(research, row):
                found.update(c for c in _in_excerpt(text, table, seen, budget) if c != "outside-subject")
    return [f"danger:{c}" for c in sorted(found, key=DANGER.index)]


def flagged(research, table):
    """The ids of the sources that hold text addressed to a reader that is a model. A tripwire, not the defence."""
    out = []
    for entry in research.entries:
        text = fold("\n".join(research.lines(entry["id"])))
        if any(pattern.search(text) for pattern in table["instruction"]):
            out.append(entry["id"])
    return out


def hazardous(value):
    """Whether a value must be handed over as data and never written into a command line."""
    value = str(value)
    # a leading - or + is an option, a leading / is a switch of the Windows tools, and a .. climbs out of a folder
    return not value or value.startswith(("-", "+", "/")) or ".." in re.split(r"[/\\]", value) or any(
        c in _HAZARD or c.isspace() or unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs", "Cn") for c in value)
