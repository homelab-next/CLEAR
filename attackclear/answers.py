"""The questions of the reading commands, each answered as one library-answer/1.

The command line's --json and the MCP server both build their answers here, so the two say the same. Nothing here
reads a clock, the environment or a terminal; what is read comes in as an argument.
"""

from . import contract, status
from .model import QUESTIONS

ACTION_FIELDS = ("phase", "domain", "target", "classes", "reversible", "approver", "platforms", "needs", "do", "breaks",
                 "verify", "rollback", "visible", "visible_how")


def get_answer(technique, section, platform, text, missing, line, private=False, cut=False, opening=None,
               condition=None):
    data = {"id": technique.id, "title": technique.name, "section": section, "platform": platform, "text": text,
            "missing": missing}
    # the fixed opening is a field of its own beside `text`, never a step of it: a step's number and hash are as they were
    if opening is not None:
        data["opening"] = opening
    # for `implies` alone: what the opening holds, beside `text` and not a step of it (opening.py)
    if condition is not None:
        data["condition"] = condition
    return contract.answer("get", data, trust=contract.trust(status.words_of(technique, platform), "platform", line),
                           private=private, cut=cut)


def list_answer(library, found, platform=None, limit=None, private=False, command="list", matched=None):
    """found: the IDs that match. matched: {ID: the words that matched}, for a search."""
    items = []
    for number in found[:limit]:
        item = {"id": number, "title": library.name_of(number),
                "status": status.words_of(library.technique(number), platform)}
        if matched is not None:
            item["matched"] = matched[number]
        items.append(item)
    more = len(found) - len(items)
    return contract.answer(command, {"total": len(found), "items": items, "more": more}, cut=more > 0,
                           private=private)


def action_data(found):
    """What an action says, with action_effect for the effect: the contract's name for it."""
    data = {"id": found.id, "title": found.title, "action_effect": found.effect}
    data.update({name: getattr(found, name) for name in ACTION_FIELDS})
    return data


def action_answer(library, name, private=False):
    found = library.action(name)
    word = status.of_action(library, name)
    return contract.answer("action", action_data(found), trust=contract.trust(word, None, f"status: {word}"),
                           private=private)


def hash_answer(of, sha256, binding_sha256=None, private=False):
    data = {"of": of, "sha256": sha256}
    if binding_sha256 is not None:
        data["binding_sha256"] = binding_sha256
    return contract.answer("hash", data, private=private)


def candidates_answer(found, limit=None):
    """found: [{kind, value, at, count}]. Always private: it is read from an incident folder."""
    shown = found[:limit]
    more = len(found) - len(shown)
    return contract.answer("candidates", {"total": len(found), "items": shown, "more": more}, cut=more > 0,
                           private=True)


def record_check_answer(record_id, problems, notes):
    """The answer of `record check`; a record that fails is a refusal that still carries its notes."""
    if problems:
        return contract.failure("record check", "rejected", "the record fails its check", problems=problems,
                                notes=notes, private=True)
    return contract.answer("record check", {"record_id": record_id, "problems": []}, notes=notes, private=True)


def record_show_answer(view, data, confirmation, entities, findings, techniques, contradictions, timeline):
    shown = {"id": view.id, "author": view.author, "strategy": view.strategy,
             "confirmed": None if confirmation is None else {"by": confirmation["by"], "date": confirmation["date"]},
             "timeline": timeline, "entities": entities, "findings": findings, "techniques": techniques,
             "answers": {question: view.answer(question) for question in QUESTIONS},
             "contradictions": contradictions}
    return contract.answer("record show", shown, private=True)


def actions_answer(library, names, limit=None, private=False):
    """The actions named, each with its status and action_effect, and no more than limit of them."""
    shown = names[:limit]
    items = [{"id": n, "title": library.actions[n].title, "status": status.of_action(library, n),
              "action_effect": library.actions[n].effect} for n in shown]
    more = len(names) - len(items)
    return contract.answer("list", {"total": len(names), "items": items, "more": more}, cut=more > 0, private=private)
