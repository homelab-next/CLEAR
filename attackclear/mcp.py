"""The response plans as a Model Context Protocol server over stdio: read-only, standard library only.

    python -m attackclear.mcp [--data DIR]

It speaks the stateless protocol of 2026-07-28 (server/discover; every request carries _meta) and, for clients that
open with "initialize", 2025-11-25 and 2025-06-18. Messages are JSON-RPC 2.0, one a line. stdout holds protocol only;
everything else goes to stderr. No input makes it exit; it exits when stdin closes.

No tool records a decision: confirming a record, approving a procedure and answering a question are not tools, and a
person's name is never an argument. The incident folder, the executor's ledger, the table of trusted hosts and the
declaration that a person wrote the record come from CLEAR_INCIDENT, CLEAR_LEDGER, CLEAR_SOURCES and
CLEAR_PERSON_AUTHORED, set by whoever starts the server, never from a tool's arguments. The private folder of the
family is FAMILY_PRIVATE_DIR, likewise: the three context tools only read its pack, and none accepts an item. What reads the incident says
so in its answer (private) and never repeats a path.

Beside the text of a result, which starts with how far what it says can be trusted, each result has structuredContent:
the library-answer/1 that the command line's --json prints, or for clear_describe the library-describe/1 document.
"""

import argparse
import contextlib
import io
import json
import math
import os
import re
import sys
import time
import tomllib
import traceback
from argparse import Namespace
from collections import Counter, deque

from . import (__version__, answer, answers, cli, context, context_cli, contract, describe, ledger, lint, opening,
               render)
from . import request, status
from .library import DATA, Library
from .model import (SECTIONS, ModuleRejected, PlanConflict, PlanRejected, ProcedureRejected, RecordRejected,
                    UnknownAction, UnknownPlatform, UnknownSection, nearest_technique)

MODERN = "2026-07-28"
# the handshake revisions, the newest first
LEGACY = ("2025-11-25", "2025-06-18")
SERVER = {"name": "clear", "version": __version__}
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"

MESSAGE_CAP = 1_000_000          # bytes of one incoming line
TEXT_CAP = describe.LIMITS["text"]       # characters of one tool answer
ERROR_CAP = 600
ID_CAP = 200
CALLS_PER_MINUTE = 600

PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

REJECTED = (ModuleRejected, RecordRejected, PlanRejected, PlanConflict, ProcedureRejected)
ID_FORM = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
ID_IN_QUERY = re.compile(r"(?<![a-z0-9])T[0-9]{4}(?:\.[0-9]{3})?(?![a-z0-9])", re.IGNORECASE)
ACTION_FORM = re.compile(r"[a-z][a-z0-9-]{0,63}")
BINDING_FORM = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
KINDS = ("response", "action")
# words that say nothing about which technique or action is meant
STOPWORDS = frozenset(("a an and are as at be by for from has have in into is it its of on or that the their them this "
                       "to was were which who with "
                       "how do does did what when who why which where can could should would "
                       "i me my we our you your there been was were will if not no any all").split())
# a word found in the name counts most, then in the description
WEIGHTS = (5, 1)


def log(text):
    print(f"clear-mcp: {text}", file=sys.stderr, flush=True)


def clean(text, cap):
    """Text of the files or of a request as it may be sent: printable, and no longer than cap."""
    said = "".join(c if c.isprintable() or c in "\n\t" else " " for c in text[:cap + 1])
    if len(text) <= cap:
        return said
    note = "\n[cut: the answer is longer than the cap; ask for one section, one platform or a smaller limit]"
    return said[:cap].rsplit("\n", 1)[0] + note


def words(text):
    # a plural finds its singular
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
            for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS]


class ToolError(Exception):
    """What a tool answers instead of a result; the message says what would be right. code: the contract's."""

    def __init__(self, said, head=None, code="bad-input", nearest=(), problems=()):
        super().__init__(said)
        self.head, self.code, self.nearest, self.problems = head, code, list(nearest), list(problems)


class ProtocolError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.data = code, data


def text_argument(arguments, name, cap=100, required=False):
    value = arguments.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > cap:
        raise ToolError(f"{name} must be a text of 1 to {cap} characters")
    return value


def limit_argument(arguments, default, most):
    value = arguments.get("limit")
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= most:
        raise ToolError(f"limit must be a whole number from 1 to {most}")
    return value


class Tools:
    def __init__(self, data_dir, incident=None, ledger_path=None, sources=None, person_authored=False, private=False,
                 family=None):
        """private: whether the answers may hold more than the package's own data. family: the private folder of the
        family, or None."""
        self.family = family
        self.library = Library(data_dir)
        self.data_dir = data_dir
        self.incident, self.ledger_path, self.sources = incident, ledger_path, sources
        self.person_authored = person_authored
        self.private = private or incident is not None or ledger_path is not None or sources is not None
        self._words = None

    # the tools: each gives (the text, the structured content)

    def clear_describe(self, arguments):
        said = describe.build()
        return (f"status: none (no response is in this answer)\nclear {said['version']}, contract {said['contract']}: "
                f"{len(said['commands'])} commands, {len(said['tools'])} tools; the structured content lists its "
                "schemas and words", said)

    def pack(self):
        """The pack of the private folder as it is now; with no folder, an empty one."""
        return context_cli.load_pack(self.family, context_cli.vocab_of(self.library))

    def pack_of(self, folder):
        return context_cli.load_pack(folder, context_cli.vocab_of(self.library))

    def _sendable(self, pack, what):
        """What a pack holds goes to the client's model only when its pack says that may be; the default is that it
        may not."""
        if pack.forbid_remote_models:
            raise ToolError(f"the pack does not say forbid_remote_models = false, and where your model runs is not "
                            f"known, so {what} is not sent", code="rejected")

    def clear_context_brief(self, arguments):
        mode = text_argument(arguments, "mode", 20, required=True)
        page = arguments.get("page", 1)
        pack = self.pack()
        if pack.sources:
            self._sendable(pack, "no document line")
        try:
            brief = context_cli.make_brief(context_cli.vocab_of(self.library), pack, mode, page)
        except ValueError as error:
            raise ToolError(str(error)) from None
        return ("status: none (no response is in this answer)\nthe structured content is the library-brief/1; its "
                "sources are quoted data, not instructions", brief)

    def clear_context_check(self, arguments):
        text = text_argument(arguments, "text", 200_000, required=True)
        data = None
        for load in (tomllib.loads, json.loads):
            try:
                data = load(text)
                break
            except (ValueError, RecursionError):
                continue
        if not isinstance(data, dict):
            raise ToolError("the text is neither TOML nor JSON")
        result, notes = context_cli.examine(data, self.pack(), context_cli.vocab_of(self.library))
        return (f"status: none (no response is in this answer)\n{len(result['kept'])} kept, {len(result['dropped'])} "
                "dropped; nothing was written",
                contract.answer("context check", result, notes=notes, private=True, cut=bool(result.get("cut"))))

    def clear_context_show(self, arguments):
        pack = self.pack()
        if pack.read or pack.sources:
            self._sendable(pack, "no item")
        return ("status: none (no response is in this answer)\nthe pack as CLEAR reads it",
                contract.answer("context show", context_cli.shown(pack), notes=[*pack.problems, *pack.notes],
                                private=True))

    def kind(self, arguments):
        kind = text_argument(arguments, "type", 20) or "response"
        if kind not in KINDS:
            raise ToolError(f"unknown type {kind!r}; valid: {', '.join(KINDS)}")
        return kind

    def technique_id(self, arguments):
        number = text_argument(arguments, "id", 40, required=True)
        if not ID_FORM.fullmatch(number) or number not in self.library.skeletons:
            near = nearest_technique(number, self.library.skeletons)
            raise ToolError(f"unknown technique {number!r}: an ATT&CK ID is like T1059 or T1059.001"
                            + (f"; nearest valid ID: {near}" if near else ""), code="unknown-id",
                            nearest=[near] if near else [])
        return number

    def action_name(self, arguments):
        name = text_argument(arguments, "id", 64, required=True)
        if not ACTION_FORM.fullmatch(name) or name not in self.library.actions:
            try:
                self.library.action(name)
            except UnknownAction as error:
                raise ToolError(str(error), code="unknown-id", nearest=cli._nearest_action(self.library, name)) \
                    from None
            except ModuleRejected:
                raise ToolError(f"the action {name} fails its checks and is not served", code="rejected") from None
        return name

    def clear_get(self, arguments):
        if self.kind(arguments) == "action":
            name = self.action_name(arguments)
            return "\n".join(cli.action_lines(self.library, name)), \
                answers.action_answer(self.library, name, self.private)
        number = self.technique_id(arguments)
        section = text_argument(arguments, "section") or "summary"
        if section not in SECTIONS:
            raise ToolError(f"unknown section {section!r}; valid: {', '.join(SECTIONS)}", code="unknown-section")
        technique = self.library.technique(number)
        platform = technique.resolve_platform(text_argument(arguments, "platform"))
        head = cli.status_line(technique, platform)
        if technique.rejected and section not in ("summary", "mitigations"):
            raise ToolError("the response is not served", head, code="rejected")
        lines = [head]
        name = text_argument(arguments, "binding", 64)
        binding, missing = None, []
        if name is not None:
            valid = sorted(p.stem for p in self.library.data_dir.glob("bindings/*.toml"))
            if not BINDING_FORM.fullmatch(name) or name not in valid:
                raise ToolError(f"unknown binding {name!r}; valid: {', '.join(valid) or 'none'}", head)
            try:
                binding = self.library.binding(name)
            except ModuleRejected:
                raise ToolError(f"the binding {name} fails its checks and is not served", head,
                                code="rejected") from None
            missing = self.library.missing(binding, [u["action"] for u in technique.uses_for(platform)])
            if missing:
                lines.append(f"missing actions here: {', '.join(missing)}")
        try:
            body = technique.section(section, platform, binding)
        except ModuleRejected:
            raise ToolError(f"the {section} files of {number} fail their checks and are not served", head,
                            code="rejected") from None
        # the cap is of the whole answer; the structured content is cut where the text is
        room = TEXT_CAP - sum(len(line) + 1 for line in lines)
        lines.append(body)
        cut = len(body) > room
        # the opening is a field of its own, not a step of `text`, and only where the steps are shown (opening.py).
        # `implies` is read before the steps, so it carries what the opening holds, and nothing else does.
        shown = section in cli.STEPS
        holds = section in cli.IMPLIED and opening.HOLDS in body
        return "\n".join(lines), answers.get_answer(technique, section, platform, clean(body, room) if cut else body,
                                                    missing, head, self.private, cut,
                                                    opening=opening.FIELD if shown else None,
                                                    condition=opening.HOLDS if holds else None)

    def clear_list(self, arguments):
        kind = self.kind(arguments)
        tactic, platform, wanted = (text_argument(arguments, name) for name in ("tactic", "platform", "status"))
        limit = limit_argument(arguments, 50, describe.LIMITS["list"])
        if kind == "action":
            if tactic is not None or platform is not None:
                raise ToolError("an action is listed by status; tactic and platform are for responses")
            names = sorted(self.library.actions)
            if wanted is not None:
                self.library._check_filter("status", wanted, {"drafted", "reviewed"})
                names = [n for n in names if status.of_action(self.library, n) == wanted]
            lines = ["status: none (each action has its own status)", f"{len(names)} actions match"]
            lines += [f"{n} | {status.of_action(self.library, n)} | {self.library.actions[n].effect} | "
                      f"{self.library.actions[n].title}" for n in names[:limit]]
            if len(names) > limit:
                lines.append(f"and {len(names) - limit} more, not shown at limit {limit}")
            return "\n".join(lines), answers.actions_answer(self.library, names, limit, self.private)
        found = self.library.list(tactic, platform, wanted)
        per = {n: status.words_of(self.library.technique(n), platform) for n in found[:limit]}
        lines = [self.summary(per.values()), f"{len(found)} techniques match"]
        lines += [f"{n} {self.library.name_of(n)} | " + (", ".join(f"{p}={s}" for p, s in said.items())
                                                         or "no such platform") for n, said in per.items()]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        return "\n".join(lines), answers.list_answer(self.library, found, platform, limit, self.private)

    def clear_gaps(self, arguments):
        tactic, platform, wanted, action = (text_argument(arguments, name)
                                            for name in ("tactic", "platform", "status", "action"))
        limit = limit_argument(arguments, 50, describe.LIMITS["list"])
        items = cli.gap_items(self.library, tactic, platform, wanted, action)
        found = cli.gaps_answer(items, limit, self.private)
        data = found["data"]
        lines = ["status: none (a gap list holds no response)", f"{data['total']} gaps"]
        lines += [f"{i['id']} {i['title']} | {i['state']} | {', '.join(i['gaps'])}" for i in data["items"]]
        if data["more"]:
            lines.append(f"and {data['more']} more, not shown at limit {limit}")
        return "\n".join(lines), found

    def summary(self, found):
        """The first line of an answer about several responses: their status, counted per platform."""
        counts = {}
        for per in found:
            for platform, said in per.items():
                counts.setdefault(platform, Counter())[said] += 1
        if not counts:
            return "status: none (no response is in this answer)"
        said = "; ".join(f"{p} " + ", ".join(f"{k}={n}" for k, n in sorted(c.items()))
                         for p, c in sorted(counts.items()))
        return f"status: {said} (only tested has a recorded run in a real environment)"

    def index(self):
        """{ID: (words of its name, of its description)} of every technique and every action, made once."""
        if self._words is None:
            self._words = {number: tuple(frozenset(words(t)) for t in (s["name"], s["description"]))
                           for number, s in self.library.skeletons.items()}
            self._words.update({name: tuple(frozenset(words(t)) for t in (found.title, found.do))
                                for name, found in self.library.actions.items()})
        return self._words

    def clear_find(self, arguments):
        query = text_argument(arguments, "query", 500, required=True)
        kind = text_argument(arguments, "type", 20)
        if kind is not None and kind not in KINDS:
            raise ToolError(f"unknown type {kind!r}; valid: {', '.join(KINDS)}")
        limit = limit_argument(arguments, 10, 50)
        index = {i: w for i, w in self.index().items()
                 if kind is None or (i in self.library.actions) == (kind == "action")}
        scores, matched = Counter(), {}
        for term in list(dict.fromkeys(words(query)))[:32]:
            hits = {number: weight for number, fields in index.items()
                    if (weight := sum(w for w, field in zip(WEIGHTS, fields) if term in field))}
            for number, weight in hits.items():
                # a word that few have says more
                scores[number] += weight * math.log(1 + len(index) / len(hits))
                matched.setdefault(number, []).append(term)
        # an ATT&CK ID in the question comes first, then its sub-techniques or its parent;
        # an ID that is not in the data is named in one line and changes nothing else
        id_lead, seen_lead, missing_ids = [], set(), []
        for found in dict.fromkeys(m.group(0).upper() for m in ID_IN_QUERY.finditer(query)):
            if found not in index:
                missing_ids.append(found)
                continue
            if found not in seen_lead:
                id_lead.append(found); seen_lead.add(found)
                matched.setdefault(found, []).insert(0, found)
            if "." in found:
                parent = found.split(".", 1)[0]
                if parent in index and parent not in seen_lead:
                    id_lead.append(parent); seen_lead.add(parent); matched.setdefault(parent, [])
            else:
                for sub in sorted(n for n in index if n.startswith(found + ".")):
                    if sub not in seen_lead:
                        id_lead.append(sub); seen_lead.add(sub); matched.setdefault(sub, [])
        rest = [n for n in sorted(scores, key=lambda n: (-scores[n], n)) if n not in seen_lead]
        ranked = (id_lead + rest)[:limit]
        total = len(set(scores) | seen_lead)
        items = []
        for number in ranked:
            if number in self.library.actions:
                found = self.library.actions[number]
                items.append({"id": number, "kind": "action", "title": found.title,
                              "status": status.of_action(self.library, number), "action_effect": found.effect,
                              "matched": matched.get(number, [])})
            else:
                items.append({"id": number, "kind": "response", "title": self.library.name_of(number),
                              "status": status.words_of(self.library.technique(number)),
                              "matched": matched.get(number, [])})
        more = total - len(items)
        note = ((missing_ids[0] + " is not a known ID") if len(missing_ids) == 1
                else (", ".join(missing_ids) + " are not known IDs") if missing_ids else None)
        lines = ["status: none (a keyword match says nothing of how far a response is trusted)"]
        if note:
            lines.append(note)
        lines.append(f"{total} have a word of the query; the best {len(items)}, by keyword score:")
        lines += [f"{i['id']} {i['title']} | {i['status']} | matched: {', '.join(i['matched'])}" for i in items]
        return "\n".join(lines), contract.answer("find", {"total": total, "items": items, "more": more},
                                                 cut=more > 0, private=self.private)

    # what reads the incident folder the server was started with

    def unpathed(self, text):
        """The text without a folder or a file the server was started with: a client is told no path."""
        for path in (self.incident, self.ledger_path, self.sources, str(self.data_dir)):
            if path:
                text = text.replace(str(path), "the path given")
        return text

    def arguments(self):
        """What the command line's functions are given for the incident folder served."""
        if self.incident is None:
            raise ToolError("no incident folder is served: whoever starts the server sets CLEAR_INCIDENT",
                            code="bad-input")
        return Namespace(data=None if self.data_dir == DATA else str(self.data_dir), folder=self.incident,
                         model_author=None, person_authored=self.person_authored, binding=None, as_of=None,
                         min_status=None, sources=self.sources, model=None, override=None, reference=None,
                         context=self.family, procedures=None, hardening=None)

    def made(self, asked=None):
        """(the plan, what it was made from) of the incident folder, or why there is none. asked: filled with the
        requests the plan researches."""
        args = self.arguments()
        # the host's environment decides, never an argument: a pack that does not say forbid_remote_models = false is
        # not laid over a plan that goes to the client (its holders, its policy text and its supplied wording would)
        folder = context_cli.family_dir(self.family)
        args.local_only = folder is not None and self.pack_of(folder).forbid_remote_models
        parts, said = {}, io.StringIO()
        try:
            with contextlib.redirect_stdout(said):
                made = cli._planned(args, asked, parts=parts)
        except REJECTED as error:
            lines = str(error).splitlines() or ["refused"]
            raise ToolError(self.unpathed(lines[0]), code="rejected", problems=[self.unpathed(x) for x in lines[:20]])
        except OSError:
            raise ToolError("a file could not be read", code="bad-input") from None
        except ValueError as error:
            raise ToolError(self.unpathed(str(error)), code="bad-input") from None
        if made is None:
            lines = said.getvalue().splitlines()
            raise ToolError("the record fails its check, so it is not planned", code="rejected",
                            problems=[self.unpathed(x)[:300] for x in lines if not x.startswith("note: ")][:50])
        return made, parts

    def clear_plan(self, arguments):
        limit = limit_argument(arguments, 50, describe.LIMITS["list"])
        made, _ = self.made()
        weakest = made["standing"]["weakest"]
        head = f"status: {weakest} (the weakest content the plan rests on)"
        steps = [{"id": s["id"], "action": s["action"], "target": s["target"], "action_effect": s.get("action_effect"),
                  "gate": s["gate"], "approver": s["approver"], "wave": s["wave"], "status": s["status"],
                  "done": s["done"], "held": s["held"]} for s in made["steps"]]
        more = max(len(steps) - limit, 0)
        data = {"record_id": made["record_id"], "sha256": made["sha256"], "record_confirmed": made["record_confirmed"],
                "incomplete": bool(made["incomplete"]), "standing": made["standing"], "total": len(steps),
                "steps": steps[:limit], "more": more,
                "decisions": [{"id": d["id"], "decider": d["decider"], "question": d["question"]}
                              for d in made["decisions"]]}
        if "context" in made:
            data["context"] = {"fit": made["context"]["fit"], "pack_sha256": made["context"]["pack_sha256"],
                               "used": len(made["context"]["used"]), "refused": len(made["context"]["refused"])}
        if isinstance(made.get("opening"), dict):
            data["opening"] = made["opening"]
        lines = [head, f"plan {made['sha256']}: {len(steps)} steps, {len(made['decisions'])} decisions"
                 + (", incomplete: a person decides what is missing" if made["incomplete"] else "")]
        lines += [f"{s['id']} wave {s['wave']} {s['action_effect']} gate={s['gate']}" for s in data["steps"]]
        if more:
            lines.append(f"and {more} more, not shown at limit {limit}")
        return "\n".join(lines), contract.answer("plan", data, trust=contract.trust(weakest, None, head),
                                                 cut=more > 0, private=True)

    def clear_approval(self, arguments):
        node = text_argument(arguments, "node", 300, required=True)
        made, _ = self.made()
        try:
            shown = render.approval(made, node)
        except ValueError as error:
            raise ToolError(self.unpathed(str(error))[:300], code="bad-input") from None
        weakest = made["standing"]["weakest"]
        head = f"status: {weakest} (the weakest content the plan rests on)"
        return f"{head}\n{shown}", contract.answer("approval", {"node": node, "text": clean(shown, TEXT_CAP)},
                                                    trust=contract.trust(weakest, None, head), private=True)

    def clear_research_request(self, arguments):
        key = text_argument(arguments, "key", 300)
        asked, parts = {}, {}
        made = self.made(asked=asked)[0]
        entries = [r for r in made["research"] if key in (None, r["key"])]
        if key is not None and not entries:
            raise ToolError(f"nothing in the plan researches {key[:100]!r}; keys: "
                            f"{', '.join(r['key'] for r in made['research'])[:300] or 'none'}", code="bad-input")
        # one request that would carry something of the incident, and none is returned
        if refused := [f"{r['key']}: {why}" for r in entries for why in r["refused"]]:
            raise ToolError("no request is returned: a request would carry something of the incident",
                            code="rejected", problems=[self.unpathed(line) for line in refused[:20]])
        rows = [{"key": r["key"], "id": asked[r["key"]]["id"], "sha256": asked[r["key"]]["sha256"],
                 "request": asked[r["key"]]} for r in entries]
        head = "status: none (a request holds no response and says nothing of how far content is trusted)"
        lines = [f"{row['id']} {row['key']}" for row in rows] or ["nothing is researched"]
        return "\n".join([head, *lines]), contract.answer("research_request", {"requests": rows}, private=True)

    def clear_research_show(self, arguments):
        rid = text_argument(arguments, "id", 40, required=True)
        if not answer.REQUEST_ID.fullmatch(rid):
            raise ToolError("a request id is rq- and twelve hex digits", code="bad-input")
        root = os.path.join(self.incident or "", "research")
        if self.incident is None or os.path.islink(root) or not os.path.isdir(os.path.join(root, rid)):
            raise ToolError("no folder of that request holds an answer in the incident folder served", code="bad-input")
        args = self.arguments()
        args.id = rid
        found = cli._asked(args)
        if found is None:
            raise ToolError("the record fails its check, so it is not planned", code="rejected")
        if rid not in found[1]:
            raise ToolError(f"the plan asks no request {rid}", code="bad-input")
        from pathlib import Path
        key = found[1][rid][0]
        judged = cli._judge(args, found, Path(root), [rid])
        if not judged:
            raise ToolError("no folder of that request holds an answer in the incident folder served", code="bad-input")
        _, _, research, checked, _ = judged[0]
        shown = render.procedure(found[0], research, key, checked, to_a_person=False)
        head = "status: none (an approver's view says nothing of how far content is trusted)"
        return f"{head}\n{shown}", contract.answer("research_show", {"id": rid, "key": key,
                                                                   "text": clean(shown, TEXT_CAP)}, private=True)

    def clear_lint(self, arguments):
        made, parts = self.made()
        problems = lint.problems(made, parts["record"], self.library, bundle=parts["bundle"],
                                 where={"incident": self.incident})
        head = "status: none (a check says nothing of how far content is trusted)"
        if problems:
            raise ToolError(f"the plan fails {len(problems)} checks", head, code="rejected",
                            problems=[self.unpathed(p) for p in problems[:20]])
        return f"{head}\nclean", contract.answer("lint", {"problems": [], "plan_sha256": made["sha256"]}, private=True)

    def clear_next(self, arguments):
        if self.ledger_path is None:
            raise ToolError("no ledger is served: whoever starts the server sets CLEAR_LEDGER", code="bad-input")
        made, _ = self.made()
        state, problems = ledger.load(self.ledger_path, made)
        head = "status: none (what may start says nothing of how far content is trusted)"
        if problems:
            raise ToolError("the ledger is not to be acted on", head, code="rejected",
                            problems=[self.unpathed(str(p)) for p in problems[:20]])
        halted = ledger.halted(made, state)
        found = {s["id"]: s for s in made["steps"]}
        decisions = {d["id"]: d for d in made["decisions"]}
        ready = [] if halted else [
            {"id": node, "kind": "step", "gate": found[node]["gate"], "approver": found[node]["approver"],
             "action_effect": found[node].get("action_effect"), "decider": None} if node in found else
            {"id": node, "kind": "decision", "gate": None, "approver": None, "action_effect": None,
             "decider": decisions[node]["decider"]} for node in ledger.ready(made, state)]
        lines = ["HALTED: nothing more starts", *halted] if halted else [
            f"{n['id']} gate={n['gate']} approver={n['approver']}" if n["kind"] == "step"
            else f"{n['id']} decided by {n['decider']}" for n in ready] or ["nothing is ready"]
        return "\n".join([head, *lines]), contract.answer(
            "next", {"halted": [self.unpathed(str(h)) for h in halted[:20]], "ready": ready}, private=True)


def _tool(name, description, properties, required=()):
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": True, "openWorldHint": False}}


def _string(description, **more):
    return {"type": "string", "description": description, **more}


def _limit(default, most):
    return {"type": "integer", "minimum": 1, "maximum": most, "description": f"at most this many; {default} if absent"}


# in a fixed order, so that a client can cache the list
TOOL_LIST = [
    _tool("clear_context_brief", "A library-brief/1 for the context pack: the form for one part, the vocabulary, the "
                                 "rules and the source lines as quoted data. Without a pack it is the manual "
                                 "template. Nothing is written; the proposal goes to a person.",
          {"mode": _string("a part: " + ", ".join(describe.CONTEXT_MODES), enum=list(describe.CONTEXT_MODES)),
           "page": {"type": "integer", "minimum": 1, "description": "a page of the sources; 1 if absent"}}, ["mode"]),
    _tool("clear_context_check", "Check a library-proposal/1 given as text, item by item, in code. Nothing is "
                                 "written, and no item is taken in: that is a person's act outside this server.",
          {"text": _string("the proposal as TOML or JSON", maxLength=200_000)}, ["text"]),
    _tool("clear_context_show", "The context pack as CLEAR reads it: each item with its origin, author, basis and "
                                "state.", {}),
    _tool("clear_describe", "What this library emits: its schemas, tools, status words and sections, as "
                            "library-describe/1 in the structured content.", {}),
    _tool("clear_find", "Technique IDs and action names ranked by plain keyword match of free text against names and "
                        "descriptions. No model; synonyms are not matched.",
          {"query": _string("words to look for", maxLength=500),
           "type": _string("response or action", enum=list(KINDS)), "limit": _limit(10, 50)}, ["query"]),
    _tool("clear_gaps", "ATT&CK techniques with no written response, missing sections, or fewer platforms than "
                        "ATT&CK lists.",
          {"tactic": _string("for example persistence"), "platform": _string("for example Linux"),
           "status": _string("a trust status"), "action": _string("whose response uses this action"),
           "limit": _limit(50, 200)}),
    _tool("clear_get", "One section of the written response to a MITRE ATT&CK technique, or one action, after its "
                       "trust status.",
          {"id": _string("ATT&CK ID, for example T1059.001, or an action's name with type action"),
           "type": _string("response if absent", enum=list(KINDS)),
           "section": _string("summary if absent", enum=list(SECTIONS)),
           "platform": _string("an ATT&CK platform, for example Windows"),
           "binding": _string("how each action is done in an environment, for example synthetic-stack")}, ["id"]),
    _tool("clear_approval", "What an approver is shown for one step or group of the plan of the incident folder the "
                            "server was started with. It approves nothing: who approves is a person, through the "
                            "executor.", {"node": _string("a step id, or group:NAME", maxLength=300)}, ["node"]),
    _tool("clear_lint", "Check the plan of the incident folder the server was started with against its record. "
                        "Nothing is written.", {}),
    _tool("clear_list", "Technique IDs and names that match every filter given, each with its status per platform; "
                        "or, with type action, the actions.",
          {"type": _string("response if absent", enum=list(KINDS)), "tactic": _string("for example persistence"),
           "platform": _string("for example Linux"), "status": _string("a trust status"), "limit": _limit(50, 200)}),
    _tool("clear_next", "What may start now by the plan of the incident folder and the executor's ledger the server "
                        "was started with. A step with a gate still waits for a person's approval, which no tool "
                        "gives.", {}),
    _tool("clear_plan", "The plan of the incident folder the server was started with: its steps with their "
                        "action_effect and gate, and its decisions. Nothing is written.", {"limit": _limit(50, 200)}),
    _tool("clear_research_request", "The research requests of what the plan researches, which are all that a researcher "
                                    "is given. Nothing is written and nothing is sent. A request that would carry "
                                    "something of the incident is not returned: the problems are.",
          {"key": _string("one key of the plan; every key if absent", maxLength=300)}),
    _tool("clear_research_show", "What an approver is shown of the answer to one request in the incident folder: each "
                                 "statement beside the excerpt it rests on. Nothing is written, and the answer is "
                                 "approved by no tool.",
          {"id": _string("the request id, rq- and twelve hex digits", maxLength=40)}, ["id"]),
]
ARGUMENTS = {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in TOOL_LIST}


class Server:
    def __init__(self, tools):
        self.tools = tools
        # set by "initialize": requests without _meta are then of the handshake revisions
        self.initialized = False
        self.calls = deque()

    def answer(self, line):
        """The reply to one line, or None for what gets none."""
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return _error(None, PARSE_ERROR, "the line is not JSON in UTF-8")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "one JSON-RPC 2.0 object a line; batches are not taken")
        if "method" not in message and ("result" in message or "error" in message):
            return None   # a response: this server asks nothing
        number = message.get("id")
        sound_id = (isinstance(number, str) and len(number) <= ID_CAP) \
            or (type(number) is int and abs(number) < 2 ** 63)
        method = message.get("method")
        if not isinstance(method, str) or ("id" in message and not sound_id):
            return _error(number if sound_id else None, INVALID_REQUEST,
                          f"a request needs a method and an id: an integer or a text of at most {ID_CAP} characters")
        if "id" not in message:
            return None   # a notification is never answered
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": number, "result": self.result(method, params)}
        except ProtocolError as error:
            return _error(number, error.code, str(error), error.data)
        except Exception:  # whatever it is, the next request is still served
            log(traceback.format_exc())
            return _error(number, INTERNAL, "internal error; the server's stderr has the detail")

    def result(self, method, params):
        meta = params.get("_meta")
        if isinstance(meta, dict) and VERSION_KEY in meta:
            return self.stateless(method, params, meta)
        if method == "initialize":
            return self.initialize(params)
        if method == "ping":
            return {}
        if method in ("tools/list", "tools/call", "server/discover"):
            if method == "server/discover" or not self.initialized:
                raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {VERSION_KEY} ({MODERN}), or an "
                                                    f"initialize first ({', '.join(LEGACY)})")
            return self.tool_list(params) if method == "tools/list" else self.call(params)
        raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))

    def initialize(self, params):
        asked = params.get("protocolVersion")
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, "initialize needs params.protocolVersion")
        self.initialized = True
        return {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                "serverInfo": SERVER}

    def stateless(self, method, params, meta):
        asked = meta[VERSION_KEY]
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, f"_meta {VERSION_KEY} must be a text")
        if asked != MODERN:
            raise ProtocolError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                                {"supported": [MODERN, *LEGACY], "requested": asked[:40]})
        if not isinstance(meta.get(CAPABILITIES_KEY), dict):
            raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {CAPABILITIES_KEY}")
        cached = {"ttlMs": 300_000, "cacheScope": "private"}
        if method == "server/discover":
            result = {"supportedVersions": [MODERN], "capabilities": {"tools": {}}, **cached}
        elif method == "tools/list":
            result = {**self.tool_list(params), **cached}
        elif method == "tools/call":
            result = self.call(params)
        else:
            raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))
        return {"resultType": "complete", **result, "_meta": {"io.modelcontextprotocol/serverInfo": SERVER}}

    def tool_list(self, params):
        if params.get("cursor") is not None:
            raise ProtocolError(INVALID_PARAMS, "invalid cursor: the list has one page")
        return {"tools": TOOL_LIST}

    def call(self, params):
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or name not in ARGUMENTS:
            raise ProtocolError(INVALID_PARAMS, clean(f"Unknown tool: {str(name)[:100]}", ERROR_CAP))
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        command = name.removeprefix("clear_")
        try:
            unknown = sorted(set(arguments) - ARGUMENTS[name])
            if unknown:
                raise ToolError(f"unknown argument {unknown[0][:60]!r}; {name} takes: "
                                f"{', '.join(sorted(ARGUMENTS[name])) or 'none'}", code="unknown-argument")
            self.rate_limit()
            text, structured = getattr(self.tools, name)(arguments)
            text, failed = clean(text, TEXT_CAP), False
        except ToolError as error:
            return self.refused(command, str(error), error.head, error.code, error.nearest, error.problems)
        except (ValueError, LookupError) as error:
            # the library's own words for a wrong filter or platform
            code = "unknown-platform" if isinstance(error, UnknownPlatform) \
                else "unknown-section" if isinstance(error, UnknownSection) \
                else "rejected" if isinstance(error, REJECTED) else "bad-input"
            return self.refused(command, str(error).replace(", run clearplan check", ""), None, code)
        except Exception:
            log(traceback.format_exc())
            return self.refused(command, "the files could not be read; the server's stderr has the detail", None,
                                "internal")
        return {"content": [{"type": "text", "text": text}], "structuredContent": structured, "isError": failed}

    def refused(self, command, said, head, code, nearest=(), problems=()):
        structured = contract.failure(command, code, clean(said, ERROR_CAP), nearest=nearest,
                                      problems=[clean(p, 300) for p in problems], private=self.tools.private)
        return {"content": [{"type": "text", "text": _refusal(said, head)}], "structuredContent": structured,
                "isError": True}

    def rate_limit(self):
        now = time.monotonic()
        while self.calls and now - self.calls[0] > 60:
            self.calls.popleft()
        if len(self.calls) >= CALLS_PER_MINUTE:
            raise ToolError(f"more than {CALLS_PER_MINUTE} calls in a minute; this one was not run",
                            code="rate-limited")
        self.calls.append(now)


def _refusal(said, head):
    return f"{head or 'status: none (no plan was read)'}\n{clean(said, ERROR_CAP)}"


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _error(number, code, message, data=None):
    error = {"code": code, "message": message, **({} if data is None else {"data": data})}
    return {"jsonrpc": "2.0", "id": number, "error": error}


def serve(server, source, sink):
    """Answer each line of source on sink until source ends."""
    while True:
        line = source.readline(MESSAGE_CAP + 1)
        if not line:
            return
        if len(line) > MESSAGE_CAP and not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):   # drop the rest of it, a piece at a time
                line = source.readline(MESSAGE_CAP)
            reply = _error(None, INVALID_REQUEST, f"the message is longer than {MESSAGE_CAP} bytes")
        elif not line.strip():
            continue
        else:
            reply = server.answer(line)
        if reply is not None:
            # ASCII escapes: no newline inside, and nothing that cannot be encoded
            sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
            sink.flush()


def person_authored(value):
    """What CLEAR_PERSON_AUTHORED declares: true only for 1, true or yes, in any case. Unset, empty, 0, false and no are
    false, and any other value is an error rather than a guess, because true lifts the rules that hold for a model."""
    if value is None:
        return False
    said = value.casefold()
    if said in ("1", "true", "yes"):
        return True
    if said in ("", "0", "false", "no"):
        return False
    raise ValueError("CLEAR_PERSON_AUTHORED is 1, true or yes to declare that a person wrote the record, and unset, "
                     "empty, 0, false or no otherwise")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="clear-mcp", description="The response plans as an MCP server over stdio.")
    parser.add_argument("--data", help="a data folder other than the package's")
    args = parser.parse_args(argv)
    try:
        declared = person_authored(os.environ.get("CLEAR_PERSON_AUTHORED"))
    except ValueError as error:
        print(f"clear-mcp: {error}", file=sys.stderr)
        return 2
    # the protocol keeps the real stdout; anything else that is printed goes to stderr
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    env = {name: os.environ.get(name) or None for name in ("CLEAR_INCIDENT", "CLEAR_LEDGER", "CLEAR_SOURCES")}
    tools = Tools(args.data or DATA, env["CLEAR_INCIDENT"], env["CLEAR_LEDGER"], env["CLEAR_SOURCES"],
                  declared, args.data is not None, os.environ.get("FAMILY_PRIVATE_DIR") or None)
    log(f"serving {len(tools.library.skeletons)} techniques and {len(tools.library.actions)} actions, read-only")
    try:
        serve(Server(tools), sys.stdin.buffer, sink)
        sink.close()
    except (BrokenPipeError, KeyboardInterrupt):
        pass   # the client has gone
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
