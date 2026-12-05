"""The clearplan command, content side: get a technique's response or one section of it, show an action, list
techniques, check the written files, print the hashes for a record.

Exit 0, or 1 for a failed check or a rejected file, or 2 for input it does not know.
"""

import argparse
import sys

from . import checks, status
from .library import DATA, Library
from .model import (SECTIONS, STATUSES, ModuleRejected, UnknownAction, UnknownBinding, UnknownPlatform,
                    UnknownSection, UnknownTechnique)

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
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "check":
            problems = checks.check(args.data or DATA)
            print("\n".join(problems) or "clean")
            return 1 if problems else 0
        run = {"get": get, "action": action, "list": listing, "hash": hashes}[args.command]
        return run(Library(args.data), args)
    # a rejected file is a ValueError too, so it is caught first
    except ModuleRejected as error:
        print(f"clearplan: {error}", file=sys.stderr)
        return 1
    except (UnknownTechnique, UnknownAction, UnknownSection, UnknownPlatform, UnknownBinding, ValueError) as error:
        print(f"clearplan: {error}", file=sys.stderr)
        return 2
