#!/usr/bin/env python3
"""Windows command pages -> a clear-reference/1 index (design 8.2). Offline.

source_dir holds the command pages (Markdown, one per command, as windowsserverdocs has them under
`WindowsServerDocs/administration/windows-commands/`). A page that has a Syntax section gives a command: its
parameters are the first cell of each row of the parameter table (`/s <computer>`: the switch and whether it takes a
value). A page `a-b.md` beside a page `a.md` is the sub-command b of a. Only names and switches are kept.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from attackclear import reference  # noqa: E402

BUILT_WITH = "refcache/1"
MAX_PAGE = 2_000_000
STEM = re.compile(r"[a-z0-9][a-z0-9.-]{0,60}")
_SWITCH = re.compile(r"^(/[A-Za-z0-9?][\w-]*|-[A-Za-z][\w-]*)\b(.*)$")


def _options(text):
    """([options], whether the page has a parameter table) of one page."""
    options, table = {}, False
    for line in text.split("\n"):
        if not line.startswith("|") or re.match(r"^\|[\s|:-]*\|?$", line):
            continue
        cell = line.strip("|").split("|", 1)[0].replace("`", "").replace("**", "").strip()
        if re.match(r"^parameter|^filter name|^value", cell, re.I):
            table = True
            continue
        found = _SWITCH.match(cell)
        if found:
            rest = found.group(2).strip()
            table = True
            options.setdefault(found.group(1).casefold(), {"name": found.group(1), "aliases": [],
                                                           "takes_value": bool(rest) and rest[0] in "<{[:"})
    return [options[k] for k in sorted(options)], table


def _entry(stem, text, source_at):
    syntax = re.search(r"^#{2,3}\s+Syntax\s*$(.*?)(?=^#{2,3}\s|\Z)", text, re.M | re.S | re.I)
    if syntax is None:
        return None
    options, table = _options(text)
    entry = {"name": stem, "shell": "cmd", "aliases": [], "effect": "unknown", "effect_by": "unknown",
             "options": options, "sub": [], "source_at": source_at}
    if not table and re.search(r"[/\[]", syntax.group(1).replace("/?", "")):
        entry["options_known"] = False
    return entry


def build(source_dir, product="Windows", version="current"):
    root = Path(source_dir)
    pages = {}
    for path in sorted(root.glob("*.md")):
        if path.is_symlink() or not path.is_file() or not STEM.fullmatch(path.stem):
            continue
        pages[path.stem] = path.read_bytes()[:MAX_PAGE].decode("utf-8", "replace")
    commands, unparsed, parts = {}, [], []
    for stem in sorted(pages):
        parent, _, rest = stem.partition("-")
        owner = parent if rest and parent in pages else None
        entry = _entry(rest if owner else stem, pages[stem], f"{stem}.md")
        parts.append([f"{stem}.md", hashlib.sha256(pages[stem].encode("utf-8", "replace")).hexdigest()])
        if entry is None:
            continue
        if entry.get("options_known") is False:
            unparsed.append(stem)
        if owner:
            commands.setdefault(owner, {"name": owner, "shell": "cmd", "aliases": [], "effect": "unknown",
                                        "effect_by": "unknown", "options": [], "sub": [],
                                        "source_at": f"{owner}.md"})["sub"].append(entry)
        else:
            held = commands.get(stem)
            if held is not None:
                entry["sub"] = held["sub"]
            commands[stem] = entry
    for entry in commands.values():
        entry["sub"].sort(key=lambda e: e["name"])
        if entry["sub"]:
            entry["runnable"] = entry["name"] in pages and bool(entry["options"])
    return {"schema": reference.SCHEMA, "platform": reference.slug(product), "product": product,
            "version": str(version), "source": {"pages": len(pages)},
            "source_sha256": hashlib.sha256(json.dumps(sorted(parts)).encode()).hexdigest(), "level": "core",
            "built_with": BUILT_WITH, "unparsed": sorted(unparsed),
            "commands": [commands[k] for k in sorted(commands)]}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="build an index from Windows command pages")
    ap.add_argument("--source", required=True)
    ap.add_argument("--product", default="Windows")
    ap.add_argument("--version", default="current")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    index = build(args.source, args.product, args.version)
    target = Path(args.out, reference.slug(index["product"]), f"{reference.slug(index['version'])}.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(index, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {len(index['commands'])} commands, {len(index['unparsed'])} unparsed")


if __name__ == "__main__":
    main()
