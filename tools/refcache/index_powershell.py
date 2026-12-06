#!/usr/bin/env python3
"""PowerShell cmdlet reference pages -> a clear-reference/1 index (design 8.2). Offline.

One entry per cmdlet page: the name, its aliases and its parameters (name, aliases, whether it takes a value). Only
those: no prose of a page is read into the index. Modules come from core.toml. The page layout (a front matter with
`aliases:`, and a `## PARAMETERS` section of `### -Name` headings, each with a yaml block) was checked against pages
of PowerShell-Docs; a cmdlet page whose layout does not fit is kept with options_known = false.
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
CMDLET = re.compile(r"[A-Za-z]+-[A-Za-z0-9]+")
COMMON = (("-Debug", ("-db",)), ("-ErrorAction", ("-ea",)), ("-ErrorVariable", ("-ev",)),
          ("-InformationAction", ("-infa",)), ("-InformationVariable", ("-iv",)), ("-OutBuffer", ("-ob",)),
          ("-OutVariable", ("-ov",)), ("-PipelineVariable", ("-pv",)), ("-ProgressAction", ("-proga",)),
          ("-Verbose", ("-vb",)), ("-WarningAction", ("-wa",)), ("-WarningVariable", ("-wv",)))
SWITCH = ("-Debug", "-Verbose")
SWITCH_TYPE = "System.Management.Automation.SwitchParameter"


def _front(text):
    """(title, aliases) of a page's front matter; the lines it needs and nothing else."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None, []
    title, aliases, in_aliases = None, [], False
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if in_aliases and line.startswith((" ", "-")) and line.strip().startswith("- "):
            aliases.append(line.strip()[2:].strip())
            continue
        in_aliases = line.startswith("aliases:")
        if line.startswith("title:"):
            title = line.partition(":")[2].strip()
    return title, aliases


def _parameters(text):
    """[(name, aliases, takes_value)] of the PARAMETERS section; None where the page has no such section."""
    body = re.split(r"^## PARAMETERS\s*$", text, maxsplit=1, flags=re.M)
    if len(body) < 2:
        return None
    body = re.split(r"^## (?!#)", body[1], maxsplit=1, flags=re.M)[0]
    out = []
    for block in re.split(r"^### ", body, flags=re.M)[1:]:
        head, _, rest = block.partition("\n")
        match = re.fullmatch(r"-([A-Za-z][A-Za-z0-9]*)", head.strip())
        if not match:
            continue
        kind = re.search(r"^Type:\s*(\S+)", rest, flags=re.M)
        alias = re.search(r"^Aliases:[ \t]*(.*)$", rest, flags=re.M)
        aliases = sorted(f"-{a.strip()}" for a in (alias.group(1).split(",") if alias else []) if a.strip())
        out.append((f"-{match.group(1)}", aliases, not (kind and kind.group(1) == SWITCH_TYPE)))
    return out


def _entry(path, effects, root):
    text = path.read_bytes()[:MAX_PAGE].decode("utf-8", "replace")
    title, aliases = _front(text)
    name = title if title and CMDLET.fullmatch(title) else path.stem
    params = _parameters(text)
    verb = name.partition("-")[0].casefold()
    effect = effects["verb"].get(("powershell", verb), "unknown")
    options = {}
    for flag, alias, value in params or []:
        options[flag.casefold()] = {"name": flag, "aliases": alias, "takes_value": value}
    if params is not None:
        for flag, alias in COMMON:
            options.setdefault(flag.casefold(), {"name": flag, "aliases": list(alias),
                                                 "takes_value": flag not in SWITCH})
    entry = {"name": name, "shell": "powershell", "aliases": sorted(aliases), "effect": effect,
             "effect_by": "rule" if effect != "unknown" else "unknown",
             "options": [options[k] for k in sorted(options)], "sub": [],
             "source_at": path.relative_to(root).as_posix()}
    if params is None:
        entry["options_known"] = False
    return entry


def build(source_dir, version, core=None, effects=None, product="PowerShell"):
    """The index of the cmdlet pages under source_dir/<module>/<Cmdlet>.md, for the modules core.toml lists."""
    core = reference.shipped("core") if core is None else core
    effects = reference.load_effects() if effects is None else effects
    root = Path(source_dir)
    modules = sorted({row["name"] for row in core.get("package", []) if row["platform"] == "windows"})
    entries, parts = [], []
    for module in modules:
        for path in sorted((root / module).glob("*.md")):
            if path.is_symlink() or not path.is_file() or not CMDLET.fullmatch(path.stem):
                continue
            entries.append(_entry(path, effects, root))
            parts.append([path.relative_to(root).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest()])
    pin = root / "_pin.json"
    try:
        pinned = json.loads(pin.read_text()) if pin.is_file() else {}
    except ValueError:
        pinned = {}
    return {"schema": reference.SCHEMA, "platform": reference.slug(product), "product": product,
            "version": str(version), "source": {"repository": pinned.get("repo"), "commit": pinned.get("commit")},
            "source_sha256": hashlib.sha256(json.dumps(sorted(parts)).encode()).hexdigest(), "level": "core",
            "built_with": BUILT_WITH, "commands": sorted(entries, key=lambda e: e["name"].casefold())}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="build a PowerShell index from fetched reference pages")
    ap.add_argument("--source", required=True, help="the folder that holds one folder per module")
    ap.add_argument("--version", required=True)
    ap.add_argument("--product", default="PowerShell")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    index = build(args.source, args.version, product=args.product)
    target = Path(args.out, reference.slug(index["product"]), f"{reference.slug(index['version'])}.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(index, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {len(index['commands'])} cmdlets")


if __name__ == "__main__":
    main()
