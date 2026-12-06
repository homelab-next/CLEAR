#!/usr/bin/env python3
"""Manual-page source -> a clear-reference/1 index (design 8.2). Offline; best-effort.

The pages are read from a folder the person supplies, one folder per package: `<pages>/<package>/<page>.<section>`
(plain or .gz), taken from a release's packages or from an installed system. Nothing is fetched and nothing logs in
anywhere. Options are the tag lines of the conventional option paragraphs (`.TP`, `.TQ`, `.IP`); a page that cannot
be read that way is listed under `unparsed` and its command has options_known = false, for which the check says
"not-checkable", never "unknown-option". Only names and flags are kept; the prose is never copied.
"""

import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from attackclear import reference  # noqa: E402

BUILT_WITH = "refcache/1"
MAX_PAGE = 2_000_000
PAGE = re.compile(r"(?P<name>[A-Za-z0-9][\w.+-]{0,60}?)\.(?P<section>\d[a-z]*)(?:\.gz)?")
_FONT = re.compile(r"\\f(?:\([A-Z]{2}|\[[A-Za-z0-9]*\]|[A-Za-z0-9])")
_OPTION = re.compile(r"(-{1,2}[A-Za-z0-9?][\w-]*)(.*)")


def plain(text):
    """A roff line as text: fonts, escapes and quotes taken out."""
    text = _FONT.sub("", text).replace("\\-", "-").replace("\\&", "").replace("\\e", "\\").replace("\\ ", " ")
    text = text.replace("\\(aq", "'").replace("\\(dq", '"').replace("\\(em", "-").replace("\\(en", "-")
    return re.sub(r"\\[()*\[][^ ]{0,3}", "", text).replace('"', "").strip()


def _read(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as handle:
        data = handle.read(MAX_PAGE + 1)
    return data[:MAX_PAGE].decode("utf-8", "replace")


def _tags(text):
    """[(names, takes_value)] of the option tag lines of one page's text."""
    lines = text.split("\n")
    found, i = [], 0
    while i < len(lines):
        line = lines[i]
        tag = None
        if line.startswith((".TP", ".TQ")):
            j = i + 1
            while j < len(lines) and lines[j].startswith((".PD", ".sp", ".br")):
                j += 1
            tag = lines[j] if j < len(lines) and not lines[j].startswith(".") else None
        elif line.startswith(".IP "):
            tag = line[4:].split('" ', 1)[0]
        if tag is not None:
            text_tag = plain(tag)
            names, takes = [], False
            for piece in re.split(r"\s*,\s*|\s+\|\s+|\s+or\s+", text_tag):
                match = _OPTION.fullmatch(piece.strip())
                if match:
                    names.append(match.group(1))
                    rest = match.group(2)
                    takes = takes or bool(re.match(r"[= ]\s*\S", rest) and not rest.lstrip(" ").startswith("["))
            if names and text_tag.startswith("-"):
                found.append((names, takes))
        i += 1
    return found


def parse_page(text, stem):
    """(entry, ok) of one page's text."""
    aliases = []
    lines = text.split("\n")
    for number, line in enumerate(lines):
        if re.match(r"\.SH\s+\"?NAME\"?\s*$", line):
            later = next((x for x in lines[number + 1:number + 6] if x.strip() and not x.startswith(".")), "")
            head = re.split(r"\s+\\?-\s+|\s+-\s+", plain(later), maxsplit=1)[0]
            aliases = [a for a in re.split(r"[\s,]+", head) if re.fullmatch(r"[A-Za-z0-9][\w.+-]{0,60}", a)
                       and a != stem]
            break
    options = {}
    for names, takes in _tags(text):
        options.setdefault(names[0], {"name": names[0], "aliases": sorted(set(names[1:])), "takes_value": takes})
    entry = {"name": stem, "shell": "posix", "aliases": sorted(set(aliases)), "effect": "unknown",
             "effect_by": "unknown", "options": [options[k] for k in sorted(options)], "sub": []}
    if not options or not any(l.startswith(".TH") for l in lines):
        entry["options_known"] = False
        entry["options"] = []
    return entry, "options_known" not in entry


def build(pages_dir, product, version, packages):
    """The index of the pages of the listed packages under pages_dir/<package>/. `unparsed` lists the commands whose
    page could not be read; `missing` the listed packages with no folder."""
    root = Path(pages_dir)
    commands, unparsed, parts, missing = {}, [], [], []
    for package in sorted(set(packages)):
        folder = root / package
        if not folder.is_dir() or folder.is_symlink():
            missing.append(package)
            continue
        for path in sorted(folder.iterdir()):
            found = PAGE.fullmatch(path.name)
            if not found or path.is_symlink() or not path.is_file():
                continue
            stem = found["name"]
            try:
                text = _read(path)
            except (OSError, EOFError, gzip.BadGzipFile):
                text = ""
            entry, ok = parse_page(text, stem)
            entry["source_at"] = f"{package}/{path.name}"
            parts.append([entry["source_at"], hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()])
            if not ok:
                unparsed.append(stem)
            commands.setdefault(stem, entry)
    return {"schema": reference.SCHEMA, "platform": reference.slug(product), "product": product,
            "version": str(version), "source": {"packages": sorted(set(packages))},
            "source_sha256": hashlib.sha256(json.dumps(sorted(parts)).encode()).hexdigest(), "level": "core",
            "built_with": BUILT_WITH, "unparsed": sorted(set(unparsed)), "missing": missing,
            "commands": [commands[k] for k in sorted(commands)]}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="build an index from manual pages in a folder")
    ap.add_argument("--pages", required=True)
    ap.add_argument("--product", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--package", action="append", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    index = build(args.pages, args.product, args.version, args.package)
    target = Path(args.out, reference.slug(index["product"]), f"{reference.slug(index['version'])}.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(index, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {len(index['commands'])} commands, {len(index['unparsed'])} unparsed")


if __name__ == "__main__":
    main()
