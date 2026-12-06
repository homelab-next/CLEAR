#!/usr/bin/env python3
"""Download the pinned public documentation that the command reference is built from (design 8.2).

This is the one file of the repository that reaches a network, and only when a person runs it: CLEAR itself
contacts nothing, and the package never imports anything from tools/. What is fetched is somebody else's data and is
treated as hostile: every archive is checked against its pinned SHA-256 before a byte is written, only regular files
under the listed folders are kept, no name may leave the destination, sizes are bounded, and nothing is executed.

    fetch.py --pins pins.toml --out DIR [--only NAME] [--record]

--record accepts a source that has no hash yet and prints the hash it found, for the owner to read and pin. It writes
nothing: an archive nobody has verified is never put in the output folder. Pin the hash, then run again without it.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HOSTS = ("codeload.github.com", "raw.githubusercontent.com")
MAX_ARCHIVE = 700_000_000
MAX_FILE = 20_000_000
MAX_FILES = 60_000
MAX_TOTAL = 2_000_000_000
MAX_LICENCE = 200_000
KEYS = {"name", "repo", "commit", "licence", "licence_file", "url", "sha256", "keep", "max_file", "max_bytes",
        "files", "file_sha256", "note"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")


def fail(message):
    sys.exit(f"fetch: {message}")


def read_pins(path):
    """The sources of a pins file, checked; a fault stops the run."""
    try:
        data = tomllib.loads(Path(path).read_bytes().decode("utf-8"))
    except (OSError, ValueError) as error:
        fail(f"cannot read the pins: {str(error)[:200]}")
    rows = data.get("source")
    if not isinstance(rows, list) or not rows or set(data) - {"source", "note"}:
        fail("the pins file is a list of [[source]]")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) - KEYS or not NAME.fullmatch(str(row.get("name", ""))):
            fail(f"a source has an unknown key or a bad name: {str(row)[:100]}")
        if row["name"] in seen:
            fail(f"{row['name']} is pinned twice")
        seen.add(row["name"])
        if not re.fullmatch(r"[0-9a-f]{40}", str(row.get("commit", ""))):
            fail(f"{row['name']}: the commit is a full 40-character hash")
        if not row.get("repo") or not row.get("licence"):
            fail(f"{row['name']}: repo and licence are needed")
        if "files" in row:
            if not isinstance(row["files"], list) or len(row.get("file_sha256", [])) != len(row["files"]):
                fail(f"{row['name']}: files and file_sha256 go in pairs")
        elif not isinstance(row.get("keep"), list) or not row["keep"]:
            fail(f"{row['name']}: keep names the folders to keep")
    return rows


def check_url(url, allow_local=False):
    """https, on the list of hosts; a local file only when the caller says so (the tests)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "file" and allow_local:
        return
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        fail(f"{url[:100]} is not an https address on the list of hosts")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, limit, allow_local=False):
    """(a temporary file positioned at its start, its sha256); the file is anonymous and outside the output folder."""
    check_url(url, allow_local)
    opener = urllib.request.build_opener(_Redirects)
    request = urllib.request.Request(url, headers={"User-Agent": "clear-refcache"})
    tmp, digest, size = tempfile.TemporaryFile(), hashlib.sha256(), 0
    try:
        with opener.open(request, timeout=60) as reply:
            while chunk := reply.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    fail(f"{url[:100]} is larger than {limit} bytes")
                digest.update(chunk)
                tmp.write(chunk)
    except (urllib.error.URLError, OSError) as error:
        tmp.close()
        fail(f"cannot fetch {url[:100]}: {str(error)[:120]}")
    tmp.seek(0)
    return tmp, digest.hexdigest()


def safe_name(name):
    """The path inside the destination that an archive's member may have, or None."""
    if not name or "\\" in name or "\x00" in name or name.startswith("/") or any(ord(c) < 32 for c in name):
        return None
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts) or ":" in parts[0]:
        return None
    return "/".join(parts)


def extract(tmp, dest, source):
    """Write the regular files of an archive that are wanted; returns {"kept": n, "skipped": n, "licence": text}."""
    keep = tuple(source["keep"])
    limit = int(source.get("max_file", MAX_FILE))
    kept = skipped = total = 0
    licence = None
    with tarfile.open(fileobj=tmp, mode="r:gz") as tar:
        for member in tar:
            parts = member.name.split("/", 1)
            name = safe_name(parts[1]) if len(parts) == 2 else None
            if not member.isreg() or name is None:
                skipped += member.isreg() or member.issym() or member.islnk()
                continue
            if name == source.get("licence_file") and member.size <= MAX_LICENCE:
                licence = tar.extractfile(member).read().decode("utf-8", "replace")
            if not name.startswith(keep) or member.size > limit:
                skipped += name.startswith(keep)
                continue
            total += member.size
            if kept >= MAX_FILES or total > MAX_TOTAL:
                fail(f"{source['name']}: more than the limits allow")
            target = Path(dest, name)
            if not target.resolve().is_relative_to(Path(dest).resolve()):
                skipped += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read(limit + 1)[:limit])
            kept += 1
    return {"kept": kept, "skipped": skipped, "licence": licence}


def licence_line(text):
    for line in (text or "").splitlines():
        line = line.strip().lstrip("#").strip("﻿ \t=-*")
        if line:
            return line[:120]
    return "not found in the archive"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pins", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--allow-local", action="store_true", help="for tests: accept file:// addresses")
    args = ap.parse_args(argv)
    sources = read_pins(args.pins)
    if args.only:
        sources = [s for s in sources if s["name"] == args.only]
        if not sources:
            fail(f"no source named {args.only}")
    # phase one: fetch and verify everything; nothing is written to the output folder until all of it matches
    got = []
    for source in sources:
        if "files" in source:
            held = []
            for path, pinned in zip(source["files"], source["file_sha256"]):
                if safe_name(path) is None:
                    fail(f"{source['name']}: {path[:60]} is not a plain path")
                url = f"https://raw.githubusercontent.com/{source['repo']}/{source['commit']}/{path}"
                tmp, digest = download(source.get("url", url) if len(source["files"]) == 1 and "url" in source
                                       else url, int(source.get("max_bytes", MAX_FILE)), args.allow_local)
                if pinned != digest and not (args.record and not pinned):
                    fail(f"{source['name']}/{path}: the hash is {digest}, the pin says {pinned or 'nothing'}")
                held.append((path, tmp, digest))
            got.append((source, held))
        else:
            url = source.get("url") or f"https://codeload.github.com/{source['repo']}/tar.gz/{source['commit']}"
            tmp, digest = download(url, int(source.get("max_bytes", MAX_ARCHIVE)), args.allow_local)
            if source.get("sha256", "") != digest and not (args.record and not source.get("sha256")):
                tmp.close()
                fail(f"{source['name']}: the archive hashes to {digest}, the pin says {source.get('sha256') or 'nothing'}")
            got.append((source, [(None, tmp, digest)]))
        if args.record:
            print(f"{source['name']} {[d for _, _, d in got[-1][1]]}")
    if args.record:
        empty = [s["name"] for s, _ in got if not (s.get("sha256") if "files" not in s else all(s["file_sha256"]))]
        for _, held in got:
            for _, tmp, _ in held:
                tmp.close()
        print("fetch: --record writes nothing. " + (f"The pins of {', '.join(empty)} are empty: copy each hash above into "
                                                   "pins.toml, read it, and run again without --record."
                                                   if empty else "Every pin is set; run again without --record."),
              file=sys.stderr)
        return 0
    out = Path(args.out)
    notes = ["# Licences of the fetched sources, as found", "",
             "Written by fetch.py. Each line is what the source's own licence file said at the pinned commit; the "
             "owner's reading of it is in docs/notes.md.", ""]
    for source, held in got:
        dest = out / "_sources" / source["name"]
        if dest.exists():
            if not (dest / "_pin.json").is_file():
                fail(f"{dest} exists and is not one this tool wrote")
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        if "files" in source:
            for path, tmp, _ in held:
                target = dest / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tmp.read())
                tmp.close()
            found = {"kept": len(held), "skipped": 0, "licence": None}
        else:
            found = extract(held[0][1], dest, source)
            held[0][1].close()
        pin = {"name": source["name"], "repo": source["repo"], "commit": source["commit"],
               "sha256": held[0][2] if "files" not in source else [d for _, _, d in held]}
        (dest / "_pin.json").write_text(json.dumps(pin, sort_keys=True, indent=1) + "\n")
        notes += [f"## {source['name']}", f"- repository: {source['repo']} at {source['commit']}",
                  f"- licence declared in the pins: {source['licence']}",
                  f"- first line of {source.get('licence_file', 'its licence file')}: " + (licence_line(found["licence"]) if "files" not in source else "not fetched (single files)"),
                  f"- files kept: {found['kept']}", ""]
    (out / "LICENCES.md").write_text("\n".join(notes), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
