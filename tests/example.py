"""The design's worked example, as a source bundle. All of it is invented."""

import tomllib
from pathlib import Path

from attackclear import sources

FOLDER = Path(__file__).parent / "fixtures" / "example"
# in the order that gives them S1 to S4
NAMES = ("helpdesk-note.txt", "alert.json", "fs02-security.log", "hunt-T1003.001.toml")
KINDS = {"fs02-security.log": "log", "hunt-T1003.001.toml": "hunt-outcome"}


def paths():
    return [FOLDER / name for name in NAMES]


def bundle(out):
    sources.intake(paths(), Path(out), KINDS)
    return sources.Bundle(Path(out))


# the actions the example's record names as done; no action file is needed to check a record
ACTIONS = ("isolate-host", "reset-credential")


def record():
    return tomllib.loads((FOLDER / "record.toml").read_text(encoding="utf-8"))


def entry(record_, table, eid):
    return next(row for row in record_[table] if row["id"] == eid)
