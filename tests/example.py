"""The design's worked example, as a source bundle. All of it is invented."""

from pathlib import Path

from attackclear import sources

FOLDER = Path(__file__).parent / "fixtures" / "example"
# in the order that gives them S1 to S4
NAMES = ("helpdesk-note.txt", "alert.json", "fs02-security.log", "hunt-T1003.001.toml")
KINDS = {"fs02-security.log": "log"}


def paths():
    return [FOLDER / name for name in NAMES]


def bundle(out):
    sources.intake(paths(), Path(out), KINDS)
    return sources.Bundle(Path(out))
