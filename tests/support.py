"""A small data folder for tests: real skeletons copied, written files invented."""

import shutil
from pathlib import Path

import attackclear

DATA = Path(attackclear.__file__).parent / "data"

IDS = ["T1059", "T1059.001", "T1053.005", "T1003", "T1003.001", "T1021.001", "T1078", "T1486", "T1595"]


def make_data(tmp, actions=None, responses=None, rules=None, records=None, bindings=None, ids=IDS):
    """Each of actions .. bindings is {name: text}, written as <folder>/<name>.toml. A record's name may hold a
    folder: "actions/isolate-host"."""
    data = Path(tmp) / "data"
    (data / "attack").mkdir(parents=True)
    for name in [*ids, "_meta"]:
        shutil.copy(DATA / "attack" / f"{name}.json", data / "attack" / f"{name}.json")
    folders = (("actions", actions), ("responses", responses), ("rules", rules), ("records", records),
               ("bindings", bindings))
    for folder, files in folders:
        (data / folder).mkdir()
        for name, text in (files or {}).items():
            path = data / folder / f"{name}.toml"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    return data
