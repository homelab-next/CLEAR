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
    if bindings and "danger" not in (rules or {}):
        # a binding is given only when the danger table screens it
        rules = {**(rules or {}), "danger": (DATA / "rules" / "danger.toml").read_text(encoding="utf-8")}
    folders = (("actions", actions), ("responses", responses), ("rules", rules), ("records", records),
               ("bindings", bindings))
    for folder, files in folders:
        (data / folder).mkdir()
        for name, text in (files or {}).items():
            path = data / folder / f"{name}.toml"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    return data


ACTION = """author = "writer-model"
title = "Isolate a host"
phase = "contain"
domain = "endpoint"
target = "device"
classes = ["contain", "temporary"]
effect = "changes"
reversible = "yes"
rollback = "Reconnect the host."
approver = "system-owner"
needs = ["A path to the host that is not its own network."]
do = "Cut the host off from the network."
breaks = "Whoever works on the host."
verify = "No connection from the host appears."
visible = true
visible_how = "The attacker's connection drops."
platforms = ["Windows", "Linux"]
"""
REMOVE = """author = "writer-model"
title = "Remove a scheduled task"
phase = "eradicate"
domain = "endpoint"
target = "persistence"
classes = ["remove"]
effect = "changes"
reversible = "partly"
rollback = "Register the saved definition again."
approver = "system-owner"
do = "Delete the task and the program it starts."
breaks = "Whatever depended on the task."
verify = "No task of that name is listed."
visible = true
platforms = ["Windows"]
"""
ACTIONS = {"isolate-host": ACTION, "remove-scheduled-task": REMOVE}

# T1053.005 is a Windows technique with the mitigations M1018, M1026, M1028 and M1047
RESPONSE = """author = "writer-model"
residue = "A scheduled task, its definition and the program it starts."
blind = "A task made and removed before the record begins."
locate = ["T1059.001"]

[[uses]]
action = "isolate-host"
target = "device"
platform = "Windows"
why = "The task would run again."
basis = "mitigation:M1018"
when = ["standing:observed"]

[[uses]]
action = "remove-scheduled-task"
target = "persistence:scheduled-task"
platform = "Windows"
why = "It starts the program again."
basis = "writer"

[[implies]]
finding = "compromised"
about = "device"
given = "standing:observed"
why = "The program ran there."

[[harden]]
mitigation = "M1026"
weakness = "Any account could make a task."

[[assess]]
claim = "No task of that name is on the host."
"""

TRIAGE = """author = "writer-model"
residue = "Dumped credential material."
blind = "Material already copied away."

[[triage]]
if = "Process memory was read."
then = "T1003.001"
"""

EXTERNAL = """author = "writer-model"
external = "Seen from outside only. Nothing here is removed."
"""
