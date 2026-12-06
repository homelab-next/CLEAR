"""Invented records made by chance from a seed: every kind of entity and finding, answers, done actions,
contradictions, protected accounts. For holding the shipped content to "never refused, never incomplete"."""

import random

from attackclear import record
from attackclear.model import (DEVICE_FUNCTIONS, FINDING_STATES, PERSISTENCE_KINDS, PRODUCT_ROLES, QUESTIONS, STANDINGS,
                               USER_TYPES)

BY = {"basis": "asserted", "by": "a"}
USERS = ("m.ortiz", "adm.kline", "svc-backup", "root.lee", "k.ng")
# how a directory service's own account, or something that only looks like it, may be written
KRBTGT = ({"name": "krbtgt", "domain": "EXAMPLE"}, {"name": "krbtgt_20111", "domain": "EXAMPLE"},
          {"name": "krbtgt"}, {"name": ".\\krbtgt", "uid": "k1"})
TECHNIQUES = ("T1059.001", "T1003.001", "T1021.001", "T1053.005", "T1566.001", "T1041", "T1003.006", "T1558.001",
              "T1486", "T1078")


def _some(rng, most):
    return rng.choice([n for n in range(most + 1) for _ in range(most + 1 - n)])


def made(seed, techniques=TECHNIQUES, actions=()):
    """A record of this seed. actions: (id, target kind) pairs a [[done]] entry may name."""
    rng = random.Random(seed)
    data = {"schema": "clear-record/1", "id": f"INC-{seed:06d}", "author": "a"}
    devices = []
    for n in range(_some(rng, 3)):
        row = {"id": f"d{n}", **BY}
        row.update({"hostname": f"HOST-{n}"} if rng.random() < 0.85 else {"ip": [f"192.0.2.{n + 1}"]})
        if rng.random() < 0.6:
            row["function"] = rng.choice(DEVICE_FUNCTIONS)
        devices.append(row)
    users = []
    for n in range(_some(rng, 3)):
        row = {"id": f"u{n}", **BY, "name": USERS[n]}
        if rng.random() < 0.3:
            row["domain"] = rng.choice(("EXAMPLE", "LAB"))
        if rng.random() < 0.4:
            row["type"] = rng.choice(USER_TYPES)
        users.append(row)
    if rng.random() < 0.08:
        users.append({"id": "uk", **BY, **rng.choice(KRBTGT)})
    resources = [{"id": f"r{n}", "uid": f"res-{n}", **BY} for n in range(_some(rng, 2))]
    ids = lambda rows: [row["id"] for row in rows]      # noqa: E731
    processes = [{"id": f"pr{n}", "name": f"proc{n}.exe", "device": rng.choice(ids(devices)), **BY}
                 for n in range(_some(rng, 2) if devices else 0)]
    files = []
    for n in range(_some(rng, 2)):
        row = {"id": f"fi{n}", "path": f"C:\\Temp\\file{n}.bin", **BY}
        if devices + resources and rng.random() < 0.85:
            row["device"] = rng.choice(ids(devices + resources))
        files.append(row)
    endpoints = [{"id": f"e{n}", "domain": f"h{n}.example.net", **BY} for n in range(_some(rng, 2))]
    places = ids(devices + resources + users)
    persistence = [{"id": f"p{n}", "kind": rng.choice(PERSISTENCE_KINDS), "name": f"thing{n}",
                    "on": rng.choice(places), **BY} for n in range(_some(rng, 3) if places else 0)]
    datasets = [{"id": f"ds{n}", "name": f"set{n}", **({"held_on": rng.choice(places)} if places else {}), **BY}
                for n in range(_some(rng, 1))]
    tables = {"device": devices, "user": users, "resource": resources, "process": processes, "file": files,
              "endpoint": endpoints, "persistence": persistence, "dataset": datasets}
    data.update({name: rows for name, rows in tables.items() if rows})
    everything = [eid for rows in tables.values() for eid in ids(rows)]

    pairs = {"on": (ids(processes + files + persistence), ids(devices + resources)),
             "logged-on": (ids(users), ids(devices)), "connected": (ids(devices), ids(endpoints)),
             "executed": (ids(processes), ids(devices))}
    findings = []
    for n in range(_some(rng, 9) + 1 if everything else 0):
        possible = [k for k, (a, b) in pairs.items() if a and b]
        if possible and rng.random() < 0.35:
            kind = rng.choice(possible)
            about = [rng.choice(pairs[kind][0]), rng.choice(pairs[kind][1])]
        else:
            kind = rng.choice(FINDING_STATES)
            about = [rng.choice(everything)]
        row = {"id": f"f{n}", "kind": kind, "about": about,
               "standing": rng.choice((*STANDINGS, "confirmed", "probable")), **BY}
        if rng.random() < 0.6:
            row["time"] = f"2026-03-0{rng.randint(1, 9)}T10:00:00Z"
        findings.append(row)
    if findings:
        data["finding"] = findings

    rows = []
    for number in rng.sample(techniques, _some(rng, 3)):
        rows.append({"id": number, "standing": rng.choice(("observed", "observed", "suspected")),
                     "platform": "Windows", "on": rng.sample(everything, min(len(everything), _some(rng, 2))), **BY})
    if rows:
        data["technique"] = rows
    if len(findings) > 1 and rng.random() < 0.1:
        data["contradiction"] = [{"between": rng.sample(ids(findings), 2), "why": "Two accounts of it.", "by": "a"}]
    if rng.random() < 0.08 and users + devices:
        row = rng.choice(users + devices)
        name = row.get("name") or row.get("hostname")
        if name:
            data["protected"] = [{"kind": "user" if row in users else "device", "name": name,
                                  "why": "Responders depend on it.", "by": "a"}]

    answers = {}
    for question in QUESTIONS:
        value = rng.choice(("yes", "no", None, None))
        if value:
            answers.update({question: value, f"{question}_by": "a"})
    data["answers"] = answers
    if answers.get("active_harm") != "yes" and rng.random() < 0.1:
        data.update(strategy="scope-first", strategy_by="a", strategy_why="Wide and quiet.")

    _facts(random.Random(seed + 1_000_003), data, devices, ids(devices + users + persistence + files + resources))

    _marks(random.Random(seed + 2_000_003), data, everything + ids(findings))

    kinds = {eid: name for name, rows_ in tables.items() for eid in ids(rows_)}
    done = []
    for name, target in (rng.sample(list(actions), min(len(actions), 4)) if rng.random() < 0.15 else ()):
        fitting = ["incident"] if target == "incident" else [e for e, k in kinds.items() if k == target]
        if fitting:
            done.append({"action": name, "target": rng.choice(fitting), "by": "a"})
    if done:
        data["done"] = done
    return data


def _facts(rng, data, devices, about):
    """What research is built from, by a chance of its own so that the rest of a record stays what it was: operating
    systems, and products, some of them named after something of the incident."""
    for row in devices:
        if rng.random() < 0.6:
            row.update(os_type=rng.choice(("Windows", "Linux")), os_name=rng.choice(("ExampleOS", row.get("hostname")
                       or "ExampleOS Server")))
            if rng.random() < 0.7:
                row["os_version"] = rng.choice(("11.2", "12.4"))
    products = []
    for n in range(rng.choice((0, 0, 0, 1, 2))):
        row = {"id": f"o{n}", **BY, "name": rng.choice(("Examplemail", "ExampleDirectory", "Exampleworm")),
               "about": [rng.choice(about)] if about and rng.random() < 0.7 else ["incident"],
               "role": rng.choice(PRODUCT_ROLES)}
        if rng.random() < 0.5:
            row["version"] = "3.1"
        products.append(row)
    if products:
        data["product"] = products


def _marks(rng, data, named):
    """Contradictions marked as of a detail, as something else or not at all, by a chance of its own."""
    if named and rng.random() < 0.15:
        rows = data.setdefault("contradiction", [])
        rows.append({"between": rng.sample(named, min(len(named), rng.choice((1, 2)))), "why": "Another time.",
                     "by": "a"})
    for row in data.get("contradiction", []):
        kind = rng.choice(("detail", "detail", "identity", None))
        if kind:
            row["kind"] = kind


def valid(seed, library, **more):
    """The record of this seed, or None where chance made one the form checks refuse."""
    actions = sorted((name, a.target) for name, a in library.actions.items())
    data = made(seed, actions=actions, **more)
    return None if record.problems(data, library.skeletons, library.actions) else data
