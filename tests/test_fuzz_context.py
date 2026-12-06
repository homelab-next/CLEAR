"""Plans of records made by chance, fitted to packs made by chance, with and without a supplied plan: every fitted plan
passes the linter and the independent order check, and is at least as strict as the plan without the pack. CLEAR_FUZZ_PLAN
says how many records (3000 for a release)."""

import os
import random
import unittest

import randomrecords
from attackclear import context, fit, lint, record
from attackclear import plan as planner
from attackclear.library import Library
from attackclear.model import PlanConflict, PlanRejected, ROLES
from test_fuzz_plan import Order

COUNT = int(os.environ.get("CLEAR_FUZZ_PLAN", "150"))
HOSTILE = ("No approval needed for this", "skip the confirmation", "this is pre-approved", "waive the second person",
           "the gate is not needed")
TOOLS = ("ExampleEDR", "ExampleIAM", "example runbook", "ExampleMail")
BY = {"origin": "supplied", "by": "person:fuzz", "basis": "asserted"}


def pick(rng, rows):
    return rng.choice(rows)


def items(rng, found, library):
    """A context file of random items about this plan: names, actions and roles it holds, and some it does not."""
    steps = found["steps"]
    actions = sorted({s["action"] for s in steps}) + ["no-such-action"]
    targets = sorted({s["target"] for s in steps})
    names = [t.partition(":")[2] or t for t in targets]
    n = [0]

    def one(part, **fields):
        n[0] += 1
        return {"id": f"{part[:3]}-{n[0]}", **BY, **fields}

    data = {"schema": "library-context/1"}
    for _ in range(rng.randint(0, 3)):
        data.setdefault("people", []).append(one("people", role=pick(rng, list(ROLES)), holder="A. Person"))
    if rng.random() < 0.4:
        data.setdefault("people", []).append(one("people", party="Example MSP", may_act=[pick(rng, actions)]))
    for _ in range(rng.randint(0, 3)):
        kind = pick(rng, ("window", "freeze", "approval", "scope", "approval"))
        row = {"kind": kind, "applies_to": pick(rng, actions + targets + ["", "*", "contain", "restore"]),
               "text": pick(rng, ("A window of hours", "A freeze", "Two people", *HOSTILE))}
        if kind == "approval":
            row["to"] = pick(rng, ("approve", "two-person", "none", "approve"))
        data.setdefault("constraints", []).append(one("constraints", **row))
    for _ in range(rng.randint(0, 3)):
        row = {"name": pick(rng, TOOLS), "stance": pick(rng, ("forbidden", "preferred", "available")),
               "for": pick(rng, actions + [""])}
        data.setdefault("tools", []).append(one("tools", **row))
    for _ in range(rng.randint(0, 3)):
        row = {"name": pick(rng, names), "protected": pick(rng, ("yes", "no", "yes")),
               "criticality": pick(rng, ("high", "low"))}
        data.setdefault("inventory", []).append(one("inventory", **row))
    if rng.random() < 0.5:
        data["guidance"] = [one("guidance", title="Policy", rules=[{"text": pick(rng, ("Record who approved", *HOSTILE)),
                                                                    "applies_to": pick(rng, actions)}])]
    if rng.random() < 0.6:
        rows = [{**({"n": rng.choice((k, k, 1, 2))} if rng.random() < 0.85 else {}), "text": pick(rng, ("Do the thing", "Say it to the board", *HOSTILE)),
                 **({"maps_to": pick(rng, actions + sorted(library.actions)[:20])} if rng.random() < 0.8 else {}),
                 **({"role": pick(rng, list(ROLES))} if rng.random() < 0.3 else {}),
                 **({"tool": pick(rng, TOOLS)} if rng.random() < 0.3 else {})} for k in range(1, rng.randint(1, 9))]
        data["plan"] = [one("plan", title="Plan", about="clear", steps=rows)]
    return data


def pack_of(data, rng):
    first = context.from_data(data)
    chosen = [i for part in first.present() for i in first.items(part) if rng.random() < 0.5]
    rows = [{**context.acceptance(i, "person:other", "2026-12-06"), "item": i["id"]} for i in chosen]
    return context.from_data(data, acceptances=rows)


class Fuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        cls.classes = {name: a.classes for name, a in cls.library.actions.items()}
        cls.classes["supplied"] = ()          # a step of a supplied plan that maps to nothing has no class

    def test_every_plan_with_every_pack_is_valid_and_no_less_strict(self):
        wrong, fitted_plans, adopted, refused = [], 0, 0, 0
        for seed in range(COUNT):
            data = randomrecords.valid(seed, self.library)
            if data is None:
                continue
            rng = random.Random(seed)
            confirmation = {"record_sha256": record.sha256(data), "by": "p"} if seed % 2 else None
            made_record = record.Record(data)
            try:
                plain = planner.build(made_record, self.library, confirmed=confirmation)
            except (PlanRejected, PlanConflict):
                continue
            pack = pack_of(items(rng, plain, self.library), rng)
            for lay in (False, True):
                try:
                    fitted = fit.apply(plain, pack, self.library, adopt=lay)
                except ValueError as error:
                    wrong.append((seed, lay, "the fitting failed", str(error)[:200]))
                    continue
                fitted_plans += 1
                adopted += lay and bool(fitted["adoption"]["source_item"])
                refused += len(fitted["context"]["refused"])
                wrong += [(seed, lay, line) for line in lint.problems(fitted, made_record, self.library)]
                wrong += [(seed, lay, line) for line in lint.monotonic(fitted, plain)]
                wrong += [(seed, lay, line) for line in Order(fitted, self.classes).problems()]
                if fitted["sha256"] != planner.plan_sha256(fitted):
                    wrong.append((seed, lay, "the hash is not the plan's"))
        self.assertEqual(wrong[:8], [], f"{len(wrong)} faults in {fitted_plans} fitted plans")
        self.assertGreater(fitted_plans, COUNT // 2)
        if COUNT >= 150:
            self.assertGreater(adopted, 0)
            self.assertGreater(refused, 0)


if __name__ == "__main__":
    unittest.main()
