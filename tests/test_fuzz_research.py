"""Random records with every key that can be, researched and approved: the plan keeps its steps, and what is ordered
is ordered, judged here from the plan's edges alone and not by the engine or the linter."""

import os
import random
import tempfile
import unittest
from pathlib import Path

import randomrecords
from attackclear import answer, approval, lint, plan, procedure, record, tomlout
from attackclear.library import Library
from attackclear.model import EFFECTS, PlanConflict, PlanRejected, REVERSIBLE

COUNT = int(os.environ.get("CLEAR_FUZZ", "150"))
FREE = {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
        "locate", "lockout-check"}
GATES = ("none", "approve", "two-person")
LABELS = (("changes", "yes"), ("changes", "partly"), ("destructive", "no"))
PAGE = """Advisory of the example response team: acting on {name}
Applies to {name} {version} only.
You need administrator access.
To act, run:
    {source}
Keep a copy first. Restore it from the copy to undo it.
To check, run {check} and see that nothing is listed.
"""


def gate_of(effect, reversible):
    return "none" if effect == "read-only" else "two-person" if effect == "destructive" or reversible != "yes" else "approve"


def researched(folder, asked, rng):
    """Write a researcher's folder for this request, as a stranger would: a capture, an answer, and its provenance."""
    of = asked["of"] or asked["product"]
    if not of or not of.get("name") or not of.get("version"):
        return None
    holder = asked["placeholders"][:1]
    arg = " --target <name>" if holder else ""
    flag = f" --target {{{holder[0]}}}" if holder else ""
    page = PAGE.format(name=of["name"], version=of["version"], source=f"extask act{arg} --yes",
                       check=f"extask act --check{arg}")
    out = Path(folder) / asked["id"]
    out.mkdir(parents=True)
    (Path(folder) / "page.txt").write_text(page)
    answer.capture(out, Path(folder) / "page.txt", "https://cert.example.org/advisories/act",
                   "2026-03-04T08:00:00Z", "researcher-one", "Example response team", "Acting")
    effect, reversible = rng.choice(LABELS)
    steps = [{"n": 1, "do": "Look first.", "command": f"extask act --check{flag}", "shell": "posix",
              "effect": "read-only", "reversible": "yes", "breaks": "Nothing.", "visible": False, "at": ["S1:L7"]},
             {"n": 2, "do": "Act.", "command": f"extask act{flag} --yes", "shell": "posix", "effect": effect,
              "reversible": reversible, "breaks": "Whoever relies on it.", "visible": True, "at": ["S1:L4-5"]}]
    found = {"schema": answer.SCHEMA, "request": asked["id"], "request_sha256": asked["sha256"],
             "researcher": "researcher-one", "result": "found",
             "applies": {"product": of["name"], "versions": [of["version"]], "at": ["S1:L2"]},
             "prerequisite": [{"text": "Administrator access.", "at": ["S1:L3"]}], "step": steps,
             "verification": [{"text": "Nothing is listed.", "command": f"extask act --check{flag}", "shell": "posix",
                               "at": ["S1:L7"]}],
             "breaks": [{"text": "Whoever relies on it.", "at": ["S1:L6"]}],
             "gap": [{"item": "blind", "searched": "Nothing says."}, {"item": "conflicts", "searched": "Nothing says."}]}
    if reversible == "no":
        found["gap"].append({"item": "rollback", "searched": "Nothing says."})
    else:
        found["rollback"] = [{"of": 2, "text": "Restore it from the copy.", "at": ["S1:L6"]}]
    (out / "answer.toml").write_text(tomlout.dumps(found))
    return out, of["version"]


class Fuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def test_approved_procedures_in_random_plans(self):
        wrong, planned, approved = [], 0, 0
        with tempfile.TemporaryDirectory() as tmp:
            for seed in range(COUNT):
                data = randomrecords.valid(seed, self.library)
                if data is None:
                    continue
                made = record.Record(data)
                confirmation = {"record_sha256": record.sha256(data), "by": "p"} if seed % 2 else None
                folder = Path(tmp) / str(seed)
                (folder / "research").mkdir(parents=True)
                asked = {}
                try:
                    before = plan.build(made, self.library, confirmed=confirmation, requests=asked,
                                        store=procedure.Store(incident=folder))
                except (PlanRejected, PlanConflict) as error:
                    wrong.append((seed, "before", str(error).splitlines()[:2]))
                    continue
                rng = random.Random(seed)
                for key, request in sorted(asked.items()):
                    action = self.library.actions[key.partition("/")[0]]
                    got = researched(folder / "research", request, rng)
                    if got is None:
                        continue
                    out, version = got
                    research = answer.Research(out)
                    checked = approval.checks_of(research, request, self.library, made, None)
                    if checked["problems"]:
                        # a name of the incident that a page of the example happens to hold (a domain called
                        # EXAMPLE): the answer is refused, and the step waits
                        if not all("of the incident" in p for p in checked["problems"]):
                            wrong.append((seed, key, checked["problems"][:2]))
                        continue
                    wanted = approval.needed(research, action, checked)
                    for by, role in (("j.doe", action.approver), ("a.chief", "incident-lead")):
                        if role == "incident-lead" and not wanted["two"] and action.approver != role:
                            continue
                        approval.approve(out.parent, research, by, role, "2026-03-05", version, [],
                                         wanted["acknowledge"], [], (), action, checked,
                                         sha256=answer.sha256(research))
                try:
                    after = plan.build(made, self.library, confirmed=confirmation,
                                       store=procedure.Store(incident=folder), bundle=None)
                except (PlanRejected, PlanConflict) as error:
                    wrong.append((seed, "after", str(error).splitlines()[:3]))
                    continue
                planned += 1
                approved += sum(1 for s in after["steps"] if s["procedure"] and "runbook" not in s["procedure"])
                wrong += [(seed, line) for line in lint.problems(after, made, self.library,
                                                                 where={"incident": folder})]
                wrong += [(seed, line) for line in self.ordered(before, after)]
        self.assertEqual(wrong[:8], [], f"{len(wrong)} of {planned}")
        if COUNT >= 100:
            self.assertGreater(approved, COUNT // 100 - 1)

    def ordered(self, before, after):
        """Judged from the two plans' steps, edges and waves alone."""
        out = []
        if sorted(s["id"] for s in before["steps"]) != sorted(s["id"] for s in after["steps"]):
            out.append("an approval changed which steps there are")
        waves = {**{s["id"]: s["wave"] for s in after["steps"]}, **{d["id"]: d["wave"] for d in after["decisions"]},
                 **{f"group:{g['id']}": g["wave"] for g in after["groups"]},
                 **{f"group:{g['id']}:done": g["done_wave"] for g in after["groups"]}}
        up = {}
        for edge in after["edges"]:
            if edge["from"] not in waves or edge["to"] not in waves or waves[edge["from"]] >= waves[edge["to"]]:
                out.append(f"{edge['from']} is not before {edge['to']}")
            up.setdefault(edge["to"], set()).add(edge["from"])
        memo = {}

        def above(node):
            if node not in memo:
                seen, waiting = set(), [node]
                while waiting:
                    for other in up.get(waiting.pop(), ()):
                        if other not in seen:
                            seen.add(other)
                            waiting.append(other)
                memo[node] = seen
            return memo[node]

        old = {s["id"]: s for s in before["steps"]}
        for step in after["steps"]:
            classes = set(self.library.actions[step["action"]].classes)
            ancestors = {n for n in above(step["id"]) if n.startswith(("research-procedure@", "approve-procedure@"))}
            if classes & FREE and ancestors:
                out.append(f"{step['id']} waits for research")
            effect, reversible = step["effect"], step["reversible"]
            if EFFECTS.index(effect) < EFFECTS.index(old[step["id"]]["effect"]) \
                    or REVERSIBLE.index(reversible) < REVERSIBLE.index(old[step["id"]]["reversible"]):
                out.append(f"{step['id']}: a label went down")
            if GATES.index(step["gate"]) < GATES.index(gate_of(effect, reversible)) \
                    or GATES.index(step["gate"]) < GATES.index(old[step["id"]]["gate"]):
                out.append(f"{step['id']}: the gate is below its labels")
            taken = step["procedure"]
            if taken and "runbook" not in taken:
                pair = [n for n in above(step["id"]) if n == f"approve-procedure@procedure:{taken['key']}"]
                done = {s["id"]: s["done"] for s in after["steps"]}
                if not pair or not all(done[n] and done[n]["procedure_sha256"] == taken["sha256"] for n in pair):
                    out.append(f"{step['id']} carries a procedure and its approval is not done as it")
            elif classes & {"remove", "rebuild", "credential-reset", "second-reset", "restore"} \
                    and step["effect"] != "read-only" and not taken:
                if not any(n.startswith("approve-procedure@") for n in ancestors) and not step["procedure"]:
                    out.append(f"{step['id']} waits for no approval")
                if any(s["done"] for s in after["steps"] if s["id"] in ancestors and s["id"].startswith("approve-")
                       and s["target"] == "procedure:" + step["id"]):
                    out.append(f"{step['id']}: an approval is done and the step carries nothing")
        return out


if __name__ == "__main__":
    unittest.main()
