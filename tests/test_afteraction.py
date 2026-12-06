"""The after-action skeleton: structure and timings of what the plan and the ledger say, and nothing invented."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import afteraction, ledger, plan, record
from attackclear.library import Library
from attackclear.model import PlanRejected

REPO = Path(__file__).resolve().parent.parent
DECLARED = {"by": "person:j.doe", "at": "2026-03-03T10:00:00Z", "category": "data-breach"}
BINDING = '[[obligation]]\npoint = "legal"\nregime = "Invented clause"\nhours = 1\n'


def lines(found, rows):
    head = {"schema": ledger.SCHEMA, "plan_sha256": found["sha256"]}
    return "\n".join(json.dumps(r) for r in [head, *rows]) + "\n"


class After(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.library = Library()
        data = example.record()
        data["declared"] = dict(DECLARED)
        cls.data = data
        cls.plan = plan.build(record.Record(data), cls.library)
        cls.read_only = [s["id"] for s in cls.plan["steps"] if s["effect"] == "read-only"]
        cls.changing = [s["id"] for s in cls.plan["steps"] if s["effect"] != "read-only"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def rows(self, rows, found=None):
        found = found or self.plan
        path = Path(self.tmp.name) / "ledger.jsonl"
        path.write_text(lines(found, rows), encoding="utf-8")
        state, problems = ledger.load(path, found)
        self.assertEqual(problems, [])
        return state

    def test_an_empty_ledger_gives_a_skeleton_with_nothing_started_and_no_timings(self):
        state = self.rows([])
        report = afteraction.build(self.plan, state)
        self.assertEqual(report["schema"], "clear-afteraction/1")
        self.assertEqual(report["plan_sha256"], self.plan["sha256"])
        self.assertEqual(report["timeline"], [])
        self.assertTrue(all(s["state"] == "not started" for s in report["steps"]))
        self.assertIsNone(report["timings"]["first_ledger_at"])
        self.assertIsNone(report["timings"]["declared_to_first_ledger_seconds"])
        self.assertEqual(report["refused"], [])
        self.assertIn("lessons", report["to_complete"])

    def test_the_timeline_and_the_timings_are_the_ledgers(self):
        first, second = self.read_only[:2]
        state = self.rows([
            {"node": first, "state": "done", "by": "a.responder", "at": "2026-03-03T10:30:00Z"},
            {"node": second, "state": "done", "by": "a.responder", "at": "2026-03-03T11:00:00Z"}])
        report = afteraction.build(self.plan, state)
        self.assertEqual([r["node"] for r in report["timeline"]], [first, second])
        self.assertEqual(report["timings"]["first_ledger_at"], "2026-03-03T10:30:00Z")
        self.assertEqual(report["timings"]["last_ledger_at"], "2026-03-03T11:00:00Z")
        self.assertEqual(report["timings"]["declared_to_first_ledger_seconds"], 1800)
        done = {s["id"]: s for s in report["steps"]}[first]
        self.assertEqual((done["state"], done["by"], done["at"]), ("done", "a.responder", "2026-03-03T10:30:00Z"))

    def test_a_failed_step_and_a_refused_decision_are_listed(self):
        decision = self.plan["decisions"][0]["id"]
        step = self.read_only[0]
        state = self.rows([
            {"node": step, "state": "failed", "by": "a.responder", "at": "2026-03-03T10:30:00Z"},
            {"node": decision, "state": "answered", "answer": "do not proceed", "by": "a.lead",
             "at": "2026-03-03T10:40:00Z"}])
        report = afteraction.build(self.plan, state)
        self.assertEqual({r["node"] for r in report["refused"]}, {step, decision})
        self.assertTrue(report["stop_conditions_hit"])

    def test_a_comms_point_answered_after_its_deadline_is_late(self):
        library = self.library
        found = plan.build(record.Record(self.data), library)
        point = next(p for p in found["comms"] if p["id"] == "comms:legal-hold")
        # a deadline no table gave is none: late is not known
        state = self.rows([{"node": point["id"], "state": "answered", "answer": "hold", "by": "a.legal",
                            "at": "2026-03-03T10:50:00Z"}], found)
        shown = {d["id"]: d for d in afteraction.build(found, state)["decisions"]}[point["id"]]
        self.assertEqual((shown["answer"], shown["due"], shown["late"]), ("hold", None, None))
        found = copy.deepcopy(found)
        for p in found["comms"]:
            if p["id"] == point["id"]:
                p["due"] = "2026-03-03T10:30:00Z"
        found["sha256"] = plan.plan_sha256(found)
        state = self.rows([{"node": point["id"], "state": "answered", "answer": "hold", "by": "a.legal",
                            "at": "2026-03-03T10:50:00Z"}], found)
        shown = {d["id"]: d for d in afteraction.build(found, state)["decisions"]}[point["id"]]
        self.assertIs(shown["late"], True)

    def test_nothing_is_invented(self):
        state = self.rows([{"node": self.read_only[0], "state": "done", "by": "a", "at": "2026-03-03T10:30:00Z"}])
        report = afteraction.build(self.plan, state)
        text = json.dumps(report)

        def times(found):
            return {w for w in found.replace('"', " ").split() if w.startswith("2026-")}

        # a time is the ledger's or one the plan itself holds
        self.assertLessEqual(times(text), times(json.dumps(self.plan)) | {"2026-03-03T10:30:00Z"})
        for name in ("lessons", "what_the_plan_lacked"):
            self.assertNotIn(name, report.get("content", {}))

    def test_it_is_pure_and_the_same_bytes_every_time(self):
        state = self.rows([{"node": self.read_only[0], "state": "done", "by": "a", "at": "2026-03-03T10:30:00Z"}])
        one, two = afteraction.dumps(afteraction.build(self.plan, state)), afteraction.dumps(
            afteraction.build(copy.deepcopy(self.plan), copy.deepcopy(state)))
        self.assertEqual(one, two)
        body = json.loads(one)
        self.assertEqual(body["sha256"], afteraction.sha256(body))

    def test_a_ledger_of_another_plan_is_refused(self):
        other = copy.deepcopy(self.plan)
        other["sha256"] = "0" * 64
        state = self.rows([])
        with self.assertRaises(PlanRejected):
            afteraction.build(other, state)

    def test_the_containment_interval_only_when_every_member_is_recorded(self):
        group = next(g for g in self.plan["groups"] if g["id"] == "containment")
        members = group["members"]
        rows = [{"node": m, "state": "verified", "by": "a", "at": f"2026-03-03T10:{10 + n}:00Z"}
                for n, m in enumerate(members)]
        part = afteraction.build(self.plan, self.rows(rows[:-1]))["timings"]
        self.assertIsNone(part["containment_group_done_at"])
        whole = afteraction.build(self.plan, self.rows(rows))["timings"]
        self.assertEqual(whole["containment_group_done_at"], rows[-1]["at"])
        self.assertEqual(whole["declared_to_containment_group_done_seconds"], (10 + len(members) - 1) * 60)

    def test_the_command(self):
        path, out = Path(self.tmp.name) / "plan.json", Path(self.tmp.name) / "ledger2.jsonl"
        path.write_text(plan.dumps(self.plan), encoding="utf-8")
        out.write_text(lines(self.plan, []), encoding="utf-8")
        done = subprocess.run([sys.executable, "-B", "-m", "attackclear", "afteraction", "--plan", str(path),
                               "--ledger", str(out), "--json"], cwd=REPO, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)["schema"], "clear-afteraction/1")
        self.assertNotIn(self.tmp.name, done.stdout)


if __name__ == "__main__":
    unittest.main()
