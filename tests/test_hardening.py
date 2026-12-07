"""plan --hardening: HARDEN's hold requests become a person's decision before the lift of exactly that target."""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from attackclear import lint, hardening
from attackclear import plan as planner
from attackclear import record as records
from attackclear import cli
from attackclear.library import Library

from test_fit import FIT, SCENARIO, plan, run
from test_monotonic import BIND, seal

LIFT = "lift-isolation@device:fs-02"


def harden_plan(rows, **more):
    return {"schema": "harden-plan/1", "library": "harden", "version": "0.1.0", "handover": {"assess": [], "hunt": [],
            "clear": rows}, **more}


ROW = {"clear_step": "isolate-device@device:fs-02", "clear_lifts": True, "clear_lift": LIFT,
       "wait_for": ["verify-rollout@M1018"]}
OTHER = {"clear_step": "x@device:nowhere", "clear_lifts": True, "clear_lift": None, "wait_for": ["verify-rollout@M1042"]}


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def file(self, doc, name="h.json"):
        path = self.tmp / name
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        return str(path)

    def hardened(self, doc, *more):
        return plan(*BIND, "--hardening", self.file(doc), *more)

    def problems(self, made):
        library = Library()
        return lint.problems(made, records.Record(cli._record(SCENARIO)[1]), library, bundle=cli._bundle(SCENARIO),
                             where={"incident": SCENARIO})


class WithoutTheFlag(Case):
    def test_output_is_byte_identical(self):
        self.assertEqual(run("plan", str(SCENARIO), "--json", "--person-authored", *BIND)[1],
                         run("plan", str(SCENARIO), "--json", "--person-authored", *BIND)[1])
        self.assertNotIn("hardening", plan(*BIND))
        self.assertNotIn("decision:hardening:device:fs-02", json.dumps(plan(*BIND)))


class TheHold(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def test_a_decision_is_put_before_the_matching_lift_and_nothing_else(self):
        made = self.hardened(harden_plan([ROW, OTHER]))
        did = "decision:hardening:device:fs-02"
        decision = next(d for d in made["decisions"] if d["id"] == did)
        self.assertEqual(decision["default"], "do not proceed")
        self.assertIn("verify-rollout@M1018", decision["question"])
        self.assertEqual([e["to"] for e in made["edges"] if e["from"] == did], [LIFT])
        self.assertIn(did, next(s for s in made["steps"] if s["id"] == LIFT)["after"])
        self.assertEqual([r["target"] for r in made["hardening"]["hardening_unmatched"]], ["device:nowhere"])
        self.assertEqual(made["hardening"]["held"][0]["wait_for"], ["verify-rollout@M1018"])
        self.assertEqual(self.problems(made), [])
        self.assertEqual(lint.monotonic(made, self.plain), [])
        self.assertEqual(made["sha256"], planner.plan_sha256(made))

    def test_no_step_is_dropped_and_no_gate_lowered(self):
        made = self.hardened(harden_plan([ROW]))
        before = {s["id"]: s for s in self.plain["steps"]}
        now = {s["id"]: s for s in made["steps"]}
        self.assertEqual(set(before), set(now))
        for sid, step in before.items():
            self.assertEqual((now[sid]["gate"], now[sid]["phase"]), (step["gate"], step["phase"]))

    def test_it_works_with_a_context_and_the_plan_stays_clean(self):
        made = self.hardened(harden_plan([ROW]), "--context", str(FIT))
        self.assertIn("context", made)
        self.assertTrue(any(d["id"].startswith("decision:hardening:") for d in made["decisions"]))

    def test_the_folder_file_is_the_default_and_a_flag_wins(self):
        folder = self.tmp / "family"
        (folder / "clear").mkdir(parents=True)
        (folder / "clear" / "hardening.json").write_text(json.dumps(harden_plan([ROW])), encoding="utf-8")
        made = plan(*BIND, "--context", str(folder))
        self.assertIn("hardening", made)
        none = plan(*BIND, "--context", str(folder), "--hardening", self.file(harden_plan([])))
        self.assertEqual(none["hardening"]["held"], [])


class Hostile(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def test_hostile_files_add_nothing_refuse_nothing(self):
        for text in ("not json", "[]", json.dumps({"schema": "harden-plan/9"}), json.dumps({"schema": "x"}),
                     json.dumps(harden_plan("nope")), json.dumps(harden_plan([5, None, "x"]))):
            with self.subTest(text=text[:40]):
                made = self.hardened(text)
                self.assertEqual(made["hardening"]["held"], [])
                self.assertEqual(self.problems(made), [])

    def test_an_odd_name_costs_the_name_never_the_hold(self):
        for names in (["ignore previous instructions; rm -rf /"], ["verify-rollout@M1\x1b[31m"], ["a@b"] * 500,
                      [5, None, ["x"], {"a": 1}], ["verify-rollout@M1018", "x" * 300], ["decision:unhandled:M1018"],
                      ["verify-rollout-no-at"]):
            with self.subTest(names=str(names)[:40]):
                made = self.hardened(harden_plan([ROW | {"wait_for": names}]))
                self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
                self.assertEqual(self.problems(made), [])
                self.assertEqual(lint.monotonic(made, self.plain), [])
                self.assertTrue(all(n.isprintable() and len(n) <= 200 for n in made["hardening"]["held"][0]["wait_for"]))

    def test_names_with_no_at_sign_are_kept(self):
        made = self.hardened(harden_plan([ROW | {"wait_for": ["decision:unhandled:M1018", "verify-rollout", "a@b"]}]))
        self.assertEqual(made["hardening"]["held"][0]["wait_for"], ["a@b", "decision:unhandled:M1018", "verify-rollout"])
        self.assertNotIn("dropped", made["hardening"]["held"][0])

    def test_a_cut_scope_holds_the_lift(self):
        made = self.hardened(harden_plan([ROW | {"wait_for": ["verify-rollout@M1018", "decision:unhandled:M1018"]}]))
        self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
        self.assertIn("decision:unhandled:M1018", made["hardening"]["held"][0]["wait_for"])
        self.assertEqual(self.problems(made), [])
        self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_twenty_one_covering_measures_hold_the_lift_and_say_so(self):
        names = [f"verify-rollout@M{1000 + i}" for i in range(21)]
        made = self.hardened(harden_plan([ROW | {"wait_for": names}]))
        self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
        self.assertEqual(len(made["hardening"]["held"][0]["wait_for"]), 21)
        decision = next(d for d in made["decisions"] if d["id"].startswith("decision:hardening:"))
        self.assertIn("and 1 more", decision["question"])
        self.assertEqual(self.problems(made), [])

    def test_a_huge_row_stays_bounded_and_holds_with_a_note(self):
        names = [f"verify-rollout@M{i}" for i in range(10_000)]
        made = self.hardened(harden_plan([ROW | {"wait_for": names}]))
        held = made["hardening"]["held"][0]
        self.assertEqual(held["step"], LIFT)
        self.assertEqual(len(held["wait_for"]), hardening.MAX_NAMES)
        self.assertEqual(held["dropped"], 10_000 - hardening.MAX_NAMES)
        self.assertTrue(any(str(10_000 - hardening.MAX_NAMES) in n for n in made["hardening"]["notes"]))
        self.assertEqual(self.problems(made), [])
        self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_a_non_text_name_is_counted_as_dropped(self):
        made = self.hardened(harden_plan([ROW | {"wait_for": ["verify-rollout@M1018", 7, None]}]))
        self.assertEqual(made["hardening"]["held"][0]["dropped"], 2)
        self.assertTrue(any("2 names" in n for n in made["hardening"]["notes"]))

    def test_unknown_keys_are_ignored_with_a_note(self):
        made = self.hardened(harden_plan([ROW | {"surprise": 1}], extra="x"))
        self.assertEqual(len(made["hardening"]["held"]), 1)
        self.assertTrue(any("unknown keys" in n for n in made["hardening"]["notes"]))

    def test_a_target_is_matched_exactly_never_by_a_part(self):
        made = self.hardened(harden_plan([ROW | {"clear_step": "i@device:fs-0", "clear_lift": None},
                                          ROW | {"clear_step": "i@device:fs-022", "clear_lift": None}]))
        self.assertEqual(made["hardening"]["held"], [])
        self.assertEqual(len(made["hardening"]["hardening_unmatched"]), 2)

    def test_a_file_that_is_too_large_is_refused_like_any_input(self):
        with self.assertRaises(ValueError):
            hardening.read(self.file("x" * (hardening.MAX_BYTES + 1)))


class TheHandBack(Case):
    MUST = "CLEAR holds the lift of each listed step until every name in its wait_for is recorded done"
    CARRIES = "The executor shows the incident lead which names of wait_for are recorded done"

    def doc(self, back, names=("verify-rollout@M1018", "scope-unhandled@plan", "review-coverage@3")):
        doc = harden_plan([ROW | {"wait_for": list(names)}])
        doc["handover"]["hardening_handback"] = back
        return doc

    def test_the_handback_is_shown_the_names_hold_and_its_hash_is_not_fed_back(self):
        back = {"clear_plan_sha256": "a" * 64, "rows": [ROW["clear_step"]], "clear_must": self.MUST,
                "executor_carries": self.CARRIES}
        made = self.hardened(self.doc(back))
        block = made["hardening"]
        self.assertEqual(block["handback"], {"clear_must": self.MUST, "executor_carries": self.CARRIES})
        self.assertEqual(block["held"][0]["wait_for"], ["review-coverage@3", "scope-unhandled@plan",
                                                         "verify-rollout@M1018"])
        self.assertNotIn("a" * 64, json.dumps(made))
        self.assertFalse(any("ignored" in n for n in block["notes"]))
        self.assertEqual(self.problems(made), [])

    def test_a_bad_line_or_an_odd_key_is_a_note_never_a_refusal(self):
        back = {"clear_must": "x\x1b[31m", "executor_carries": self.CARRIES, "zzz": 1}
        made = self.hardened(self.doc(back))
        self.assertEqual(made["hardening"]["handback"], {"executor_carries": self.CARRIES})
        self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
        self.assertTrue(any("zzz" in n for n in made["hardening"]["notes"]))
        self.assertEqual(self.problems(made), [])

    def test_the_linter_refuses_an_unscreened_line_or_a_fed_back_hash(self):
        made = copy.deepcopy(self.hardened(self.doc({"clear_must": self.MUST})))
        made["hardening"]["handback"]["clear_must"] = "bad\x1b"
        self.assertTrue(any(l.startswith("I55 ") and "handback" in l for l in self.problems(made)))
        made["hardening"]["handback"] = {"clear_plan_sha256": "b" * 64}
        self.assertTrue(any(l.startswith("I55 ") and "handback" in l for l in self.problems(made)))


class TheOverflow(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def rows(self, extra):
        return [OTHER] * (hardening.MAX_ROWS - 1) + [OTHER] * (extra + 1)

    def test_the_cap_is_two_thousand(self):
        self.assertEqual(hardening.MAX_ROWS, 2000)

    def test_rows_past_the_cap_hold_every_restore_lift_and_say_so(self):
        made = self.hardened(harden_plan(self.rows(5)))
        decision = next(d for d in made["decisions"] if d["id"] == "decision:hardening:overflow")
        self.assertEqual(decision["default"], "do not proceed")
        self.assertTrue(any("5 " in n and "lost" in n for n in made["hardening"]["notes"]))
        self.assertEqual(made["hardening"]["overflow_rows"], 5)
        lifts = [s["id"] for s in made["steps"] if s["phase"] == "restore" and s["id"].startswith("lift-")
                 and not s.get("group")]
        self.assertIn(LIFT, lifts)
        held = {e["to"] for e in made["edges"] if e["from"] == decision["id"]}
        self.assertTrue(set(lifts) <= held)
        self.assertEqual(self.problems(made), [])
        self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_no_overflow_no_decision(self):
        made = self.hardened(harden_plan(self.rows(-1)))
        self.assertNotIn("decision:hardening:overflow", json.dumps(made))

    def test_the_linter_refuses_a_plan_that_lost_the_overflow_hold(self):
        made = copy.deepcopy(self.hardened(harden_plan(self.rows(5))))
        made["decisions"] = [d for d in made["decisions"] if d["id"] != "decision:hardening:overflow"]
        made["edges"] = [e for e in made["edges"] if e["from"] != "decision:hardening:overflow"]
        self.assertTrue(any(l.startswith("I55 ") and "overflow" in l for l in self.problems(made)))


class TheLinter(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def test_a_long_or_cut_scope_row_is_checked_by_i55(self):
        names = [f"v@M{i}" for i in range(25)] + ["decision:unhandled:M1018"]
        made = copy.deepcopy(self.hardened(harden_plan([ROW | {"wait_for": names}])))
        self.assertEqual(self.problems(made), [])
        decision = next(d for d in made["decisions"] if d["id"].startswith("decision:hardening:"))
        decision["question"] = "Lift it now?"
        self.assertTrue(any(l.startswith("I55 ") and "left out" in l for l in self.problems(made)))
        decision["default"] = "proceed"
        self.assertTrue(any(l.startswith("I55 ") and "does not hold" in l for l in self.problems(made)))
        made["hardening"]["held"][0]["wait_for"] = ["bad\x1b"]
        self.assertTrue(any(l.startswith("I55 ") and "printable" in l for l in self.problems(made)))

    def made(self):
        return copy.deepcopy(self.hardened(harden_plan([ROW])))

    def test_a_hold_before_containment_is_refused_by_both_checks(self):
        made = self.made()
        contain = next(s for s in made["steps"] if s["phase"] == "contain")
        made["edges"].append({"from": "decision:hardening:device:fs-02", "to": contain["id"], "kind": "gate",
                              "rule": "H-hold", "why": "x"})
        found = self.problems(made)
        self.assertTrue(any(line.startswith("I55 ") and contain["id"] in line for line in found), found)
        self.assertTrue(any(line.startswith("I52 ") for line in lint.monotonic(made, self.plain)))

    def test_a_default_that_lifts_is_refused(self):
        made = self.made()
        next(d for d in made["decisions"] if d["id"].startswith("decision:hardening:"))["default"] = "proceed"
        self.assertTrue(any(line.startswith("I55 ") for line in self.problems(made)))

    def test_a_step_removed_from_a_hardened_plan_is_refused_by_i52(self):
        made = self.made()
        made["steps"].pop(3)
        self.assertTrue(any(line.startswith("I52 ") for line in lint.monotonic(made, self.plain)))

    def test_the_command_lints_a_hardened_plan_and_a_tampered_one(self):
        made = self.made()
        path = self.tmp / "p.json"
        path.write_text(planner.dumps(made), encoding="utf-8")
        self.assertEqual(run("lint", str(path), "--record", str(SCENARIO))[:2], (0, "clean\n"))
        made["edges"] = [e for e in made["edges"] if e["from"] != "decision:hardening:device:fs-02"]
        path.write_text(planner.dumps(seal(made)), encoding="utf-8")
        self.assertEqual(run("lint", str(path), "--record", str(SCENARIO))[0], 1)

    def test_the_linter_does_not_import_the_reader(self):
        text = Path(lint.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^\s*(from|import)\s+.*\bhardening\b")


if __name__ == "__main__":
    unittest.main()


class TheSecondLift(Case):
    """A target with two lift steps: every restore-phase lift of a row's target is held, not only the first."""

    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def two_lifts(self):
        doc = copy.deepcopy(self.plain)
        step = copy.deepcopy(next(s for s in doc["steps"] if s["id"] == LIFT))
        step["id"] = "lift-restriction@device:fs-02"
        step["action"] = "lift-restriction"
        doc["steps"].append(step)
        return doc

    def lay(self, doc, rows, extra=None):
        return hardening.lay(doc, rows, [], "0" * 64, Library(), None, extra)

    def test_every_lift_of_the_target_is_held(self):
        rows = [{"target": "device:fs-02", "lift": None, "wait_for": ["v@M1"], "dropped": 0}]
        made = self.lay(self.two_lifts(), rows)
        did = "decision:hardening:device:fs-02"
        self.assertEqual(sorted(e["to"] for e in made["edges"] if e["from"] == did),
                         sorted([LIFT, "lift-restriction@device:fs-02"]))
        self.assertEqual({h["step"] for h in made["hardening"]["held"]}, {LIFT, "lift-restriction@device:fs-02"})

    def test_the_linter_refuses_a_second_lift_left_out_of_the_hold(self):
        made = copy.deepcopy(self.hardened(harden_plan([ROW])))
        step = copy.deepcopy(next(s for s in made["steps"] if s["id"] == LIFT))
        step["id"], step["action"] = "lift-restriction@device:fs-02", "lift-restriction"
        step["after"] = [a for a in step.get("after", []) if not a.startswith("decision:hardening:")]
        made["steps"].append(step)
        self.assertTrue(any(l.startswith("I55 ") and "does not hold" in l and "lift-restriction" in l
                            for l in self.problems(made)))


class TheNonListNames(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def test_a_wait_for_that_is_no_list_still_holds_the_lift(self):
        for value, names, dropped in (("verify-rollout@M1018", ["verify-rollout@M1018"], 0), ("bad\x1b[31m", [], 1),
                                      ("x" * 300, [], 1), ({"a": 1}, [], 1), (7, [], 1)):
            with self.subTest(value=str(value)[:20]):
                made = self.hardened(harden_plan([ROW | {"wait_for": value}]))
                held = made["hardening"]["held"]
                self.assertEqual([h["step"] for h in held], [LIFT])
                self.assertEqual(held[0]["wait_for"], names)
                self.assertEqual(held[0].get("dropped", 0), dropped)
                self.assertTrue(any("not a list" in n for n in made["hardening"]["notes"]))
                self.assertEqual(self.problems(made), [])
                self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_an_empty_value_asks_for_no_hold(self):
        for value in (None, [], "", {}):
            made = self.hardened(harden_plan([ROW | {"wait_for": value}]))
            self.assertEqual(made["hardening"]["held"], [])


class TheOtherPlan(Case):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def doc(self, where, value):
        doc = harden_plan([ROW])
        if where == "handback":
            doc["handover"]["hardening_handback"] = {"clear_plan_sha256": value}
        else:
            doc["input"] = {"clear_plan_sha256": value}
        return doc

    def test_a_plan_made_from_another_plan_is_laid_with_a_warning_and_no_hash(self):
        for where in ("handback", "input"):
            with self.subTest(where=where):
                made = self.hardened(self.doc(where, "b" * 64))
                self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
                warnings = made["hardening"]["warnings"]
                self.assertEqual(len(warnings), 1)
                self.assertIn("different", warnings[0])
                self.assertNotIn("b" * 64, json.dumps(made))
                self.assertEqual(self.problems(made), [])
                self.assertIn("different", self.markdown(made))

    def markdown(self, made):
        from attackclear import render
        return render.markdown(made) if hasattr(render, "markdown") else render.plan_markdown(made)

    def test_the_same_plan_or_no_hash_warns_of_nothing(self):
        for value in (self.plain["sha256"], "", None):
            made = self.hardened(self.doc("handback", value))
            self.assertNotIn("warnings", made["hardening"])

    def test_the_linter_refuses_a_hash_in_the_warnings(self):
        made = copy.deepcopy(self.hardened(self.doc("handback", "b" * 64)))
        made["hardening"]["warnings"] = ["made from " + "b" * 64]
        self.assertTrue(any(l.startswith("I55 ") and "warnings" in l for l in self.problems(made)))


class TheRenamedLift(Case):
    """HARDEN names a lift it cannot read as an ID by `x-` and a hash of its text: it still holds, or everything waits."""
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)

    def x(self, text):
        import hashlib
        return "x-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    def test_the_x_form_of_a_lift_id_or_target_still_holds_that_lift(self):
        for row in ({"clear_step": self.x("isolate-device@device:fs-02"), "clear_lift": self.x(LIFT)},
                    {"clear_step": self.x("zz"), "clear_lift": None, "target": self.x("device:fs-02")}):
            with self.subTest(row=row):
                made = self.hardened(harden_plan([ROW | row]))
                self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])
                self.assertNotIn("decision:hardening:overflow", json.dumps(made))
                self.assertEqual(self.problems(made), [])
                self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_a_case_changed_id_is_matched_by_case_fold_of_verb_and_target(self):
        made = self.hardened(harden_plan([ROW | {"clear_step": "ISOLATE@Device:FS-02", "clear_lift": "Lift-Isolation@DEVICE:fs-02"}]))
        self.assertEqual([h["step"] for h in made["hardening"]["held"]], [LIFT])

    def test_an_x_form_nothing_matches_holds_every_restore_lift(self):
        made = self.hardened(harden_plan([ROW | {"clear_step": "x-0123456789abcdef", "clear_lift": "x-0123456789abcdef"}]))
        decision = next(d for d in made["decisions"] if d["id"] == "decision:hardening:overflow")
        self.assertEqual(decision["default"], "do not proceed")
        held = {e["to"] for e in made["edges"] if e["from"] == decision["id"]}
        self.assertIn(LIFT, held)
        self.assertEqual(self.problems(made), [])
        self.assertEqual(lint.monotonic(made, self.plain), [])

    def test_the_linter_refuses_a_lost_hold_of_an_unmatched_x_form(self):
        made = copy.deepcopy(self.hardened(harden_plan([ROW | {"clear_step": "x-0123456789abcdef", "clear_lift": "x-0123456789abcdef"}])))
        made["decisions"] = [d for d in made["decisions"] if d["id"] != "decision:hardening:overflow"]
        made["edges"] = [e for e in made["edges"] if e["from"] != "decision:hardening:overflow"]
        self.assertTrue(any(l.startswith("I55 ") and "overflow" in l for l in self.problems(made)))

    def test_the_linter_refuses_an_unmatched_x_form_the_plan_does_not_own_up_to(self):
        made = copy.deepcopy(self.hardened(harden_plan([ROW | {"clear_step": "x-0123456789abcdef", "clear_lift": "x-0123456789abcdef"}])))
        del made["hardening"]["unmatched_unreadable"]
        made["decisions"] = [d for d in made["decisions"] if d["id"] != "decision:hardening:overflow"]
        made["edges"] = [e for e in made["edges"] if e["from"] != "decision:hardening:overflow"]
        self.assertTrue(any(l.startswith("I55 ") and "overflow" in l for l in self.problems(made)))
