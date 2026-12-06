"""The linter rebuilds the plain plan itself and holds the fitted one to it: nothing removed, nothing weaker."""
import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackclear import cli, lint
from attackclear import plan as planner
from attackclear.library import DATA

from test_fit import FIT, HOSTILE, SCENARIO, plan, run

BIND = ("--binding", "synthetic-stack")


def seal(made):
    made["sha256"] = planner.plan_sha256(made)
    return made


def lowered(fitted):
    """A step the plan made without the context gates at two-person, lowered to approve."""
    held = {s["id"] for s in plan(*BIND)["steps"] if s["gate"] == "two-person"}
    step = next(s for s in fitted["steps"] if s["id"] in held)
    step["gate"] = "approve"
    return step


class Monotonic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plain = plan(*BIND)
        cls.fitted = plan(*BIND, "--context", str(FIT))

    def lines(self, fitted):
        return lint.monotonic(fitted, self.plain)

    def test_the_fitted_plan_is_clean(self):
        self.assertEqual(self.lines(self.fitted), [])
        self.assertEqual(self.lines(self.plain), [])

    def test_a_step_removed_is_refused_and_named(self):
        faulty = copy.deepcopy(self.fitted)
        gone = faulty["steps"].pop(3)
        found = self.lines(faulty)
        self.assertTrue(found and all(line.startswith("I52 ") for line in found))
        self.assertTrue(any(gone["id"] in line for line in found))

    def test_an_edge_removed_is_refused_and_names_both_ends(self):
        faulty = copy.deepcopy(self.fitted)
        edge = next(e for e in faulty["edges"] if e["kind"] != "group")
        faulty["edges"].remove(edge)
        found = self.lines(faulty)
        self.assertTrue(any(edge["from"] in line and edge["to"] in line for line in found), found)

    def test_a_gate_lowered_is_refused_and_names_the_step(self):
        faulty = copy.deepcopy(self.fitted)
        was = {s["id"] for s in self.plain["steps"] if s["gate"] == "two-person"}
        step = next(s for s in faulty["steps"] if s["id"] in was)
        step["gate"] = "approve"
        self.assertTrue(any(step["id"] in line and "gate" in line for line in self.lines(faulty)))

    def test_an_unknown_gate_word_is_the_strictest_and_a_plain_unknown_cannot_be_lowered(self):
        faulty = copy.deepcopy(self.fitted)
        next(s for s in faulty["steps"] if s["phase"] in ("eradicate", "restore"))["gate"] = "whenever"
        self.assertEqual(self.lines(faulty), [])           # (a step of containment is raised only by an accepted item)
        odd = copy.deepcopy(self.plain)
        odd["steps"][0]["gate"] = "whenever"
        self.assertTrue(any(odd["steps"][0]["id"] in line for line in lint.monotonic(self.fitted, odd)))

    def test_an_action_effect_changed_is_refused_and_names_the_step(self):
        faulty = copy.deepcopy(self.fitted)
        step = next(s for s in faulty["steps"] if s["action_effect"] == "destructive")
        step["action_effect"] = "changes"
        self.assertTrue(any(step["id"] in line and "action_effect" in line for line in self.lines(faulty)))

    def test_a_decision_a_stop_condition_or_a_group_member_removed_is_refused(self):
        for key, remove in (("decisions", lambda f: f["decisions"].pop(0)), ("stop", lambda f: f["stop"].pop(0)),
                            ("groups", lambda f: f["groups"][0]["members"].pop(0))):
            with self.subTest(key=key):
                faulty = copy.deepcopy(self.fitted)
                remove(faulty)
                self.assertTrue(self.lines(faulty))

    def test_the_linter_does_not_import_the_fitting(self):
        text = (Path(lint.__file__)).read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^\s*(from|import)\s+.*\bfit\b")


class TheCommand(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def written(self, made):
        path = self.tmp / "plan.json"
        path.write_text(planner.dumps(made), encoding="utf-8")
        return str(path)

    def test_lint_rebuilds_the_plain_plan_and_passes_the_fitted_one(self):
        fitted = plan(*BIND, "--context", str(FIT))
        code, out, err = run("lint", self.written(fitted), "--record", str(SCENARIO), "--context", str(FIT))
        self.assertEqual((code, out.strip()), (0, "clean"), err)

    def test_a_fitted_plan_with_a_gate_lowered_by_hand_is_refused_even_with_its_hash_made_again(self):
        fitted = plan(*BIND, "--context", str(FIT))
        step = lowered(fitted)
        seal(fitted)
        code, out, err = run("lint", self.written(fitted), "--record", str(SCENARIO), "--context", str(FIT))
        self.assertEqual(code, 1)
        self.assertIn(step["id"], err + out)

    def test_it_does_not_trust_the_plans_own_context_block(self):
        fitted = plan(*BIND, "--context", str(FIT))
        step = lowered(fitted)
        fitted["context"]["used"] = []
        fitted["context"]["fit"] = "generic"
        seal(fitted)
        self.assertEqual(run("lint", self.written(fitted), "--record", str(SCENARIO), "--context", str(FIT))[0], 1)

    def test_the_plain_plan_still_lints_as_before(self):
        plain = plan(*BIND)
        self.assertEqual(run("lint", self.written(plain), "--record", str(SCENARIO))[0:2], (0, "clean\n"))


class EveryScenarioAndPack(unittest.TestCase):
    def test_the_scenarios_command_has_a_pack_column(self):
        code, out, err = run("scenarios", "--context", str(FIT))
        self.assertEqual(code, 0, out + err)
        names = sorted(p.name for p in (DATA / "scenarios").iterdir() if p.is_dir())
        self.assertEqual([line.split(":")[0] for line in out.splitlines()], names)
        self.assertTrue(all(line.endswith("pack: clean") for line in out.splitlines()), out)

    def test_every_scenario_passes_with_each_fixture_pack(self):
        for pack in (FIT, HOSTILE):
            code, out, err = run("scenarios", "--context", str(pack))
            self.assertEqual(code, 0, (pack.name, out, err))

    def test_without_a_pack_the_lines_are_those_they_were(self):
        code, out, _ = run("scenarios")
        self.assertTrue(all(line.endswith(": clean") for line in out.splitlines()))
        self.assertNotIn("pack", out)


if __name__ == "__main__":
    unittest.main()
