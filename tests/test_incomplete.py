"""What the linter finds missing leaves the plan INCOMPLETE and waiting for a person; what it finds in the wrong order
is refused, as ever. The two are told apart here for each invariant that can be either."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import planning
import test_lint
from attackclear import cli, lint, plan, record, render, sources, tomlout
from attackclear.model import PlanRejected
from test_lint import CAP, CLEAN, D, DIS, GONE, IMG, ISO, KEEP, LOGS, OPEN, PATH, REBUILD, REMOVE, RESET, REVOKE, TEST
from test_plan import ancestors, steps
from test_safety import BY, Built, compromised, finding, incident, answers

WS = "device:ws1"
KEY = "resource:key-123"
UNHANDLED = "decision:unhandled:"
ISOLATE = f"isolate-host@{WS}"


def with_key(**more):
    """A compromised machine, and a compromised cloud resource that no action of the test content contains."""
    data = compromised(resource=[{"id": "r1", "uid": "key-123", **BY}], **more)
    data["finding"].append(finding("f2", "compromised", ["r1"]))
    return data


class MissingIsNotThrownAway(Built):
    def row(self, found, target):
        return next(r for r in found["incomplete"] if r["target"] == target)

    def test_a_resource_nothing_contains(self):
        found = self.of(with_key())
        node = UNHANDLED + KEY
        decision = next(d for d in found["decisions"] if d["id"] == node)
        self.assertEqual((decision["decider"], decision["default"]), ("incident-lead", "do not proceed"))
        self.assertEqual(self.row(found, KEY)["decision"], node)
        for sid in (f"return-to-service@{WS}", f"lift-isolation@{WS}", f"monitor-entity@{WS}", "hand-over@incident"):
            self.assertIn(node, ancestors(found, sid), sid)
        # what can be placed goes ahead
        self.assertNotIn(node, ancestors(found, ISOLATE))
        refusal = next(o for o in decision["options"] if o["answer"] == "do not proceed")
        self.assertIn(f"return-to-service@{WS}", refusal["blocks"])

    def test_the_record_is_confirmed_before_a_person_is_asked(self):
        found = self.of(with_key())
        self.assertIn("confirm-record@incident", ancestors(found, UNHANDLED + KEY))

    def test_also_where_nothing_else_would_have_asked_for_the_confirmation(self):
        data = incident(resource=[{"id": "r1", "uid": "key-123", **BY}], finding=[finding("f1", "compromised", ["r1"])],
                        answers=answers(active_harm="no", data_left="no"))
        found = self.of(data)
        self.assertEqual([s["id"] for s in found["steps"] if s["effect"] != "read-only"], [])
        self.assertIn("confirm-record@incident", ancestors(found, UNHANDLED + KEY))

    def test_the_linter_asks_for_it(self):
        data = with_key()
        found = self.of(data)
        found["edges"] = [e for e in found["edges"]
                          if (e["from"], e["to"]) != ("confirm-record@incident", UNHANDLED + KEY)]
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I40 ") and "confirmed" in p], lines)

    def test_a_removal_with_no_log_step_that_reaches_it(self):
        data = incident(resource=[{"id": "r1", "uid": "key-123", **BY}],
                        persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "r1", **BY}],
                        finding=[finding("f1", "persistence-present", ["p1", "r1"])],
                        answers=answers(active_harm="no", data_left="no"))
        found = self.of(data)
        remove = "remove-scheduled-task@persistence:scheduled-task/x@key-123"
        self.assertIn(UNHANDLED + KEY, ancestors(found, remove))
        self.assertIn("logs", " ".join(self.row(found, KEY)["lacks"]))

    def test_a_lift_of_a_measure_nothing_puts_in_place(self):
        select = planning.SELECT.replace(planning._default("compromised", "device", "isolate-host"), "")
        found = self.of(compromised(), library=self.other_library(select=select))
        for sid in (f"lift-isolation@{WS}", f"return-to-service@{WS}", "hand-over@incident"):
            self.assertIn(UNHANDLED + WS, ancestors(found, sid), sid)

    def test_it_is_at_the_top_of_every_rendering(self):
        found = self.of(with_key())
        text = render.markdown(found)
        self.assertLess(text.index("INCOMPLETE"), text.index("- record:"))
        self.assertIn(KEY, text[:text.index("- record:")])
        for node in (ISOLATE, "group:containment"):
            self.assertIn("INCOMPLETE", render.approval(found, node).split("\n", 3)[0])

    def test_a_complete_plan_says_nothing_of_the_kind(self):
        found = self.of(compromised())
        self.assertEqual(found["incomplete"], [])
        self.assertNotIn("INCOMPLETE", render.markdown(found))

    def test_what_was_done_behind_it_is_to_be_done_again(self):
        data = with_key(done=[{"action": "return-to-service", "target": "d1", "by": "a"}])
        found = self.of(data)
        self.assertIsNone(steps(found)[f"return-to-service@{WS}"]["done"])
        self.assertIn(f"return-to-service@{WS}", found["repeated"])

    def test_the_command_exits_with_what_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, data, code in (("whole", compromised(), 0), ("part", with_key(), 3)):
                folder, note = Path(tmp) / name, Path(tmp) / "note.txt"
                note.write_text("an invented note\n", encoding="utf-8")
                sources.intake([note], folder)
                (folder / "record.toml").write_text(tomlout.dumps(data), encoding="utf-8")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    given = cli.main(["--data", str(self.library.data_dir), "plan", str(folder), "--person-authored"])
                self.assertEqual(given, code, name)
                self.assertEqual("INCOMPLETE" in out.getvalue(), code == 3)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    given = cli.main(["--data", str(self.library.data_dir), "plan", str(folder), "--person-authored",
                                      "--format", "json"])
                self.assertEqual((given, bool(json.loads(out.getvalue())["incomplete"])), (code, code == 3))

    def test_a_changed_incomplete_plan_is_refused(self):
        data = with_key()
        good = self.of(data)
        node, back = UNHANDLED + KEY, f"return-to-service@{WS}"

        def refused(change):
            found = json.loads(json.dumps(good))
            change(found)
            self.assertTrue(lint.problems(found, record.Record(data), self.library))

        refused(lambda f: f.update(incomplete=[]))
        refused(lambda f: f["edges"].remove(next(e for e in f["edges"] if e["from"] == node and e["to"] == back)))
        refused(lambda f: next(d for d in f["decisions"] if d["id"] == node)["options"][1].update(blocks=[]))

    def test_a_wrong_order_beside_it_refuses_the_whole_plan(self):
        # no rule settles scope before an eradication: that is order, and nothing missing excuses it
        rows = [r for r in planning.RULES if r["id"] != "R12"]
        library = self.other_library(order=planning.toml_rules(rows))
        data = with_key(persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}])
        data["finding"].append(finding("f3", "persistence-present", ["p1", "d1"]))
        with self.assertRaises(PlanRejected) as refused:
            plan.build(record.Record(data), library)
        self.assertIn("I07", str(refused.exception))

    def test_a_reduced_plan_that_still_fails_is_refused(self):
        real = lint.problems
        calls = []

        def again(found, *rest):
            calls.append(None)
            return real(found, *rest) if len(calls) == 1 else ["I01 invented"]

        with mock.patch.object(lint, "problems", again), self.assertRaises(PlanRejected):
            plan.build(record.Record(with_key()), self.library)
        self.assertEqual(len(calls), 2)


TASK = "persistence:scheduled-task/x@ws1"
REMOVAL = f"remove-scheduled-task@{TASK}"


def with_task(**more):
    data = compromised(persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}], **more)
    data["finding"].append(finding("f2", "persistence-present", ["p1", "d1"]))
    return data


class ThePlannerPutsWhatItHasInOrder(Built):
    """A step that keeps or verifies something, and that no rule places, is placed by the planner: the plan is neither
    refused nor incomplete."""

    def whole(self, data, first, then, select=None, rows=planning.RULES, responses=None):
        library = self.other_library(select=select or planning.SELECT, order=planning.toml_rules(rows),
                                     **({} if responses is None else {"responses": responses}))
        found = self.of(data, library=library)
        self.assertEqual(found["incomplete"], [])
        self.assertIn(first, ancestors(found, then))

    def test_the_logs_of_the_incident_before_a_removal(self):
        data = incident(resource=[{"id": "r1", "uid": "key-123", **BY}],
                        persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "r1", **BY}],
                        finding=[finding("f1", "persistence-present", ["p1", "r1"])],
                        answers=answers(active_harm="no", data_left="yes"))
        self.whole(data, "preserve-service-logs@incident",
                   "remove-scheduled-task@persistence:scheduled-task/x@key-123")

    def test_the_image_of_the_host_before_a_removal(self):
        select = planning.SELECT.replace(
            planning._default("persistence-present", "persistence:scheduled-task", "preserve-artefact"), "") \
            + planning._default("compromised", "device", "image-disk")
        rows = [r for r in planning.RULES if r["id"] != "R05"]
        self.whole(with_task(), f"image-disk@{WS}", REMOVAL, select=select, rows=rows)

    def test_what_lives_on_a_host_before_its_rebuild(self):
        select = planning.SELECT + planning._default("compromised", "device", "rebuild-host")
        self.whole(with_task(), f"preserve-artefact@{TASK}", f"rebuild-host@{WS}", select=select)

    def test_the_verification_of_the_host_after_a_removal(self):
        select = planning.SELECT.replace(
            planning._default("persistence-present", "persistence:scheduled-task", "verify-absent"), "")
        for way_back in ("return-to-service", "lift-isolation"):
            for found in ("compromised", "persistence-present"):
                select = select.replace(planning._default(found, "device", way_back), "")
        self.whole(with_task(), REMOVAL, f"verify-clean-host@{WS}", select=select)


def unisolated(standing="suspected"):
    """A device something says is compromised, with a way back selected and no isolation."""
    data = compromised()
    data["finding"] = [finding("f1", "compromised", ["d1"], standing)]
    return data


class ASuspectedDeviceNothingIsolatesDoesNotJustComeBack(Built):
    CLEARED = f"decision:cleared:{WS}"

    def test_a_person_decides_before_it_comes_back(self):
        select = planning.SELECT
        for found in ("compromised", "persistence-present"):
            select = select.replace(planning._default(found, "device", "isolate-host"), "")
        found = self.of(unisolated(), library=self.other_library(select=select))
        self.assertNotIn(ISOLATE, steps(found))
        self.assertIn(WS, [row["target"] for row in found["incomplete"]])
        back = ancestors(found, f"return-to-service@{WS}")
        self.assertLessEqual({UNHANDLED + WS, self.CLEARED, f"verify-clean-host@{WS}"}, back)


class ASuspectedDeviceNothingIsolatesLint(test_lint.Base):
    def test_i23_the_isolation_is_missing(self):
        for found in self.data["finding"]:
            if found["id"] in ("f1", "f4"):
                found["standing"] = "suspected"
        self.take_out(ISO)
        lines = [p for p in self.problems() if p.startswith("I23 ") and "not contained" in p]
        self.assertEqual(len(lines), 2, self.problems())        # the return and the lift
        for line in lines:
            self.assertIsInstance(line, lint.Missing, line)

    def test_i23_it_is_verified_all_the_same(self):
        for found in self.data["finding"]:
            if found["id"] in ("f1", "f4"):
                found["standing"] = "suspected"
        self.take_out(ISO, CLEAN, GONE)
        self.assertTrue([p for p in self.problems() if p.startswith("I23 ") and "no verification of" in p],
                        self.problems())


class MissingOrInTheWrongOrder(test_lint.Base):
    """For each: the step taken out of the plan is something missing; the step there and not first is wrong order."""

    def lines(self, invariant, word):
        found = [p for p in self.problems() if p.startswith(invariant + " ") and word in p]
        self.assertTrue(found, (invariant, word, self.problems()))
        return found

    def missing(self, invariant, word, take):
        self.setUp()
        take()
        for line in self.lines(invariant, word):
            self.assertIsInstance(line, lint.Missing, line)

    def wrong(self, invariant, word, move):
        self.setUp()
        move()
        for line in self.lines(invariant, word):
            self.assertNotIsInstance(line, lint.Missing, line)

    def test_i04_volatile_state(self):
        self.missing("I04", REBUILD, lambda: self.take_out(CAP))
        self.wrong("I04", REBUILD, lambda: self.drop(CAP, REBUILD))

    def test_i05_and_i19_containment_of_a_device(self):
        self.missing("I05", RESET, lambda: self.take_out(ISO))
        self.missing("I19", D, lambda: self.take_out(ISO))
        self.wrong("I05", RESET, lambda: self.cut(ISO))

    def test_i13_what_is_kept_and_the_logs(self):
        self.missing("I13", REMOVE, lambda: self.take_out(KEEP, IMG))
        self.wrong("I13", REMOVE, lambda: self.drop(KEEP, REMOVE))
        self.missing("I13", "logs", lambda: self.take_out(LOGS))
        self.wrong("I13", "logs", lambda: self.drop(LOGS, REMOVE))

    def test_i13_any_step_that_would_keep_it_makes_it_a_wrong_order(self):
        # the image of the host would hold what is removed, and no longer comes first
        self.wrong("I13", "anything durable", lambda: (self.take_out(KEEP), self.assertNotIn(
            (IMG, REMOVE), [(e["from"], e["to"]) for e in self.plan["edges"]])))
        # the logs of the whole incident would reach it
        self.wrong("I13", "logs", lambda: (self.take_out(LOGS), self.add("preserve-service-logs@incident")))

    def test_i13_what_lives_on_a_disk_is_kept_before_the_disk_is_destroyed(self):
        self.setUp()
        self.drop(KEEP, REBUILD)
        found = self.lines("I13", KEEP)
        self.assertIn(REBUILD, found[0])
        self.assertNotIsInstance(found[0], lint.Missing)

    def test_i23_a_verification_of_the_host_placed_elsewhere_makes_it_a_wrong_order(self):
        self.setUp()
        self.take_out(GONE)
        self.assertIn(CLEAN, [s["id"] for s in self.plan["steps"]])
        for line in self.lines("I23", f"{REMOVE} is followed by no verification"):
            self.assertNotIsInstance(line, lint.Missing, line)

    def test_i17_responder_access(self):
        self.missing("I17", "containment", lambda: self.take_out(TEST, OPEN))
        self.wrong("I17", TEST, lambda: [self.drop(TEST, n) for n in ("group:containment", ISO, DIS, REVOKE)])

    def test_i18_containment_and_sessions(self):
        self.missing("I18", "not in the containment", lambda: self.take_out(DIS, REVOKE))
        self.missing("I18", "sessions", lambda: self.take_out(REVOKE))

    def test_i23_verification(self):
        self.missing("I23", REMOVE, lambda: self.take_out(GONE, test_lint.CLEAN))
        self.wrong("I23", REMOVE, lambda: self.drop(REMOVE, GONE))
        self.missing("I23", "not contained", lambda: self.take_out(ISO))

    def test_i25_the_clean_path(self):
        self.missing("I25", "clean", lambda: self.take_out(PATH))
        self.wrong("I25", "clean", lambda: self.cut(PATH))

    def test_i27_a_measure_to_lift(self):
        self.missing("I27", "lifts no measure", lambda: self.take_out(ISO))
        self.wrong("I27", "lifts no measure",
                   lambda: (self.take_out(test_lint.LIFT), self.add(test_lint.LIFT, after=[test_lint.CONFIRM])))

    def test_i28_the_lock_out_check(self):
        def protect():
            self.data["protected"] = [{"kind": "user", "name": "M.Ortiz", "why": "w", "by": "a"}]
            self.plan["record_sha256"] = ""

        self.missing("I28", DIS, protect)
        self.wrong("I28", DIS, lambda: (protect(), self.add("lockout-check@incident", standing="suspected")))

    def test_the_invariants_that_can_say_something_is_missing(self):
        self.assertEqual(lint.REDUCIBLE, ("I04", "I05", "I13", "I17", "I18", "I19", "I23", "I25", "I27", "I28"))


if __name__ == "__main__":
    unittest.main()
