"""Defects an independent review found. Each is held here twice: what the planner builds, and what the linter, written
on its own, refuses."""

import json
import unittest

import planning
import test_lint
import test_plan
from attackclear import derive, lint, plan, record, render
from test_lint import CAP, CLEAN, CONFIRM, D, ISO, LIFT, OPEN, REBUILD, REMOVE, RESET, RETURN, SCOPE, TEST, rewave
from test_plan import ancestors, steps

WS = "device:ws1"
ISOLATE = f"isolate-host@{WS}"
BY = {"basis": "asserted", "by": "a"}


def device(eid, name, **more):
    return {"id": eid, **({"hostname": name} if name else {}), **BY, **more}


def finding(fid, kind, about, standing="confirmed", **more):
    return {"id": fid, "kind": kind, "about": about, "standing": standing, **BY, **more}


def answers(**given):
    return {k: v for question, value in given.items() for k, v in ((question, value), (f"{question}_by", "a"))}


def incident(**tables):
    return {"schema": "clear-record/1", "id": "INC-0100", "author": "a", **tables}


def process_only(**more):
    """A malicious process that ran on WS1; nothing says the device itself is compromised."""
    return incident(device=[device("d1", "WS1")], process=[{"id": "pr1", "name": "bad.exe", "device": "d1", **BY}],
                    finding=[finding("f1", "malicious", ["pr1"]), finding("f2", "executed", ["pr1", "d1"])],
                    answers=answers(active_harm="yes"), **more)


class Built(test_plan.Base):
    def of(self, data, library=None, **more):
        library = library or self.library
        self.assertEqual(record.problems(data, library.skeletons, library.actions), [])
        made = record.Record(data)
        try:
            found = plan.build(made, library, **more)
        except plan.PlanRejected as error:
            self.fail(f"no plan is served: {error}")
        self.assertEqual(lint.problems(found, made, library), [])
        return found


class ALivingThingCompromisesItsDevice(Built):
    def test_the_host_of_a_malicious_process_is_contained(self):
        found = self.of(process_only())
        self.assertIn(ISOLATE, steps(found))

    def test_a_reset_waits_for_that_host(self):
        data = process_only(user=[{"id": "u1", "name": "m.ortiz", **BY}])
        data["finding"] += [finding("f3", "logged-on", ["u1", "d1"]), finding("f4", "credential-exposed", ["u1"])]
        found = self.of(data)
        self.assertIn(ISOLATE, ancestors(found, "reset-credential@user:m.ortiz"))


class ALivingThingCompromisesItsDeviceLint(test_lint.Base):
    def ran(self, kind="executed"):
        self.entity("process", id="pr9", name="bad.exe", device="d9")
        self.entity("device", id="d9", hostname="APP-09")
        self.finding("f9", kind, ["pr9", "d9"] if kind == "executed" else ["pr9"], "probable")
        return self.problems()

    def test_i19_its_host_is_contained(self):
        for kind in ("executed", "malicious"):
            self.setUp()
            found = self.ran(kind)
            self.assertTrue([p for p in found if p.startswith("I19 ") and "app-09" in p], found)

    def test_i05_a_reset_waits_for_it(self):
        next(f for f in self.data["finding"] if f["id"] == "f1")["standing"] = "suspected"
        self.entity("process", id="pr1", name="bad.exe", device="d1")
        self.finding("f9", "executed", ["pr1", "d1"], "probable")
        self.cut(ISO)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I05 ") and D in p], found)

TASK = "persistence:scheduled-task/x@ws1"
CLEARED = f"decision:cleared:{WS}"
BACK = (f"return-to-service@{WS}", f"lift-isolation@{WS}")


def compromised(**more):
    return incident(device=[device("d1", "WS1")], finding=[finding("f1", "compromised", ["d1"])],
                    answers=answers(active_harm="yes"), **more)


class NothingComesBackUncleaned(Built):
    def test_with_nothing_that_cleans_it_a_person_decides_and_it_is_verified(self):
        found = self.of(compromised())
        check = f"verify-clean-host@{WS}"
        for sid in BACK:
            self.assertLessEqual({ISOLATE, CLEARED, check}, ancestors(found, sid), sid)
        self.assertLessEqual({ISOLATE, CLEARED}, ancestors(found, check))
        decision = next(d for d in found["decisions"] if d["id"] == CLEARED)
        self.assertEqual((decision["about"], decision["default"]), ([WS], "do not proceed"))

    def test_with_an_eradication_the_verification_follows_it_and_the_containment(self):
        data = compromised(persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}])
        data["finding"].append(finding("f2", "persistence-present", ["p1", "d1"]))
        found = self.of(data)
        self.assertNotIn(CLEARED, [d["id"] for d in found["decisions"]])
        remove = f"remove-scheduled-task@{TASK}"
        self.assertLessEqual({ISOLATE, remove}, ancestors(found, f"verify-clean-host@{WS}"))
        for sid in BACK:
            self.assertIn(f"verify-clean-host@{WS}", ancestors(found, sid))

    def test_with_nothing_that_verifies_it_it_is_not_brought_back_and_the_plan_says_so(self):
        select = planning.SELECT.replace(planning._default("compromised", "device", "verify-clean-host"), "")
        found = self.of(compromised(), library=self.other_library(select=select))
        self.assertIn(ISOLATE, steps(found))
        self.assertFalse(set(BACK) & set(steps(found)))
        self.assertEqual(sorted(u["step"] for u in found["unmet"]), sorted(BACK))

    def test_a_suspected_device_that_nothing_verifies_does_not_lose_the_whole_plan(self):
        data = compromised(persistence=[{"id": "p1", "kind": "web-shell", "name": "x", "on": "d1", **BY}])
        data["finding"] = [finding("f1", "persistence-present", ["p1", "d1"], "suspected")]
        found = self.of(data)
        self.assertIn(ISOLATE, steps(found))
        self.assertFalse(set(BACK) & set(steps(found)))
        self.assertEqual(sorted(u["step"] for u in found["unmet"]), sorted(BACK))


class NothingComesBackUncleanedLint(test_lint.Base):
    def cleared(self):
        self.take_out(REMOVE, REBUILD)

    def decide(self, *then):
        node = f"decision:cleared:{D}"
        self.plan["decisions"].append({"id": node, "decider": "incident-lead", "default": "do not proceed",
                                       "about": [D], "wave": 20, "options": [], "informed_by": []})
        self.join(ISO, node)
        for other in then:
            self.join(node, other)
        rewave(self.plan)

    def i23(self, word):
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I23 ") and word in p], found)

    def test_i23_a_return_with_nothing_that_cleans_it(self):
        self.cleared()
        self.i23("removes anything")

    def test_i23_the_verification_follows_both(self):
        self.cleared()
        self.decide(RETURN, LIFT)
        self.i23("no verification")

    def test_a_decision_and_a_verification_after_it_will_do(self):
        self.cleared()
        self.decide(RETURN, LIFT, CLEAN)
        self.assertEqual([p for p in self.problems() if p.startswith(("I01", "I23"))], [])

class AnIsolatedDeviceComesBackOnlyClean(Built):
    """A device that is isolated is held to the come-back rule, however weakly it is suspected."""

    def test_a_suspected_one_is_cleaned_or_decided_about_before_it_returns(self):
        data = compromised()
        data["finding"] = [finding("f1", "compromised", ["d1"], "suspected")]
        found = self.of(data)
        check = f"verify-clean-host@{WS}"
        self.assertIn(ISOLATE, steps(found))
        self.assertLessEqual({ISOLATE, CLEARED}, ancestors(found, check))
        for sid in BACK:
            self.assertLessEqual({ISOLATE, CLEARED, check}, ancestors(found, sid), sid)


class AnIsolatedDeviceComesBackOnlyCleanLint(test_lint.Base):
    def suspected(self):
        for found in self.data["finding"]:
            found["standing"] = "suspected"
        self.plan["record_sha256"] = ""

    def test_i23_returned_with_nothing_that_cleans_it(self):
        self.suspected()
        self.take_out(REMOVE, REBUILD)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I23 ") and "removes anything" in p], found)

    def test_i23_every_containment_of_it_comes_first(self):
        self.suspected()
        self.entity("device", id="d9", hostname="APP-09")
        isolate, back = "isolate-host@device:app-09", "return-to-service@device:app-09"
        self.add(back, after=[CONFIRM])
        self.add(isolate, after=[CONFIRM, OPEN, TEST])
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I23 ") and back in p and "contain" in p], found)

def unnamed(**more):
    """A compromised machine known by address only, and an account that logged on to it with its credential exposed."""
    return incident(device=[{"id": "d1", "ip": ["192.0.2.7"], **BY}], user=[{"id": "u1", "name": "m.ortiz", **BY}],
                    finding=[finding("f1", "compromised", ["d1"]), finding("f3", "logged-on", ["u1", "d1"]),
                             finding("f4", "credential-exposed", ["u1"])],
                    answers=answers(active_harm="yes"), **more)


class RefusingIsNotAnswering(Built):
    """A containment step a person refuses has not happened: what waits for it stays blocked."""

    def test_the_decision_says_what_refusing_it_blocks(self):
        found = self.of(unnamed())
        isolate = "isolate-host@device:192.0.2.7"
        asked = [d for d in found["decisions"] if any(isolate in o["unblocks"] for o in d["options"])]
        self.assertTrue(asked)
        waiting = {sid for sid in steps(found) if isolate in ancestors(found, sid)}
        self.assertIn(RESET_MO, waiting)
        for decision in asked:
            refusal = next(o for o in decision["options"] if o["answer"] == "do not proceed")
            self.assertLessEqual({isolate, RESET_MO} | waiting, set(refusal.get("blocks", ())), decision["id"])
        self.assertIn("if refused, blocked", render.markdown(found))

    def test_a_stop_condition_says_so_for_a_step_refused_without_a_decision(self):
        self.assertTrue([s for s in self.of(unnamed())["stop"] if "refused" in s["when"]])


class RefusingIsNotAnsweringLint(test_lint.Base):
    held = test_lint.PartialContainment.held
    waves = test_lint.PartialContainment.waves
    lines = test_lint.PartialContainment.lines
    _behind = test_lint.PartialContainment._behind

    def refusal(self):
        return next(o for o in self.decision(self.node)["options"] if o["answer"] == "do not proceed")

    def test_i18_and_i05_the_refusal_lists_what_it_blocks(self):
        self.held()
        self.refusal()["blocks"] = [s for s in self.refusal()["blocks"] if s != RESET]
        self.lines("I18", self.node, RESET)
        self.lines("I05", self.node, RESET)

    def test_i18_a_rebuild_waits_for_the_held_step(self):
        self.held()
        for first in [e["from"] for e in self.plan["edges"] if e["to"] == REBUILD and e["from"] in (ISO, SCOPE)]:
            self.drop(first, REBUILD)
        self.lines("I18", REBUILD, ISO)


FOOTHOLD = "decision:foothold"
HANDOVER = "hand-over@incident"
FALLBACK = {f"hunt@technique:{n}" for n in ("T1003", "T1078", "T1098", "T1556", "T1484", "T1558")}


def nothing_to_contain(**given):
    return incident(answers=answers(**{"active_harm": "yes", **given}))


class NothingToContainIsStillPlanned(Built):
    def held(self, found, sid):
        self.assertIn(FOOTHOLD, ancestors(found, sid), sid)
        self.assertTrue([h for h in ancestors(found, FOOTHOLD) if h.startswith("hunt@")])

    def test_data_left_and_nothing_to_contain(self):
        found = self.of(nothing_to_contain(data_left="yes"))
        self.held(found, "rotate-exposed-secrets@incident")
        self.assertLessEqual({"preserve-service-logs@incident", "establish-data-left@incident"}, set(steps(found)))
        self.assertIn("decision:notification", ancestors(found, HANDOVER))
        for sid in ("preserve-service-logs@incident", "establish-data-left@incident"):
            self.assertNotIn(FOOTHOLD, ancestors(found, sid))

    def test_a_directory_rotation_and_nothing_to_contain(self):
        found = self.of(nothing_to_contain(identity_plane_compromised="yes"))
        if "rotate-directory-secrets@incident" in steps(found):
            self.held(found, "rotate-directory-secrets@incident")

    def test_the_same_when_harm_is_known_not_to_be_active(self):
        found = self.of(nothing_to_contain(active_harm="no", data_left="yes"))
        self.held(found, "rotate-exposed-secrets@incident")

    def test_the_linter_still_refuses_it_without_that_decision(self):
        data = nothing_to_contain(data_left="yes")
        found = self.of(data)
        found["edges"] = [e for e in found["edges"] if e["from"] != FOOTHOLD]
        refused = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in refused if p.startswith("I10 ")], refused)

class ActiveHarmNeverEndsWithNothingToDo(Built):
    def test_an_empty_record_goes_back_to_the_hunt(self):
        for value in ("yes", "unknown"):
            found = self.of(incident() if value == "unknown" else nothing_to_contain())
            self.assertIs(found.get("return_to_hunt"), True)
            self.assertIn(FOOTHOLD, [d["id"] for d in found["decisions"]])
            self.assertLessEqual(FALLBACK, ancestors(found, FOOTHOLD))
            self.assertIn(FOOTHOLD, ancestors(found, HANDOVER))

    def test_the_hunts_the_record_names_are_used(self):
        found = self.of(incident(unknown=[{"what": "How?", "matters_for": "active_harm", "resolve": ["T1021.001"]}]))
        self.assertEqual([s for s in steps(found) if s.startswith("hunt@")], ["hunt@technique:T1021.001"])

    def test_a_hunt_for_the_recorded_technique_does_not_stand_in_for_the_search(self):
        # looking elsewhere for what was seen is not looking for the foothold
        found = self.of(incident(technique=[{"id": "T1486", "standing": "observed", "platform": "Windows", **BY}]))
        self.assertLessEqual(FALLBACK | {"hunt@technique:T1486"}, ancestors(found, FOOTHOLD))

    def test_nor_does_a_response_that_names_only_what_the_record_has_seen(self):
        seen = [{"id": n, "standing": "observed", "platform": "Windows", **BY} for n in ("T1059.001", "T1021.001")]
        found = self.of(incident(technique=seen))
        self.assertLessEqual(FALLBACK, ancestors(found, FOOTHOLD))

    def test_with_harm_known_not_active_and_nothing_to_hold_there_is_no_stop(self):
        found = self.of(nothing_to_contain(active_harm="no"))
        self.assertIs(found["return_to_hunt"], False)

    def test_with_containment_there_is_no_return_to_the_hunt(self):
        self.assertIs(self.of(compromised())["return_to_hunt"], False)

    def test_the_markdown_begins_with_it(self):
        text = render.markdown(self.of(incident()))
        start = text.split("## Before you start")[1].split("##")
        self.assertIn("Go back to the hunt", start[1])
        self.assertIn("hunt@technique:T1003", start[1])

    def test_the_linter_asks_for_all_three(self):
        data = incident()
        good = self.of(data)

        def refused(change):
            found = json.loads(json.dumps(good))
            change(found)
            lines = lint.problems(found, record.Record(data), self.library)
            self.assertTrue([p for p in lines if p.startswith("I19 ")], lines)

        def without(node):
            def change(found):
                for name in ("steps", "decisions"):
                    found[name] = [n for n in found[name] if not n["id"].startswith(node)]
                found["edges"] = [e for e in found["edges"]
                                  if not e["from"].startswith(node) and not e["to"].startswith(node)]
                for step in found["steps"]:
                    step["after"] = [n for n in step["after"] if not n.startswith(node)]
            return change

        refused(lambda found: found.update(return_to_hunt=False))
        refused(without(FOOTHOLD))
        refused(without("hunt@"))

class ADecisionIsAboutTheStepsOwnTarget(Built):
    def test_every_decision_says_what_it_is_about(self):
        data = compromised(persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}])
        data["finding"].append(finding("f2", "persistence-present", ["p1", "d1"], "suspected"))
        found = self.of(data, min_status="reviewed")
        for decision in found["decisions"]:
            gated = {steps(found)[e["to"]]["target"] for e in found["edges"]
                     if e["from"] == decision["id"] and e["kind"] != "group" and e["to"] in steps(found)}
            self.assertEqual(set(decision.get("about", [])), gated, decision["id"])


class ADecisionIsAboutTheStepsOwnTargetLint(test_lint.Base):
    def i12(self):
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I12"}, found)

    def test_a_decision_about_another_target_will_not_do(self):
        self.decision(test_lint.UNSURE)["about"] = [D]
        self.i12()

    def test_nor_one_that_only_a_groups_barrier_put_there(self):
        for edge in self.plan["edges"]:
            if edge["from"] == test_lint.UNSURE and edge["to"] == REMOVE:
                edge["kind"] = "group"
        self.i12()

# a stated time that names no zone may be local time anywhere: the day before bounds it. A word for the precision that
# is not one of the units says nothing that can be bounded
COARSE = (("2026-02", "month", "2026-01-31T00:00:00Z"), ("2026", "year", "2025-12-31T00:00:00Z"),
          ("2026-02-14", "day", "2026-02-13T00:00:00Z"), ("2026-02-14T09:30:00Z", "day", "2026-02-14T00:00:00Z"),
          ("2026-02-14T09:30Z", "hour", "2026-02-14T09:00:00Z"),
          ("2026-02-14 09:30", "minute", "2026-02-13T00:00:00Z"),
          ("2026-02-14T09:30+02:00", "minute", "2026-02-13T00:00:00Z"),
          ("2026-02-14T09:30Z", "local time, zone not stated", None), ("2026-02-14", "as written", None),
          ("09:30", "minute", None), ("in the spring", "month", None), ("2026-02-30", "day", None))


def earlier(time, precision, standing="probable"):
    return incident(device=[device("d1", "WS1")], answers=answers(active_harm="yes"), finding=[
        finding("f1", "compromised", ["d1"], time="2026-03-03T10:00:00Z"),
        finding("f2", "compromised", ["d1"], standing, time=time, time_precision=precision)])


class ACoarseTimeStillBounds(unittest.TestCase):
    def test_by_the_start_of_what_it_states_or_not_at_all(self):
        for time, precision, expected in COARSE:
            with self.subTest(time=time, precision=precision):
                self.assertEqual(derive.earliest(record.Record(earlier(time, precision))), expected)

    def test_an_earlier_time_on_a_suspicion_counts(self):
        found = derive.earliest(record.Record(earlier("2026-02-14T09:30Z", "minute", "suspected")))
        self.assertEqual(found, "2026-02-14T09:30:00Z")

    def test_a_refuted_one_does_not(self):
        found = derive.earliest(record.Record(earlier("2026-02-14T09:30Z", "minute", "refuted")))
        self.assertEqual(found, "2026-03-03T10:00:00Z")


class ACoarseTimeStillBoundsLint(test_lint.Base):
    def test_i26_a_suspected_time_is_not_left_out(self):
        self.time("f1", "2026-03-03T10:00:00Z")
        self.time("f2", "2026-02-14T09:30:00Z")
        next(f for f in self.data["finding"] if f["id"] == "f2")["standing"] = "suspected"
        self.plan["earliest_compromise"] = "2026-03-03T10:00:00Z"
        next(s for s in self.plan["steps"] if s["id"] == test_lint.RESTORE)["restore_before"] = "2026-03-03T10:00:00Z"
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I26 ") and "2026-02-14T09:30:00Z" in p], found)

    def test_i26_a_bound_that_leaves_it_out(self):
        for time, precision, expected in COARSE:
            with self.subTest(time=time, precision=precision):
                self.setUp()
                self.time("f1", "2026-03-03T10:00:00Z")
                self.time("f2", time)
                next(f for f in self.data["finding"] if f["id"] == "f2")["time_precision"] = precision
                self.plan["earliest_compromise"] = "2026-03-03T10:00:00Z"
                for step in self.plan["steps"]:
                    if "restore_before" in step and step["id"] == test_lint.RESTORE:
                        step["restore_before"] = "2026-03-03T10:00:00Z"
                found = self.problems()
                self.assertTrue([p for p in found if p.startswith("I26 ") and str(expected) in p], found)
                self.plan["earliest_compromise"] = expected
                next(s for s in self.plan["steps"] if s["id"] == test_lint.RESTORE)["restore_before"] = expected
                # with no bound the hand-written plan still lacks the person's choice
                left = [p for p in self.problems() if p.startswith("I26 ")]
                self.assertEqual(len(left), 0 if expected else 1, left)

def restoring(**more):
    data = compromised()
    data["answers"].update(answers(backups_clean="yes"))
    data["finding"][0].update(more)
    return data


# whatever says something was done to the environment, and so could be where it all began
TIMELESS = ("compromised", "credential-exposed", "malicious", "persistence-present", "config-changed",
            "data-accessed", "data-exfiltrated", "data-impacted", "executed")


def timeless(kind, standing="suspected"):
    return incident(device=[device("d1", "WS1")], answers=answers(active_harm="yes"), finding=[
        finding("f1", "compromised", ["d1"], time="2026-03-03T10:00:00Z"), finding("f2", kind, ["d1"], standing)])


class ACompromiseWithNoTimeLeavesNoBound(unittest.TestCase):
    def test_any_that_is_not_refuted(self):
        for kind in TIMELESS:
            with self.subTest(kind):
                self.assertIsNone(derive.earliest(record.Record(timeless(kind))))
                self.assertEqual(derive.earliest(record.Record(timeless(kind, "refuted"))), "2026-03-03T10:00:00Z")

    def test_a_relation_is_none(self):
        for kind in ("logged-on", "connected", "on"):
            with self.subTest(kind):
                self.assertEqual(derive.earliest(record.Record(timeless(kind))), "2026-03-03T10:00:00Z")


class ACompromiseWithNoTimeLeavesNoBoundLint(test_lint.Base):
    def test_i26(self):
        self.time("f1", "2026-03-03T10:00:00Z")
        for kind in TIMELESS:
            with self.subTest(kind):
                self.finding("f9", kind, [self.data["device"][0]["id"]], "suspected", time=None)
                made = lambda: lint._Plan(self.plan, record.Record(self.data), self.library).bound()
                self.assertIsNone(made())
                self.data["finding"][-1]["standing"] = "refuted"
                self.assertIsNotNone(made())
                self.data["finding"].pop()


class CleanBackupsStillNeedABound(Built):
    POINT = "decision:restore-point"
    RESTORED = f"restore-data@{WS}"

    def of_restoring(self, data):
        select = planning.SELECT + planning._default("compromised", "device", "restore-data")
        return self.of(data, library=self.other_library(select=select))

    def test_with_no_bound_a_person_chooses(self):
        found = self.of_restoring(restoring())
        self.assertIsNone(steps(found)[self.RESTORED]["restore_before"])
        self.assertIn(self.POINT, ancestors(found, self.RESTORED))
        decision = next(d for d in found["decisions"] if d["id"] == self.POINT)
        self.assertEqual((decision["decider"], decision["default"], decision["about"]),
                         ("system-owner", "do not proceed", [WS]))

    def test_with_a_bound_the_clean_backups_will_do(self):
        found = self.of_restoring(restoring(time="2026-03-03T10:00:00Z"))
        self.assertNotIn(self.POINT, [d["id"] for d in found["decisions"]])


class CleanBackupsStillNeedABoundLint(test_lint.Base):
    def test_i26_neither_a_bound_nor_a_decision(self):
        del next(f for f in self.data["finding"] if f["id"] == "f1")["time"]
        self.answer("backups_clean", "yes")
        self.plan["record_sha256"] = ""
        self.plan["earliest_compromise"] = None
        self.step(test_lint.RESTORE)["restore_before"] = None
        found = self.problems()
        self.assertEqual([p.split()[0] for p in found], ["I26"], found)
        self.assertIn(test_lint.RESTORE, found[0])


DISPUTE = f"decision:c:answer:{WS}"


def one_machine(function=None, **given):
    said = {"identity_plane_compromised": "no", "privileged_credential_exposed": "no",
            "management_plane_compromised": "no", "active_harm": "yes", **given}
    return incident(device=[device("d1", "WS1", **({"function": function} if function else {}))],
                    persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}],
                    finding=[finding("f1", "compromised", ["d1"]), finding("f2", "persistence-present", ["p1", "d1"])],
                    answers=answers(**{k: v for k, v in said.items() if v is not None}))


def directory(**more):
    data = one_machine("directory", **more)
    data["user"] = [{"id": "u1", "name": "m.ortiz", **BY}]
    data["finding"] += [finding("f3", "logged-on", ["u1", "d1"]), finding("f4", "credential-exposed", ["u1"])]
    return data


class WhatIsNeverSmall(Built):
    def one_step(self, data):
        return next(d for d in self.of(data)["decisions"] if d["id"] == "decision:scope-settled")["one_step"]

    def test_one_machine_with_everything_answered_is_small(self):
        self.assertTrue(self.one_step(one_machine()))

    def test_a_directory_or_management_device_is_not(self):
        for function in ("directory", "management"):
            data = one_machine(function)
            data["finding"] = [finding("f2", "persistence-present", ["p1", "d1"], "suspected")]
            self.assertFalse(self.one_step(data), function)

    def test_nor_is_it_with_the_management_plane_unknown(self):
        self.assertFalse(self.one_step(one_machine(management_plane_compromised=None)))

    def test_a_compromised_directory_with_the_identity_plane_said_clean_is_a_contradiction(self):
        found = self.of(directory())
        self.assertEqual([c["id"] for c in found["contradictions"]], [DISPUTE.removeprefix("decision:")])
        reset = "reset-credential@user:m.ortiz"
        self.assertLessEqual({DISPUTE, "decision:identity-plane"}, ancestors(found, reset))
        self.assertIn(DISPUTE, ancestors(found, f"remove-scheduled-task@{TASK}"))
        # whether to cut the machine off is not what is in doubt
        self.assertNotIn(DISPUTE, ancestors(found, ISOLATE))

    def test_no_contradiction_without_the_answer_no(self):
        self.assertEqual(self.of(directory(identity_plane_compromised=None))["contradictions"], [])


class WhatIsNeverSmallLint(test_lint.Base):
    def directory(self):
        self.data["device"][0]["function"] = "directory"
        self.answer("identity_plane_compromised", "no")

    def test_i20_a_directory_or_management_device(self):
        for function in ("directory", "management"):
            self.setUp()
            self.data["user"], self.data["finding"] = [], [f for f in self.data["finding"] if f["id"] in ("f1", "f4")]
            self.data["device"][0]["function"] = function
            self.assertFalse(lint._Plan(self.plan, record.Record(self.data), self.library).small())

    def test_i20_the_management_plane_unknown(self):
        self.data["user"], self.data["finding"] = [], [f for f in self.data["finding"] if f["id"] in ("f1", "f4")]
        self.answer("identity_plane_compromised", "no")
        self.answer("privileged_credential_exposed", "no")
        made = lambda: lint._Plan(self.plan, record.Record(self.data), self.library)
        self.assertFalse(made().small())
        self.answer("management_plane_compromised", "no")
        self.assertTrue(made().small())

    def test_i21_the_dispute_is_listed_and_decided_first(self):
        self.directory()
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I21 ") and D in p], found)

IMPLIES_COMPROMISE = {**planning.RESPONSES,
                      "T1053.005": planning.response(implies=[("compromised", "device", "standing:observed")])}


def implied_directory():
    """Only a technique says the directory is compromised."""
    data = one_machine("directory")
    data["persistence"], data["finding"] = [], []
    data["technique"] = [{"id": "T1053.005", "standing": "observed", "platform": "Windows", "on": ["d1"], **BY}]
    return data


class ACompromiseATechniqueImpliesIsDisputedToo(Built):
    def test_the_contradiction_is_raised_and_decided_before_the_directory_is_changed(self):
        data, library = implied_directory(), self.other_library(responses=IMPLIES_COMPROMISE)
        found = self.of(data, library=library)
        self.assertEqual([c["id"] for c in found["contradictions"]], [DISPUTE.removeprefix("decision:")])
        self.assertIn(DISPUTE, [d["id"] for d in found["decisions"]])
        made = record.Record(data)
        self.assertEqual([c["kind"] for c in derive.contradictions(made, derive.implied(made, library))], ["answer"])
        # the rules take the answer as unknown
        self.assertIn(ISOLATE, steps(found))

    def test_i21_without_it(self):
        data, library = implied_directory(), self.other_library(responses=IMPLIES_COMPROMISE)
        found = self.of(data, library=library)
        found["contradictions"] = []
        lines = lint.problems(found, record.Record(data), library)
        self.assertTrue([p for p in lines if p.startswith("I21 ") and WS in p], lines)


ROTATE, RESET_MO = "rotate-directory-secrets@incident", "reset-credential@user:m.ortiz"
AGAIN = "rotate-directory-secrets-again@incident"


def identity(extra_devices=(), extra_findings=(), **more):
    """The identity plane is compromised; a user's credential is exposed and a workstation is compromised, and
    nothing says how the directory was taken."""
    data = incident(device=[device("d1", "WS1"), *extra_devices], user=[{"id": "u1", "name": "m.ortiz", **BY}],
                    finding=[finding("f1", "compromised", ["d1"]), finding("f3", "logged-on", ["u1", "d1"]),
                             finding("f4", "credential-exposed", ["u1"]), *extra_findings],
                    answers=answers(identity_plane_compromised="yes", active_harm="yes", data_left="yes"))
    return {**data, **more}


EXPOSED = "rotate-exposed-secrets@incident"


def exposed_account(name, kind=None, **more):
    data = identity(extra_findings=[finding("f9", "credential-exposed", ["u2"], "probable")])
    data["user"].append({"id": "u2", "name": name, **({"type": kind} if kind else {}), **BY, **more})
    return data


def observed(number, standing="observed"):
    return identity(technique=[{"id": number, "standing": standing, "platform": "Windows", **BY}])


def named(number, on, standing="observed", directory=False):
    """A technique only whoever is in the directory can have used, on these entities."""
    data = identity([device("d2", "DC1", function="directory")] if directory else [])
    data["technique"] = [{"id": number, "standing": standing, "platform": "Windows", "on": on, **BY}]
    return data


def found_by(number, about):
    return identity(extra_findings=[finding("f9", "compromised", about, "probable", technique=number)],
                    technique=[{"id": number, "standing": "observed", "platform": "Windows", "on": about,
                                "findings": ["f9"], **BY}])


def krbtgt_and(about, name="krbtgt", **more):
    data = exposed_account(name, "service", **(more or {"domain": "EXAMPLE"}))
    data["finding"][-1]["about"] = ["u2", *about]
    return data


SID_502 = "S-1-5-21-1004336348-1177238915-682003330-502"
# how the directory service's own account is told: by its own name, in ASCII, with a domain or relative id 502
THE_DIRECTORYS_OWN = {
    "with a domain": krbtgt_and(["u1"]),
    "with the domain in the name": krbtgt_and(["u1"], "EXAMPLE\\krbtgt", uid="k1"),
    "by its relative id": krbtgt_and(["u1"], "KRBTGT", uid=SID_502),
    "of a read-only controller": krbtgt_and(["u1"], "krbtgt_20111", domain="EXAMPLE"),
}
NOT_THE_DIRECTORYS_OWN = {
    "neither a domain nor a relative id": krbtgt_and(["u1"], uid="k1"),
    "only an alias": krbtgt_and(["u1"], "kt", domain="EXAMPLE", aliases=["EXAMPLE\\krbtgt"]),
    "a local account at a host": krbtgt_and(["u1"], "krbtgt@ws1", domain="EXAMPLE"),
    "a local account of this machine": krbtgt_and(["u1"], ".\\krbtgt", uid="k1"),
    "a sign that only folds to the letter": krbtgt_and(["u1"], "\u212arbtgt", domain="EXAMPLE"),
    "another relative id": krbtgt_and(["u1"], uid=SID_502[:-3] + "1502"),
    "a bare number for an id": krbtgt_and(["u1"], uid="502"),
    "another name with that relative id": krbtgt_and(["u1"], "kt", uid=SID_502),
}


# each is, by itself, a way into the identity plane
FOOTHOLDS = {
    "an exposed administrator": exposed_account("root.kline", "admin"),
    "an exposed break-glass account": exposed_account("glass", "break-glass"),
    "a compromised management device": identity([device("d2", "MGMT1", function="management")],
                                                [finding("f9", "compromised", ["d2"], "probable")]),
    "replication observed, by an account that is contained": named("T1003.006", ["u1"]),
    "a forged ticket observed for an account that is contained": named("T1558.001", ["u1"]),
    "a forged service ticket found, naming the account": found_by("T1558.002", ["u1"]),
    "the directory's own account exposed with the account that replicated it": krbtgt_and(["u1"]),
    "an administrator that only has the alias": exposed_account("root.kline", "admin", aliases=["EXAMPLE\\krbtgt"]),
    "a local administrator that is called that": exposed_account("krbtgt@ws1", "admin"),
}
NOT_FOOTHOLDS = {
    "an ordinary service account": exposed_account("backup-svc", "service"),
    "a suspected exposure": identity(extra_findings=[finding("f9", "credential-exposed", ["u2"], "suspected")],
                                     user=[{"id": "u1", "name": "m.ortiz", **BY},
                                           {"id": "u2", "name": "root.kline", "type": "admin", **BY}]),
    "a suspected technique": named("T1003.006", ["u1"], "suspected"),
    "replication observed, naming nothing": observed("T1003.006"),
    "a forged ticket observed, naming nothing": observed("T1558.001"),
    "replication observed on a workstation": named("T1003.006", ["d1"]),
    "a forged ticket found on a workstation": found_by("T1558.001", ["d1"]),
    "replication observed on a directory nothing contains": named("T1003.006", ["d2"], directory=True),
    "the directory's own account exposed, and nothing else": exposed_account("krbtgt", "service", domain="EXAMPLE"),
    # however it is written, an account of that name is nothing to contain
    "replication that names only an account of that name": {**exposed_account("krbtgt"),
                                                           "technique": named("T1003.006", ["u2"])["technique"]},
    "the directory's own account as an administrator": exposed_account("krbtgt", "admin"),
}


class WhatIsAFootholdOnTheIdentityPlane(Built):
    def test_each_of_these_is_one(self):
        for what, data in FOOTHOLDS.items():
            with self.subTest(what):
                found = self.of(data)
                self.assertNotIn(FOOTHOLD, [d["id"] for d in found["decisions"]])
                self.assertLessEqual({ROTATE, RESET_MO, EXPOSED}, set(steps(found)))

    def test_and_these_are_none(self):
        for what, data in NOT_FOOTHOLDS.items():
            with self.subTest(what):
                found = self.of(data)
                # the account is not reset; the rotations of the directory's secrets are held behind the decision
                self.assertNotIn(RESET_MO, steps(found))
                for held in (ROTATE, AGAIN, EXPOSED):
                    self.assertIn(FOOTHOLD, ancestors(found, held), held)
                self.assertIn(ROTATE, ancestors(found, AGAIN))

    def test_which_account_is_the_directorys_own(self):
        for expected, cases in ((False, THE_DIRECTORYS_OWN), (True, NOT_THE_DIRECTORYS_OWN)):
            for what, data in cases.items():
                with self.subTest(what):
                    found = self.of(data)
                    self.assertEqual(FOOTHOLD in [d["id"] for d in found["decisions"]], expected)
                    made = lint._Plan(found, record.Record(data), self.library)
                    self.assertEqual(made.plane_foothold_missing(), expected)

    def test_the_linter_says_the_same_on_its_own(self):
        def missing(data):
            return lint._Plan(self.of(data), record.Record(data), self.library).plane_foothold_missing()

        for what, data in FOOTHOLDS.items():
            with self.subTest(what):
                self.assertFalse(missing(data))
        for what, data in NOT_FOOTHOLDS.items():
            with self.subTest(what):
                self.assertTrue(missing(data))

    def test_the_linter_holds_the_rotation_of_what_left_behind_the_stop(self):
        data = identity()
        found = self.of(data)
        found["edges"] = [e for e in found["edges"] if e["from"] != FOOTHOLD or e["to"] not in (EXPOSED, "group:resets")]
        for step in found["steps"]:
            step["after"] = sorted({e["from"] for e in found["edges"] if e["to"] == step["id"]})
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I22 ") and EXPOSED in p], lines)


class NothingIsVerifiedDeadThatWasNeverReset(Built):
    CHECK = "verify-credential-dead@user:m.ortiz"

    def test_it_waits_for_the_foothold(self):
        found = self.of(identity())
        self.assertNotIn(RESET_MO, steps(found))
        self.assertIn(FOOTHOLD, ancestors(found, self.CHECK))

    def test_the_linter(self):
        data = identity()
        found = self.of(data)
        found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (FOOTHOLD, self.CHECK)]
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I22 ") and self.CHECK in p], lines)


class NoFootholdOnTheIdentityPlane(Built):
    def classes(self, found):
        return {c for s in found["steps"] for c in self.library.actions[s["action"]].classes}

    def test_nothing_is_reset_and_the_plan_goes_back_to_the_hunt(self):
        found = self.of(identity())
        # only the rotations are still to be done (what the data that left holds, and the directory's own secrets, which
        # a forged ticket outlives), and only once the foothold is dealt with
        self.assertEqual(sorted(s["id"] for s in found["steps"]
                                if "credential-reset" in self.library.actions[s["action"]].classes),
                         sorted([EXPOSED, ROTATE]))
        for held in (EXPOSED, ROTATE, AGAIN):
            self.assertIn(FOOTHOLD, ancestors(found, held))
        self.assertIs(found["return_to_hunt"], True)
        decision = next(d for d in found["decisions"] if d["id"] == FOOTHOLD)
        self.assertEqual((decision["decider"], decision["default"]), ("incident-lead", "do not proceed"))
        self.assertIn("hunt@technique:T1003", ancestors(found, FOOTHOLD))
        self.assertIn(FOOTHOLD, ancestors(found, HANDOVER))
        # what is certain is still contained, at once
        self.assertNotIn(FOOTHOLD, ancestors(found, ISOLATE))
        self.assertTrue({RESET_MO} <= {u["step"] for u in found["unmet"]})
        self.assertFalse({ROTATE, AGAIN} & {u["step"] for u in found["unmet"]})
        self.assertIn(EXPOSED, ancestors(found, "verify-rotation@incident"))
        text = render.markdown(found)
        self.assertIn("Go back to the hunt", text.split("## Before you start")[1].split("##")[1])

    def test_with_nothing_to_contain_either(self):
        found = self.of(nothing_to_contain(identity_plane_compromised="yes"))
        self.assertEqual({s["id"] for s in found["steps"] if "credential-reset" in self.library.actions[s["action"]].classes}
                         - {ROTATE}, set())
        self.assertIs(found["return_to_hunt"], True)

    def test_a_foothold_on_the_identity_plane_is_planned_as_before(self):
        directory = identity([device("d2", "DC1", function="directory")], [finding("f9", "compromised", ["d2"])])
        admin = identity(extra_findings=[finding("f9", "compromised", ["u2"])])
        admin["user"].append({"id": "u2", "name": "root.kline", "type": "admin", **BY})
        planted = identity(extra_findings=[finding("f9", "persistence-present", ["p9"])],
                           persistence=[{"id": "p9", "kind": "app-consent", "name": "x", "on": "u1", **BY}])
        for data in (directory, admin, planted):
            found = self.of(data)
            self.assertIn(ROTATE, steps(found))
            self.assertIn("group:containment", ancestors(found, ROTATE))
            self.assertIs(found["return_to_hunt"], False)
            self.assertNotIn(FOOTHOLD, [d["id"] for d in found["decisions"]])

    def test_the_linter(self):
        data = identity()
        good = self.of(data)

        def refused(invariant, change):
            found = json.loads(json.dumps(good))
            change(found)
            lines = lint.problems(found, record.Record(data), self.library)
            self.assertTrue([p for p in lines if p.startswith(invariant + " ")], lines)

        def add(sid):
            name, target = sid.split("@")
            action = self.library.actions[name]

            def change(found):
                found["steps"].append({**steps(found)[HANDOVER], "id": sid, "action": name, "target": target,
                                       **{k: getattr(action, k) for k in lint.LABELS}})
            return change

        refused("I22", add(RESET_MO))

        def dropped(sid):
            def change(found):
                found["steps"] = [s for s in found["steps"] if s["id"] != sid]
                found["edges"] = [e for e in found["edges"] if sid not in (e["from"], e["to"])]
            return change

        refused("I22", dropped(ROTATE))
        refused("I22", dropped(AGAIN))

        def no_decision(found):
            found["decisions"] = [d for d in found["decisions"] if d["id"] != FOOTHOLD]
            found["edges"] = [e for e in found["edges"] if FOOTHOLD not in (e["from"], e["to"])]

        refused("I22", no_decision)
        refused("I19", lambda found: found["edges"].remove(next(
            e for e in found["edges"] if e["to"] == FOOTHOLD and e["from"].startswith("hunt@"))))
        refused("I19", lambda found: found.update(return_to_hunt=False))


if __name__ == "__main__":
    unittest.main()
