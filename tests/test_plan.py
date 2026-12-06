import ast
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import example
import planning
from attackclear import lint, order, plan, record, render
from attackclear.graph import Graph
from attackclear.model import ModuleRejected, PlanConflict, PlanRejected

REPO = Path(__file__).resolve().parent.parent
TASK = r"persistence:scheduled-task/\exampleupdater@fs-02"
WS, FS = "device:ws-0142", "device:fs-02"
SCOPE = "decision:scope-settled"
ENDPOINT = "endpoint:updates.example.net"
BINDING = """[action.isolate-host]
how = "Press the invented button."
approver = "platform team"
automated = false

[[protected]]
kind = "device"
name = "FS-02"
why = "The file server responders work from."
"""


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.library = planning.library(cls.tmp.name, bindings={"lab": BINDING})

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def made(self, change=None):
        data = example.record()
        if change:
            change(data)
        return record.Record(data)

    def build(self, change=None, library=None, **more):
        found = plan.build(self.made(change), library or self.library, **more)
        self.assertEqual(lint.problems(found, self.made(change), library or self.library), [])
        return found

    def other_library(self, **more):
        return planning.library(tempfile.mkdtemp(dir=self.tmp.name), **more)


def steps(found):
    return {s["id"]: s for s in found["steps"]}


def ancestors(found, node):
    before = {}
    for edge in found["edges"]:
        before.setdefault(edge["to"], set()).add(edge["from"])
    seen, waiting = set(), [node]
    while waiting:
        for other in before.get(waiting.pop(), ()):
            if other not in seen:
                seen.add(other)
                waiting.append(other)
    return seen


def answered(**answers):
    def change(data):
        for question, value in answers.items():
            data["answers"].update({question: value, f"{question}_by": "a"})
    return change


class Building(Base):
    def test_the_example(self):
        found = self.build()
        self.assertEqual((found["schema"], found["record_id"], found["strategy"], found["record_confirmed"]),
                         ("clear-plan/1", "INC-0001", "contain-first", False))
        self.assertEqual(found["record_sha256"], record.sha256(example.record()))
        self.assertEqual(found["content_sha256"], self.library.content_hash())
        self.assertEqual(found["attack_version"], "20.1")
        self.assertEqual(found["sha256"], plan.plan_sha256(found))
        group = next(g for g in found["groups"] if g["id"] == "containment")
        # the contradiction about the machines and adm.kline holds those steps out while harm may be active
        self.assertIn("disable-account@user:m.ortiz", group["members"])
        self.assertIn(f"isolate-host@{WS}", [r["step"] for r in group["held_out"]])
        self.assertEqual(group["if_not_at_once"]["order"][0]["tier"], "identity")
        self.assertEqual(found["repeated"], ["reset-credential@user:m.ortiz"])
        self.assertIn(f"capture-volatile@{WS}", ancestors(found, f"rebuild-host@{WS}"))
        self.assertIn(SCOPE, ancestors(found, f"remove-scheduled-task@{TASK}"))
        self.assertEqual(steps(found)[f"rebuild-host@{WS}"]["gate"], "two-person")
        self.assertTrue(found["contradictions"] and found["unknowns"] and found["stop"])
        self.assertEqual(sorted(found["handover"]), ["assess", "harden", "hunt", "if_confirmed", "open_research",
                                                    "temporary", "temporary_with_no_lift"])
        self.assertEqual(found["earliest_compromise"], "2026-03-03T10:12:44Z")
        self.assertEqual(found["standing"]["weakest"], "drafted")
        self.assertIn({"kind": "cautious", "question": "active_harm", "assumed": "yes"}, found["assumptions"])
        self.assertTrue([a for a in found["assumptions"] if a["kind"] == "inferred"])
        step = steps(found)[f"isolate-host@{WS}"]
        self.assertEqual(step["status"], "drafted")
        self.assertEqual(step["evidence"]["f2"], ["S4:L2", "S4:L8"])

    def test_the_contract_s_keys(self):
        from attackclear import __version__
        found = self.build()
        self.assertEqual((found["library"], found["version"]), ("clear", __version__))
        self.assertEqual(plan.plan_sha256(found), found["sha256"])

    def test_action_effect_is_the_effect_of_each_step(self):
        found = self.build()
        for step in found["steps"]:
            self.assertIn(step["action_effect"], ("read-only", "changes", "destructive"))
            self.assertEqual(step["action_effect"], step["effect"], step["id"])
        self.assertEqual({s["action_effect"] for s in found["steps"]} - {"read-only"} != set(), True)

    def test_confirmed_or_not(self):
        found = self.build()
        confirm = "confirm-record@incident"
        self.assertIsNone(steps(found)[confirm]["done"])
        for step in found["steps"]:
            if step["effect"] != "read-only":
                self.assertIn(confirm, ancestors(found, step["id"]), step["id"])
        sha = record.sha256(example.record())
        found = self.build(confirmed={"record_sha256": sha, "by": "responder-two", "date": "2026-03-03"})
        self.assertTrue(found["record_confirmed"])
        self.assertEqual(steps(found)[confirm]["done"], {"by": "responder-two"})
        with self.assertRaisesRegex(PlanRejected, "another record"):
            self.build(confirmed={"record_sha256": "0" * 64, "by": "a", "date": "2026-03-03"})

    def test_the_binding(self):
        found = self.build(binding_name="lab")
        by_id = steps(found)
        self.assertEqual(by_id[f"isolate-host@{WS}"]["how"]["how"], "Press the invented button.")
        self.assertIsNone(by_id[f"rebuild-host@{WS}"]["how"])
        self.assertIn("rebuild-host", found["missing_here"])
        self.assertNotIn("isolate-host", found["missing_here"])
        self.assertEqual((found["binding"], found["binding_sha256"]), ("lab", self.library.binding_hash("lab")))
        # protected: two people even where one would do, and the lock-out check
        self.assertEqual(by_id[f"isolate-host@{FS}"]["gate"], "two-person")
        self.assertEqual(by_id[f"isolate-host@{WS}"]["gate"], "approve")
        self.assertIn("lockout-check@incident", ancestors(found, f"isolate-host@{FS}"))
        # held out while harm may be active (the contradiction); all of one move when it is known not to be
        found = self.build(answered(active_harm="no"), binding_name="lab")
        self.assertEqual(next(g for g in found["groups"] if g["id"] == "containment")["gate"], "two-person")

    def test_a_protected_endpoint_is_blocked_by_two_and_after_a_lock_out_check(self):
        binding = '[[protected]]\nkind = "endpoint"\nname = "Updates.Example.net"\nwhy = "Our own update host."\n'
        library = self.other_library(bindings={"lab": binding})

        def seen(data):
            data["finding"].append({"id": "f9", "kind": "malicious", "about": ["e1"], "standing": "confirmed",
                                    "basis": "asserted", "by": "a"})

        found = self.build(seen, library=library, binding_name="lab")
        block = f"block-endpoint@{ENDPOINT}"
        self.assertEqual(steps(found)[block]["gate"], "two-person")
        self.assertIn("lockout-check@incident", ancestors(found, block))
        # and the linter says so on its own
        found["edges"] = [e for e in found["edges"] if e["from"] != "lockout-check@incident"]
        for step in found["steps"]:
            step["after"] = sorted({e["from"] for e in found["edges"] if e["to"] == step["id"]})
        next(s for s in found["steps"] if s["id"] == block)["gate"] = "approve"
        lines = lint.problems(found, self.made(seen), library)
        for invariant in ("I11 ", "I28 "):
            self.assertTrue([p for p in lines if p.startswith(invariant) and ENDPOINT in p], lines)

    def test_the_gate_table(self):
        action = self.library.actions
        for name, protected, expected in (("capture-volatile", False, "none"), ("isolate-host", False, "approve"),
                                          ("remove-scheduled-task", False, "two-person"),
                                          ("reset-credential", False, "two-person"),
                                          ("rebuild-host", False, "two-person"), ("isolate-host", True, "two-person"),
                                          ("capture-volatile", True, "two-person")):
            with self.subTest(name=name, protected=protected):
                self.assertEqual(plan.gate(action[name], protected), expected)

    def test_a_minimum_status_holds_what_is_below_it(self):
        found = self.build(min_status="reviewed")
        step = steps(found)[f"isolate-host@{WS}"]
        self.assertTrue(step["held"])
        self.assertIn(f"decision:held:isolate-host@{WS}", ancestors(found, f"isolate-host@{WS}"))
        found = self.build(min_status="drafted")
        self.assertFalse([s for s in found["steps"] if s["held"]])
        with self.assertRaises(ValueError):
            self.build(min_status="good")

    def test_rules_in_a_circle(self):
        extra = planning.toml_rules([planning.before("R40", "preserve-durable", "contain", "same"),
                                     planning.before("R41", "contain", "preserve-durable", "incident")])
        library = self.other_library(order=planning.ORDER + extra)
        with self.assertRaisesRegex(PlanConflict, "R4"):
            self.build(library=library)

    def test_no_rules_no_plan(self):
        with self.assertRaises(ModuleRejected):
            self.build(library=self.other_library(order=None))

    def test_the_hash_changes_with_a_standing(self):
        def lower(data):
            data["finding"][2]["standing"] = "suspected"

        self.assertNotEqual(self.build()["sha256"], self.build(lower)["sha256"])

    def test_a_done_action_that_no_step_is_for_is_said(self):
        def done(data):
            data["done"].append({"action": "restore-data", "target": "d1", "by": "a"})

        self.assertEqual(self.build(done)["done_unmatched"], [f"restore-data@{WS}"])


class NotServed(Base):
    """A plan the linter refuses is never returned: break the engine and see."""

    def broken(self, change, invariant, **more):
        real = order.apply

        def broken(*args, **kwargs):
            ordered = real(*args, **kwargs)
            change(ordered)
            return ordered

        with mock.patch.object(order, "apply", broken):
            with self.assertRaises(PlanRejected) as raised:
                plan.build(self.made(more.get("record")), self.library)
        self.assertIn(invariant, str(raised.exception))

    def drop(self, gone):
        """The same plan with the edges that gone(first, then) names left out."""
        def change(ordered):
            graph = Graph()
            for node in ordered.graph.nodes():
                graph.add(node)
            for edge in ordered.graph.edges():
                if not gone(edge["from"], edge["to"]):
                    graph.edge(edge["from"], edge["to"], edge["kind"], edge["rule"], edge["why"])
            ordered.graph = graph
        return change

    def test_an_edge_dropped(self):
        self.broken(self.drop(lambda a, b: b == f"rebuild-host@{WS}" and a == f"capture-volatile@{WS}"), "I04")

    def test_reset_before_containment(self):
        self.broken(self.drop(lambda a, b: a == f"isolate-host@{WS}"), "I05")

    def test_r04_isolation_made_to_wait_for_memory_while_harm_may_be_active(self):
        def change(ordered):
            ordered.graph.edge(f"capture-volatile@{WS}", f"isolate-host@{WS}", "rule", "R99", "x")

        self.broken(change, "I19")

    def test_r07_a_wrong_order_of_tiers(self):
        def change(ordered):
            tiers = ordered.groups[0]["if_not_at_once"]["order"]
            tiers.reverse()

        self.broken(change, "I18")

    def test_r07_rules_that_give_no_order(self):
        def change(ordered):
            del ordered.groups[0]["if_not_at_once"]

        self.broken(change, "I18")

    def test_r12_settled_in_one_step_in_an_incident_that_is_not_small(self):
        def change(ordered):
            next(d for d in ordered.decisions if d["id"] == SCOPE)["one_step"] = True
            self.drop(lambda a, b: b == SCOPE)(ordered)

        self.broken(change, "I20")

    def test_a_missing_containment_group(self):
        self.broken(self.drop(lambda a, b: a == "group:containment"), "I09")


class WholeCoverage(Base):
    def test_data_that_left(self):
        found = self.build(answered(data_left="yes"))
        self.assertIn("preserve-service-logs@incident", ancestors(found, "establish-data-left@incident")
                      | {"preserve-service-logs@incident"})
        self.assertIn("decision:notification", ancestors(found, "hand-over@incident"))
        self.assertIn("rotate-exposed-secrets@incident", steps(found))

    def test_scope_first_with_harm_known_not_active(self):
        def change(data):
            data.update(strategy="scope-first", strategy_by="a", strategy_why="w")
            answered(active_harm="no")(data)

        found = self.build(change)
        self.assertIn("hunt@technique:T1021.001", ancestors(found, f"isolate-host@{WS}"))

    def test_a_restore_says_what_its_point_must_be_earlier_than(self):
        select = planning.SELECT + planning._default("compromised", "device", "restore-data") \
            + planning._default("compromised", "device", "choose-restore-point")
        extra = planning.toml_rules([
            planning.before("R40", "remove", "restore", "on"), planning.before("R41", "rebuild", "restore", "same")])
        library = self.other_library(select=select, order=planning.ORDER + extra)
        found = self.build(library=library)
        self.assertEqual(steps(found)[f"restore-data@{WS}"]["restore_before"], "2026-03-03T10:12:44Z")


class IdentityAndVerification(Base):
    """R10 and R15, built."""

    def test_a_compromised_identity_plane_is_cleaned_then_rotated(self):
        def taken(data):
            example.entry(data, "user", "u2")["type"] = "admin"
            data["finding"].append({"id": "f9", "kind": "compromised", "about": ["u2"], "standing": "probable",
                                    "basis": "asserted", "by": "a"})
            answered(identity_plane_compromised="yes")(data)

        found = self.build(taken)
        by_id = steps(found)
        self.assertEqual(by_id["rotate-directory-secrets@incident"]["gate"], "two-person")
        for reset in (s for s in by_id if s.startswith("reset-credential@")):
            before = ancestors(found, reset)
            self.assertIn("decision:identity-plane", before)
            self.assertIn(f"remove-scheduled-task@{TASK}", before)
        self.assertIn("verify-rotation@incident", ancestors(found, f"return-to-service@{WS}"))

    def test_the_incidents_verification_is_waited_for_whether_or_not_a_rule_says_so(self):
        found = planning.toml_rules([r for r in planning.RULES if r["id"] != "R28"])
        made = self.build(answered(data_left="yes"), library=self.other_library(order=found))
        for sid in (f"return-to-service@{WS}", f"return-to-service@{FS}"):
            self.assertIn("verify-rotation@incident", ancestors(made, sid))

    def test_rules_without_the_identity_decision_are_not_served(self):
        found = planning.toml_rules([r for r in planning.RULES if r["id"] != "R10"])
        with self.assertRaisesRegex(PlanRejected, "I22"):
            self.build(library=self.other_library(order=found))


class SmallIncident(Base):
    """docs/decisions.md R12: one machine, then a hunt result showing spread."""

    def small(self, data):
        data.clear()
        data.update({
            "schema": "clear-record/1", "id": "INC-0004", "author": "a",
            "device": [{"id": "d1", "hostname": "WS-0142", "basis": "asserted", "by": "a"}],
            "persistence": [{"id": "p1", "kind": "scheduled-task", "name": "ExampleUpdater", "on": "d1",
                             "basis": "asserted", "by": "a"}],
            "finding": [{"id": "f1", "kind": "compromised", "about": ["d1"], "standing": "confirmed",
                         "basis": "asserted", "by": "a"},
                        {"id": "f2", "kind": "persistence-present", "about": ["p1", "d1"], "standing": "confirmed",
                         "basis": "asserted", "by": "a"}],
            "technique": [{"id": "T1059.001", "standing": "observed", "platform": "Windows", "on": ["d1"],
                           "basis": "asserted", "by": "a"}],
            "answers": {"identity_plane_compromised": "no", "identity_plane_compromised_by": "a",
                        "privileged_credential_exposed": "no", "privileged_credential_exposed_by": "a",
                        "management_plane_compromised": "no", "management_plane_compromised_by": "a"}})

    def spread(self, data):
        self.small(data)
        data["device"].append({"id": "d2", "hostname": "FS-02", "basis": "asserted", "by": "a"})
        data["finding"].append({"id": "f3", "kind": "compromised", "about": ["d2"], "standing": "probable",
                                "basis": "asserted", "by": "a"})

    def test_settled_in_one_step_until_a_hunt_shows_spread(self):
        responses = {**planning.RESPONSES, "T1059.001": planning.response(locate=["T1486"])}
        library = self.other_library(responses=responses)
        found = self.build(self.small, library=library)
        decision = next(d for d in found["decisions"] if d["id"] == SCOPE)
        self.assertEqual((decision["one_step"], decision["decider"]), (True, "incident-lead"))
        self.assertNotIn("hunt@technique:T1486", ancestors(found, SCOPE))
        self.assertIn(SCOPE, ancestors(found, f"remove-scheduled-task@persistence:scheduled-task/exampleupdater@ws-0142"))

        again = self.build(self.spread, library=library)
        decision = next(d for d in again["decisions"] if d["id"] == SCOPE)
        self.assertFalse(decision["one_step"])
        self.assertIn("hunt@technique:T1486", ancestors(again, SCOPE))
        # the old plan is refused against the new record
        refused = {p.split()[0] for p in lint.problems(found, self.made(self.spread), library)}
        self.assertLessEqual({"I15", "I19", "I20"}, refused)


class DisputedDevice(Base):
    def test_a_person_s_doubt_about_a_server_holds_the_task_removed_from_it(self):
        def doubt(data):
            data["contradiction"].append({"between": ["d2"], "why": "Which file server is it?", "by": "a"})
        found = self.build(doubt)
        for sid in (f"remove-scheduled-task@{TASK}", f"isolate-host@{FS}"):
            self.assertIn("decision:c:listed:d2", ancestors(found, sid), sid)


class Partial(Base):
    """The example has a contradiction about both machines and one account, and harm is not known to be off."""

    def test_built_and_linted(self):
        found = self.build()
        group = next(g for g in found["groups"] if g["id"] == "containment")
        held = [r["step"] for r in group["held_out"]]
        self.assertEqual(held, ["disable-account@user:adm.kline", f"isolate-host@{FS}", f"isolate-host@{WS}",
                                "revoke-sessions@user:adm.kline"])
        self.assertIn("disable-account@user:m.ortiz", group["members"])
        self.assertTrue(group["partial"])
        for sid in held:
            self.assertIsNone(steps(found)[sid]["group"])
        text = render.markdown(found)
        top = text.split("## Wave 0")[0]
        self.assertIn("Containment is partial", top)
        for sid in held:
            self.assertIn(sid, top)

    def test_a_minimum_status_does_not_hold_a_step_out(self):
        found = self.build(answered(active_harm="yes"), min_status="reviewed")
        group = next(g for g in found["groups"] if g["id"] == "containment")
        self.assertIn("disable-account@user:m.ortiz", group["members"])
        for member in group["members"]:
            self.assertIn("decision:held:disable-account@user:m.ortiz", ancestors(found, member))


class ActiveHarm(Base):
    def test_unsure_is_active_and_isolation_does_not_wait(self):
        for value in (None, "yes"):
            found = self.build(answered(active_harm=value) if value else None)
            self.assertNotIn(f"capture-volatile@{WS}", ancestors(found, f"isolate-host@{WS}"))
        found = self.build(answered(active_harm="no"))
        self.assertIn(f"capture-volatile@{WS}", ancestors(found, f"isolate-host@{WS}"))

    def test_scope_first_is_not_applied_while_harm_may_be_active_and_the_plan_says_so(self):
        def scope_first(data):
            data.update(strategy="scope-first", strategy_by="a", strategy_why="w")

        found = self.build(scope_first)
        self.assertFalse([n for n in ancestors(found, f"isolate-host@{WS}") if n.startswith("hunt@")
                          and "decision" not in n])
        self.assertTrue([a for a in found["assumptions"] if a["kind"] == "strategy"])


def shuffled(seed):
    def change(data):
        for value in data.values():
            if isinstance(value, list):
                random.Random(seed).shuffle(value)
    return change


class Deterministic(Base):
    """The same record and library give the same bytes."""

    def test_twice_and_whatever_the_order_of_the_tables(self):
        first = plan.dumps(self.build(binding_name="lab"))
        self.assertEqual(plan.dumps(self.build(binding_name="lab")), first)
        for seed in range(20):
            self.assertEqual(plan.dumps(self.build(shuffled(seed), binding_name="lab")), first, seed)
        self.assertEqual(json.loads(first)["sha256"], plan.plan_sha256(json.loads(first)))
        self.assertTrue(first.endswith("}\n"))
        self.assertNotIn(str(self.library.data_dir), first)

    def test_across_processes_with_other_hash_seeds_and_places(self):
        program = ("import sys, tomllib\n"
                   "sys.path[:0] = [sys.argv[1], sys.argv[1] + '/tests']\n"
                   "import example\n"
                   "from attackclear import plan, record, render\n"
                   "from attackclear.library import Library\n"
                   "found = plan.build(record.Record(example.record()), Library(sys.argv[2]), min_status='reviewed')\n"
                   "sys.stdout.write(plan.dumps(found) + render.markdown(found))\n")
        seen = set()
        for seed in ("0", "1", "2", "31337", "424242"):
            library = self.other_library()          # another folder each time
            done = subprocess.run([sys.executable, "-c", program, str(REPO), str(library.data_dir)],
                                  capture_output=True, check=True, cwd=self.tmp.name,
                                  env={**os.environ, "PYTHONHASHSEED": seed, "TZ": f"Etc/GMT+{int(seed) % 12}",
                                       "PYTHONDONTWRITEBYTECODE": "1"})
            seen.add(done.stdout)
        self.assertEqual(len(seen), 1)
        self.assertIn(b"clear-plan/1", seen.pop())

    def test_the_planner_has_no_clock_no_chance_and_no_environment(self):
        for name in ("rules", "graph", "select", "order", "lint", "plan", "render", "derive", "record"):
            tree = ast.parse((REPO / "attackclear" / f"{name}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    roots = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                    for root in roots:
                        self.assertNotIn(root.split(".")[0],
                                         ("random", "time", "uuid", "secrets", "os", "socket", "llm"), name)
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, ("now", "utcnow", "today", "environ", "getenv"), name)


if __name__ == "__main__":
    unittest.main()
