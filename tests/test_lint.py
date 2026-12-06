import ast
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import planning
from attackclear import derive, lint, procedure, record

HERE = Path(__file__).resolve().parent
PLANS = HERE / "fixtures" / "plans"

D, U = "device:ws-0142", "user:m.ortiz"
P = "persistence:scheduled-task/exampleupdater@ws-0142"
OPEN, TEST, CONFIRM = ("open-responder-channel@incident", "test-responder-access@incident",
                       "confirm-record@incident")
CAP, IMG, KEEP = f"capture-volatile@{D}", f"image-disk@{D}", f"preserve-artefact@{P}"
HUNT, ISO, DIS = "hunt@technique:T1021.001", f"isolate-host@{D}", f"disable-account@{U}"
RESET, REMOVE, REBUILD = f"reset-credential@{U}", f"remove-scheduled-task@{P}", f"rebuild-host@{D}"
POINT, RESTORE, RETURN = f"choose-restore-point@{D}", f"restore-data@{D}", f"return-to-service@{D}"
GROUP, SCOPE, UNSURE = "group:containment", "decision:scope-settled", "decision:unconfirmed"
IDENT = "decision:identity-plane"
AGAIN = "rotate-directory-secrets-again@incident"
GONE, DEAD, CLEAN = f"verify-absent@{P}", f"verify-credential-dead@{U}", f"verify-clean-host@{D}"
ROTATE, ROTATED = "rotate-directory-secrets@incident", "verify-rotation@incident"
REVOKE, LOGS = f"revoke-sessions@{U}", f"preserve-logs@{D}"
PATH, LIFT, MONITOR = "check-clean-admin-path@incident", f"lift-isolation@{D}", f"monitor-entity@{D}"
RESETS = "group:resets"


def rewave(plan):
    """Put every node of a plan changed by hand in a wave after all that precedes it."""
    ends = {g["id"]: {"wave": g["done_wave"]} for g in plan["groups"]}
    nodes = {**{s["id"]: s for s in plan["steps"]}, **{d["id"]: d for d in plan["decisions"]},
             **{f"group:{g['id']}": g for g in plan["groups"]},
             **{f"group:{name}:done": end for name, end in ends.items()}}
    for _ in nodes:
        for edge in plan["edges"]:
            if nodes[edge["to"]]["wave"] <= nodes[edge["from"]]["wave"]:
                nodes[edge["to"]]["wave"] = nodes[edge["from"]]["wave"] + 1
    for group in plan["groups"]:
        group["done_wave"] = ends[group["id"]]["wave"]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.library = planning.library(cls.tmp.name, bindings={"lab": '[[protected]]\nkind = "device"\n'
                                                                      'name = "LOG-01"\nwhy = "Logs."\n'})

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.data = tomllib.loads((PLANS / "record.toml").read_text(encoding="utf-8"))
        self.plan = json.loads((PLANS / "valid.json").read_text(encoding="utf-8"))

    # --- changing the plan ---

    def step(self, sid):
        return next(s for s in self.plan["steps"] if s["id"] == sid)

    def decision(self, did):
        return next(d for d in self.plan["decisions"] if d["id"] == did)

    def _after(self):
        for step in self.plan["steps"]:
            step["after"] = sorted({e["from"] for e in self.plan["edges"] if e["to"] == step["id"]})

    def drawn(self, first, then):
        """The edge that holds first before then: the one between them, else the one through their groups' nodes."""
        if any((e["from"], e["to"]) == (first, then) for e in self.plan["edges"]):
            return first, then
        member = {m: g["id"] for g in self.plan["groups"] for m in g["members"]}
        return (f"group:{member[first]}:done" if first in member else first,
                f"group:{member[then]}" if then in member else then)

    def drop(self, first, then):
        first, then = self.drawn(first, then)
        kept = [e for e in self.plan["edges"] if (e["from"], e["to"]) != (first, then)]
        self.assertNotEqual(len(kept), len(self.plan["edges"]), (first, then))
        self.plan["edges"] = kept
        self._after()

    def cut(self, first, step=RESET):
        """Drop what is before a reset, there and before the approval of its group."""
        self.drop(first, step)
        if any((e["from"], e["to"]) == (first, RESETS) for e in self.plan["edges"]):
            self.drop(first, RESETS)

    def take_out(self, *ids):
        self.plan["steps"] = [s for s in self.plan["steps"] if s["id"] not in ids]
        self.plan["edges"] = [e for e in self.plan["edges"] if e["from"] not in ids and e["to"] not in ids]
        for group in self.plan["groups"]:
            group["members"] = [m for m in group["members"] if m not in ids]
            for tier in group.get("if_not_at_once", {}).get("order", []):
                tier["steps"] = [m for m in tier["steps"] if m not in ids]
        for decision in self.plan["decisions"]:
            for option in decision["options"]:
                option["unblocks"] = [s for s in option["unblocks"] if s not in ids]
        self.researched()
        self._after()

    def researched(self):
        """The research a hand-changed plan then needs (R24): lint's tests of it are in test_research."""
        planning.research(self.plan, record.Record(self.data), self.library)

    def time(self, fid, when):
        next(f for f in self.data["finding"] if f["id"] == fid)["time"] = when

    def join(self, first, then):
        self.plan["edges"].append({"from": first, "to": then, "kind": "rule", "rule": "R99", "why": "x"})
        self._after()

    def add(self, sid, after=(), because=(), **fields):
        name, target = sid.split("@", 1)
        action = self.library.actions[name]
        gate = "none" if action.effect == "read-only" else \
            "approve" if action.effect == "changes" and action.reversible == "yes" else "two-person"
        self.plan["steps"].append({
            "id": sid, "action": name, "target": target, "phase": action.phase, "domain": action.domain, "wave": 9,
            "effect": action.effect,
            "action_effect": action.effect, "reversible": action.reversible, "gate": gate, "approver": action.approver,
            "group": None, "after": [], "needs": [], "do": action.do, "how": None, "breaks": action.breaks,
            "verify": action.verify, "rollback": action.rollback, "visible": action.visible,
            "because": list(because), "standing": "confirmed", "done": None, **fields})
        for first in after:
            self.join(first, sid)
        if procedure.procedural(action):
            self.researched()

    # a test that changes the record or the plan by hand does not redraw the list of what nothing acts on; I44 has
    # tests of its own
    untouched = False

    def problems(self):
        made = record.Record(self.data)
        for key, value in (("record_sha256", record.sha256(self.data)), ("content_sha256", self.library.content_hash())):
            if self.plan[key] == "":
                self.plan[key] = value
        found = lint.problems(self.plan, made, self.library)
        return found if self.untouched else [p for p in found if not p.startswith("I44 ")]

    def refused(self, invariant, *words):
        found = self.problems()
        self.assertEqual([p.split()[0] for p in found], [invariant], found)
        for word in words:
            self.assertIn(word, found[0])

    def answer(self, question, value):
        self.data.setdefault("answers", {}).update({question: value, f"{question}_by": "a"})

    def entity(self, table, **row):
        self.data.setdefault(table, []).append({"basis": "asserted", "by": "a", **row})

    def finding(self, fid, kind, about, standing="confirmed", time="2026-03-05T00:00:00Z"):
        """time: later than the compromise of the fixture, so that it moves no bound; None for none."""
        self.data["finding"].append({"id": fid, "kind": kind, "about": about, "standing": standing,
                                     "basis": "asserted", "by": "a", **({} if time is None else {"time": time})})


class Valid(Base):
    def test_the_hand_written_plan_is_clean(self):
        self.assertEqual(record.problems(self.data, self.library.skeletons, self.library.actions), [])
        self.assertEqual(self.problems(), [])

    def test_what_is_not_a_plan_is_refused_not_crashed_on(self):
        for plan in ({}, [], {"steps": 1}, {**self.plan, "steps": [1]}, {**self.plan, "edges": [{"from": "x"}]},
                     {**self.plan, "decisions": None}, {**self.plan, "groups": [{"id": "x"}]}):
            found = lint.problems(plan, record.Record(self.data), self.library)
            self.assertTrue(found and all(p.startswith("I01 ") for p in found), found)

    def test_labels_of_the_wrong_type_are_a_fault_not_a_crash(self):
        self.step(REBUILD).update(gate=["approve"], standing={})
        self.plan["groups"][0]["gate"] = []
        self.plan["binding"] = ["lab"]
        self.assertIn("I11", {p.split()[0] for p in self.problems()})

    def test_it_is_independent_of_the_engine(self):
        tree = ast.parse((HERE.parent / "attackclear" / "lint.py").read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported |= {node.module or ""} | {a.name for a in node.names}
        parts = {part for name in imported for part in name.split(".")}
        self.assertFalse(parts & {"order", "rules", "select", "graph", "plan", "checks", "importlib"}, parts)


class OneEach(Base):
    """One broken thing, one line, naming the invariant."""

    def test_i01_a_circle(self):
        self.join(RETURN, HUNT)
        self.refused("I01", "circle")

    def test_i01_an_after_that_is_not_the_edges(self):
        self.step(RESET)["after"].remove(RESETS)
        self.refused("I01", RESET)

    def test_i01_a_wave_that_would_start_a_step_early(self):
        self.step(REBUILD)["wave"] = 0
        self.refused("I01", REBUILD)

    def test_i02_a_reason_that_is_nowhere(self):
        self.step(ISO)["because"].append("f99")
        self.refused("I02", "f99")

    def test_i02_a_target_that_is_no_entity(self):
        self.add("capture-volatile@device:ghost-01")
        self.refused("I02", "ghost-01")

    def test_i02_done_without_the_record_saying_so(self):
        self.step(ISO)["done"] = {"by": "a"}
        self.refused("I02", "done")

    def test_i02_labels_that_are_not_the_actions(self):
        self.step(REBUILD)["effect"] = self.step(REBUILD)["action_effect"] = "read-only"
        self.refused("I02", "effect")

    def test_i02_action_effect_is_the_effect(self):
        self.step(REBUILD)["action_effect"] = "read-only"
        self.refused("I02", "action_effect", REBUILD)

    def test_i02_a_step_with_no_action_effect_is_refused(self):
        del self.step(ISO)["action_effect"]
        self.refused("I02", "action_effect", ISO)

    def test_i03_no_approver(self):
        self.step(ISO)["approver"] = ""
        self.refused("I03", "approver", ISO)

    def test_i03_no_rollback(self):
        self.step(REMOVE)["rollback"] = ""
        self.refused("I03", "rollback")

    def test_i04_rebuilt_before_memory_is_captured(self):
        self.drop(CAP, REBUILD)
        self.refused("I04", REBUILD)

    def test_i05_reset_before_the_device_is_contained(self):
        # nothing of the containment group before the resets: also the removal the attacker sees is early
        self.cut(ISO)
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I05", "I10"}, found)
        self.assertTrue([p for p in found if p.startswith("I05 ") and RESET in p and D in p], found)

    def test_i06_restored_before_the_removal(self):
        self.drop(REMOVE, RESTORE)
        self.refused("I06", RESTORE, REMOVE)

    def test_i07_removed_before_scope_is_settled(self):
        self.drop(SCOPE, REMOVE)
        self.refused("I07", REMOVE)

    def test_i08_a_change_before_the_record_is_confirmed(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.add("return-to-service@device:app-09")
        self.refused("I08", "return-to-service@device:app-09")

    def test_i09_a_group_that_is_not_a_barrier(self):
        self.join(KEEP, ISO)
        self.refused("I09", KEEP)

    def test_i09_a_follower_that_skips_the_groups_end(self):
        self.drop(f"{GROUP}:done", REMOVE)
        self.join(ISO, REMOVE)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I09 ") and "not the whole group" in p], found)

    def test_i09_a_step_hung_from_the_groups_node_waits_for_no_member(self):
        self.join(GROUP, REMOVE)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I09 ") and "hangs from" in p], found)

    def test_i09_an_end_that_does_not_wait_for_a_member(self):
        self.drop(ISO, f"{GROUP}:done")
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I09 ") and "ends before" in p], found)

    def test_i09_a_member_before_a_member(self):
        self.join(DIS, ISO)
        found = {p.split()[0] for p in self.problems()}
        self.assertIn("I09", found)
        self.assertLessEqual(found, {"I01", "I09"})       # the waves no longer fit either

    def test_i10_the_attacker_sees_a_step_before_containment(self):
        self.drop(f"{GROUP}:done", REMOVE)
        self.refused("I10", REMOVE)

    def test_i11_a_gate_too_low(self):
        self.step(REBUILD)["gate"] = "approve"
        self.refused("I11", REBUILD, "two-person")

    def test_i11_a_group_below_its_members(self):
        self.plan["groups"][0]["gate"] = "none"
        self.refused("I11", "containment")

    def test_i11_a_protected_target_needs_two_people(self):
        self.data["protected"] = [{"kind": "user", "name": "M.Ortiz", "why": "w", "by": "a"}]
        self.step(DIS)["gate"] = "approve"
        self.step(RESET)["gate"] = "two-person"
        self.step(DEAD)["gate"] = "two-person"
        self.step(REVOKE)["gate"] = "two-person"
        self.add("lockout-check@incident", standing="suspected")
        for then in (GROUP, DIS, REVOKE, RESET, RESETS):
            self.join("lockout-check@incident", then)
        self.step("lockout-check@incident")["wave"] = 0
        self.plan["groups"][0]["gate"] = "two-person"
        self.refused("I11", DIS)

    def test_i11_protected_by_the_binding(self):
        self.entity("device", id="d9", hostname="log-01")
        self.add("capture-volatile@device:log-01")
        self.plan["binding"] = "lab"
        self.refused("I11", "log-01")

    def test_i12_a_suspicion_destroys_without_a_decision(self):
        self.drop(UNSURE, REMOVE)
        self.refused("I12", REMOVE)

    def test_i12_a_standing_the_record_does_not_bear_out(self):
        self.drop(UNSURE, REMOVE)
        self.step(REMOVE)["standing"] = "confirmed"
        self.refused("I12", REMOVE)

    def test_i12_a_decision_about_the_incident_is_not_one_about_the_step(self):
        # scope-settled stays before it; it names nothing the step rests on
        self.drop(UNSURE, REMOVE)
        self.assertIn(SCOPE, self.step(REMOVE)["after"])
        self.refused("I12", REMOVE)

    def test_i12_nor_is_a_hold_for_content_not_yet_reviewed(self):
        held = f"decision:held:{REMOVE}"
        self.plan["decisions"].append({**self.decision(UNSURE), "id": held, "wave": 0})
        self.join(held, REMOVE)
        self.drop(UNSURE, REMOVE)
        self.refused("I12", REMOVE)

    def test_i13_removed_before_it_is_preserved(self):
        self.drop(KEEP, REMOVE)
        self.refused("I13", REMOVE)

    def test_i13_disk_destroyed_before_it_is_imaged(self):
        self.drop(IMG, REBUILD)
        self.refused("I13", REBUILD)

    def test_i14_a_change_on_a_device_known_by_address_only(self):
        self.entity("device", id="d9", ip=["192.0.2.9"])
        self.add("return-to-service@device:192.0.2.9", after=[CONFIRM])
        self.refused("I14", "192.0.2.9")

    def test_i15_another_record(self):
        self.plan["record_sha256"] = "0" * 64
        self.refused("I15", "record")

    def test_i15_other_content(self):
        self.plan["content_sha256"] = "0" * 64
        self.refused("I15", "content")

    def test_i16_restored_before_a_point_is_chosen(self):
        self.drop(POINT, RESTORE)
        self.refused("I16", RESTORE)
        self.answer("backups_clean", "yes")
        self.plan["record_sha256"] = ""
        self.assertEqual(self.problems(), [])

    def test_i17_contained_before_responder_access_is_tested(self):
        self.drop(TEST, GROUP)
        self.refused("I17", TEST)

    def test_i21_a_contradiction_nobody_decided(self):
        self.data["contradiction"] = [{"between": ["u1"], "why": "Two accounts of it.", "by": "a"}]
        found = self.problems()
        self.assertEqual([p.split()[0] for p in found], ["I21", "I21"], found)      # not listed, not decided


class OwnerChanges(Base):
    """docs/decisions.md changes R04, R07 and R12: the linter restates each."""

    def tiers(self):
        return self.plan["groups"][0]["if_not_at_once"]

    def test_r07_the_order_is_identity_network_machines(self):
        order = self.tiers()["order"]
        order[0], order[2] = order[2], order[0]
        self.refused("I18", "identity, network, machines")

    def test_r07_a_machine_cannot_be_moved_to_the_first_tier(self):
        order = self.tiers()["order"]
        order[0]["steps"], order[2]["steps"] = order[0]["steps"] + order[2]["steps"], []
        self.refused("I18", "identity")

    def test_r07_the_order_and_the_warning_are_there(self):
        self.tiers()["warning"] = "Be quick."
        self.refused("I18", "attacker may notice")
        del self.plan["groups"][0]["if_not_at_once"]
        self.refused("I18")

    def test_r07_every_containment_step_is_in_the_group(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.add("isolate-host@device:app-09", after=[CONFIRM, OPEN, TEST, f"{GROUP}:done"])
        self.refused("I18", "app-09")

    def test_r04_unsure_harm_isolation_does_not_wait_for_a_capture(self):
        for then in (GROUP, ISO, DIS):
            self.join(CAP, then)
        self.refused("I19", CAP)
        self.plan["record_sha256"] = ""
        self.answer("active_harm", "yes")
        self.refused("I19", CAP)

    def test_r04_nor_for_a_hunt_even_behind_a_decision(self):
        for then in (GROUP, ISO, DIS):
            self.join(SCOPE, then)
        found = self.problems()
        self.assertIn("I19", {p.split()[0] for p in found}, found)

    def test_r04_harm_known_not_active_capture_comes_first(self):
        self.answer("active_harm", "no")
        self.refused("I19", ISO)
        for then in (GROUP, ISO, DIS):
            self.join(CAP, then)
        self.assertEqual(self.problems(), [])

    def test_r04_every_compromised_device_is_isolated(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.finding("f9", "compromised", ["d9"], "probable")
        self.refused("I19", "app-09")

    def test_r12_one_step_only_for_a_small_incident(self):
        self.decision(SCOPE)["one_step"] = True
        self.refused("I20", "one step")

    def test_r12_otherwise_every_locate_step_comes_first(self):
        self.drop(HUNT, SCOPE)
        self.refused("I20", HUNT)

    def test_r12_only_the_incident_lead(self):
        self.decision(SCOPE)["decider"] = "system-owner"
        self.refused("I20", "incident-lead")


class PartialContainment(Base):
    """design 2.6, restated: what may be held out of the one move, and what then waits for it."""

    def held(self):
        """The isolation held out for a contradiction about its device; the rest of the plan as it was."""
        self.data["contradiction"] = [{"between": ["d1"], "why": "Two accounts of it.", "by": "a"}]
        made = record.Record(self.data)
        (found,) = derive.contradictions(made)
        self.node = f"decision:{found['id']}"
        self.plan["contradictions"] = [found]
        group = self.plan["groups"][0]
        group["members"].remove(ISO)
        for tier in group["if_not_at_once"]["order"]:
            tier["steps"] = [s for s in tier["steps"] if s != ISO]
        group.update(partial=True, held_out=[{"step": ISO, "doubt": "contradicted"}],
                     warning="Containment is partial: the attacker may notice.")
        self.step(ISO)["group"] = None
        self.drop(GROUP, ISO)
        self.drop(ISO, f"{GROUP}:done")
        members = list(group["members"])
        self.plan["decisions"].append({"id": self.node, "decider": "incident-lead", "default": "do not proceed",
                                       "about": [D], "wave": 0, "options": [], "informed_by": []})
        for first in (self.node, f"{GROUP}:done", *members):
            self.join(first, ISO)
        # everything that changes the device waits for the decision, and later steps for the held one
        for sid in [s["id"] for s in self.plan["steps"] if s["target"] == D and s["effect"] != "read-only"
                    and s["id"] != ISO]:
            self.join(self.node, sid)
        for later in (SCOPE, RESET, RESETS):
            self.join(ISO, later)
        self.waves()
        refused = sorted(s["id"] for s in self.plan["steps"] if self.node in self._behind(s["id"]))
        self.decision(self.node)["options"] = [{"answer": "do not proceed", "unblocks": [], "blocks": refused}]

    def _behind(self, node):
        found, waiting = set(), [node]
        while waiting:
            then = waiting.pop()
            for edge in self.plan["edges"]:
                if edge["to"] == then and edge["from"] not in found:
                    found.add(edge["from"])
                    waiting.append(edge["from"])
        return found

    def waves(self):
        rewave(self.plan)

    def group(self):
        return self.plan["groups"][0]

    def lines(self, invariant, *words):
        found = [p for p in self.problems() if p.startswith(invariant + " ")]
        self.assertTrue(found, self.problems())
        for word in words:
            self.assertIn(word, " ".join(found))

    def test_as_the_rules_would_have_it(self):
        self.held()
        self.assertEqual(self.problems(), [])

    def test_outside_the_group_and_not_listed(self):
        self.held()
        self.group().update(partial=False, held_out=[])
        self.lines("I18", ISO)

    def test_not_while_harm_is_known_not_to_be_active(self):
        self.held()
        self.answer("active_harm", "no")
        self.plan["record_sha256"] = ""
        self.lines("I18", "not active")

    def test_a_certain_step_is_not_held_out(self):
        self.held()
        del self.data["contradiction"]
        self.plan["record_sha256"], self.plan["contradictions"] = "", []
        self.lines("I18", "no doubt")

    def contradicted(self, between="d1", why="uid: 'u-1' and 'u-2'", more=(), **row):
        """A contradiction decided before every change on the device but its isolation, which stays in the group."""
        self.data["device"][0]["uid"] = "u-1"
        self.data["contradiction"] = [{"between": [between], "why": why, "at": ["S1:L1"], **row}, *more]
        (found,) = derive.contradictions(record.Record(self.data))
        node = f"decision:{found['id']}"
        self.plan["contradictions"] = [found]
        self.plan["decisions"].append({"id": node, "decider": "incident-lead", "default": "do not proceed",
                                       "about": [D], "wave": 0, "options": [], "informed_by": []})
        for step in self.plan["steps"]:
            if step["effect"] != "read-only" and step["id"] != ISO \
                    and (step["target"] == D or step["target"].lower().endswith("@" + D.partition(":")[2])):
                self.join(node, step["id"])
        self.waves()
        refused = sorted(s["id"] for s in self.plan["steps"] if node in self._behind(s["id"]))
        self.decision(node)["options"] = [{"answer": "do not proceed", "unblocks": [], "blocks": refused}]
        self.plan["record_sha256"] = ""
        return node

    def i21(self):
        return [p for p in self.problems() if p.startswith("I21")]

    def test_two_uids_for_one_hostname_may_be_isolated_at_once(self):
        self.contradicted()
        self.assertEqual(self.i21(), [])

    def test_but_nothing_wider_than_that(self):
        for change in ({"by": "a"}, {"why": "Two accounts of it."}, {"why": "uid: 'u-1' and 'u-2', or not"},
                       {"why": "function: 'server' and 'workstation'"},
                       {"more": [{"between": ["d1"], "why": "Doubt.", "by": "a"}]}):
            with self.subTest(**change):
                self.setUp()
                self.contradicted(**change)
                self.lines("I21", ISO)
        self.setUp()
        self.contradicted()
        self.answer("active_harm", "no")
        self.lines("I21", ISO)

    def test_a_change_to_what_lives_on_a_disputed_device_waits(self):
        node = self.contradicted(by="a", why="Doubt.")
        lives = [s["id"] for s in self.plan["steps"] if s["effect"] != "read-only"
                 and s["target"].startswith("persistence:")]
        self.assertTrue(lives)
        self.plan["edges"] = [e for e in self.plan["edges"] if not (e["from"] == node and e["to"] == lives[0])]
        for step in self.plan["steps"]:
            if step["id"] == lives[0]:
                step["after"] = [a for a in step["after"] if a != node]
        self.lines("I21", lives[0])

    def test_no_decision_about_it_directly_before(self):
        self.held()
        self.decision(self.node)["about"] = []
        self.lines("I18", "decision about")

    def alone(self):
        """Nothing but its own decision before the held-out step."""
        for first in {e["from"] for e in self.plan["edges"] if e["to"] == ISO} - {self.node}:
            self.drop(first, ISO)

    def test_not_after_the_group(self):
        self.held()
        self.alone()
        self.lines("I10", ISO)

    def test_not_after_the_members_or_the_access_steps(self):
        self.held()
        self.alone()
        self.lines("I18", DIS, TEST)

    def test_partial_says_so_exactly_when_something_is_held_out(self):
        self.held()
        self.group()["partial"] = False
        self.lines("I18", "partial")
        self.setUp()
        self.group()["partial"] = True
        self.lines("I18", "partial")

    def test_the_warning(self):
        self.held()
        self.group()["warning"] = "The attacker may notice."
        self.lines("I18", "partial")

    def test_a_tier_lists_members_only(self):
        self.held()
        self.group()["if_not_at_once"]["order"][2]["steps"].append(ISO)
        self.lines("I18", "member")

    def test_resets_and_scope_wait_for_it(self):
        for later in (SCOPE, RESET):
            with self.subTest(later=later):
                self.setUp()
                self.held()
                # also what carried the wait there
                for then in sorted({e["to"] for e in self.plan["edges"] if e["from"] == ISO} & {later, RESETS, SCOPE}):
                    self.drop(ISO, then)
                self.lines("I18", later)


class IdentityPlane(Base):
    """R10: while the identity plane is not known to be clean."""

    def foothold(self):
        """The plane is compromised, and the account taken over is a privileged one: that is where to start."""
        self.data["user"][0]["type"] = "admin"
        self.finding("f8", "compromised", ["u1"])
        self.answer("identity_plane_compromised", "yes")

    def rotation(self, verified=True):
        self.foothold()
        self.decision(UNSURE)["about"].append("incident")
        self.add(ROTATE, after=[CONFIRM, SCOPE, IDENT, UNSURE, ISO, DIS, REVOKE, PATH, RESETS], standing="suspected",
                 group="resets")
        self.plan["groups"][1]["members"].append(ROTATE)
        self.join(ROTATE, f"{RESETS}:done")
        for first in (UNSURE, CONFIRM, SCOPE, IDENT, ISO, DIS, REVOKE, PATH):
            self.join(first, RESETS)
            self.join(first, RESET)
        self.plan["groups"][1]["wave"] = self.step(RESET)["wave"] - 1
        self.add(AGAIN, after=[f"{RESETS}:done", ROTATE], standing="suspected")
        self.join(SCOPE, AGAIN)
        self.join(CONFIRM, AGAIN)
        self.join(UNSURE, AGAIN)
        for first in (DIS, REVOKE, ISO):
            self.join(first, AGAIN)
        if verified:
            self.add(ROTATED, after=[ROTATE, AGAIN])
            self.join(ROTATED, RETURN)
            self.join(ROTATED, LIFT)
        waves = {s["id"]: s["wave"] for s in self.plan["steps"]}
        self.step(ROTATE)["wave"] = waves[RESET]
        if verified:
            self.step(ROTATED)["wave"] = waves[RESET] + 2
        self.step(AGAIN)["wave"] = waves[RESET] + 1
        if verified:
            self.step(RETURN)["wave"] = waves[RESET] + 5
            self.step(MONITOR)["wave"] = waves[RESET] + 6
            self.step(LIFT)["wave"] = waves[RESET] + 5
        rewave(self.plan)

    def test_reset_without_the_decision(self):
        self.cut(IDENT)
        self.refused("I22", RESET, IDENT)

    def test_a_decision_without_its_hunts(self):
        self.drop(HUNT, IDENT)
        self.refused("I22", "no hunt")

    def test_a_hunt_the_decision_names_and_does_not_wait_for(self):
        self.decision(IDENT)["informed_by"].append(CAP)
        self.refused("I22", CAP)

    def test_a_plane_known_clean_asks_nothing(self):
        self.answer("identity_plane_compromised", "no")
        self.cut(IDENT)
        self.assertEqual(self.problems(), [])

    def test_compromised_needs_the_directory_wide_rotation(self):
        self.foothold()
        self.refused("I22", "rotate-directory-secrets")
        self.plan["record_sha256"] = ""
        self.setUp()
        self.rotation()
        self.assertEqual(self.problems(), [])

    def test_the_rotation_is_gated_by_two_and_by_the_decision(self):
        self.rotation()
        self.step(ROTATE)["gate"] = "approve"
        self.assertIn("I22", {p.split()[0] for p in self.problems()})
        self.step(ROTATE)["gate"] = "two-person"
        self.cut(IDENT, ROTATE)
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I09", "I22"}, found)     # its group is no barrier either
        self.assertTrue(any(p.startswith("I22") and ROTATE in p for p in found))

    def test_compromised_the_plane_is_cleaned_before_any_reset(self):
        self.data["device"][0]["function"] = "directory"
        self.rotation()
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I22"}, found)
        self.assertTrue(any(REBUILD in p and RESET in p for p in found), found)


class Verified(Base):
    """R15: every eradication is verified, and return to service waits for it."""

    def test_an_eradication_nothing_verifies(self):
        self.drop(REMOVE, GONE)
        self.refused("I23", REMOVE)

    def test_a_reset_nothing_verifies(self):
        self.plan["steps"] = [s for s in self.plan["steps"] if s["id"] != DEAD]
        self.plan["edges"] = [e for e in self.plan["edges"] if DEAD not in (e["from"], e["to"])]
        for step in self.plan["steps"]:
            step["after"] = [a for a in step["after"] if a != DEAD]
        self.refused("I23", RESET)

    def test_what_is_compromised_is_not_returned_before_the_account_used_on_it_is_verified(self):
        for step in (RETURN, LIFT):
            self.drop(DEAD, step)
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I45"}, found)
        self.assertTrue(all(DEAD in p for p in found), found)

    def test_what_is_compromised_is_not_returned_before_the_identity_plane_is_decided(self):
        for step in (RETURN, LIFT):
            for first in (IDENT, DEAD):
                self.drop(first, step)
        found = self.problems()
        self.assertTrue([p for p in found if p.startswith("I45") and IDENT in p], found)

    def test_returned_before_the_verification(self):
        self.drop(CLEAN, RETURN)
        self.refused("I23", RETURN, CLEAN)

    def test_lifted_before_the_verification(self):
        self.drop(CLEAN, LIFT)
        self.refused("I23", LIFT, CLEAN)


class Logs(Base):
    """R05, the logs."""

    def test_removed_before_the_logs_are_kept(self):
        self.drop(LOGS, REMOVE)
        self.refused("I13", REMOVE, "logs")

    def test_rebuilt_before_the_logs_are_kept(self):
        self.drop(LOGS, REBUILD)
        self.refused("I13", REBUILD, "logs")


class EveryEntityContained(Base):
    """R07: not only devices."""

    def test_an_exposed_account_is_not_contained(self):
        self.entity("user", id="u9", name="adm.kline")
        self.finding("f9", "credential-exposed", ["u9"], "probable")
        self.refused("I18", "adm.kline")

    def test_sessions_are_revoked_too(self):
        self.take_out(REVOKE)
        self.refused("I18", U, "sessions")

    def test_an_attacker_endpoint_is_not_blocked(self):
        self.entity("endpoint", id="e1", domain="updates.example.net")
        self.finding("f9", "malicious", ["e1"])
        self.refused("I18", "updates.example.net")

    def test_a_stolen_key_is_not_revoked(self):
        self.entity("persistence", id="p9", kind="key-or-token", name="build-key", on="u1")
        self.finding("f9", "persistence-present", ["p9", "u1"], "probable")
        self.refused("I18", "build-key")

    def test_an_exposed_cloud_credential_is_not_revoked(self):
        self.entity("resource", id="r9", uid="key-123")
        self.finding("f9", "credential-exposed", ["r9"])
        self.refused("I18", "key-123")

    def test_a_suspected_one_need_not_be(self):
        self.entity("endpoint", id="e1", domain="updates.example.net")
        self.finding("f9", "malicious", ["e1"], "suspected")
        self.assertEqual(self.problems(), [])


class ContainmentOrEradication(Base):
    """R09."""

    def with_action(self, name, old, new):
        actions = dict(planning.ACTIONS)
        self.assertIn(old, actions[name])
        actions[name] = actions[name].replace(old, new)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.library = planning.library(tmp.name, actions=actions)

    def test_a_reset_is_eradication(self):
        self.with_action("reset-credential", 'phase = "eradicate"', 'phase = "restore"')
        self.step(RESET)["phase"] = "restore"
        self.refused("I24", RESET, "eradication")

    def test_disabling_is_containment(self):
        self.with_action("disable-account", 'phase = "contain"', 'phase = "eradicate"')
        self.step(DIS)["phase"] = "eradicate"
        self.join(SCOPE, DIS)
        self.join(SCOPE, GROUP)
        self.join(SCOPE, ISO)
        self.join(SCOPE, REVOKE)
        self.assertIn("I24", {p.split()[0] for p in self.problems()})


class Resets(Base):
    """R11."""

    def test_a_reset_outside_a_group(self):
        self.plan["groups"][1]["members"] = []
        self.step(RESET)["group"] = None
        self.researched()           # its approval comes before the step itself again
        found = self.problems()
        # and, left hanging from the group's node, it would wait for no member of it
        self.assertEqual({p.split()[0] for p in found}, {"I09", "I25"}, found)
        self.assertTrue([p for p in found if p.startswith("I25 ") and RESET in p and "group" in p], found)

    def second(self, domain=None, first_domain=None):
        """Another reset, in a group of its own."""
        first = U
        if first_domain:
            self.data["user"][0]["domain"] = first_domain
            first = f"user:{first_domain}\\m.ortiz"
            self.plan = json.loads(json.dumps(self.plan).replace(U, json.dumps(first)[1:-1]))
        self.entity("user", id="u9", name="adm.kline", **({"domain": domain} if domain else {}))
        name = f"user:{domain}\\adm.kline" if domain else "user:adm.kline"
        other, dead = f"reset-credential@{name}", f"verify-credential-dead@{name}"
        self.decision(UNSURE)["about"].append(name)
        before = [UNSURE, *(n for n in self.step(f"reset-credential@{first}")["after"] if n != RESETS),
                  *(e["from"] for e in self.plan["edges"] if e["to"] == RESETS)]
        before = list(dict.fromkeys(before))
        self.add(other, after=before, group="other", standing="suspected")
        self.step(other)["wave"] = 30
        self.add(dead, after=[other, "group:other:done"])
        self.step(dead)["wave"] = 31
        self.plan["groups"].append({"id": "other", "members": [other], "window": "w", "why": "w", "rule": "R11",
                                    "gate": "two-person", "wave": 29, "done_wave": 31})
        for node in before:
            self.join(node, "group:other")
        self.join("group:other", other)
        self.join(other, "group:other:done")
        rewave(self.plan)

    def test_one_group_when_the_identity_system_is_not_told(self):
        self.second()
        self.refused("I25", "one group")

    def test_a_group_for_each_identity_system(self):
        self.second(domain="lab", first_domain="corp")
        self.assertEqual(self.problems(), [])

    def test_no_clean_administrative_path(self):
        self.cut(PATH)
        self.refused("I25", RESET, "clean")

    def test_sessions_are_not_revoked_with_the_reset(self):
        actions = dict(planning.ACTIONS)
        actions["reset-credential"] = actions["reset-credential"].replace(', "revoke-sessions"', "")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.library = planning.library(tmp.name, actions=actions)
        self.researched()           # the request quotes the action
        self.refused("I25", RESET, "sessions")


class RestorePoint(Base):
    """R14: the plan says what the chosen point must be earlier than."""

    def test_the_bound_is_on_the_plan_and_on_every_restore(self):
        self.time("f4", "2026-03-03T10:43:52Z")
        self.time("f1", "2026-03-03T10:14:30Z")
        self.refused_each("I26", 2)
        self.plan["earliest_compromise"] = "2026-03-03T10:14:30Z"
        self.step(RESTORE)["restore_before"] = "2026-03-03T10:14:30Z"
        self.assertEqual(self.problems(), [])

    def test_a_later_bound_is_refused(self):
        self.time("f1", "2026-03-03T10:14:30Z")
        self.plan["earliest_compromise"] = "2026-03-03T10:14:30Z"
        self.step(RESTORE)["restore_before"] = "2026-03-04T00:00:00Z"
        self.refused("I26", RESTORE, "10:14:30")

    def refused_each(self, invariant, count):
        self.assertEqual([p.split()[0] for p in self.problems()], [invariant] * count)


class Untouched(Base):
    """I44: what the record names and no step is on is said, with why."""

    untouched = True

    def test_an_entity_left_out_of_the_list(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.plan["record_sha256"] = ""
        self.refused("I44", "device:app-09")
        self.plan["untouched"] = [{"target": "device:app-09", "why": "no finding says what it is"}]
        self.assertEqual(self.problems(), [])
        self.plan["untouched"][0]["why"] = "covered by the rebuild of device:ws-0142"
        self.refused("I44")

    def test_the_reasons(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.finding("f9", "compromised", ["d9"], "refuted")
        self.entity("dataset", id="ds9", name="payroll")
        self.finding("f8", "data-accessed", ["ds9"])
        self.entity("process", id="pr9", name="bad.exe", device="d1")
        self.plan["record_sha256"] = ""
        self.plan["untouched"] = [{"target": "dataset:payroll", "why": "the finding kind selects no action"},
                                  {"target": "device:app-09", "why": "every finding refuted"},
                                  {"target": "process:ws-0142/bad.exe/0", "why": "covered by the rebuild of device:ws-0142"}]
        self.assertEqual([p for p in self.problems() if p.startswith("I44")], [])


class ReturnAndLift(Base):
    """R16."""

    def test_monitoring_before_the_return(self):
        self.drop(RETURN, MONITOR)
        self.refused("I27", MONITOR, RETURN)

    def test_returned_with_the_isolation_never_lifted(self):
        self.take_out(LIFT)
        self.refused("I27", ISO)

    def test_lifted_without_any_verification(self):
        self.entity("device", id="d9", hostname="APP-09")
        iso = "isolate-host@device:app-09"
        self.add(iso, after=[CONFIRM, OPEN, TEST, GROUP], group="containment")
        group = self.plan["groups"][0]
        group["members"].append(iso)
        self.join(iso, f"{GROUP}:done")
        group["if_not_at_once"]["order"][2]["steps"].append(iso)
        self.step(iso)["wave"] = self.step(ISO)["wave"]
        self.add("lift-isolation@device:app-09", after=[CONFIRM, iso, f"{GROUP}:done"])
        self.step("lift-isolation@device:app-09")["wave"] = 40
        # and, being isolated, it is held to what comes back (I23)
        found = self.problems()
        self.assertEqual([p.split()[0] for p in found], ["I23", "I27"], found)
        self.assertIn("verification", found[1])

    def test_lifted_without_the_measure(self):
        self.entity("device", id="d9", hostname="APP-09")
        self.add("lift-isolation@device:app-09", after=[CONFIRM, CLEAN])
        self.step("lift-isolation@device:app-09")["wave"] = 40
        self.refused("I27", "lift-isolation@device:app-09", "measure")


class Protected(Base):
    """R17."""

    def test_a_protected_step_without_the_lock_out_check(self):
        self.data["protected"] = [{"kind": "device", "name": "ws-0142", "why": "w", "by": "a"}]
        for step in self.plan["steps"]:
            if D in step["target"] or P == step["target"]:
                step["gate"] = "two-person"
        self.plan["groups"][0]["gate"] = "two-person"
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I28"}, found)
        self.assertTrue(any(ISO in p for p in found))


class DataLeft(Base):
    """R20."""

    ESTABLISH, SERVICE = "establish-data-left@incident", "preserve-service-logs@incident"
    HANDOVER, NOTIFY = "hand-over@incident", "decision:notification"

    def planned(self, answer="unknown"):
        if answer == "unknown":
            del self.data["answers"]["data_left"], self.data["answers"]["data_left_by"]
        else:
            self.answer("data_left", answer)
        self.add(self.SERVICE)
        self.add(self.ESTABLISH, after=[self.SERVICE])
        self.add(self.HANDOVER)
        self.plan["decisions"].append({
            "id": self.NOTIFY, "question": "Tell whom?", "decider": "legal", "why": "w", "rules": ["R20"],
            "default": "do not proceed", "informed_by": [self.ESTABLISH], "wave": 11, "options": []})
        self.join(self.ESTABLISH, self.NOTIFY)
        self.join(self.NOTIFY, self.HANDOVER)
        self.step(self.SERVICE)["wave"], self.step(self.ESTABLISH)["wave"], self.step(self.HANDOVER)["wave"] = 9, 10, 12

    def test_planned_it_is_clean(self):
        self.planned()
        self.assertEqual(self.problems(), [])

    def test_nothing_planned_for_it(self):
        del self.data["answers"]["data_left"], self.data["answers"]["data_left_by"]
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I29"}, found)

    def test_what_left_is_established_before_its_evidence_is_kept(self):
        self.planned()
        self.drop(self.SERVICE, self.ESTABLISH)
        self.refused("I29", self.ESTABLISH)

    def test_handed_over_before_the_notification_is_decided(self):
        self.planned()
        self.drop(self.NOTIFY, self.HANDOVER)
        self.refused("I29", self.HANDOVER)

    def test_the_notification_is_for_legal_and_knows_what_left(self):
        self.planned()
        self.decision(self.NOTIFY)["decider"] = "incident-lead"
        self.refused("I29", "legal")
        self.decision(self.NOTIFY)["decider"] = "legal"
        self.drop(self.ESTABLISH, self.NOTIFY)
        self.refused("I29", "what left")

    def test_data_that_left_has_its_secrets_rotated(self):
        self.planned("yes")
        self.refused("I29", "rotate-exposed-secrets")


class ScopeFirst(Base):
    """R21."""

    def chosen(self, harm):
        self.data.update(strategy="scope-first", strategy_by="a", strategy_why="w")
        self.plan["strategy"] = "scope-first"
        self.answer("active_harm", harm)

    def test_containment_before_the_hunts(self):
        self.chosen("no")
        for then in (GROUP, ISO, DIS, REVOKE):
            self.join(CAP, then)
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I30"}, found)
        self.assertIn(HUNT, found[0])

    def test_refused_while_harm_is_active(self):
        self.chosen("yes")
        self.refused("I30", "active")

    def test_the_plan_says_the_strategy_of_the_record(self):
        self.plan["strategy"] = "scope-first"
        self.refused("I30", "strategy")


class DoneActions(Base):
    """R23."""

    def done(self, sid):
        action, target = sid.split("@")
        ids = {D: "d1", U: "u1", P: "p1"}
        self.data.setdefault("done", []).append({"action": action, "target": ids[target], "by": "a"})

    def test_said_done_and_neither_marked_nor_planned_again(self):
        self.done(RESET)
        self.refused("I31", RESET)
        self.plan["record_sha256"] = ""
        self.plan["repeated"] = [RESET]
        self.assertEqual(self.problems(), [])

    def test_a_reset_done_early_kept_as_done(self):
        self.done(RESET)
        self.step(RESET)["done"] = {"by": "a"}
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I31"}, found)

    def test_isolation_kept_as_done_though_what_comes_before_is_not(self):
        self.done(ISO)
        self.step(ISO)["done"] = {"by": "a"}
        # what a rule drew before a step said done stays drawn to it, as the planner keeps it
        self.join(TEST, ISO)
        self.refused("I31", ISO)

    def test_said_done_and_no_step_of_the_plan(self):
        self.data["done"] = [{"action": "image-disk", "target": "p1", "by": "a"}]
        self.refused("I31", "image-disk")
        self.plan["record_sha256"] = ""
        self.plan["done_unmatched"] = [f"image-disk@{P}"]
        self.assertEqual(self.problems(), [])


class SmallIncident(Base):
    def setUp(self):
        super().setUp()
        # one machine and its task: no account, no identity finding
        self.data["user"] = []
        self.data["finding"] = [f for f in self.data["finding"] if f["id"] in ("f1", "f4")]
        self.answer("identity_plane_compromised", "no")
        self.answer("privileged_credential_exposed", "no")
        self.answer("management_plane_compromised", "no")
        self.plan["decisions"] = [d for d in self.plan["decisions"] if d["id"] != IDENT]
        self.plan["edges"] = [e for e in self.plan["edges"] if IDENT not in (e["from"], e["to"])]
        self.plan["edges"] = [e for e in self.plan["edges"] if RESETS not in (e["from"], e["to"])]
        del self.plan["groups"][1]
        self.take_out(DIS, REVOKE, RESET, DEAD, PATH)
        self.drop(HUNT, SCOPE)
        self.decision(SCOPE).update(one_step=True, informed_by=[])

    def test_one_step_is_allowed(self):
        self.assertEqual(self.problems(), [])

    def test_the_decision_itself_is_not_dropped(self):
        self.drop(SCOPE, REBUILD)
        self.refused("I07", REBUILD)

    def test_spread_reopens_it(self):
        self.assertEqual(self.problems(), [])
        # a hunt found the task on another machine
        self.entity("device", id="d2", hostname="FS-02")
        self.plan["record_sha256"] = ""
        found = self.problems()
        self.assertEqual({p.split()[0] for p in found}, {"I20"}, found)
        self.assertEqual(len(found), 2, found)          # one step is no longer enough, and the hunt comes first

    def test_an_unanswered_identity_question_is_not_small(self):
        del self.data["answers"]["identity_plane_compromised"], self.data["answers"]["identity_plane_compromised_by"]
        # nor is an unanswered one allowed to come back without the identity plane decided (I45)
        self.assertEqual({p.split()[0] for p in self.problems()}, {"I20", "I45"})


if __name__ == "__main__":
    unittest.main()
