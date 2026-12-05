import ast
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import planning
from attackclear import lint, record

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
GONE, DEAD, CLEAN = f"verify-absent@{P}", f"verify-credential-dead@{U}", f"verify-clean-host@{D}"
ROTATE, ROTATED = "rotate-directory-secrets@incident", "verify-rotation@incident"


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

    def drop(self, first, then):
        kept = [e for e in self.plan["edges"] if (e["from"], e["to"]) != (first, then)]
        self.assertNotEqual(len(kept), len(self.plan["edges"]), (first, then))
        self.plan["edges"] = kept
        self._after()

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
            "effect": action.effect, "reversible": action.reversible, "gate": gate, "approver": action.approver,
            "group": None, "after": [], "needs": [], "do": action.do, "how": None, "breaks": action.breaks,
            "verify": action.verify, "rollback": action.rollback, "visible": action.visible,
            "because": list(because), "standing": "confirmed", "done": None, **fields})
        for first in after:
            self.join(first, sid)

    def problems(self):
        made = record.Record(self.data)
        for key, value in (("record_sha256", record.sha256(self.data)), ("content_sha256", self.library.content_hash())):
            if self.plan[key] == "":
                self.plan[key] = value
        return lint.problems(self.plan, made, self.library)

    def refused(self, invariant, *words):
        found = self.problems()
        self.assertEqual([p.split()[0] for p in found], [invariant], found)
        for word in words:
            self.assertIn(word, found[0])

    def answer(self, question, value):
        self.data.setdefault("answers", {}).update({question: value, f"{question}_by": "a"})

    def entity(self, table, **row):
        self.data[table].append({"basis": "asserted", "by": "a", **row})

    def finding(self, fid, kind, about, standing="confirmed"):
        self.data["finding"].append({"id": fid, "kind": kind, "about": about, "standing": standing,
                                     "basis": "asserted", "by": "a"})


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
        self.step(RESET)["after"].remove(ISO)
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
        self.step(REBUILD)["effect"] = "read-only"
        self.refused("I02", "effect")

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
        self.drop(ISO, RESET)
        self.refused("I05", RESET, D)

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

    def test_i09_a_member_before_a_member(self):
        self.join(DIS, ISO)
        found = {p.split()[0] for p in self.problems()}
        self.assertIn("I09", found)
        self.assertLessEqual(found, {"I01", "I09"})       # the waves no longer fit either

    def test_i10_the_attacker_sees_a_step_before_containment(self):
        self.drop(ISO, REMOVE)
        self.drop(DIS, REMOVE)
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
        self.plan["groups"][0]["gate"] = "approve"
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
        for then in (GROUP, ISO, DIS):
            self.drop(TEST, then)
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
        self.add("isolate-host@device:app-09", after=[CONFIRM, OPEN, TEST, GROUP])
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


class IdentityPlane(Base):
    """R10: while the identity plane is not known to be clean."""

    def rotation(self, verified=True):
        self.answer("identity_plane_compromised", "yes")
        self.add(ROTATE, after=[CONFIRM, SCOPE, IDENT, UNSURE, ISO, DIS], standing="suspected")
        if verified:
            self.add(ROTATED, after=[ROTATE])
            self.join(ROTATED, RETURN)
        waves = {s["id"]: s["wave"] for s in self.plan["steps"]}
        self.step(ROTATE)["wave"] = waves[RESET]
        if verified:
            self.step(ROTATED)["wave"] = waves[RESET] + 1
            self.step(RETURN)["wave"] = waves[RESET] + 5

    def test_reset_without_the_decision(self):
        self.drop(IDENT, RESET)
        self.refused("I22", RESET, IDENT)

    def test_a_decision_without_its_hunts(self):
        self.drop(HUNT, IDENT)
        self.refused("I22", "no hunt")

    def test_a_hunt_the_decision_names_and_does_not_wait_for(self):
        self.decision(IDENT)["informed_by"].append(CAP)
        self.refused("I22", CAP)

    def test_a_plane_known_clean_asks_nothing(self):
        self.answer("identity_plane_compromised", "no")
        self.drop(IDENT, RESET)
        self.assertEqual(self.problems(), [])

    def test_compromised_needs_the_directory_wide_rotation(self):
        self.answer("identity_plane_compromised", "yes")
        self.refused("I22", "rotate-directory-secrets")
        self.plan["record_sha256"] = ""
        self.rotation()
        self.assertEqual(self.problems(), [])

    def test_the_rotation_is_gated_by_two_and_by_the_decision(self):
        self.rotation()
        self.step(ROTATE)["gate"] = "approve"
        self.assertIn("I22", {p.split()[0] for p in self.problems()})
        self.step(ROTATE)["gate"] = "two-person"
        self.drop(IDENT, ROTATE)
        self.refused("I22", ROTATE)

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
        self.refused("I23", RESET)

    def test_returned_before_the_verification(self):
        self.drop(CLEAN, RETURN)
        self.refused("I23", RETURN, CLEAN)

    def test_lifted_before_the_verification(self):
        self.add(f"lift-isolation@{D}", after=[CONFIRM, REBUILD, REMOVE, GONE])
        self.step(f"lift-isolation@{D}")["wave"] = 20
        self.refused("I23", "lift-isolation", CLEAN)


class SmallIncident(Base):
    def setUp(self):
        super().setUp()
        # one machine and its task: no account, no identity finding
        self.data["user"] = []
        self.data["finding"] = [f for f in self.data["finding"] if f["id"] in ("f1", "f4")]
        self.answer("identity_plane_compromised", "no")
        self.answer("privileged_credential_exposed", "no")
        self.plan["decisions"] = [d for d in self.plan["decisions"] if d["id"] != IDENT]
        self.plan["edges"] = [e for e in self.plan["edges"] if IDENT not in (e["from"], e["to"])]
        for sid in (DIS, RESET, DEAD):
            self.plan["steps"] = [s for s in self.plan["steps"] if s["id"] != sid]
            self.plan["edges"] = [e for e in self.plan["edges"] if sid not in (e["from"], e["to"])]
        self.plan["groups"][0]["members"] = [ISO]
        self.tiers = self.plan["groups"][0]["if_not_at_once"]["order"]
        self.tiers[0]["steps"] = []
        for option in self.decision(SCOPE)["options"]:
            option["unblocks"] = [s for s in option["unblocks"] if s != RESET]
        self._after()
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
        self.assertEqual({p.split()[0] for p in self.problems()}, {"I20"})


if __name__ == "__main__":
    unittest.main()
