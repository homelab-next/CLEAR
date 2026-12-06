"""The shipped scenarios (design 5), planned with the shipped content."""

import copy
import random
import unittest

from attackclear import scenarios
from attackclear import lint, plan, record
from attackclear.library import DATA, Library
from attackclear.model import ENTITY_KINDS, PlanConflict

SCENARIOS = DATA / "scenarios"
PHISHED = SCENARIOS / "phished-workstation"
RESPONSES = ("T1003.001", "T1021.001", "T1041", "T1053.005", "T1059.001", "T1566.001", "T1566.002")
WS, FS = "device:ws-0142", "device:fs-02"
KLINE, ORTIZ = "user:adm.kline", "user:m.ortiz"
REBUILD = f"rebuild-host@{WS}"
REMOVE = "remove-scheduled-task@persistence:scheduled-task/\\exampleupdater@fs-02"
RESET = f"reset-credential@{KLINE}"
CONTAIN = [f"isolate-host@{WS}", f"isolate-host@{FS}", f"disable-account@{KLINE}", f"disable-account@{ORTIZ}",
           "block-endpoint@endpoint:updates.example.net"]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def data(self):
        self.assertTrue((PHISHED / "record.toml").is_file(), "the scenario is not there")
        return scenarios.read(PHISHED)[0]

    def built(self, data=None):
        return plan.build(record.Record(data or self.data()), self.library)


class TheResponses(Base):
    def test_they_are_written_and_drafted(self):
        for number in RESPONSES:
            with self.subTest(number):
                technique = self.library.technique(number)
                self.assertEqual(technique.rejected, [])
                self.assertIsNotNone(technique.response)
                self.assertEqual(technique.response.author, "claude-sonnet-5-5")

    def test_what_removes_or_rebuilds_also_verifies_and_what_isolates_also_captures(self):
        for number in RESPONSES:
            response = self.library.technique(number).response
            self.assertIsNotNone(response, number)
            for platform in {u["platform"] for u in response.uses}:
                chosen = {(u["action"], u["target"]) for u in response.uses if u["platform"] == platform}
                for name, target in chosen:
                    classes = set(self.library.actions[name].classes)
                    if classes & {"remove", "rebuild"}:
                        self.assertTrue(any(t == target and "verify" in self.library.actions[a].classes
                                            for a, t in chosen), (number, platform, name))
                    if name == "isolate-host":
                        self.assertIn(("capture-volatile", target), chosen, number)
                    if name == "return-to-service":
                        self.assertIn(("lift-isolation", target), chosen, number)


class Phished(Base):
    def test_the_scenario_passes(self):
        self.data()
        self.assertEqual(scenarios.run(PHISHED, self.library), [])

    def test_it_expects_what_the_plan_asks_at_least(self):
        expect = scenarios.read(PHISHED)[2] if (PHISHED / "expect.toml").is_file() else {}
        self.assertIn([f"capture-volatile@{WS}", REBUILD], expect.get("before", []))
        self.assertIn(["group:containment", RESET], expect.get("before", []))
        self.assertIn(["decision:scope-settled", REMOVE], expect.get("before", []))
        self.assertIn(f"reset-credential@{ORTIZ}", expect.get("repeated", []))
        self.assertIn(f"rebuild-host@{FS}", expect.get("exclude", []))
        self.assertEqual(expect.get("gates", {}).get(REBUILD), "two-person")
        self.assertIn("M1026", expect.get("harden", []))
        mutations = expect.get("mutation", [])
        self.assertEqual({m["op"] for m in mutations}, set(scenarios.OPS) - set(scenarios.PROCEDURE_OPS))
        self.assertLessEqual({"I04", "I05", "I06", "I07", "I09", "I10", "I11", "I13"},
                             {m["expect"] for m in mutations})

    def test_it_expects_the_research_of_the_design(self):
        expect = scenarios.read(PHISHED)[2]
        keys = ["remove-scheduled-task/exampleos-server/12.4", "reset-credential/unknown/unknown"]
        self.assertLessEqual(set(keys), set(expect.get("research", [])))
        self.assertIn([REMOVE, keys[0]], expect.get("waits", []))
        self.assertIn(REBUILD, expect.get("runbook", []))
        self.assertEqual(expect.get("binding"), "synthetic-stack")
        self.assertLessEqual({"I32", "I33", "I39"}, {m["expect"] for m in expect.get("mutation", [])})

    def test_research_expectations_that_do_not_hold_are_said(self):
        expect = scenarios.read(PHISHED)[2]
        found = self.built()
        said = scenarios._expectations(found, self.data(), {"research": ["a/b/c"], "runbook": [REBUILD],
                                                            "waits": [[f"isolate-host@{WS}", expect["research"][0]]]},
                                       self.library)
        self.assertEqual([line.split(":")[0] for line in said], ["research", "waits", "runbook"], said)

    def confirmed(self):
        data = self.data()
        return plan.build(record.Record(data), self.library, "synthetic-stack",
                          confirmed={"record_sha256": record.sha256(data), "by": "responder-one"})

    def test_the_notes_time_zone_is_a_detail_and_holds_no_containment_once_confirmed(self):
        self.assertEqual([row.get("kind") for row in self.data()["contradiction"]], ["detail"])
        found = self.confirmed()
        group = next(g for g in found["groups"] if g["id"] == "containment")
        self.assertEqual((group["partial"], group["held_out"]), (False, []))
        for sid in (*CONTAIN, f"revoke-sessions@{KLINE}", f"revoke-sessions@{ORTIZ}", "quarantine-mail@incident"):
            self.assertIn(sid, group["members"])
        node = "decision:c:listed:d1+f5"
        self.assertFalse(scenarios.reaches(found, node, f"isolate-host@{WS}"))
        for sid in (REBUILD, REMOVE, RESET):
            self.assertTrue(scenarios.reaches(found, node, sid), sid)

    def test_before_it_is_confirmed_the_mark_releases_nothing(self):
        found = self.built()
        self.assertTrue(scenarios.reaches(found, "decision:c:listed:d1+f5", f"isolate-host@{WS}"))

    def test_the_resets_do_not_wait_for_the_laptops_rebuild(self):
        found = self.built()
        self.assertFalse(scenarios.reaches(found, REBUILD, f"reset-credential@{ORTIZ}"))
        self.assertFalse(scenarios.reaches(found, REMOVE, f"reset-credential@{ORTIZ}"))
        self.assertFalse(scenarios.reaches(found, f"verify-host@{WS}", f"return-to-service@{FS}"))
        # its own verifications and those of the accounts used on it are still waited for
        for sid in (f"verify-host@{FS}", f"verify-credential-dead@{KLINE}"):
            self.assertTrue(scenarios.reaches(found, sid, f"return-to-service@{FS}"), sid)

    def test_a_compromised_directory_is_still_cleaned_before_the_resets(self):
        data = self.data()
        data["answers"].update(identity_plane_compromised="yes", identity_plane_compromised_by="responder-one")
        data["device"].append({"id": "d9", "hostname": "DC-01", "function": "directory", "basis": "asserted",
                               "by": "responder-one"})
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d9"], "standing": "confirmed",
                                "basis": "asserted", "by": "responder-one", "time": "2026-03-03T11:00:00Z",
                                "technique": "T1003.001"})
        dumped = next(t for t in data["technique"] if t["id"] == "T1003.001")
        dumped["on"].append("d9")
        dumped["findings"].append("f9")
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])
        found = self.built(data)
        self.assertTrue(scenarios.reaches(found, "rebuild-host@device:dc-01", f"reset-credential@{ORTIZ}"))
        self.assertFalse(scenarios.reaches(found, REBUILD, f"reset-credential@{ORTIZ}"))

    def test_what_is_not_confirmed_is_asked_for_each_thing_and_last(self):
        found = self.built()
        asked = {d["id"]: d for d in found["decisions"] if d["id"].startswith("decision:unconfirmed")}
        self.assertEqual(set(asked), {f"decision:unconfirmed:{d['about'][0]}" for d in asked.values()})
        self.assertEqual(len(asked), 3, sorted(asked))
        node = f"decision:unconfirmed:{REMOVE.partition('@')[2]}"
        self.assertIn(node, asked)
        self.assertIn("f6 (probable)", asked[node]["question"])
        self.assertTrue(scenarios.reaches(found, "decision:scope-settled", node))
        self.assertTrue(asked[node]["informed_by"])
        for decision in asked.values():
            for sid in decision["informed_by"]:
                self.assertTrue(sid.startswith(("preserve-", "capture-", "image-", "snapshot-")), sid)
                self.assertTrue(scenarios.reaches(found, sid, decision["id"]), sid)

    def test_what_nothing_acts_on_is_listed_with_why(self):
        found = self.built()
        untouched = {row["target"]: row["why"] for row in found["untouched"]}
        self.assertEqual(untouched["file:c:\\programdata\\exupd\\exupd.exe"], "no finding says what it is")
        process = next(t for t in untouched if t.startswith("process:"))
        self.assertEqual(untouched[process], f"covered by the rebuild of {WS}")

    def test_the_message_is_quarantined_in_the_one_move(self):
        group = next(g for g in self.built()["groups"] if g["id"] == "containment")
        self.assertIn("quarantine-mail@incident", group["members"])

    def test_moving_the_message_does_not_stand_in_for_finding_the_foothold(self):
        given = {"basis": "asserted", "by": "a"}
        data = {"schema": "clear-record/1", "id": "INC-0010", "author": "a",
                "device": [{"id": "d1", "hostname": "WS-0142", **given}],
                "technique": [{"id": number, "standing": "suspected", "platform": "Windows", "on": ["d1"], **given}
                              for number in ("T1566.001", "T1566.002")],
                "answers": {"data_left": "yes", "data_left_by": "a"}}
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])
        found = self.built(data)
        self.assertTrue(found["return_to_hunt"])
        ids = {s["id"]: s for s in found["steps"]}
        self.assertIn("quarantine-mail@incident", ids)
        self.assertFalse(scenarios.reaches(found, "decision:foothold", "quarantine-mail@incident"))
        seen = [s for s in ids if self.library.actions[ids[s]["action"]].visible and s != "quarantine-mail@incident"]
        self.assertTrue(seen)
        for sid in seen:
            self.assertTrue(scenarios.reaches(found, "decision:foothold", sid), sid)
        self.assertEqual(lint.problems(found, record.Record(data), self.library), [])
        # and the linter holds it on its own
        found["edges"] = [e for e in found["edges"] if e["from"] != "decision:foothold"]
        refused = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in refused if p.startswith("I10 ")], refused)

    def test_what_was_observed_is_hunted_before_scope_is_settled(self):
        found = self.built()
        scope = next(d for d in found["decisions"] if d["id"] == "decision:scope-settled")
        for number in ("T1021.001", "T1053.005", "T1003.001", "T1059.001"):
            self.assertIn(f"hunt@technique:{number}", scope["informed_by"])

    def test_a_small_incident_still_settles_scope_in_one_step_and_holds_the_hunt(self):
        given = {"basis": "asserted", "by": "a"}
        data = {"schema": "clear-record/1", "id": "INC-0009", "author": "a",
                "device": [{"id": "d1", "hostname": "WS-0142", **given}],
                "persistence": [{"id": "p1", "kind": "scheduled-task", "name": "thing", "on": "d1", **given}],
                "finding": [{"id": "f1", "kind": "persistence-present", "about": ["p1", "d1"], "standing": "confirmed",
                             **given}],
                "technique": [{"id": "T1053.005", "standing": "observed", "platform": "Windows", "on": ["p1", "d1"],
                               **given}],
                "answers": {k: v for q in ("identity_plane_compromised", "privileged_credential_exposed",
                                           "management_plane_compromised") for k, v in ((q, "no"), (f"{q}_by", "a"))}}
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])
        found = self.built(data)
        scope = next(d for d in found["decisions"] if d["id"] == "decision:scope-settled")
        self.assertTrue(scope["one_step"])
        self.assertIn("hunt@technique:T1053.005", [s["id"] for s in found["steps"]])
        self.assertEqual(lint.problems(found, record.Record(data), self.library), [])

    def test_with_no_active_harm_containment_is_one_group_of_all_of_it(self):
        data = self.data()
        data["answers"].update(active_harm="no", active_harm_by="responder-one")
        found = self.built(data)
        group = next(g for g in found["groups"] if g["id"] == "containment")
        self.assertLessEqual(set(CONTAIN), set(group["members"]))
        self.assertFalse(group["partial"])

    def refused(self, data, found, *invariants):
        lines = lint.problems(found, record.Record(data), self.library)
        for invariant in invariants:
            self.assertTrue([p for p in lines if p.startswith(invariant + " ")], (invariant, lines[:5]))

    def moved(self, found, sid):
        """The plan with a step moved to the very start: nothing precedes it."""
        found = copy.deepcopy(found)
        group = next((g["id"] for g in found["groups"] if sid in g["members"]), None)
        if group:
            found = scenarios.mutate(found, {"op": "leave-group", "step": sid})
        found["edges"] = [e for e in found["edges"] if e["to"] != sid]
        scenarios._after(found)
        next(s for s in found["steps"] if s["id"] == sid)["wave"] = 0
        return found

    def test_a_step_moved_to_the_start_is_refused(self):
        data = self.data()
        found = self.built(data)
        for sid, invariants in ((RESET, ("I05", "I07", "I08", "I22")), (REBUILD, ("I04", "I07", "I08", "I13")),
                                (REMOVE, ("I07", "I13")), (f"return-to-service@{WS}", ("I06", "I23")),
                                (f"lift-isolation@{FS}", ("I23", "I27")),
                                (f"enable-account@{KLINE}", ("I27",))):
            with self.subTest(sid):
                self.refused(data, self.moved(found, sid), *invariants)

    def test_random_parts_of_it_are_planned_or_refused_as_records(self):
        whole = self.data()
        planned = 0
        for seed in range(50):
            rng = random.Random(seed)
            data = copy.deepcopy(whole)
            kept = set()
            for kind in sorted(ENTITY_KINDS, key=lambda k: k not in ("device", "user", "resource")):
                # what lives on something that went, goes with it
                rows = [row for row in data.get(kind, []) if rng.random() < 0.75
                        and all(row.get(key) is None or row[key] in kept for key in ("device", "on", "held_on"))]
                data[kind] = rows
                kept |= {row["id"] for row in rows}
            data = {k: v for k, v in data.items() if v != []}
            data["finding"] = [f for f in data.get("finding", []) if set(f["about"]) <= kept]
            findings = {f["id"] for f in data["finding"]}
            for row in data.get("technique", []):
                row["on"] = [e for e in row.get("on", []) if e in kept]
                row["findings"] = [f for f in row.get("findings", []) if f in findings]
                if not row["findings"]:
                    del row["findings"]
            data["done"] = [d for d in data.get("done", []) if d["target"] in kept]
            data["contradiction"] = [c for c in data.get("contradiction", [])
                                     if set(c["between"]) <= kept | findings]
            if record.problems(data, self.library.skeletons, self.library.actions):
                continue
            with self.subTest(seed=seed):
                try:
                    found = plan.build(record.Record(data), self.library)
                except PlanConflict as error:
                    self.fail(str(error))
                self.assertEqual(lint.problems(found, record.Record(data), self.library), [])
                self.assertEqual(found["incomplete"], [])
                planned += 1
        self.assertGreater(planned, 40)


class TheHarness(unittest.TestCase):
    PLAN = {"steps": [{"id": "a", "group": "g", "after": [], "approver": "x", "rollback": "y", "gate": "two-person"},
                      {"id": "b", "group": None, "after": ["a"]}],
            "edges": [{"from": "a", "to": "b"}], "groups": [{"id": "g", "members": ["a"]}],
            "decisions": [{"id": "decision:d"}]}

    def test_each_fault_leaves_the_rest_well_formed(self):
        made = scenarios.mutate(self.PLAN, {"op": "drop-edge", "from": "a", "to": "b"})
        self.assertEqual((made["edges"], made["steps"][1]["after"]), ([], []))
        self.assertEqual(len(self.PLAN["edges"]), 1)
        made = scenarios.mutate(self.PLAN, {"op": "reverse-edge", "from": "a", "to": "b"})
        self.assertEqual((made["steps"][0]["after"], made["steps"][1]["after"]), (["b"], []))
        made = scenarios.mutate(self.PLAN, {"op": "drop-step", "step": "a"})
        self.assertEqual(([s["id"] for s in made["steps"]], made["groups"][0]["members"]), (["b"], []))
        self.assertEqual(scenarios.mutate(self.PLAN, {"op": "lower-gate", "step": "a"})["steps"][0]["gate"], "approve")
        self.assertEqual(scenarios.mutate(self.PLAN, {"op": "drop-decision", "decision": "decision:d"})["decisions"], [])
        gated = {**self.PLAN, "steps": [*self.PLAN["steps"], {"id": "approve-procedure@procedure:k", "after": []},
                                        {"id": "research-procedure@procedure:k", "after": []}],
                 "edges": [*self.PLAN["edges"], {"from": "approve-procedure@procedure:k", "to": "b"}],
                 "research": [{"key": "k", "request_sha256": "a"}]}
        made = scenarios.mutate(gated, {"op": "drop-procedure-gate", "step": "b"})
        self.assertNotIn("approve-procedure@procedure:k", [e["from"] for e in made["edges"]])
        made = scenarios.mutate(gated, {"op": "research-before", "step": "b"})
        self.assertIn(("research-procedure@procedure:k", "b"), [(e["from"], e["to"]) for e in made["edges"]])
        made = scenarios.mutate(gated, {"op": "alter-request", "key": "k"})
        self.assertEqual(made["research"][0]["request_sha256"], "0" * 64)
        for bad in ({"op": "drop-procedure-gate", "step": "a"}, {"op": "alter-request", "key": "x"}):
            with self.assertRaises(ValueError):
                scenarios.mutate(gated, bad)
        for bad in ({"op": "drop-edge", "from": "b", "to": "a"}, {"op": "drop-step", "step": "c"},
                    {"op": "wish"}, {"op": "leave-group", "step": "b"}):
            with self.assertRaises(ValueError):
                scenarios.mutate(self.PLAN, bad)


if __name__ == "__main__":
    unittest.main()
