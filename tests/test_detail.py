"""Which contradictions hold containment (owner's decision): only those about which machine or account this is, or
whether the activity happened. One explicitly marked a detail, on a record a person confirmed, is still put to a person,
and wholly reversible containment goes ahead while harm may be active. Planned with the shipped content."""

import copy
import unittest

from attackclear import lint, plan, record, scenarios
from attackclear.library import Library

BY = {"basis": "asserted", "by": "responder-one"}
ISOLATE, REMOVE = "isolate-host@device:ws-1", "remove-scheduled-task@persistence:scheduled-task/job@ws-1"
REBUILD, DISABLE = "rebuild-host@device:ws-1", "disable-account@user:k.ng"
RESET = "reset-credential@user:k.ng"
NODE = "decision:c:listed:d1+f1"


def incident(*marks, between=("d1", "f1"), answers=None, **tables):
    """One compromised workstation with a planted task and an account used on it; each of marks is one listed
    contradiction: a dict of what is added to its row (None for a key leaves it out)."""
    data = {"schema": "clear-record/1", "id": "INC-0200", "author": "responder-one",
            "device": [{"id": "d1", "hostname": "WS-1", "os_type": "Windows", **BY}],
            "user": [{"id": "u1", "name": "k.ng", **BY}],
            "persistence": [{"id": "p1", "kind": "scheduled-task", "name": "job", "on": "d1", **BY}],
            "finding": [{"id": "f1", "kind": "compromised", "about": ["d1"], "standing": "confirmed",
                         "time": "2026-03-01T10:00:00Z", **BY},
                        {"id": "f2", "kind": "persistence-present", "about": ["p1", "d1"], "standing": "confirmed",
                         "time": "2026-03-01T11:00:00Z", **BY},
                        {"id": "f3", "kind": "credential-exposed", "about": ["u1"], "standing": "confirmed",
                         "time": "2026-03-01T12:00:00Z", **BY},
                        {"id": "f4", "kind": "logged-on", "about": ["u1", "d1"], "standing": "confirmed", **BY}],
            "contradiction": [{"between": list(between), "why": f"Version {n}: the note and the log give other times.",
                               "by": "responder-one", **mark} for n, mark in enumerate(marks)]}
    if answers:
        data["answers"] = {k: v for q, a in answers.items() for k, v in ((q, a), (f"{q}_by", "responder-one"))}
    for name, rows in tables.items():
        data.setdefault(name, []).extend(rows)
    return data


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def built(self, data, confirmed=True):
        self.assertEqual(record.problems(data, self.library.skeletons, self.library.actions), [])
        made = record.Record(data)
        confirmation = {"record_sha256": record.sha256(data), "by": "responder-one"} if confirmed else None
        found = plan.build(made, self.library, confirmed=confirmation)
        self.assertEqual(lint.problems(found, made, self.library), [])
        return found

    def held(self, found):
        return {row["step"] for g in (*found["groups"], found.get("no_group") or {}) for row in g.get("held_out", [])}

    def members(self, found):
        return set(next((g["members"] for g in found["groups"] if g["id"] == "containment"), []))

    def assertHeld(self, found, node=NODE):
        self.assertIn(ISOLATE, self.held(found))
        self.assertTrue(scenarios.reaches(found, node, ISOLATE))

    def assertWentAhead(self, found, node=NODE):
        self.assertIn(ISOLATE, self.members(found))
        self.assertNotIn(ISOLATE, self.held(found))
        self.assertFalse(scenarios.reaches(found, node, ISOLATE))


class Held(Base):
    def test_unmarked_is_held(self):
        self.assertHeld(self.built(incident({})))

    def test_any_other_kind_is_held(self):
        for kind in ("identity", "occurrence", "Detail", "details", "time"):
            with self.subTest(kind):
                self.assertHeld(self.built(incident({"kind": kind})))

    def test_marked_and_not_confirmed_is_held(self):
        self.assertHeld(self.built(incident({"kind": "detail"}), confirmed=False))
        # a model's mark likewise
        data = incident({"kind": "detail"})
        data["proposed_by"] = ["a-model"]
        self.assertHeld(self.built(data, confirmed=False))

    def test_with_no_active_harm_every_contradiction_holds_everything(self):
        found = self.built(incident({"kind": "detail"}, answers={"active_harm": "no"}))
        self.assertTrue(scenarios.reaches(found, NODE, ISOLATE))

    def test_mixed_kinds_on_one_target_are_held(self):
        # two rows between the same members, one of them unmarked
        self.assertHeld(self.built(incident({"kind": "detail"}, {})))
        # two contradictions that touch the same device, one unmarked
        data = incident({"kind": "detail"})
        data["contradiction"].append({"between": ["f2"], "why": "Whether the task was there.", "by": "responder-one"})
        found = self.built(data)
        self.assertIn(ISOLATE, self.held(found))
        self.assertTrue(scenarios.reaches(found, "decision:c:listed:f2", ISOLATE))

    def test_two_machines_or_two_accounts_are_never_a_detail(self):
        data = incident({"kind": "detail"}, between=("d1", "d2"),
                        device=[{"id": "d2", "hostname": "WS-2", **BY}])
        self.assertHeld(self.built(data), "decision:c:listed:d1+d2")
        data = incident({"kind": "detail"}, between=("f1", "f9"),
                        device=[{"id": "d2", "hostname": "WS-2", **BY}])
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d2"], "standing": "confirmed",
                                "time": "2026-03-01T10:00:00Z", **BY})
        self.assertHeld(self.built(data), "decision:c:listed:f1+f9")

    def test_same_named_accounts_are_never_a_detail(self):
        data = incident({"kind": "detail"}, between=("u1", "f1"),
                        user=[{"id": "u2", "name": "k.ng", "domain": "LAB", **BY}])
        found = self.built(data)
        self.assertIn(DISABLE, self.held(found))
        self.assertIn(ISOLATE, self.held(found))

    def test_intakes_two_names_for_one_thing_are_never_a_detail(self):
        for why in ("hostname: 'WS-1' and 'WS-9'", "uid: 'a' and 'b'", "domain: 'x' and 'y'"):
            data = incident({"kind": "detail"}, between=("d1",))
            data["contradiction"][0].update(why=why)
            found = self.built(data)
            self.assertTrue(ISOLATE in self.held(found) or scenarios.reaches(found, "decision:c:listed:d1", ISOLATE), why)

    def test_whether_it_happened_is_never_a_detail(self):
        for change in ({"standing": "refuted"}, {"standing": "suspected"}, {"technique": "T1053.005"}):
            with self.subTest(change):
                data = incident({"kind": "detail"}, between=("f1", "f9"))
                data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d1"], "standing": "confirmed",
                                        "time": "2026-03-01T10:00:00Z", **BY, **change})
                if "technique" in change:
                    data["technique"] = [{"id": "T1053.005", "standing": "observed", "platform": "Windows",
                                          "on": ["d1"], "findings": ["f9"], **BY}]
                found = self.built(data)
                self.assertTrue(scenarios.reaches(found, "decision:c:listed:f1+f9", ISOLATE))


class WentAhead(Base):
    def test_reversible_containment_goes_and_the_question_is_still_asked(self):
        found = self.built(incident({"kind": "detail"}))
        self.assertWentAhead(found)
        self.assertIn(NODE, {d["id"] for d in found["decisions"]})
        self.assertEqual([c["detail"] for c in found["contradictions"]], [True])

    def test_removal_rebuild_and_reset_still_wait(self):
        data = incident({"kind": "detail"}, between=("d1", "u1"))
        data["finding"][1]["about"] = ["p1", "d1"]
        found = self.built(data)
        node = "decision:c:listed:d1+u1"
        for sid in (REMOVE, RESET):
            self.assertTrue(scenarios.reaches(found, node, sid), sid)
        self.assertWentAhead(found, node)

    def test_what_cannot_wholly_be_undone_still_waits(self):
        data = incident({"kind": "detail"}, between=("u1", "f1"),
                        persistence=[{"id": "p2", "kind": "key-or-token", "name": "ci-key", "on": "u1", **BY}])
        data["finding"].append({"id": "f9", "kind": "credential-exposed", "about": ["p2"], "standing": "confirmed",
                                "time": "2026-03-01T10:00:00Z", **BY})
        found = self.built(data)
        node = "decision:c:listed:f1+u1"
        self.assertIn(DISABLE, self.members(found))
        key = next(s["id"] for s in found["steps"] if s["action"] == "revoke-cloud-key")
        self.assertEqual(self.library.actions["revoke-cloud-key"].reversible, "partly")
        self.assertTrue(scenarios.reaches(found, node, key))
        self.assertNotIn(key, self.members(found))

    def test_where_only_containment_is_touched_a_person_is_asked_before_the_hand_over(self):
        data = incident({"kind": "detail"}, between=("e1",),
                        endpoint=[{"id": "e1", "domain": "bad.example.net", **BY}])
        data["finding"].append({"id": "f9", "kind": "malicious", "about": ["e1"], "standing": "confirmed",
                                "time": "2026-03-01T10:00:00Z", **BY})
        found = self.built(data)
        node = "decision:c:listed:e1"
        self.assertIn(node, {d["id"] for d in found["decisions"]})
        self.assertIn("block-endpoint@endpoint:bad.example.net", self.members(found))
        self.assertTrue(scenarios.reaches(found, node, "hand-over@incident"))


class Linted(Base):
    """The linter judges what is a detail on its own."""

    def refused(self, made_with, held_data, confirmed_flag=True):
        """A plan made as if this were a detail, checked against a record that says it is not."""
        found = self.built(made_with)
        found = copy.deepcopy(found)
        found["record_sha256"] = record.sha256(held_data)
        found["record_confirmed"] = confirmed_flag
        lines = lint.problems(found, record.Record(held_data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I21 ") and ISOLATE in p], lines[:8])

    def test_a_plan_that_let_containment_go_without_the_mark(self):
        self.refused(incident({"kind": "detail"}), incident({}))
        self.refused(incident({"kind": "detail"}), incident({"kind": "detail"}, {}))
        self.refused(incident({"kind": "detail"}), incident({"kind": "detail"}), confirmed_flag=False)

    def test_a_plan_that_let_containment_go_with_no_active_harm(self):
        self.refused(incident({"kind": "detail"}), incident({"kind": "detail"}, answers={"active_harm": "no"}))

    def test_an_eradication_let_go_before_a_detail_is_decided(self):
        data = incident({"kind": "detail"})
        found = self.built(data)
        found["edges"] = [e for e in found["edges"] if not (e["from"] == NODE and e["to"] in (REMOVE, REBUILD))]
        scenarios._after(found)
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I21 ")], lines[:8])

    def test_a_detail_nobody_is_asked_about(self):
        data = incident({"kind": "detail"})
        found = scenarios.mutate(self.built(data), {"op": "drop-decision", "decision": NODE})
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I21 ")], lines[:8])


if __name__ == "__main__":
    unittest.main()
