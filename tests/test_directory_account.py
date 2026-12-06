"""The directory service's own account (docs/notes.md cites Microsoft's two pages): it cannot be deleted or enabled,
and its secret is changed by the directory-wide rotation, twice with a wait between. So nothing disables it, revokes it
or resets it as one account among others. Each half is held twice: what the planner builds, and what the linter,
written on its own, says."""

import json
import unittest

from attackclear import lint, record
from attackclear.model import PlanRejected
from test_plan import ancestors, steps
from test_safety import BY, SID_502, Built, answers, device, finding, identity

ROTATE, AGAIN = "rotate-directory-secrets@incident", "rotate-directory-secrets-again@incident"
OWN = "user:example\\krbtgt"
BRANCH = "user:example\\krbtgt_20111"
FOOTHOLD = "decision:foothold"


def account(name="krbtgt", about=(), standing="probable", plane="yes", admin=True, kind="credential-exposed", **more):
    """The identity record of test_safety with an account of that name exposed; admin: with an administrator exposed
    too, which is a foothold."""
    data = identity(extra_findings=[finding("f9", kind, ["u2", *about], standing)])
    data["user"].append({"id": "u2", "name": name, "type": "service", **BY, **(more or {"domain": "EXAMPLE"})})
    if admin:
        data["user"].append({"id": "u3", "name": "root.kline", "type": "admin", **BY})
        data["finding"].append(finding("f8", "credential-exposed", ["u3"]))
    data["answers"] = answers(active_harm="yes", data_left="no",
                              **({} if plane is None else {"identity_plane_compromised": plane}))
    return data


class Planned(Built):
    def on(self, found, target):
        return sorted(s for s in steps(found) if s.endswith("@" + target))

    def lines(self, data, found):
        return lint.problems(found, record.Record(data), self.library)

    def without(self, found, sid):
        found = json.loads(json.dumps(found))
        found["steps"] = [s for s in found["steps"] if s["id"] != sid]
        found["edges"] = [e for e in found["edges"] if sid not in (e["from"], e["to"])]
        for step in found["steps"]:
            step["after"] = [n for n in step["after"] if n != sid]
        for group in found["groups"]:
            group["members"] = [m for m in group["members"] if m != sid]
            for tier in (group.get("if_not_at_once") or {}).get("order", []):
                tier["steps"] = [m for m in tier["steps"] if m != sid]
        return found


class TheWritableControllersAccount(Planned):
    def test_nothing_is_done_to_the_account_itself(self):
        for what, data in (("a domain", account()), ("compromised", account(kind="compromised")),
                           ("relative id", account("KRBTGT", uid=SID_502))):
            with self.subTest(what):
                found = self.of(data)
                self.assertEqual(self.on(found, record.Record(data).step_target("u2")), [])
                self.assertIn(ROTATE, steps(found))
                self.assertEqual(found["incomplete"], [])
                self.assertIn("disable-account@" + record.Record(data).step_target("u2"),
                              {u["step"] for u in found["unmet"]})

    def test_what_lives_on_the_disputed_account_changes_only_after_the_decision(self):
        data = account(plane="no", kind="compromised")
        data["persistence"] = [{"id": "p9", "kind": "scheduled-task", "name": "thing", "on": "u2", **BY}]
        data["finding"].append(finding("f7", "persistence-present", ["p9"]))
        try:
            found = self.of(data)
        except PlanRejected as refused:
            self.fail(f"no plan: {refused}")
        removal = next(s for s in steps(found) if s.startswith("remove-scheduled-task@"))
        self.assertIn(f"decision:c:answer:{OWN}", ancestors(found, removal))
        self.assertEqual(self.lines(data, found), [])

    def test_the_second_change_is_its_own_gated_step_after_the_first(self):
        found = self.of(account())
        self.assertIn(AGAIN, steps(found))
        self.assertIn(ROTATE, ancestors(found, AGAIN))
        self.assertEqual(steps(found)[AGAIN]["gate"], "two-person")
        self.assertIsNone(steps(found)[AGAIN]["group"])
        self.assertTrue([s for s in steps(found) if s.startswith("verify-rotation@") and AGAIN in ancestors(found, s)])

    def test_the_rotation_is_planned_when_nothing_says_the_identity_plane_is_compromised(self):
        found = self.of(account(plane=None))
        self.assertTrue({ROTATE, AGAIN} <= set(steps(found)))
        self.assertIn("decision:identity-plane", ancestors(found, ROTATE))

    def test_a_clean_identity_plane_is_disputed_by_it(self):
        found = self.of(account(plane="no"))
        node = f"decision:c:answer:{OWN}"
        self.assertIn(node, {d["id"] for d in found["decisions"]})
        self.assertIn(node, ancestors(found, ROTATE))

    def test_its_loss_alone_holds_the_rotations_behind_the_foothold_decision(self):
        for plane in ("yes", None, "no"):
            with self.subTest(plane):
                found = self.of(account(plane=plane, admin=False))
                # a forged ticket stays valid until the secrets are rotated twice: the rotations are planned, held
                for held in (ROTATE, AGAIN):
                    self.assertIn(held, steps(found))
                    self.assertIn(FOOTHOLD, ancestors(found, held))
                self.assertIn(FOOTHOLD, {d["id"] for d in found["decisions"]})
                self.assertIs(found["return_to_hunt"], True)

    def test_a_suspicion_draws_no_rotation(self):
        found = self.of(account(plane=None, standing="suspected"))
        self.assertEqual(self.on(found, OWN), [])
        self.assertNotIn(ROTATE, steps(found))


class AnotherControllersAccount(Planned):
    def test_a_read_only_controllers_account_is_left_to_a_person(self):
        for plane in ("yes", "no", None):
            with self.subTest(plane):
                found = self.of(account("krbtgt_20111", plane=plane))
                self.assertEqual(self.on(found, BRANCH), [])
                self.assertEqual([r["target"] for r in found["incomplete"]], [BRANCH])
        self.assertNotIn(ROTATE, steps(found))      # unanswered: its account draws no directory-wide rotation

    def test_an_account_of_that_name_that_cannot_be_placed_is_left_to_a_person(self):
        for what, data in (("bare", account(uid="k1", plane=None)),
                           ("that relative id, another name", account("kt", uid=SID_502, plane=None))):
            with self.subTest(what):
                target = record.Record(data).step_target("u2")
                found = self.of(data)
                self.assertEqual(self.on(found, target), [])
                self.assertEqual([r["target"] for r in found["incomplete"]], [target])

    def test_a_local_account_of_that_name_is_an_ordinary_one(self):
        data = account(".\\krbtgt", uid="k1", plane=None)
        target = record.Record(data).step_target("u2")
        found = self.of(data)
        self.assertIn("disable-account@" + target, steps(found))


class TheLinterOnItsOwn(Planned):
    def added(self, found, name, target):
        found = json.loads(json.dumps(found))
        action = self.library.actions[name]
        like = next(s for s in found["steps"] if s["action"] == "hand-over")
        found["steps"].append({**like, "id": f"{name}@{target}", "action": name, "target": target,
                               **{k: getattr(action, k) for k in lint.LABELS}})
        return found

    def test_any_change_to_the_account_is_refused(self):
        data = account()
        good = self.of(data)
        for name in ("disable-account", "revoke-sessions", "reset-credential", "verify-credential-dead"):
            with self.subTest(name):
                lines = self.lines(data, self.added(good, name, OWN))
                self.assertTrue([p for p in lines if p.startswith("I18 ") and "directory's own" in p
                                 and not isinstance(p, lint.Missing)], lines)

    def test_a_plan_without_the_rotation_lacks_it(self):
        data = account(plane=None)
        found = self.without(self.without(self.of(data), AGAIN), ROTATE)
        lines = self.lines(data, found)
        self.assertTrue([p for p in lines if isinstance(p, lint.Missing) and p.startswith("I18 ") and p.target == OWN],
                        lines)

    def test_the_second_change_is_required_and_comes_second(self):
        data = account()
        good = self.of(data)
        lines = self.lines(data, self.without(good, AGAIN))
        self.assertTrue([p for p in lines if p.startswith("I22 ") and AGAIN in p], lines)
        found = json.loads(json.dumps(good))
        found["edges"] = [e for e in found["edges"] if e["to"] != AGAIN]
        next(s for s in found["steps"] if s["id"] == AGAIN)["after"] = []
        lines = self.lines(data, found)
        self.assertTrue([p for p in lines if p.startswith("I22 ") and AGAIN in p], lines)

    def test_a_read_only_controllers_account_is_not_quietly_passed(self):
        data = account("krbtgt_20111")
        found = self.of(data)
        found["decisions"] = [d for d in found["decisions"] if not d["id"].startswith(lint.UNHANDLED)]
        found["edges"] = [e for e in found["edges"] if not e["from"].startswith(lint.UNHANDLED)
                          and not e["to"].startswith(lint.UNHANDLED)]
        found["incomplete"] = []
        lines = self.lines(data, found)
        self.assertTrue([p for p in lines if p.startswith("I18 ") and BRANCH in p], lines)

    def test_a_rotation_not_held_behind_the_foothold_decision_is_refused(self):
        data = account(plane=None, admin=False)
        good = self.of(data)
        for sid in (ROTATE, AGAIN):
            with self.subTest(sid):
                found = json.loads(json.dumps(good))
                found["edges"] = [e for e in found["edges"] if not (e["from"] == FOOTHOLD and e["to"] in (
                    ROTATE, AGAIN, "group:resets"))]
                lines = self.lines(data, found)
                self.assertTrue([p for p in lines if p.startswith("I22 ") and sid in p], lines)


if __name__ == "__main__":
    unittest.main()
