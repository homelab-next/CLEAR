import copy
import random
import tempfile
import unittest

import example
import planning
from planning import before, gate, rule, toml_rules
from attackclear import derive, order, record, rules, select
from attackclear.model import PlanConflict
from attackclear.select import Step

TASK = r"persistence:scheduled-task/\exampleupdater@fs-02"
WS, FS = "device:ws-0142", "device:fs-02"
MO, AK = "user:m.ortiz", "user:adm.kline"
ENDPOINT = "endpoint:updates.example.net"

TOGETHER = rule(id="R07", kind="together", then="contain", group="containment", window="one change window",
                fallback=["identity", "network", "machines"],
                warning="If this is not done at once the attacker may notice.",
                partial_when=["answer:active_harm=yes"],
                doubtful=["then:contradicted", "then:weak-identity", "then:irreversible"])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def apply(self, rows, ids, data=None, protected=(), contradictions=None, actions=None, **step_fields):
        """Ordered, for steps named "<action>@<target>". step_fields: {step id: {field: value}} as `fields`."""
        library = planning.library(tempfile.mkdtemp(dir=self.tmp.name), order=toml_rules(rows), actions=actions)
        made = record.Record(data or example.record())
        implied = derive.implied(made, library)
        fields = step_fields.get("fields", {})
        steps = [Step(i, i.split("@")[0], i.split("@", 1)[1], **{"because": [], "standing": "confirmed",
                                                               **fields.get(i, {})}) for i in ids]
        given = copy.deepcopy(steps)
        found = order.apply(steps, made, library, rules.load(library.data_dir), implied,
                            derive.contradictions(made) if contradictions is None else contradictions,
                            list(protected))
        self.assertEqual(steps, given, "the steps handed in are not changed")
        self.found = found
        return found

    # these steps are given by hand, often with nothing to contain: the engine's own stop for a foothold, which
    # test_safety covers, is left out of what the rules are judged by
    def pairs(self, found=None):
        return {(e["from"], e["to"]) for e in (found or self.found).graph.edges()
                if "decision:foothold" not in (e["from"], e["to"])}

    def ids(self):
        added = {f"hunt@technique:{n}" for n in order.FALLBACK_HUNTS}
        return [s.id for s in self.found.steps
                if s.id not in added or self.found.graph.after(s.id) != ["decision:foothold"]]


class Before(Base):
    def test_same(self):
        self.apply([before("R03", "preserve-volatile", "destroys-volatile", "same")],
                   [f"capture-volatile@{WS}", f"capture-volatile@{FS}", f"rebuild-host@{WS}"])
        self.assertEqual(self.pairs(), {(f"capture-volatile@{WS}", f"rebuild-host@{WS}")})
        self.assertEqual(self.found.graph.edges()[0]["rule"], "R03")
        self.assertEqual(self.found.graph.edges()[0]["kind"], "rule")

    def test_incident(self):
        self.apply([before("R02", "responder-access", "contain", "incident")],
                   ["test-responder-access@incident", f"isolate-host@{WS}", f"isolate-host@{FS}"])
        self.assertEqual(self.pairs(), {("test-responder-access@incident", f"isolate-host@{WS}"),
                                        ("test-responder-access@incident", f"isolate-host@{FS}")})

    def test_logged_on(self):
        self.apply([before("R08", "contain", "credential-reset", "logged-on")],
                   [f"isolate-host@{WS}", f"isolate-host@{FS}", f"reset-credential@{MO}", f"reset-credential@{AK}"])
        self.assertEqual(self.pairs(), {(f"isolate-host@{WS}", f"reset-credential@{MO}"),
                                        (f"isolate-host@{WS}", f"reset-credential@{AK}"),
                                        (f"isolate-host@{FS}", f"reset-credential@{AK}")})

    def test_on_by_finding_and_by_where_the_entity_lives(self):
        # no "on" finding in the example: the persistence says it is on fs-02
        self.apply([before("R13", "remove", "return", "on")],
                   [f"remove-scheduled-task@{TASK}", f"return-to-service@{FS}", f"return-to-service@{WS}"],
                   data=self.not_fs())
        self.assertEqual(self.pairs(), {(f"remove-scheduled-task@{TASK}", f"return-to-service@{FS}")})

    def test_connected_and_executed(self):
        data = example.record()
        data["finding"].append({"id": "f9", "kind": "connected", "about": ["d1", "e1"], "standing": "probable",
                                "basis": "asserted", "by": "a"})
        self.apply([before("R30", "contain", "preserve-volatile", "connected")],
                   [f"block-endpoint@{ENDPOINT}", f"capture-volatile@{WS}", f"capture-volatile@{FS}"], data=data)
        self.assertEqual(self.pairs(), {(f"block-endpoint@{ENDPOINT}", f"capture-volatile@{WS}")})
        self.apply([before("R31", "preserve-durable", "contain", "executed")], [f"image-disk@{WS}"])
        self.assertEqual(self.pairs(), set())

    def not_fs(self):
        """The example with nothing said to be on fs-02."""
        data = example.record()
        example.entry(data, "finding", "f6")["standing"] = "refuted"
        return data

    def test_a_device_with_persistence_on_it_is_compromised(self):
        self.apply([before("R08", "contain", "credential-reset", "logged-on", where=["first:compromised"])],
                   [f"isolate-host@{WS}", f"isolate-host@{FS}", f"reset-credential@{AK}"])
        self.assertIn((f"isolate-host@{FS}", f"reset-credential@{AK}"), self.pairs())

    def test_first_and_then_filters(self):
        self.apply([before("R08", "contain", "credential-reset", "logged-on", where=["first:compromised"])],
                   [f"isolate-host@{WS}", f"isolate-host@{FS}", f"reset-credential@{AK}"], data=self.not_fs())
        self.assertEqual(self.pairs(), {(f"isolate-host@{WS}", f"reset-credential@{AK}")})
        self.apply([before("R30", "responder-access", "contain", "incident", where=["then:compromised"])],
                   ["test-responder-access@incident", f"isolate-host@{WS}", f"isolate-host@{FS}"], data=self.not_fs())
        self.assertEqual(self.pairs(), {("test-responder-access@incident", f"isolate-host@{WS}")})

    def test_ensure_adds_exactly_one_step_and_edge(self):
        rows = [before("R03", "preserve-volatile", "destroys-volatile", "same", ensure="capture-volatile")]
        self.apply(rows, [f"rebuild-host@{WS}"])
        self.assertEqual(self.ids(), [f"capture-volatile@{WS}", f"rebuild-host@{WS}"])
        self.assertEqual(self.pairs(), {(f"capture-volatile@{WS}", f"rebuild-host@{WS}")})
        self.assertEqual(self.found.graph.edges()[0]["kind"], "ensure")
        self.apply(rows, [f"capture-volatile@{WS}", f"rebuild-host@{WS}"])
        self.assertEqual(len(self.ids()), 2)
        self.assertEqual(self.found.graph.edges()[0]["kind"], "rule")

    def test_ensure_on_each_related_entity_and_on_the_incident(self):
        self.apply([before("R08", "contain", "credential-reset", "logged-on", ensure="isolate-host",
                           where=["first:compromised"])], [f"reset-credential@{AK}"], data=self.not_fs())
        # nothing says fs-02 is compromised: only ws-0142 is ensured
        self.assertEqual(self.ids(), [f"isolate-host@{WS}", f"reset-credential@{AK}"])
        self.apply([before("R02", "responder-access", "contain", "incident", ensure="test-responder-access")],
                   [f"isolate-host@{WS}", f"isolate-host@{FS}"])
        self.assertIn("test-responder-access@incident", self.ids())
        self.assertEqual(len(self.pairs()), 2)

    def test_an_ensured_step_is_ordered_by_the_other_rules(self):
        self.apply([before("R01", "confirm-record", "any", "incident", where=["then:changing"],
                           ensure="confirm-record"),
                    before("R08", "contain", "credential-reset", "logged-on", ensure="isolate-host")],
                   [f"reset-credential@{MO}"])
        self.assertIn(("confirm-record@incident", f"isolate-host@{WS}"), self.pairs())

    def test_what_cannot_be_ensured_is_reported(self):
        self.apply([before("R04", "preserve-volatile", "contain", "same", ensure="capture-volatile",
                           when=["answer:active_harm=no"])], [f"disable-account@{MO}"],
                   data=self.harm("no"))
        self.assertEqual([(u["rule"], u["step"]) for u in self.found.unmet], [("R04", f"disable-account@{MO}")])

    def harm(self, value):
        data = example.record()
        data["answers"]["active_harm"] = value
        if value != "unknown":
            data["answers"]["active_harm_by"] = "a"
        return data

    def test_a_when_that_does_not_hold_adds_nothing(self):
        rows = [before("R04", "preserve-volatile", "contain", "same", ensure="capture-volatile",
                       when=["answer:active_harm=no"])]
        # docs/decisions.md R04: unsure is treated as active, and isolation does not wait
        for value in ("unknown", "yes"):
            self.apply(rows, [f"isolate-host@{WS}"], data=self.harm(value))
            self.assertEqual((self.ids(), self.pairs()), ([f"isolate-host@{WS}"], set()))
            self.assertEqual(self.found.consulted, ["active_harm"])
        self.apply(rows, [f"isolate-host@{WS}"], data=self.harm("no"))
        self.assertEqual(self.pairs(), {(f"capture-volatile@{WS}", f"isolate-host@{WS}")})


class Together(Base):
    def test_a_group_is_a_barrier(self):
        rows = [before("R03", "preserve-durable", "contain", "same"),
                before("R30", "responder-access", "contain", "incident"),
                before("R06", "contain", "attacker-visible", "incident"),
                TOGETHER]
        found = self.apply(rows, [f"image-disk@{WS}", f"image-disk@{FS}", "test-responder-access@incident",
                                  f"isolate-host@{WS}", f"isolate-host@{FS}", f"disable-account@{MO}",
                                  f"reset-credential@{AK}"])
        members = sorted([f"isolate-host@{WS}", f"isolate-host@{FS}", f"disable-account@{MO}"])
        self.assertEqual(found.groups[0]["members"], members)
        self.assertEqual((found.groups[0]["id"], found.groups[0]["window"]), ("containment", "one change window"))
        for first in (f"image-disk@{WS}", f"image-disk@{FS}", "test-responder-access@incident",
                      "group:containment"):
            for member in members:
                self.assertTrue(found.graph.reaches(first, member), (first, member))
        for first in (f"image-disk@{WS}", f"image-disk@{FS}", "test-responder-access@incident"):
            self.assertTrue(found.graph.reaches(first, "group:containment"), "approval comes after what precedes")
        waves = found.graph.waves()
        self.assertEqual(len({waves[m] for m in members}), 1)
        for member in members:
            self.assertFalse(set(members) & found.graph.ancestors(member))
            self.assertTrue(found.graph.reaches(member, f"reset-credential@{AK}"))
        # what precedes the group points at its node, what follows it hangs from its end: no pair is written
        self.assertEqual(found.graph.before("group:containment:done"), members)
        for member in members:
            self.assertEqual(found.graph.before(member), ["group:containment"])
            self.assertEqual(found.graph.after(member), ["group:containment:done"])
        self.assertIn(f"reset-credential@{AK}", found.graph.after("group:containment:done"))

    def test_the_order_when_it_cannot_all_happen_at_once(self):
        found = self.apply([TOGETHER], [f"isolate-host@{WS}", f"block-endpoint@{ENDPOINT}", f"disable-account@{MO}",
                                        f"revoke-sessions@{AK}"])
        fallback = found.groups[0]["if_not_at_once"]
        self.assertEqual(fallback["order"], [
            {"tier": "identity", "steps": [f"disable-account@{MO}", f"revoke-sessions@{AK}"]},
            {"tier": "network", "steps": [f"block-endpoint@{ENDPOINT}"]},
            {"tier": "machines", "steps": [f"isolate-host@{WS}"]}])
        self.assertIn("attacker may notice", fallback["warning"])
        # an order for a failed window, never edges inside the one move
        self.assertFalse([e for e in self.pairs() if not (e[0].startswith("group:") or e[1].endswith(":done"))])

    def test_a_rule_ordering_two_members_is_a_conflict(self):
        rows = [TOGETHER, before("R30", "temporary", "attacker-visible", "incident")]
        actions = dict(planning.ACTIONS)
        actions["disable-account"] = actions["disable-account"].replace(', "temporary"', "")
        with self.assertRaisesRegex(PlanConflict, "R30.*containment|containment.*R30"):
            self.apply(rows, [f"isolate-host@{WS}", f"revoke-sessions@{MO}"], actions=actions)

    def test_a_step_between_two_members_is_a_cycle(self):
        rows = [TOGETHER, before("R30", "contain", "preserve-durable", "incident"),
                before("R31", "preserve-durable", "contain", "same")]
        with self.assertRaises(PlanConflict):
            self.apply(rows, [f"isolate-host@{FS}", f"image-disk@{WS}", f"isolate-host@{WS}"])


DOUBTS = [gate("R19", "identify", "any", where=["then:weak-identity", "then:changing"]),
          gate("R22", "contradiction", "any", where=["then:contradicted", "then:changing"])]


class PartialContainment(Base):
    """design 2.6: while harm is active, what is certain goes at once and a doubtful step is held out."""

    A, B, C = "isolate-host@device:app-a", "isolate-host@device:app-b", "isolate-host@device:app-c"

    def three(self, harm=None, between=(("f3", "f4"),), extra=(), because=None, actions=None):
        data = {"schema": "clear-record/1", "id": "INC-0005", "author": "a", "answers": {},
                "device": [{"id": f"d{n}", "hostname": f"APP-{c}", "basis": "asserted", "by": "a"}
                           for n, c in enumerate("ABC", 1)],
                "user": [{"id": "u1", "name": "m.ortiz", "basis": "asserted", "by": "a"}],
                "finding": [{"id": f"f{n}", "kind": "compromised", "about": [f"d{n}"], "standing": "confirmed",
                             "basis": "asserted", "by": "a"} for n in (1, 2, 3)]
                + [{"id": "f4", "kind": "logged-on", "about": ["u1", "d3"], "standing": "confirmed",
                    "basis": "asserted", "by": "a"}],
                # each entry of between is one contradiction: a finding or entity, or several of them
                "contradiction": [{"between": [one] if isinstance(one, str) else list(one),
                                   "why": "Two accounts of it.", "by": "a"} for one in between]}
        if harm:
            data["answers"] = {"active_harm": harm, "active_harm_by": "a"}
        rows = [TOGETHER, before("R06", "contain", "attacker-visible", "incident"),
                before("R30", "responder-access", "contain", "incident"),
                gate("R12", "scope-settled", "any", where=["then:eradication"]), *DOUBTS]
        # what each step rests on
        rests = {self.A: ["f1"], self.B: ["f2"], self.C: ["f3"], f"disable-account@{MO}": ["f4"], **(because or {})}
        data["finding"].append({"id": "f5", "kind": "malicious", "about": ["d3"], "standing": "confirmed",
                                "basis": "asserted", "by": "a"})
        return self.apply(rows, [self.A, self.B, self.C, "test-responder-access@incident",
                                 f"reset-credential@{MO}", *extra], data=data, actions=actions,
                          fields={sid: {"because": why} for sid, why in rests.items()})

    def test_the_certain_go_and_the_doubtful_is_held_out(self):
        for harm in ("yes", None):
            found = self.three(harm)
            (group,) = [g for g in found.groups if g["id"] == "containment"]
            self.assertEqual(group["members"], [self.A, self.B])
            self.assertEqual((group["partial"], group["held_out"]),
                             (True, [{"step": self.C, "doubt": "contradicted"}]))
            self.assertIn("partial", group["warning"])
            self.assertIn("attacker may notice", group["warning"])
            (decision,) = [d["id"] for d in found.decisions if d["id"].startswith("decision:c:")]
            for member in group["members"]:
                self.assertFalse(found.graph.reaches(decision, member))
                self.assertTrue(found.graph.reaches(member, self.C))
            self.assertTrue(found.graph.reaches(decision, self.C))
            for later in (f"reset-credential@{MO}", "decision:scope-settled"):
                self.assertTrue(found.graph.reaches(self.C, later), later)
            self.assertEqual([t["steps"] for t in group["if_not_at_once"]["order"]], [[], [], [self.A, self.B]])
            self.assertIsNone(found.no_group)

    def test_with_harm_known_not_active_all_of_it_waits(self):
        found = self.three("no")
        (group,) = [g for g in found.groups if g["id"] == "containment"]
        self.assertEqual(group["members"], [self.A, self.B, self.C])
        self.assertEqual((group["partial"], group["held_out"]), (False, []))
        (decision,) = [d["id"] for d in found.decisions if d["id"].startswith("decision:c:")]
        for member in group["members"]:
            self.assertTrue(found.graph.reaches(decision, member))

    def at_once(self, found):
        """Nothing is held out, and no containment step waits for a decision about a contradiction."""
        (group,) = [g for g in found.groups if g["id"] == "containment"]
        self.assertEqual((group["members"], group["held_out"]), ([self.A, self.B, self.C], []))
        self.assertFalse(group["partial"])
        for node in (d["id"] for d in found.decisions if d["id"].startswith("decision:c:")):
            for member in group["members"]:
                self.assertFalse(found.graph.reaches(node, member), (node, member))

    def test_a_second_finding_that_nothing_disputes_keeps_the_step_in_the_move(self):
        rebuild = "rebuild-host@device:app-c"
        found = self.three("yes", extra=[rebuild], because={self.C: ["f3", "f5"], rebuild: ["f3"]})
        self.at_once(found)
        (decision,) = [d["id"] for d in found.decisions if d["id"].startswith("decision:c:")]
        # the decision still stands before what cannot be undone
        self.assertTrue(found.graph.reaches(decision, rebuild))

    def test_a_disputed_entity_never_makes_its_containment_doubtful_by_itself(self):
        # two values of one thing (two uids of one hostname): isolate at once
        self.at_once(self.three("yes", between=("d3",)))
        self.at_once(self.three(None, between=("d3",)))

    def test_what_cannot_be_wholly_undone_still_waits_for_the_decision(self):
        actions = dict(planning.ACTIONS)
        actions["isolate-host"] = actions["isolate-host"].replace('reversible = "yes"', 'reversible = "partly"')
        found = self.three("yes", between=("d3",), actions=actions)
        self.assertEqual([r["step"] for r in found.groups[0]["held_out"]], [self.C])

    def test_with_harm_known_not_active_a_disputed_entity_holds_all_of_it(self):
        found = self.three("no", between=("d3",))
        (decision,) = [d["id"] for d in found.decisions if d["id"].startswith("decision:c:")]
        for sid in (self.A, self.B, self.C):
            self.assertTrue(found.graph.reaches(decision, sid), sid)

    def test_all_doubtful_leaves_no_group_and_the_plan_says_so(self):
        found = self.three("yes", between=("f1", "f2", "f3"))
        self.assertEqual([g["id"] for g in found.groups], [])
        self.assertNotIn("group:containment", found.graph.nodes())
        self.assertEqual([r["step"] for r in found.no_group["held_out"]], [self.A, self.B, self.C])
        self.assertIn("partial", found.no_group["warning"])
        for sid in (self.A, self.B, self.C):
            self.assertTrue([n for n in found.graph.before(sid) if n.startswith("decision:c:")], sid)

    def test_a_suspected_device_is_still_isolated(self):
        data_rows = [TOGETHER, gate("R18", "unconfirmed", "any", where=["then:unconfirmed", "then:irreversible"]),
                     *DOUBTS]
        found = self.apply(data_rows, [f"isolate-host@{WS}"], fields={f"isolate-host@{WS}": {"standing": "suspected"}},
                           contradictions=[])
        self.assertEqual(found.groups[0]["members"], [f"isolate-host@{WS}"])

    def test_an_account_held_while_machines_are_isolated_is_the_worst_signal(self):
        found = self.three("yes", between=("f4",), extra=[f"disable-account@{MO}"])
        group = next(g for g in found.groups if g["id"] == "containment")
        self.assertIn(f"disable-account@{MO}", [r["step"] for r in group["held_out"]])
        self.assertIn("worst signal", group["warning"])

    def test_whatever_the_order_of_what_is_given(self):
        first = self.three("yes")
        for seed in range(20):
            data_ids = [self.A, self.B, self.C, "test-responder-access@incident", f"reset-credential@{MO}"]
            random.Random(seed).shuffle(data_ids)
            again = self.three("yes")
            self.assertEqual((again.groups, again.decisions, again.graph.edges()),
                             (first.groups, first.decisions, first.graph.edges()))


class Gates(Base):
    def test_a_gate_reaches_only_what_passes_its_filters(self):
        self.apply([gate("R18", "unconfirmed", "any", where=["then:unconfirmed"])],
                   [f"isolate-host@{WS}", f"isolate-host@{FS}"],
                   fields={f"isolate-host@{FS}": {"standing": "probable"}})
        self.assertEqual(self.pairs(), {(f"decision:unconfirmed:{FS}", f"isolate-host@{FS}")})
        decision = self.found.decisions[0]
        self.assertEqual((decision["id"], decision["decider"], decision["default"]),
                         (f"decision:unconfirmed:{FS}", "incident-lead", "do not proceed"))
        self.assertEqual((decision["options"][0]["answer"], decision["options"][0]["unblocks"]),
                         ("proceed", [f"isolate-host@{FS}"]))

    def test_a_gate_with_nothing_to_gate_is_not_there(self):
        self.apply([gate("R30", "ask", "restore", informed_by=["T1003"])], [f"isolate-host@{WS}"])
        self.assertEqual((self.found.decisions, self.ids()), ([], [f"isolate-host@{WS}"]))

    def test_informed_by_becomes_a_hunt_before_the_decision(self):
        self.apply([gate("R10", "identity-plane", "credential-reset", informed_by=["T1003", "check-network"],
                         where=["then:changing"])], [f"reset-credential@{MO}"])
        self.assertIn("hunt@technique:T1003", self.ids())
        self.assertIn(("hunt@technique:T1003", "decision:identity-plane"), self.pairs())
        # an action that applies to a device, for a decision about users only: said, not dropped
        self.assertEqual([u["rule"] for u in self.found.unmet], ["R10"])
        self.assertEqual(self.found.decisions[0]["informed_by"], ["hunt@technique:T1003"])

    def test_protected_weak_and_irreversible(self):
        rows = [gate("R17", "second-person", "any", where=["then:protected"])]
        ids = [f"isolate-host@{WS}", f"isolate-host@{FS}", f"remove-scheduled-task@{TASK}"]
        self.apply(rows, ids, protected=[{"kind": "device", "name": "fs-02"}])
        # what lives on a protected entity is protected with it
        self.assertEqual({to for _, to in self.pairs()}, {f"isolate-host@{FS}", f"remove-scheduled-task@{TASK}"})
        data = example.record()
        del data["device"][1]["hostname"]
        data["device"][1]["ip"] = ["192.0.2.99"]
        self.apply([gate("R19", "identify", "any", where=["then:weak-identity"])],
                   [f"isolate-host@{WS}", "isolate-host@device:192.0.2.99"], data=data)
        self.assertEqual({to for _, to in self.pairs()}, {"isolate-host@device:192.0.2.99"})
        self.apply([gate("R30", "ask", "any", where=["then:irreversible"])], ids)
        self.assertEqual({to for _, to in self.pairs()}, {f"remove-scheduled-task@{TASK}"})

    def test_a_contradiction_is_decided_before_changing_steps_only(self):
        found = self.apply([gate("R22", "contradiction", "any", where=["then:contradicted", "then:changing"],
                                 informed_by=["check-network"])],
                           [f"isolate-host@{WS}", f"disable-account@{AK}", f"capture-volatile@{WS}",
                            f"disable-account@{MO}"])
        (decision,) = found.decisions
        self.assertTrue(decision["id"].startswith("decision:c:listed:"))
        self.assertEqual({to for first, to in self.pairs() if first == decision["id"]},
                         {f"isolate-host@{WS}", f"disable-account@{AK}"})
        self.assertIn((f"check-network@{WS}", decision["id"]), self.pairs())


class SmallIncident(Base):
    """docs/decisions.md R12."""

    RULES = [gate("R12", "scope-settled", "any", where=["then:eradication"], one_step_when_small=True,
                  informed_by=["T1003"])]
    ASKED = {"identity_plane_compromised": "no", "privileged_credential_exposed": "no",
             "management_plane_compromised": "no"}

    def small_record(self, **answers):
        data = {"schema": "clear-record/1", "id": "INC-0002", "author": "a",
                "device": [{"id": "d1", "hostname": "WS-0142", "basis": "asserted", "by": "a"}],
                "finding": [{"id": "f1", "kind": "compromised", "about": ["d1"], "standing": "confirmed",
                             "basis": "asserted", "by": "a"}], "answers": {}}
        for question, answer in {**self.ASKED, **answers}.items():
            if answer != "unknown":
                data["answers"].update({question: answer, f"{question}_by": "a"})
        return data

    def settled(self, data):
        self.apply(self.RULES, [f"rebuild-host@{WS}", "hunt@technique:T1486"], data=data)
        decision = next(d for d in self.found.decisions if d["id"] == "decision:scope-settled")
        self.assertIn(("decision:scope-settled", f"rebuild-host@{WS}"), self.pairs())
        waits = {first for first, to in self.pairs() if to == "decision:scope-settled"}
        return decision, waits

    def test_one_machine_no_spread_no_identity_is_settled_in_one_step(self):
        decision, waits = self.settled(self.small_record())
        self.assertEqual((waits, decision["one_step"], decision["decider"]), (set(), True, "incident-lead"))
        self.assertIn("spread", decision["reopens_on"])
        self.assertIn("hunt@technique:T1486", self.ids())          # still planned, not waited for

    def test_anything_more_waits_for_every_locate_step(self):
        def second_device(data):
            data["device"].append({"id": "d2", "hostname": "FS-02", "basis": "asserted", "by": "a"})

        def account(data):
            data["user"] = [{"id": "u1", "name": "m.ortiz", "basis": "asserted", "by": "a"}]

        def resource(data):
            data["resource"] = [{"id": "r1", "uid": "res-1", "basis": "asserted", "by": "a"}]

        def lateral(data):
            data["technique"] = [{"id": "T1021.001", "standing": "suspected", "platform": "Windows", "basis":
                                  "asserted", "by": "a"}]

        def credentials(data):
            data["finding"][0]["technique"] = "T1003.001"

        def stolen_key(data):
            data["persistence"] = [{"id": "p1", "kind": "key-or-token", "name": "k", "on": "d1",
                                    "basis": "asserted", "by": "a"}]

        for change in (second_device, account, resource, lateral, credentials, stolen_key):
            data = self.small_record()
            change(data)
            with self.subTest(change=change.__name__):
                decision, waits = self.settled(data)
                self.assertEqual(waits, {"hunt@technique:T1486", "hunt@technique:T1003"})
                self.assertFalse(decision["one_step"])

    def test_an_unanswered_identity_question_is_not_a_no(self):
        for question in ("identity_plane_compromised", "privileged_credential_exposed"):
            for answer in ("unknown", "yes"):
                with self.subTest(question=question, answer=answer):
                    decision, waits = self.settled(self.small_record(**{question: answer}))
                    self.assertFalse(decision["one_step"])
                    self.assertIn(question, self.found.consulted)
        self.assertFalse(self.settled(self.small_record(management_plane_compromised="yes"))[0]["one_step"])

    def test_a_rule_that_does_not_allow_it_waits_even_when_small(self):
        self.apply([gate("R12", "scope-settled", "any", where=["then:eradication"])],
                   [f"rebuild-host@{WS}", "hunt@technique:T1486"], data=self.small_record())
        self.assertIn(("hunt@technique:T1486", "decision:scope-settled"), self.pairs())


class DoneAndConflicts(Base):
    def test_a_done_step_the_rules_would_have_ordered_later_is_planned_again(self):
        done = {"done": {"by": "a"}}
        self.apply([before("R08", "contain", "credential-reset", "logged-on")],
                   [f"isolate-host@{WS}", f"reset-credential@{MO}"], fields={f"reset-credential@{MO}": done})
        self.assertEqual(self.found.repeated, [f"reset-credential@{MO}"])
        self.assertIsNone(next(s for s in self.found.steps if s.id == f"reset-credential@{MO}").done)

    def test_done_in_order_stays_done(self):
        done = {"done": {"by": "a"}}
        self.apply([before("R08", "contain", "credential-reset", "logged-on"), TOGETHER],
                   [f"isolate-host@{WS}", f"reset-credential@{MO}"],
                   fields={f"reset-credential@{MO}": done, f"isolate-host@{WS}": done})
        self.assertEqual(self.found.repeated, [])
        self.assertTrue(all(s.done for s in self.found.steps))

    def test_a_done_step_behind_a_decision_or_a_repeated_step_is_repeated(self):
        done = {"done": {"by": "a"}}
        self.apply([before("R30", "preserve-durable", "contain", "same"),
                    before("R08", "contain", "credential-reset", "logged-on")],
                   [f"image-disk@{WS}", f"isolate-host@{WS}", f"reset-credential@{MO}"],
                   fields={f"reset-credential@{MO}": done, f"isolate-host@{WS}": done})
        self.assertEqual(self.found.repeated, [f"isolate-host@{WS}", f"reset-credential@{MO}"])
        self.apply([gate("R30", "ask", "credential-reset")], [f"reset-credential@{MO}"],
                   fields={f"reset-credential@{MO}": done})
        self.assertEqual(self.found.repeated, [f"reset-credential@{MO}"])

    def test_two_rules_in_a_circle(self):
        with self.assertRaises(PlanConflict) as raised:
            self.apply([before("R30", "preserve-durable", "contain", "same"),
                        before("R31", "contain", "preserve-durable", "same")],
                       [f"image-disk@{WS}", f"isolate-host@{WS}"])
        for word in ("R30", "R31", f"image-disk@{WS}", f"isolate-host@{WS}"):
            self.assertIn(word, str(raised.exception))

    def test_the_same_whatever_the_order(self):
        library = planning.library(tempfile.mkdtemp(dir=self.tmp.name))
        made = record.Record(example.record())
        loaded = rules.load(library.data_dir)
        implied = derive.implied(made, library)
        steps, _ = select.steps(made, library, loaded, implied)
        contradictions = derive.contradictions(made)

        def shown(steps, loaded):
            found = order.apply(steps, made, library, loaded, implied, contradictions, [])
            return (found.steps, found.decisions, found.groups, found.graph.edges(), found.consulted, found.repeated,
                    found.unmet)

        first = shown(steps, loaded)
        for seed in range(20):
            shuffled, mixed = list(steps), copy.copy(loaded)
            mixed.order = list(loaded.order)
            random.Random(seed).shuffle(shuffled)
            random.Random(seed).shuffle(mixed.order)
            self.assertEqual(shown(shuffled, mixed), first)


if __name__ == "__main__":
    unittest.main()
