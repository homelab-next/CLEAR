"""The shipped rules and actions (plan task 27): what they must hold, whoever writes them."""

import shutil
import tempfile
import time
import tomllib
import unittest
from pathlib import Path

import randomrecords
from attackclear import scenarios
from attackclear import checks, derive, lint, plan, record, render, rules, status
from attackclear.library import DATA, Library
from attackclear.model import (CLASSES, FINDING_RELATIONS, FINDING_STATES, PERSISTENCE_KINDS, QUESTIONS, ModuleRejected,
                               PlanConflict, PlanRejected)
from test_plan import ancestors, steps

LISTED = """open-responder-channel test-responder-access confirm-record lockout-check capture-volatile
preserve-artefact preserve-logs image-disk snapshot-resource isolate-host disable-account
revoke-sessions block-endpoint revoke-cloud-key quarantine-file hunt  check-clean-admin-path
reset-credential rotate-directory-secrets remove-scheduled-task remove-service
remove-autostart remove-account remove-factor remove-app-consent remove-mail-rule remove-web-shell
remove-cloud-identity remove-file rebuild-host choose-restore-point restore-data verify-absent
verify-credential-dead return-to-service enable-account lift-isolation monitor-entity
establish-data-left rotate-exposed-secrets decide-sub-technique hand-over""".split()
# what the invariants and the traps need beyond the list (docs/notes.md says why each is there)
ADDED = """check-network preserve-incident-logs preserve-file restrict-resource remove-implant
rotate-directory-secrets-again verify-host verify-resource verify-file-removed verify-rotation
quarantine-mail lift-restriction research-procedure approve-procedure establish-product
establish-product-of-account establish-product-of-resource establish-product-of-incident reestablish-recovery disable-cloud-identity preserve-resource-logs
restore-setting restore-resource-setting""".split()
UNPLACED = "changes the secret of this directory service account, for which no procedure is written"
BY = {"basis": "asserted", "by": "a"}


def device(eid, name=None, **more):
    return {"id": eid, **({"hostname": name} if name else {}), **BY, **more}


def finding(fid, kind, about, standing="confirmed", **more):
    return {"id": fid, "kind": kind, "about": about, "standing": standing, **BY, **more}


def answers(**given):
    return {k: v for q, value in given.items() if value for k, v in ((q, value), (f"{q}_by", "a"))}


def incident(**tables):
    return {"schema": "clear-record/1", "id": "INC-0200", "author": "a", **tables}


def every_kind(**given):
    """One entity of every kind, a persistence of every kind, and every finding kind."""
    persistence = [{"id": f"p{n}", "kind": kind, "name": f"thing{n}", "on": on, **BY} for n, (kind, on) in enumerate(
        zip(PERSISTENCE_KINDS, ("d2", "d2", "d2", "d1", "u1", "u1", "r1", "u1", "d2", "r1", "d1", "d1")))]
    findings = [
        finding("s0", "compromised", ["d1"], time="2026-03-01T10:00:00Z"),
        finding("s1", "credential-exposed", ["u1"], time="2026-03-01T10:00:00Z"),
        finding("s2", "malicious", ["e1"], time="2026-03-01T10:00:00Z"),
        finding("s3", "persistence-present", ["p0"], time="2026-03-01T10:00:00Z"),
        finding("s4", "config-changed", ["d2"], time="2026-03-01T10:00:00Z"),
        finding("s5", "data-accessed", ["ds1"], time="2026-03-01T10:00:00Z"),
        finding("s6", "data-exfiltrated", ["ds1"], time="2026-03-01T10:00:00Z"),
        finding("s7", "data-impacted", ["ds1"], time="2026-03-01T10:00:00Z"),
        finding("q0", "on", ["x1", "d1"]), finding("q1", "logged-on", ["u1", "d1"]),
        finding("q2", "connected", ["d1", "e1"]), finding("q3", "executed", ["pr1", "d1"]),
        finding("m1", "malicious", ["x1"], time="2026-03-01T10:00:00Z"),
        finding("m2", "compromised", ["r1"], time="2026-03-01T10:00:00Z"),
        *[finding(f"k{n}", "persistence-present", [f"p{n}"], time="2026-03-01T10:00:00Z")
          for n in range(1, len(PERSISTENCE_KINDS))]]
    return incident(
        device=[device("d1", "WS-0142"), device("d2", "FS-02", function="server")],
        user=[{"id": "u1", "name": "m.ortiz", **BY}],
        process=[{"id": "pr1", "name": "bad.exe", "device": "d1", **BY}],
        file=[{"id": "x1", "path": "C:\\Temp\\bad.exe", "device": "d1", **BY}],
        endpoint=[{"id": "e1", "domain": "updates.example.net", **BY}],
        resource=[{"id": "r1", "uid": "res-1", **BY}], persistence=persistence,
        dataset=[{"id": "ds1", "name": "payroll", "held_on": "d2", **BY}],
        finding=findings, answers=answers(**given))


class Shipped(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def loaded(self):
        try:
            return rules.load(DATA)
        except ModuleRejected as error:
            self.fail(f"the shipped rules are not served: {error}")

    def of(self, data, library=None):
        library = library or self.library
        self.loaded()
        self.assertEqual(record.problems(data, library.skeletons, library.actions), [])
        made = record.Record(data)
        try:
            found = plan.build(made, library)
        except (PlanRejected, PlanConflict) as error:
            self.fail(f"no plan is served: {error}")
        self.assertEqual(lint.problems(found, made, library), [])
        return found

    def with_class(self, found, name):
        return sorted(s for s, step in steps(found).items() if name in self.library.actions[step["action"]].classes)


class TheContent(Shipped):
    def test_it_checks_clean(self):
        self.assertEqual(checks.check(DATA), [])

    def test_the_actions(self):
        self.assertEqual(sorted(self.library.actions), sorted(LISTED + ADDED))
        self.assertEqual({a.author for a in self.library.actions.values()}, {"claude-sonnet-5-5"})
        self.assertEqual({status.of_action(self.library, name) for name in self.library.actions}, {"drafted"})
        carried = {c for a in self.library.actions.values() for c in a.classes}
        self.assertEqual(sorted(set(CLASSES) - carried), [])

    def test_every_rule_cites_its_design_rule(self):
        found = self.loaded()
        cited = [row["why"].partition(":")[0] for row in found.order]
        # R23 is done by the engine for every record (docs/notes.md)
        self.assertEqual(sorted(set(cited)), [f"R{n:02d}" for n in (*range(1, 23), 24)])
        for row in found.order:
            if row["why"].startswith(row["id"] + ":"):
                continue
            self.assertGreaterEqual(row["id"], "R50", row["id"])     # a second row of one design rule
        for row in found.order:
            if "ensure" in row:
                self.assertIn(row["ensure"], self.library.actions)

    def test_the_questions_have_the_cautious_values(self):
        questions = self.loaded().questions
        self.assertEqual(sorted(questions), sorted(QUESTIONS))
        for name in ("identity_plane_compromised", "data_left", "privileged_credential_exposed", "active_harm"):
            self.assertEqual(questions[name]["cautious"], "yes", name)
        self.assertEqual(questions["backups_clean"]["cautious"], "no")

    def test_collecting_evidence_leaves_no_privileged_credential_behind(self):
        for name in ("capture-volatile", "preserve-logs", "image-disk", "preserve-artefact"):
            self.assertIn("no reusable privileged credential", " ".join(self.library.action(name).needs), name)

    def test_an_isolation_does_not_turn_into_a_weaker_measure(self):
        # a refused isolation is a stop condition; the executor does not choose something else under the same id
        self.assertNotIn("lateral", self.library.action("isolate-host").do)

    def test_a_key_is_revoked_in_the_identity_tier(self):
        self.assertEqual(self.library.action("revoke-cloud-key").domain, "identity")

    def test_what_the_second_change_waits_for_is_stated(self):
        again = self.library.action("rotate-directory-secrets-again")
        self.assertIn("10 hours", " ".join(again.needs))
        self.assertIn("maximum ticket lifetime", " ".join(again.needs))
        first = self.library.action("rotate-directory-secrets")
        for words in ("twice", "10 hours", "writable", "read-only"):
            self.assertIn(words, " ".join([first.do, first.verify]), words)

    def test_the_synthetic_binding_binds_every_action(self):
        binding = self.library.binding("synthetic-stack")
        self.assertEqual(self.library.missing(binding, list(self.library.actions)), [])


class EveryKind(Shipped):
    def test_it_is_planned_whole(self):
        for plane in ("yes", "no", None):
            for harm in ("yes", "no"):
                with self.subTest(plane=plane, harm=harm):
                    found = self.of(every_kind(identity_plane_compromised=plane, active_harm=harm))
                    self.assertEqual(found["incomplete"], [])
                    self.assertTrue(found["steps"])

    def test_nothing_identified_on_the_identity_plane(self):
        data = every_kind(identity_plane_compromised="yes", active_harm="yes")
        gone = {"d1", "d2", "u1", "r1"}
        data = incident(device=[device("d1", "WS-0142")], user=[{"id": "u1", "name": "m.ortiz", **BY}],
                        finding=[finding("q1", "logged-on", ["u1", "d1"])], answers=data["answers"])
        self.assertTrue(gone)
        found = self.of(data)
        self.assertIn("decision:foothold", {d["id"] for d in found["decisions"]})
        self.assertIs(found["return_to_hunt"], True)


class AnAnswerNobodyGave(Shipped):
    def both(self, question, cautious):
        absent = self.of(every_kind(active_harm="yes"))
        given = self.of(every_kind(active_harm="yes", **{question: cautious}))
        self.assertIn(question, {u["matters_for"] for u in absent["unknowns"]})
        return absent, given

    def decisions(self, found):
        return {d["id"] for d in found["decisions"]}

    def test_the_identity_plane(self):
        absent, given = self.both("identity_plane_compromised", "yes")
        for found in (absent, given):
            self.assertIn("decision:identity-plane", self.decisions(found))
            resets = self.with_class(found, "credential-reset")
            self.assertTrue(resets)
            for sid in resets:
                before = ancestors(found, sid)
                self.assertIn("decision:identity-plane", before)
                self.assertIn("hunt@technique:T1003.006", before)
                self.assertIn("hunt@technique:T1558.001", before)
        # the rotation itself is planned only on a yes: an unanswered question adds no step that cannot be undone
        self.assertNotIn("rotate-directory-secrets@incident", steps(absent))
        self.assertIn("rotate-directory-secrets@incident", steps(given))

    def test_data_left(self):
        absent, given = self.both("data_left", "yes")
        for found in (absent, given):
            self.assertIn("establish-data-left@incident", steps(found))
            self.assertIn("decision:notification", self.decisions(found))
            self.assertIn("decision:notification", ancestors(found, "hand-over@incident"))
            self.assertIn("preserve-incident-logs@incident", ancestors(found, "establish-data-left@incident"))

    def test_a_privileged_credential(self):
        data = incident(device=[device("d1", "WS-0142")],
                        finding=[finding("f1", "persistence-present", ["p1"])],
                        persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}],
                        answers=answers(identity_plane_compromised="no", management_plane_compromised="no"))
        found = self.of(data)
        scope = next(d for d in found["decisions"] if d["id"] == "decision:scope-settled")
        self.assertIs(scope["one_step"], False)

    def test_backups(self):
        absent, given = self.both("backups_clean", "no")
        for found in (absent, given):
            self.assertIn("decision:restore-point", ancestors(found, "restore-data@dataset:payroll"))

    def test_the_selection_is_short_enough_to_read(self):
        written = tomllib.loads((DATA / "rules" / "select.toml").read_text(encoding="utf-8"))
        self.assertLess(len(written["default"]) + len(written["always"]), 60)
        # and a persistence of every kind is kept and verified gone, whatever was said of it
        found = self.loaded()
        for name in ("preserve-artefact", "verify-absent"):
            rows = {d["finding"] for d in found.defaults if d["action"] == name and d["target"] == "persistence"}
            self.assertEqual(rows, {"compromised", "malicious", "persistence-present"}, name)

    def test_no_selection_waits_for_a_yes_to_be_careful(self):
        found = self.loaded()
        careful = {q: row["cautious"] for q, row in found.questions.items()}
        for row in found.defaults:
            self.assertFalse([c for c in row.get("when", []) if c.startswith("answer:")], row)
        # what an unanswered question does not select is only what it would be destructive to assume
        for row in found.always:
            for condition in row.get("when", []):
                question, _, value = condition.removeprefix("answer:").partition("=")
                self.assertEqual(value, careful[question])
                action = self.library.action(row["action"])
                self.assertTrue(action.phase in ("eradicate", "verify"), row)


class TheTraps(Shipped):
    def test_whatever_is_hostile_on_a_host_has_it_isolated(self):
        living = {"process": ("process", {"id": "x1", "name": "bad.exe", "device": "d1", **BY}),
                  "file": ("file", {"id": "x1", "path": "C:\\bad.exe", "device": "d1", **BY}),
                  "persistence": ("persistence",
                                  {"id": "x1", "kind": "service", "name": "bad", "on": "d1", **BY})}
        for what, kind, about, entity in (("a malicious process", "malicious", ["x1"], "process"),
                                          ("an executed process", "executed", ["x1", "d1"], "process"),
                                          ("a malicious file", "malicious", ["x1"], "file"),
                                          ("a persistence", "persistence-present", ["x1"], "persistence")):
            with self.subTest(what):
                table, row = living[entity]
                found = self.of(incident(device=[device("d1", "WS-0142")], finding=[finding("f1", kind, about)],
                                         answers=answers(active_harm="yes"), **{table: [row]}))
                self.assertIn("isolate-host@device:ws-0142", steps(found))

    def test_where_nothing_is_removed_a_person_is_asked_before_anything_comes_back(self):
        found = self.of(incident(device=[device("d1", "WS-0142")], finding=[finding("f1", "compromised", ["d1"])]))
        node = "decision:cleared:device:ws-0142"
        self.assertIn("isolate-host@device:ws-0142", steps(found))
        for name in ("verify-host", "lift-isolation", "return-to-service"):
            self.assertIn(node, ancestors(found, f"{name}@device:ws-0142"), name)
        self.assertIn("return-to-service@device:ws-0142", ancestors(found, "monitor-entity@device:ws-0142"))
        self.assertEqual(found["incomplete"], [])
        self.assertEqual(self.with_class(found, "rebuild"), [])
        decision = next(d for d in found["decisions"] if d["id"] == node)
        self.assertEqual([o["answer"] for o in decision["options"]], ["proceed", "plan again", "do not proceed"])
        self.assertIn("by other means", decision["options"][0]["means"])
        self.assertIn("plan again", decision["options"][1]["means"])
        self.assertIn("by other means", render.markdown(found))

    def test_a_resource_comes_back_only_after_a_person_and_a_verification(self):
        data = incident(resource=[{"id": "r1", "uid": "res-1", **BY}], finding=[finding("f1", "compromised", ["r1"])])
        found = self.of(data)
        name = "resource:res-1"
        chain = [f"restrict-resource@{name}", f"decision:cleared:{name}", f"verify-resource@{name}",
                 f"lift-restriction@{name}"]
        for first, then in zip(chain, chain[1:]):
            self.assertIn(first, ancestors(found, then), (first, then))
        self.assertEqual(found["incomplete"], [])
        # and the linter holds it on its own
        found["edges"] = [e for e in found["edges"] if e["from"] != chain[1]]
        found["decisions"] = [d for d in found["decisions"] if d["id"] != chain[1]]
        found["edges"] = [e for e in found["edges"] if e["to"] != chain[1]]
        for step in found["steps"]:
            step["after"] = sorted({e["from"] for e in found["edges"] if e["to"] == step["id"]})
        lines = lint.problems(found, record.Record(data), self.library)
        self.assertTrue([p for p in lines if p.startswith("I23 ") and name in p], lines)

    def without_rule(self, rid, data):
        """What is refused where one rule is taken out of a copy of the shipped data."""
        self.of(data)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "data"
            shutil.copytree(DATA, copy)
            path = copy / "rules" / "order.toml"
            head, *rows = path.read_text(encoding="utf-8").split("[[rule]]")
            kept = [r for r in rows if tomllib.loads("[[rule]]" + r)["rule"][0]["id"] != rid]
            self.assertEqual(len(kept), len(rows) - 1)
            path.write_text("[[rule]]".join([head, *kept]), encoding="utf-8")
            with self.assertRaises(PlanRejected) as caught:
                plan.build(record.Record(data), Library(copy))
        return str(caught.exception)

    def test_the_weak_identity_gate_is_needed(self):
        data = incident(device=[device("d1", ip=["192.0.2.7"])], finding=[finding("f1", "compromised", ["d1"])],
                        answers=answers(active_harm="yes"))
        self.assertIn("I14", self.without_rule("R19", data))

    def test_the_contradiction_gate_is_needed_and_holds_the_doubtful_out(self):
        data = incident(device=[device("d1", "WS-0142"), device("d2", "FS-02")],
                        finding=[finding("f1", "compromised", ["d1"]), finding("f2", "compromised", ["d1"], "refuted"),
                                 finding("f3", "compromised", ["d2"])], answers=answers(active_harm="yes"))
        self.assertIn("I21", self.without_rule("R22", data))
        found = self.of(data)
        group = next(g for g in found["groups"] if g["id"] == "containment")
        self.assertEqual([row["step"] for row in group["held_out"]], ["isolate-host@device:ws-0142"])
        self.assertIn("decision:c:standing:f1+f2", ancestors(found, "isolate-host@device:ws-0142"))
        self.assertIn("check-network@device:ws-0142", ancestors(found, "isolate-host@device:ws-0142"))
        self.assertNotIn("decision:c:standing:f1+f2", ancestors(found, "isolate-host@device:fs-02"))

    def test_a_reset_waits_for_a_merely_suspected_host(self):
        data = incident(device=[device("d1", "WS-0142")], user=[{"id": "u1", "name": "m.ortiz", **BY}],
                        finding=[finding("f1", "compromised", ["d1"], "suspected"),
                                 finding("f2", "logged-on", ["u1", "d1"]),
                                 finding("f3", "credential-exposed", ["u1"])])
        found = self.of(data)
        self.assertIn("isolate-host@device:ws-0142", ancestors(found, "reset-credential@user:m.ortiz"))

    def test_a_resource_and_a_stolen_key_are_each_contained(self):
        for kind in ("compromised", "credential-exposed"):
            with self.subTest(kind):
                found = self.of(incident(resource=[{"id": "r1", "uid": "res-1", **BY}],
                                         finding=[finding("f1", kind, ["r1"])]))
                self.assertTrue([s for s in self.with_class(found, "contain") if s.endswith("@resource:res-1")])
                self.assertEqual(found["incomplete"], [])
        for kind in ("persistence-present", "credential-exposed", "compromised", "malicious"):
            with self.subTest(key=kind):
                found = self.of(incident(
                    user=[{"id": "u1", "name": "m.ortiz", **BY}], finding=[finding("f1", kind, ["p1"])],
                    persistence=[{"id": "p1", "kind": "key-or-token", "name": "k1", "on": "u1", **BY}]))
                self.assertTrue([s for s in self.with_class(found, "contain") if s.startswith("revoke-cloud-key@")])
                self.assertEqual(found["incomplete"], [])

    def test_a_removal_off_any_host_waits_for_the_logs(self):
        for table, row in (("resource", {"id": "w1", "uid": "res-1"}), ("user", {"id": "w1", "name": "m.ortiz"})):
            with self.subTest(table):
                found = self.of(incident(
                    persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "w1", **BY}],
                    finding=[finding("f1", "persistence-present", ["p1"])], **{table: [{**row, **BY}]}))
                removal = next(s for s in steps(found) if s.startswith("remove-scheduled-task@"))
                self.assertIn("preserve-incident-logs@incident", ancestors(found, removal))


class Research(Shipped):
    """R24 and the research actions, as shipped."""

    def test_every_kind_is_planned_with_research(self):
        found = self.of(every_kind(active_harm="yes", identity_plane_compromised="no"))
        self.assertEqual(found["incomplete"], [])
        self.assertTrue(found["research"])
        for entry in found["research"]:
            self.assertEqual(entry["refused"], [], entry["key"])
            for sid in entry["steps"]:
                self.assertIn(f"approve-procedure@procedure:{entry['key']}", ancestors(found, sid), sid)

    def test_the_synthetic_stack_has_a_runbook_for_the_rebuild(self):
        binding = self.library.binding("synthetic-stack")
        self.assertIn("runbook", binding["action"]["rebuild-host"])
        data = scenarios.read(DATA / "scenarios" / "phished-workstation")[0]
        found = plan.build(record.Record(data), self.library, "synthetic-stack")
        rebuilds = [s for s in steps(found).values() if s["action"] == "rebuild-host"]
        self.assertTrue(rebuilds)
        for step in rebuilds:
            self.assertEqual(set(step["procedure"]), {"runbook"})
        self.assertFalse([r for r in found["research"] if r["key"].startswith("rebuild-host/")])


class ALargeIncident(Shipped):
    """A group is one node to go through and one to leave by: the plan grows with the incident, not with its square. The
    time to make it grows with the square at most, measured against half the incident and not in seconds: a busy machine
    is slow for both."""

    def planned(self, size):
        """(the plan, the shorter of two times) for so many hosts, each with an account."""
        data = incident(device=[device(f"d{i}", f"HOST-{i}") for i in range(size)],
                        user=[{"id": f"u{i}", "name": f"user.{i}", **BY} for i in range(size)],
                        finding=[row for i in range(size) for row in (
                            finding(f"c{i}", "compromised", [f"d{i}"]), finding(f"l{i}", "logged-on", [f"u{i}", f"d{i}"]),
                            finding(f"x{i}", "credential-exposed", [f"u{i}"]))])
        times = []
        for _ in range(2):
            started = time.process_time()
            found = plan.build(record.Record(data), self.library)
            times.append(time.process_time() - started)
        return found, min(times)

    def test_eighty_hosts_and_their_accounts(self):
        self.library.ruleset()
        half, before = self.planned(40)
        found, taken = self.planned(80)
        self.assertEqual(found["incomplete"], [])
        self.assertLess(len(found["edges"]), 5000)
        self.assertLess(len(found["edges"]), 2.5 * len(half["edges"]))
        self.assertLess(taken, 6 * before)


class RandomRecords(Shipped):
    """None refused, none incomplete but the one named case (docs/notes.md): a directory service account for which
    nothing is written (a read-only controller's, or one that cannot be placed), taken."""

    COUNT = 4000

    def unplaced(self, made):
        implied = derive.implied(made, self.library)
        found = [*made.findings(least="probable"), *(f for f in implied if f["standing"] != "suspected")]
        return {made.step_target(row["id"]) for _, row in made.entities("user")
                if derive.directory_account(row) == "unplaced"
                and any(f["kind"] in ("compromised", "credential-exposed") and row["id"] in f["about"] for f in found)}

    def test_none_refused_none_incomplete_but_the_named_case(self):
        self.loaded()
        planned, wrong, named, researched, released = 0, [], 0, 0, 0
        for seed in range(self.COUNT):
            data = randomrecords.valid(seed, self.library)
            if data is None:
                continue
            made = record.Record(data)
            confirmation = {"record_sha256": record.sha256(data), "by": "p"} if seed % 2 else None
            try:
                found = plan.build(made, self.library, confirmed=confirmation)
            except (PlanRejected, PlanConflict) as error:
                wrong.append((seed, str(error).splitlines()[:2]))
                continue
            planned += 1
            released += any(c["detail"] for c in found["contradictions"])
            wrong += [(seed, line) for line in self.contradiction_order(data, found)]
            researched += bool(found["research"])
            wrong += [(seed, line) for line in self.research_order(found)]
            expected = self.unplaced(made)
            rows = {(r["target"], lack) for r in found["incomplete"] for lack in r["lacks"]}
            named += bool(expected)
            if rows != {(target, UNPLACED) for target in expected}:
                wrong.append((seed, sorted(rows), sorted(expected)))
            if made.answer("active_harm") != "no" and not self.with_class(found, "contain") \
                    and not found["return_to_hunt"]:
                wrong.append((seed, "harm may be active, nothing contained, no return to the hunt"))
        self.assertEqual(wrong[:8], [], f"{len(wrong)} of {planned}")
        self.assertGreater(planned, self.COUNT * 0.9)
        self.assertGreater(named, 0)
        self.assertGreater(researched, self.COUNT * 0.3)
        self.assertGreater(released, 20)

    def contradiction_order(self, data, found):
        """The owner's decision, judged from the edges and the record alone: what changes something a listed
        contradiction names waits for it, unless every row of it says detail, the record is confirmed, harm may be
        active and the step is wholly reversible containment."""
        before = {}
        for edge in found["edges"]:
            before.setdefault(edge["to"], []).append(edge["from"])
        made = record.Record(data)
        out = []
        for contradiction in found["contradictions"]:
            if contradiction["kind"] == "answer":
                continue
            node = f"decision:{contradiction['id']}"
            rows = [r for r in data.get("contradiction", []) if sorted(set(r["between"])) == contradiction["between"]]
            marked = contradiction["kind"] == "listed" and rows and all(r.get("kind") == "detail" for r in rows)
            for step in found["steps"]:
                if step["effect"] == "read-only" or step["target"] not in contradiction["entities"]:
                    continue
                reversible = step["phase"] == "contain" and step["reversible"] == "yes" \
                    and step["effect"] != "destructive" and made.answer("active_harm") != "no"
                # the one older exception: intake's two uids of one hostname
                if reversible and (marked and found["record_confirmed"]
                                   or any(r["why"].startswith("uid: ") for r in rows)):
                    continue
                seen, waiting = set(), [step["id"]]
                while waiting:
                    for other in before.get(waiting.pop(), ()):
                        if other not in seen:
                            seen.add(other)
                            waiting.append(other)
                if node not in seen:
                    out.append(f"{step['id']} does not wait for {node}")
        return out

    def research_order(self, found):
        """R24 and design 7.9, judged from the edges alone: every removal, rebuild, reset and restore has an approval
        before it and research before that; nothing that contains, keeps or looks has either."""
        before = {}
        for edge in found["edges"]:
            before.setdefault(edge["to"], []).append(edge["from"])
        memo = {}

        def above(node):
            if node not in memo:
                seen, waiting = set(), [node]
                while waiting:
                    for other in before.get(waiting.pop(), ()):
                        if other not in seen:
                            seen.add(other)
                            waiting.append(other)
                memo[node] = {n.partition("@")[0] for n in seen}
            return memo[node]

        out = []
        for step in found["steps"]:
            classes = set(self.library.actions[step["action"]].classes)
            pair = {"research-procedure", "approve-procedure"}
            if classes & {"remove", "rebuild", "credential-reset", "second-reset", "restore"}:
                if not pair <= above(step["id"]):
                    out.append(f"{step['id']} does not wait for research and approval")
            if classes & {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access",
                          "confirm-record", "locate", "lockout-check"} and pair & above(step["id"]):
                out.append(f"{step['id']} waits for research")
        return out


if __name__ == "__main__":
    unittest.main()
