"""Which steps need a procedure, the key it is known by, and where a trusted one comes from (design 7.1, 7.2)."""

import hashlib
import unittest

import example
from attackclear import checks, procedure, record
from attackclear.library import Library
from attackclear.model import load_attack
from support import DATA

BY = {"basis": "asserted", "by": "a"}
TASK = "persistence:scheduled-task/\\exampleupdater@fs-02"


def small(**tables):
    return record.Record({"schema": "clear-record/1", "id": "INC-0002", "author": "a", **tables})


def device(eid="d1", host="FS-02", **more):
    return {"id": eid, "hostname": host, "os_type": "Windows", "os_name": "ExampleOS Server", "os_version": "12.4",
            **BY, **more}


def task(eid="p1", on="d1", kind="scheduled-task"):
    return {"id": eid, "kind": kind, "name": "thing", "on": on, **BY}


def product(pid="o1", name="Examplemail", about=("d1",), **more):
    return {"id": pid, "name": name, "about": list(about), **BY, **more}


class Procedural(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.actions = Library().actions

    def test_what_removes_resets_rebuilds_or_restores_needs_one(self):
        for name in ("remove-scheduled-task", "remove-web-shell", "remove-file", "rebuild-host", "reset-credential",
                     "rotate-directory-secrets", "rotate-directory-secrets-again", "rotate-exposed-secrets",
                     "restore-data"):
            self.assertTrue(procedure.procedural(self.actions[name]), name)

    def test_containment_preservation_locating_verification_and_the_way_back_never_do(self):
        for name in ("isolate-host", "disable-account", "revoke-sessions", "block-endpoint", "revoke-cloud-key",
                     "quarantine-file", "restrict-resource", "capture-volatile", "preserve-logs", "image-disk",
                     "hunt", "check-network", "choose-restore-point", "verify-host", "lift-isolation",
                     "lift-restriction", "enable-account", "return-to-service", "hand-over"):
            self.assertFalse(procedure.procedural(self.actions[name]), name)


class Keys(unittest.TestCase):
    def key(self, made, target, action="remove-scheduled-task"):
        return procedure.key(action, procedure.facts(made, target))

    def test_slug(self):
        self.assertEqual(procedure.slug("ExampleOS Server"), "exampleos-server")
        self.assertEqual(procedure.slug(" 12.4 (build/7) "), "12.4-build-7")
        self.assertEqual(procedure.slug("../"), "")

    def test_the_examples_removal(self):
        made = record.Record(example.record())
        self.assertEqual(self.key(made, TASK), "remove-scheduled-task/exampleos-server/12.4")
        found = procedure.facts(made, TASK)
        self.assertEqual((found["platform"], found["product"], found["version"], found["of"], found["missing"]),
                         ("Windows", "ExampleOS Server", "12.4", None, []))
        self.assertEqual(found["establish"], "device:fs-02")

    def test_what_is_missing_is_named_and_not_guessed(self):
        made = small(device=[{k: v for k, v in device().items() if k != "os_version"}], persistence=[task()])
        target = made.step_target("p1")
        self.assertEqual(self.key(made, target), "remove-scheduled-task/exampleos-server/unknown")
        self.assertEqual(procedure.facts(made, target)["missing"], ["version"])

    def test_an_unknown_product_does_not_share_a_key_across_platforms(self):
        made = small(device=[{"id": "d1", "hostname": "A", "os_type": "Linux", **BY}, {"id": "d2", "hostname": "B", **BY}],
                     persistence=[task(), task("p2", "d2")])
        self.assertEqual(self.key(made, made.step_target("p1")), "remove-scheduled-task/unknown-linux/unknown")
        self.assertEqual(self.key(made, made.step_target("p2")), "remove-scheduled-task/unknown/unknown")

    def test_what_belongs_to_another_product_has_the_longer_key(self):
        made = small(device=[device()], persistence=[task(kind="web-shell")],
                     product=[product("o2", "Examplemail", role="mail", version="3"),
                              product("o3", "Examplebackup", role="backup")])
        target = made.step_target("p1")
        self.assertEqual(self.key(made, target, "remove-web-shell"),
                         "remove-web-shell/exampleos-server/12.4/examplemail/3")
        found = procedure.facts(made, target)
        self.assertEqual(found["of"], {"name": "Examplemail", "vendor": None, "version": "3", "edition": None,
                                       "role": "mail", "may_leave": False})
        self.assertEqual(found["also"], ["Examplebackup"])

    def test_a_task_is_not_of_the_application_on_its_device_unless_said_to_be(self):
        made = small(device=[device()], persistence=[task()], product=[product()])
        self.assertIsNone(procedure.facts(made, made.step_target("p1"))["of"])
        made = small(device=[device()], persistence=[task()], product=[product(about=("p1",))])
        self.assertEqual(procedure.facts(made, made.step_target("p1"))["of"]["name"], "Examplemail")

    def test_the_same_facts_in_another_record_give_the_same_key(self):
        one = small(device=[device()], persistence=[task()])
        other = small(device=[device("x9", "OTHER-HOST")], persistence=[task("q", "x9")])
        self.assertEqual(self.key(one, one.step_target("p1")), self.key(other, other.step_target("q")))

    def test_accounts_resources_and_the_incident(self):
        made = small(user=[{"id": "u1", "name": "m.ortiz", **BY}],
                     resource=[{"id": "r1", "uid": "res-1", "provider": "Examplecloud", "type": "bucket", **BY}],
                     product=[product("o1", "ExampleDirectory", ("incident",), role="directory", version="5")])
        user = procedure.facts(made, "user:m.ortiz")
        self.assertEqual((user["product"], user["missing"], user["establish"]),
                         (None, ["product", "version"], "user:m.ortiz"))
        self.assertEqual(self.key(made, "user:m.ortiz", "reset-credential"), "reset-credential/unknown/unknown")
        self.assertEqual(self.key(made, "resource:res-1", "rebuild-resource"),
                         "rebuild-resource/examplecloud-bucket/unknown")
        # the whole directory's secrets are the incident's: keyed from the product said to be about the incident
        self.assertEqual(self.key(made, "incident", "rotate-directory-secrets"),
                         "rotate-directory-secrets/exampledirectory/5")
        none = procedure.facts(small(), "incident")
        self.assertEqual((none["missing"], none["establish"]), (["product", "version"], "incident"))
        self.assertEqual(procedure.key("rotate-directory-secrets", none), "rotate-directory-secrets/unknown/unknown")
        self.assertIsNone(procedure.facts(made, "technique:T1041"))
        self.assertIsNone(procedure.key("hunt", None))


class Stores(unittest.TestCase):
    BINDING = {"action": {"rebuild-host": {"how": "x", "approver": "t", "automated": False,
                                           "runbook": "Build pipeline", "runbook_owner": "platform"}},
               "research": {"versions": "major"}}

    def test_the_binding_names_a_runbook_with_its_owner(self):
        actions = {"rebuild-host": {}}
        self.assertEqual(checks.binding_problems(self.BINDING, actions), [])
        for gone in ("runbook", "runbook_owner"):
            entry = {k: v for k, v in self.BINDING["action"]["rebuild-host"].items() if k != gone}
            out = checks.binding_problems({"action": {"rebuild-host": entry}}, actions)
            self.assertEqual(len(out), 1, out)
            self.assertIn("runbook and runbook_owner", out[0])
        for wrong in ({"versions": "all"}, {"other": "x"}):
            self.assertTrue(checks.binding_problems({"research": wrong}, actions), wrong)

    def test_nothing_is_trusted_yet_but_a_runbook(self):
        store = procedure.Store(binding=self.BINDING)
        self.assertEqual(store.runbook("rebuild-host"), {"title": "Build pipeline", "owner": "platform"})
        self.assertIsNone(store.runbook("remove-file"))
        self.assertEqual(store.versions(), "major")
        empty = procedure.Store()
        self.assertIsNone(empty.runbook("rebuild-host"))
        self.assertEqual(empty.versions(), "exact")
        self.assertIsNone(empty.trusted("a/b/c", "a"))
        self.assertEqual(empty.state("a/b/c"), "needed")
        self.assertEqual(empty.sha256(), hashlib.sha256(b"[]").hexdigest())


if __name__ == "__main__":
    unittest.main()
