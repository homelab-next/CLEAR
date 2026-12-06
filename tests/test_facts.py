"""The facts research needs (design 7.2): the OS of a device, and products, grounded like everything else."""

import json
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import adapters, derive, grounding, record, sources
from attackclear.model import load_attack
from support import DATA

SKELETONS = load_attack(DATA)
BY = {"basis": "asserted", "by": "a"}
NONE = {"platform": None, "product": None, "version": None, "build": None}


def small(**tables):
    return {"schema": "clear-record/1", "id": "INC-0002", "author": "a", **tables}


def device(eid="d1", host="WS-0142", **more):
    return {"id": eid, "hostname": host, **BY, **more}


def product(pid="o1", name="Examplemail", about=("d1",), **more):
    return {"id": pid, "name": name, "about": list(about), **BY, **more}


def found(data):
    return record.problems(data, SKELETONS, ())


class Form(unittest.TestCase):
    def one(self, data, *texts):
        out = found(data)
        self.assertEqual(len(out), 1, out)
        for text in texts:
            self.assertIn(text, out[0])

    def test_every_new_key_is_taken_and_an_unknown_one_refused(self):
        data = small(device=[device(os_type="Linux", os_name="ExampleOS", os_version="11.2", os_build="11200")],
                     product=[product(vendor="Example", version="3.1", edition="std", role="mail",
                                      may_leave=True)])
        self.assertEqual(found(data), [])
        data["product"][0]["owner"] = "x"
        self.one(data, "unknown key 'owner' in product 1")
        self.one(small(device=[device(os_family="x")]), "unknown key 'os_family'")

    def test_a_product_is_about_something_that_is_there(self):
        self.one(small(device=[device()], product=[product(about=())]), "about")
        self.one(small(device=[device()], product=[product(about=("d9",))]), "'d9'")
        self.assertEqual(found(small(product=[product(about=("incident",))])), [])

    def test_name_role_and_who_lets_a_name_leave(self):
        self.one(small(device=[device()], product=[{"id": "o1", "about": ["d1"], **BY}]), "missing name")
        self.one(small(device=[device()], product=[product(role="toaster")]), "role must be one of")
        self.one(small(device=[device()], product=[{"id": "o1", "name": "X", "about": ["d1"], "may_leave": True,
                                                    "at": ["S1:L1"]}]), "may_leave", "by")

    def test_a_product_shares_the_one_id_space(self):
        self.one(small(device=[device()], product=[product("d1")]), "used twice")

    def test_a_product_is_no_step_target(self):
        data = small(device=[device()], product=[product()],
                     finding=[{"id": "f1", "kind": "compromised", "about": ["o1"], "standing": "suspected", **BY}])
        self.assertTrue([p for p in found(data) if "'o1'" in p])


class Grounded(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bundle = example.bundle(Path(tmp.name) / "b")

    def test_a_version_no_cited_line_holds(self):
        data = small(device=[{"id": "d1", "hostname": "FS-02", "at": ["S3:L1"]}],
                     product=[{"id": "o1", "name": "FS-02", "version": "12.4", "about": ["d1"], "at": ["S3:L1"]}])
        out = grounding.problems(data, self.bundle, True)
        self.assertEqual(len(out), 1, out)
        self.assertIn("'12.4'", out[0])
        data["product"][0]["at"] = ["S3:L1", "S3:L4"]
        self.assertEqual(grounding.problems(data, self.bundle, True), [])

    def test_a_product_name_no_cited_line_holds(self):
        data = small(product=[{"id": "o1", "name": "Examplemail", "about": ["incident"], "at": ["S3:L1"]}])
        self.assertIn("Examplemail", " ".join(grounding.problems(data, self.bundle, True)))

    def test_the_os_of_a_device_likewise(self):
        data = small(device=[{"id": "d1", "hostname": "FS-02", "os_name": "ExampleOS Server", "os_version": "12.4",
                              "os_build": "12400", "at": ["S3:L1", "S3:L4"]}])
        out = grounding.problems(data, self.bundle, True)
        self.assertEqual(len(out), 1, out)
        self.assertIn("os_build", out[0])
        data["device"][0].update(os_build="12.4", at=["S3:L1"])
        self.assertEqual(len(grounding.problems(data, self.bundle, True)), 3)

    def test_a_model_does_not_let_a_name_leave(self):
        data = small(device=[{"id": "d1", "hostname": "FS-02", "at": ["S3:L1"]}],
                     product=[{"id": "o1", "name": "FS-02", "about": ["d1"], "may_leave": True, "by": "a",
                               "at": ["S3:L1"]}])
        self.assertTrue(grounding.problems(data, self.bundle))
        self.assertEqual(grounding.problems(data, self.bundle, vouched="a"), [])


class Derived(unittest.TestCase):
    def test_two_versions_of_one_device_are_a_contradiction(self):
        data = small(device=[device("d1", "WS-0142", os_version="11.2", uid="one"),
                             device("d2", "WS-0142-OLD", os_version="11.3", uid="one")])
        out = derive.contradictions(record.Record(data))
        self.assertEqual([(c["kind"], c["why"]) for c in out], [("attribute", "two values for os_version")])

    def test_what_a_thing_runs_on(self):
        data = small(
            device=[device("d1", "FS-02", os_type="Linux", os_name="ExampleOS", os_version="12.4", os_build="124"),
                    device("d2", "WS-0001")],
            user=[{"id": "u1", "name": "m.ortiz", **BY}, {"id": "u2", "name": "k.ng", **BY}],
            resource=[{"id": "r1", "uid": "res-1", "provider": "Examplecloud", "type": "bucket", **BY}],
            persistence=[{"id": "p1", "kind": "scheduled-task", "name": "x", "on": "d1", **BY}],
            product=[product("o2", "ExampleDirectory", ("u1",), role="directory", version="5"),
                     product("o1", "Examplemail", ("u1",), role="mail")])
        self.assertEqual(found(data), [])
        made = record.Record(data)
        full = {"platform": "Linux", "product": "ExampleOS", "version": "12.4", "build": "124"}
        self.assertEqual(made.platform_of("d1"), full)
        self.assertEqual(made.platform_of("p1"), full)
        self.assertEqual(made.platform_of("u1"), {**NONE, "product": "ExampleDirectory", "version": "5"})
        self.assertEqual(made.platform_of("u2"), NONE)
        self.assertEqual(made.platform_of("r1"), {**NONE, "platform": "Examplecloud", "product": "bucket"})
        self.assertEqual(made.platform_of("d2"), NONE)
        self.assertEqual([p["id"] for p in made.products()], ["o1", "o2"])
        self.assertEqual([p["id"] for p in made.products("u1")], ["o1", "o2"])
        self.assertEqual(made.products("d1"), [])

    def test_a_record_without_the_new_keys_hashes_as_before(self):
        data = small(device=[device()])
        self.assertEqual(record.canonical(data), json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


class Adapted(unittest.TestCase):
    def test_the_adapter_fills_the_three_keys_with_their_places(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e.json"
            path.write_text(json.dumps({
                "class_uid": 1001, "activity_id": 1, "time": "2026-03-03T10:00:00Z",
                "device": {"hostname": "WS-0142", "os": {"name": "ExampleOS", "version": "11.2", "build": "11200"}},
                "file": {"path": "/tmp/x.bin"}}), encoding="utf-8")
            sources.intake([path], Path(tmp) / "b")
            bundle = sources.Bundle(Path(tmp) / "b")
            data = adapters.draft_record(bundle, "INC-0003", "adapter")
            row = data["device"][0]
            self.assertEqual((row.get("os_name"), row.get("os_version"), row.get("os_build")),
                             ("ExampleOS", "11.2", "11200"))
            for pointer, value in (("name", "ExampleOS"), ("version", "11.2"), ("build", "11200")):
                locator = f"S1:R1#/device/os/{pointer}"
                self.assertIn(locator, row["at"])
                self.assertEqual(bundle.span(locator), value)
            self.assertEqual(grounding.problems(data, bundle), [])


class TheExample(unittest.TestCase):
    def test_it_carries_the_os_of_both_devices(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = example.bundle(Path(tmp) / "b")
            data = example.record()
            self.assertEqual(grounding.problems(data, bundle, True), [])
            made = record.Record(data)
            self.assertEqual((made.platform_of("d1")["product"], made.platform_of("d1")["version"]),
                             ("ExampleOS", "11.2"))
            self.assertEqual((made.platform_of("d2")["product"], made.platform_of("d2")["version"]),
                             ("ExampleOS Server", "12.4"))


if __name__ == "__main__":
    unittest.main()
