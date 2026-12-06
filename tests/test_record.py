import copy
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import example
from attackclear import record
from attackclear.model import load_attack
from support import DATA

SKELETONS = load_attack(DATA)


class Base(unittest.TestCase):
    def setUp(self):
        self.data = example.record()

    def problems(self, data=None):
        return record.problems(self.data if data is None else data, SKELETONS, example.ACTIONS)

    def refused(self, *texts):
        found = self.problems()
        for text in texts:
            self.assertTrue(any(text in p for p in found), f"{text!r} not in {found}")

    def clean(self):
        self.assertEqual(self.problems(), [])

    def row(self, table, eid):
        return example.entry(self.data, table, eid)


class Format(Base):
    def test_the_example_passes(self):
        self.clean()

    def test_required_top_keys(self):
        for key in ("schema", "id", "author"):
            with self.subTest(key=key):
                self.data = example.record()
                del self.data[key]
                self.refused(f"missing {key}")
        self.data = example.record()
        self.data["schema"] = "clear-record/2"
        self.refused("schema")

    def test_unknown_keys_everywhere(self):
        self.data["colour"] = 1
        self.refused("unknown key 'colour'")
        for table in ("device", "user", "process", "file", "endpoint", "persistence", "finding", "technique", "done",
                      "contradiction"):
            with self.subTest(table=table):
                self.data = example.record()
                self.data[table][0]["colour"] = "red"
                self.refused("unknown key 'colour'", table)
        for table, row in (("resource", {"id": "r1", "uid": "r-1", "at": ["S1:L1"]}),
                           ("dataset", {"id": "s1", "name": "payroll", "at": ["S1:L1"]}),
                           ("unknown", {"what": "x", "matters_for": "data_left"}),
                           ("protected", {"kind": "user", "name": "breakglass", "why": "x", "by": "a"}),
                           ("ignored", {"value": "x.y", "why": "x"})):
            with self.subTest(table=table):
                self.data = {**example.record(), table: [dict(row)]}
                self.clean()
                self.data[table][0]["colour"] = "red"
                self.refused("unknown key 'colour'", table)

    def test_ids_are_unique_across_entities_and_findings(self):
        self.row("finding", "f6")["id"] = "d1"
        self.refused("'d1' is used twice")

    def test_two_entities_of_one_kind_with_one_key(self):
        self.data["device"].append({"id": "d3", "hostname": "ws-0142", "at": ["S1:L1"]})
        self.refused("same key", "ws-0142")

    def test_identity_is_required(self):
        for table in ("device", "user", "process", "file", "endpoint", "persistence"):
            with self.subTest(table=table):
                self.data = example.record()
                for key in ("hostname", "uid", "ip", "name", "path", "hashes", "domain", "url", "location"):
                    self.data[table][0].pop(key, None)
                self.refused("needs one of")
        for table, row in (("resource", {"id": "r1"}), ("dataset", {"id": "s1"})):
            self.data = {**example.record(), table: [{**row, "at": ["S1:L1"]}]}
            self.refused("needs one of")

    def test_a_technique_named_on_a_finding_has_a_row_of_its_own(self):
        # without the row no response is read, and the plan would say nothing of the technique
        self.data["technique"] = [t for t in self.data["technique"] if t["id"] != "T1059.001"]
        self.row("finding", "f1")["technique"] = "T1059.001"
        found = self.problems()
        self.assertEqual(len(found), 1, found)
        self.assertIn("finding f1 names T1059.001 and no [[technique]] row does; add:\n", found[0])
        row = tomllib.loads(found[0].partition("add:\n")[2])["technique"][0]
        finding = self.row("finding", "f1")
        self.assertEqual((row["id"], row["standing"], row["platform"], row["on"], row["findings"]),
                         ("T1059.001", "observed", "Windows", finding["about"], ["f1"]))
        del self.row("device", "d1")["os_type"]
        self.assertIn('platform = "unknown"', self.problems()[0])
        self.data["technique"].append(row)
        self.clean()
        self.data["technique"].pop()
        finding["standing"] = "refuted"
        self.clean()

    def test_an_entity_key_is_short_enough_to_be_shown_whole(self):
        self.row("file", "x1")["path"] = "C:\\" + "a" * 290 + ".exe"
        self.clean()
        self.row("file", "x1")["path"] = "C:\\" + "a" * 300 + ".exe"
        self.refused("file 1: its name in a step id is 307 characters, the cap is 300")

    def test_where_a_process_and_a_persistence_live(self):
        del self.row("process", "pr1")["device"]
        self.refused("process 1: missing device")
        self.data = example.record()
        del self.row("persistence", "p1")["on"]
        self.refused("persistence 1: missing on")

    def test_references_name_what_exists(self):
        for table, eid, key, value in (("finding", "f1", "about", ["pr9", "d1"]), ("process", "pr1", "device", "d9"),
                                       ("file", "x1", "device", "u1"), ("persistence", "p1", "on", "d9"),
                                       ("technique", "T1059.001", "on", ["d9"]),
                                       ("technique", "T1059.001", "findings", ["d1"])):
            with self.subTest(table=table, key=key):
                self.data = example.record()
                self.row(table, eid)[key] = value
                self.refused(key)
        self.data = example.record()
        self.data["done"][0]["target"] = "u9"
        self.refused("target")
        self.data = example.record()
        self.data["contradiction"][0]["between"] = ["d1", "f99"]
        self.refused("between")
        self.data = example.record()
        self.data["unknown"] = [{"what": "x", "matters_for": "d9"}]
        self.refused("matters_for")

    def test_a_relation_is_between_its_kinds(self):
        for kind, about in (("logged-on", ["u1", "u2"]), ("logged-on", ["u1"]), ("connected", ["d1", "d2"]),
                            ("executed", ["x1", "d1"]), ("on", ["u1", "d1"]), ("logged-on", ["u1", "d1", "d2"])):
            with self.subTest(kind=kind, about=about):
                self.data = example.record()
                self.row("finding", "f3").update(kind=kind, about=about)
                self.refused("about")
        self.data = example.record()
        self.row("finding", "f3").update(kind="on", about=["d2", "x1"])
        self.clean()
        self.row("finding", "f3").update(kind="compromised", about=[])
        self.refused("about")

    def test_vocabularies(self):
        for table, eid, key, value in (("finding", "f1", "kind", "owned"), ("finding", "f1", "standing", "sure"),
                                       ("finding", "f1", "basis", "hunch"), ("device", "d2", "function", "toaster"),
                                       ("user", "u1", "type", "robot"), ("persistence", "p1", "kind", "cron"),
                                       ("technique", "T1059.001", "standing", "confirmed")):
            with self.subTest(table=table, key=key):
                self.data = example.record()
                self.row(table, eid)[key] = value
                self.refused(f"{key} must be one of")
        self.data = example.record()
        self.data["strategy"] = "panic"
        self.refused("strategy must be one of")

    def test_what_each_basis_needs(self):
        for basis, needed in (("cited", "at"), ("asserted", "by"), ("inferred", "from")):
            with self.subTest(basis=basis):
                self.data = example.record()
                row = self.row("finding", "f1")
                row["basis"] = basis
                del row["at"]
                self.refused(f"needs {needed}")
        self.data = example.record()
        del self.row("device", "d1")["at"]
        self.refused("needs at")
        self.row("device", "d1").update(basis="asserted", by="responder-one")
        self.clean()

    def test_locators_follow_the_grammar(self):
        for locator in ("S1", "S1:L0", "S1:L5-3", "S1:L1-51", "L1", "S1:L1;S2:L1", "../S1:L1"):
            with self.subTest(locator=locator):
                self.data = example.record()
                self.row("device", "d1")["at"] = [locator]
                self.refused("not a locator")

    def test_technique_ids_as_mitre_spells_them(self):
        for where in ("technique", "finding"):
            with self.subTest(where=where):
                self.data = example.record()
                if where == "technique":
                    self.data["technique"][0]["id"] = "t1059.001"
                else:
                    self.row("finding", "f1")["technique"] = "T1059.1"
                self.refused("nearest: T1059.001")

    def test_scope_first_is_a_persons_choice(self):
        self.data["strategy"] = "scope-first"
        self.refused("strategy_by", "strategy_why")
        self.data.update(strategy_by="responder-one", strategy_why="Quiet scoping first.")
        self.clean()
        self.data["answers"].update(active_harm="yes", active_harm_by="responder-one")
        self.refused("active_harm")

    def test_times(self):
        row = self.row("finding", "f1")
        for time in ("10:20", "2026-03-03", "2026-03-03T10:12:44+01:00", "2026-13-03T10:12:44Z"):
            with self.subTest(time=time):
                row["time"] = time
                self.refused("time")
                row["time_precision"] = "zone not stated"
                self.clean()
                del row["time_precision"]
        row["time"] = tomllib.loads("t = 2026-03-03T10:12:44Z")["t"]
        self.refused("time must be text")

    def test_done_and_answers(self):
        self.data["done"][0]["action"] = "pray"
        self.refused("pray")
        self.data = example.record()
        del self.data["done"][0]["at"]
        self.refused("done 1: needs at or by")
        self.data = example.record()
        self.data["answers"]["data_left"] = "maybe"
        self.refused("data_left must be one of")
        self.data = example.record()
        self.data["answers"]["aliens"] = "yes"
        self.refused("unknown key 'aliens'")
        self.data = example.record()
        self.data["answers"]["data_left"] = "no"
        self.refused("data_left needs data_left_at or data_left_by")
        self.data["answers"]["data_left_at"] = ["S1:L1"]
        self.clean()

    def test_caps(self):
        self.row("device", "d1")["note"] = "x" * 600
        self.row("process", "pr1")["cmd_line"] = "x" * 400
        self.clean()
        self.row("device", "d1")["note"] = "x" * 601
        self.row("process", "pr1")["cmd_line"] = "x" * 401
        self.refused("note is 601 characters", "cmd_line is 401 characters")
        self.data = example.record()
        self.data["device"] = [{"id": f"d{n}", "hostname": f"WS-{n}", "at": ["S1:L1"]} for n in range(2001)]
        self.refused("entities, the cap is 2000")
        self.data = example.record()
        self.data["finding"] = [{**self.data["finding"][0], "id": f"f{n}"} for n in range(5001)]
        self.refused("findings, the cap is 5000")
        self.data = example.record()
        self.row("device", "d1")["at"] = ["S1:L1"] * 201
        self.refused("at has 201 entries")

    def test_any_shape_gives_problems_not_an_error(self):
        odd = [None, 1, True, 1.5, "x", [], [1], [None], {}, {"a": 1}, [{"id": []}], "\ud800"]
        for table in ("schema", "id", "author", "strategy", "device", "finding", "technique", "done", "answers",
                      "unknown", "contradiction", "protected", "ignored"):
            for value in odd:
                with self.subTest(table=table, value=repr(value)):
                    self.assertIsInstance(self.problems({**example.record(), table: value}), list)
        for table in ("device", "user", "process", "file", "endpoint", "persistence", "finding", "technique", "done",
                      "contradiction"):
            for key in list(example.record()[table][0]):
                for value in odd:
                    data = example.record()
                    data[table][0][key] = value
                    self.assertIsInstance(self.problems(data), list, (table, key, value))
        self.assertTrue(self.problems([]))


class Keys(unittest.TestCase):
    def test_the_key_of_each_kind(self):
        others = {"d1": ("device", {"hostname": "WS-0142"})}
        for kind, entity, want in (
                ("device", {"hostname": "WS-0142", "uid": "u", "ip": ["192.0.2.1"]}, "ws-0142"),
                ("device", {"ip": ["192.0.2.1", "192.0.2.2"]}, "192.0.2.1"),
                ("user", {"name": "M Ortiz", "domain": "LAB"}, "lab\\m-ortiz"),
                ("user", {"uid": "S-1-5-9"}, "s-1-5-9"),
                ("process", {"name": "a.exe", "device": "d1", "pid": 7}, "ws-0142/a.exe/7"),
                ("process", {"path": "/bin/a", "device": "d1"}, "ws-0142//bin/a/0"),
                ("file", {"hashes": ["AB"]}, "ab"),
                ("endpoint", {"ip": "192.0.2.1", "url": "http://x"}, "192.0.2.1"),
                ("resource", {"uid": "Bucket 1"}, "bucket-1"),
                ("persistence", {"kind": "service", "name": "Ex!", "on": "d1"}, "service/ex-@ws-0142"),
                ("dataset", {"name": "Pay Roll"}, "pay-roll")):
            with self.subTest(kind=kind, entity=entity):
                self.assertEqual(record.key(kind, entity, others), want)


class Files(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def write(self, name, text):
        (self.tmp / name).write_text(text, encoding="utf-8")
        return self.tmp / name

    def test_toml_and_json_give_the_same(self):
        data = example.record()
        from_toml = record.load(example.FOLDER / "record.toml")
        from_json = record.load(self.write("r.json", json.dumps(data)))
        self.assertEqual(from_toml, (data, None))
        self.assertEqual(from_json, (data, None))

    def test_what_cannot_be_read_says_why(self):
        self.write("good.toml", "a = 1\n")
        (self.tmp / "link.toml").symlink_to(self.tmp / "good.toml")
        for path in (self.write("a.toml", "a = "), self.write("a.json", "[1]"), self.write("b.json", "[" * 100000),
                     self.write("a.yaml", "a: 1"), self.tmp / "link.toml", self.tmp / "absent.toml",
                     self.write("big.toml", "#" * 8_000_001)):
            with self.subTest(path=path.name):
                data, why = record.load(path)
                self.assertIsNone(data)
                self.assertIsInstance(why, str)

    def test_the_template_loads_and_has_no_problem(self):
        data, why = record.load(self.write("t.toml", record.template()))
        self.assertIsNone(why)
        self.assertEqual(data.get("schema"), "clear-record/1")
        self.assertEqual(record.problems(data, SKELETONS, ()), [])


class Canonical(unittest.TestCase):
    def test_the_order_of_tables_and_keys_does_not_matter(self):
        data = example.record()
        shuffled = {key: copy.deepcopy(data[key]) for key in reversed(list(data))}
        for key, value in shuffled.items():
            if isinstance(value, list):
                shuffled[key] = [dict(reversed(list(row.items()))) for row in reversed(value)]
        self.assertEqual(record.canonical(shuffled), record.canonical(data))
        self.assertEqual(record.sha256(shuffled), record.sha256(data))
        self.assertEqual(len(record.sha256(data)), 64)
        shuffled["device"][0]["hostname"] = "OTHER"
        self.assertNotEqual(record.sha256(shuffled), record.sha256(data))
        self.assertEqual(json.loads(record.canonical(data))["id"], "INC-0001")


class View(unittest.TestCase):
    def setUp(self):
        data = example.record()
        data["finding"].append({"id": "f9", "kind": "compromised", "about": ["d2"], "standing": "refuted",
                                "basis": "cited", "at": ["S3:L1"]})
        self.record = record.Record(data)

    def test_it_reads(self):
        view = self.record
        self.assertEqual((view.id, view.author, view.strategy), ("INC-0001", "responder-one", "contain-first"))
        self.assertEqual(view.entity("d2")[0], "device")
        self.assertEqual([t["id"] for _, t in view.entities("device")], ["d2", "d1"])
        self.assertEqual(len(view.entities()), 8)
        self.assertEqual([f["id"] for f in view.findings(kind="logged-on", about="d1")], ["f3", "f4"])
        self.assertEqual([f["id"] for f in view.findings(least="confirmed")], ["f2"])
        self.assertEqual([f["id"] for f in view.findings(about="d2")], ["f5", "f6"])
        self.assertEqual(view.answer("data_left"), "unknown")
        self.assertEqual(view.answer("backups_clean"), "unknown")
        self.assertEqual([t["id"] for t in view.techniques()],
                         ["T1003.001", "T1021.001", "T1053.005", "T1059.001"])
        self.assertEqual(view.step_target("d1"), "device:ws-0142")
        self.assertEqual(view.step_target("p1"), "persistence:scheduled-task/\\exampleupdater@fs-02")

    def test_it_is_read_only(self):
        self.record.entity("d1")[1]["hostname"] = "changed"
        self.record.data["id"] = "changed"
        self.assertEqual(self.record.entity("d1")[1]["hostname"], "WS-0142")
        self.assertEqual(self.record.data["id"], "INC-0001")


if __name__ == "__main__":
    unittest.main()
