import tempfile
import unittest
from pathlib import Path

import example
from attackclear import grounding, record, sources
from attackclear.model import load_attack
from support import DATA

SKELETONS = load_attack(DATA)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.bundle = example.bundle(Path(cls.tmp.name) / "b")

    def setUp(self):
        self.data = example.record()

    def problems(self, model_author=False):
        """The example is a person's record unless a test says a model wrote it."""
        return grounding.problems(self.data, self.bundle, model_author)

    def row(self, table, eid):
        return example.entry(self.data, table, eid)

    def one(self, *texts, model_author=False):
        found = self.problems(model_author)
        self.assertEqual(len(found), 1, found)
        for text in texts:
            self.assertIn(text, found[0])

    def entity(self, table, **row):
        self.data.setdefault(table, []).append({"id": "zz", **row})


class Invented(Base):
    def test_the_example_passes(self):
        self.assertEqual(record.problems(self.data, SKELETONS, example.ACTIONS), [])
        self.assertEqual(self.problems(), [])
        # held to a model's rule unless told otherwise: its two findings with a technique no line names
        strict = grounding.problems(self.data, self.bundle)
        self.assertEqual(len(strict), 2, strict)
        self.assertEqual(grounding.model_authored_problems(self.data, self.bundle), [])
        self.assertEqual(grounding.secrets(self.data), [])
        self.assertEqual(grounding.unaccounted(self.data, self.bundle), [])

    def test_an_invented_host_is_refused(self):
        self.entity("device", hostname="DC-01", at=["S1:L4"])
        self.one("DC-01", "S1:L4")

    def test_a_real_host_cited_to_the_wrong_line(self):
        self.row("device", "d2")["at"] = ["S1:L1"]
        self.row("finding", "f5")["about"] = ["u2", "d2"]
        self.one("FS-02", "S1:L1")

    def test_case_defanging_and_whole_tokens(self):
        self.entity("device", hostname="ws-0142", at=["S1:L1"])
        self.assertEqual(self.problems(), [])
        self.data["device"][-1]["hostname"] = "S-02"
        self.data["device"][-1]["at"] = ["S3:L1"]
        self.one("S-02")
        for value, at in (("192.0.2.4", "S3:L1"), ("WS-014", "S1:L1"), ("-0142x", "S1:L1")):
            with self.subTest(value=value):
                self.data["device"][-1].update(hostname=value, at=[at])
                self.one(value)
        folder = Path(self.tmp.name)
        (folder / "d.txt").write_text("saw evil[.]example(.)com and C:/Temp/a.exe\n")
        sources.intake([folder / "d.txt"], folder / "d")
        data = {"endpoint": [{"id": "e", "domain": "evil.example.com", "at": ["S1:L1"]}],
                "file": [{"id": "x", "path": "c:\\temp\\A.exe", "at": ["S1:L1"]}]}
        self.assertEqual(grounding.problems(data, sources.Bundle(folder / "d")), [])

    def test_every_value_not_only_the_first(self):
        for table, eid, key, value in (("device", "d1", "ip", ["192.0.2.42", "192.0.2.99"]),
                                       ("device", "d1", "uid", "u-77"), ("user", "u1", "aliases", ["mortiz-admin"]),
                                       ("user", "u1", "domain", "LAB"), ("process", "pr1", "path", "/bin/zz"),
                                       ("process", "pr1", "parent", "excel.exe"),
                                       ("process", "pr1", "cmd_line", "powershell.exe -enc AAAA"),
                                       ("file", "x1", "hashes", ["a" * 64]), ("file", "x1", "name", "other.exe"),
                                       ("endpoint", "e1", "url", "https://updates.example.net/zz"),
                                       ("persistence", "p1", "location", r"C:\Other\task.xml")):
            with self.subTest(table=table, key=key):
                self.data = example.record()
                self.row(table, eid)[key] = value
                self.one(key, "is in no cited span")
        for table, row in (("resource", {"uid": "bucket-9"}), ("dataset", {"name": "payroll"})):
            self.data = example.record()
            self.entity(table, at=["S1:L1"], **row)
            self.one("is in no cited span")

    def test_an_inferred_entity_cannot_slip_by(self):
        self.entity("device", hostname="DC-01", basis="inferred", **{"from": ["f1"]})
        self.one("DC-01")

    def test_a_locator_that_names_nothing(self):
        for table in ("device", "finding", "technique", "done", "contradiction"):
            with self.subTest(table=table):
                self.data = example.record()
                self.data[table][0]["at"] = [*self.data[table][0]["at"], "S9:L1"]
                self.one("S9:L1", table)
        self.data = example.record()
        self.data["answers"]["data_left_at"] = ["S3:L99"]
        self.data["ignored"] = [{"value": "x", "why": "y", "at": ["S1:R1"]}]
        self.assertEqual(len(self.problems()), 2)

    def test_a_finding_mentions_everything_it_is_about(self):
        self.row("finding", "f5").update(about=["u2", "d2"], at=["S1:L4"])
        self.one("f5", "d2", "S1:L4")
        self.row("finding", "f5")["at"] = ["S1:L4", "S3:L1"]
        self.assertEqual(self.problems(), [])

    def test_an_inferred_finding_is_about_what_it_is_from(self):
        self.data["finding"].append({"id": "f8", "kind": "compromised", "about": ["d2"], "standing": "suspected",
                                     "basis": "inferred", "from": ["f1"]})
        self.one("f8", "d2")
        self.data["finding"][-1]["from"] = ["f5"]
        self.assertEqual(self.problems(), [])

    def test_a_protected_name_is_in_what_it_cites(self):
        self.data["protected"] = [{"kind": "user", "name": "breakglass", "why": "x", "at": ["S1:L4"]}]
        self.one("breakglass")

    def test_asserted_entries_are_skipped_and_counted(self):
        self.entity("device", hostname="DC-01", basis="asserted", by="responder-one")
        self.assertEqual(self.problems(model_author=False), [])
        self.assertEqual(grounding.asserted(self.data), 1)


class Techniques(Base):
    def about(self, number, model_author=True):
        return [p for p in self.problems(model_author) if number in p]

    def test_an_id_in_the_span(self):
        self.data["technique"].append({"id": "T1059", "standing": "observed", "platform": "Windows",
                                       "at": ["S2:R1#/attacks/0/technique/uid"]})
        # T1059.001 is not T1059
        self.assertEqual(len(self.about("T1059:")), 1)
        self.data["technique"][-1]["id"] = "T1059.001"
        self.assertEqual(self.about("T1059.001"), [])

    def test_a_model_may_not_mark_observed_what_no_source_names(self):
        self.data["technique"].append({"id": "T1486", "standing": "observed", "platform": "Windows", "at": ["S3:L1"]})
        self.assertEqual(len(self.about("T1486")), 1)
        self.assertEqual(self.about("T1486", model_author=False), [])
        self.data["technique"][-1]["standing"] = "suspected"
        self.assertEqual(self.about("T1486"), [])
        # not from an event of the schema: the ID or nothing, whoever wrote it
        self.data["technique"][-1].update(standing="observed", at=["S2:R1#/device"])
        self.assertEqual(len(self.about("T1486", model_author=False)), 1)

    def test_the_same_for_a_finding_and_for_an_entry_with_no_source(self):
        self.assertEqual(len(self.about("T1053.005")), 1)
        self.assertEqual(self.about("T1053.005", model_author=False), [])
        # the hunt outcome carries its own ID
        self.data["finding"][1]["at"] = ["S4:L8"]
        self.assertEqual(self.about("T1003.001:"), [])
        self.data["technique"].append({"id": "T1486", "standing": "observed", "platform": "Windows",
                                       "basis": "inferred", "from": ["f1"]})
        self.assertEqual(len(self.about("T1486")), 1)


class Coverage(Base):
    def test_an_endpoint_left_out_is_reported_until_ignored_with_a_reason(self):
        self.data["endpoint"] = []
        missing = {c["value"] for c in grounding.unaccounted(self.data, self.bundle)}
        self.assertEqual(missing, {"203.0.113.50", "updates.example.net"})
        self.data["ignored"] = [{"value": "203.0.113[.]50", "why": "a proxy of ours"},
                                {"value": "Updates.Example.Net", "why": "the same"}]
        self.assertEqual(grounding.unaccounted(self.data, self.bundle), [])
        del self.data["ignored"][0]["why"]
        self.assertTrue(any("missing why" in p for p in record.problems(self.data, SKELETONS, example.ACTIONS)))

    def test_a_path_and_a_technique_left_out(self):
        self.data["file"], self.data["technique"] = [], []
        for finding in self.data["finding"]:
            finding.pop("technique", None)
        self.assertEqual({c["value"] for c in grounding.unaccounted(self.data, self.bundle)},
                         {r"C:\ProgramData\exupd\exupd.exe", "T1059.001", "T1003.001"})


class Secrets(Base):
    def test_what_is_reported_and_never_repeated(self):
        for value in ("run password=hunter2hunter2", "PWD : s3cretvalue", "api_key=abcdef123456",
                      "-----BEGIN PRIVATE KEY----- MIIE", "get https://bob:hunter2hunter2@example.com/x"):
            with self.subTest(value=value):
                self.data = example.record()
                self.row("device", "d1")["note"] = value
                found = grounding.secrets(self.data)
                self.assertEqual(len(found), 1, found)
                self.assertIn("note", found[0])
                self.assertNotIn(value.split()[-1], found[0])

    def test_a_command_line(self):
        for value in ("cmd password=hunter2hunter2", "powershell -enc " + "QUJD" * 12):
            with self.subTest(value=value):
                self.data = example.record()
                self.row("process", "pr1")["cmd_line"] = value
                self.assertEqual(len(grounding.secrets(self.data)), 1)
                self.assertNotIn("hunter2", " ".join(self.problems()) + " ".join(grounding.secrets(self.data)))
                self.assertEqual(grounding.cut_secrets(value).count("[cut]"), 1)
                self.row("process", "pr1")["cmd_line"] = grounding.cut_secrets(value)
                self.assertEqual(grounding.secrets(self.data), [])
        self.assertEqual(grounding.cut_secrets("whoami /all"), "whoami /all")

    def test_a_secret_in_an_ungrounded_value_is_not_repeated(self):
        self.entity("device", hostname="token=abcdef123456", at=["S1:L4"])
        found = self.problems()
        self.assertEqual(len(found), 1)
        self.assertNotIn("abcdef", found[0])


class ModelAuthored(Base):
    def found(self, bundle=True):
        return grounding.model_authored_problems(self.data, self.bundle if bundle else None)

    def test_no_assertion(self):
        self.entity("device", hostname="DC-01", basis="asserted", by="the-model")
        self.assertTrue(any("asserted" in p for p in self.found()))

    def test_nothing_else_only_a_person_may_say(self):
        for change in (lambda d: d["answers"].update(data_left="no", data_left_by="x"),
                       lambda d: d["done"][0].update(by="x"),
                       lambda d: d.update(strategy="scope-first", strategy_by="x", strategy_why="y"),
                       lambda d: d["finding"][0].update(ends=True),
                       lambda d: d["finding"][0].update(basis="inferred", **{"from": ["f2"]}),
                       lambda d: d["finding"][0].update(standing="confirmed")):
            self.data = example.record()
            change(self.data)
            self.assertEqual(len(self.found()), 1, self.found())

    def test_confirmed_only_as_the_hunt_outcome_carries_it(self):
        self.assertEqual(self.found(), [])
        self.assertEqual(len(self.found(bundle=False)), 1)
        for change in ({"technique": "T1486"}, {"about": ["d2"]}, {"kind": "credential-exposed"},
                       {"at": ["S3:L1"]}):
            with self.subTest(change=change):
                self.data = example.record()
                self.row("finding", "f2").update(change)
                self.assertEqual(len(self.found()), 1)


if __name__ == "__main__":
    unittest.main()
