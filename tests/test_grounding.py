import tempfile
import tomllib
import unittest
from pathlib import Path

import example
from attackclear import grounding, model, record, sources
from attackclear.model import QUESTIONS, load_attack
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

    def problems(self, person_authored=True):
        """The example is declared a person's record unless a test says otherwise."""
        return grounding.problems(self.data, self.bundle, person_authored)

    def row(self, table, eid):
        return example.entry(self.data, table, eid)

    def one(self, *texts):
        found = self.problems()
        self.assertEqual(len(found), 1, found)
        for text in texts:
            self.assertIn(text, found[0])

    def entity(self, table, **row):
        self.data.setdefault(table, []).append({"id": "zz", **row})


class Invented(Base):
    def test_the_example_passes(self):
        self.assertEqual(record.problems(self.data, SKELETONS, example.ACTIONS), [])
        self.assertEqual(self.problems(), [])
        # held to a model's rule unless told otherwise: its two findings, and their rows, with a technique no line names
        strict = grounding.problems(self.data, self.bundle)
        self.assertEqual(len(strict), 5, strict)
        # and what it says is done is for a person to say
        said = grounding.model_authored_problems(self.data, self.bundle)
        self.assertEqual([p.split(":")[0] for p in said], ["done 1"])
        self.assertEqual(grounding.secrets(self.data), [])
        self.assertEqual(grounding.unaccounted(self.data, self.bundle), [])

    def test_an_invented_host_is_refused(self):
        self.entity("device", hostname="DC-01", at=["S1:L4"])
        self.one("DC-01", "S1:L4")

    def test_a_real_host_cited_to_the_wrong_line(self):
        self.row("device", "d2")["at"] = ["S1:L1"]
        for name in ("os_name", "os_version"):
            del self.row("device", "d2")[name]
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
        self.assertEqual(self.problems(), [])
        self.assertEqual(grounding.asserted(self.data), 1)


class Techniques(Base):
    def about(self, number, person_authored=False):
        return [p for p in self.problems(person_authored) if number in p]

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
        self.assertEqual(self.about("T1486", person_authored=True), [])
        self.data["technique"][-1]["standing"] = "suspected"
        self.assertEqual(self.about("T1486"), [])
        # not from an event of the schema: the ID or nothing, whoever wrote it
        self.data["technique"][-1].update(standing="observed", at=["S2:R1#/device"])
        self.assertEqual(len(self.about("T1486", person_authored=True)), 1)

    def test_the_same_for_a_finding_and_for_an_entry_with_no_source(self):
        # the finding and its row
        self.assertEqual(len(self.about("T1053.005")), 2)
        self.assertEqual(self.about("T1053.005", person_authored=True), [])
        # the hunt outcome carries its own ID
        self.data["finding"][1]["at"] = ["S4:L8"]
        self.assertEqual(self.about("T1003.001:"), [])
        self.data["technique"].append({"id": "T1486", "standing": "observed", "platform": "Windows",
                                       "basis": "inferred", "from": ["f1"]})
        # both for the ID no source names, and for a model inferring at all
        self.assertEqual(len(self.about("T1486")), 2)
        self.assertEqual(len(self.about("no source names it")), 1)


class Strictness(Base):
    """A model's rules hold unless a person declares the record theirs or has confirmed it."""

    def asserted(self):
        self.entity("device", hostname="DC-01", basis="asserted", by="responder-one")

    def test_strict_with_nothing_said_whatever_the_author_field_says(self):
        self.asserted()
        found = grounding.problems(self.data, self.bundle)
        self.assertTrue(any("asserted" in p for p in found), found)
        self.assertTrue(any("T1053.005" in p for p in found), found)

    def test_a_persons_declaration_or_confirmation(self):
        self.asserted()
        self.assertEqual(grounding.problems(self.data, self.bundle, person_authored=True), [])
        self.assertEqual(grounding.problems(self.data, self.bundle, confirmed=True), [])

    def test_a_model_proposal_cannot_be_declared_a_persons(self):
        self.asserted()
        self.data["proposed_by"] = ["some-model"]
        found = grounding.problems(self.data, self.bundle, person_authored=True)
        self.assertTrue(any("asserted" in p for p in found), found)
        self.assertEqual(grounding.problems(self.data, self.bundle, confirmed=True), [])
        self.assertEqual(record.problems(self.data, SKELETONS, example.ACTIONS), [])


class Longer(Base):
    """A value is not shown by a longer value of its kind that holds it."""

    def check(self, table, key, value, text, ok):
        folder = Path(tempfile.mkdtemp(dir=self.tmp.name))
        (folder / "a.txt").write_text(text + "\n", encoding="utf-8")
        sources.intake([folder / "a.txt"], folder / "b")
        row = {"id": "e", key: [value] if key in ("ip", "aliases") and table != "endpoint" else value,
               "at": ["S1:L1"]}
        found = grounding.problems({table: [row]}, sources.Bundle(folder / "b"), person_authored=True)
        self.assertEqual(found == [], ok, (table, key, value, text, found))

    def cases(self, table, key, value, inside=(), shown=()):
        for text, ok in [*((t, False) for t in inside), *((t, True) for t in shown)]:
            with self.subTest(value=value, text=text):
                self.check(table, key, value, text, ok)

    def test_domains(self):
        self.cases("endpoint", "domain", "example.net",
                   ["updates.example.net", "my-example.test", "x_example.net", "example.net.evil.test",
                    "example.net-2", "mail bob@example.net"],
                   ['"example.net"', "(example.net)", "[example.net]", "host=example.net", "saw example.net.",
                    "example.net:443", "https://example.net/a", "domain: example.net, then"])

    def test_hosts(self):
        self.cases("device", "hostname", "host1", ["host10", "host1.example.com", "old-host1", "host1_b"],
                   ["on host1.", "Computer=host1 x", "'host1'", "host1:3389"])

    def test_addresses(self):
        self.cases("device", "ip", "192.0.2.1",
                   ["192.0.2.10", "net 192.0.2.1/24", "::ffff:192.0.2.1"],
                   ["IpAddress=192.0.2.1", "from 192.0.2.1.", "192.0.2.1:443", "ip:192.0.2.1", 'list ["192.0.2.1"]',
                    "http://192.0.2.1/x"])
        self.cases("endpoint", "ip", "2001:db8::1", ["2001:db8::10", "2001:db8::1:2", "fe80:2001:db8::1"],
                   ["[2001:db8::1]:443", "ip=2001:db8::1", "addr:2001:db8::1 ", "at 2001:db8::1."])

    def test_urls(self):
        self.cases("endpoint", "url", "https://example.com/a",
                   ["https://example.com/ab", "https://example.com/a/b", "https://example.com/a?x=1",
                    "https://example.com/a.php"],
                   ["url=https://example.com/a", '"https://example.com/a"', "see https://example.com/a.",
                    "<https://example.com/a>"])

    def test_account_names_and_an_emails_domain(self):
        self.cases("user", "name", "admin",
                   ["admin-svc", "svc.admin", "admin@example.com", "admin_2", "/home/admin", "admin\\bob"],
                   ["user=admin", "'admin'", "(admin)", "by admin.", "LAB\\admin", "user:admin"])
        self.cases("user", "name", "bob@example.com", ["jim.bob@example.com", "bob@example.com.evil.test"],
                   ["<bob@example.com>", "to=bob@example.com."])
        self.cases("endpoint", "domain", "example.com", ["bob@example.com"], ["bob@host.test via example.com"])

    def test_paths(self):
        self.cases("file", "path", "C:\\Temp\\a",
                   ["C:\\Temp\\a.exe", "C:\\Temp\\a\\b.dll", "C:\\Temp\\ab"],
                   ["Command=C:\\Temp\\a", '"C:/Temp/a"', "ran C:\\Temp\\a.", "C:\\Temp\\a /s",
                    "C:\\Temp\\a D:\\x"])
        self.cases("file", "path", "C:\\Program", ["C:\\Program Files\\x.exe"], [])
        self.cases("file", "path", "/bin/a", ["/usr/bin/a", "/bin/a.sh", "/bin/a/b"], ["exe=/bin/a", "(/bin/a)"])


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

    def test_an_ignored_row_cites_a_span_that_holds_its_value(self):
        self.data["endpoint"] = []
        self.data["ignored"] = [{"value": "203.0.113.50", "why": "benign", "at": ["S1:L1"]}]
        self.one("203.0.113.50", "S1:L1")
        self.data["ignored"][0]["at"] = ["S3:L3"]
        self.assertEqual(self.problems(), [])

    def test_a_model_sets_nothing_aside(self):
        self.data["endpoint"] = []
        self.data["ignored"] = [{"value": "203.0.113.50", "why": "benign", "at": ["S3:L3"]}]
        found = grounding.model_authored_problems(self.data, self.bundle)
        self.assertTrue(any("only a person sets a value aside" in p for p in found), found)
        self.assertEqual(grounding.model_authored_problems(self.data, self.bundle, vouched="x"), found)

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

    def test_a_command_line_stitched_from_cut_pieces_is_refused(self):
        for value in ("s[cut]h[cut] [cut]-[cut]c[cut] [cut]e[cut]x",
                      r"C:\ProgramData\exupd\exupd.exe [cut] Command=C:\ProgramData\exupd\exupd.exe"):
            with self.subTest(value=value):
                self.data = example.record()
                self.row("process", "pr1").update(cmd_line=value, at=["S3:L2-3"])
                found = [p for p in self.problems() if "cmd_line" in p]
                self.assertEqual(len(found), 1, found)

    def test_a_secret_cut_where_it_stood_is_grounded(self):
        folder = Path(self.tmp.name) / "s"
        note = Path(self.tmp.name) / "n.txt"
        note.write_text("ran powershell -x password=hunter2hunter2 -y\n", encoding="utf-8")
        sources.intake([note], folder, {"n.txt": "report"})
        data = {"process": [{"id": "p", "cmd_line": "powershell -x [cut] -y", "at": ["S1:L1"]}]}
        self.assertEqual(grounding.problems(data, sources.Bundle(folder)), [])

    def test_a_model_joins_across_sources_at_most_as_suspected(self):
        self.data["finding"].append({"id": "f9", "kind": "connected", "about": ["d1", "e1"], "standing": "probable",
                                     "basis": "cited", "at": ["S1:L1", "S3:L3"]})
        found = [p for p in self.problems(person_authored=False) if "f9" in p]
        self.assertEqual(len(found), 1, found)
        self.assertIn("different sources", found[0])
        self.data["finding"][-1]["standing"] = "suspected"
        self.assertEqual([p for p in self.problems(person_authored=False) if "f9" in p], [])

    def test_a_secret_in_an_ungrounded_value_is_not_repeated(self):
        self.entity("device", hostname="token=abcdef123456", at=["S1:L4"])
        found = self.problems()
        self.assertEqual(len(found), 1)
        self.assertNotIn("abcdef", found[0])


class OnlyAPerson(Base):
    """The questions that shape the plan, and what is said to be done: a model cannot say them by citing any line."""

    def refused(self, vouched=None):
        return grounding.model_authored_problems(self.data, self.bundle, vouched)

    def setUp(self):
        super().setUp()
        self.data["done"] = []

    def test_an_answer_is_unknown_or_cautious(self):
        cautious = {q: "yes" for q in QUESTIONS}
        cautious.update(backups_clean="no")
        self.assertEqual(model.CAUTIOUS, {q: cautious[q] for q in QUESTIONS})
        for question, value in cautious.items():
            other = "no" if value == "yes" else "yes"
            for given in (value, "unknown"):
                with self.subTest(question=question, given=given):
                    self.data["answers"] = {question: given, f"{question}_at": ["S1:L1"]}
                    self.assertEqual(self.refused(), [])
            with self.subTest(question=question, given=other):
                self.data["answers"] = {question: other, f"{question}_at": ["S1:L1"]}
                found = self.refused()
                self.assertEqual(len(found), 1, found)
                self.assertIn(question, found[0])

    def test_the_rules_file_agrees_on_what_is_cautious(self):
        written = tomllib.loads((DATA / "rules" / "questions.toml").read_text())["question"]
        self.assertEqual({q: row["cautious"] for q, row in written.items()}, model.CAUTIOUS)

    def test_a_model_says_nothing_is_done(self):
        self.data["done"] = [{"action": "reset-credential", "target": "u1", "at": ["S1:L1", "S1:L2"]}]
        found = self.refused()
        self.assertEqual(len(found), 1, found)
        self.assertIn("done", found[0])
        self.assertEqual(self.problems(), [])

    def test_what_is_done_is_cited_where_its_target_is_named(self):
        self.data["done"] = [{"action": "reset-credential", "target": "u1", "at": ["S1:L2"]}]
        self.one("done 1", "u1", "S1:L2")
        self.data["done"][0]["target"] = "incident"
        self.assertEqual(self.problems(), [])

    def test_what_the_confirmer_asserts_and_nobody_else(self):
        for name, ok in (("A Person", True), ("another", False)):
            with self.subTest(name=name):
                self.data = example.record()
                self.data["done"] = [{"action": "reset-credential", "target": "u1", "by": name}]
                self.data["answers"] = {"active_harm": "no", "active_harm_by": name,
                                        "backups_clean": "yes", "backups_clean_by": name}
                self.entity("device", hostname="DC-01", basis="asserted", by=name)
                self.data["finding"][0].update(standing="confirmed", by=name)
                self.assertEqual(self.refused("A Person") == [], ok, self.refused("A Person"))
                self.assertTrue(self.refused())
                self.assertEqual(grounding.problems(self.data, self.bundle, vouched="A Person") == [], False)


class ModelAuthored(Base):
    def setUp(self):
        super().setUp()
        self.data["done"] = []

    def record(self):
        return {**example.record(), "done": []}

    def found(self, bundle=True):
        return grounding.model_authored_problems(self.data, self.bundle if bundle else None)

    def test_no_assertion(self):
        self.entity("device", hostname="DC-01", basis="asserted", by="the-model")
        self.assertTrue(any("asserted" in p for p in self.found()))

    def test_nothing_else_only_a_person_may_say(self):
        for change in (lambda d: d["answers"].update(data_left="yes", data_left_by="x"),
                       lambda d: d["done"].append({"action": "reset-credential", "target": "u1", "by": "x"}),
                       lambda d: d.update(strategy="scope-first", strategy_by="x", strategy_why="y"),
                       lambda d: d["finding"][0].update(ends=True),
                       lambda d: d["finding"][0].update(basis="inferred", **{"from": ["f2"]}),
                       lambda d: d["finding"][0].update(standing="confirmed")):
            self.data = self.record()
            change(self.data)
            self.assertEqual(len(self.found()), 1, self.found())

    def test_confirmed_only_as_the_hunt_outcome_carries_it(self):
        self.assertEqual(self.found(), [])
        self.assertEqual(len(self.found(bundle=False)), 1)
        for change in ({"technique": "T1486"}, {"about": ["d2"]}, {"kind": "credential-exposed"},
                       {"at": ["S3:L1"]}):
            with self.subTest(change=change):
                self.data = self.record()
                self.row("finding", "f2").update(change)
                self.assertEqual(len(self.found()), 1)


if __name__ == "__main__":
    unittest.main()
