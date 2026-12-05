import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackclear import checks
from attackclear.library import DATA, Library
from attackclear.model import (ModuleRejected, UnknownAction, UnknownBinding, UnknownPlatform, UnknownSection,
                               UnknownTechnique)
from support import ACTION, ACTIONS, EXTERNAL, RESPONSE, TRIAGE, make_data

RESPONSES = {"T1053.005": RESPONSE, "T1003": TRIAGE, "T1595": EXTERNAL}
BINDING = """[action.isolate-host]
how = "Press the invented cut-off button in the example console."
approver = "platform team"
automated = false
window = "any time"
"""
RULES = {"order": "# first\n", "select": "# second\n"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = make_data(self.tmp.name, actions=ACTIONS, responses=RESPONSES, rules=RULES,
                              bindings={"lab": BINDING})

    def library(self):
        return Library(self.data)

    def change(self, name, old, new):
        path = self.data / name
        text = path.read_text(encoding="utf-8")
        assert old in text
        path.write_text(text.replace(old, new), encoding="utf-8")


class Reading(Base):
    def test_a_technique_with_its_response(self):
        technique = self.library().technique("T1053.005")
        self.assertIsNotNone(technique)
        self.assertEqual((technique.id, technique.rejected, technique.records), ("T1053.005", [], {}))
        self.assertEqual(technique.response.author, "writer-model")
        self.assertEqual(technique.response.locate, ["T1059.001"])
        self.assertEqual(len(technique.response.sha256), 64)
        self.assertIsNone(self.library().technique("T1486").response)

    def test_actions_and_platforms(self):
        library = self.library()
        self.assertEqual(sorted(library.actions), ["isolate-host", "remove-scheduled-task"])
        action = library.action("isolate-host")
        self.assertEqual((action.id, action.effect, action.breaks), ("isolate-host", "changes",
                                                                     "Whoever works on the host."))
        self.assertEqual(library.platforms.get("windows"), "Windows")

    def test_another_spelling_is_refused_and_the_nearest_named(self):
        library = self.library()
        for asked in ("t1059.001", " T1059.001", "T1059.1"):
            with self.subTest(asked=asked), self.assertRaises(UnknownTechnique) as caught:
                library.technique(asked)
            self.assertIn("nearest valid ID: T1059.001", str(caught.exception))

    def test_an_unknown_action_names_the_nearest(self):
        with self.assertRaises(UnknownAction) as caught:
            self.library().action("isolate-hosts")
        self.assertIn("isolate-host", str(caught.exception))

    def test_a_response_that_fails_its_checks_is_not_served(self):
        self.change("responses/T1053.005.toml", 'blind = "A task made', 'colour = "A task made')
        technique = self.library().technique("T1053.005")
        self.assertIsNone(technique.response)
        self.assertTrue(technique.rejected)
        with self.assertRaises(ModuleRejected):
            technique.section("uses")
        self.assertIn("Scheduled Task", technique.section("summary"))

    def test_an_action_that_fails_its_checks_is_not_served(self):
        self.change("actions/isolate-host.toml", 'phase = "contain"\n', "")
        library = self.library()
        self.assertNotIn("isolate-host", library.actions)
        with self.assertRaises(ModuleRejected):
            library.action("isolate-host")
        self.assertIsNone(library.technique("T1053.005").response)

    def test_the_hash_covers_the_file_its_actions_and_the_mitigations(self):
        def sha():
            return self.library().technique("T1053.005").response.sha256

        first = sha()
        self.assertEqual(sha(), first)
        self.change("actions/isolate-host.toml", "Whoever works", "Anyone who works")
        second = sha()
        self.assertNotEqual(second, first)
        self.change("responses/T1053.005.toml", "would run again", "runs again")
        third = sha()
        self.assertNotEqual(third, second)
        self.change("attack/T1053.005.json", '"M1018"', '"M1018",\n    "extra": 1')
        self.assertNotEqual(sha(), third)

    def test_an_action_it_does_not_name_leaves_the_hash(self):
        first = self.library().technique("T1053.005").response.sha256
        (self.data / "actions" / "other-thing.toml").write_text(ACTION, encoding="utf-8")
        self.assertEqual(self.library().technique("T1053.005").response.sha256, first)

    def test_list(self):
        library = self.library()
        self.assertEqual(library.list(action="isolate-host"), ["T1053.005"])
        self.assertEqual(library.list(tactic="reconnaissance"), ["T1595"])
        self.assertIn("T1053.005", library.list(platform="WINDOWS"))
        self.assertNotIn("T1595", library.list(platform="windows"))
        self.assertEqual(library.list(status="drafted"), ["T1003", "T1053.005"])
        self.assertEqual(library.list(status="external"), ["T1595"])
        self.assertEqual(library.list(status="drafted", platform="linux"), ["T1003"])
        self.assertEqual(len(library.list()), 9)
        for wrong in ({"tactic": "nonsense"}, {"status": "nonsense"}, {"platform": "amiga"}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                library.list(**wrong)
        with self.assertRaises(UnknownAction):
            library.list(action="nonsense")

    def test_bindings(self):
        library = self.library()
        self.assertIn("isolate-host", library.binding("lab").get("action", {}))
        self.assertEqual(library.binding_hash("lab"),
                         hashlib.sha256((self.data / "bindings" / "lab.toml").read_bytes()).hexdigest())
        with self.assertRaises(UnknownBinding):
            library.binding("nonsense")

    def test_rules_hash(self):
        first = self.library().rules_hash()
        self.assertEqual(len(first), 64)
        real = Path.rglob
        with mock.patch.object(Path, "rglob", lambda self, *a, **k: reversed(sorted(real(self, *a, **k)))):
            self.assertEqual(self.library().rules_hash(), first)
        self.change("rules/order.toml", "first", "firsT")
        self.assertNotEqual(self.library().rules_hash(), first)

    def test_content_hash(self):
        seen = [self.library().content_hash()]
        self.assertEqual(self.library().content_hash(), seen[0])
        for name, old, new in (("actions/isolate-host.toml", "Whoever", "Anyone"),
                               ("responses/T1053.005.toml", "would", "will"),
                               ("rules/select.toml", "second", "third"),
                               ("attack/_meta.json", "20.1", "20.2")):
            self.change(name, old, new)
            seen.append(self.library().content_hash())
        self.assertEqual(len(set(seen)), 5)


class Sections(Base):
    def section(self, name, number="T1053.005", **more):
        return self.library().technique(number).section(name, **more)

    def test_each_section(self):
        for name, text in (("summary", "Scheduled Task"), ("mitigations", "M1018"), ("residue", "its definition"),
                           ("uses", "isolate-host"), ("implies", "compromised"), ("locate", "T1059.001 PowerShell"),
                           ("harden", "M1026"), ("assess", "No task of that name"), ("blind", "before the record"),
                           ("sources", "mitigation:M1018")):
            with self.subTest(name=name):
                self.assertIn(text, self.section(name))

    def test_a_binding_says_how_here(self):
        library = self.library()
        text = library.technique("T1053.005").section("uses", binding=library.binding("lab"))
        self.assertIn("cut-off button", text)
        self.assertIn("not available here", text)

    def test_what_is_not_there_says_so(self):
        self.assertIn("not written", self.section("uses", "T1486"))
        self.assertIn("not covered", self.section("uses", platform="linux"))
        self.assertIn("Seen from outside", self.section("uses", "T1595"))
        self.assertIn("external", self.section("residue", "T1595"))
        self.assertIn("T1003.001", self.section("uses", "T1003"))
        self.assertIn("not written", self.section("harden", "T1003"))

    def test_unknown_names(self):
        with self.assertRaises(UnknownSection):
            self.section("steps")
        with self.assertRaises(UnknownPlatform):
            self.section("uses", platform="amiga")


class Shipped(unittest.TestCase):
    def test_the_shipped_data_is_clean(self):
        self.assertEqual(checks.check(DATA), [])
        self.assertEqual(len(Library().skeletons), 706)


class RecordFiles(Base):
    REVIEW = ('[[review]]\nsha256 = "{0}"\nreviewer = "another"\ndate = "2026-12-05"\nverdict = "pass"\n'
              'notes = ""\n')
    TEST = ('[[test]]\nsha256 = "{0}"\nplatform = "Windows"\nbinding = "lab"\nbinding_sha256 = "{0}"\n'
            'data_build = "x"\nrunner = "y"\ndate = "2026-12-05"\nremoved = true\nresidue_found = false\n'
            'broke_unlisted = false\nrollback_ok = "n/a"\n')

    def write(self, name, text):
        path = self.data / "records" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_good_records_are_clean(self):
        self.write("T1053.005.toml", (self.REVIEW + self.TEST).format("a" * 64))
        self.write("actions/isolate-host.toml", self.REVIEW.format("a" * 64))
        self.write("rules.toml", self.REVIEW.format("a" * 64))
        self.assertEqual(checks.check(self.data), [])

    def test_faults_in_records_and_rules_are_reported(self):
        self.write("T1053.005.toml", self.REVIEW.format("a" * 64).replace('"pass"', '"fine"'))
        self.write("T1486.toml", self.TEST.format("a" * 64).replace('"n/a"', '"maybe"')
                   .replace("removed = true", 'removed = "yes"'))
        self.write("actions/isolate-host.toml", self.TEST.format("a" * 64))
        self.write("actions/nonsense.toml", self.REVIEW.format("a" * 64))
        self.write("T9999.toml", "")
        self.write("rules.toml", self.REVIEW.format("short").replace('"2026-12-05"', '"yesterday"'))
        (self.data / "rules" / "order.toml").write_text("= =", encoding="utf-8")
        (self.data / "rules" / "select.toml").write_text('why = "Splunk"\n', encoding="utf-8")
        found = checks.check(self.data)
        for start, text in (("records/T1053.005.toml", "verdict"), ("records/T1486.toml", "rollback_ok"),
                            ("records/T1486.toml", "removed"), ("records/actions/isolate-host.toml", "test"),
                            ("records/actions/nonsense.toml", "no such action"), ("records/T9999.toml", "not"),
                            ("records/rules.toml", "date"), ("records/rules.toml", "sha256"),
                            ("rules/order.toml", "not readable TOML"), ("rules/select.toml", "splunk")):
            with self.subTest(start=start, text=text):
                self.assertTrue(any(p.startswith(start) and text in p for p in found), found)


if __name__ == "__main__":
    unittest.main()
