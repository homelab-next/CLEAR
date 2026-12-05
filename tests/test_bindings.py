import tempfile
import unittest

from attackclear import checks, status
from attackclear.library import DATA, Library
from attackclear.model import ModuleRejected
from support import ACTIONS, RESPONSE, make_data

GOOD = {
    "action": {"isolate-host": {"how": "example-console isolate --host NAME", "approver": "platform team",
                                "automated": True, "window": "any time"}},
    "protected": [{"kind": "user", "name": "responder.one", "why": "Responders sign in with it."}],
    "defaults": {"monitor_days": 30},
}
BINDING = """[action.isolate-host]
how = "Press the invented cut-off button."
approver = "platform team"
automated = false
"""


def changed(table, key, value=None):
    """GOOD with one key of one table set, or dropped when value is None."""
    row = dict(GOOD["action"]["isolate-host"] if table == "action" else
               GOOD["protected"][0] if table == "protected" else GOOD["defaults"])
    row.pop(key, None) if value is None else row.update({key: value})
    if table == "action":
        return {**GOOD, "action": {"isolate-host": row}}
    return {**GOOD, table: [row] if table == "protected" else row}


class Checks(unittest.TestCase):
    def problems(self, data):
        return checks.binding_problems(data, {"isolate-host": {}})

    def named(self, data, text):
        found = self.problems(data)
        self.assertTrue(any(text in p for p in found), f"{text}: {found}")

    def test_a_good_binding_and_an_empty_one(self):
        self.assertEqual(self.problems(GOOD), [])
        self.assertEqual(self.problems({}), [])

    def test_unknown_action(self):
        self.named({"action": {"reboot-host": GOOD["action"]["isolate-host"]}}, "reboot-host")

    def test_unknown_key_everywhere(self):
        self.named({**GOOD, "colour": 1}, "colour")
        for table in ("action", "protected", "defaults"):
            self.named(changed(table, "colour", "red"), "colour")

    def test_required_keys(self):
        for table, keys in (("action", ("how", "approver", "automated")), ("protected", ("kind", "name", "why"))):
            for key in keys:
                with self.subTest(table=table, key=key):
                    self.named(changed(table, key), key)

    def test_types(self):
        self.named(changed("action", "automated", "yes"), "automated")
        self.named(changed("action", "window", 3), "window")
        self.named(changed("action", "how", "a" * 2001), "how")
        for value in (0, -1, True, "30", 3.5):
            with self.subTest(value=value):
                self.named(changed("defaults", "monitor_days", value), "monitor_days")
        self.named({"action": "x"}, "action")
        self.named({"action": {"isolate-host": "x"}}, "isolate-host")
        self.named({"protected": "x"}, "protected")
        self.named({"defaults": "x"}, "defaults")

    def test_protected_kind(self):
        for kind in ("endpoint", "process", "nonsense"):
            self.named(changed("protected", "kind", kind), "kind")
        for kind in ("user", "device", "resource"):
            self.assertEqual(self.problems(changed("protected", "kind", kind)), [])

    def test_commands_and_product_names_are_allowed_here(self):
        self.assertEqual(self.problems(changed("action", "how", "$ splunk | run -now `x`")), [])


class Libraries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = make_data(self.tmp.name, actions=ACTIONS, responses={"T1053.005": RESPONSE},
                              bindings={"lab": BINDING})

    def test_check_and_serving_refuse_a_bad_binding(self):
        (self.data / "bindings" / "lab.toml").write_text(BINDING.replace("isolate-host", "reboot-host"),
                                                         encoding="utf-8")
        found = checks.check(self.data)
        self.assertTrue(any(p.startswith("bindings/lab.toml") and "reboot-host" in p for p in found), found)
        with self.assertRaises(ModuleRejected):
            Library(self.data).binding("lab")

    def test_a_run_through_a_binding_that_fails_its_checks_does_not_count(self):
        path = self.data / "bindings" / "lab.toml"
        path.write_text(BINDING + 'colour = "red"\n', encoding="utf-8")
        library = Library(self.data)
        sha, binding_sha = library.technique("T1053.005").response.sha256, library.binding_hash("lab")
        (self.data / "records" / "T1053.005.toml").write_text(
            f'[[review]]\nsha256 = "{sha}"\nreviewer = "other"\ndate = "2026-12-01"\nverdict = "pass"\nnotes = ""\n'
            f'[[test]]\nsha256 = "{sha}"\nplatform = "Windows"\nbinding = "lab"\nbinding_sha256 = "{binding_sha}"\n'
            'data_build = "x"\nrunner = "y"\ndate = "2026-12-02"\nremoved = true\nresidue_found = false\n'
            'broke_unlisted = false\nrollback_ok = "yes"\n', encoding="utf-8")
        self.assertEqual(status.of(Library(self.data).technique("T1053.005"), "windows"), "reviewed")

    def test_missing(self):
        library = Library(self.data)
        wanted = ["remove-scheduled-task", "isolate-host", "block-endpoint", "block-endpoint"]
        self.assertEqual(library.missing(library.binding("lab"), wanted), ["block-endpoint", "remove-scheduled-task"])
        self.assertEqual(library.missing({}, ["isolate-host"]), ["isolate-host"])


class Shipped(unittest.TestCase):
    def test_the_synthetic_binding_passes_and_names_no_product(self):
        self.assertEqual(checks.check(DATA), [])
        path = DATA / "bindings" / "synthetic-stack.toml"
        self.assertTrue(path.is_file())
        binding = Library().binding("synthetic-stack")
        self.assertEqual(binding["defaults"]["monitor_days"], 30)
        self.assertTrue(binding["protected"])
        self.assertEqual(checks._denied(binding), [])


if __name__ == "__main__":
    unittest.main()
