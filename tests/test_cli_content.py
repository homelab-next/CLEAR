import contextlib
import hashlib
import io
import tempfile
import unittest

from attackclear.cli import main
from attackclear.library import Library
from support import ACTIONS, EXTERNAL, RESPONSE, TRIAGE, make_data

BINDING = """[action.isolate-host]
how = "Press the invented cut-off button."
approver = "platform team"
automated = false
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = make_data(self.tmp.name, actions=ACTIONS,
                              responses={"T1053.005": RESPONSE, "T1003": TRIAGE, "T1595": EXTERNAL},
                              rules={"order": "# rules\n"}, bindings={"lab": BINDING})

    def run_command(self, *argv, data_first=True):
        out, err = io.StringIO(), io.StringIO()
        data = ["--data", str(self.data)]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*data, *argv] if data_first else [*argv, *data])
        return code, out.getvalue(), err.getvalue()

    def good(self, *argv):
        code, out, err = self.run_command(*argv)
        self.assertEqual((code, err), (0, ""), out)
        return out

    def fails(self, code, text, *argv):
        got, out, err = self.run_command(*argv)
        self.assertEqual(got, code, out + err)
        self.assertIn(text, err)

    def reject(self):
        (self.data / "responses" / "T1053.005.toml").write_text('colour = "red"\n', encoding="utf-8")


class Get(Base):
    def test_the_whole_response_status_first(self):
        out = self.good("get", "T1053.005")
        self.assertEqual(out.splitlines()[0], "status: Windows=drafted")
        for text in ("T1053.005 Scheduled Task", "## residue", "## uses", "## implies", "## locate", "## harden",
                     "## assess", "## blind", "## sources"):
            self.assertIn(text, out)
        self.assertNotIn("## mitigations", out)

    def test_data_may_follow_the_command(self):
        code, out, _ = self.run_command("get", "T1053.005", data_first=False)
        self.assertEqual(code, 0)
        self.assertIn("## uses", out)

    def test_one_section_and_one_platform(self):
        out = self.good("get", "T1053.005", "--section", "blind", "--platform", "WINDOWS")
        self.assertEqual(out.splitlines(), ["status: drafted (windows)",
                                            "A task made and removed before the record begins."])

    def test_with_a_binding_what_is_missing_comes_first(self):
        lines = self.good("get", "T1053.005", "--binding", "lab").splitlines()
        self.assertEqual(lines[:2], ["missing actions here: remove-scheduled-task", "status: Windows=drafted"])
        self.assertTrue(any("cut-off button" in line for line in lines))

    def test_no_response_and_external(self):
        out = self.good("get", "T1486")
        self.assertIn("status: ESXi=skeleton", out)
        self.assertEqual(out.count("not written: no response module for T1486"), 1)
        out = self.good("get", "T1595")
        self.assertEqual(out.splitlines()[0], "status: external")
        self.assertIn("Seen from outside", out)

    def test_unknown_input_exits_2(self):
        self.fails(2, "nearest valid ID: T1059.001", "get", "t1059.001")
        self.fails(2, "unknown section", "get", "T1053.005", "--section", "steps")
        self.fails(2, "unknown platform", "get", "T1053.005", "--platform", "amiga")
        self.fails(2, "unknown binding", "get", "T1053.005", "--binding", "nonsense")

    def test_a_rejected_response_exits_1(self):
        self.reject()
        self.fails(1, "rejected", "get", "T1053.005")


class Others(Base):
    def test_action(self):
        out = self.good("action", "isolate-host")
        self.assertEqual(out.splitlines()[0], "status: drafted")
        for text in ("isolate-host Isolate a host", "phase: contain", "effect: changes", "reversible: yes",
                     "approver: system-owner", "breaks: Whoever works on the host.", "rollback: Reconnect"):
            self.assertIn(text, out)
        self.fails(2, "isolate-host", "action", "isolate-hosts")
        (self.data / "actions" / "isolate-host.toml").write_text("= =", encoding="utf-8")
        self.fails(1, "rejected", "action", "isolate-host")

    def test_list(self):
        self.assertEqual(self.good("list", "--action", "isolate-host"), "T1053.005 Scheduled Task\n")
        self.assertEqual(self.good("list", "--status", "external"), "T1595 Active Scanning\n")
        out = self.good("list", "--tactic", "execution", "--platform", "windows", "--status", "drafted")
        self.assertEqual(out, "T1053.005 Scheduled Task\n")
        self.assertEqual(len(self.good("list").splitlines()), 9)
        self.fails(2, "unknown tactic", "list", "--tactic", "nonsense")
        self.fails(2, "unknown action", "list", "--action", "nonsense")

    def test_check(self):
        self.assertEqual(self.good("check"), "clean\n")
        self.reject()
        code, out, _ = self.run_command("check")
        self.assertEqual(code, 1)
        self.assertIn("responses/T1053.005.toml:", out)

    def test_hash(self):
        library = Library(self.data)
        sha = library.technique("T1053.005").response.sha256
        self.assertEqual(self.good("hash", "T1053.005"), f'sha256 = "{sha}"\n')
        binding = hashlib.sha256(BINDING.encode("utf-8")).hexdigest()
        self.assertEqual(self.good("hash", "T1053.005", "--binding", "lab"),
                         f'sha256 = "{sha}"\nbinding_sha256 = "{binding}"\n')
        self.assertEqual(self.good("hash", "--rules"), f'sha256 = "{library.rules_hash()}"\n')
        self.assertEqual(self.good("hash", "--action", "isolate-host"),
                         f'sha256 = "{library.actions["isolate-host"].sha256}"\n')

    def test_hash_of_what_is_not_there(self):
        self.fails(2, "no response module", "hash", "T1486")
        self.fails(2, "nearest", "hash", "T1053.5")
        self.fails(2, "unknown action", "hash", "--action", "nonsense")
        self.fails(2, "unknown binding", "hash", "T1053.005", "--binding", "nonsense")
        self.fails(2, "one of", "hash")
        self.fails(2, "one of", "hash", "T1053.005", "--rules")
        self.fails(2, "--binding", "hash", "--rules", "--binding", "lab")
        self.reject()
        self.fails(1, "rejected", "hash", "T1053.005")


class Arguments(unittest.TestCase):
    def test_an_unknown_command_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["nonsense"])
        self.assertEqual(caught.exception.code, 2)

    def test_the_shipped_data_checks_clean(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["check"]), 0)
        self.assertEqual(out.getvalue(), "clean\n")


if __name__ == "__main__":
    unittest.main()
