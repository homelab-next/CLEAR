"""Using a private folder: nothing changes for anyone who names none, and the folder never lowers anything."""
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from attackclear import cli, context_cli, describe

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "context"
PRIVATE = ("FAMILY_PRIVATE_DIR", "CLEAR_INCIDENT", "CLEAR_LEDGER", "CLEAR_SOURCES", "CLEAR_PERSON_AUTHORED")


def clean_env():
    env = {k: v for k, v in os.environ.items() if k not in PRIVATE}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


class WithoutAContext(unittest.TestCase):
    def test_the_outputs_are_those_of_the_commit_before(self):
        """Hashes taken from the code before any context existed: plans, checks, lists, byte for byte."""
        held = json.loads((FIXTURES / "baseline.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(held), 45)
        for name, was in held.items():
            with self.subTest(command=name):
                done = subprocess.run([sys.executable, "-B", "-m", "attackclear", *was["argv"]], capture_output=True,
                                      env=clean_env(), cwd=REPO)
                self.assertEqual(done.returncode, was["code"])
                self.assertEqual(hashlib.sha256(done.stdout).hexdigest(), was["stdout_sha256"])
                self.assertEqual(hashlib.sha256(done.stderr).hexdigest(), was["stderr_sha256"])


class Precedence(unittest.TestCase):
    def test_the_flag_wins_over_the_variable(self):
        self.assertEqual(context_cli.family_dir("a"), "a")
        old = os.environ.get("FAMILY_PRIVATE_DIR")
        os.environ["FAMILY_PRIVATE_DIR"] = "b"
        try:
            self.assertEqual(context_cli.family_dir("a"), "a")
            self.assertEqual(context_cli.family_dir(None), "b")
        finally:
            if old is None:
                del os.environ["FAMILY_PRIVATE_DIR"]
            else:
                os.environ["FAMILY_PRIVATE_DIR"] = old
        self.assertIsNone(context_cli.family_dir(None) if "FAMILY_PRIVATE_DIR" not in os.environ else None)

    def test_the_capability_table_says_what_each_part_gives_and_what_is_used_without_it(self):
        said = describe.build()["context"]
        self.assertEqual([p["part"] for p in said["parts"]],
                         ["people", "constraints", "tools", "inventory", "plan", "guidance", "severity", "obligations"])
        for part in said["parts"]:
            for key in ("with", "without", "default", "applies"):
                self.assertTrue(part[key], (part["part"], key))
            self.assertIs(part["strengthens_only"], True)
        self.assertEqual({p["part"] for p in said["parts"] if not p["reads"]}, {"severity", "obligations"})


class TheOwnSubfolder(unittest.TestCase):
    def folder(self, sub):
        import shutil
        import tempfile
        root = Path(tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None))
        self.addCleanup(shutil.rmtree, root)
        (root / sub).mkdir()
        shutil.copy(REPO / "attackclear" / "data" / "bindings" / "synthetic-stack.toml", root / sub / "binding.toml")
        return root

    def plan(self, *more):
        from test_fit import plan
        return plan(*more)

    def test_the_environment_file_of_clear_stands_for_the_binding_and_a_flag_wins(self):
        root = self.folder("clear")
        bound = self.plan("--context", str(root))
        self.assertEqual(bound["binding"], "environment")
        self.assertTrue(any(s["how"] for s in bound["steps"]))
        flagged = self.plan("--context", str(root), "--binding", "synthetic-stack")
        self.assertEqual(flagged["binding"], "synthetic-stack")

    def test_a_subfolder_of_another_library_is_not_read(self):
        for other in ("hunt", "harden", "strat2task"):
            root = self.folder(other)
            self.assertIsNone(self.plan("--context", str(root))["binding"], other)


if __name__ == "__main__":
    unittest.main()
