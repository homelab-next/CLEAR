"""improvement/1: the hand-off record of what an incident taught about a library's content."""

import json
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

from attackclear import improvement

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "attackclear" / "data" / "improvements" / "example.toml"


def run(*args):
    done = subprocess.run([sys.executable, "-B", "-m", "attackclear", *args], cwd=REPO, capture_output=True, text=True)
    return done.returncode, done.stdout, done.stderr


def good():
    return tomllib.loads(EXAMPLE.read_text(encoding="utf-8"))


class Form(unittest.TestCase):
    def test_the_example_and_the_template_are_clean(self):
        self.assertEqual(improvement.problems(good()), [])
        self.assertEqual(improvement.problems(tomllib.loads(improvement.template())), [])

    def test_what_is_wrong(self):
        for change in ({"kind": "bad"}, {"library": "case"}, {"schema": "improvement/2"}, {"id": ""}, {"lessons": ""},
                       {"plan_sha256": "abc"}, {"steps": "one"}, {"ledger": [0]}, {"extra": 1},
                       {"proposal": [{"library": "clear"}]}, {"proposal": [{"library": "x", "change": "y"}]}):
            data = {**good(), **change}
            self.assertTrue(improvement.problems(data), change)
        data = good()
        del data["subject"]
        self.assertTrue(improvement.problems(data))

    def test_the_phase_is_optional_and_one_of_five_words(self):
        for phase in ("hunt", "clear", "harden", "assess", "other"):
            self.assertEqual(improvement.problems({**good(), "phase": phase}), [], phase)
        for phase in ("respond", "", "Clear", 1):
            self.assertTrue(improvement.problems({**good(), "phase": phase}), phase)
        self.assertNotIn("phase", good())
        self.assertEqual(improvement.PHASES, ("hunt", "clear", "harden", "assess", "other"))

    def test_the_phase_is_in_the_template_as_a_comment_and_in_the_contract(self):
        self.assertIn("phase", improvement.template())
        self.assertEqual(improvement.problems(tomllib.loads(improvement.template())), [])
        text = (REPO / "docs" / "contract.md").read_text(encoding="utf-8")
        self.assertIn("`phase`", text)
        for word in improvement.PHASES:
            self.assertIn(f"`{word}`", text)

    def test_a_phase_is_not_a_library(self):
        # a lessons repository receives lessons from every phase: `phase` is where it was learned, `library` whose
        # content the subject belongs to, and a phase of assess or other is not a library of this contract
        data = {**good(), "phase": "assess"}
        self.assertEqual(improvement.problems(data), [])
        self.assertTrue(improvement.problems({**data, "library": "assess"}))

    def test_no_path_on_a_disk(self):
        for text in ("/etc/passwd", "see ~/notes", "C:\\Users\\user\\a.txt", "in \\\\host\\share"):
            self.assertTrue(improvement.problems({**good(), "evidence": [text]}), text)
        self.assertEqual(improvement.problems({**good(), "evidence": ["S1:L4", "S2:R1#/device/hostname"]}), [])

    def test_a_stale_plan_is_a_note_not_an_error(self):
        data = good()
        self.assertEqual(improvement.problems(data), [])
        self.assertTrue(any("stale" in n for n in improvement.notes(data, "f" * 64)))
        self.assertFalse(any("stale" in n for n in improvement.notes(data, data["plan_sha256"])))

    def test_a_lesson_alone_is_valid(self):
        data = {k: v for k, v in good().items() if k not in ("proposal", "plan_sha256", "steps", "ledger")}
        self.assertEqual(improvement.problems(data), [])
        self.assertTrue(improvement.notes(data))


class Command(unittest.TestCase):
    def test_new_prints_a_template_that_checks(self):
        code, out, _ = run("improvement", "new")
        self.assertEqual(code, 0)
        self.assertEqual(improvement.problems(tomllib.loads(out)), [])

    def test_check_as_an_answer(self):
        code, out, _ = run("improvement", "check", str(EXAMPLE), "--json")
        found = json.loads(out)
        self.assertEqual((code, found["ok"], found["command"], found["private"]), (0, True, "improvement check", True))
        self.assertEqual(found["data"]["record"]["id"], "IMP-EXAMPLE")
        self.assertNotIn(str(REPO), out)

    def test_check_refuses_a_bad_record(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.toml"
            path.write_text('schema = "improvement/1"\nid = "x"\n', encoding="utf-8")
            code, out, _ = run("improvement", "check", str(path), "--json")
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["ok"])
            self.assertEqual(run("improvement", "check", str(path))[0], 1)

    def test_it_is_in_the_contract_and_in_describe(self):
        text = (REPO / "docs" / "contract.md").read_text(encoding="utf-8")
        self.assertIn("`improvement/1`", text)
        said = json.loads(run("describe", "--json")[1])
        self.assertIn("improvement check", [c["name"] for c in said["commands"]])


if __name__ == "__main__":
    unittest.main()
