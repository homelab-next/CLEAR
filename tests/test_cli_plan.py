"""`clearplan plan` holds a record to what `record check` holds it to: a record that fails is not planned."""

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from attackclear import plan, record, sources
from attackclear.cli import main
from attackclear.library import DATA, Library

PHISHED = DATA / "scenarios" / "phished-workstation"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "incident"
        shutil.copytree(PHISHED, self.folder)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["plan", str(self.folder), "--format", "json", *argv])
        return code, out.getvalue(), err.getvalue()

    def append(self, text):
        path = self.folder / "record.toml"
        path.write_text(path.read_text() + text)

    def refused(self, *argv):
        code, out, err = self.run_command(*argv)
        self.assertEqual(code, 1, out[:400] + err)
        self.assertNotIn("clear-plan/1", out)
        return out + err


class Checked(Base):
    def test_a_persons_record_declared_one_is_planned_as_before(self):
        code, out, err = self.run_command("--person-authored")
        self.assertEqual(code, 0, out[:400] + err)
        data, _ = record.load(self.folder / "record.toml")
        self.assertEqual(out, plan.dumps(plan.build(record.Record(data), Library(),
                                                    bundle=sources.Bundle(self.folder))))

    def test_without_the_flag_it_is_held_to_the_rules_for_a_model_and_says_so(self):
        out = self.refused()
        self.assertIn("T1053.005", out)
        self.assertIn("held to the rules for a model (--person-authored if a person wrote it)", out)

    def test_an_invented_host(self):
        self.append('\n[[device]]\nid = "d9"\nhostname = "DC-01"\nat = ["S1:L4"]\n')
        self.assertIn("DC-01", self.refused("--person-authored"))

    def test_a_secret(self):
        self.append('\n[[unknown]]\nwhat = "the password=hunter2hunter2 was used"\nmatters_for = "d1"\n')
        out = self.refused("--person-authored")
        self.assertIn("secret", out)
        self.assertNotIn("hunter2", out)

    def test_a_named_model_is_not_declared_a_person(self):
        code, out, err = self.run_command("--person-authored", "--model-author", "responder-one")
        self.assertEqual(code, 2, out[:400] + err)
        self.assertIn("T1053.005", self.refused("--model-author", "responder-one"))


if __name__ == "__main__":
    unittest.main()
