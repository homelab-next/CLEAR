import contextlib
import io
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import example
from attackclear import record
from attackclear.cli import main
from support import ACTION, ACTIONS, make_data

RESET = ACTION.replace('title = "Isolate a host"', 'title = "Reset a credential"').replace(
    'target = "device"', 'target = "user"')


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = make_data(self.tmp, actions={**ACTIONS, "reset-credential": RESET})
        self.folder = self.tmp / "incident"

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(["--data", str(self.data), *map(str, argv)])
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def expect(self, code, *argv):
        got, out, err = self.run_command(*argv)
        self.assertEqual(got, code, out + err)
        return out + err

    def intake(self):
        return self.expect(0, "intake", *example.paths(), "--out", self.folder, "--kind", "fs02-security.log=log")

    def written(self, change=None):
        self.intake()
        text = (example.FOLDER / "record.toml").read_text()
        (self.folder / "record.toml").write_text(change(text) if change else text)

    def confirm(self, code=0, by="a-person", *more):
        return self.expect(code, "record", "confirm", self.folder, "--by", by, "--date", "2026-03-04", *more)


class Path_(Base):
    def test_from_files_to_a_confirmed_record(self):
        out = self.intake()
        self.assertIn("S3 log fs02-security.log", out)
        self.assertIn("updates.example.net", self.expect(0, "candidates", self.folder))
        out = self.expect(0, "record", "draft", self.folder, "--id", "INC-0001", "--author", "responder-one")
        self.assertTrue((self.folder / "record.toml").is_file(), out)
        out = self.expect(0, "record", "check", self.folder)
        # the log is not an event source, so its path is not in the draft: a note, not a failure
        self.assertIn(r"note: not accounted for: windows-path C:\ProgramData\exupd\exupd.exe", out)
        self.assertIn("clean", out)
        self.assertIsNone(record.confirmed(self.folder))
        self.confirm()
        found = record.confirmed(self.folder)
        self.assertEqual((found["by"], found["date"]), ("a-person", "2026-03-04"))

    def test_an_edit_leaves_the_confirmation_behind(self):
        self.written()
        out = self.expect(0, "record", "check", self.folder)
        self.assertIn("note: contradiction c:listed:d1+f5", out)
        self.confirm()
        self.confirm(by="another-person")
        self.assertEqual(record.confirmed(self.folder)["by"], "another-person")
        self.assertEqual(len(tomllib.loads((self.folder / "confirmations.toml").read_text())["confirmation"]), 2)
        path = self.folder / "record.toml"
        path.write_text(path.read_text().replace('function = "server"', 'function = "directory"'))
        self.assertIsNone(record.confirmed(self.folder))
        self.assertIn("not confirmed", self.expect(0, "record", "show", self.folder))


class Refusals(Base):
    def test_an_invented_host_fails_the_check_and_the_confirmation(self):
        self.written(lambda t: t + '\n[[device]]\nid = "d9"\nhostname = "DC-01"\nat = ["S1:L4"]\n')
        out = self.expect(1, "record", "check", self.folder)
        self.assertIn("DC-01", out)
        self.assertNotIn("clean", out)
        self.confirm(1)
        self.assertFalse((self.folder / "confirmations.toml").exists())

    def test_form_secrets_and_unreadable(self):
        self.written(lambda t: t.replace('schema = "clear-record/1"', 'schema = "other"'))
        self.assertIn("schema", self.expect(1, "record", "check", self.folder))
        (self.folder / "record.toml").write_text(
            (example.FOLDER / "record.toml").read_text().replace(
                'function = "server"', 'function = "server"\nnote = "password=hunter2hunter2"'))
        out = self.expect(1, "record", "check", self.folder)
        self.assertIn("secret", out)
        self.assertNotIn("hunter2", out)
        (self.folder / "record.toml").write_text("schema = ")
        self.expect(1, "record", "check", self.folder)
        self.expect(1, "record", "show", self.folder)

    def test_a_model_does_not_confirm_itself(self):
        self.written()
        # held to a model's rule, the record's technique names without an ID are refused
        self.assertIn("T1053.005", self.expect(1, "record", "check", self.folder, "--model-author", "responder-one"))
        self.confirm(1, "responder-one", "--model-author", "responder-one")
        self.confirm(1, "some-model", "--model-author", "some-model")
        self.confirm(0, "responder-one")

    def test_draft_does_not_overwrite_and_intake_does_not_reuse(self):
        self.written()
        before = (self.folder / "record.toml").read_bytes()
        self.expect(1, "record", "draft", self.folder, "--id", "I", "--author", "a")
        self.expect(1, "record", "new", self.folder)
        self.assertEqual((self.folder / "record.toml").read_bytes(), before)
        self.expect(2, "intake", *example.paths(), "--out", self.folder)

    def test_a_changed_source(self):
        self.written()
        with open(self.folder / "sources" / "S3.log", "a") as handle:
            handle.write("more\n")
        for argv in (("candidates", self.folder), ("record", "check", self.folder)):
            self.assertIn("changed", self.expect(1, *argv))

    def test_input_it_does_not_know(self):
        self.written()
        for argv in (("candidates", self.tmp / "absent"), ("record", "check", self.tmp / "absent"),
                     ("intake", self.tmp / "absent.txt", "--out", self.tmp / "o"),
                     ("intake", *example.paths(), "--out", self.tmp / "o", "--kind", "alert.json"),
                     ("intake", *example.paths(), "--out", self.tmp / "o", "--kind", "alert.json=memo"),
                     ("record", "confirm", self.folder, "--by", "a", "--date", "yesterday"),
                     ("record", "confirm", self.folder, "--by", " ", "--date", "2026-03-04"),
                     ("record", "frobnicate", self.folder)):
            with self.subTest(argv=argv[:3]):
                self.expect(2, *argv)
        (self.folder / "record.toml").unlink()
        self.expect(2, "record", "check", self.folder)


class Show(Base):
    def test_the_timeline_with_unknown_times_last(self):
        self.written()
        out = self.expect(0, "record", "show", self.folder, "--timeline")
        ids = [line.split()[1] for line in out.splitlines()[1:]]
        self.assertEqual(ids, ["f1", "f2", "f5", "f6", "f3", "f4"])
        self.assertIn("unknown time", out.splitlines()[-1])

    def test_the_record(self):
        self.written()
        out = self.expect(0, "record", "show", self.folder)
        for text in ("INC-0001", "device:ws-0142", "user:adm.kline", "T1003.001", "active_harm: unknown",
                     "not confirmed"):
            self.assertIn(text, out)

    def test_nothing_from_a_source_reaches_the_terminal_raw(self):
        self.written(lambda t: t.replace('function = "server"', 'function = "server"\nnote = "x"')
                     .replace('why = "The note has', 'why = "\\u001b[31m The note has'))
        self.assertNotIn("\x1b", self.expect(0, "record", "check", self.folder))
        (self.tmp / "evil.txt").write_text("http://example.com/\x1b]0;x\x07 \x1b[2J\n")
        self.expect(0, "intake", self.tmp / "evil.txt", "--out", self.tmp / "evil")
        self.assertNotIn("\x1b", self.expect(0, "candidates", self.tmp / "evil"))


class New(Base):
    def test_the_template(self):
        self.assertIn('schema = "clear-record/1"', self.expect(0, "record", "new"))
        self.folder.mkdir()
        self.expect(0, "record", "new", self.folder)
        self.assertEqual((self.folder / "record.toml").read_text(), record.template())

    def test_a_json_record(self):
        self.intake()
        (self.folder / "record.json").write_text(json.dumps(example.record()))
        self.confirm()
        self.assertIsNotNone(record.confirmed(self.folder))
        (self.folder / "record.toml").write_text(record.template())
        self.assertIn("both", self.expect(2, "record", "check", self.folder))


if __name__ == "__main__":
    unittest.main()
