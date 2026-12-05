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
        kinds = [part for name, kind in example.KINDS.items() for part in ("--kind", f"{name}={kind}")]
        return self.expect(0, "intake", *example.paths(), "--out", self.folder, *kinds)

    def written(self, change=None):
        self.intake()
        text = (example.FOLDER / "record.toml").read_text()
        (self.folder / "record.toml").write_text(change(text) if change else text)

    def confirm(self, code=0, by="a-person", *more, person=True):
        """The example is a person's record, and is declared one unless a test says not."""
        declared = ["--person-authored"] if person else []
        return self.expect(code, "record", "confirm", self.folder, "--by", by, "--date", "2026-03-04", *declared, *more)

    def check(self, code=0, *more, person=True):
        declared = ["--person-authored"] if person else []
        return self.expect(code, "record", "check", self.folder, *declared, *more)


class Path_(Base):
    def test_from_files_to_a_confirmed_record(self):
        out = self.intake()
        self.assertIn("S3 log fs02-security.log", out)
        self.assertIn("updates.example.net", self.expect(0, "candidates", self.folder))
        out = self.expect(0, "record", "draft", self.folder, "--id", "INC-0001", "--author", "responder-one")
        self.assertTrue((self.folder / "record.toml").is_file(), out)
        out = self.check(person=False)
        # the log is not an event source, so its path is not in the draft: a note, not a failure
        self.assertIn(r"note: not accounted for: windows-path C:\ProgramData\exupd\exupd.exe", out)
        self.assertIn("clean", out)
        self.assertIsNone(record.confirmed(self.folder))
        self.confirm(person=False)
        found = record.confirmed(self.folder)
        self.assertEqual((found["by"], found["date"]), ("a-person", "2026-03-04"))

    def test_an_edit_leaves_the_confirmation_behind(self):
        self.written()
        out = self.check()
        self.assertIn("note: contradiction c:listed:d1+f5", out)
        self.confirm()
        self.confirm(by="another-person")
        self.assertEqual(record.confirmed(self.folder)["by"], "another-person")
        self.assertEqual(len(tomllib.loads((self.folder / "confirmations.toml").read_text())["confirmation"]), 2)
        path = self.folder / "record.toml"
        path.write_text(path.read_text().replace('function = "server"', 'function = "directory"'))
        self.assertIsNone(record.confirmed(self.folder))
        self.assertIn("not confirmed", self.expect(0, "record", "show", self.folder))


class Hunts(Base):
    """A file collected from a share may say it is a hunt outcome; only the person at intake makes it one."""

    def share(self):
        path = self.tmp / "readme-from-share.txt"
        path.write_text((example.FOLDER / "hunt-T1003.001.toml").read_text().replace("WS-0142", "DC-01"))
        return path

    def test_an_undeclared_one_is_a_report_and_the_hint_says_how(self):
        out = self.expect(0, "intake", self.share(), "--out", self.folder)
        self.assertIn("S1 report readme-from-share.txt", out)
        self.assertIn("looks like a hunt outcome", out)
        self.assertIn("--kind readme-from-share.txt=hunt-outcome", out)
        self.expect(0, "record", "draft", self.folder, "--id", "INC-1", "--author", "a")
        self.assertNotIn("confirmed", (self.folder / "record.toml").read_text())
        (self.folder / "record.toml").write_text(
            'schema = "clear-record/1"\nid = "INC-1"\nauthor = "a"\n'
            '[[device]]\nid = "d1"\nhostname = "DC-01"\nat = ["S1:L8"]\n'
            '[[finding]]\nid = "f1"\nkind = "compromised"\nabout = ["d1"]\nstanding = "confirmed"\n'
            'basis = "cited"\ntechnique = "T1003.001"\nat = ["S1:L2", "S1:L8", "S1:L4"]\n'
            '[[technique]]\nid = "T1003.001"\nstanding = "suspected"\nplatform = "Windows"\nat = ["S1:L2"]\n')
        self.assertIn("confirmed: only a hunt outcome", self.check(1, person=False))

    def test_a_declared_one_is_taken_as_one(self):
        out = self.expect(0, "intake", self.share(), "--out", self.folder,
                          "--kind", "readme-from-share.txt=hunt-outcome")
        self.assertIn("S1 hunt-outcome readme-from-share.txt", out)
        self.assertNotIn("looks like", out)

    def test_the_example_declares_its_own(self):
        self.assertNotIn("looks like", self.intake())


class WhatOnlyAPersonSays(Base):
    """A model's proposal, and what a person adds to it and vouches for by confirming."""

    def proposed(self, name):
        def change(text):
            text = text.replace('author = "responder-one"', 'author = "responder-one"\nproposed_by = ["some-model"]')
            # the two findings whose technique no line spells are the person's word
            for line in ('technique = "T1021.001"', 'technique = "T1053.005"', 'findings = ["f5"]',
                         'findings = ["f6"]'):
                self.assertIn(line, text)
                text = text.replace(line, f'{line}\nby = "{name}"')
            done = 'time_precision = "local time, zone not stated"'
            return text.replace(done, f'{done}\nby = "{name}"')

        self.written(change)

    def test_the_confirmer_vouches_for_what_is_asserted_by_their_name(self):
        self.proposed("A Person")
        self.check(1, person=False)
        self.confirm(0, "A Person", person=False)
        self.assertIn("confirmed by a person", self.check(person=False))

    def test_not_for_what_another_name_asserts(self):
        self.proposed("another")
        self.assertIn("asserts", self.confirm(1, "A Person", person=False))
        self.assertFalse((self.folder / "confirmations.toml").exists())

    def test_a_named_model_stays_refused_until_its_confirmer_asserted_it(self):
        self.proposed("A Person")
        self.confirm(0, "A Person", person=False)
        self.check(0, "--model-author", "some-model", person=False)


class Refusals(Base):
    def test_an_invented_host_fails_the_check_and_the_confirmation(self):
        self.written(lambda t: t + '\n[[device]]\nid = "d9"\nhostname = "DC-01"\nat = ["S1:L4"]\n')
        out = self.check(1)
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

    def test_the_models_rules_unless_a_person_says_or_has_confirmed(self):
        self.written()
        # its author field names a person, and that buys nothing
        out = self.check(1, person=False)
        self.assertIn("T1053.005", out)
        self.assertIn("held to the rules for a model", out)
        self.confirm(1, person=False)
        self.assertIn("declared a person's", self.check())
        self.confirm()
        self.assertIn("confirmed by a person", self.check(person=False))
        # one byte later the confirmation is of another record
        path = self.folder / "record.toml"
        path.write_text(path.read_text().replace('function = "server"', 'function = "directory"'))
        self.check(1, person=False)

    def test_a_models_proposal_is_not_declared_away(self):
        self.written(lambda t: t.replace('author = "responder-one"',
                                         'author = "responder-one"\nproposed_by = ["some-model"]'))
        self.assertIn("T1053.005", self.check(1))
        self.confirm(1)
        self.confirm(1, "some-model")

    def test_a_model_does_not_confirm_itself(self):
        self.written()
        self.assertIn("T1053.005", self.check(1, "--model-author", "responder-one", person=False))
        self.confirm(1, "responder-one", "--model-author", "responder-one", person=False)
        self.confirm(1, "some-model", "--model-author", "some-model")
        self.expect(2, "record", "check", self.folder, "--person-authored", "--model-author", "responder-one")
        self.confirm(0, "responder-one")
        self.check(1, "--model-author", "responder-one", person=False)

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
        self.assertNotIn("\x1b", self.check())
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
