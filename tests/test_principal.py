"""Who a person is comes from the host: a principal is person:NAME, model:NAME or persona:NAME. The library applies its
own rules to the principal it is given and writes nothing in the function that decides."""
import copy
import os
import stat
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import approval, principal, record
from attackclear.model import RecordRejected
from test_approval import FIRST, SECOND, Base as ApprovalBase
from test_cli_input import Base as FolderBase

SHA = "0" * 64


class Parsing(unittest.TestCase):
    def test_a_principal(self):
        self.assertEqual(principal.parse("person:a.rivera"), ("person", "a.rivera"))
        self.assertEqual(principal.parse("model:responder-one"), ("model", "responder-one"))
        self.assertEqual(principal.parse("persona:night-shift"), ("persona", "night-shift"))

    def test_a_bare_name_is_a_kind_not_stated_and_is_left_as_written(self):
        self.assertEqual(principal.parse("a.rivera"), (None, "a.rivera"))
        self.assertEqual(principal.parse("robot:x"), ("invalid", "x"))      # not a kind of ours: no name

    def test_the_name_is_one_person_s_whatever_the_kind_is_written(self):
        self.assertEqual(principal.same("person:J Doe", "j.doe"), True)
        self.assertEqual(principal.same("person:j.doe", "persona:j.doe"), True)
        self.assertEqual(principal.same("person:j.doe", "person:a.chief"), False)


class Confirmation(unittest.TestCase):
    def setUp(self):
        self.data = example.record()

    def row(self, by="person:a.rivera", date="2026-03-04", **more):
        return record.confirmation(self.data, by, date, **more)

    def test_it_returns_the_row_and_writes_nothing(self):
        row = self.row()
        self.assertEqual(row, {"record_sha256": record.sha256(self.data), "by": "person:a.rivera", "date": "2026-03-04"})
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IXUSR)       # no write permission
            try:
                self.assertEqual(self.row(), row)
            finally:
                os.chmod(tmp, stat.S_IRWXU)

    def test_a_bare_name_is_left_as_written(self):
        self.assertEqual(self.row(by="  a-person ")["by"], "a-person")

    def test_a_model_does_not_confirm_a_record(self):
        for by in ("model:responder-one", "responder-one"):
            with self.subTest(by=by):
                with self.assertRaises(RecordRejected) as found:
                    self.row(by=by, model_author="responder-one")
                self.assertEqual(str(found.exception), "a model does not confirm a record: a person does")
        with self.assertRaises(RecordRejected):
            self.row(by="model:someone-else")

    def test_never_a_proposer_whatever_the_kind_is_written(self):
        with self.assertRaises(RecordRejected):
            self.row(by="person:responder-two", proposers=["responder-two"])

    def test_a_name_and_a_date_are_needed(self):
        for by in ("", "  ", "person:", "x" * 101, "bad\x07name"):
            with self.subTest(by=by), self.assertRaisesRegex(ValueError, "--by is a person's name"):
                self.row(by=by)
        with self.assertRaisesRegex(ValueError, "--date is a real calendar date"):
            self.row(date="2026-13-40")


class Command(FolderBase):
    def test_a_person_principal_confirms_and_is_written_as_given(self):
        self.written()
        self.confirm(0, "person:A Person")
        self.assertEqual(record.confirmed(self.folder)["by"], "person:A Person")

    def test_a_model_principal_does_not(self):
        self.written()
        self.assertIn("a model does not confirm", self.confirm(1, "model:responder-one"))
        self.assertFalse((self.folder / "confirmations.toml").exists())


class Approving(ApprovalBase):
    def test_a_principal_is_the_person_it_names(self):
        self.made()
        self.approve(dict(FIRST, by="person:j.doe"))
        self.approve(dict(SECOND, by="person:a.chief"))
        self.assertEqual(self.standing(), "approved")
        # person:j.doe and J Doe are one person
        self.approve(dict(SECOND, by="J Doe"))
        self.assertEqual(len(approval.counted(self.research, approval.read(self.root), self.action,
                                              self.checked)["by"]), 2)

    def test_a_model_principal_approves_nothing(self):
        self.made()
        self.refused(dict(FIRST, by="model:j.doe"), "model")

    def test_the_researcher_is_not_made_another_person_by_a_prefix(self):
        self.made()
        self.refused(dict(FIRST, by="person:researcher-one"), "research")


if __name__ == "__main__":
    unittest.main()
