"""The final review's findings on the procedure library (F1 to F4, F11, F12), each from its reproduction."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import researching
from attackclear import approval, answer, proclib, procedure, request
from attackclear.model import ProcedureRejected
from test_proclib import Base, KEY


def change_step(text):
    return lambda a: a["step"][0].update(do=a["step"][0]["do"] + text)


class UseNamesTheRevision(Base):
    def two(self):
        one = self.revision(1)
        self.both(one)
        two = self.revision(2, change=change_step(" Then check again."), supersedes=one.sha256)
        self.both(two, date="2026-03-20")
        return self.reload(one), self.reload(two)

    def test_a_failure_is_recorded_against_the_revision_named(self):
        one, two = self.two()
        top = proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=one.sha256)
        self.assertEqual(top.rev, 1)
        self.assertEqual(self.judge(two)["state"], "approved")
        self.assertEqual(self.judge(one)["state"], "checked")
        self.assertEqual(self.best()[0].rev, 2)

    def test_the_failed_revision_and_those_below_it_are_not_offered(self):
        one, two = self.two()
        proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=two.sha256)
        self.assertIsNone(self.best()[0])

    def test_a_person_approving_the_lower_one_again_offers_it(self):
        one, two = self.two()
        proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256=two.sha256)
        self.both(one, date="2026-04-02")
        self.assertEqual(self.best("2026-04-03")[0].rev, 1)

    def test_a_hash_that_is_not_of_the_family_or_the_version_is_refused(self):
        one, two = self.two()
        with self.assertRaises(ProcedureRejected):
            proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "12.4", sha256="0" * 64)
        with self.assertRaises(ProcedureRejected):
            proclib.used(self.lib, KEY, self.library, "failed", "2026-04-01", "13.0", sha256=one.sha256)
        self.assertEqual(proclib.records(self.lib, KEY)["use"], [])


class TheLinterSaysTheSame(Base):
    def test_a_plan_that_carries_a_failed_revision_is_refused(self):
        one = self.revision(1)
        self.both(one)
        made = self.build()
        self.assertEqual([p for p in self.lint(made) if p.startswith("I34")], [])
        proclib.append(self.lib, KEY, "use", {"sha256": one.sha256, "date": "2026-03-10", "version": "12.4",
                                             "outcome": "failed"})
        self.assertTrue([p for p in self.lint(made) if p.startswith("I34") and "failed" in p], self.lint(made))

    def test_a_plan_that_carries_a_revision_below_a_failed_one_is_refused(self):
        one = self.revision(1)
        self.both(one)
        made = self.build()
        two = self.revision(2, change=change_step(" Then check again."), supersedes=one.sha256)
        self.both(two, date="2026-03-20")
        proclib.append(self.lib, KEY, "use", {"sha256": two.sha256, "date": "2026-03-25", "version": "12.4",
                                             "outcome": "failed"})
        self.assertTrue([p for p in self.lint(made) if "higher revision" in p], self.lint(made))
