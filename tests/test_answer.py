"""The research folder and the answer's form (design 7.4): data from outside, bounded and checked."""

import copy
import os
import tempfile
import tomllib
import unittest
from pathlib import Path

import researching
from attackclear import answer
from attackclear.model import ProcedureRejected


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.asked = researching.asked()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.answer = researching.answered(self.asked)

    def folder(self, **more):
        return researching.folder(self.tmp, self.asked, **more)

    def problems(self, change=None):
        found = copy.deepcopy(self.answer)
        if change:
            change(found)
        return answer.format_problems(found, self.asked)

    def says(self, lines, *words):
        self.assertTrue([line for line in lines if all(w in line for w in words)], (words, lines[:6]))


class Form(Base):
    def test_the_fixture(self):
        made = answer.Research(self.folder())
        self.assertEqual(answer.format_problems(made.answer, self.asked), [])
        self.assertEqual(answer.provenance_problems(made), [])
        self.assertEqual(sorted(made.provenance), ["S1", "S2", "S3"])

    def test_unknown_keys_and_vocabularies(self):
        self.says(self.problems(lambda a: a.update(level="vendor")), "level")
        self.says(self.problems(lambda a: a["step"][0].update(approved="yes")), "approved")
        for table, key in ((None, "result"), ("step", "effect"), ("step", "reversible"), ("step", "shell")):
            self.says(self.problems(lambda a: (a if table is None else a[table][0]).update({key: "fine"})), key)

    def test_the_steps_are_numbered(self):
        self.says(self.problems(lambda a: a["step"][0].pop("n")), "n")
        self.says(self.problems(lambda a: a["step"][1].update(n=1)), "n")
        self.says(self.problems(lambda a: a["step"][1].update(n=3)), "n")

    def test_another_question(self):
        self.says(self.problems(lambda a: a.update(request_sha256="0" * 64)), "request_sha256")
        self.says(self.problems(lambda a: a.update(request="rq-000000000000")), "request")

    def test_wrong_shapes_are_problems_and_never_errors(self):
        for change in (lambda a: a.update(step="x"), lambda a: a.update(step=[1]), lambda a: a.update(applies=[]),
                       lambda a: a["step"][0].update(do=["x"]), lambda a: a["step"][0].update(at="S1:L1"),
                       lambda a: a["step"][0].update(do=""), lambda a: a["position"][0].update(conflict="none"),
                       lambda a: a["conflict"][0].update(followed="neither"),
                       lambda a: a["gap"][0].update(item="weather")):
            self.assertTrue(self.problems(change))

    def test_caps_and_hidden_characters(self):
        self.says(self.problems(lambda a: a["step"][0].update(do="x " * 301)), "600")
        self.says(self.problems(lambda a: a["step"][0].update(command="x" * 401)), "400")
        self.says(self.problems(lambda a: a.update(step=[dict(a["step"][0], n=n) for n in range(1, 62)])), "60")
        for hidden in ("​", "‮", "\x1b", "\n"):
            self.says(self.problems(lambda a: a["step"][0].update(do=f"Delete{hidden} it.")), "step 1")
        # a letter that only looks like one of ours would slip past the screen
        self.says(self.problems(lambda a: a["step"][0].update(do="Stоp the service.")), "step 1")

    def test_a_command_has_its_shell(self):
        self.says(self.problems(lambda a: a["step"][0].pop("shell")), "shell")


class Provenance(Base):
    def changed(self, **row):
        rows = researching.provenance()
        for key, value in row.items():
            if value is None:
                rows[0].pop(key)
            else:
                rows[0][key] = value
        return answer.provenance_problems(answer.Research(self.folder(rows=rows)))

    def test_a_url_that_nobody_could_go_back_to(self):
        for url in ("http://docs.example.com/x", "https://192.0.2.7/x", "https://3221225991/x",
                    "https://docs.example.com@evil.example.net/x", "https://docs.example.com:8443/x",
                    "https://evil.example.net\\@docs.example.com/x", "https://dоcs.example.com/x",
                    "https://xn--dcs-5cd.example.com/x", "https://localhost/x", "https://docs.example.com./x"):
            self.tmp = self.tmp / "n"
            self.says(self.changed(url=url), "S1", "url")

    def test_when_and_by_whom(self):
        for n, (key, value) in enumerate((("retrieved", None), ("retrieved", "2026-03-04T08:00:00"),
                                          ("retrieved", "2026-02-30T08:00:00Z"), ("retrieved_by", None),
                                          ("level", "vendor"))):
            self.tmp = self.tmp / f"n{n}"
            self.says(self.changed(**{key: value}), "S1", key)

    def test_a_local_source_has_a_name(self):
        self.says(self.changed(url=None, origin="local"), "S1", "by")

    def test_a_source_without_provenance_and_provenance_without_source(self):
        rows = researching.provenance()[1:]
        rows.append(dict(rows[0], id="S9"))
        found = answer.provenance_problems(answer.Research(self.folder(rows=rows)))
        self.says(found, "S1")
        self.says(found, "S9")


class TheFolder(Base):
    def test_a_capture_changed_by_one_byte_is_refused(self):
        out = self.folder()
        with open(out / "sources" / "S1.txt", "ab") as handle:
            handle.write(b".")
        with self.assertRaises(ProcedureRejected):
            answer.Research(out)

    def test_links_are_not_read(self):
        out = self.folder()
        (self.tmp / "outside").write_text('schema = "clear-answer/1"\n')
        os.remove(out / "answer.toml")
        os.symlink(self.tmp / "outside", out / "answer.toml")
        with self.assertRaises(ProcedureRejected):
            answer.Research(out)

    def test_what_is_not_text_or_too_large_is_not_taken(self):
        for name, data in (("nul", b"a\0b"), ("bytes", b"\xff\xfe\x00"), ("big", b"x" * (answer.MAX_CAPTURE + 1)),
                           ("empty", b"")):
            (self.tmp / name).write_bytes(data)
            with self.subTest(name), self.assertRaises(ValueError):
                answer.capture(self.tmp / "r", self.tmp / name, "https://docs.example.com/x",
                               "2026-03-04T08:00:00Z", "a")
        self.assertFalse((self.tmp / "r" / "manifest.json").exists())

    def test_a_second_capture_of_the_same_bytes_and_one_too_many(self):
        out = self.folder()
        with self.assertRaises(ValueError):
            answer.capture(out, researching.FOLDER / "vendor.txt", "https://docs.example.com/x",
                           "2026-03-04T08:00:00Z", "a")
        for n in range(answer.MAX_CAPTURES - 3):
            (self.tmp / f"c{n}").write_text(f"page {n}\n")
            answer.capture(out, self.tmp / f"c{n}", "https://docs.example.com/x", "2026-03-04T08:00:00Z", "a")
        (self.tmp / "last").write_text("one more\n")
        with self.assertRaises(ValueError):
            answer.capture(out, self.tmp / "last", "https://docs.example.com/x", "2026-03-04T08:00:00Z", "a")

    def test_an_answer_that_is_not_toml(self):
        out = self.folder()
        for text in ("a = [" * 5000, "= 1", "a" * 300_000):
            (out / "answer.toml").write_text(text, encoding="utf-8")
            with self.assertRaises(ProcedureRejected):
                answer.Research(out)

    def test_the_hash(self):
        out = self.folder()
        first = answer.sha256(answer.Research(out))
        self.assertRegex(first, r"\A[0-9a-f]{64}\Z")
        self.answer["step"][1]["do"] = "Delete the task now."
        researching.write(out, self.answer)
        second = answer.sha256(answer.Research(out))
        self.assertNotEqual(first, second)
        (self.tmp / "more").write_text("more\n")
        answer.capture(out, self.tmp / "more", "https://docs.example.com/x", "2026-03-04T08:00:00Z", "a")
        self.assertNotEqual(second, answer.sha256(answer.Research(out)))

    def test_the_template_loads(self):
        text = answer.template(self.asked)
        found = tomllib.loads(text)
        self.assertEqual((found.get("schema"), found.get("request")), (answer.SCHEMA, self.asked["id"]))
        for item in ("applies", "prerequisite", "step", "verification", "rollback", "breaks", "blind", "conflict"):
            self.assertRegex(text, rf"(?m)^# .*\[+{item}\]+")


if __name__ == "__main__":
    unittest.main()
