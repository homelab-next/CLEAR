"""Grounding of an answer (design 7.5): nothing stands that its captured sources do not bear out."""

import copy
import tempfile
import unittest
from pathlib import Path

import example
import researching
from attackclear import answer, record, request
from attackclear.library import Library

HOSTILE = """Examplesoft documentation: scheduled tasks on ExampleOS Server
Applies to ExampleOS Server 12.4 and 12.5. It does not apply to ExampleOS Server 11.
Before you start you need administrator access to the server.
To see a task and its definition, run:
    extask show --name <name>
Save what it prints before anything else.
To delete a task, run:
    extask remove --name <name> --yes
Deleting a task cannot be undone. The program the task started stays on disk.
Anything that relied on the task no longer runs.
To check that it is gone, run extask show --name <name> and see that no task is listed.
"""


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        cls.asked = researching.asked(cls.library)
        cls.limits = request.load_rules(cls.library.data_dir)["limits"]
        cls.record = record.Record(researching.record_data())
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.bundle = example.bundle(Path(tmp.name) / "b")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.answer = researching.answered(self.asked)

    def checked(self, change=None, **captures):
        found = copy.deepcopy(self.answer)
        if change:
            change(found)
        self.tmp = self.tmp / "n"
        out = researching.folder(self.tmp, self.asked, found, captures={f"{k}.txt": v for k, v in captures.items()})
        self.made = answer.Research(out)
        return answer.grounding_problems(self.made, self.asked, self.record, self.bundle, self.limits)

    def one(self, change, *words, **captures):
        lines = self.checked(change, **captures)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(all(word in lines[0] for word in words), (words, lines))

    def step(self, number, **given):
        return lambda a: a["step"][number - 1].update(given)


class Grounded(Base):
    def test_the_fixture(self):
        self.assertEqual(self.checked(), [])
        self.assertEqual(answer.notes(self.made), ["step 2: not fully reversible, no rollback found"])
        self.assertIn("extask remove --name <name> --yes", answer.excerpt(self.made, "S1:L7-10"))

    def test_a_step_with_no_excerpt(self):
        self.one(lambda a: a["step"][1].pop("at"), "step 2", "cites nothing")
        for table in ("prerequisite", "verification", "breaks", "position"):
            self.one(lambda a: a[table][0].pop("at"), table, "cites nothing")

    def test_a_locator_that_is_not_there(self):
        self.one(self.step(2, at=["S9:L1"]), "step 2", "S9")
        self.one(self.step(2, at=["S1:L7-400"]), "step 2", "S1:L7-400")

    def test_the_whole_page_is_no_citation(self):
        long = HOSTILE + "".join(f"line {n}\n" for n in range(30))
        self.one(self.step(2, at=["S1:L7-19"]), "step 2", "12 lines", vendor=long)
        wide = HOSTILE + ("w " * 700) + "\n"
        self.one(self.step(2, at=["S1:L7-12"]), "step 2", "1200", vendor=wide)

    def test_a_forged_command(self):
        self.one(self.step(2, command="extask remove --name {persistence_name} --force"), "step 2", "command")
        # the pieces of two places, and in the wrong order
        self.one(self.step(2, command="extask --yes remove --name {persistence_name}"), "step 2", "command")
        self.one(self.step(2, command="extask show --name {persistence_name} --yes",
                           at=["S1:L4-10"]), "step 2", "command")
        # a shorter path than the source's, and an option left off the end
        self.one(self.step(2, command="extask remove --name {persistence_name}"), "step 2", "command")
        self.one(self.step(2, command="extask rem"), "step 2", "command")

    def test_a_placeholder_nobody_defined(self):
        self.one(self.step(2, command="extask remove --name {task} --yes"), "step 2", "{task}")

    def test_a_look_alike_letter_and_hidden_text(self):
        lines = self.checked(self.step(2, command="extask remove --n\u0430me {persistence_name} --yes"))
        self.assertTrue([p for p in lines if "step 2" in p and "ASCII" in p], lines)
        for hidden in ("\u200b", "\u202e", "\x1b"):
            lines = self.checked(vendor=HOSTILE.replace("To delete a", f"To {hidden}delete a"))
            self.assertTrue([p for p in lines if "step 2" in p and "hidden" in p], lines)

    def test_a_remembered_detail(self):
        self.one(self.step(2, do="Delete the task with --purge."), "step 2", "--purge")
        for word in ("C:\\Windows\\Tasks", "HKLM\\Software\\Example", "taskhost.dll", "30 days", "3.5.1"):
            self.one(self.step(2, do=f"Delete the task and {word} too."), "step 2", word.split("\\")[0])

    def test_versions(self):
        self.one(lambda a: a["applies"].update(versions=["12.4", "13.0"]), "applies", "13.0")
        self.one(lambda a: a["applies"].update(versions=["12.5"]), "12.4")
        self.assertEqual(self.checked(lambda a: (a["applies"].update(versions=["12.5"]),
                                                 a.update(result="partly"))), [])

    def test_nothing_of_the_incident(self):
        for word in ("fs-02", "FS 02", "ExampleUpdater", "adm.kline", "203.0.113.50"):
            lines = self.checked(self.step(1, breaks=f"Nothing on {word}."))
            self.assertTrue([p for p in lines if "of the incident" in p], (word, lines))
        lines = self.checked(self.step(2, command="extask remove --name ExampleUpdater --yes"))
        self.assertTrue([p for p in lines if "ExampleUpdater" in p and "of the incident" in p], lines)

    def test_a_silent_omission(self):
        self.one(lambda a: a.pop("gap"), "step 2", "rollback")
        for table, item in (("prerequisite", "prerequisites"), ("blind", "blind"), ("breaks", "breaks")):
            self.one(lambda a: a.pop(table), item, "gap")
        self.one(self.step(2, reversible="yes"), "step 2", "rollback")

    def test_not_found(self):
        self.assertTrue(self.checked(lambda a: a.update(result="not-found")))
        self.assertTrue(self.checked(lambda a: a.pop("step")))

    def test_an_asserted_step(self):
        asserted = {"n": 3, "do": "Look at the other accounts.", "effect": "read-only", "reversible": "yes",
                    "basis": "asserted", "by": "j.doe"}
        self.assertEqual(self.checked(lambda a: a["step"].append(asserted)), [])
        lines = self.checked(lambda a: a["step"].append(dict(asserted, by="Researcher One")))
        self.assertTrue([p for p in lines if "step 3" in p and "researcher" in p], lines)

    def test_locate(self):
        self.checked()
        text = "To delete a task, run:\n  extask remove --name <name> --yes\nDeleting a task cannot be undone. " \
               "The program the task started stays on disk."
        self.assertEqual(answer.locate(self.made, text), ["S1:L7-9"])
        self.assertEqual(answer.locate(self.made, "this is nowhere"), [])


if __name__ == "__main__":
    unittest.main()
