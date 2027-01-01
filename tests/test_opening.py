"""The fixed opening that stands before the steps of a response (attackclear/opening.py).

Shown once, before step 1, for two techniques and in both outputs, and not in the other sections. It is never a step
of a plan, so a step's number and its wave stay as they were (the plan's hash changes with the new field). `implies`
is read before it, so it shows what the opening holds first (HOLDS) and says it in JSON as `condition`.
"""
import contextlib
import io
import json
import tempfile
import unittest

import example
import planning
from attackclear import answers, cli, mcp, opening, plan, record, render, status
from attackclear.cli import main
from attackclear.library import DATA, Library

TWO = ("T1053.005", "T1003.001")
# a technique whose response writes [[implies]], for the section the opening's line stands in front of
IMPLIED_ONE = "T1003.001"
INCIDENT = str(DATA / "scenarios" / "phished-workstation")


def command(*argv, data=None):
    """(the exit code, what was printed, what was said on standard error) of one command."""
    out, err = io.StringIO(), io.StringIO()
    argv = [*argv, *(["--data", str(data)] if data is not None else [])]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TheOpening(unittest.TestCase):
    def test_it_is_short_and_carries_the_library_s_own_status(self):
        self.assertLess(opening.WORDS, 90, " ".join(opening.QUESTIONS))
        self.assertEqual(opening.STATUS, "drafted")
        self.assertEqual(opening.FIELD["status"], status.STATUSES[1])
        self.assertEqual(opening.TRUSTED, f"status: {opening.STATUS} (written here; no person has reviewed it)")
        self.assertEqual(len(opening.QUESTIONS), 4)
        # the same four questions, wherever they are shown
        self.assertEqual(opening.OPENING, [f"- {q}" for q in opening.QUESTIONS])
        self.assertEqual(opening.FIELD["questions"], list(opening.QUESTIONS))


class Json(unittest.TestCase):
    def answer(self, *argv):
        code, out, err = command(*argv, "--json")
        self.assertEqual((code, err), (0, ""), out + err)
        return json.loads(out)

    def test_shown_once_before_step_one_of_uses(self):
        for number in TWO:
            with self.subTest(technique=number):
                found = self.answer("get", number, "--section", "uses", "--platform", "windows")
                self.assertEqual(found["data"]["opening"], opening.FIELD)
                lines = found["data"]["text"].splitlines()
                after = [n for n, line in enumerate(lines) if line == opening.OPENING[-1]]
                self.assertEqual(len(after), 1, number)
                # the same opening for both: the last of the four, and then step 1
                self.assertEqual(lines[after[0] - len(opening.OPENING) + 1:after[0] + 1], opening.OPENING)
                self.assertEqual(lines[after[0] + 1], "1. [Windows] isolate-host on device: Isolate the device from "
                                 "the network", lines[after[0] + 1:])
                self.assertEqual(lines[after[0] + 2], "   why: The task would run again."
                                 if number == "T1053.005" else
                                 "   why: Whoever read the memory held the rights to do anything on the machine.",
                                 lines[after[0] + 2:])
                self.assertEqual(lines[after[0] + 3], "   basis: writer", lines[after[0] + 3:])

    def test_the_whole_response_carries_it_too_and_no_other_section_does(self):
        self.assertEqual(self.answer("get", TWO[0])["data"]["opening"], opening.FIELD)
        for section in ("residue", "implies", "locate", "harden", "assess", "blind", "sources", "summary"):
            with self.subTest(section=section):
                other = self.answer("get", TWO[0], "--section", section)
                self.assertNotIn("opening", other["data"], section)
                self.assertNotIn("Is it ours?", other["data"]["text"], section)

    def test_nothing_else_of_the_answer_moves(self):
        library = Library()
        found = self.answer("get", "T1003.001", "--section", "uses", "--platform", "windows")
        self.assertEqual(set(found["data"]), {"id", "title", "section", "platform", "text", "missing", "opening"})
        self.assertEqual(found["trust"]["line"], "status: drafted (windows)")
        self.assertIs(found["private"], False)
        self.assertEqual(found["data"]["missing"], [])
        technique, platform, missing, body = cli.read(library, "T1003.001", "uses", "windows")
        without = answers.get_answer(technique, "uses", platform, body, missing, cli.status_line(technique, platform),
                                     False, opening=None)
        trimmed = {**found, "data": {k: v for k, v in found["data"].items() if k != "opening"}}
        self.assertEqual(trimmed, without)
        # a technique with nothing written for it carries the opening field, and nothing else moves
        unwritten = self.answer("get", "T1001", "--section", "uses")
        self.assertEqual(unwritten["data"]["opening"], opening.FIELD)
        technique, platform, missing, body = cli.read(library, "T1001", "uses")
        without_unwritten = answers.get_answer(technique, "uses", platform, body, missing,
                                               cli.status_line(technique, platform), False, opening=None)
        trimmed_unwritten = {**unwritten, "data": {k: v for k, v in unwritten["data"].items() if k != "opening"}}
        self.assertEqual(trimmed_unwritten, without_unwritten)
        self.assertIn("not written: no response module for T1001", unwritten["data"]["text"])
        self.assertNotIn("Is it ours?", unwritten["data"]["text"])

    def test_a_plan_has_it_as_a_field_of_its_own(self):
        code, out, err = command("plan", INCIDENT, "--person-authored", "--json", data=DATA)
        self.assertEqual((code, err), (0, ""), out + err)
        made = json.loads(out)
        self.assertEqual(made["opening"], opening.FIELD)
        self.assertEqual(made["sha256"], plan.plan_sha256(made))
        # the opening is not a step: the steps carry no word of it, and each is still numbered by its action
        for step in made["steps"]:
            self.assertNotIn("Is it ours?", json.dumps(step))
        self.assertTrue(made["steps"])


class Markdown(unittest.TestCase):
    """The plan as Markdown, which is one of the two outputs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plan = plan.build(record.Record(example.record()), planning.library(self.tmp.name))
        self.text = render.markdown(self.plan)

    def test_it_stands_before_the_first_step(self):
        for question in opening.QUESTIONS:
            self.assertEqual(self.text.count(question), 1, question)
        self.assertIn(opening.TRUSTED, self.text)
        self.assertLess(self.text.index(opening.OPENING[-1]),
                        self.text.index(next(s["id"] for s in self.plan["steps"])),
                        "the opening stands before step 1")

    def test_it_is_not_a_step(self):
        # no wave table, no approver's view and no hand-over holds it, and every step keeps its own place
        self.assertNotIn("Is it ours?", "\n".join(line for line in self.text.splitlines()
                                                  if line.startswith("| ")))
        sid = next(s["id"] for s in self.plan["steps"] if s["action"] == "rebuild-host")
        self.assertNotIn("Is it ours?", render.approval(self.plan, sid))
        self.assertNotIn("Is it ours?", self.text.split("## Handover")[1])


class TheHoldsLine(unittest.TestCase):
    """`implies` is read before the opening is asked, so it says what the opening holds first."""

    def answer(self, *argv):
        code, out, err = command(*argv, "--json")
        self.assertEqual((code, err), (0, ""), out + err)
        return json.loads(out)

    def test_the_line_is_the_constant_and_says_the_questions_are_unanswered(self):
        self.assertEqual(opening.HOLDS, "These hold only when the opening questions (section uses) are answered "
                                       "and the thing is not ours.")
        self.assertEqual(len(opening.HOLDS.splitlines()), 1)

    def test_implies_shows_the_line_first(self):
        # both of this file's two techniques: T1003.001 writes `implies` and gets the line, T1053.005 writes none
        # and stays as it was
        for number in TWO:
            written = Library().technique(number).response
            if written is not None and not written.implies:
                # nothing written: the section is not touched
                self.assertEqual(self.answer("get", number, "--section", "implies")["data"]["text"],
                                 Library().technique(number).section("implies"))
                continue
            with self.subTest(technique=number):
                found = self.answer("get", number, "--section", "implies")
                lines = found["data"]["text"].splitlines()
                self.assertTrue(lines, number)
                self.assertEqual(lines[0], opening.HOLDS)
                self.assertGreater(len(lines), 1, number)
                self.assertNotIn("Is it ours?", found["data"]["text"])
                # the whole response carries it under the implies heading too
                whole = self.answer("get", number)["data"]["text"]
                self.assertIn(f"## implies\n{opening.HOLDS}\n", whole)

    def test_an_empty_implies_stays_as_it_is(self):
        library = Library()
        bare = next(n for n in library.list()
                    if library.technique(n).response is not None and not library.technique(n).response.implies)
        found = self.answer("get", bare, "--section", "implies")
        self.assertNotIn(opening.HOLDS, found["data"]["text"])
        # the section says nothing, and nothing is added in front of what it says
        self.assertEqual(found["data"]["text"], library.technique(bare).section("implies"))
        self.assertIn("not written", found["data"]["text"])
        # and the MCP tool, which shows the line wherever the section has content
        text, said = mcp.Tools(DATA).clear_get({"id": bare, "section": "implies"})
        self.assertNotIn(opening.HOLDS, text)
        self.assertNotIn("condition", said["data"])

    def test_json_has_condition_only_for_implies(self):
        number = IMPLIED_ONE
        found = self.answer("get", number, "--section", "implies")
        self.assertEqual(found["data"]["condition"], opening.HOLDS)
        self.assertNotIn("opening", found["data"], "the questions are not repeated as the condition")
        for section in ("uses", "residue", "locate", "harden", "assess", "blind", "sources", "summary"):
            with self.subTest(section=section):
                other = self.answer("get", number, "--section", section)
                self.assertNotIn("condition", other["data"], section)
        # the MCP tool answers with the same field, and the same way
        text, said = mcp.Tools(DATA).clear_get({"id": number, "section": "implies"})
        self.assertEqual(said["data"]["condition"], opening.HOLDS)
        self.assertEqual(text.splitlines()[1], opening.HOLDS)
        tool = mcp.Tools(DATA).clear_get({"id": number, "section": "uses"})[1]
        self.assertNotIn("condition", tool["data"])
        self.assertEqual(tool["data"]["opening"], opening.FIELD)

    def test_the_mcp_server_says_the_same_as_the_command(self):
        from test_mcp import one
        for section, has in (("implies", True), ("uses", False), ("residue", False)):
            with self.subTest(section=section):
                result = one("clear_get", {"id": IMPLIED_ONE, "section": section})
                self.assertEqual(result["structuredContent"], self.answer("get", IMPLIED_ONE, "--section", section))
                if has:
                    self.assertEqual(result["content"][0]["text"].splitlines()[1], opening.HOLDS)


if __name__ == "__main__":
    unittest.main()