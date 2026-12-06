import json
import tempfile
import unittest

import example
import planning
from attackclear import plan, record, render

NASTY = "the note | says `rm` <script>alert(1)</script>\n| [x](javascript:y) \\| end"


def outside_code(text):
    """The text with every inline code span cut out."""
    return "".join(line.split("`")[i] for line in text.splitlines() for i in range(0, len(line.split("`")), 2))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        library = planning.library(cls.tmp.name)
        data = example.record()
        data["contradiction"][0]["why"] = NASTY
        data["unknown"] = [{"what": NASTY, "matters_for": "d1"}]
        data["done"][0]["time_precision"] = NASTY
        cls.plan = plan.build(record.Record(data), library)
        cls.text = render.markdown(cls.plan)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def tables(self):
        return [line for line in self.text.splitlines() if line.startswith("| ")]


class Markdown(Base):
    def test_every_step_once_in_a_wave_table(self):
        rows = self.tables()
        for step in self.plan["steps"]:
            shown = render.inert(step["id"])
            self.assertEqual(sum(row.count(shown) for row in rows), 1, step["id"])

    def test_the_sections_in_order(self):
        places = [self.text.index(h) for h in ("# Response plan", "## Before you start", "## Wave 0", "## Wave 1",
                                              "## Steps", "## Decisions", "## Containment that cannot happen at once",
                                              "## Stop conditions", "## Handover")]
        self.assertEqual(places, sorted(places))
        for word in ("attacker may notice", "do not proceed", self.plan["sha256"], self.plan["record_sha256"],
                     "contain-first", "drafted"):
            self.assertIn(word, self.text)

    def test_text_from_a_source_is_inert(self):
        self.assertIn("alert(1)", self.text)
        self.assertNotIn("<script", outside_code(self.text))
        self.assertNotIn("javascript:", outside_code(self.text))
        self.assertNotIn("`rm`", self.text)
        for line in self.text.splitlines():
            self.assertEqual(line.count("`") % 2, 0, line)
        for row in self.tables():
            self.assertEqual(row.replace("\\|", "").count("|"), 8, row)

    def test_inert(self):
        self.assertEqual(render.inert("a|b`c\nd"), "`a\\|b'c d`")
        # a cut says so, and says how much it left out
        self.assertEqual(render.inert("x" * 500), "`" + "x" * 200 + "` [300 more characters not shown]")
        self.assertEqual(render.inert("\x1b[2J‮"), "`\\x1b[2J\\u202e`")


class Untouched(Base):
    def test_what_nothing_acts_on_is_said_before_you_start(self):
        found = {**self.plan, "untouched": [{"target": "file:x | y", "why": "no finding says what it is"}]}
        start = render.markdown(found).split("## Wave 0")[0]
        self.assertIn("Nothing in this plan acts on", start)
        self.assertIn("`file:x \\| y`: no finding says what it is", start)


class WhatAReaderIsShown(Base):
    def changed(self, change):
        found = json.loads(json.dumps(self.plan))
        change(found)
        return found

    def test_ids_are_never_cut(self):
        good, evil = ("c:\\" + "a" * 220 + name for name in ("good.exe", "evil.exe"))

        def long(path):
            def change(found):
                step = found["steps"][0]
                old, step["id"], step["target"] = step["id"], f"remove-file@file:{path}", f"file:{path}"
                for edge in found["edges"]:
                    edge["from"], edge["to"] = (step["id"] if n == old else n for n in (edge["from"], edge["to"]))
            return render.markdown(self.changed(change))

        self.assertNotEqual(long(good), long(evil))
        self.assertIn("evil.exe", long(evil))

    def test_how_it_is_done_here_is_shown_whole(self):
        how = "do " * 660 + "the end of it"

        def change(found):
            found["steps"][0]["how"] = {"how": how, "approver": "a team", "automated": False}

        found = self.changed(change)
        self.assertIn("the end of it", render.markdown(found))
        self.assertIn("the end of it", render.approval(found, found["steps"][0]["id"]))

    def test_what_is_taken_as_done_is_listed_and_marked_in_its_row(self):
        sid = "rebuild-host@device:ws-0142"

        def change(found):
            next(s for s in found["steps"] if s["id"] == sid)["done"] = {"by": "responder-two"}

        text = render.markdown(self.changed(change))
        start = text.split("## Wave 0")[0]
        part = start.split("### Taken as done, on the record's word")[1].split("###")[0]
        self.assertIn(f"`{sid}`: by `responder-two`", part)
        rows = [line for line in text.splitlines() if line.startswith("| ") and f"`{sid}`" in line]
        self.assertIn("| done |", rows[0])
        other = next(line for line in text.splitlines() if line.startswith("| ") and "`isolate-host@device:fs-02`" in line)
        self.assertNotIn("| done |", other)

    def test_each_option_says_what_it_means_for_its_question(self):
        for decision in self.plan["decisions"]:
            for option in decision["options"]:
                self.assertTrue(option.get("means"), (decision["id"], option["answer"]))
        listed = next(d for d in self.plan["decisions"] if d["id"].startswith("decision:c:listed"))
        self.assertIn("neither version changes", listed["options"][0]["means"])
        self.assertIn("plan again", [o["answer"] for o in listed["options"]])


class Approval(Base):
    def test_a_step(self):
        sid = "rebuild-host@device:ws-0142"
        text = render.approval(self.plan, sid)
        for word in ("rebuild-host@device:ws-0142", "destructive", "two-person", "Whoever depends on it.",
                     "T1003.001", "S4:L2", "Because."):
            self.assertIn(word, text)

    def test_the_containment_group(self):
        text = render.approval(self.plan, "group:containment")
        self.assertIn("attacker may notice", text)
        self.assertLess(text.index("identity:"), text.index("network:"))
        self.assertLess(text.index("network:"), text.index("machines:"))
        self.assertIn("isolate-host@device:fs-02", text)

    def test_what_is_no_step_or_group(self):
        with self.assertRaises(ValueError):
            render.approval(self.plan, "nothing")


if __name__ == "__main__":
    unittest.main()
