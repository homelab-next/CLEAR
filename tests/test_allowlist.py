"""The read-only allow-list takes only plain workspace-relative file placeholders and drive-letter paths (review
clear-research-3: N11, N14), and the excerpt screen is bounded (N10)."""

import time
import unittest

from attackclear import answer, danger
from attackclear.library import DATA

TABLE = danger.load_table(DATA)
HOSTILE = (r"type \\.\UNC\h\s\f", r"type \\.\pipe\x", r"type \\.\GLOBALROOT\Device\x", r"type \\.\PhysicalDrive0",
           r"type \\.\unc\evil.example\s\x", r"type \\?\c:\x", r"type con", r"type CON.txt", "type nul", "type com1",
           "type lpt2", "cat", "ls", "dir", "type", "get-content -path env:", "get-itemproperty -path hklm:\\x",
           "get-content -path variable:x", "get-childitem -path cert:", r"type c:\x.txt:stream",
           r"type c:\\windows\x", r"type c:\a\\b", r"type \x", r"type .\x", "cat .x", r"dir \\")


class Closed(unittest.TestCase):
    def test_each_hostile_form_is_unrecognised_or_classed(self):
        for command in HOSTILE:
            step = {"command": command}
            self.assertTrue(not danger.recognised(command, TABLE) or danger.classes(step, TABLE), command)

    def test_the_device_namespace_is_fetch_and_run(self):
        self.assertIn("fetch-and-run", danger.classes({"command": r"type \\.\UNC\h\s\f"}, TABLE))
        self.assertIn("fetch-and-run", danger.classes({"command": r"type \\?\UNC\h\s\f"}, TABLE))

    def test_what_stays_recognised(self):
        for command in ("cat {file_path}", r"type c:\x.txt", "ls {path} {path}", "dir c:\\users\\x",
                        "get-content -path {file_path}", r"get-childitem -path c:\x", "cat docs/readme.txt"):
            self.assertTrue(danger.recognised(command, TABLE), command)
            self.assertEqual(danger.classes({"command": command}, TABLE), [], command)


class Bounded(unittest.TestCase):
    def test_a_long_excerpt_is_screened_in_linear_time(self):
        def best(words):
            taken = []
            for _ in range(3):
                start = time.process_time()
                danger._in_excerpt("a " * words, TABLE)
                taken.append(time.process_time() - start)
            return min(taken)
        # eight times the text: about eight times the work, where a square would be sixty-four; no limit in
        # seconds, which a busy machine misses
        self.assertLess(best(16000), 20 * best(2000))

    def test_the_work_is_charged_and_an_overspent_budget_is_a_problem(self):
        budget = [1000]
        danger._in_excerpt("a " * 400, TABLE, None, budget)
        self.assertLess(budget[0], 1000)
        budget = [10]
        danger._in_excerpt("a " * 400, TABLE, None, budget)
        self.assertLess(budget[0], 0)

    def test_the_budget_is_that_of_the_answer(self):
        self.assertEqual(danger.WORK, answer.WORK)


if __name__ == "__main__":
    unittest.main()
