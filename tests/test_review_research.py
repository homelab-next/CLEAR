"""The fixes of the adversarial review of research: each one begins with the review's own reproduction, shrunk."""

import random
import re
import time
import tomllib
import unittest

import researching
import test_approval
import test_plan_research
import test_scenario_unknown_removal as scenario
from attackclear import answer, approval, render, tomlout


class Bounded(scenario.Base):
    """Finding 2: matching a command in a line costs the line's length, never the ways to divide it."""

    def test_adjacent_placeholders_against_a_long_line_return_at_once(self):
        line = "x " + "a" * 1100 + " y"
        began = time.monotonic()
        self.assertFalse(answer.command_in("x " + "{device}" * 6 + " z", [line]))
        self.assertFalse(answer.command_in("x " + "{device}" * 5 + " z", [line]))
        self.assertLess(time.monotonic() - began, 0.5)

    def test_placeholders_need_a_space_between_and_are_at_most_six(self):
        base = {"n": 1, "do": "Do it.", "effect": "changes", "reversible": "yes", "shell": "posix"}
        asked = {"id": "x", "sha256": "y"}
        for command, bad in (("x {a_b}{c_d} z", True), ("x {a_b}-{c_d} z", True), ("x {a_b} {c_d} z", False),
                             ("x " + " ".join(["{aa}"] * 7), True), ("x " + " ".join(["{aa}"] * 6), False)):
            found = answer._placeholder_problems("step 1", command)
            self.assertEqual(bool(found), bad, command)

    def test_the_matcher_agrees_with_the_regex_it_replaced(self):
        value = r"""(?:"[^"]{1,100}"|'[^']{1,100}'|<[^<>]{1,60}>|\{[a-z_]{1,40}\}|[^\s"'<>|;&]{1,100})"""

        def old(command, lines):
            pieces = answer.PLACEHOLDER.split(command.strip())[::2]
            parts = [r"[ \t]+".join(re.escape(w) for w in re.split(r"[ \t]+", piece)) for piece in pieces]
            pattern = re.compile(r"(?<![^\s`'\"(:])" + value.join(parts)
                                 + r"""(?=$|[\s`'")]|[.,:;](?:\s|$))(?![ \t]+(?:-|/|\||>|<|;|&))""")
            return any(pattern.search(line) for line in lines)

        rng = random.Random(7)
        words = ["rm", "-f", "--yes", "a.b", "'q r'", '"s t"', "<n>", "{device}", "x;y", "|", ">", "(", ":", ".", "z"]
        for _ in range(3000):
            command = " ".join(rng.choice(["rm", "{file_path}", "-f", "{device}", "--yes"]) for _ in range(rng.randint(1, 4)))
            line = ("  " if rng.random() < .2 else "") + " ".join(rng.choice(words) for _ in range(rng.randint(1, 7)))
            if rng.random() < .5:
                line = command.replace("{file_path}", "/tmp/a").replace("{device}", rng.choice(words)) + rng.choice(["", " .", ".", " -x"])
            if len(answer.PLACEHOLDER.findall(command)) > 3:
                continue
            self.assertEqual(answer.command_in(command, [line]), old(command, [line]), (command, line))

    def test_random_commands_against_random_long_lines_finish_fast(self):
        rng = random.Random(3)
        alphabet = "abc d{}_-/'\"<>"
        began = time.monotonic()
        for _ in range(200):
            command = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 400)))
            command += "{device} {file_path}" * rng.randint(0, 3)
            line = "".join(rng.choice("ab d") for _ in range(1200))
            answer.command_in(command, [line])
        self.assertLess(time.monotonic() - began, 5)

    def test_a_folder_that_set_the_review_trap_cannot_stall_the_plan(self):
        out = self.folder / "research" / self.rid
        page = self.folder.parent / "long.txt"
        page.write_text("Examplesoft notes\n    extask webfile delete --file " + "a" * 1100 + " --yes!\n")
        answer.capture(out, page, "https://forum.example.org/t/1", "2026-03-11T08:20:00Z", "researcher-one")
        found = tomllib.loads((out / "answer.toml").read_text())
        found["step"][1]["command"] = "extask webfile delete --file " + "{persistence_name}" * 6 + " --yes"
        found["step"][1]["at"] = ["S4:L2"]
        (out / "answer.toml").write_text(tomlout.dumps(found))
        began = time.monotonic()
        made = self.planned()
        self.assertLess(time.monotonic() - began, 10)
        self.assertIn(next(r for r in made["research"] if r["key"] == scenario.KEY)["state"], ("refused", "needed"))
        ids = {s["id"] for s in made["steps"]}
        self.assertTrue(any(s["id"].startswith("contain") or s["id"].startswith("isolate") for s in made["steps"]), ids)


if __name__ == "__main__":
    unittest.main()


class AssertedByAPerson(test_approval.Base):
    """Finding 3: an asserted step is the explicit act of the person named, as the action's approver."""

    def guard_off(self, by):
        def change(found):
            found["step"].append({"n": 3, "do": "Turn the guard off for the host.", "command": "extask guard off",
                                  "shell": "posix", "effect": "changes", "reversible": "no", "basis": "asserted",
                                  "by": by})
        self.made(change)
        self.assertEqual(self.checked["problems"], [])
        return approval.needed(self.research, self.action, self.checked)["acknowledge"]

    def both(self, ack):
        for who in (test_approval.FIRST, test_approval.SECOND):
            self.approve(dict(who, acknowledged=ack))

    def test_the_lead_named_as_asserter_and_the_system_owner_are_not_enough(self):
        ack = self.guard_off("a.chief")
        self.assertIn("asserted:step-3:achief", ack)
        self.assertIn("danger:weakens-defence:step-3", ack)
        self.both(ack)
        self.assertEqual(self.standing(), "checked")
        got = approval.counted(self.research, approval.read(self.root), self.action, self.checked)
        self.assertIn("whoever asserted a step approves it as the system-owner", got["why"])

    def test_the_action_approver_as_asserter_with_both_approvals_passes(self):
        self.both(self.guard_off("j.doe"))
        self.assertEqual(self.standing(), "approved")

    def test_show_says_who_asserted(self):
        self.guard_off("a.chief")
        text = render.procedure({}, self.research, researching.KEY, self.checked)
        self.assertIn("ASSERTED by `a.chief`: no source", text)
        self.assertIn("asserted:step-3:achief", text)


class AssertedByAPersonInThePlan(test_plan_research.Base):
    def guard_off(self, found):
        found["step"].append({"n": 3, "do": "Turn the guard off for the host.", "command": "extask guard off",
                              "shell": "posix", "effect": "changes", "reversible": "no", "basis": "asserted",
                              "by": "j.doe"})

    def test_the_linter_counts_the_asserter_as_the_first_approver_on_its_own(self):
        self.put(self.guard_off)
        self.both()
        approved = self.build()
        self.assertEqual(self.entry(approved)["state"], "approved")
        self.assertEqual(self.lint(approved), [])
        path = self.incident / "research" / "approvals.toml"
        text = path.read_text()
        path.write_text(text.replace('role = "system-owner"', 'role = "TMP"').replace(
            'role = "incident-lead"', 'role = "system-owner"').replace('role = "TMP"', 'role = "incident-lead"'))
        self.assertTrue(any(line.startswith("I34") for line in self.lint(approved)), self.lint(approved))
