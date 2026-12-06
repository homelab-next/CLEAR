"""The command reference: the index, the lexers and the check (design 8.3, 8.5)."""
import random
import tempfile
import unittest
from pathlib import Path

from attackclear import reference

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "reference"
PRODUCT, VERSION = "ExampleOS Server", "12.4"
EFFECTS = reference.effects_from({
    "author": "x",
    "verb": [{"shell": "powershell", "verb": "Get", "effect": "read-only"}],
    "command": [{"shell": "posix", "name": "exfind", "sub": "", "effect": "read-only"}],
    "option": [{"shell": "posix", "name": "exfind", "sub": "", "option": "--delete", "effect": "destructive"}]})


def run(command, shell="posix", product=PRODUCT, version=VERSION, folder=FIXTURES):
    return reference.check(command, shell, product, version, reference.Reference(folder), EFFECTS)


class Lexer(unittest.TestCase):
    def test_one_simple_command(self):
        got = reference.lex("extask list --name {task} --verbose", "posix")
        self.assertTrue(got["simple"])
        self.assertEqual(got["why"], [])
        self.assertEqual(got["parts"][0]["command"], "extask")
        self.assertEqual([o["name"] for o in got["parts"][0]["options"]], ["--name", "--verbose"])

    def test_what_is_not_one_simple_command(self):
        for shell, text, why in (
                ("posix", "ls | cat", "pipeline"), ("posix", "ls > out", "redirection"),
                ("posix", "ls $(id)", "substitution"), ("posix", "ls `id`", "substitution"),
                ("posix", "ls; id", "sequence"), ("posix", "ls && id", "sequence"),
                ("posix", "bash -c 'id'", "interpreter"), ("posix", "ls 'unterminated", "quote"),
                ("powershell", "powershell -EncodedCommand AAAA", "encoded"),
                ("powershell", "iex $x", "interpreter"), ("powershell", "Get-ExItem | Select x", "pipeline"),
                ("powershell", "Get-ExItem $(x)", "substitution"), ("powershell", "Get-ExItem { x }", "script block"),
                ("cmd", "exdel /s & dir", "sequence"), ("cmd", "exdel %TEMP%", "expansion"),
                ("cmd", "cmd /c exdel", "interpreter")):
            got = reference.lex(text, shell)
            self.assertFalse(got["simple"], text)
            self.assertTrue(any(why in w for w in got["why"]), (text, got["why"]))

    def test_the_parts_of_a_pipeline_are_still_read(self):
        got = reference.lex("extask list | ls -l", "posix")
        self.assertEqual([p["command"] for p in got["parts"]], ["extask", "ls"])

    def test_never_raises(self):
        rng = random.Random(40)
        alphabet = "abc -/\\'\"`$(){}|;&<>%^\n\t\x00‮а=:@*"
        for _ in range(200):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 60)))
            for shell in ("posix", "cmd", "powershell", "aws", "az", "gcloud", "other"):
                got = reference.lex(text, shell)
                self.assertIsInstance(got["simple"], bool)
        for odd in (None, 5, b"x", "", " "):
            self.assertFalse(reference.lex(odd, "posix")["simple"])


class Check(unittest.TestCase):
    def test_a_known_command_with_known_options_is_validated_with_the_tables_effect(self):
        got = run("extask list --name {task}")
        self.assertEqual((got["result"], got["effect"], got["effect_by"]), ("validated", "read-only", "table"))
        self.assertEqual(got["unknown"], [])
        self.assertTrue(got["limits"])

    def test_an_option_the_table_marks_destructive_raises_the_effect(self):
        self.assertEqual(run("extask stop --name {task}")["effect"], "changes")
        got = run("extask stop --name {task} --force")
        self.assertEqual((got["result"], got["effect"]), ("validated", "destructive"))
        got = run("exfind --path {path} --delete")
        self.assertEqual((got["result"], got["effect"], got["effect_by"]), ("validated", "destructive", "table"))

    def test_an_unknown_option_is_named(self):
        got = run("extask list --bogus")
        self.assertEqual(got["result"], "unknown-option")
        self.assertEqual(got["unknown"], ["--bogus"])

    def test_an_unknown_command(self):
        got = run("exnothing --x")
        self.assertEqual((got["result"], got["unknown"]), ("unknown-command", ["exnothing"]))
        self.assertEqual(run("extask explode")["result"], "unknown-command")

    def test_an_option_is_never_matched_by_prefix(self):
        self.assertEqual(run("extask list --na {task}")["result"], "unknown-option")
        self.assertEqual(run("Get-ExItem -Pat {path}", "powershell")["result"], "unknown-option")
        self.assertEqual(run("Get-ExItem -path {path}", "powershell")["result"], "validated")

    def test_an_alias_is_matched_whole(self):
        self.assertEqual(run("extask list -f json")["result"], "validated")

    def test_a_result_for_one_version_says_nothing_for_another(self):
        self.assertEqual(run("extask list --name {task}")["result"], "validated")
        other = run("extask list --name {task} --state up", product="ExampleOS", version="11.2")
        self.assertEqual((other["result"], other["unknown"]), ("unknown-option", ["--state"]))
        self.assertEqual(run("extask list --state up", product="ExampleOS", version="12.4")["result"], "no-reference")

    def test_no_index_is_no_reference(self):
        for folder in (None, FIXTURES):
            got = run("extask list", product="ExampleBSD", version="9", folder=folder)
            self.assertEqual(got["result"], "no-reference")
        self.assertFalse(reference.Reference(None).has(PRODUCT, VERSION))
        self.assertTrue(reference.Reference(FIXTURES).has(PRODUCT, VERSION))

    def test_a_pipeline_is_not_checkable_and_each_part_is_still_reported(self):
        got = run("extask list --name {task} | ls --bogus")
        self.assertEqual(got["result"], "not-checkable")
        self.assertEqual([p["result"] for p in got["parts"]], ["validated", "unknown-option"])
        self.assertTrue(got["why"])

    def test_the_rest_is_not_checkable_with_the_reason(self):
        for text in ("extask list > {path}", "extask list $(id)", "extask list; ls", "bash -c 'extask list'"):
            got = run(text)
            self.assertEqual(got["result"], "not-checkable", text)
            self.assertTrue(got["why"], text)
        got = run("powershell -EncodedCommand AAAA", "powershell")
        self.assertEqual(got["result"], "not-checkable")

    def test_an_unlabelled_command_has_an_unknown_effect(self):
        got = run("exfind --path {path}")
        self.assertEqual((got["result"], got["effect"], got["effect_by"]), ("validated", "read-only", "table"))
        got = run("exmanual")
        self.assertEqual(got["effect"], "unknown")
        got = reference.check("exfind --path {p}", "posix", PRODUCT, VERSION, reference.Reference(FIXTURES),
                              reference.effects_from({"author": "x"}))
        self.assertEqual((got["effect"], got["effect_by"]), ("unknown", "unknown"))

    def test_a_command_whose_options_are_not_known_is_not_checkable(self):
        self.assertEqual(run("exmanual --anything")["result"], "not-checkable")

    def test_a_wrapper_is_stepped_over_and_noted(self):
        got = run("sudo -u {user} extask list")
        self.assertEqual(got["result"], "validated")
        self.assertTrue(any("sudo" in note for note in got["notes"]))
        self.assertEqual(run("sudo -x extask list")["result"], "unknown-option")

    def test_a_rule_gives_the_effect_of_a_cmdlet_by_its_verb(self):
        got = run("Get-ExItem -Path {path}", "powershell")
        self.assertEqual((got["effect"], got["effect_by"]), ("read-only", "rule"))

    def test_a_short_cluster_is_read_option_by_option(self):
        self.assertEqual(run("ls -la")["result"], "validated")
        self.assertEqual(run("ls -lz")["unknown"], ["-z"])

    def test_results_are_identical_on_a_second_call(self):
        for text in ("extask list --name {task}", "extask list --bogus", "ls | extask list"):
            self.assertEqual(run(text), run(text))

    def test_the_hash_covers_the_entries_used(self):
        ref = reference.Reference(FIXTURES)
        a = run("extask list")
        b = run("ls -l")
        self.assertEqual(ref.sha256(a["entries"]), ref.sha256(a["entries"]))
        self.assertNotEqual(ref.sha256(a["entries"]), ref.sha256(b["entries"]))
        self.assertEqual(len(ref.sha256([])), 64)

    def test_a_broken_index_counts_for_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, "exampleos-server")
            folder.mkdir()
            (folder / "12.4.json").write_text('{"schema": "clear-reference/1", "commands": "x"}')
            ref = reference.Reference(Path(tmp))
            self.assertFalse(ref.has(PRODUCT, VERSION))
            self.assertTrue(ref.problems)


class Effects(unittest.TestCase):
    def test_the_shipped_tables_are_sound(self):
        data = reference.shipped("effects")
        self.assertEqual(reference.effects_problems(data), [])
        self.assertEqual(reference.core_problems(reference.shipped("core")), [])

    def test_a_table_with_a_fault_is_refused(self):
        self.assertTrue(reference.effects_problems({"author": "x", "verb": [{"shell": "x", "verb": "Get", "effect": "fine"}]}))
        self.assertTrue(reference.effects_problems({"verb": []}))
        self.assertTrue(reference.core_problems({"platform": [{"name": "a"}]}))

    def test_the_linter_reads_the_tables_itself_and_agrees(self):
        from attackclear import checks
        data = Path(reference.__file__).parent / "data"
        self.assertEqual(checks.reference_problems(data), [])
        for text in ('author = "x"\n[[verb]]\nshell = "posix"\nverb = "Get"\neffect = "fine"\n',
                     'author = "x"\n[[command]]\nshell = "posix"\nname = "a"\neffect = "changes"\n'):
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "reference").mkdir()
                (Path(tmp) / "reference" / "effects.toml").write_text(text)
                import tomllib
                self.assertTrue(checks.reference_problems(tmp))
                self.assertTrue(reference.effects_problems(tomllib.loads(text)))


if __name__ == "__main__":
    unittest.main()
