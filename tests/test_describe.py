"""`describe --json`: what a program that has never seen CLEAR reads first."""
import contextlib
import io
import json
import unittest

from attackclear import __version__, cli, contract, describe, status
from attackclear.model import (EFFECTS, GATES, PHASES, REVERSIBLE, SECTIONS, STANDINGS, STATUSES)
from attackclear.record import TECHNIQUE_STANDINGS


def clearplan(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class SchemasTest(unittest.TestCase):
    def test_every_schema_string_the_code_holds_is_declared(self):
        import re
        from pathlib import Path
        held = set()
        for path in sorted(Path(describe.__file__).parent.glob("*.py")):
            held |= set(re.findall(r'"([a-z]+(?:-[a-z]+)*/[0-9]+)"', path.read_text(encoding="utf-8")))
        self.assertTrue({"clear-answer/1", "clear-ledger/1", "clear-request/1"} <= held)
        # improvement/1 belongs to no library, so docs/contract.md keeps it out of a library's describe
        self.assertEqual(sorted(held - {"improvement/1"} - set(describe.build()["schemas"])), [])

    def test_a_file_of_an_incident_is_private_and_each_has_its_form(self):
        said = describe.build()["schemas"]
        for name in ("clear-request/1", "clear-answer/1", "clear-ledger/1", "clear-afteraction/1", "clear-sources/1"):
            self.assertIs(said[name]["private"], True, name)
            self.assertIn(said[name]["form"], ("json", "jsonl", "toml"), name)


class DescribeTest(unittest.TestCase):
    def test_the_command_prints_the_document(self):
        self.assertEqual(clearplan("describe", "--json"), (0, contract.dumps(describe.build()), ""))

    def test_no_data_folder_is_read(self):
        self.assertEqual(clearplan("--data", "/no/such/folder", "describe", "--json"),
                         clearplan("describe", "--json"))
        self.assertEqual(clearplan("describe", "--json", "--data", "/no/such/folder"),
                         clearplan("describe", "--json"))

    def test_json_must_be_asked_for(self):
        self.assertEqual(clearplan("describe")[0], 2)

    def test_the_head(self):
        said = describe.build()
        self.assertEqual((said["schema"], said["contract"], said["library"], said["version"]),
                         ("library-describe/1", 1, "clear", __version__))
        self.assertTrue(said["title"])

    def test_the_status_words_are_the_library_s(self):
        entries = describe.build()["vocab"]["status"]
        words = [entry["word"] for entry in entries]
        self.assertEqual(len(words), len(set(words)))
        self.assertEqual(set(words), set(STATUSES))
        self.assertEqual({e["word"]: e["tier"] for e in entries},
                         {"skeleton": "none", "external": "none", "drafted": "draft", "reviewed": "checked",
                          "tested": "proven"})
        ranks = [contract.TIERS.index(e["tier"]) for e in entries]
        self.assertEqual(ranks, sorted(ranks))   # weakest first
        self.assertTrue(all(e["means"] and "\n" not in e["means"] for e in entries))

    def test_a_word_of_tier_none_is_one_that_strat2task_counts_as_weak(self):
        # Strat2Task's model.WEAK holds skeleton; a new word of this tier must be added there first
        self.assertEqual({w for w, tier, _ in describe.STATUS if tier == "none"}, {"skeleton", "external"})

    def test_the_other_words(self):
        vocab = describe.build()["vocab"]
        self.assertEqual([s["name"] for s in vocab["sections"]], list(SECTIONS))
        self.assertTrue(all(s["title"] for s in vocab["sections"]))
        self.assertEqual(vocab["status_scope"], "platform")
        self.assertEqual(vocab["kinds"], ["response", "action"])
        self.assertEqual(vocab["action_effect"], list(EFFECTS))
        self.assertEqual(vocab["reversible"], list(REVERSIBLE))
        self.assertEqual(vocab["gates"], list(GATES))
        self.assertEqual(vocab["phases"], list(PHASES))
        self.assertEqual(vocab["finding_standing"], list(STANDINGS))
        self.assertEqual(vocab["technique_standing"], list(TECHNIQUE_STANDINGS))

    def test_the_schemas(self):
        schemas = describe.build()["schemas"]
        self.assertEqual(schemas["library-catalogue/1"]["hash"],
                         {"field": "content_sha256", "without": ["content_sha256", "taken"]})
        plan = schemas["clear-plan/1"]
        self.assertIs(plan["private"], True)
        self.assertEqual(plan["hash"], {"field": "sha256", "without": ["sha256"]})
        self.assertIn("steps[].effect", plan["legacy_keys"])
        self.assertEqual((schemas["clear-record/1"]["private"], schemas["clear-record/1"]["form"]), (True, "toml"))
        self.assertIs(schemas["library-describe/1"]["private"], False)

    def test_every_command_names_a_schema_the_document_declares(self):
        said = describe.build()
        self.assertIn("describe", [c["name"] for c in said["commands"]])
        for command in said["commands"]:
            self.assertIn(command["emits"], said["schemas"])

    def test_it_holds_nothing_of_the_machine(self):
        text = contract.dumps(describe.build())
        self.assertNotIn("/home/", text)
        self.assertEqual(json.loads(text), describe.build())

    def test_the_exit_codes(self):
        self.assertEqual(describe.build()["exit"]["3"], "served, incomplete")


if __name__ == "__main__":
    unittest.main()
