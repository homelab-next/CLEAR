"""The shipped ATT&CK skeleton and the few functions that read it."""
import json
import unittest

from attackclear import model
from support import DATA


class Skeleton(unittest.TestCase):
    def test_706_files_from_the_pinned_stix_file(self):
        self.assertEqual(len([p for p in (DATA / "attack").glob("T*.json")]), 706)
        meta = json.loads((DATA / "attack" / "_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["sha256"], "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5")
        self.assertEqual(meta["attack_version"], "20.1")
        self.assertIn("MITRE", meta["copyright"])


class Model(unittest.TestCase):
    def test_load_attack_keys_by_id_and_leaves_meta_out(self):
        found = model.load_attack(DATA)
        self.assertEqual(len(found), 706)
        self.assertEqual(found.get("T1059.001", {}).get("parent"), "T1059")

    def test_is_external_and_same(self):
        self.assertTrue(model.is_external(["reconnaissance"]))
        self.assertFalse(model.is_external(["reconnaissance", "execution"]))
        self.assertFalse(model.is_external([]))
        self.assertTrue(model.same("Windows", "windows"))
        self.assertFalse(model.same("Windows", "linux"))

    def test_no_question_that_nothing_reads(self):
        # a question that no rule, selection or size of an incident reads only looks as if it mattered
        for gone in ("attacker_active", "regulated_data_involved", "responder_channel_trusted"):
            self.assertNotIn(gone, model.QUESTIONS)


if __name__ == "__main__":
    unittest.main()
