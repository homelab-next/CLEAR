"""Actions that carry the same name in CLEAR and HARDEN are meant to differ; this is the list, and it is checked.

The sibling's folder is taken from HARDEN_PATH, or from the folder beside this repository when there is one; with neither, the
cross check is skipped and says so.
"""
import os
import tomllib
import unittest
from pathlib import Path

from attackclear.library import DATA

ACTIONS = DATA / "actions"

SHARED = {"lockout-check": "lockout-check", "hand-over": "handover"}   # action name: its class in both
HERE = Path(__file__).resolve().parent.parent


def names(folder):
    return {p.stem: tomllib.loads(p.read_text(encoding="utf-8")) for p in sorted(Path(folder).glob("*.toml"))}


class SameNames(unittest.TestCase):
    def test_the_listed_names_exist_here_with_the_shared_class(self):
        mine = names(ACTIONS)
        for name, kind in SHARED.items():
            self.assertEqual(mine[name]["classes"], [kind], name)

    def test_the_status_page_says_they_differ(self):
        text = (HERE / "docs" / "status.md").read_text(encoding="utf-8")
        self.assertIn("meant to differ", text)
        for name in SHARED:
            self.assertIn(f"`{name}`", text)

    def test_no_other_name_is_shared_with_the_sibling(self):
        sibling = os.environ.get("HARDEN_PATH") or str(HERE.parent / "HARDEN")
        folder = Path(sibling) / "attackharden" / "data" / "actions"
        if not folder.is_dir():
            self.skipTest("SKIPPED: no copy of HARDEN found (set HARDEN_PATH); the cross check did not run")
        theirs = names(folder)
        self.assertEqual(sorted(set(names(ACTIONS)) & set(theirs)), sorted(SHARED))
        for name, kind in SHARED.items():
            self.assertEqual(theirs[name]["classes"], [kind], name)


if __name__ == "__main__":
    unittest.main()
