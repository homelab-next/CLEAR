"""What every scenario shipped in this stage holds: invented sources, the record with each host's system and version,
at least five ordered pairs and five mutations, and a procedural step with its key (design 5; plan tasks 46 to 53)."""

import re
import unittest

from attackclear import scenarios
from attackclear.library import DATA, Library

SCENARIOS = DATA / "scenarios"
NEW = ("ransomware-in-progress", "leaked-cloud-key", "identity-takeover", "web-shell-data-loss", "directory-compromise", "identity-no-foothold", "hunt-outcome-only", "contradictory-report")
# a scenario that asks for no research says so; one that holds it back gives it in a variant
NO_RESEARCH = ("hunt-outcome-only", "identity-no-foothold")
# the report says no system anywhere: that is what the scenario is about
NO_SYSTEM = ("contradictory-report",)
# invented addresses and names only: documentation ranges, example domains, and nothing that is a person's
ADDRESS = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
DOCUMENTATION = (("192", "0", "2"), ("198", "51", "100"), ("203", "0", "113"))


class Set(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def test_each_runs_clean(self):
        for name in NEW:
            with self.subTest(name):
                self.assertEqual(scenarios.run(SCENARIOS / name, self.library), [])

    def test_each_expects_enough_and_is_attacked_enough(self):
        for name in NEW:
            with self.subTest(name):
                _, _, expect = scenarios.read(SCENARIOS / name)
                self.assertGreaterEqual(len(expect.get("before", [])), 5)
                self.assertGreaterEqual(len(expect.get("mutation", [])), 5)
                self.assertGreaterEqual(len({m["expect"] for m in expect["mutation"]}), 3)
                if name not in NO_RESEARCH:
                    self.assertTrue(expect.get("research"), "a procedural step and its expected key")
                elif name == "identity-no-foothold":
                    self.assertTrue(expect["no_research"])
                    self.assertTrue(expect["variant"][0]["expect"]["research"])
                else:
                    self.assertTrue(expect["no_research"])

    def test_each_host_says_its_system_and_version_unless_it_is_known_by_address_only(self):
        for name in NEW:
            data, _, _ = scenarios.read(SCENARIOS / name)
            for row in data.get("device", []):
                with self.subTest(name=name, device=row["id"]):
                    if name in NO_SYSTEM:
                        self.assertFalse(row.get("os_version"))
                    elif row.get("hostname") or row.get("uid"):
                        self.assertTrue(row.get("os_type") and row.get("os_name") and row.get("os_version")
                                        or row.get("os_unknown_why"), row)

    def test_every_address_is_in_a_documentation_range(self):
        for name in NEW:
            for path in (SCENARIOS / name).rglob("*"):
                if path.is_file() and path.suffix in (".txt", ".log", ".json", ".toml"):
                    for match in ADDRESS.finditer(path.read_text(encoding="utf-8")):
                        if path.name == "manifest.json":
                            continue
                        with self.subTest(name=name, file=path.name, address=match.group(0)):
                            self.assertIn(match.groups()[:3], DOCUMENTATION)

    def test_each_record_is_an_authors_and_invented(self):
        for name in NEW:
            data, _, _ = scenarios.read(SCENARIOS / name)
            self.assertTrue(data["id"].startswith("INC-"))
            self.assertEqual(data["author"], "responder-one")


if __name__ == "__main__":
    unittest.main()
