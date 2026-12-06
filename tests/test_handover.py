"""The handover (design 4): what HUNT is to look for, what HARDEN is to close, what ASSESS is to test again."""

import tempfile
import unittest
from pathlib import Path

import example
from attackclear import scenarios
from attackclear import plan, record, render
from attackclear.library import DATA, Library

PHISHED = DATA / "scenarios" / "phished-workstation"
WS, FS = "device:ws-0142", "device:fs-02"
BY = {"basis": "asserted", "by": "a"}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        data, bundle, _ = scenarios.read(PHISHED)
        cls.data, cls.bundle = data, bundle
        cls.plan = plan.build(record.Record(data), cls.library, "synthetic-stack", bundle=bundle)
        cls.over = cls.plan["handover"]


class Hunt(Base):
    def test_the_locate_hunts_with_both_hosts_and_the_start_of_the_window(self):
        rows = {r["technique"]: r for r in self.over.get("hunt", [])}
        for number in ("T1021.001", "T1053.005", "T1041", "T1048", "T1003.006", "T1558.001"):
            self.assertIn(number, rows)
            self.assertEqual(rows[number]["carry"]["from"], "2026-03-03T10:12:44Z")
            self.assertEqual(rows[number]["carry"]["to"], "2026-03-03T10:43:52Z")
        for number in ("T1021.001", "T1053.005", "T1041", "T1048", "T1003.006", "T1558.001"):
            self.assertLessEqual({WS, FS}, set(rows[number]["carry"]["entities"]), number)

    def test_what_was_observed_is_looked_for_elsewhere(self):
        rows = {r["technique"]: r for r in self.over.get("hunt", [])}
        self.assertEqual((rows["T1053.005"]["why"], rows["T1053.005"]["scope"]), ("elsewhere", "elsewhere"))
        self.assertIn("persistence:scheduled-task/\\exampleupdater@fs-02", rows["T1053.005"]["known_on"])
        self.assertEqual(rows["T1041"]["why"], "locate")
        self.assertNotIn("scope", rows["T1041"])

    def test_with_no_time_the_window_has_no_start(self):
        data = {"schema": "clear-record/1", "id": "INC-0010", "author": "a",
                "device": [{"id": "d1", "hostname": "WS-1", **BY}],
                "finding": [{"id": "f1", "kind": "compromised", "about": ["d1"], "standing": "confirmed", **BY}],
                "technique": [{"id": "T1053.005", "standing": "observed", "platform": "Windows", "on": ["d1"], **BY}]}
        over = plan.build(record.Record(data), self.library)["handover"]
        self.assertTrue(over.get("hunt"))
        self.assertNotIn("from", over["hunt"][0]["carry"])
        self.assertNotIn("to", over["hunt"][0]["carry"])

    def test_the_foothold_hunts_come_first(self):
        data = {"schema": "clear-record/1", "id": "INC-0011", "author": "a",
                "device": [{"id": "d1", "hostname": "WS-1", **BY}],
                "technique": [{"id": "T1566.001", "standing": "observed", "platform": "Windows", "on": ["d1"], **BY}]}
        found = plan.build(record.Record(data), self.library)
        self.assertTrue(found["return_to_hunt"])
        why = [r["why"] for r in found["handover"].get("hunt", [])]
        self.assertIn("foothold", why)
        self.assertEqual(why, sorted(why, key=lambda w: w != "foothold"))


class Harden(Base):
    def test_a_mitigation_with_the_techniques_it_answers(self):
        rows = {r["mitigation"]: r for r in self.over.get("harden", [])}
        row = rows.get("M1026", {})
        self.assertLessEqual({"T1003.001", "T1021.001"}, set(row.get("techniques", [])))
        self.assertEqual(sorted(row), ["findings", "mitigation", "name", "techniques", "weakness", "where"])
        self.assertTrue(row["name"] and row["weakness"] and row["where"] and row["findings"])
        self.assertEqual([r["mitigation"] for r in self.over["harden"]], sorted(rows))

    def test_what_is_only_suspected_is_set_apart(self):
        sure = {n for r in self.over.get("harden", []) for n in r["techniques"]}
        suspected = {n for r in self.over.get("if_confirmed", []) for n in r["techniques"]}
        self.assertNotIn("T1566.001", sure)
        self.assertIn("T1566.001", suspected)

    def test_the_block_is_temporary_and_nothing_lifts_it(self):
        block = "block-endpoint@endpoint:updates.example.net"
        self.assertIn(block, self.over.get("temporary", []))
        self.assertIn(block, self.over["temporary_with_no_lift"])
        self.assertNotIn(f"isolate-host@{WS}", self.over["temporary_with_no_lift"])


class Assess(Base):
    def test_claims_after_their_verifications(self):
        claims = self.over.get("assess", {}).get("claims", [])
        self.assertTrue(claims)
        steps = {s["id"] for s in self.plan["steps"]}
        for row in claims:
            self.assertEqual(sorted(row), ["after_step", "claim", "target"])
            self.assertIn(row["after_step"], steps | {None})
        self.assertIn(FS, {r["target"] for r in claims})
        self.assertEqual(claims, sorted(claims, key=lambda r: (r["target"], r["claim"])))
        # every verification of the plan is itself a statement to test again
        verified = {s["id"] for s in self.plan["steps"] if s["phase"] == "verify"}
        self.assertEqual(verified - {r["after_step"] for r in claims}, set())

    def test_what_only_a_hunt_or_a_report_showed(self):
        self.assertEqual(self.over.get("assess", {}).get("undetected"), ["T1003.001"])
        # without the sources it cannot be told, and is not said to be nothing
        self.assertIsNone(plan.build(record.Record(self.data), self.library)["handover"]["assess"]["undetected"])

    def test_the_monitoring_period_and_what_no_step_watches(self):
        monitor = self.over.get("assess", {}).get("monitor", {})
        self.assertEqual(monitor.get("days"), 30)
        self.assertTrue(monitor["exit"])
        self.assertLessEqual({"user:adm.kline", "endpoint:updates.example.net"}, set(monitor["also_watch"]))


class Research(Base):
    def test_what_is_still_to_be_researched_is_open(self):
        keys = [r["key"] for r in self.over.get("open_research", [])]
        self.assertEqual(keys, [r["key"] for r in self.plan["research"]])

    def test_a_person_reads_it(self):
        text = render.markdown(self.plan).partition("## Handover")[2]
        for words in ("HUNT", "HARDEN", "ASSESS", "M1026", "30 days", "reset-credential/unknown/unknown",
                      "nothing in this plan lifts it"):
            self.assertIn(words, text)


if __name__ == "__main__":
    unittest.main()
