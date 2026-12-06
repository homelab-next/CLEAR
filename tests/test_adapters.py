import json
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import adapters, checks, grounding, plan, record, sources
from attackclear.library import Library
from attackclear.model import load_attack
from support import DATA

SKELETONS = load_attack(DATA)
OCSF = Path(__file__).parent / "fixtures" / "ocsf"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.count = 0
        self.table = adapters.load_table()

    def made(self, *paths, kinds=None):
        self.count += 1
        out = self.tmp / f"bundle{self.count}"
        sources.intake(list(paths), out, kinds)
        return sources.Bundle(out)

    def event(self, value, name="e.json"):
        path = self.tmp / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return self.made(path)

    def parts(self, name):
        self.bundle = self.made(OCSF / name)
        return adapters.from_ocsf(self.bundle, "S1", self.table)

    def only(self, parts, table):
        self.assertEqual(len(parts.get(table, [])), 1, parts.get(table))
        return parts[table][0]

    def sound(self, bundle):
        notes = []
        data = adapters.draft_record(bundle, "INC-0001", "adapter", notes=notes)
        self.assertEqual(record.problems(data, SKELETONS, ()), [], data)
        self.assertEqual(grounding.problems(data, bundle), [], data)
        self.assertEqual(grounding.secrets(data), [])
        self.assertEqual(grounding.model_authored_problems(data, bundle), [])
        return data, notes


class Table(Base):
    def test_the_shipped_table(self):
        self.assertEqual(self.table["version"], "1.10.0")
        self.assertEqual({c["uid"] for c in self.table["class"]}, {1001, 1006, 3002, 4001})
        self.assertEqual(checks.intake_problems(self.table), [])

    def test_a_table_that_says_too_much(self):
        for change in ({"standing": "confirmed"}, {"finding": "owned"}, {"about": ["moon"]}, {"uid": "x"},
                       {"colour": 1}, {"about": []}, {"activity": "1"}):
            with self.subTest(change=change):
                bad = {"version": "1.10.0", "class": [{**self.table["class"][0], **change}]}
                self.assertTrue(checks.intake_problems(bad))
        self.assertTrue(checks.intake_problems({"version": "1.3.0", "class": []}))


class Alert(Base):
    def test_the_example_alert(self):
        bundle = example.bundle(self.tmp / "ex")
        parts = adapters.from_ocsf(bundle, "S2", self.table)
        device = self.only(parts, "device")
        self.assertEqual((device["hostname"], device["ip"]), ("WS-0142", ["192.0.2.42"]))
        self.assertEqual(self.only(parts, "user")["name"], "m.ortiz")
        process = self.only(parts, "process")
        self.assertEqual((process["name"], process["parent"], process["device"]),
                         ("powershell.exe", "winword.exe", device["id"]))
        endpoint = self.only(parts, "endpoint")
        self.assertEqual((endpoint["domain"], endpoint["ip"]), ("updates.example.net", "203.0.113.50"))
        technique = self.only(parts, "technique")
        self.assertEqual((technique["id"], technique["standing"], technique["on"]),
                         ("T1059.001", "observed", [device["id"]]))
        self.assertEqual(parts.get("finding", []), [])
        values = {"192.0.2.42", "WS-0142", "m.ortiz", "powershell.exe", "winword.exe", "updates.example.net",
                  "203.0.113.50", "T1059.001", "ExampleOS", "11.2"}
        seen = set()
        for table, rows in parts.items():
            for row in rows if table != "notes" else []:
                for locator in row["at"]:
                    seen.add(bundle.value(locator))
        self.assertEqual(seen, values)

    def test_the_example_bundle_drafts_a_sound_record(self):
        data, _ = self.sound(example.bundle(self.tmp / "ex"))
        self.assertEqual([d["hostname"] for d in data["device"]], ["WS-0142"])
        self.assertEqual({t["id"]: t["standing"] for t in data["technique"]},
                         {"T1059.001": "observed", "T1003.001": "observed"})
        found = self.only(data, "finding")
        self.assertEqual((found["kind"], found["standing"], found["technique"], found["about"], found["time"]),
                         ("compromised", "confirmed", "T1003.001", ["d1"], "2026-03-03T10:14:30Z"))
        self.assertIn("S4:L8", data["device"][0]["at"])


class Classes(Base):
    def test_a_logon(self):
        parts = self.parts("logon.json")
        found = self.only(parts, "finding")
        host = self.only(parts, "device")
        user = self.only(parts, "user")
        self.assertEqual((user["name"], user["domain"], user["type"]), ("adm.kline", "LAB", "admin"))
        self.assertEqual(host["hostname"], "FS-02")
        self.assertEqual((found["kind"], found["about"], found["standing"], found["time"]),
                         ("logged-on", [user["id"], host["id"]], "probable", "2026-03-03T10:41:07Z"))
        self.assertEqual(self.only(parts, "endpoint")["ip"], "192.0.2.42")
        self.sound(self.bundle)

    def test_a_failed_logon_is_no_logon(self):
        event = json.loads((OCSF / "logon.json").read_text())
        parts = adapters.from_ocsf(self.event({**event, "status_id": 2}), "S1", self.table)
        self.assertEqual(parts.get("finding", []), [])
        self.assertTrue(any("fail" in n for n in parts["notes"]))
        del event["status_id"]
        parts = adapters.from_ocsf(self.event(event, "f.json"), "S1", self.table)
        self.assertEqual(self.only(parts, "finding")["standing"], "suspected")

    def test_a_process(self):
        parts = self.parts("process.json")
        names = {p["name"]: p for p in parts["process"]}
        self.assertEqual(set(names), {"powershell.exe", "winword.exe"})
        shell = names["powershell.exe"]
        self.assertEqual(shell["cmd_line"], "powershell.exe -Command Get-Date [cut]")
        self.assertEqual((shell["pid"], shell["path"]), (4242, "C:\\Windows\\System32\\powershell.exe"))
        self.assertEqual(self.only(parts, "device")["os_type"], "Windows")
        self.assertEqual(self.only(parts, "file")["hashes"], ["ab" * 32])
        self.assertEqual(parts.get("finding", []), [])
        technique = self.only(parts, "technique")
        self.assertEqual((technique["id"], technique["platform"], technique["on"], technique.get("findings")),
                         ("T1059.001", "Windows", [parts["device"][0]["id"]], None))
        self.assertNotIn("hunter2", json.dumps(self.sound(self.bundle)))

    def test_a_launch_says_nothing_about_the_host(self):
        events = [{"class_uid": 1007, "activity_id": 1, "status_id": 1, "device": {"hostname": host},
                   "process": {"name": name}} for host, name in (("WS-9", "notepad.exe"), ("FS-9", "backup.exe"))]
        data, _ = self.sound(self.event(events))
        self.assertEqual((len(data["device"]), len(data["process"])), (2, 2))
        self.assertEqual(data.get("finding", []), [])
        library = Library()
        made = plan.build(record.Record(data), library)
        self.assertTrue(made["steps"])
        self.assertEqual([s["id"] for s in made["steps"] if "contain" in library.actions[s["action"]].classes], [])

    def test_a_path_too_long_to_name_a_step_is_left_out_and_said(self):
        events = [{"class_uid": 1001, "activity_id": 1, "device": {"hostname": "WS-9"},
                   "file": {"path": "/tmp/" + "a" * 400}}]
        data, notes = self.sound(self.event(events))
        self.assertEqual(data.get("file", []), [])
        self.assertTrue(any("too long to name" in n for n in notes), notes)

    def test_connection_task_and_file(self):
        parts = self.parts("mixed.json")
        self.assertEqual([(f["kind"], f["standing"]) for f in parts["finding"]],
                         [("connected", "probable"), ("persistence-present", "suspected"), ("on", "probable")])
        task = self.only(parts, "persistence")
        self.assertEqual((task["kind"], task["name"]), ("scheduled-task", "\\ExampleUpdater"))
        self.assertEqual(self.only(parts, "resource")["uid"], "share-9")
        self.assertEqual(parts["finding"][1]["time_precision"], "as written")

    def test_two_events_naming_one_host(self):
        data, _ = self.sound(self.made(OCSF / "mixed.json"))
        hosts = {d["hostname"]: d for d in data["device"]}
        self.assertEqual(set(hosts), {"WS-0142", "FS-02"})
        self.assertEqual(hosts["WS-0142"]["ip"], ["192.0.2.42", "192.0.2.43"])
        self.assertLessEqual({"S1:R1#/device/hostname", "S1:R2#/device/hostname"}, set(hosts["WS-0142"]["at"]))
        self.assertEqual(data["persistence"][0]["on"], hosts["WS-0142"]["id"])

    def test_an_unknown_class_and_a_misspelt_technique(self):
        parts = self.parts("other.json")
        self.assertEqual(self.only(parts, "device")["hostname"], "WS-0200")
        self.assertEqual(self.only(parts, "user")["uid"], "S-1-5-21-9")
        self.assertEqual(parts.get("finding", []), [])
        self.assertEqual(parts.get("technique", []), [])
        self.assertEqual(len(parts["notes"]), 1, parts["notes"])
        self.assertIn("T1059.001", parts["notes"][0])

    def test_hostile_shapes_and_sizes(self):
        odd = [None, 5, "x", [], [None], {}, {"name": 5}, {"name": "x" * 700}, {"hostname": {"a": 1}},
               [{"uid": None}], {"technique": "T1003"}]
        keys = ("device", "user", "actor", "process", "file", "src_endpoint", "dst_endpoint", "resources", "attacks",
                "job", "evidences", "time", "status_id", "activity_id")
        events = [{"class_uid": uid, "activity_id": 1, key: value}
                  for uid in (1001, 1006, 1007, 3002, 4001, "x", None) for key in keys for value in odd]
        events.append({"class_uid": 1007, "activity_id": 1, "device": {"hostname": "WS-9"},
                       "process": {"name": "a", "cmd_line": "a " * 400, "pid": -1}, "time": 10 ** 30})
        data, notes = self.sound(self.event(events))
        self.assertTrue(notes)
        self.assertTrue(data["process"][-1]["cmd_line"].endswith("[cut]"))

    def test_a_disagreement_is_kept(self):
        events = [{"class_uid": 9, "device": {"hostname": "WS-9", "os": {"type_id": number}}} for number in (100, 200)]
        data, _ = self.sound(self.event(events))
        self.assertEqual(data["device"][0]["os_type"], "Windows")
        [contradiction] = data["contradiction"]
        self.assertEqual(contradiction["between"], ["d1"])
        self.assertIn("Linux", contradiction["why"])


    def test_every_evidence_is_taken_not_only_the_first(self):
        evidence = [{"process": {"name": f"p{n}.exe"}, "file": {"path": f"/tmp/f{n}"},
                     "dst_endpoint": {"ip": f"192.0.2.{n}"}, "job": {"name": f"job{n}"}, "user": {"name": f"user{n}"}}
                    for n in (1, 2)]
        bundle = self.event({"class_uid": 2004, "device": {"hostname": "WS-9"}, "evidences": evidence})
        data, _ = self.sound(bundle)
        for table in ("process", "file", "endpoint", "persistence", "user"):
            self.assertEqual(len(data.get(table, [])), 2, table)

    def test_what_the_merge_notes_is_not_lost(self):
        events = [{"class_uid": 9, "device": {"hostname": "WS-9"},
                   "process": {"name": "a", "cmd_line": f"a {n}"}} for n in (1, 2)]
        parts = adapters.from_ocsf(self.event(events), "S1", self.table)
        self.assertTrue(any("another cmd_line" in n for n in parts["notes"]), parts["notes"])


class Hunt(Base):
    def outcome(self, disposition, extra=""):
        path = self.tmp / f"{disposition}.toml"
        text = (example.FOLDER / "hunt-T1003.001.toml").read_text().replace('"confirm"', f'"{disposition}"')
        path.write_text(text + extra, encoding="utf-8")
        bundle = self.made(path, kinds={path.name: "hunt-outcome"})
        return bundle, adapters.from_hunt(bundle, "S1")

    def test_each_disposition(self):
        for disposition, standing, technique in (("confirm", "confirmed", "observed"), ("refute", "refuted", None),
                                                 ("open", "suspected", "suspected")):
            with self.subTest(disposition=disposition):
                bundle, parts = self.outcome(disposition)
                self.assertEqual(self.only(parts, "device")["hostname"], "WS-0142")
                found = self.only(parts, "finding")
                self.assertEqual((found["kind"], found["standing"], found["technique"]),
                                 ("compromised", standing, "T1003.001"))
                self.assertEqual([t["standing"] for t in parts.get("technique", [])], [technique] if technique else [])
                self.sound(bundle)

    def test_what_is_not_an_outcome_gives_nothing_but_a_note(self):
        for change in (("confirm", "maybe"), ('"T1003.001"', '"t1003.001"'), ('host = "WS-0142"', "host = 5"),
                       ("[carry]", "[other]")):
            with self.subTest(change=change):
                path = self.tmp / "h.toml"
                path.write_text((example.FOLDER / "hunt-T1003.001.toml").read_text().replace(*change))
                parts = adapters.from_hunt(self.made(path), "S1")
                self.assertEqual([k for k in parts if k != "notes" and parts[k]], [])
                self.assertEqual(len(parts["notes"]), 1)


class Merge(unittest.TestCase):
    def test_into_a_record_already_written(self):
        base = {"schema": "clear-record/1", "id": "I", "author": "a",
                "device": [{"id": "d1", "hostname": "FS-02", "at": ["S1:L1"]}]}
        part = {"device": [{"id": "d1", "hostname": "WS-1", "at": ["S2:L1"]},
                           {"id": "d2", "hostname": "fs-02", "at": ["S2:L2"]}],
                "finding": [{"id": "f1", "kind": "compromised", "about": ["d1", "d2"], "standing": "suspected",
                             "basis": "cited", "at": ["S2:L1"]}]}
        merged = adapters.merge([part], base)
        self.assertEqual([(d["id"], d["hostname"], d["at"]) for d in merged["device"]],
                         [("d1", "FS-02", ["S1:L1", "S2:L2"]), ("d2", "WS-1", ["S2:L1"])])
        self.assertEqual(merged["finding"][0]["about"], ["d2", "d1"])
        self.assertEqual(base["device"][0]["at"], ["S1:L1"])


if __name__ == "__main__":
    unittest.main()
