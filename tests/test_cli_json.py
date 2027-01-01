"""`--json` on the reading commands: one library-answer/1 and nothing else, with the exit code of the text form."""
import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackclear import __version__, cli, describe, mcp, status
from attackclear.library import DATA, Library

REPO = Path(__file__).resolve().parent.parent
INCIDENT = str(DATA / "scenarios" / "phished-workstation")
STATUSES = {w for w, _, _ in describe.STATUS}


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def walk(value, path=""):
    yield path, value
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from walk(inner, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for inner in value:
            yield from walk(inner, f"{path}[]")


class Answers(unittest.TestCase):
    def answer(self, *args, code=0):
        got, out, err = run(*args, "--json")
        self.assertEqual(got, code, out + err)
        self.assertNotIn("Traceback", err)
        found = json.loads(out)   # one document and nothing else
        self.assertEqual((found["schema"], found["library"], found["version"], found["ok"]),
                         ("library-answer/1", "clear", __version__, code in (0, 3)))
        return found

    def test_get_one_section_of_one_platform(self):
        args = ("get", "T1003.001", "--section", "uses", "--platform", "windows")
        found = self.answer(*args)
        _, text, _ = run(*args)
        first, _, rest = text.partition("\n")
        self.assertEqual(found["command"], "get")
        self.assertEqual(found["data"]["text"], rest.rstrip("\n"))
        self.assertEqual(found["trust"], {"status": {"windows": "drafted"}, "scope": "platform", "line": first})
        self.assertEqual(first, "status: drafted (windows)")
        self.assertEqual({k: found["data"][k] for k in ("id", "section", "platform")},
                         {"id": "T1003.001", "section": "uses", "platform": "windows"})
        self.assertIs(found["private"], False)
        self.assertEqual(found["data"]["missing"], [])

    def test_get_the_whole_response_with_no_platform(self):
        found = self.answer("get", "T1566.002")
        self.assertEqual(found["trust"]["line"], run("get", "T1566.002")[1].split("\n")[0])
        self.assertEqual(found["trust"]["status"]["linux"], "drafted")
        self.assertIsNone(found["data"]["section"])

    def test_get_with_a_binding_says_what_is_missing(self):
        bindings = sorted(p.stem for p in (DATA / "bindings").glob("*.toml"))
        if not bindings:
            self.skipTest("no binding is shipped")
        found = self.answer("get", "T1003.001", "--binding", bindings[0])
        self.assertIsInstance(found["data"]["missing"], list)

    def test_get_an_unknown_id(self):
        found = self.answer("get", "T9999", code=2)
        self.assertEqual(found["error"]["code"], "unknown-id")
        self.assertIsInstance(found["error"]["nearest"], list)
        self.assertNotIn("data", found)

    def test_another_spelling_of_an_id_is_refused(self):
        found = self.answer("get", "t1003.001", code=2)
        self.assertEqual(found["error"]["code"], "unknown-id")
        self.assertEqual(found["error"]["nearest"], ["T1003.001"])

    def test_an_unknown_section_and_platform(self):
        self.assertEqual(self.answer("get", "T1003.001", "--section", "nosuch", code=2)["error"]["code"],
                         "unknown-section")
        self.assertEqual(self.answer("get", "T1003.001", "--platform", "nosuch", code=2)["error"]["code"],
                         "unknown-platform")

    def test_an_unknown_binding_is_bad_input(self):
        self.assertEqual(self.answer("get", "T1003.001", "--binding", "nosuch", code=2)["error"]["code"],
                         "bad-input")

    def test_a_rejected_response_is_refused_with_its_problems(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp, "data")
            shutil.copytree(DATA, data)
            (data / "responses" / "T1041.toml").write_text("not = [toml", encoding="utf-8")
            found = self.answer("--data", str(data), "get", "T1041", "--section", "uses", code=1)
            self.assertEqual(found["error"]["code"], "rejected")
            self.assertTrue(found["error"]["problems"])
            self.assertNotIn(tmp, json.dumps(found))
            self.assertIs(found["private"], True)

    def test_list(self):
        found = self.answer("list", "--tactic", "persistence")
        _, text, _ = run("list", "--tactic", "persistence")
        data = found["data"]
        self.assertIsNone(found["trust"])
        self.assertEqual((data["total"], data["more"], found["cut"]), (len(text.splitlines()), 0, False))
        self.assertEqual(len(data["items"]), data["total"])
        for item in data["items"]:
            self.assertEqual(set(item), {"id", "title", "status"})
            self.assertLessEqual(set(item["status"].values()), STATUSES)
        self.assertIn(f"{data['items'][0]['id']} {data['items'][0]['title']}", text)

    def test_list_by_platform_keeps_that_platform_s_status(self):
        found = self.answer("list", "--platform", "windows", "--status", "drafted")
        self.assertTrue(found["data"]["items"])
        for item in found["data"]["items"]:
            self.assertEqual(set(item["status"]), {"windows"})

    def test_list_a_wrong_filter_is_bad_input(self):
        self.assertEqual(self.answer("list", "--tactic", "nosuch", code=2)["error"]["code"], "bad-input")

    def test_an_action_says_action_effect_and_not_effect(self):
        found = self.answer("action", "isolate-host")
        library = Library()
        action = library.actions["isolate-host"]
        data = found["data"]
        self.assertEqual(data["action_effect"], action.effect)
        self.assertEqual({k: data[k] for k in ("id", "title", "phase", "domain", "target", "reversible", "approver")},
                         {"id": "isolate-host", "title": action.title, "phase": action.phase, "domain": action.domain,
                          "target": action.target, "reversible": action.reversible, "approver": action.approver})
        self.assertEqual(data["classes"], action.classes)
        self.assertIs(data["visible"], action.visible)
        self.assertEqual(found["trust"], {"status": status.of_action(library, "isolate-host"), "scope": None,
                                          "line": "status: drafted"})
        for path, _ in walk(found):
            self.assertNotEqual(path.rsplit(".", 1)[-1], "effect", path)

    def test_an_unknown_action(self):
        found = self.answer("action", "isolat-host", code=2)
        self.assertEqual((found["error"]["code"], found["error"]["nearest"]), ("unknown-id", ["isolate-host"]))

    def test_hash(self):
        found = self.answer("hash", "T1003.001")
        self.assertEqual(found["data"]["sha256"], Library().technique("T1003.001").response.sha256)
        self.assertEqual(self.answer("hash", "--action", "isolate-host")["data"]["sha256"],
                         Library().actions["isolate-host"].sha256)
        self.assertEqual(self.answer("hash", "--rules")["data"]["sha256"], Library().rules_hash())
        self.assertEqual(self.answer("hash", "T9999", code=2)["error"]["code"], "unknown-id")
        self.assertEqual(self.answer("hash", code=2)["error"]["code"], "bad-input")

    def test_candidates_are_private_and_hold_no_secret(self):
        found = self.answer("candidates", INCIDENT)
        self.assertIs(found["private"], True)
        items = found["data"]["items"]
        self.assertTrue(items)
        self.assertEqual(set(items[0]), {"kind", "value", "at", "count"})
        self.assertEqual(found["data"]["total"], len(run("candidates", INCIDENT)[1].splitlines()))

    def test_record_check_and_show(self):
        found = self.answer("record", "check", INCIDENT, "--person-authored")
        self.assertEqual((found["command"], found["private"], found["data"]["problems"]), ("record check", True, []))
        self.assertTrue(found["notes"])
        shown = self.answer("record", "show", INCIDENT)
        data = shown["data"]
        self.assertEqual((shown["command"], shown["private"]), ("record show", True))
        self.assertTrue(data["id"] and data["findings"] and data["entities"] and data["techniques"])
        self.assertEqual(set(data["answers"]), set(__import__("attackclear.model", fromlist=["QUESTIONS"]).QUESTIONS))
        self.assertIsNone(data["confirmed"])
        timed = self.answer("record", "show", INCIDENT, "--timeline")["data"]
        self.assertEqual({f["id"] for f in timed["findings"]}, {f["id"] for f in data["findings"]})

    def test_record_check_that_fails_is_rejected_with_the_problems(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, "incident")
            shutil.copytree(INCIDENT, folder)
            (folder / "record.toml").write_text("schema = 1\nnot valid toml [", encoding="utf-8")
            found = self.answer("record", "check", str(folder), code=1)
            self.assertEqual(found["error"]["code"], "rejected")
            self.assertNotIn(tmp, json.dumps(found))

    def test_not_an_incident_folder_is_bad_input_and_repeats_no_path(self):
        found = self.answer("candidates", "/no/such/incident/folder", code=2)
        self.assertEqual(found["error"]["code"], "bad-input")
        self.assertNotIn("/no/such", json.dumps(found))

    def test_private_when_a_data_folder_is_given(self):
        self.assertIs(self.answer("get", "T1003.001")["private"], False)
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp, "data")
            shutil.copytree(DATA, data)
            self.assertIs(self.answer("--data", str(data), "get", "T1003.001")["private"], True)

    def test_a_command_line_that_cannot_be_read_is_an_answer(self):
        got, out, err = run("get", "T1003.001", "--nosuch", "x", "--json")
        found = json.loads(out)
        self.assertEqual((got, found["ok"], found["error"]["code"]), (2, False, "unknown-argument"))
        self.assertNotIn("Traceback", err)
        self.assertNotIn("nosuch", found["error"]["message"].replace("--nosuch", ""))


class Plan(unittest.TestCase):
    def test_plan_json_is_plan_format_json(self):
        a = run("plan", INCIDENT, "--json", "--person-authored")
        b = run("plan", INCIDENT, "--format", "json", "--person-authored")
        self.assertEqual(a, b)
        self.assertEqual(a[0], 0)
        self.assertEqual(json.loads(a[1])["schema"], "clear-plan/1")

    def test_a_plan_that_is_served_incomplete_is_exit_3_with_the_document(self):
        served = {"schema": "clear-plan/1", "incomplete": [{"target": "resource:key-123"}], "steps": []}
        with mock.patch.object(cli.planner, "build", return_value=served):
            got, out, _ = run("plan", INCIDENT, "--json", "--person-authored")
            text = run("plan", INCIDENT, "--format", "json", "--person-authored")
        self.assertEqual((got, json.loads(out)), (3, served))
        self.assertEqual((got, out), text[:2])

    def test_a_record_that_is_not_planned_is_an_answer_with_the_problems(self):
        got, out, err = run("plan", INCIDENT, "--json")
        found = json.loads(out)
        self.assertEqual(got, 1)
        self.assertEqual((found["schema"], found["command"], found["ok"], found["error"]["code"]),
                         ("library-answer/1", "plan", False, "rejected"))
        self.assertTrue(found["error"]["problems"])
        self.assertIs(found["private"], True)


class TextIsUnchanged(unittest.TestCase):
    """The bytes the text forms print: --json changed none, the opening (opening.py) the first three."""

    EXPECTED = {
        ("get", "T1003.001"): "761431a94eae2bc5",
        ("get", "T1003.001", "--section", "uses", "--platform", "windows"): "b1152341cedb9e78",
        ("get", "T1566.002"): "f7f6b662b525280e",
        ("get", "T1595"): "566cb1778af4bc84",
        ("action", "isolate-host"): "5a0a060b3311114d",
        ("list", "--tactic", "persistence"): "bf6724298ab02804",
        ("hash", "T1003.001"): "1af98b4ca9c5a7b5",
        ("hash", "--rules"): "4e93a00b8693d10d",
        ("record", "show", INCIDENT): "f449fa650d37e5bc",
        ("record", "check", INCIDENT, "--person-authored"): "535a378a0318de9a",
        ("candidates", INCIDENT): "655daccb6b48996d",
    }

    def test_the_text_forms(self):
        for args, expected in self.EXPECTED.items():
            with self.subTest(args=args):
                code, out, err = run(*args)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(hashlib.sha256(out.encode()).hexdigest()[:16], expected)


class Gaps(unittest.TestCase):
    def answer(self, *args, code=0):
        got, out, err = run(*args, "--json")
        self.assertEqual(got, code, out + err)
        self.assertNotIn("Traceback", err)
        found = json.loads(out)
        self.assertEqual((found["schema"], found["library"], found["version"], found["ok"]),
                         ("library-answer/1", "clear", __version__, code in (0, 3)))
        return found

    def test_count_with_nothing_written_equals_index_minus_written(self):
        library = Library()
        order = library.list()
        written = sum(1 for n in order if library.technique(n).response is not None)
        found = self.answer("gaps")
        items = found["data"]["items"]
        unwritten = [item for item in items if "no written response" in item["gaps"]]
        # what happens outside the reader's machines has nothing to write, so it is no gap
        outside = [n for n in library.skeletons
                   if library.technique(n).external and library.technique(n).response is None]
        self.assertTrue(outside)
        self.assertFalse(set(outside) & {item["id"] for item in items})
        self.assertEqual(len(unwritten), len(library.skeletons) - written - len(outside))
        positions = {n: i for i, n in enumerate(order)}
        ids = [item["id"] for item in items]
        self.assertEqual(ids, sorted(ids, key=positions.__getitem__))
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp, "data")
            shutil.copytree(DATA, data)
            for path in (data / "responses").rglob("*.toml"):
                path.unlink()
            bare = self.answer("--data", str(data), "gaps")
            external = [n for n in library.skeletons if library.technique(n).external]
            self.assertEqual(bare["data"]["total"], len(library.skeletons) - len(external))
            self.assertIs(bare["private"], True)

    def test_item_has_the_required_keys(self):
        found = self.answer("gaps")
        data = found["data"]
        self.assertEqual((found["command"], found["private"], found["cut"]), ("gaps", False, False))
        self.assertIsNone(found["trust"])
        self.assertEqual(set(data), {"total", "items", "more"})
        self.assertEqual((data["more"], len(data["items"])), (0, data["total"]))
        self.assertTrue(data["items"])
        for item in data["items"]:
            self.assertEqual(set(item), {"id", "title", "kind", "state", "flags", "gaps"})
            self.assertEqual(item["kind"], "response")
            self.assertIsInstance(item["id"], str)
            self.assertIsInstance(item["title"], str)
            self.assertIsInstance(item["state"], str)
            self.assertIsInstance(item["flags"], list)
            self.assertIsInstance(item["gaps"], list)
            self.assertTrue(item["gaps"])
            for word in item["gaps"]:
                self.assertIsInstance(word, str)

    def test_limit_sets_more(self):
        full = self.answer("gaps")["data"]
        limited = self.answer("gaps", "--limit", "5")
        data = limited["data"]
        self.assertEqual(data["total"], full["total"])
        self.assertEqual(len(data["items"]), 5)
        self.assertEqual(data["more"], full["total"] - 5)
        self.assertIs(limited["cut"], True)
        self.assertEqual(data["items"], full["items"][:5])
        self.assertEqual(self.answer("gaps", "--limit", "0", code=2)["error"]["code"], "bad-input")
        self.assertEqual(self.answer("gaps", "--tactic", "nosuch", code=2)["error"]["code"], "bad-input")

    def test_text_form(self):
        full = self.answer("gaps")["data"]
        code, out, err = run("gaps", "--limit", "5")
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        self.assertEqual(len(lines), 6)
        first = full["items"][0]
        self.assertIn(f"{first['id']} {first['title']}", lines[0])
        self.assertIn(f"total: {full['total']}", lines[-1])
        code, out, err = run("gaps")
        self.assertEqual((code, err), (0, ""))
        all_lines = out.splitlines()
        self.assertEqual(len(all_lines), full["total"] + 1)
        self.assertEqual(all_lines[-1], f"total: {full['total']}")

    def test_describe_names_gaps_and_mcp_tool(self):
        code, out, err = run("describe", "--json")
        self.assertEqual((code, err), (0, ""))
        said = json.loads(out)
        by_name = {c["name"]: c for c in said["commands"]}
        self.assertIn("gaps", by_name)
        self.assertEqual(by_name["gaps"]["emits"], "library-answer/1")
        self.assertEqual(by_name["gaps"]["example"], ["gaps", "--json"])
        self.assertIn("clear_gaps", {t["name"] for t in said["tools"]})
        text, structured = mcp.Tools(DATA).clear_gaps({"limit": 5})
        self.assertTrue(text.startswith("status: none"))
        self.assertEqual(structured["command"], "gaps")
        self.assertEqual(len(structured["data"]["items"]), 5)
        self.assertEqual(structured["data"]["more"], structured["data"]["total"] - 5)
        self.assertIs(structured["cut"], True)


if __name__ == "__main__":
    unittest.main()
