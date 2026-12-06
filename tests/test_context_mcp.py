"""The MCP server's three context tools: read-only, the folder from the environment, never an argument."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from test_mcp import INCIDENT, one, request, serve

REPO = Path(__file__).resolve().parent.parent
GOOD = REPO / "tests" / "fixtures" / "context" / "good"
HOSTILE = REPO / "tests" / "fixtures" / "context" / "hostile"


def listing(folder):
    return sorted((str(p.relative_to(folder)), p.read_bytes()) for p in Path(folder).rglob("*") if p.is_file())


class ContextTools(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def family(self, allow=True):
        """A copy of the good pack; allow: its pack says forbid_remote_models = false, which the good one does not."""
        folder = self.tmp / "family"
        shutil.copytree(GOOD, folder, dirs_exist_ok=True)
        if allow:
            path = folder / "context.toml"
            path.write_text(path.read_text(encoding="utf-8").replace(
                'schema = "library-context/1"\n', 'schema = "library-context/1"\nforbid_remote_models = false\n', 1),
                encoding="utf-8")
        return folder

    def test_the_tools_are_read_only_and_none_accepts_anything(self):
        replies, _ = serve([request("tools/list", {}, 2)])
        tools = replies[2]["result"]["tools"]
        mine = [t["name"] for t in tools if t["name"].startswith("clear_context")]
        self.assertEqual(mine, ["clear_context_brief", "clear_context_check", "clear_context_show"])
        self.assertTrue(all(t["annotations"]["readOnlyHint"] is True for t in tools))
        self.assertFalse([t for t in tools if "accept" in t["name"]])

    def test_an_argument_that_names_a_place_or_a_person_is_refused(self):
        for name, arguments in (("clear_context_brief", {"mode": "plan", "dir": "/x"}),
                                ("clear_context_check", {"text": "a = 1", "by": "person:x"}),
                                ("clear_context_show", {"dir": "/x"})):
            with self.subTest(tool=name):
                result = one(name, arguments)
                self.assertIs(result["isError"], True)
                self.assertEqual(result["structuredContent"]["error"]["code"], "unknown-argument")

    def test_no_folder_gives_the_template_brief(self):
        result = one("clear_context_brief", {"mode": "people"})
        found = result["structuredContent"]
        self.assertEqual((result["isError"], found["schema"], found["sources"], found["private"]),
                         (False, "library-brief/1", [], True))
        self.assertTrue(result["content"][0]["text"].startswith("status: "))
        self.assertIn("incident-lead", found["vocab"]["roles"])

    def test_the_brief_of_the_plan_part_lists_the_action_ids(self):
        found = one("clear_context_brief", {"mode": "plan"})["structuredContent"]
        self.assertIn("isolate-host", found["vocab"]["actions"])

    def test_the_brief_of_the_environment_folder_holds_its_lines_as_data(self):
        found = one("clear_context_brief", {"mode": "plan"}, {"FAMILY_PRIVATE_DIR": str(self.family())})["structuredContent"]
        self.assertTrue(found["sources"])
        self.assertIn("data", found["sources_are"])
        self.assertIs(one("clear_context_brief", {"mode": "zebra"})["isError"], True)

    def test_no_brief_holds_anything_of_an_incident_folder(self):
        env = {"CLEAR_INCIDENT": str(INCIDENT), "FAMILY_PRIVATE_DIR": str(self.family())}
        text = json.dumps([one(name, arguments, env) for name, arguments in (
            ("clear_context_brief", {"mode": "plan"}), ("clear_context_brief", {"mode": "inventory"}),
            ("clear_context_show", {}))])
        for host in ("ws-0142", "fs-02", "adm.kline", "m.ortiz"):
            self.assertNotIn(host, text)

    def test_a_pack_that_does_not_allow_remote_models_has_no_line_or_item_sent(self):
        """Where the client's model runs is not known, so a pack's lines and items are not sent unless it says so."""
        folder = self.family(allow=False)
        for name, arguments in (("clear_context_brief", {"mode": "plan"}), ("clear_context_show", {})):
            with self.subTest(tool=name):
                result = one(name, arguments, {"FAMILY_PRIVATE_DIR": str(folder)})
                self.assertIs(result["isError"], True)
                self.assertEqual(result["structuredContent"]["error"]["code"], "rejected")
                self.assertIn("forbid_remote_models", result["structuredContent"]["error"]["message"])
                self.assertNotIn("change freeze", json.dumps(result))
        self.assertIs(one("clear_context_check", {"text": 'mode = "plan"\n'},
                          {"FAMILY_PRIVATE_DIR": str(folder)})["isError"], False)

    def test_a_hostile_proposal_is_checked_and_nothing_is_written(self):
        folder = self.family()
        before = listing(folder)
        text = (HOSTILE / "invented-quote.toml").read_text(encoding="utf-8")
        result = one("clear_context_check", {"text": text}, {"FAMILY_PRIVATE_DIR": str(folder)})
        self.assertIs(result["isError"], False)
        data = result["structuredContent"]["data"]
        self.assertEqual([d["item"] for d in data["dropped"]], ["bad-01"])
        self.assertEqual([i["id"] for i in data["kept"]], ["g-01"])
        self.assertEqual(listing(folder), before)
        self.assertIs(one("clear_context_check", {"text": "= = ="}, {"FAMILY_PRIVATE_DIR": str(folder)})["isError"], True)

    def test_show(self):
        found = one("clear_context_show", {}, {"FAMILY_PRIVATE_DIR": str(self.family())})["structuredContent"]
        self.assertIn("telemetry", found["data"]["unread"])
        self.assertIs(found["private"], True)
        self.assertEqual(one("clear_context_show", {})["structuredContent"]["data"]["parts"], {})

    def test_the_plan_tool_is_fitted_when_the_folder_is_set_and_never_otherwise(self):
        env = {"CLEAR_INCIDENT": str(INCIDENT), "CLEAR_PERSON_AUTHORED": "1"}
        plain = one("clear_plan", {}, env)["structuredContent"]["data"]
        self.assertNotIn("context", plain)
        fit = REPO / "tests" / "fixtures" / "context" / "fit"
        held = one("clear_plan", {}, {**env, "FAMILY_PRIVATE_DIR": str(fit)})["structuredContent"]["data"]
        self.assertEqual(held, plain)           # the pack forbids remote models: none of it is laid over the plan
        copy = self.tmp / "fit"
        shutil.copytree(fit, copy)
        path = copy / "context.toml"
        path.write_text(path.read_text(encoding="utf-8").replace(
            'schema = "library-context/1"\n', 'schema = "library-context/1"\nforbid_remote_models = false\n', 1),
            encoding="utf-8")
        fitted = one("clear_plan", {}, {**env, "FAMILY_PRIVATE_DIR": str(copy)})["structuredContent"]["data"]
        self.assertEqual(fitted["context"]["fit"], "partly-fitted")
        self.assertNotEqual(fitted["sha256"], plain["sha256"])

    def test_the_old_tools_are_unchanged_by_the_folder(self):
        for name, arguments in (("clear_list", {}), ("clear_get", {"id": "T1003.001"}), ("clear_find", {"query": "isolate"})):
            with self.subTest(tool=name):
                plain = one(name, arguments)
                fitted = one(name, arguments, {"FAMILY_PRIVATE_DIR": str(self.family())})
                self.assertEqual(fitted, plain)


if __name__ == "__main__":
    unittest.main()
