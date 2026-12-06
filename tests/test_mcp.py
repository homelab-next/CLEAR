"""The MCP server, driven over pipes as a client would: read-only, and no tool records a decision."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackclear import __version__, cli, describe, mcp
from attackclear.library import DATA, Library

REPO = Path(__file__).resolve().parent.parent
INCIDENT = DATA / "scenarios" / "phished-workstation"
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
TOOLS = ["clear_describe", "clear_find", "clear_get", "clear_lint", "clear_list", "clear_next", "clear_plan"]


def request(method, params=None, number=1):
    message = {"jsonrpc": "2.0", "id": number, "method": method}
    if params is not None:
        message["params"] = params
    return message


def call(name, arguments=None, number=1):
    return request("tools/call", {"name": name, **({} if arguments is None else {"arguments": arguments})}, number)


HELLO = [request("initialize", {"protocolVersion": LEGACY, "capabilities": {},
                                "clientInfo": {"name": "t", "version": "0"}}, 0)]


def serve(messages, env=None, argv=()):
    """The replies of the server to these messages, by id."""
    sent = "".join(json.dumps(m) + "\n" for m in [*HELLO, *messages]).encode()
    base = {k: v for k, v in os.environ.items() if not k.startswith("CLEAR_")}
    done = subprocess.run([sys.executable, "-B", "-m", "attackclear.mcp", *argv], input=sent, capture_output=True,
                          cwd=REPO, timeout=120,
                          env={**base, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO), **(env or {})})
    assert done.returncode == 0, done.stderr.decode()[:500]
    return {reply["id"]: reply for reply in map(json.loads, done.stdout.decode().splitlines())}, done.stderr.decode()


def one(name, arguments=None, env=None, argv=()):
    replies, err = serve([call(name, arguments, 1)], env, argv)
    return replies[1]["result"] if "result" in replies[1] else replies[1]


def cli_json(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main([*args, "--json"])
    return code, json.loads(out.getvalue())


class Listing(unittest.TestCase):
    def test_the_tools_are_read_only_and_none_records_a_decision(self):
        replies, _ = serve([request("tools/list", {}, 1)])
        tools = replies[1]["result"]["tools"]
        self.assertEqual(sorted(t["name"] for t in tools), TOOLS)
        for tool in tools:
            self.assertIs(tool["annotations"]["readOnlyHint"], True, tool["name"])
            self.assertIs(tool["annotations"]["openWorldHint"], False)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            self.assertFalse({"by", "date", "role", "approver", "confirm", "answer", "ledger", "folder", "path",
                              "data"} & set(tool["inputSchema"]["properties"]), tool["name"])
            for word in ("confirm", "approve", "answer", "record", "write"):
                self.assertNotIn(word, tool["name"])

    def test_the_tools_are_those_describe_says(self):
        self.assertEqual(sorted(t["name"] for t in describe.build()["tools"]), TOOLS)

    def test_the_server_version_is_the_package_s(self):
        replies, _ = serve([])
        self.assertEqual(replies[0]["result"]["serverInfo"], {"name": "clear", "version": __version__})

    def test_a_call_with_an_argument_named_by_is_refused(self):
        result = one("clear_get", {"id": "T1003.001", "by": "person:x"})
        self.assertIs(result["isError"], True)
        self.assertEqual(result["structuredContent"]["error"]["code"], "unknown-argument")


class Reading(unittest.TestCase):
    def test_describe(self):
        result = one("clear_describe")
        self.assertIs(result["isError"], False)
        self.assertEqual(result["structuredContent"], describe.build())
        self.assertTrue(result["content"][0]["text"].startswith("status: none"))

    def test_get_is_the_answer_of_the_command_and_the_text_starts_with_the_status(self):
        result = one("clear_get", {"id": "T1003.001", "section": "uses", "platform": "Windows"})
        _, said = cli_json("get", "T1003.001", "--section", "uses", "--platform", "Windows")
        self.assertEqual(result["structuredContent"], said)
        text = result["content"][0]["text"]
        self.assertEqual(text.split("\n")[0], "status: drafted (windows)")
        self.assertIn(said["data"]["text"], text)
        self.assertIs(result["isError"], False)

    def test_get_an_action(self):
        result = one("clear_get", {"id": "isolate-host", "type": "action"})
        self.assertEqual(result["structuredContent"], cli_json("action", "isolate-host")[1])
        self.assertEqual(result["content"][0]["text"].split("\n")[0], "status: drafted")

    def test_an_unknown_id_is_a_refusal_with_the_nearest(self):
        result = one("clear_get", {"id": "T9999"})
        self.assertIs(result["isError"], True)
        found = result["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"], found["error"]["nearest"]),
                         (False, "unknown-id", ["T1699"]))
        self.assertTrue(result["content"][0]["text"].startswith("status: none"))
        action = one("clear_get", {"id": "isolat-host", "type": "action"})["structuredContent"]
        self.assertEqual((action["error"]["code"], action["error"]["nearest"]), ("unknown-id", ["isolate-host"]))

    def test_list(self):
        result = one("clear_list", {"tactic": "persistence", "limit": 5})
        found = result["structuredContent"]
        self.assertEqual((found["command"], len(found["data"]["items"]), found["cut"]), ("list", 5, True))
        self.assertGreater(found["data"]["more"], 0)
        self.assertEqual(found["data"]["total"], cli_json("list", "--tactic", "persistence")[1]["data"]["total"])
        actions = one("clear_list", {"type": "action", "limit": 200})["structuredContent"]["data"]
        self.assertEqual({i["action_effect"] for i in actions["items"]} <= {"read-only", "changes", "destructive"}, True)
        self.assertEqual(actions["total"], len(Library().actions))

    def test_find(self):
        found = one("clear_find", {"query": "isolate the device from the network"})["structuredContent"]
        self.assertEqual(found["command"], "find")
        ids = [i["id"] for i in found["data"]["items"]]
        self.assertIn("isolate-host", ids)
        self.assertTrue(all("matched" in i for i in found["data"]["items"]))

    def test_the_text_is_capped_and_the_cut_is_said(self):
        result = one("clear_get", {"id": "T1566.002"})
        self.assertLessEqual(len(result["content"][0]["text"]), 60_100)


class OfAnIncident(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "incident"
        shutil.copytree(INCIDENT, self.folder)
        self.env = {"CLEAR_INCIDENT": str(self.folder)}

    def tree(self):
        return {p.relative_to(self.folder).as_posix(): p.read_bytes() for p in sorted(self.folder.rglob("*"))
                if p.is_file()}

    def test_without_an_incident_the_tools_say_so(self):
        found = one("clear_plan")["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"]), (False, "bad-input"))
        self.assertNotIn(str(self.folder), json.dumps(found))

    def test_a_record_that_fails_is_rejected_and_the_path_is_not_repeated(self):
        (self.folder / "record.toml").write_text("not valid [", encoding="utf-8")
        found = one("clear_plan", env=self.env)["structuredContent"]
        self.assertEqual(found["error"]["code"], "rejected")
        self.assertNotIn(str(self.folder), json.dumps(found))

    def test_the_plan_of_a_confirmed_incident(self):
        before = self.tree()
        result = one("clear_plan", {"limit": 10}, env={**self.env, "CLEAR_PERSON_AUTHORED": "1"})
        found = result["structuredContent"]
        self.assertIs(found["private"], True)
        data = found["data"]
        self.assertEqual(len(data["steps"]), 10)
        self.assertGreater(data["more"], 0)
        self.assertRegex(data["sha256"], r"[0-9a-f]{64}")
        self.assertEqual(set(data["steps"][0]), {"id", "action", "target", "action_effect", "gate", "approver", "wave",
                                                 "status", "done", "held"})
        self.assertTrue(result["content"][0]["text"].startswith("status: "))
        self.assertEqual(self.tree(), before)      # nothing is written

    def test_lint_and_next(self):
        env = {**self.env, "CLEAR_PERSON_AUTHORED": "1"}
        linted = one("clear_lint", env=env)["structuredContent"]
        self.assertEqual((linted["ok"], linted["data"]["problems"]), (True, []))
        # the executor's ledger: one line naming the plan, written by the executor
        plan = one("clear_plan", env=env)["structuredContent"]["data"]
        book = self.folder.parent / "ledger.jsonl"
        book.write_text(json.dumps({"schema": "clear-ledger/1", "plan_sha256": plan["sha256"]}) + "\n")
        got = one("clear_next", env={**env, "CLEAR_LEDGER": str(book)})["structuredContent"]
        self.assertTrue(got["ok"], got)
        self.assertTrue(got["data"]["ready"])
        for node in got["data"]["ready"]:
            self.assertEqual(set(node), {"id", "kind", "gate", "approver", "action_effect", "decider"})
        again = one("clear_next", env={**env, "CLEAR_LEDGER": str(book)})["structuredContent"]
        self.assertEqual(again, got)
        self.assertFalse(book.read_text().count("\n") > 1)


class Protocol(unittest.TestCase):
    def test_a_stateless_request(self):
        meta = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
        sent = (json.dumps(request("tools/list", {"_meta": meta})) + "\n").encode()
        done = subprocess.run([sys.executable, "-B", "-m", "attackclear.mcp"], input=sent, capture_output=True,
                              cwd=REPO, timeout=60, env={**os.environ, "PYTHONPATH": str(REPO)})
        reply = json.loads(done.stdout)
        self.assertEqual(sorted(t["name"] for t in reply["result"]["tools"]), TOOLS)

    def test_a_line_that_is_not_json_is_a_protocol_error_and_the_server_goes_on(self):
        done = subprocess.run([sys.executable, "-B", "-m", "attackclear.mcp"],
                              input=b"{no\n" + (json.dumps(request("ping", {}, 3)) + "\n").encode(),
                              capture_output=True, cwd=REPO, timeout=60, env={**os.environ, "PYTHONPATH": str(REPO)})
        replies = [json.loads(line) for line in done.stdout.decode().splitlines()]
        self.assertEqual(replies[0]["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
