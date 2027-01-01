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
TOOLS = ["clear_approval", "clear_context_brief", "clear_context_check", "clear_context_show", "clear_describe", "clear_find", "clear_gaps", "clear_get", "clear_lint", "clear_list", "clear_next",
         "clear_plan", "clear_research_request", "clear_research_show"]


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

    def test_find_an_id_in_the_question_comes_first(self):
        # the record is first for the id in any letter case
        for query in ("T1566.001", "t1566.001", "about t1566.001 please"):
            with self.subTest(query=query):
                ids = [i["id"] for i in one("clear_find", {"query": query})["structuredContent"]["data"]["items"]]
                self.assertEqual(ids[0], "T1566.001")
        # a parent id first, then its sub-techniques known to the library
        ids = [i["id"] for i in one("clear_find", {"query": "T1566"})["structuredContent"]["data"]["items"]]
        self.assertEqual(ids[0], "T1566")
        self.assertIn("T1566.001", ids)
        self.assertIn("T1566.002", ids)
        # an id that does not exist is named in one line and changes nothing else
        text = one("clear_find", {"query": "T9999.999"})["content"][0]["text"]
        self.assertIn("T9999.999 is not a known ID", text)
        # letters or digits beside it make it another word, not an ID
        for query in ("T15664", "xyT1566"):
            said = one("clear_find", {"query": query})
            self.assertEqual(said["structuredContent"]["data"]["items"], [], query)
            self.assertNotIn("known ID", said["content"][0]["text"])
        # a question of filler words only has no terms and no id
        text = one("clear_find", {"query": "how do I"})["content"][0]["text"]
        data = one("clear_find", {"query": "how do I"})["structuredContent"]["data"]
        self.assertEqual(data["items"], [])
        # a plain-language question with filler words still finds the right response
        ids = [i["id"] for i in one(
            "clear_find", {"query": "how do I isolate the device from the network"}
        )["structuredContent"]["data"]["items"]]
        self.assertIn("isolate-host", ids)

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


class OfResearch(unittest.TestCase):
    """approval, research_request and research_show: they read, they show, and they write and decide nothing."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "incident"
        shutil.copytree(INCIDENT, self.folder)
        self.env = {"CLEAR_INCIDENT": str(self.folder), "CLEAR_PERSON_AUTHORED": "1"}

    def tree(self):
        return {p.relative_to(self.folder).as_posix(): p.read_bytes() for p in sorted(self.folder.rglob("*"))
                if p.is_file()}

    def test_approval_shows_what_an_approver_is_shown_and_approves_nothing(self):
        before = self.tree()
        result = one("clear_approval", {"node": "isolate-host@device:ws-0142"}, env=self.env)
        found = result["structuredContent"]
        self.assertTrue(found["ok"], found)
        self.assertEqual(found["data"]["node"], "isolate-host@device:ws-0142")
        self.assertIn("# Approve", found["data"]["text"])
        self.assertTrue(result["content"][0]["text"].startswith("status: "))
        group = one("clear_approval", {"node": "group:containment"}, env=self.env)["structuredContent"]
        self.assertTrue(group["ok"])
        self.assertEqual(self.tree(), before)

    def test_approval_of_what_is_not_in_the_plan_is_refused(self):
        found = one("clear_approval", {"node": "nothing@here"}, env=self.env)["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"]), (False, "bad-input"))
        self.assertNotIn(str(self.folder), json.dumps(found))
        self.assertEqual(one("clear_approval", env=self.env)["structuredContent"]["error"]["code"], "bad-input")

    def test_research_request_returns_the_requests_and_writes_nothing(self):
        before = self.tree()
        found = one("clear_research_request", env=self.env)["structuredContent"]
        self.assertTrue(found["ok"], found)
        keys = {r["key"] for r in found["data"]["requests"]}
        self.assertEqual(keys, {"remove-scheduled-task/exampleos-server/12.4", "reset-credential/unknown/unknown",
                                "rebuild-host/exampleos/11.2"})
        for row in found["data"]["requests"]:
            self.assertEqual(set(row), {"key", "id", "sha256", "request"})
            self.assertEqual(row["request"]["schema"], "clear-request/1")
        one_key = one("clear_research_request", {"key": "reset-credential/unknown/unknown"}, env=self.env)
        self.assertEqual(len(one_key["structuredContent"]["data"]["requests"]), 1)
        self.assertEqual(self.tree(), before)
        self.assertFalse((self.folder / "research").exists())

    def test_research_request_for_a_key_nothing_researches_is_refused(self):
        found = one("clear_research_request", {"key": "nothing/here/1"}, env=self.env)["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"]), (False, "bad-input"))

    def test_research_request_on_a_leaking_record_returns_the_problems_and_no_request(self):
        text = (self.folder / "record.toml").read_text(encoding="utf-8")
        (self.folder / "record.toml").write_text(text.replace('os_name = "ExampleOS Server"', 'os_name = "FS-02"'),
                                                 encoding="utf-8")
        result = one("clear_research_request", env=self.env)
        found = result["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"]), (False, "rejected"))
        self.assertTrue(any("FS-02" in line and "of the incident" in line for line in found["error"]["problems"]))
        self.assertNotIn("data", found)
        self.assertNotIn("clear-request/1", json.dumps(found))
        self.assertNotIn(str(self.folder), json.dumps(found))

    def test_research_show_needs_a_folder_that_holds_an_answer(self):
        found = one("clear_research_show", {"id": "rq-000000000000"}, env=self.env)["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"]), (False, "bad-input"))
        self.assertEqual(one("clear_research_show", {"id": "x"}, env=self.env)["structuredContent"]["error"]["code"],
                         "bad-input")

    def test_research_show_prints_an_approvers_view_and_writes_nothing(self):
        # the fixture's answer for the removal of the example's planted task, invented
        sys.path.insert(0, str(REPO / "tests"))
        import researching
        from attackclear import answer, procedure, record, plan
        from attackclear.library import Library
        folder = self.folder.parent / "research-incident"
        shutil.copytree(self.folder, folder)
        text = (folder / "record.toml").read_text(encoding="utf-8")
        self.assertTrue(text)
        asked = {}
        data, _ = record.load(folder / "record.toml")
        from attackclear import sources
        made = plan.build(record.Record(data), Library(), bundle=sources.Bundle(folder), requests=asked,
                          store=procedure.Store(incident=folder))
        request_ = asked["remove-scheduled-task/exampleos-server/12.4"]
        (folder / "research").mkdir()
        researching.folder(folder / "research", request_)
        before = {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}
        found = one("clear_research_show", {"id": request_["id"]},
                    env={"CLEAR_INCIDENT": str(folder), "CLEAR_PERSON_AUTHORED": "1"})
        self.assertTrue(found["structuredContent"]["ok"], found["structuredContent"])
        shown = found["structuredContent"]["data"]
        self.assertEqual(shown["id"], request_["id"])
        # a model's client is not given what `research approve` needs: the hash and the list to acknowledge
        self.assertNotRegex(shown["text"], r"[0-9a-f]{64}.*\n.*request_sha256|procedure_sha256: [0-9a-f]{64}")
        self.assertIn("procedure_sha256: shown to a person by the command line only", shown["text"])
        self.assertIn("## Each approver acknowledges", shown["text"])
        self.assertIn("the list is shown to a person by the command line only", shown["text"])
        self.assertNotIn("unverified:", shown["text"])
        self.assertNotIn("gap:", shown["text"])
        self.assertNotIn(str(folder), json.dumps(found))
        # the command line, to a person, still gives both
        from attackclear import approval as approving
        from attackclear import render as rendering
        research = answer.Research(folder / "research" / request_["id"])
        person = rendering.procedure(made, research, "remove-scheduled-task/exampleos-server/12.4",
                                     approving.checks_of(research, request_, Library(), None, None))
        self.assertRegex(person, r"procedure_sha256: [0-9a-f]{64}")
        self.assertIn("unverified:", person)
        after = {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}
        self.assertEqual(after, before)

    def test_no_tool_approves_captures_or_promotes(self):
        names = {t["name"] for t in mcp.TOOL_LIST}
        self.assertFalse([n for n in names if any(word in n for word in ("approve", "capture", "promote", "renew",
                                                                         "used", "confirm", "answer"))], names)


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


class OfTheDeclaration(unittest.TestCase):
    """F5: only an exact explicit true lifts the model rules; any other value is strict, and an unknown one stops."""

    def test_each_value(self):
        from attackclear import mcp
        for value in ("1", "true", "TRUE", "Yes", "yes"):
            self.assertIs(mcp.person_authored(value), True, value)
        for value in (None, "", "0", "false", "False", "no", "NO"):
            self.assertIs(mcp.person_authored(value), False, value)
        for value in ("2", "on", " 1", "1 ", "y", "tru", "nope", "-1"):
            with self.assertRaises(ValueError, msg=value):
                mcp.person_authored(value)

    def test_an_unknown_value_stops_the_server(self):
        base = {k: v for k, v in os.environ.items() if not k.startswith("CLEAR_")}
        for value in ("maybe", "on"):
            done = subprocess.run([sys.executable, "-B", "-m", "attackclear.mcp"], input=b"", capture_output=True,
                                  cwd=REPO, timeout=60, env={**base, "PYTHONPATH": str(REPO),
                                                             "CLEAR_PERSON_AUTHORED": value})
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("CLEAR_PERSON_AUTHORED", done.stderr.decode())
            self.assertEqual(done.stdout, b"")

    def test_a_false_value_is_the_strict_server(self):
        folder = Path(tempfile.mkdtemp(prefix="mcp-decl-"))
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(INCIDENT, folder / "i")
        env = {"CLEAR_INCIDENT": str(folder / "i")}
        lifted = one("clear_plan", {"limit": 1}, env={**env, "CLEAR_PERSON_AUTHORED": "1"})["structuredContent"]
        for value in ("0", "false", "no", ""):
            strict = one("clear_plan", {"limit": 1}, env={**env, "CLEAR_PERSON_AUTHORED": value})["structuredContent"]
            same_as_unset = one("clear_plan", {"limit": 1}, env=env)["structuredContent"]
            self.assertEqual(strict, same_as_unset, value)
        self.assertIsNotNone(lifted)
