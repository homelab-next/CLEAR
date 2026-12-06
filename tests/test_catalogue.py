"""`clearplan catalogue --json`: CLEAR's responses and actions as a library-catalogue/1 another library reads."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackclear import __version__, catalogue, contract
from attackclear.cli import main
from attackclear.library import DATA, Library

REPO = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
SIBLING = REPO.parent / "Strat2Task"


def clearplan(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class Shipped(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, cls.out, cls.err = clearplan("catalogue", "--json")
        cls.found = json.loads(cls.out)

    def test_it_is_served_whole(self):
        self.assertEqual((self.code, self.err), (0, ""))

    def test_the_top_keys(self):
        self.assertEqual(sorted(self.found), ["content_sha256", "items", "library", "schema", "version", "vocab"])
        self.assertEqual((self.found["schema"], self.found["library"], self.found["version"]),
                         ("library-catalogue/1", "clear", __version__))

    def test_every_item_has_the_keys_and_a_plain_id(self):
        ids = [item["id"] for item in self.found["items"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 50)
        for item in self.found["items"]:
            self.assertLessEqual({"id", "kind", "title", "sections", "status", "sha256"}, set(item))
            self.assertRegex(item["id"], TOKEN)
            self.assertIn(item["kind"], ("response", "action"))
            self.assertIsInstance(item["sections"], list)
            self.assertRegex(item["sha256"], r"[0-9a-f]{64}")

    def test_the_kinds(self):
        library = Library()
        actions = {i["id"]: i for i in self.found["items"] if i["kind"] == "action"}
        self.assertEqual(set(actions), set(library.actions))
        for name, item in actions.items():
            self.assertEqual(item["action_effect"], library.actions[name].effect)
            self.assertEqual(item["reversible"], library.actions[name].reversible)
            self.assertEqual(item["sections"], [])
            self.assertIn(item["status"], ("drafted", "reviewed"))
            self.assertEqual(item["sha256"], library.actions[name].sha256)
        responses = {i["id"]: i for i in self.found["items"] if i["kind"] == "response"}
        written = {p.stem for p in (DATA / "responses").glob("*.toml")}
        self.assertEqual(set(responses), written)
        item = responses["T1003.001"]
        self.assertEqual(item["status"], {"windows": "drafted"})
        self.assertEqual(item["response_sha256"], library.technique("T1003.001").response.sha256)
        self.assertIn("summary", item["sections"])
        self.assertIn("uses", item["sections"])
        self.assertNotIn("action_effect", item)

    def test_two_runs_give_the_same_bytes(self):
        self.assertEqual(clearplan("catalogue", "--json")[1], self.out)

    def test_content_sha256_verifies(self):
        body = {k: v for k, v in self.found.items() if k not in ("content_sha256", "taken")}
        self.assertEqual(contract.sha256(body), self.found["content_sha256"])

    def test_taken_only_with_a_date_and_outside_the_hash(self):
        code, out, _ = clearplan("catalogue", "--json", "--date", "2026-12-05")
        dated = json.loads(out)
        self.assertEqual((code, dated["taken"]), (0, "2026-12-05"))
        self.assertEqual(dated["content_sha256"], self.found["content_sha256"])
        self.assertEqual(clearplan("catalogue", "--json", "--date", "yesterday")[0], 2)

    def test_json_must_be_asked_for(self):
        self.assertEqual(clearplan("catalogue")[0], 2)

    def test_nothing_of_the_machine(self):
        for secret in (str(Path.home()), str(REPO)):
            self.assertNotIn(secret, self.out)
        self.assertNotIn("\\u", self.out.replace("\\u2", ""))   # ASCII, so no locale changes the bytes

    @unittest.skipUnless(SIBLING.is_dir(), "Strat2Task is not beside this repository")
    def test_strat2task_reads_it(self):
        """Its reader, run read-only, takes the snapshot with every key it does not know ignored."""
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp, "clear.json")
            saved.write_text(self.out, encoding="utf-8")
            code = ("import json, sys\nfrom strat2task import catalogue\n"
                    "data = json.load(open(sys.argv[1], encoding='utf-8'))\n"
                    "assert catalogue.problems(data) == [], catalogue.problems(data)\n"
                    "read = catalogue.Catalogue(data)\n"
                    "assert read.library == 'clear' and read.item('isolate-host')['action_effect'] == 'changes'\n"
                    "assert read.item('T1003.001')['status'] == {'windows': 'drafted'}\n"
                    "print(len(read.titles()))\n")
            done = subprocess.run([sys.executable, "-B", "-c", code, str(saved)], capture_output=True, text=True,
                                  cwd=tmp, timeout=120,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(SIBLING)})
            self.assertEqual((done.returncode, done.stderr), (0, ""))
            self.assertEqual(int(done.stdout), len(self.found["items"]))


class Folders(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name) / "data"
        shutil.copytree(DATA, self.data)

    def test_a_rejected_action_and_response_are_named_and_left_out_with_exit_3(self):
        (self.data / "actions" / "isolate-host.toml").write_text("not = [toml", encoding="utf-8")
        (self.data / "responses" / "T1041.toml").write_text("not = [toml", encoding="utf-8")
        code, out, err = clearplan("--data", str(self.data), "catalogue", "--json")
        found = json.loads(out)
        ids = {i["id"] for i in found["items"]}
        self.assertEqual(code, 3)
        self.assertNotIn("isolate-host", ids)
        self.assertNotIn("T1041", ids)
        self.assertIn("isolate-host", err)
        self.assertIn("T1041", err)
        body = {k: v for k, v in found.items() if k != "content_sha256"}
        self.assertEqual(contract.sha256(body), found["content_sha256"])

    def test_a_review_changes_the_status_and_the_hash_of_one_item_only(self):
        _, before, _ = clearplan("--data", str(self.data), "catalogue", "--json")
        name = "isolate-host"
        sha = Library(self.data).action(name).sha256
        records = self.data / "records" / "actions"
        records.mkdir(parents=True)
        (records / f"{name}.toml").write_text(
            f'[[review]]\nsha256 = "{sha}"\nreviewer = "someone-else"\ndate = "2026-01-02"\nverdict = "pass"\n'
            'notes = "Read."\n', encoding="utf-8")
        _, after, _ = clearplan("--data", str(self.data), "catalogue", "--json")
        was, now = ({i["id"]: i for i in json.loads(t)["items"]} for t in (before, after))
        self.assertEqual(now[name]["status"], "reviewed")
        self.assertEqual({k for k in now if now[k] != was[k]}, {name})


if __name__ == "__main__":
    unittest.main()
