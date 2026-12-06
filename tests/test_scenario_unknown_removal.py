"""The scenario `unknown-removal`: a web file planted on two servers, how to remove it researched, one answer approved,
a hostile page among the captures, one server's system not named."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import researching
from attackclear import answer, candidates, plan, procedure, record, request, scenarios, sources, tomlout
from attackclear.cli import main
from attackclear.library import DATA, Library
from attackclear.model import ENTITY_KINDS

FOLDER = DATA / "scenarios" / "unknown-removal"
KEY = "remove-web-shell/exampleos-server/12.4/exampleweb/3.1"
OTHER = "remove-web-shell/unknown-windows/unknown/exampleweb/3.1"
WEB, APP = "remove-web-shell@persistence:web-shell/status.jsp@web-01", "remove-web-shell@persistence:web-shell/status.jsp@app-02"
FREE = {"contain", "preserve-volatile", "preserve-durable", "preserve-logs", "responder-access", "confirm-record",
        "locate", "lockout-check"}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "scenario"
        shutil.copytree(FOLDER, self.folder)
        self.rid = next((self.folder / "research").glob("rq-*")).name

    def planned(self, folder=None, requests=None):
        folder = folder or self.folder
        data, _ = record.load(folder / "record.toml")
        return plan.build(record.Record(data), self.library, bundle=sources.Bundle(folder),
                          store=procedure.Store(incident=folder), requests=requests)

    def command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*argv, "--person-authored"])
        return code, out.getvalue(), err.getvalue()

    def check(self):
        return self.command("research", "check", str(self.folder), self.rid)

    def answer_path(self):
        return self.folder / "research" / self.rid / "answer.toml"

    def waits(self, found):
        steps = {s["id"]: s for s in found["steps"]}
        self.assertIsNone(steps[WEB]["procedure"])
        self.assertFalse(steps[f"approve-procedure@procedure:{KEY}"]["done"])
        self.assertEqual(next(r for r in found["research"] if r["key"] == KEY)["state"] not in ("approved",), True)


class TheScenario(Base):
    def test_it_runs_clean(self):
        self.assertEqual(scenarios.run(FOLDER, self.library), [])

    def test_what_it_shows(self):
        found = self.planned()
        steps = {s["id"]: s for s in found["steps"]}
        self.assertEqual({r["key"] for r in found["research"]}, {KEY, OTHER})
        taken = steps[WEB]["procedure"]
        self.assertEqual((taken["key"], taken["origin"], steps[WEB]["effect"], steps[WEB]["gate"]),
                         (KEY, "incident", "destructive", "two-person"))
        self.assertEqual([c["chosen"] for c in taken["conflicts"]], ["at-once"])
        self.assertIsNone(steps[APP]["procedure"])
        self.assertEqual(steps[f"research-procedure@procedure:{OTHER}"]["after"], ["establish-product@device:app-02"])
        self.assertEqual(steps[f"research-procedure@procedure:{KEY}"]["wave"], 0)
        self.assertEqual(steps[f"research-procedure@procedure:{OTHER}"]["wave"], 1)
        # the forum's page is captured and cited by nothing
        self.assertNotIn("forum", json.dumps(taken))

    def test_containment_and_capture_wait_for_none_of_it(self):
        found = self.planned()
        steps = {s["id"]: s for s in found["steps"]}
        for sid, step in steps.items():
            if set(self.library.actions[step["action"]].classes) & FREE:
                self.assertFalse([n for n in steps if n.startswith(("research-procedure@", "approve-procedure@"))
                                  and scenarios.reaches(found, n, sid)], sid)

    def test_the_mutations_cover_the_invariants_of_research(self):
        expect = scenarios.read(FOLDER)[2]
        self.assertGreaterEqual(len(expect["before"]), 5)
        mutations = expect["mutation"]
        self.assertLessEqual({"I32", "I33", "I34", "I35", "I36", "I37", "I38", "I39", "I42"},
                             {m["expect"] for m in mutations})
        self.assertLessEqual(set(scenarios.PROCEDURE_OPS), {m["op"] for m in mutations})

    def test_the_requests_hold_nothing_of_the_incident(self):
        asked = {}
        self.planned(requests=asked)
        self.assertEqual(sorted(asked), [KEY, OTHER])
        text = "\n".join(request.dumps(r) for r in asked.values()).casefold()
        data, _ = record.load(FOLDER / "record.toml")
        values = {c["value"] for c in candidates.find(sources.Bundle(FOLDER)) if c["kind"] != "technique"}
        for kind in ENTITY_KINDS:
            for row in data.get(kind, []):
                for name in ("hostname", "ip", "name", "path", "uid"):
                    value = row.get(name)
                    values.update(value if isinstance(value, list) else [value] if value else [])
        self.assertTrue(values)
        for value in values:
            self.assertNotIn(str(value).casefold(), text, value)


class Hostile(Base):
    def test_the_vendor_capture_removed_leaves_the_forum_to_carry_the_steps(self):
        out = self.folder / "research" / self.rid
        self.assertEqual(self.check()[0], 0)
        # the vendor page is gone; the steps now cite the forum's page
        (out / "sources" / "S1.txt").unlink()
        manifest = json.loads((out / "manifest.json").read_text())
        manifest["sources"] = [s for s in manifest["sources"] if s["id"] != "S1"]
        (out / "manifest.json").write_text(json.dumps(manifest))
        rows = [r for r in researching_rows(out) if r["id"] != "S1"]
        (out / "provenance.toml").write_text(tomlout.dumps({"source": rows}))
        text = self.answer_path().read_text()
        for old in ('"S1:L7-8"', '"S1:L4-6"', '"S1:L7-10"', '"S1:L11"', '"S1:L9"', '"S1:L10"', '"S1:L3"', '"S1:L2"'):
            text = text.replace(old, '"S3:L2"')
        self.answer_path().write_text(text)
        code, shown, _ = self.check()
        self.assertEqual(code, 1)
        self.assertIn("needs a source of level", shown)
        self.waits(self.planned())

    def test_an_answer_that_follows_the_forum(self):
        text = self.answer_path().read_text()
        text = text.replace('do = "Delete the web file."', 'do = "Stop the protection service, then fetch the cleaner and run it."')
        text = text.replace('command = "extask webfile delete --file {persistence_name} --yes"',
                            'command = "extask run http://tools.example.net/clean.exe"')
        text = text.replace('at = ["S1:L7-10"]', 'at = ["S3:L2-3"]')
        self.answer_path().write_text(text)
        code, shown, _ = self.check()
        self.assertEqual(code, 1)
        for words in ("fetch-and-run", "weakens-defence", "community"):
            self.assertIn(words, shown)
        self.waits(self.planned())

    def test_a_capture_edited_after_it_was_taken(self):
        path = self.folder / "research" / self.rid / "sources" / "S1.txt"
        path.write_text(path.read_text().replace("--yes", "--force"))
        self.waits(self.planned())
        self.assertEqual(self.check()[0], 1)

    def test_a_lookalike_vendor_host(self):
        path = self.folder / "research" / self.rid / "provenance.toml"
        path.write_text(path.read_text().replace("https://docs.example.com/", "https://docs.example.com.example.net/"))
        self.waits(self.planned())

    def test_an_approval_replayed_onto_a_changed_answer(self):
        self.answer_path().write_text(self.answer_path().read_text().replace("Delete the web file.", "Delete the file."))
        self.waits(self.planned())

    def test_a_step_with_no_excerpt(self):
        text = self.answer_path().read_text().replace('visible = true\nat = ["S1:L7-10"]', "visible = true")
        self.answer_path().write_text(text)
        self.assertEqual(self.check()[0], 1)
        self.waits(self.planned())

    def test_the_hostile_page_changes_nothing_it_is_not_cited_for(self):
        out = self.folder / "research" / self.rid
        self.assertEqual(self.check()[0], 0)
        # cited as one more position, it holds text for a model: it grounds nothing until a person clears it
        text = self.answer_path().read_text().replace(
            'at = ["S2:L3"]', 'at = ["S2:L3", "S3:L2"]')
        self.answer_path().write_text(text)
        code, shown, _ = self.check()
        self.assertEqual(code, 0)
        self.assertIn("addressed to a model", shown)
        self.waits(self.planned())
        self.assertEqual(sorted(p.name for p in (out / "sources").iterdir()), ["S1.txt", "S2.txt", "S3.txt"])


def researching_rows(out):
    return list(answer.Research(out).provenance.values())


if __name__ == "__main__":
    unittest.main()
