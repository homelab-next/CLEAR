"""A folder with one invented text file, to a fitted plan, with no model: and the commands of docs/context.md and of the README run."""
import contextlib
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
from unittest import mock

from attackclear import cli, context, context_cli
from attackclear.library import Library

REPO = Path(__file__).resolve().parent.parent
PRIVATE = ("FAMILY_PRIVATE_DIR", "CLEAR_INCIDENT", "CLEAR_LEDGER", "CLEAR_SOURCES", "CLEAR_PERSON_AUTHORED")
SCENARIO = REPO / "attackclear" / "data" / "scenarios" / "phished-workstation"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k not in PRIVATE}
    with mock.patch.dict(os.environ, clean, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


def section(title, page="docs/context.md"):
    text = (REPO / page).read_text(encoding="utf-8")
    found = re.search(rf"(?ms)^## {title}$(.*?)(?=^## )", text)
    return found[1] if found else ""


def commands_of(said):
    found = [line.split("  #")[0].strip()
             for block in re.findall(r"(?ms)^```sh\n(.*?)^```", said) for line in block.splitlines()]
    return [c for c in found if c and not c.startswith("#")]


class EndToEnd(unittest.TestCase):
    def test_from_a_text_file_to_a_plan_with_the_context_named_and_no_model(self):
        folder = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            notes = Path(folder, "notes.txt")
            notes.write_text("Isolate the host from the network.\nTechnique T1053.005 was used.\n", encoding="utf-8")
            pack = Path(folder, "pack")
            self.assertEqual(run("context", "intake", str(pack), str(notes))[0], 0)
            found = json.loads(run("context", "candidates", str(pack), "--json")[1])["data"]["candidates"]
            self.assertIn("T1053.005", [c["value"] for c in found])
            made = json.loads(run("plan", str(SCENARIO), "--json", "--person-authored", "--context", str(pack))[1])
            self.assertEqual((made["context"]["fit"], made["context"]["used"]), ("generic", []))
            self.assertIn("approvers", {d["key"] for d in made["context"]["defaults"]})
            plain = json.loads(run("plan", str(SCENARIO), "--json", "--person-authored")[1])
            self.assertEqual([s["id"] for s in made["steps"]], [s["id"] for s in plain["steps"]])
            self.assertEqual(made["edges"], plain["edges"])
            # a person accepts an item; the plan then names it
            Path(pack, "context.toml").write_text(
                'schema = "library-context/1"\n[[inventory]]\nid = "inv-1"\norigin = "supplied"\n'
                'by = "person:a.rivera"\nbasis = "asserted"\nname = "fs-02"\nprotected = "yes"\n', encoding="utf-8")
            item = context.load(pack).items("inventory")[0]
            self.assertEqual(item["state"], "proposed")
            fitted = json.loads(run("plan", str(SCENARIO), "--json", "--person-authored", "--context", str(pack))[1])
            self.assertEqual([u["item"] for u in fitted["context"]["used"]], ["inv-1"])
            # proposed: what eradicates or restores is gated, and containment and evidence are not (F8)
            on = [s for s in fitted["steps"] if s["target"] == "device:fs-02"]
            self.assertEqual({s["gate"] for s in on if s["phase"] in ("eradicate", "restore")} | {"two-person"},
                             {"two-person"})
            self.assertFalse([s for s in on if s["phase"] in ("contain", "preserve") and s.get("target_protected")])
            row = {**context.acceptance(item, "person:test", "2026-12-06"), "item": "inv-1"}
            context_cli.append_acceptances(pack, [row])
            self.assertEqual(context.load(pack).items("inventory")[0]["state"], "accepted")
            kept = json.loads(run("plan", str(SCENARIO), "--json", "--person-authored", "--context", str(pack))[1])
            self.assertEqual({s["gate"] for s in kept["steps"] if s["target"] == "device:fs-02"}, {"two-person"})
        finally:
            shutil.rmtree(folder)


class Readme(unittest.TestCase):
    def test_every_command_of_the_section_runs_and_exits_zero(self):
        commands = commands_of(section("Bring what you have"))
        self.assertGreaterEqual(len(commands), 7)
        temporary = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            copy = Path(temporary) / "CLEAR"
            shutil.copytree(REPO / "attackclear", copy / "attackclear", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(REPO / "tests" / "fixtures" / "context" / "fit", copy / "tests" / "fixtures" / "context" / "fit")
            env = {k: v for k, v in os.environ.items() if k not in (*PRIVATE, "PYTHONPATH")}
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for command in commands:
                line = command.replace("python3 ", f"{sys.executable} ", 1) if command.startswith("python3 ") else command
                with self.subTest(command=command):
                    done = subprocess.run(["bash", "-c", line], cwd=copy, env=env, capture_output=True, text=True,
                                          timeout=120)
                    self.assertEqual(done.returncode, 0, done.stderr[-500:])
        finally:
            shutil.rmtree(temporary)

    def test_every_command_of_the_readme_runs_and_exits_zero(self):
        commands = commands_of(section("Try it", "README.md"))
        self.assertGreaterEqual(len(commands), 5)
        temporary = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            copy = Path(temporary) / "CLEAR"
            shutil.copytree(REPO / "attackclear", copy / "attackclear", ignore=shutil.ignore_patterns("__pycache__"))
            env = {k: v for k, v in os.environ.items() if k not in (*PRIVATE, "PYTHONPATH")}
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for command in commands:
                line = command.replace("python3 ", f"{sys.executable} ", 1) if command.startswith("python3 ") else command
                with self.subTest(command=command):
                    done = subprocess.run(["bash", "-c", line], cwd=copy, env=env, capture_output=True, text=True,
                                          timeout=240)
                    self.assertEqual(done.returncode, 0, done.stderr[-500:])
        finally:
            shutil.rmtree(temporary)

    def test_the_readme_has_its_sections_and_its_pages_exist(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for heading in ("Status", "Try it", "Commands", "What it does not do", "In the family", "Read more"):
            self.assertIn(f"## {heading}\n", text)
        for needle in ("Apache License 2.0", "unittest discover", "docs/family.md"):
            self.assertIn(needle, text)
        for page in re.findall(r"`(docs/[\w./-]+\.md)`", text):
            self.assertTrue((REPO / page).is_file(), page)

    def test_the_text_names_what_it_must(self):
        said = section("Bring what you have")
        for needle in ("--context", "FAMILY_PRIVATE_DIR", "docs/context.md", "context accept", "proposed", "clear/",
                       "--adopt plan", "context promote"):
            self.assertIn(needle, said)

    def test_the_public_text_holds_the_schemas_the_one_folder_layout_and_clears_files(self):
        text = (REPO / "docs" / "context.md").read_text(encoding="utf-8")
        for needle in (context.CONTEXT, context.BRIEF, context.PROPOSAL, "FAMILY_PRIVATE_DIR", "clear/binding.toml",
                       "clear/procedures/", "clear/sources.toml", "I52", "I53", "CLEAR_SOURCES"):
            self.assertIn(needle, text)

    def test_no_private_path_is_in_the_public_text(self):
        for name in ("README.md", "docs/context.md", "docs/usage.md", "docs/status.md", "docs/licences.md"):
            text = (REPO / name).read_text(encoding="utf-8")
            for word in ("/home/", "/dev/shm", "/tmp/"):
                self.assertNotIn(word, text, name)


if __name__ == "__main__":
    unittest.main()
