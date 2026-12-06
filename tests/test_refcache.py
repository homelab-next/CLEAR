"""tools/refcache: pins, the fetch, and the machine-readable sources. No test reaches a network."""
import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from attackclear import reference

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools" / "refcache"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "refcache"
EFFECTS = reference.load_effects()
CORE = {"platform": [{"name": n, "shells": ["other"]} for n in ("aws", "azure", "gcp", "windows")],
        "package": [{"platform": "aws", "name": "exsvc", "kinds": ["x"]},
                    {"platform": "azure", "name": "exsvc", "kinds": ["x"]},
                    {"platform": "gcp", "name": "exsvc", "kinds": ["x"]},
                    {"platform": "windows", "name": "Exampleshell.Management", "kinds": ["x"]}]}


def tool(name):
    spec = importlib.util.spec_from_file_location(f"refcache_{name}", TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def archive(files, extra=()):
    """A .tar.gz of {path: bytes} under one top folder, as a source host makes it, and its sha256."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(f"top-abc/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)
    data = buffer.getvalue()
    return data, hashlib.sha256(data).hexdigest()


class Indexers(unittest.TestCase):
    def cloud(self, provider, folder):
        module = tool("index_cloud")
        return module.build(FIXTURES / folder, provider, "pin-1", core=CORE, effects=EFFECTS)

    def names(self, index):
        out = {}

        def walk(entries, prefix):
            for e in entries:
                out[prefix + e["name"]] = e
                walk(e.get("sub", []), prefix + e["name"] + " ")
        walk(index["commands"], "")
        return out

    def test_a_model_with_three_operations_yields_three_commands_with_options_and_effects(self):
        index = self.cloud("aws", "aws")
        self.assertEqual(reference.index_problems(index), [])
        ops = self.names(index)["aws exsvc"]["sub"]
        self.assertEqual([o["name"] for o in ops], ["delete-thing", "describe-things", "put-thing-tag"])
        by = {o["name"]: o for o in ops}
        self.assertEqual([o["name"] for o in by["describe-things"]["options"]
                          if o["name"] in ("--thing-ids", "--dry-run", "--no-dry-run", "--starting-token")],
                         ["--dry-run", "--no-dry-run", "--starting-token", "--thing-ids"])
        self.assertTrue(next(o for o in by["describe-things"]["options"] if o["name"] == "--thing-ids")["takes_value"])
        self.assertFalse(next(o for o in by["describe-things"]["options"] if o["name"] == "--dry-run")["takes_value"])
        self.assertEqual((by["describe-things"]["effect"], by["describe-things"]["effect_by"]), ("read-only", "rule"))
        self.assertEqual(by["delete-thing"]["effect"], "destructive")
        self.assertEqual(by["put-thing-tag"]["effect"], "changes")
        self.assertNotIn("starting-token", [o["name"] for o in by["put-thing-tag"]["options"]])

    def test_a_model_that_is_not_shaped_as_one_is_skipped_not_a_crash(self):
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "aws"
            shutil.copytree(FIXTURES / "aws", root)
            path = root / "botocore" / "data" / "exsvc" / "2020-01-01" / "service-2.json"
            model = json.loads(path.read_text())
            model["shapes"]["DeleteThingRequest"]["members"] = ["ThingId"]
            model["shapes"]["DescribeThingsRequest"]["members"]["ThingIds"] = "not a dict"
            model["shapes"]["PutThingTagRequest"]["members"]["Tag"] = {"shape": ["not", "a", "name"]}
            model["operations"]["PutThingTag"]["input"] = ["not", "a", "dict"]
            path.write_text(json.dumps(model))
            index = tool("index_cloud").build(root, "aws", "pin-1", core=CORE, effects=EFFECTS)
        self.assertEqual(reference.index_problems(index), [])
        self.assertIn("delete-thing", [o["name"] for o in self.names(index)["aws exsvc"]["sub"]])

    def test_a_service_not_in_the_core_list_is_not_indexed(self):
        for provider, folder in (("aws", "aws"), ("azure", "azure"), ("gcp", "gcp")):
            text = json.dumps(self.cloud(provider, folder))
            self.assertIn("exsvc", text.lower())
            self.assertFalse([m for m in ("exother", "O_List", "Remove-ExOther", "exother.v1") if m in text], provider)

    def test_the_checker_reads_what_the_builder_wrote(self):
        index = self.cloud("aws", "aws")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, reference.slug(index["product"]))
            folder.mkdir()
            (folder / f"{reference.slug(index['version'])}.json").write_text(json.dumps(index))
            ref = reference.Reference(tmp)
            got = reference.check("aws exsvc describe-things --thing-ids {id} --dry-run", "aws", index["product"],
                                  index["version"], ref, EFFECTS)
            self.assertEqual((got["result"], got["effect"], got["effect_by"]), ("validated", "read-only", "rule"))
            got = reference.check("aws --region {region} exsvc delete-thing --thing-id {id}", "aws",
                                  index["product"], index["version"], ref, EFFECTS)
            self.assertEqual((got["result"], got["effect"]), ("validated", "destructive"))
            self.assertEqual(reference.check("aws exsvc describe-things --bogus", "aws", index["product"],
                                             index["version"], ref, EFFECTS)["result"], "unknown-option")

    def test_azure_and_gcp_models_give_their_api_operations_and_parameters(self):
        azure = self.names(self.cloud("azure", "azure"))
        self.assertEqual(reference.index_problems(self.cloud("azure", "azure")), [])
        self.assertEqual(azure["Things_List"]["effect"], "read-only")
        self.assertEqual(azure["Things_Delete"]["effect"], "destructive")
        self.assertEqual(azure["Things_Create"]["effect"], "changes")
        self.assertEqual([o["name"] for o in azure["Things_List"]["options"]], ["api-version", "filter"])
        gcp = self.names(self.cloud("gcp", "gcp"))
        self.assertEqual(gcp["exsvc.things.delete"]["effect"], "destructive")
        self.assertEqual(gcp["exsvc.things.parts.get"]["effect"], "read-only")
        self.assertEqual(gcp["exsvc.things.search"]["effect"], "read-only")
        self.assertEqual([o["name"] for o in gcp["exsvc.things.delete"]["options"]], ["force", "name"])

    def test_no_description_text_is_copied(self):
        for provider, folder in (("aws", "aws"), ("azure", "azure"), ("gcp", "gcp")):
            self.assertNotIn("PROSE", json.dumps(self.cloud(provider, folder)))
        self.assertNotIn("PROSE", json.dumps(tool("index_powershell").build(
            FIXTURES / "powershell", "7.4", core=CORE, effects=EFFECTS)))

    def test_a_cmdlet_page_yields_its_parameters_and_no_prose(self):
        index = tool("index_powershell").build(FIXTURES / "powershell", "7.4", core=CORE, effects=EFFECTS)
        self.assertEqual(reference.index_problems(index), [])
        by = {c["name"]: c for c in index["commands"]}
        self.assertEqual(sorted(by), ["Get-ExThing", "Stop-ExThing"])
        stop = by["Stop-ExThing"]
        self.assertEqual(stop["aliases"], ["kill-ex", "sxt"])
        self.assertEqual((stop["effect"], stop["effect_by"]), ("changes", "rule"))
        names = {o["name"]: o for o in stop["options"]}
        self.assertEqual(names["-Force"]["aliases"], ["-f", "-fo"])
        self.assertFalse(names["-Force"]["takes_value"])
        self.assertTrue(names["-Name"]["takes_value"])
        self.assertIn("-Verbose", names)
        self.assertEqual(by["Get-ExThing"]["effect"], "read-only")

    def test_output_is_byte_identical_on_two_runs(self):
        for provider, folder in (("aws", "aws"), ("azure", "azure"), ("gcp", "gcp")):
            self.assertEqual(json.dumps(self.cloud(provider, folder)), json.dumps(self.cloud(provider, folder)))
        a = tool("index_powershell").build(FIXTURES / "powershell", "7.4", core=CORE, effects=EFFECTS)
        self.assertEqual(json.dumps(a), json.dumps(tool("index_powershell").build(
            FIXTURES / "powershell", "7.4", core=CORE, effects=EFFECTS)))


class ManualPages(unittest.TestCase):
    def test_a_conventional_page_yields_its_options_and_a_free_form_one_is_unparsed(self):
        index = tool("index_man").build(FIXTURES / "man", "ExampleOS Server", "12.4", ["exutils", "absent"])
        self.assertEqual(reference.index_problems(index), [])
        by = {c["name"]: c for c in index["commands"]}
        self.assertEqual(index["unparsed"], ["exfree"])
        self.assertEqual(index["missing"], ["absent"])
        ls = by["exls"]
        self.assertEqual(ls["aliases"], ["exdir"])
        names = {o["name"] for o in ls["options"]}
        self.assertEqual(names, {"-a", "--color", "-w", "--sort"})
        self.assertFalse(next(o for o in ls["options"] if o["name"] == "--color")["takes_value"])
        self.assertTrue(next(o for o in ls["options"] if o["name"] == "-w")["takes_value"])
        self.assertTrue(next(o for o in ls["options"] if o["name"] == "--sort")["takes_value"])
        self.assertFalse(by["exfree"].get("options_known", True))
        self.assertNotIn("PROSE", json.dumps(index))

    def test_a_command_from_an_unparsed_page_is_not_checkable_never_unknown_option(self):
        index = tool("index_man").build(FIXTURES / "man", "ExampleOS Server", "12.4", ["exutils"])
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, "exampleos-server")
            folder.mkdir()
            (folder / "12.4.json").write_text(json.dumps(index))
            ref = reference.Reference(tmp)
            got = reference.check("exfree --yes", "posix", "ExampleOS Server", "12.4", ref, EFFECTS)
            self.assertEqual(got["result"], "not-checkable")
            self.assertEqual(reference.check("exls -a --sort name", "posix", "ExampleOS Server", "12.4", ref,
                                             EFFECTS)["result"], "validated")
            self.assertEqual(reference.check("exls --bogus", "posix", "ExampleOS Server", "12.4", ref,
                                             EFFECTS)["result"], "unknown-option")


class WindowsCommands(unittest.TestCase):
    def test_command_pages_give_commands_subcommands_and_switches(self):
        index = tool("index_wincmd").build(FIXTURES / "wincmd")
        self.assertEqual(reference.index_problems(index), [])
        by = {c["name"]: c for c in index["commands"]}
        self.assertEqual(sorted(by), ["exhelp", "exkill"])
        kill = by["exkill"]
        self.assertEqual({o["name"]: o["takes_value"] for o in kill["options"]},
                         {"/f": False, "/pid": True, "/s": True})
        self.assertEqual([(s["name"], [o["name"] for o in s["options"]]) for s in kill["sub"]], [("all", ["/q"])])
        self.assertFalse(by["exhelp"].get("options_known", True))
        self.assertEqual(index["unparsed"], ["exhelp"])
        self.assertNotIn("PROSE", json.dumps(index))


class Fetch(unittest.TestCase):
    def setUp(self):
        self.fetch = tool("fetch")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def pins(self, source, name="pins.toml"):
        lines = ["[[source]]"] + [f'{k} = "{v}"' if not isinstance(v, list) else
                                   f"{k} = [{', '.join(json.dumps(x) for x in v)}]" for k, v in source.items()]
        path = self.root / name
        path.write_text("\n".join(lines) + "\n")
        return path

    def source(self, files, sha=None, **more):
        data, digest = archive(files)
        (self.root / "a.tar.gz").write_bytes(data)
        return {"name": "ex", "repo": "example/ex", "commit": "a" * 40, "licence": "MIT", "licence_file": "LICENSE",
                "url": (self.root / "a.tar.gz").as_uri(), "sha256": digest if sha is None else sha,
                "keep": ["data/"], **more}

    def test_a_pinned_archive_is_fetched_and_its_licence_listed_as_found(self):
        pins = self.pins(self.source({"LICENSE": b"MIT License\n\nCopyright", "data/a.json": b"{}", "other/b": b"x"}))
        out = self.root / "out"
        self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local"])
        self.assertEqual((out / "_sources" / "ex" / "data" / "a.json").read_bytes(), b"{}")
        self.assertFalse((out / "_sources" / "ex" / "other").exists())
        text = (out / "LICENCES.md").read_text()
        self.assertIn("example/ex", text)
        self.assertIn("MIT License", text)

    def test_a_pin_whose_hash_does_not_match_is_refused_before_anything_is_written(self):
        pins = self.pins(self.source({"LICENSE": b"x", "data/a.json": b"{}"}, sha="0" * 64))
        out = self.root / "out"
        with self.assertRaises(SystemExit):
            self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local"])
        self.assertFalse(out.exists())

    def test_a_source_with_no_hash_is_refused_unless_it_is_being_recorded(self):
        pins = self.pins(self.source({"data/a.json": b"{}"}, sha=""))
        out = self.root / "out"
        with self.assertRaises(SystemExit):
            self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local"])
        self.assertFalse(out.exists())
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local", "--record"])
        # the hash is printed and nothing is written: an archive nobody verified is not put in the output folder
        self.assertRegex(stdout.getvalue(), r"ex \['[0-9a-f]{64}'\]")
        self.assertIn("pins of ex are empty", stderr.getvalue())
        self.assertFalse(out.exists())

    def test_what_a_hostile_archive_holds_is_not_written(self):
        link = tarfile.TarInfo("top-abc/data/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        data, digest = archive({"data/ok": b"1", "data/../../escape": b"2", "/abs": b"3", "data/big": b"x" * 5000,
                                "data/a\\b": b"4"}, extra=[link])
        (self.root / "h.tar.gz").write_bytes(data)
        pins = self.pins({"name": "ex", "repo": "example/ex", "commit": "a" * 40, "licence": "MIT",
                          "licence_file": "LICENSE", "url": (self.root / "h.tar.gz").as_uri(), "sha256": digest,
                          "keep": ["data/"], "max_file": "1000"})
        out = self.root / "out"
        self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local"])
        written = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
        self.assertIn("_sources/ex/data/ok", written)
        self.assertFalse([w for w in written if "escape" in w or "big" in w or "link" in w or "abs" in w])
        self.assertFalse((self.root / "escape").exists())
        self.assertFalse(list(out.rglob("a\\b")))

    def test_the_network_is_for_https_hosts_on_the_list_only(self):
        for url in ("http://codeload.github.com/x", "https://evil.example/x", "ftp://codeload.github.com/x"):
            with self.assertRaises(SystemExit):
                self.fetch.check_url(url, allow_local=False)
        self.fetch.check_url("https://codeload.github.com/o/r/tar.gz/" + "a" * 40, allow_local=False)

    def test_the_shipped_pins_are_sound(self):
        for source in self.fetch.read_pins(TOOLS / "pins.toml"):
            self.assertRegex(source["commit"], r"[0-9a-f]{40}")
            self.assertTrue(source["licence"])

    def test_only_one_source_by_name(self):
        pins = self.pins(self.source({"data/a.json": b"{}"}))
        out = self.root / "out"
        with self.assertRaises(SystemExit):
            self.fetch.main(["--pins", str(pins), "--out", str(out), "--allow-local", "--only", "nothing"])


class Hygiene(unittest.TestCase):
    def test_no_index_file_is_tracked_outside_the_fixtures(self):
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=REPO, capture_output=True,
                             text=True, check=True).stdout.splitlines()
        hits = []
        for name in out:
            path = REPO / name
            if name.endswith(".json") and not name.startswith("tests/fixtures/") and path.is_file():
                head = path.read_bytes()[:4000].decode("utf-8", "replace")
                if reference.SCHEMA in head:
                    hits.append(name)
        self.assertEqual(hits, [])

    def test_the_cache_folders_are_ignored(self):
        ignored = (REPO / ".gitignore").read_text()
        for line in ("reference-cache/", "_sources/"):
            self.assertIn(line, ignored)

    def test_the_package_imports_nothing_from_tools_and_only_fetch_has_a_network_import(self):
        import ast
        for path in (REPO / "attackclear").rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                self.assertFalse([n for n in names if n.split(".")[0] in ("tools", "refcache", "fetch")], path)
        for path in TOOLS.glob("*.py"):
            text = path.read_text()
            network = any(w in text for w in ("import urllib.request", "import http", "import socket", "import ssl"))
            self.assertEqual(network, path.name == "fetch.py", path.name)


if __name__ == "__main__":
    unittest.main()
