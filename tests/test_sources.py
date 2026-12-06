import json
import os
import tempfile
import unittest
from pathlib import Path

import example
from attackclear import sources
from attackclear.model import BadLocator


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def file(self, name, text):
        path = self.tmp / name
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
        return path

    def made(self, files, kinds=None, out="bundle"):
        sources.intake([self.file(n, t) for n, t in files.items()], self.tmp / out, kinds)
        return sources.Bundle(self.tmp / out)


class Sniff(unittest.TestCase):
    def test_each_kind(self):
        for data, kind in ((b'{"class_uid": 3002}', "ocsf"), (b'[{"class_uid": 3002}]', "ocsf"),
                           (b'{"class_uid": 1007}\n{"class_uid": 3002}\n', "ocsf"), (b'{"a": 1}\n{"a": 2}\n', "json"),
                           (b'[1, 2]', "json"),
                           # a hunt outcome confirms a compromise, so no file's content makes it one
                           (b'schema = "hunt-outcome/1"\ntechnique = "T1003"\n', "report"),
                           (b"a note\n", "report"), (b"12\n", "report"), (b'{"a": 1}\nnot json\n', "report"),
                           (b"[" * 100_000, "report"), (b"\xff\xfe\x00", "report")):
            with self.subTest(data=data[:40]):
                self.assertEqual(sources.sniff(data), kind)


class Intake(Base):
    def test_the_manifest(self):
        manifest = sources.intake(example.paths(), self.tmp / "a", example.KINDS)
        self.assertEqual(manifest["schema"], "clear-sources/1")
        self.assertEqual([(s["id"], s["name"], s["kind"], s["items"]) for s in manifest["sources"]],
                         [("S1", "helpdesk-note.txt", "report", 4), ("S2", "alert.json", "ocsf", 1),
                          ("S3", "fs02-security.log", "log", 4), ("S4", "hunt-T1003.001.toml", "hunt-outcome", 9)])
        self.assertEqual(sorted(p.name for p in (self.tmp / "a" / "sources").iterdir()),
                         ["S1.txt", "S2.json", "S3.log", "S4.toml"])
        sources.intake(example.paths(), self.tmp / "b", example.KINDS)
        self.assertEqual((self.tmp / "a" / "manifest.json").read_bytes(),
                         (self.tmp / "b" / "manifest.json").read_bytes())

    def test_a_hunt_outcome_only_when_it_is_declared_one(self):
        text = 'schema = "hunt-outcome/1"\ntechnique = "T1003"\n'
        self.assertEqual(self.made({"h.toml": text}, out="a").sources["S1"]["kind"], "report")
        self.assertEqual(self.made({"h.toml": text}, {"h.toml": "hunt-outcome"}, "b").sources["S1"]["kind"],
                         "hunt-outcome")

    def test_a_folder_that_is_not_empty_is_refused(self):
        (self.tmp / "out").mkdir()
        (self.tmp / "out" / "old").write_text("x")
        with self.assertRaises(ValueError):
            sources.intake([self.file("a.txt", "x\n")], self.tmp / "out")

    def test_a_link_or_a_folder_is_refused_and_nothing_is_written(self):
        good = self.file("a.txt", "x\n")
        (self.tmp / "link.txt").symlink_to(good)
        (self.tmp / "dir").mkdir()
        os.mkfifo(self.tmp / "pipe")
        for bad in ("link.txt", "dir", "pipe", "absent"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sources.intake([good, self.tmp / bad], self.tmp / "out")
                self.assertFalse((self.tmp / "out").exists())
        (self.tmp / "elsewhere").mkdir()
        (self.tmp / "out").symlink_to(self.tmp / "elsewhere")
        with self.assertRaises(ValueError):
            sources.intake([good], self.tmp / "out")

    def test_caps_reject(self):
        with self.assertRaisesRegex(ValueError, "big.txt"):
            sources.intake([self.file("big.txt", b"x" * (sources.MAX_SOURCE + 1))], self.tmp / "out")
        with self.assertRaisesRegex(ValueError, "many.txt"):
            sources.intake([self.file("many.txt", b"\n" * (sources.MAX_ITEMS + 1))], self.tmp / "out2")
        sources.intake([self.file("fits.txt", b"x" * sources.MAX_SOURCE)], self.tmp / "out3")

    def test_a_kind_that_cannot_be_is_refused(self):
        note = self.file("a.txt", "x\n")
        for kinds in ({"a.txt": "ocsf"}, {"a.txt": "memo"}, {"b.txt": "log"}):
            with self.subTest(kinds=kinds), self.assertRaises(ValueError):
                sources.intake([note], self.tmp / "out", kinds)

    def test_a_name_cannot_leave_the_bundle(self):
        bundle = self.made({"..evil": "x\n", "b.TXT!": "y\n"})
        self.assertEqual(sorted(p.name for p in (self.tmp / "bundle" / "sources").iterdir()), ["S1.evil", "S2.dat"])
        self.assertEqual(bundle.span("S2:L1"), "y")


class Locators(Base):
    def setUp(self):
        super().setUp()
        self.bundle = self.made({
            "a.txt": "".join(f"line {n}\r\n" for n in range(1, 61)),
            "b.json": json.dumps([{"class_uid": 1, "device": {"hostname": "WS-0142", "ip": "192.0.2.42"}},
                                  {"class_uid": 1, "a/b": {"~c": "x"}, "n": 5, "none": None,
                                   "by": {"192.0.2.7": True}}]),
            "c.jsonl": '{"a": "one"}\n{"a": "two"}\n',
            "d.json": '{"a": "only"}',
            "h.toml": 'schema = "hunt-outcome/1"\ntechnique = "T1003"\n'})

    def test_lines(self):
        self.assertEqual(self.bundle.span("S1:L2"), "line 2")
        self.assertEqual(self.bundle.span("S1:L2-4"), "line 2\nline 3\nline 4")
        self.assertEqual(self.bundle.span("S1:L11-60").count("\n"), 49)
        self.assertEqual(self.bundle.span("S5:L2"), 'technique = "T1003"')

    def test_records_and_pointers(self):
        self.assertEqual(self.bundle.value("S2:R1#/device/hostname"), "WS-0142")
        self.assertEqual(self.bundle.value("S2:R2#/a~1b/~0c"), "x")
        self.assertEqual(self.bundle.value("S2:R1#/device"), {"hostname": "WS-0142", "ip": "192.0.2.42"})
        self.assertEqual(self.bundle.span("S2:R1#/device"), "WS-0142\n192.0.2.42")
        # values, and keys that are data rather than names of fields
        self.assertEqual(self.bundle.span("S2:R2").split("\n"), ["1", "a/b", "~c", "x", "5", "192.0.2.7", "true"])
        self.assertEqual(self.bundle.value("S3:R2")["a"], "two")
        self.assertEqual(self.bundle.span("S4:R1"), "only")

    def test_items(self):
        self.assertEqual(list(self.bundle.items("S1"))[:2], [("S1:L1", "line 1"), ("S1:L2", "line 2")])
        self.assertEqual(list(self.bundle.items("S3")), [("S3:R1#/a", "one"), ("S3:R2#/a", "two")])
        found = dict(self.bundle.items("S2"))
        self.assertEqual(found["S2:R2#/a~1b/~0c"], "x")
        for locator, text in found.items():
            self.assertIn(text, self.bundle.span(locator))
        self.assertEqual(self.bundle.sources["S1"]["kind"], "report")

    def test_bad_locators_name_themselves(self):
        for locator in ("S1:L61", "S1:L0", "S1:L5-3", "S1:L1-51", "S1:L1-9999999999999", "S9:L1", "S1:R1", "S2:L1",
                        "S2:R3", "S2:R0", "S2:R1#/device/gone", "S2:R1#device", "S2:R1#/device/hostname/x",
                        "S2:R1#/class_uid/0", "S1:L1 ", "../x:L1", "S1:L1\n", "", "S1", "S01:L1"):
            with self.subTest(locator=locator), self.assertRaises(BadLocator) as caught:
                self.bundle.span(locator)
            self.assertIn(repr(locator)[1:-1][:20], str(caught.exception))
        for locator in ("S1:L1", "S2:R1#/gone", None, 7):
            with self.subTest(locator=locator), self.assertRaises(BadLocator):
                self.bundle.value(locator)
        with self.assertRaises(BadLocator):
            list(self.bundle.items("S9"))

    def test_a_span_over_the_cap_is_refused_not_cut(self):
        bundle = self.made({"long.txt": "x" * (sources.MAX_SPAN + 1) + "\n" + "y" * sources.MAX_SPAN + "\n"},
                           out="long")
        with self.assertRaises(BadLocator):
            bundle.span("S1:L1")
        self.assertEqual(len(bundle.span("S1:L2")), sources.MAX_SPAN)


class Reopen(Base):
    def setUp(self):
        super().setUp()
        self.made({"a.txt": "one\n"})
        self.folder = self.tmp / "bundle"

    def refused(self):
        with self.assertRaises(ValueError):
            sources.Bundle(self.folder)

    def test_a_changed_byte(self):
        (self.folder / "sources" / "S1.txt").write_bytes(b"onf\n")
        self.refused()

    def test_a_source_swapped_for_a_link(self):
        outside = self.file("outside.txt", "one\n")
        (self.folder / "sources" / "S1.txt").unlink()
        (self.folder / "sources" / "S1.txt").symlink_to(outside)
        self.refused()

    def test_the_sources_folder_swapped_for_a_link(self):
        (self.folder / "sources").rename(self.tmp / "moved")
        (self.folder / "sources").symlink_to(self.tmp / "moved")
        self.refused()

    def test_a_manifest_that_is_not_one(self):
        manifest = json.loads((self.folder / "manifest.json").read_text())
        entry = manifest["sources"][0]
        for bad in ({**entry, "id": "../S1"}, {**entry, "kind": "memo"}, {**entry, "name": 4},
                    {**entry, "sha256": "0" * 64}):
            with self.subTest(bad=bad):
                (self.folder / "manifest.json").write_text(json.dumps({**manifest, "sources": [bad]}))
                self.refused()
        for text in ("[]", "{", '{"schema": "other", "sources": []}',
                     json.dumps({**manifest, "sources": [entry, entry]})):
            with self.subTest(text=text):
                (self.folder / "manifest.json").write_text(text)
                self.refused()


if __name__ == "__main__":
    unittest.main()
