"""Trust levels, computed from the host of a capture (design 7.6): what a researcher says counts for nothing."""

import copy
import tempfile
import unittest
from pathlib import Path

import researching
from attackclear import answer, checks, request, trust
from attackclear.library import Library


def web(url, **more):
    return {"id": "S1", "url": url, **more}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library()
        cls.asked = researching.asked(cls.library)
        cls.least = request.load_rules(cls.library.data_dir)["least"]
        cls.table = trust.load_table(cls.library.data_dir)

    def of(self, url, vendor="examplesoft", table=None):
        return trust.level(web(url), table or self.table, vendor)


class Levels(Base):
    def test_the_shipped_table(self):
        self.assertEqual(checks.check(self.library.data_dir), [])
        self.assertEqual(self.of("https://docs.example.com/a"), "vendor")
        self.assertEqual(self.of("https://DOCS.Example.COM/a"), "vendor")
        self.assertEqual(self.of("https://docs.example.com/a", "othersoft"), "established")
        self.assertEqual(self.of("https://docs.example.com/a", None), "established")
        self.assertEqual(self.of("https://cert.example.org/a"), "authority")
        self.assertEqual(self.of("https://lab.example.net/a"), "established")
        self.assertEqual(self.of("https://forum.example.org/a"), "community")

    def test_a_lookalike_vendor_host(self):
        for url in ("https://evildocs.example.com/a", "https://docs.example.com.example.net/a",
                    "https://docs-example.com/a", "https://docs.example.co/a", "https://example.com/docs.example.com"):
            self.assertEqual(self.of(url), "community", url)
        for url in ("https://docs.example.com@forum.example.org/a", "https://dоcs.example.com/a",
                    "http://docs.example.com/a", "https://192.0.2.9/a"):
            self.assertEqual(self.of(url), "refused", url)

    def test_refused(self):
        for url in ("https://short.example.net/x", "https://a.paste.example.org/x",
                    "https://docs.example.com/search?q=task", "https://docs.example.com/a?query=task"):
            self.assertEqual(self.of(url), "refused", url)

    def test_a_private_table_is_read_after_the_shipped_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.toml"
            path.write_text('[[host]]\nsuffix = "forum.example.org"\nlevel = "established"\nadded_by = "j.doe"\n'
                            'added = "2026-03-01"\n[[deny]]\nsuffix = "lab.example.net"\nwhy = "No longer."\n')
            table = trust.load_table(self.library.data_dir, path)
            self.assertEqual(self.of("https://forum.example.org/a", table=table), "established")
            self.assertEqual(self.of("https://lab.example.net/a", table=table), "refused")
            for text in ('[[host]]\nsuffix = "com"\nlevel = "vendor"\nvendor = "x"\nadded_by = "a"\n'
                         'added = "2026-03-01"\n',
                         '[[host]]\nsuffix = "a.example.com"\nlevel = "local"\nadded_by = "a"\nadded = "2026-03-01"\n',
                         '[[host]]\nsuffix = "a.example.com"\nlevel = "authority"\n', "x = 1\n"):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    trust.load_table(self.library.data_dir, path)


class Needed(Base):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.answer = researching.answered(self.asked)

    def lines(self, change=None, urls=None, captures=None, publishers=None):
        found = copy.deepcopy(self.answer)
        if change:
            change(found)
        rows = researching.provenance()
        for sid, url in (urls or {}).items():
            rows[int(sid[1]) - 1]["url"] = url
        self.tmp = self.tmp / "n"
        out = researching.folder(self.tmp, self.asked, found, captures=captures, rows=rows)
        return trust.problems(answer.Research(out), self.asked, self.table, self.least)

    def test_the_fixture(self):
        self.assertEqual(self.lines(), [])

    def test_a_changing_step_from_the_forum(self):
        found = self.lines(lambda a: a["step"][1].update(at=["S3:L2"], effect="changes", reversible="yes"))
        self.assertEqual(len([p for p in found if p.startswith("step 2")]), 1, found)

    def test_a_vendor_span_beside_the_forum_does_not_carry_the_command(self):
        # the command is the forum's; the vendor line cited with it says nothing of it
        found = self.lines(lambda a: a["step"][1].update(at=["S3:L2", "S1:L9"]))
        self.assertTrue([p for p in found if p.startswith("step 2")], found)

    def test_two_established_publishers(self):
        page = "Run extask remove --name <name> --yes on ExampleOS Server 12.4.\n"
        urls = {"S2": "https://lab.example.net/a", "S3": "https://lab.example.net/b"}
        two = lambda a: a["step"][1].update(at=["S2:L1", "S3:L1"], effect="changes", reversible="yes")
        captures = {"authority.txt": page + "one\n", "forum.txt": page + "two\n"}
        # the same host twice is one publisher
        action = dict(self.asked["action"], reversible="yes", effect="changes")
        self.asked = dict(self.asked, action=action)
        self.assertTrue([p for p in self.lines(two, urls, captures) if p.startswith("step 2")])
        table = copy.deepcopy(self.table)
        table["host"].append({"suffix": "notes.example.net", "level": "established"})
        self.table = table
        urls["S3"] = "https://notes.example.net/b"
        self.assertEqual([p for p in self.lines(two, urls, captures) if p.startswith("step 2")], [])
        del self.asked, self.table

    def test_an_irreversible_step_from_an_authority(self):
        page = "For ExampleOS Server 12.4 run extask remove --name <name> --yes\n"
        found = self.lines(lambda a: a["step"][1].update(at=["S2:L1"]), captures={"authority.txt": page})
        self.assertEqual([p for p in found if p.startswith("step 2")], [])
        # an answer that calls it harmless does not lower what the action needs
        found = self.lines(lambda a: a["step"][1].update(at=["S3:L3"], effect="changes", reversible="yes"))
        self.assertTrue([p for p in found if p.startswith("step 2")], found)

    def test_a_command_called_read_only_is_not_taken_from_the_forum(self):
        found = self.lines(lambda a: a["step"][0].update(command="extask remove --name {persistence_name} --yes",
                                                          at=["S3:L2"]))
        self.assertTrue([p for p in found if p.startswith("step 1")], found)

    def test_a_refused_source_cited_anywhere(self):
        found = self.lines(urls={"S2": "https://paste.example.org/x"})
        self.assertEqual(len(found), 1, found)
        self.assertIn("S2", found[0])

    def test_a_tool_is_the_vendors_with_its_hash(self):
        digest = "ab" * 32
        tool = {"text": "The task viewer of the vendor.", "tool": "extask", "hash": digest, "at": ["S3:L1"]}
        self.assertTrue(self.lines(lambda a: a["prerequisite"].append(tool)))
        tool["at"] = ["S1:L3"]      # the vendor's, but it publishes no hash there
        self.assertTrue(self.lines(lambda a: a["prerequisite"].append(tool)))


if __name__ == "__main__":
    unittest.main()
