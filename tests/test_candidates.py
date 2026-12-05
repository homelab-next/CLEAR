import tempfile
import time
import unittest
from pathlib import Path

import example
from attackclear import candidates, sources


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def made(self, files):
        paths = []
        for name, text in files.items():
            paths.append(self.tmp / name)
            paths[-1].write_text(text, encoding="utf-8")
        out = self.tmp / f"bundle{len(list(self.tmp.iterdir()))}"
        sources.intake(paths, out, {name: "hunt-outcome" for name in files if name == "h.toml"})
        return sources.Bundle(out)

    def values(self, text):
        return {(c["kind"], c["value"]) for c in candidates.find(self.made({"a.txt": text}))}


class Example(Base):
    def setUp(self):
        super().setUp()
        self.bundle = example.bundle(self.tmp / "b")
        self.found = candidates.find(self.bundle)
        self.by_value = {c["value"]: c for c in self.found}

    def test_what_is_found(self):
        for value, kind in (("192.0.2.42", "ipv4"), ("203.0.113.50", "ipv4"), ("updates.example.net", "domain"),
                            ("T1059.001", "technique"), ("T1003.001", "technique"),
                            (r"C:\ProgramData\exupd\exupd.exe", "windows-path"), ("m.ortiz", "domain"),
                            ("adm.kline", "domain")):
            with self.subTest(value=value):
                self.assertEqual(self.by_value.get(value, {}).get("kind"), kind)

    def test_what_is_not(self):
        for value in ("exupd.exe", "powershell.exe", "winword.exe", "1" * 64):
            self.assertNotIn(value, self.by_value)
        self.assertEqual([c for c in self.found if c["kind"] == "sha256"], [])

    def test_first_place_and_count(self):
        self.assertEqual(self.by_value["192.0.2.42"], {"kind": "ipv4", "value": "192.0.2.42",
                                                       "at": "S2:R1#/device/ip", "count": 2})
        path = self.by_value[r"C:\ProgramData\exupd\exupd.exe"]
        self.assertEqual((path["at"], path["count"]), ("S3:L2", 2))
        for candidate in self.found:
            self.bundle.span(candidate["at"])

    def test_the_same_again_and_sorted(self):
        self.assertTrue(self.found)
        self.assertEqual(candidates.find(self.bundle), self.found)
        self.assertEqual(self.found, sorted(self.found, key=lambda c: (c["kind"], c["value"], c["at"])))


class Patterns(Base):
    def test_refang(self):
        self.assertEqual(candidates.refang("hxxps[:]//a[.]example(.)com b[at]example[.]org HXXP://x"),
                         "https://a.example.com b@example.org http://x")
        self.assertIn(("ipv4", "203.0.113.50"), self.values("seen 203.0.113[.]50 twice"))

    def test_addresses(self):
        found = self.values("999.1.1.1 192.0.2.7:443 1.2.3 2001:DB8::7 at 10:41:07 mac 00:00:5e:00:53:01 f::g")
        self.assertEqual(found, {("ipv4", "192.0.2.7"), ("ipv6", "2001:db8::7")})

    def test_urls_and_mail_hide_their_own_host_only(self):
        found = self.values("get https://cdn.example.org/a/b.dll. then mail Bob@Mail.Example.com, not.\n")
        self.assertEqual(found, {("url", "https://cdn.example.org/a/b.dll"), ("email", "bob@mail.example.com")})
        self.assertIn(("domain", "cdn.example.org"), self.values("https://cdn.example.org/x and cdn.EXAMPLE.org."))

    def test_hashes_and_techniques(self):
        found = self.values(f"{'A' * 32} {'b' * 40} {'c' * 64} {'d' * 48} T1486, XT1486 T14860")
        self.assertEqual(found, {("md5", "a" * 32), ("sha1", "b" * 40), ("sha256", "c" * 64), ("technique", "T1486")})

    def test_paths(self):
        found = self.values(r'ran "C:\Program Files (x86)\Ex\run.exe" -x; D:\a\b.exe as LAB\bob; \\FS-02\share\x '
                            "and /var/tmp/.x/run, 10/12 and a/b")
        self.assertEqual(found, {("windows-path", r"C:\Program Files (x86)\Ex\run.exe"),
                                 ("windows-path", r"D:\a\b.exe"), ("windows-path", r"\\FS-02\share\x"),
                                 ("unix-path", "/var/tmp/.x/run")})

    def test_a_plan_hash_is_left_out_only_where_it_is_the_plan_hash(self):
        digest = "e" * 64
        hunt = f'schema = "hunt-outcome/1"\nplan_sha256 = "{digest}"\n'
        self.assertEqual(candidates.find(self.made({"h.toml": hunt})), [])
        self.assertEqual([c["kind"] for c in candidates.find(self.made({"h.toml": hunt, "n.txt": digest + "\n"}))],
                         ["sha256"])

    def test_hostile_text_does_not_take_long(self):
        for text in ("a." * 200_000, "a" * 400_000, "http://" * 50_000, "C:\\" * 50_000, "/a" * 100_000,
                     "a@" * 100_000, "1." * 100_000, ":" * 200_000, "C:\\" + "a " * 100_000, "x-" * 200_000):
            start = time.monotonic()
            candidates.find(self.made({"a.txt": text}))
            self.assertLess(time.monotonic() - start, 5, text[:20])


if __name__ == "__main__":
    unittest.main()
