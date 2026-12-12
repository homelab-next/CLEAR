import tomllib
import unittest

from attackclear import tomlout

RECORD = {
    "schema": "clear-record/1",
    "id": "INC-0001",
    "author": "a person",
    "answers": {"active_harm": "unknown", "data_left": "no"},
    "device": [{"id": "d1", "hostname": "WS-0142", "ip": ["192.0.2.42"], "weak": False},
               {"id": "d2", "hostname": "FS-02", "ip": []}],
    "finding": [{"id": "f1", "kind": "logged-on", "about": ["u1", "d1"], "pid": 12}],
    "ignored": [],
}
HARD = ['a "quoted" word', "back\\slash", "two\nlines", "a\ttab", "control \x01 \x7f \x00 \r \b \f",
        "non-ASCII: é ☃ \U0001f600", "]] [[x]]", '"""', "", "'", "# not a comment", "trailing \\"]


class Dumps(unittest.TestCase):
    def test_a_record_comes_back_as_it_was(self):
        self.assertEqual(tomllib.loads(tomlout.dumps(RECORD)), RECORD)

    def test_awkward_strings(self):
        for text in HARD:
            value = {"a": text, "t": {"b": text}, "r": [{"c": [text, text]}]}
            with self.subTest(text=text):
                self.assertEqual(tomllib.loads(tomlout.dumps(value)), value)

    def test_a_scalar_after_a_table_stays_at_the_top(self):
        value = {"answers": {"a": "b"}, "id": "x", "device": [{"id": "d"}], "schema": "s"}
        self.assertEqual(tomllib.loads(tomlout.dumps(value)), value)

    def test_keys_keep_the_given_order(self):
        text = tomlout.dumps({"b": 1, "a": 2, "t": {"z": 1, "y": 2}})
        self.assertEqual([line.split(" ")[0] for line in text.splitlines() if "=" in line], ["b", "a", "z", "y"])

    def test_a_key_that_needs_quotes(self):
        value = {"a b": 1, "t.u": {"c d": "e"}, "r.s": [{"f": 1}]}
        self.assertEqual(tomllib.loads(tomlout.dumps(value)), value)

    def refused(self, value, key):
        with self.assertRaises(TypeError) as caught:
            tomlout.dumps(value)
        self.assertIn(key, str(caught.exception))

    def test_a_table_two_levels_deep(self):
        self.refused({"answers": {"inner": {"a": 1}}}, "inner")
        self.refused({"device": [{"inner": {"a": 1}}]}, "inner")

    def test_a_float_and_other_types(self):
        self.refused({"ratio": 1.5}, "ratio")
        self.refused({"t": {"ratio": 1.5}}, "ratio")
        self.refused({"nothing": None}, "nothing")
        self.refused({"mixed": ["a", 1]}, "mixed")
        self.refused({"half": [{"a": 1}, "b"]}, "half")
        self.refused({"lone": "\ud800"}, "lone")


class EveryWriter(unittest.TestCase):
    """The other places that write TOML text use the same quoting, so DEL and the rest read back."""

    NASTY = "a\x7fb\x00c\x1bd\ne\"f\\g"

    def test_the_author_line(self):
        from attackclear import draft
        self.assertEqual(tomllib.loads(draft.finalise('[plan]\nx = "y"\n', self.NASTY))["author"], self.NASTY)

    def test_the_acceptance_rows(self):
        import tempfile
        from pathlib import Path
        from attackclear import context_cli
        with tempfile.TemporaryDirectory() as folder:
            context_cli.append_acceptances(folder, [{"item": self.NASTY, "by": self.NASTY}])
            read = tomllib.loads((Path(folder) / "acceptances.toml").read_text(encoding="utf-8"))
        self.assertEqual(read["acceptance"][0]["item"], self.NASTY)

    def test_half_a_character_is_refused(self):
        with self.assertRaises(TypeError):
            tomlout.quote("a\ud800")


if __name__ == "__main__":
    unittest.main()
