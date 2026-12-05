import tempfile
import unittest

import example
from attackclear import derive, record
from attackclear.library import Library
from attackclear.model import ModuleRejected
from support import make_data

DUMP = """author = "writer-model"
residue = "Dumped credential material."
blind = "Material already copied away."

[[implies]]
finding = "credential-exposed"
about = "users-logged-on"
given = "standing:observed"
why = "Every session's credential was in memory."

[[implies]]
finding = "compromised"
about = "device"
given = "standing:suspected"
why = "The tool ran there."
"""


def finding(data, eid, **row):
    data["finding"].append({"id": eid, "basis": "cited", "at": ["S1:L1"], "standing": "probable", **row})


def made(change=None):
    data = example.record()
    if change:
        change(data)
    return record.Record(data)


class Contradictions(unittest.TestCase):
    def found(self, change=None):
        def clean(data):
            data["contradiction"] = []
            if change:
                change(data)
        return derive.contradictions(made(clean))

    def test_a_clean_record_has_none(self):
        self.assertEqual(self.found(), [])

    def test_confirmed_and_refuted(self):
        found = self.found(lambda d: finding(d, "f9", kind="compromised", about=["d1"], standing="refuted"))
        self.assertEqual([(c["id"], c["kind"], c["between"], c["entities"]) for c in found],
                         [("c:standing:f2+f9", "standing", ["f2", "f9"], ["device:ws-0142"])])
        # another technique refuted says nothing against this one
        self.assertEqual(self.found(lambda d: finding(d, "f9", kind="compromised", about=["d1"], standing="refuted",
                                                      technique="T1486")), [])

    def test_something_after_it_ended(self):
        def isolated(d):
            d["done"].append({"action": "isolate-host", "target": "d2", "time": "2026-03-03T10:42:00Z", "by": "a"})
        self.assertEqual([(c["id"], c["entities"]) for c in self.found(isolated)],
                         [("c:time:d2+f6", ["device:fs-02", "persistence:scheduled-task/\\exampleupdater@fs-02"])])

        def ended(d):
            finding(d, "f9", kind="compromised", about=["d2"], ends=True, time="2026-03-03T10:30:00Z")
        self.assertEqual([c["id"] for c in self.found(ended)], ["c:time:f5+f9", "c:time:f6+f9"])
        # a time whose zone is not known is not compared
        self.assertEqual(self.found(lambda d: d["done"].append(
            {"action": "isolate-host", "target": "d1", "time": "10:30", "time_precision": "local", "by": "a"})), [])

    def test_two_values_for_one_attribute(self):
        def two(d):
            d["device"][0]["uid"] = d["device"][1]["uid"] = "u-1"
            d["device"][0]["function"] = "workstation"
            d["user"].append({"id": "u9", "name": "M.Ortiz", "domain": "LAB", "type": "admin", "at": ["S1:L1"]})
            d["user"][0]["type"] = "person"
        self.assertEqual([c["id"] for c in self.found(two)], ["c:attribute:d1+d2", "c:attribute:u1+u9"])

    def test_what_the_record_lists(self):
        found = derive.contradictions(made())
        self.assertEqual([(c["id"], c["kind"]) for c in found], [("c:listed:d1+f5", "listed")])
        self.assertEqual(found[0]["entities"], ["device:fs-02", "device:ws-0142", "user:adm.kline"])
        self.assertIn("10:41", found[0]["why"])


class Implied(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, responses={"T1003.001": DUMP})
        self.library = Library(self.data)

    def found(self, change=None, kind="credential-exposed"):
        return [i for i in derive.implied(made(change), self.library) if i["kind"] == kind]

    def test_the_example(self):
        found = self.found()
        self.assertEqual([(i["id"], i["about"], i["standing"], i["basis"], i["from"]) for i in found],
                         [("i:credential-exposed:user:adm.kline:T1003.001", ["u2"], "probable", "inferred",
                           ["f2", "f4"]),
                          ("i:credential-exposed:user:m.ortiz:T1003.001", ["u1"], "probable", "inferred",
                           ["f2", "f3"])])
        self.assertEqual({i["rule"] for i in found}, {"T1003.001"})
        self.assertEqual(derive.implied(made(), self.library),
                         sorted(derive.implied(made(), self.library), key=lambda i: i["id"]))

    def test_a_refuted_logon_implies_nothing(self):
        found = self.found(lambda d: example.entry(d, "finding", "f4").update(standing="refuted"))
        self.assertEqual([i["about"] for i in found], [["u1"]])

    def test_what_is_confirmed_already_is_not_implied(self):
        found = self.found(lambda d: finding(d, "f9", kind="credential-exposed", about=["u2"], standing="confirmed"))
        self.assertEqual([i["about"] for i in found], [["u1"]])
        # the dump itself confirmed the device compromised
        self.assertEqual(self.found(kind="compromised"), [])

    def test_a_suspected_technique(self):
        def suspected(d):
            example.entry(d, "technique", "T1003.001")["standing"] = "suspected"
            example.entry(d, "finding", "f2")["standing"] = "suspected"
        self.assertEqual(self.found(suspected), [])
        self.assertEqual([i["standing"] for i in self.found(suspected, "compromised")], ["suspected"])

    def test_a_refuted_technique_implies_nothing(self):
        self.assertEqual(derive.implied(made(lambda d: example.entry(d, "finding", "f2").update(standing="refuted")),
                                        self.library), [])

    def test_a_rejected_response_is_not_passed_over(self):
        (self.data / "responses" / "T1003.001.toml").write_text('colour = "red"\n', encoding="utf-8")
        with self.assertRaises(ModuleRejected):
            derive.implied(made(), Library(self.data))


class Rest(unittest.TestCase):
    def test_earliest(self):
        self.assertEqual(derive.earliest(made()), "2026-03-03T10:12:44Z")
        self.assertIsNone(derive.earliest(made(lambda d: d.update(finding=[], technique=[]))))

        def earlier(d):
            finding(d, "f8", kind="compromised", about=["d1"], standing="suspected", time="2026-01-01T00:00:00Z")
            finding(d, "f9", kind="compromised", about=["d2"], time="09:00", time_precision="local")
            finding(d, "f10", kind="malicious", about=["e1"], time="2026-03-03T10:12:43.5Z")
        # one with no date could be earlier than all of them: nothing is then known to be a bound
        self.assertIsNone(derive.earliest(made(earlier)))

    def test_unknowns(self):
        def answered(d):
            d["answers"].update(data_left="no", data_left_by="a")
            d["unknown"] = [{"what": "Is adm.kline privileged?", "matters_for": "u2"}]
        found = derive.unknowns(made(answered), ["data_left", "active_harm", "backups_clean", "active_harm"])
        self.assertEqual([u["matters_for"] for u in found], ["active_harm", "backups_clean", "u2"])
        self.assertEqual([u["id"] for u in found][:2], ["u:active_harm", "u:backups_clean"])
        self.assertEqual(found, sorted(found, key=lambda u: u["id"]))
        with self.assertRaises(ValueError):
            derive.unknowns(made(), ["aliens"])

    def test_out_of_order_waits_for_the_rules(self):
        self.assertEqual(derive.out_of_order(made()), [])


if __name__ == "__main__":
    unittest.main()
