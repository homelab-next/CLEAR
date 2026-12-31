import copy
import tempfile
import unittest
from pathlib import Path

from attackclear import checks
from attackclear.model import load_attack
from support import DATA, make_data

SKELETONS = load_attack(DATA)
ALL = ["Windows", "Linux", "macOS"]
ACTIONS = {
    "isolate-host": {"target": "device", "platforms": ["Windows", "Linux"]},
    "disable-account": {"target": "user", "platforms": ["Windows"]},
    "remove-scheduled-task": {"target": "persistence", "platforms": ["Windows"]},
    "settle-scope": {"target": "incident", "platforms": ALL},
}

# T1053.005 lists M1018, M1026, M1028 and M1047, and no M1043
GOOD = {
    "author": "writer-model",
    "residue": "A scheduled task, its definition and the program it starts.",
    "blind": "A task made and removed before the record begins.",
    "locate": ["T1059.001", "T1021.001"],
    "uses": [
        {"action": "isolate-host", "target": "device", "platform": "Windows", "why": "The task runs again.",
         "basis": "mitigation:M1018", "when": ["standing:observed", "answer:active_harm=yes", "function:server"]},
        {"action": "remove-scheduled-task", "target": "persistence:scheduled-task", "platform": "windows",
         "why": "It starts the program again.", "basis": "writer"},
        {"action": "disable-account", "target": "user", "platform": "Windows", "why": "It made the task.",
         "basis": "ref:sigma:abc-123", "when": ["type:admin", "answer:data_left=unknown", "standing:suspected"]},
    ],
    "implies": [{"finding": "compromised", "about": "device", "given": "standing:observed", "why": "Code ran."}],
    "harden": [{"mitigation": "M1026", "weakness": "Any account could make a task."}],
    "assess": [{"claim": "No task of that name is on the host."}],
}
PARENT = {
    "author": "writer-model", "residue": "Dumped credential material.", "blind": "Material already copied away.",
    "uses": [{"action": "settle-scope", "target": "incident", "platform": "Windows", "why": "Spread is unknown.",
              "basis": "writer"}],
    "triage": [{"if": "Process memory was read.", "then": "T1003.001"}],
}


def response(base=GOOD, drop=(), **changes):
    data = {**copy.deepcopy(base), **changes}
    return {k: v for k, v in data.items() if k not in drop}


def use(**changes):
    entry = {**GOOD["uses"][0], **changes}
    return response(uses=[{k: v for k, v in entry.items() if v is not None}])


def entry(table, **changes):
    row = {**GOOD[table][0], **changes}
    return response(**{table: [{k: v for k, v in row.items() if v is not None}]})


class Responses(unittest.TestCase):
    def problems(self, data, number="T1053.005"):
        return checks.response_problems(number, data, SKELETONS, ACTIONS)

    def named(self, data, text, number="T1053.005"):
        found = self.problems(data, number)
        self.assertTrue(any(text in p for p in found), f"{text}: {found}")

    def test_good_responses_pass(self):
        self.assertEqual(self.problems(GOOD), [])
        self.assertEqual(self.problems(PARENT, "T1003"), [])
        self.assertEqual(self.problems({"author": "w", "external": "Seen only from outside."}, "T1595"), [])

    def test_unknown_key_in_each_table(self):
        self.named(response(colour="red"), "colour")
        self.named(use(colour="red"), "colour")
        for table in ("implies", "harden", "assess"):
            self.named(entry(table, colour="red"), "colour")
        self.named(response(PARENT, triage=[{"if": "x", "then": "T1003.001", "colour": "red"}]), "colour", "T1003")

    def test_missing_required_keys(self):
        for key in ("author", "residue", "blind"):
            self.named(response(drop=(key,)), key)
        for key in ("action", "target", "platform", "why", "basis"):
            with self.subTest(key=key):
                self.named(use(**{key: None}), key)
        for table, keys in (("implies", ("finding", "about", "given", "why")), ("harden", ("mitigation", "weakness")),
                            ("assess", ("claim",))):
            for key in keys:
                with self.subTest(table=table, key=key):
                    self.named(entry(table, **{key: None}), key)

    def test_wrong_shapes_are_problems_not_errors(self):
        for key in ("uses", "implies", "harden", "assess", "triage"):
            self.named(response(**{key: "x"}), key)
        self.named(response(locate="T1059.001"), "locate")
        self.named(response(locate=[["T1059.001"]]), "locate")
        self.named(use(action=["isolate-host"]), "action")
        self.named(use(when="standing:observed"), "when")

    def test_unknown_action(self):
        self.named(use(action="reboot-host"), "reboot-host")

    def test_the_action_applies_to_another_kind(self):
        self.named(use(target="user"), "target")
        self.named(use(action="disable-account", target="incident"), "target")

    def test_target_syntax(self):
        for target in ("persistence", "persistence:nonsense", "technique", "host", "device:ws-0142"):
            with self.subTest(target=target):
                self.named(use(target=target), "target")

    def test_the_action_lacks_the_platform(self):
        self.named(use(action="disable-account", target="user", platform="Linux"), "disable-account")

    def test_platform_not_on_the_technique(self):
        self.named(use(platform="Linux"), "T1053.005 does not list")

    def test_conditions_that_never_hold_together(self):
        for when in (["answer:active_harm=unknown", "answer:active_harm=yes"], ["kind:recovery", "not-kind:recovery"],
                     ["answer:backups_clean=yes", "standing:observed", "answer:backups_clean=no"]):
            with self.subTest(when=when):
                self.named(use(when=when), "never hold together")
        for when in (["standing:observed", "answer:active_harm=yes"], ["standing:suspected", "standing:observed"],
                     ["answer:active_harm=yes", "answer:data_left=yes"], ["answer:data_left=yes"] * 2):
            with self.subTest(when=when):
                self.assertNotIn("never hold together", str(self.problems(use(when=when))))

    def test_what_is_due_after_the_harm_does_not_wait_for_it(self):
        def said(kind, when):
            actions = {name: {**row, "classes": [kind]} for name, row in ACTIONS.items()}
            return "may not wait for answer:active_harm=yes" in str(
                checks.response_problems("T1053.005", use(when=when), SKELETONS, actions))
        for kind in ("remove", "verify", "lift", "return", "handover"):
            with self.subTest(kind=kind):
                self.assertTrue(said(kind, ["answer:active_harm=yes"]))
                self.assertFalse(said(kind, ["standing:observed"]))
        self.assertFalse(said("contain", ["answer:active_harm=yes"]))

    def test_basis(self):
        for basis in ("mitigation:M1043", "mitigation:M0000", "ref:nowhere:x", "ref:sigma:", "analytic:AN1", "writer "):
            with self.subTest(basis=basis):
                self.named(use(basis=basis), "basis")
        self.assertEqual(self.problems(use(basis="ref:splunk:abc")), [])

    def test_locate(self):
        self.named(response(locate=["T9999"]), "T9999")
        self.named(response(locate=["t1059.001"]), "t1059.001")
        self.named(response(locate=["T1053.005"]), "locate")

    def test_when(self):
        for condition in ("standing:confirmed", "answer:active_harm", "answer:active_harm=maybe",
                          "answer:nonsense=yes", "function:toaster", "type:robot", "standing:observed ",
                          "not standing:observed", "strategy:contain-first"):
            with self.subTest(condition=condition):
                self.named(use(when=[condition]), "when")

    def test_implies_and_harden(self):
        self.named(entry("implies", finding="logged-on"), "finding")
        self.named(entry("implies", about="file"), "about")
        self.named(entry("implies", given="standing:confirmed"), "given")
        self.named(entry("harden", mitigation="M1043"), "M1043")

    def test_a_parent_with_entity_uses_needs_triage(self):
        data = response(PARENT, drop=("triage",), uses=[
            {"action": "isolate-host", "target": "device", "platform": "Windows", "why": "x", "basis": "writer"}])
        self.named(data, "triage", "T1003")
        self.assertEqual(self.problems(response(PARENT, drop=("triage",)), "T1003"), [])

    def test_triage_goes_to_a_sub_technique(self):
        for then in ("T1053.005", "T1003", "T9999"):
            self.named(response(PARENT, triage=[{"if": "x", "then": then}]), "then", "T1003")
        self.named(response(PARENT, triage=[{"then": "T1003.001"}]), "if", "T1003")

    def test_an_external_technique(self):
        base = {"author": "w", "external": "Seen only from outside."}
        for extra in ({"residue": "x"}, {"blind": "x"}, {"locate": []}, {"uses": []}):
            with self.subTest(extra=extra):
                self.named({**base, **extra}, "external", "T1595")
        self.named({"author": "w"}, "external", "T1595")
        self.named(response(external="x"), "external")

    def test_not_a_live_id(self):
        self.named(GOOD, "live", "T9999")

    def test_caps(self):
        for make, label in (
                (lambda t: response(residue=t), "residue"), (lambda t: response(blind=t), "blind"),
                (lambda t: use(why=t), "why"), (lambda t: entry("implies", why=t), "why"),
                (lambda t: entry("harden", weakness=t), "weakness"), (lambda t: entry("assess", claim=t), "claim")):
            with self.subTest(label=label):
                self.assertEqual(self.problems(make("a" * 600)), [])
                self.named(make("a" * 601), label)
        self.assertEqual(self.problems({"author": "w", "external": "a" * 600}, "T1595"), [])
        self.named({"author": "w", "external": "a" * 601}, "external", "T1595")
        self.assertEqual(self.problems(response(uses=[GOOD["uses"][0]] * 16)), [])
        self.named(response(uses=[GOOD["uses"][0]] * 17), "uses")
        self.assertEqual(self.problems(response(locate=["T1059.001"] * 12)), [])
        self.named(response(locate=["T1059.001"] * 13), "locate")

    def test_a_denied_term(self):
        self.named(response(residue="What Sysmon shows."), "sysmon")

    def test_a_command_line(self):
        text = "Run schtasks /delete -tn name"
        for data, label in ((response(residue=text), "residue"), (response(blind=text), "blind"),
                            (use(why=text), "why"), (entry("assess", claim=text), "claim")):
            with self.subTest(label=label):
                found = self.problems(data)
                self.assertTrue(any(label in p and "write what is done, not the command" in p for p in found), found)


ACTION = '''author = "writer-model"
title = "Isolate a host"
phase = "contain"
domain = "endpoint"
target = "device"
classes = ["contain"]
effect = "changes"
reversible = "yes"
rollback = "Reconnect the host."
approver = "system-owner"
do = "Cut the host off from the network."
breaks = "Whoever works on it."
verify = "No connection from it appears."
visible = true
platforms = ["Windows"]
'''
RESPONSE = '''author = "writer-model"
residue = "A task and its program."
blind = "Tasks removed before the record begins."

[[uses]]
action = "isolate-host"
target = "device"
platform = "Windows"
why = "The task runs again."
basis = "writer"
'''


class Check(unittest.TestCase):
    def test_a_sound_folder_is_clean_and_so_is_an_empty_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, actions={"isolate-host": ACTION}, responses={"T1053.005": RESPONSE})
            self.assertEqual(checks.check(data), [])
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp)
            (data / "responses").rmdir()
            self.assertEqual(checks.check(data), [])

    def test_each_fault_names_its_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, actions={"isolate-host": ACTION, "broken": "= ="},
                             responses={"T1053.005": RESPONSE, "T9999": RESPONSE, "t1003": RESPONSE})
            (data / "actions" / "notes.txt").write_text("x", encoding="utf-8")
            found = checks.check(data)
            for start in ("actions/broken.toml: not readable TOML", "actions/notes.txt:",
                          "responses/T9999.toml: not a live technique ID",
                          "responses/t1003.toml: not a live technique ID"):
                self.assertTrue(any(p.startswith(start) for p in found), f"{start}: {found}")
            self.assertEqual(len(found), 4, found)

    def test_a_response_naming_a_rejected_action_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, actions={"isolate-host": ACTION.replace('phase = "contain"\n', "")},
                             responses={"T1053.005": RESPONSE})
            found = checks.check(data)
            self.assertTrue(any(p.startswith("responses/T1053.005.toml:") and "isolate-host" in p for p in found),
                            found)

    def test_no_skeletons(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(checks.check(Path(tmp)), ["attack: no skeletons"])


if __name__ == "__main__":
    unittest.main()
