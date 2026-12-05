import unittest

from attackclear import checks

PLATFORMS = {"windows", "linux", "identity provider"}

GOOD = {
    "author": "writer-model",
    "title": "Isolate a host",
    "phase": "contain",
    "domain": "endpoint",
    "target": "device",
    "classes": ["contain", "attacker-visible", "temporary"],
    "effect": "changes",
    "reversible": "yes",
    "rollback": "Reconnect the host to the network.",
    "approver": "system-owner",
    "needs": ["A way to reach the host that does not use its own network."],
    "do": "Cut the host off from every network except the one responders use.",
    "breaks": "Everyone who works on the host or relies on a service it gives.",
    "verify": "No connection from the host appears except to the responders.",
    "visible": True,
    "visible_how": "The attacker's connection to the host drops.",
    "platforms": ["Windows", "Linux"],
}
LOOK = {
    "author": "writer-model", "title": "Copy volatile state", "phase": "preserve", "domain": "endpoint",
    "target": "device", "classes": ["preserve-volatile"], "effect": "read-only", "reversible": "yes",
    "approver": "forensics", "do": "Copy memory and the list of running processes.", "visible": False,
    "rollback": "Nothing is changed, so there is nothing to undo.", "platforms": ["Windows"],
}
# written text that is a command and not what is done
COMMANDS = ("$ stop the host", "# stop the host", "> stop the host", "First line.\n  $ second", "Run it -Force now",
            "Run it --all=yes", "list | sort", "first; second one", "Use `thing` here")


def action(base=GOOD, drop=(), **changes):
    data = {**base, **changes}
    return {k: v for k, v in data.items() if k not in drop}


class Actions(unittest.TestCase):
    def problems(self, data, name="isolate-host"):
        return checks.action_problems(name, data, PLATFORMS)

    def named(self, data, key):
        found = self.problems(data)
        self.assertTrue(any(key in p for p in found), f"{key}: {found}")

    def test_good_actions_pass(self):
        self.assertEqual(self.problems(GOOD), [])
        self.assertEqual(self.problems(LOOK), [])
        self.assertEqual(self.problems(action(target="incident")), [])
        self.assertEqual(self.problems(action(LOOK, target="technique")), [])

    def test_the_name(self):
        for name in ("ab", "Isolate-host", "1host", "a" * 41, "iso_late"):
            with self.subTest(name=name):
                self.assertTrue(any("id" in p for p in self.problems(GOOD, name)))
        self.assertEqual(self.problems(GOOD, "abc"), [])
        self.assertEqual(self.problems(GOOD, "a" * 40), [])

    def test_unknown_key(self):
        self.named(action(colour="red"), "colour")

    def test_missing_required_key(self):
        for key in ("author", "title", "phase", "domain", "target", "classes", "effect", "reversible", "approver",
                    "do", "visible", "platforms"):
            with self.subTest(key=key):
                self.named(action(drop=(key,)), key)

    def test_each_vocabulary(self):
        for key in ("phase", "domain", "target", "effect", "reversible", "approver"):
            for value in ("nonsense", 3, ["contain"], {"a": 1}):
                with self.subTest(key=key, value=value):
                    self.named(action(**{key: value}), key)
        for value in (["nonsense"], "contain", [], [["contain"]]):
            with self.subTest(classes=value):
                self.named(action(classes=value), "classes")

    def test_read_only_is_always_reversible(self):
        for value in ("partly", "no"):
            self.named(action(LOOK, reversible=value, rollback="x"), "reversible")

    def test_a_change_says_what_it_breaks_and_how_to_verify(self):
        for key in ("breaks", "verify"):
            for data in (action(drop=(key,)), action(**{key: ""}), action(effect="destructive", reversible="no",
                                                                           drop=(key,))):
                with self.subTest(key=key):
                    self.named(data, key)

    def test_rollback_unless_not_reversible(self):
        for value in ("yes", "partly"):
            self.named(action(reversible=value, drop=("rollback",)), "rollback")
        self.assertEqual(self.problems(action(reversible="no", drop=("rollback",))), [])

    def test_read_only_too_has_a_rollback_line(self):
        # it must be reversible "yes", and every action that is not "no" says how
        self.named(action(LOOK, drop=("rollback",)), "rollback")

    def test_destructive_is_not_reversible(self):
        self.named(action(effect="destructive", reversible="yes"), "reversible")
        self.assertEqual(self.problems(action(effect="destructive", reversible="partly")), [])

    def test_a_destroying_class_is_not_read_only(self):
        for name in ("destroys-volatile", "destroys-disk"):
            self.named(action(LOOK, classes=[name]), "classes")

    def test_attacker_visible_says_how(self):
        self.named(action(visible=False), "visible")
        self.named(action(drop=("visible_how",)), "visible_how")
        self.named(action(visible="yes"), "visible")

    def test_platforms(self):
        self.named(action(platforms=["Windows", "Amiga"]), "platforms")
        self.named(action(platforms=[]), "platforms")
        self.named(action(platforms="Windows"), "platforms")
        self.named(action(platforms=[1]), "platforms")

    def test_each_cap(self):
        caps = {"title": 80, "do": 600, "breaks": 400, "verify": 400, "rollback": 400, "visible_how": 300,
                "author": 100}
        for key, cap in caps.items():
            with self.subTest(key=key):
                self.assertEqual(self.problems(action(**{key: "a" * cap})), [])
                self.named(action(**{key: "a" * (cap + 1)}), key)
        self.assertEqual(self.problems(action(needs=["a" * 200] * 6)), [])
        self.named(action(needs=["a" * 201]), "needs")
        self.named(action(needs=["a"] * 7), "needs")
        self.named(action(needs="a"), "needs")
        self.named(action(needs=[1]), "needs")

    def test_a_denied_term_anywhere(self):
        for key in ("title", "do", "breaks"):
            self.named(action(**{key: "Ask Splunk about it."}), "splunk")
        self.named(action(needs=["Wazuh access."]), "wazuh")

    def test_a_command_line(self):
        for key in ("do", "verify", "rollback"):
            for text in COMMANDS:
                with self.subTest(key=key, text=text):
                    found = self.problems(action(**{key: text}))
                    self.assertTrue(any(key in p and "write what is done, not the command" in p for p in found), found)

    def test_ordinary_prose_is_not_a_command(self):
        text = "Open an out-of-band channel, then re-check the host's sign-in records."
        self.assertEqual(self.problems(action(do=text, verify=text, rollback=text)), [])


if __name__ == "__main__":
    unittest.main()
