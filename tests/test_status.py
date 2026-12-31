import tempfile
import unittest

from attackclear import status
from attackclear.library import Library
from attackclear.model import UnknownAction
from support import ACTIONS, EXTERNAL, RESPONSE, TRIAGE, make_data

BINDING = """[action.isolate-host]
how = "Press the invented cut-off button."
approver = "platform team"
automated = false
"""
NUMBER = "T1053.005"


def review(sha, reviewer="second-model", verdict="pass", date="2026-12-01"):
    return (f'[[review]]\nsha256 = "{sha}"\nreviewer = "{reviewer}"\ndate = "{date}"\nverdict = "{verdict}"\n'
            'notes = ""\n')


def run(sha, binding_sha, binding="lab", platform="Windows", date="2026-12-02", removed="true",
        residue="false", broke="false", rollback="yes"):
    return (f'[[test]]\nsha256 = "{sha}"\nplatform = "{platform}"\nbinding = "{binding}"\n'
            f'binding_sha256 = "{binding_sha}"\ndata_build = "20.1"\nrunner = "a person"\ndate = "{date}"\n'
            f"removed = {removed}\nresidue_found = {residue}\nbroke_unlisted = {broke}\n"
            f'rollback_ok = "{rollback}"\n')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = make_data(self.tmp.name, actions=ACTIONS,
                              responses={NUMBER: RESPONSE, "T1003": TRIAGE, "T1595": EXTERNAL},
                              rules={"order": "# rules\n"}, bindings={"lab": BINDING})
        (self.data / "records" / "actions").mkdir()

    def record(self, text, name=NUMBER):
        (self.data / "records" / f"{name}.toml").write_text(text, encoding="utf-8")

    def of(self, number=NUMBER, platform="windows"):
        return status.of(Library(self.data).technique(number), platform)

    def sha(self):
        return Library(self.data).technique(NUMBER).response.sha256


class Responses(Base):
    def test_external_skeleton_drafted(self):
        self.assertEqual(self.of("T1595", "PRE"), "external")
        self.assertEqual(self.of("T1486"), "skeleton")
        self.assertEqual(self.of(platform="linux"), "skeleton")
        self.assertEqual(self.of(), "drafted")
        self.assertEqual(self.of("T1003"), "drafted")

    def test_a_rejected_response_is_a_skeleton(self):
        (self.data / "responses" / f"{NUMBER}.toml").write_text("= =", encoding="utf-8")
        self.assertEqual(self.of(), "skeleton")

    def test_reviewed(self):
        self.record(review(self.sha()))
        self.assertEqual(self.of(), "reviewed")

    def test_the_author_does_not_count(self):
        self.record(review(self.sha(), reviewer=" Writer-Model "))
        self.assertEqual(self.of(), "drafted")

    def test_a_pass_by_a_model_raises_nothing_and_its_fail_counts(self):
        sha = self.sha()
        for name in ("model:second", "Model: second", "persona:reader"):
            self.record(review(sha, reviewer=name))
            self.assertEqual(self.of(), "drafted", name)
        self.record(review(sha, reviewer="person:reader", date="2026-12-01") + review(sha, reviewer="model:second", date="2026-12-02"))
        self.assertEqual(self.of(), "reviewed")
        self.record(review(sha, reviewer="person:reader", date="2026-12-01")
                    + review(sha, reviewer="model:second", date="2026-12-02", verdict="fail"))
        self.assertEqual(self.of(), "drafted")
        self.record(review(sha, reviewer="person:reader", date="2026-12-01", verdict="fail")
                    + review(sha, reviewer="model:second", date="2026-12-02"))
        self.assertEqual(self.of(), "drafted")

    def test_a_review_of_an_older_hash_does_not_count(self):
        self.record(review(self.sha()))
        path = self.data / "actions" / "isolate-host.toml"
        path.write_text(path.read_text(encoding="utf-8").replace("Whoever", "Anyone"), encoding="utf-8")
        self.assertEqual(self.of(), "drafted")

    def test_the_latest_review_decides(self):
        sha = self.sha()
        self.record(review(sha, date="2026-12-03", verdict="fail") + review(sha, date="2026-12-01"))
        self.assertEqual(self.of(), "drafted")
        # of two on one day, the later in the file
        self.record(review(sha, verdict="fail") + review(sha))
        self.assertEqual(self.of(), "reviewed")

    def test_a_record_file_with_a_fault_counts_for_nothing(self):
        self.record(review(self.sha()) + "[[review]]\nreviewer = \"x\"\n")
        self.assertEqual(self.of(), "drafted")


class Tested(Base):
    def after_a_run(self, **changes):
        library = Library(self.data)
        sha = self.sha()
        binding_sha = changes.pop("binding_sha", library.binding_hash("lab"))
        self.record(review(sha) + run(changes.pop("sha", sha), binding_sha, **changes))
        return self.of()

    def test_a_passing_run(self):
        self.assertEqual(self.after_a_run(), "tested")
        self.assertEqual(self.after_a_run(rollback="n/a"), "tested")

    def test_what_a_run_must_show(self):
        for change in ({"removed": "false"}, {"residue": "true"}, {"broke": "true"}, {"rollback": "no"},
                       {"platform": "Linux"}, {"sha": "a" * 64}, {"binding": "gone"}, {"binding_sha": "a" * 64}):
            with self.subTest(change=change):
                self.assertEqual(self.after_a_run(**change), "reviewed")

    def test_a_changed_binding_does_not_count(self):
        self.assertEqual(self.after_a_run(), "tested")
        path = self.data / "bindings" / "lab.toml"
        path.write_text(path.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
        self.assertEqual(self.of(), "reviewed")

    def test_the_latest_run_decides(self):
        library, sha = Library(self.data), self.sha()
        binding_sha = library.binding_hash("lab")
        self.record(review(sha) + run(sha, binding_sha, date="2026-12-02")
                    + run(sha, binding_sha, date="2026-12-03", removed="false"))
        self.assertEqual(self.of(), "reviewed")

    def test_no_test_without_a_review(self):
        sha = self.sha()
        self.record(run(sha, Library(self.data).binding_hash("lab")))
        self.assertEqual(self.of(), "drafted")


class ActionsAndRules(Base):
    def test_an_action(self):
        library = Library(self.data)
        self.assertEqual(status.of_action(library, "isolate-host"), "drafted")
        sha = library.actions["isolate-host"].sha256
        self.record(review(sha, reviewer="writer-model"), "actions/isolate-host")
        self.assertEqual(status.of_action(Library(self.data), "isolate-host"), "drafted")
        self.record(review(sha), "actions/isolate-host")
        self.assertEqual(status.of_action(Library(self.data), "isolate-host"), "reviewed")
        with self.assertRaises(UnknownAction):
            status.of_action(library, "nonsense")

    def test_the_rules(self):
        library = Library(self.data)
        self.assertEqual(status.of_rules(library), "drafted")
        self.record(review(library.rules_hash()), "rules")
        self.assertEqual(status.of_rules(Library(self.data)), "reviewed")
        (self.data / "rules" / "order.toml").write_text("# Rules\n", encoding="utf-8")
        self.assertEqual(status.of_rules(Library(self.data)), "drafted")

    def test_an_author_named_in_a_rules_file_does_not_review_it(self):
        (self.data / "rules" / "order.toml").write_text('author = "writer-model"\n', encoding="utf-8")
        self.record(review(Library(self.data).rules_hash(), reviewer="writer-model"), "rules")
        self.assertEqual(status.of_rules(Library(self.data)), "drafted")

    def test_no_rules_are_never_reviewed(self):
        for path in (self.data / "rules").glob("*.toml"):
            path.unlink()
        self.record(review(Library(self.data).rules_hash()), "rules")
        self.assertEqual(status.of_rules(Library(self.data)), "drafted")


if __name__ == "__main__":
    unittest.main()
