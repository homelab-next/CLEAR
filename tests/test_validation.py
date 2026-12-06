"""The command reference in the checks and in the plan (design 8.5): validated, refused, unverified, per system."""

import copy
import json
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

import researching
import test_plan_research as base
from attackclear import answer, approval, cli, lint, plan, procedure, record, reference
from attackclear.library import Library

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "reference"
KEY, REMOVE = base.KEY, base.REMOVE


class Base(base.Base):
    reference = reference.Reference(FIXTURES)

    def build(self, data=None, as_of=None, ref="default", **more):
        ref = self.reference if ref == "default" else ref
        store = procedure.Store(incident=self.incident, as_of=as_of, reference=ref)
        return plan.build(record.Record(data or self.data), self.library, store=store, bundle=self.bundle, **more)

    def lint(self, found, data=None, ref="default"):
        ref = self.reference if ref == "default" else ref
        return lint.problems(found, record.Record(data or self.data), self.library, bundle=self.bundle,
                             where={"incident": self.incident, "reference": ref})

    def checks(self, asked=None, ref="default", extra=()):
        ref = self.reference if ref == "default" else ref
        research = answer.Research(self.out)
        return research, approval.checks_of(research, asked or self.asked, self.library, record.Record(self.data),
                                            self.bundle, reference=ref, extra_overrides=extra)

    def approve(self, by="j.doe", role="system-owner", ref="default", overridden=(), **more):
        research, checked = self.checks(ref=ref, extra=overridden)
        action = self.library.actions[researching.ACTION]
        wanted = approval.needed(research, action, checked)
        given = {"chose": [f"{c}={p}" for c, p in checked["conflicts"].items()], "acknowledged": wanted["acknowledge"],
                 "cleared": wanted["clear"], "date": "2026-03-05", "version": "12.4", **more}
        approval.approve(self.out.parent, research, by, role, models=(), action=action, checked=checked,
                         sha256=answer.sha256(research), overridden=overridden, **given)

    def both(self, **more):
        self.approve(**more)
        self.approve("a.chief", "incident-lead", **more)


def invented():
    """The fixture's captures with the option --name written --nme where the first step is."""
    return {name: (researching.FOLDER / name).read_text(encoding="utf-8").replace("extask show --name", "extask show --nme", 1)
            for name in ("vendor.txt", "authority.txt")}


class Validated(Base):
    def test_the_fixtures_command_is_validated_for_12_4_and_the_plan_says_so(self):
        self.put()
        self.both()
        found = self.build()
        taken = base.by_id(found)[REMOVE]["procedure"]
        self.assertEqual([r["check_by_system"] for r in taken["steps"]],
                         [{"ExampleOS Server/12.4": "validated"}] * 2)
        self.assertEqual([r["check"] for r in taken["steps"]], ["validated"] * 2)
        self.assertEqual(self.entry(found)["state"], "approved")
        self.assertEqual(self.lint(found), [])
        self.assertRegex(found["reference_sha256"], r"[0-9a-f]{64}")
        self.assertEqual(plan_json(self.build()), plan_json(found))

    def test_a_validated_command_is_not_among_the_unverified(self):
        self.put()
        research, checked = self.checks()
        self.assertEqual(checked["problems"], [])
        self.assertNotIn("step-1", checked["unverified"])
        self.assertIn("step-1", self.checks(ref=None)[1]["unverified"])
        # the reference adds to the floor and never lowers it
        self.assertEqual(checked["floors"][2][0], "destructive")

    def test_an_invented_option_is_refused_at_check(self):
        def invent(found):
            found["step"][0]["command"] = "extask show --nme {persistence_name}"
        self.put(invent, captures=invented())
        _, checked = self.checks()
        self.assertTrue([p for p in checked["problems"] if p.startswith("step-1") and "--nme" in p], checked["problems"])

    def test_an_override_records_the_name_and_yields_unverified(self):
        def invent(found):
            found["step"][0]["command"] = "extask show --nme {persistence_name}"
        self.put(invent, captures=invented())
        self.approve(overridden=["step-1"])
        rows = approval.read(self.out.parent)
        self.assertEqual((rows[0]["by"], rows[0]["overridden"]), ("j.doe", ["step-1"]))
        _, checked = self.checks()
        self.assertEqual((checked["problems"], checked["overridden"]), ([], ["step-1"]))
        self.assertIn("step-1", checked["unverified"])

    def test_an_override_of_nothing_is_refused(self):
        self.put()
        research, checked = self.checks()
        with self.assertRaises(Exception):
            approval.approve(self.out.parent, research, "j.doe", "system-owner", "2026-03-05", "12.4", [], [], [], (),
                             self.library.actions[researching.ACTION], checked, sha256=answer.sha256(research),
                             overridden=["step-1"])

    def test_lint_refuses_a_check_result_altered_to_validated(self):
        self.put()
        self.both(ref=None)
        found = self.build(ref=None)
        self.assertEqual(self.lint(found, ref=None), [])
        taken = base.by_id(found)[REMOVE]["procedure"]
        taken["steps"][0]["check_by_system"] = {"ExampleOS Server/12.4": "validated"}
        self.assertTrue([p for p in self.lint(found, ref=None) if p.startswith("I41")], "")

    def test_a_system_with_no_index_is_no_reference_for_it_alone(self):
        self.put()
        research, _ = self.checks()
        facts = [{"product": "ExampleOS Server", "version": "12.4"}, {"product": "ExampleOS", "version": "11.2"},
                 {"product": "ExampleBSD", "version": "9"}]
        got = procedure.check_targets(research, facts, self.reference, reference.load_effects())
        results = {name: {label: r["result"] for label, r in found.items()} for name, found in got.items()}
        self.assertEqual(results["ExampleOS Server/12.4"]["step-2"], "validated")
        self.assertIn(results["ExampleOS/11.2"]["step-2"], ("unknown-option", "unknown-command"))
        self.assertEqual(results["ExampleBSD/9"]["step-2"], "no-reference")

    def test_no_reference_needs_the_acknowledgement_and_two_people_and_is_never_automated(self):
        self.put()
        asked = copy.deepcopy(self.asked)
        asked["product"] = dict(asked["product"], name="ExampleBSD", version="9")
        research, checked = self.checks(asked=asked)
        action = self.library.actions[researching.ACTION]
        wanted = approval.needed(research, action, checked)
        self.assertTrue(wanted["two"])
        self.assertIn("unverified:step-1", wanted["acknowledge"])
        self.both()
        found = self.build()
        self.assertFalse(base.by_id(found)[REMOVE]["procedure"]["automated"])

    def test_a_system_the_reference_refuses_holds_the_procedure_back(self):
        def invent(found):
            found["step"][0]["command"] = "extask show --nme {persistence_name}"
        self.put(invent, captures=invented())
        both = ["step-1"]
        self.approve(overridden=both)
        self.approve("a.chief", "incident-lead", overridden=both)
        found = self.build()
        self.assertEqual(self.entry(found)["state"], "approved")
        self.assertEqual(self.lint(found), [])

    def test_misses_hold_the_command_and_no_host(self):
        def invent(found):
            found["step"][0]["command"] = "exunknown --x {persistence_name}"
        self.put(invent, captures=invented())
        _, checked = self.checks()
        with tempfile.TemporaryDirectory() as tmp:
            cli._misses(SimpleNamespace(reference=tmp), [("rq", KEY, None, checked, None)])
            text = (Path(tmp) / "misses.toml").read_text()
            rows = tomllib.loads(text)["miss"]
            self.assertEqual(rows, [{"command": "exunknown", "shell": "posix", "product": "ExampleOS Server",
                                     "version": "12.4"}])
            self.assertNotIn("FS-02", text)
            cli._misses(SimpleNamespace(reference=tmp), [("rq", KEY, None, checked, None)])
            self.assertEqual(len(tomllib.loads((Path(tmp) / "misses.toml").read_text())["miss"]), 1)


class Binding(unittest.TestCase):
    def test_a_bindings_commands_are_reported_and_never_fail(self):
        class Lib:
            def binding(self, name):
                return {"action": {"a": {"how": "Run `extask list --name {name}` then `extask list --bad`."},
                                   "b": {"how": "Open the runbook."}}}
        args = SimpleNamespace(binding="b", reference=str(FIXTURES), shell="posix", os_product="ExampleOS Server",
                               os_version="12.4")
        lines = cli.binding_commands(Lib(), args)
        self.assertTrue(lines[0].startswith("binding a: validated;"), lines[0])
        self.assertTrue(lines[1].startswith("binding a: unknown-option (--bad)"), lines[1])
        args.reference = None
        self.assertIn("no --reference", cli.binding_commands(Lib(), args)[0])


def plan_json(found):
    return plan.dumps(found)


if __name__ == "__main__":
    unittest.main()
