"""Pull a technique's response, one section at a time. The files are the real copy."""

import difflib
import hashlib
import json
from pathlib import Path

from . import checks, danger, rules, status as statuses
from .model import (Action, ModuleRejected, Response, Technique, UnknownAction, UnknownBinding, UnknownTechnique,
                    load_attack, nearest_technique, same)

DATA = Path(__file__).parent / "data"


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _json_sha256(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Library:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir) if data_dir is not None else DATA
        self.skeletons = load_attack(self.data_dir)
        # lower case -> MITRE's spelling
        self.platforms = {p.lower(): p for s in self.skeletons.values()
                          for p in [*s["platforms"], *(p for a in s["detection"]["analytics"] for p in a["platforms"])]}
        # an action that fails its checks is left out, so a response that needs it is not served
        self.actions, self._raw_actions, self.rejected_actions = {}, {}, {}
        self._ruleset = None
        # the environment file of a private folder: name -> (binding.toml, obligations.toml), either may be None
        self._private = {}
        self._obligations = None
        self.private_notes = []
        for path in sorted(self.data_dir.glob("actions/*.toml")):
            data, broken = checks.load(path)
            problems = [broken] if broken else checks.action_problems(path.stem, data, set(self.platforms))
            if problems:
                self.rejected_actions[path.stem] = problems
            else:
                self._raw_actions[path.stem] = data
                self.actions[path.stem] = Action(id=path.stem, **data, sha256=file_sha256(path))

    def ruleset(self):
        """The rules (rules.load), read once for each library: reading them reads and checks the whole data folder."""
        if self._ruleset is None:
            self._ruleset = rules.load(self.data_dir)
        return self._ruleset

    def name_of(self, number):
        return self.skeletons.get(number, {}).get("name", "")

    def action(self, name):
        if name in self.actions:
            return self.actions[name]
        if name in self.rejected_actions:
            raise ModuleRejected(f"the action {name} is rejected, run clearplan check: "
                                 f"{'; '.join(self.rejected_actions[name][:3])[:600]}")
        close = difflib.get_close_matches(name, list(self.actions), n=1, cutoff=0.5)
        raise UnknownAction(f"unknown action {str(name)[:40]!r}" + (f"; nearest: {close[0]}" if close else ""))

    def records(self, name, tests=True):
        """The record file data/records/<name>.toml; one with any fault in it counts for nothing."""
        path = self.data_dir / "records" / f"{name}.toml"
        if not path.is_file():
            return {}
        data, broken = checks.load(path)
        return {} if broken or checks.record_problems(data, tests) else data

    def _response_hash(self, skeleton, path, data):
        """What a review or a test run is of: the response, every action file it names and MITRE's mitigations.

        A change to any of them leaves the earlier records behind.
        """
        named = sorted({use["action"] for use in data.get("uses", [])})
        return _json_sha256({"response": file_sha256(path), "actions": {n: self.actions[n].sha256 for n in named},
                             "mitigations": skeleton["mitigations"]})

    def technique(self, number):
        """The technique of exactly this ID: another spelling is refused, never matched."""
        skeleton = self.skeletons.get(number)
        if skeleton is None:
            near = nearest_technique(number, self.skeletons)
            raise UnknownTechnique(f"unknown technique {str(number)[:40]!r}" + (f"; nearest valid ID: {near}" if near else ""))
        technique = Technique(**skeleton, library=self, records=self.records(number))
        path = self.data_dir / "responses" / f"{number}.toml"
        if path.is_file():
            data, broken = checks.load(path)
            technique.rejected = [broken] if broken else \
                checks.response_problems(number, data, self.skeletons, self._raw_actions)
            if not technique.rejected:
                technique.response = Response(**data, sha256=self._response_hash(skeleton, path, data))
        return technique

    def _binding_path(self, name):
        paths = {p.stem: p for p in sorted(self.data_dir.glob("bindings/*.toml"))}
        if name not in paths:
            raise UnknownBinding(f"unknown binding {str(name)[:40]!r}; valid: {', '.join(paths) or 'none'}")
        return paths[name]

    def add_private_binding(self, name, binding=None, obligations=None):
        """A binding that is not in the data folder: the environment file of a private folder, and the rows of its
        obligations table, added to the binding's own. A binding of the data folder with the name keeps it."""
        self._private[name] = (None if binding is None else Path(binding), None if obligations is None else Path(obligations))

    def add_private_obligations(self, path):
        """The obligations table of a private folder, added to the rows of any binding that is named with a flag: a flag
        names the binding, and the folder's own table is kept."""
        self._obligations = Path(path)

    def has_private_binding(self, name):
        return name in self._private

    def environment_why(self, binding=None, obligations=None):
        """Why an environment file, or a table of obligations, cannot be used (a line), or None where it can."""
        try:
            self._environment("environment", binding, obligations)
        except (ModuleRejected, ValueError, RecursionError, OSError) as error:
            return " ".join(str(error).split())[:200] or type(error).__name__
        return None

    def obligations_added(self, name):
        """Whether a private folder's obligations table is added to the binding of this name."""
        return name is not None and self._obligations is not None and self._private_binding(name) is None

    def _private_binding(self, name):
        if name in self._private and name not in {p.stem for p in self.data_dir.glob("bindings/*.toml")}:
            return self._private[name]
        return None

    def binding(self, name):
        """A binding file's content, its words screened as supplied wording is: refused words are dropped and the entry
        says so (the level a dangerous word needs is the plan's to raise). A danger table that does not load raises
        ModuleRejected: an unscreened binding is never given."""
        data = self._binding(name)
        # without the table nothing could be screened, so no binding is given
        return danger.screen_binding(data, danger.load_table(self.data_dir))[0]

    def _binding(self, name):
        if (held := self._private_binding(name)) is not None:
            return self._environment(name, *held)
        data, broken = checks.load(self._binding_path(name))
        problems = [broken] if broken else checks.binding_problems(data, self._raw_actions)
        if problems:
            raise ModuleRejected(f"the binding {name} is rejected, run clearplan check: {'; '.join(problems[:3])}")
        if self._obligations is not None:
            data = self._environment(name, None, self._obligations, data)
        return data

    def missing(self, binding, action_names):
        """The actions the binding does not say how to do, sorted."""
        return sorted(set(action_names) - set(binding.get("action", {})))

    def _environment(self, name, binding, obligations, base=None):
        data, rows = dict(base or {}), []
        for path, key in ((binding, None), (obligations, "obligation")):
            if path is None:
                continue
            found, broken = checks.load(path)
            if broken:
                raise ModuleRejected(f"the environment file {path.name} is rejected: {broken}")
            if key is None:
                data = found
            else:
                rows = found.get("obligation", [])
        data = {**data, "obligation": [*data.get("obligation", []), *rows]} if rows else data
        problems = checks.binding_problems(data, self._raw_actions)
        if problems:
            raise ModuleRejected(f"the binding {name} is rejected, run clearplan check: {'; '.join(problems[:3])}")
        return data

    def binding_hash(self, name):
        if (held := self._private_binding(name)) is not None:
            return _json_sha256({path.name: file_sha256(path) for path in held if path is not None})
        if self._obligations is not None:
            return _json_sha256({"binding": file_sha256(self._binding_path(name)),
                                 self._obligations.name: file_sha256(self._obligations)})
        return file_sha256(self._binding_path(name))

    def _hash_of(self, paths):
        return _json_sha256({path.relative_to(self.data_dir).as_posix(): file_sha256(path) for path in paths})

    def _files(self, folder):
        return sorted(p for p in (self.data_dir / folder).rglob("*") if p.is_file())

    def rules_files(self):
        return self._files("rules")

    def rules_hash(self):
        return self._hash_of(self.rules_files())

    def content_hash(self):
        """Of everything a plan is made from: actions, responses, rules and the ATT&CK version."""
        meta = self.data_dir / "attack" / "_meta.json"
        return self._hash_of([*(p for folder in ("actions", "responses", "rules") for p in self._files(folder)),
                              *([meta] if meta.is_file() else [])])

    def _check_filter(self, kind, value, valid):
        if value not in valid:
            raise ValueError(f"unknown {kind} {str(value)[:40]!r}; valid: {', '.join(sorted(valid))}")

    def list(self, tactic=None, platform=None, status=None, action=None):
        """The IDs that match every filter given, sorted.

        A status is of a technique and a platform: without a platform, any of the technique's platforms may have it.
        An action matches the techniques whose served response uses it.
        """
        if tactic is not None:
            self._check_filter("tactic", tactic, {t for s in self.skeletons.values() for t in s["tactics"]})
        if platform is not None:
            platform = platform.lower()
            self._check_filter("platform", platform, set(self.platforms))
        if status is not None:
            self._check_filter("status", status, set(statuses.STATUSES))
        if action is not None:
            self.action(action)
        found = []
        for number, skeleton in sorted(self.skeletons.items()):
            if tactic is not None and tactic not in skeleton["tactics"]:
                continue
            if platform is not None and not any(same(platform, p) for p in skeleton["platforms"]):
                continue
            if status is not None or action is not None:
                technique = self.technique(number)
                if action is not None and not any(u["action"] == action for u in technique.uses_for()):
                    continue
                if status is not None and not any(
                        statuses.of(technique, p) == status for p in ([platform] if platform else technique.platforms)):
                    continue
            found.append(number)
        return found
