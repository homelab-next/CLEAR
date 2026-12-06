"""Which steps a record calls for: the always actions, each technique's response, each finding's defaults, and what the
record says is already done.

Everything is gathered by entity and merged by step id, so that nothing depends on the order of the record's tables.
What cannot be planned is named in not_planned or raises; it is never left out in silence.
"""

from dataclasses import dataclass

from . import derive
from .model import PlanConflict

RANK = {"suspected": 1, "probable": 2, "confirmed": 3}
# a key of an entity naming the entity it lives on
HOSTS = ("device", "on", "held_on")
DONE_KEYS = ("time", "time_precision", "by", "at")
# a finding of one of these about a device, or about anything living on it, says the device is compromised
HOSTILE = ("compromised", "malicious", "persistence-present", "executed")


@dataclass
class Step:
    id: str
    action: str
    target: str
    because: list                   # sorted technique and finding ids
    standing: str                   # the strongest standing among its reasons
    done: dict | None = None        # from [[done]]


def strongest(standings, default="suspected"):
    return max(standings, key=RANK.get, default=default)


class View:
    """The record's entities and the findings that still stand, recorded and implied."""

    def __init__(self, record, implied):
        self.record = record
        self.entities = {row["id"]: (kind, row) for kind, row in record.entities()}
        self.targets = {eid: record.step_target(eid) for eid in self.entities}
        self.ids = {target: eid for eid, target in self.targets.items()}
        self.recorded = sorted(record.data.get("finding", []), key=lambda f: f["id"])
        standing = [f for f in self.recorded if f["standing"] != "refuted"]
        self.findings = sorted([*standing, *implied], key=lambda f: f["id"])
        # entities of which everything that was said is refuted: nothing is done to them for a technique
        said = {e for f in self.recorded for e in f["about"]}
        self.cleared = said - {e for f in self.findings for e in f["about"]}

    def kind(self, eid):
        return self.entities[eid][0]

    def host(self, eid):
        """The entity this one lives on, or None."""
        row = self.entities[eid][1]
        return next((row[key] for key in HOSTS if row.get(key) in self.entities), None)

    def concerns(self, finding, eid):
        """Whether a finding is about this entity, something living on it or what it lives on."""
        about = set(finding["about"])
        return eid in about or self.host(eid) in about or any(self.host(other) == eid for other in about)

    def compromise(self, eid):
        """The findings that say a device is compromised: of it or of anything living on it."""
        if self.kind(eid) != "device":
            return []
        return [f for f in self.findings
                if f["kind"] in HOSTILE and any(e == eid or self.host(e) == eid for e in f["about"])]

    def matches(self, eid, wanted):
        """Whether the entity is of a target's kind: "device", or "persistence:<kind>"."""
        kind, _, sub = wanted.partition(":")
        return self.kind(eid) == kind and (not sub or self.entities[eid][1].get("kind") == sub)


def _resolve(view, wanted, scope):
    """The entities a use's target names, given the ones its technique is on."""
    kind = wanted.partition(":")[0]
    devices = {e for e in scope if view.kind(e) == "device"}
    devices |= {h for e in scope if (h := view.host(e)) and view.kind(h) == "device"}
    reach = set(scope) | devices
    if kind in ("device", "resource", "user"):
        found = reach | {h for e in scope if (h := view.host(e))}
        if kind == "user":
            found |= {row["user"] for k, row in (view.entities[e] for e in scope)
                      if k == "process" and row.get("user") in view.entities}
    else:
        found = reach | {e for e in view.entities if view.host(e) in reach}
        if kind == "endpoint":
            found |= {e for f in view.findings if f["kind"] == "connected" and devices & set(f["about"])
                      for e in f["about"]}
    return sorted((e for e in found if view.matches(e, wanted) and e not in view.cleared), key=view.targets.get)


def _condition(condition, view, eid, observed):
    """Whether one condition of a use or of a default holds, for one target."""
    record = view.record
    if condition == "standing:observed":
        return observed
    if condition == "standing:suspected":
        return True
    if condition.startswith("not-kind:") and eid is not None:
        return view.entities[eid][1].get("kind") != condition.partition(":")[2]
    name, _, wanted = condition.partition(":")
    if name == "answer":
        question, _, value = wanted.partition("=")
        answer = record.answer(question)
        # unsure whether harm is active is treated as active (docs/decisions.md, R04)
        if question == "active_harm" and answer == "unknown" and value == "yes":
            return True
        return answer == value
    if name in ("function", "type", "kind") and eid is not None:
        return view.entities[eid][1].get(name) == wanted
    return False


def consulted(record, library, rules):
    """The questions the conditions of the selection ask, sorted."""
    uses = [u for entry in record.techniques() for u in library.technique(entry["id"]).uses_for(entry["platform"])]
    return sorted({c[len("answer:"):].partition("=")[0] for row in (*uses, *rules.defaults, *rules.always)
                   for c in row.get("when", []) if c.startswith("answer:")})


class _Steps:
    def __init__(self, library):
        self.library, self.found = library, {}

    def add(self, action, target, because, standing):
        if action not in self.library.actions:
            raise PlanConflict(f"the action {action} is needed for {target} and is not available")
        key = f"{action}@{target}"
        step = self.found.setdefault(key, Step(key, action, target, [], standing))
        step.because = sorted(set(step.because) | set(because))
        step.standing = strongest((step.standing, standing))


def _technique_steps(view, library, entry, out, not_planned):
    technique = library.technique(entry["id"])

    def unplanned(why):
        not_planned[(technique.id, why)] = {
            "technique": technique.id, "why": why,
            "mitigations": [{"id": m["id"], "name": m["name"]} for m in technique.mitigations]}

    live, any_finding = derive._of_technique(view.recorded, entry)
    if any_finding and not live:
        return                  # everything that showed it is refuted
    observed = entry["standing"] == "observed" or any(f["standing"] == "confirmed" for f in live)
    standing = "probable" if observed else "suspected"
    # found here is not looked for everywhere: the technique itself is hunted, whatever is written for it
    out.add("hunt", f"technique:{technique.id}", [technique.id], standing)
    if technique.rejected:
        return unplanned(f"response rejected: {'; '.join(technique.rejected[:3])[:300]}")
    response = technique.response
    if technique.external or (response and response.external):
        return unplanned("external: nothing in the environment to respond to")
    if response is None:
        return unplanned("no response module")
    platform = entry["platform"].lower()
    if not technique.written_for(platform):
        # nothing to do here, and still where to look: a locate step is never lost with the platform's uses
        unplanned(f"no written response for {platform}")

    scope = {e for e in [*entry.get("on", []), *(e for f in live for e in f["about"])] if e not in view.cleared}
    for use in technique.uses_for(platform):
        if response.triage and use["target"] != "incident":
            continue
        incident = use["target"] == "incident"
        for eid in [None] if incident else _resolve(view, use["target"], scope):
            if not all(_condition(c, view, eid, observed) for c in use.get("when", [])):
                continue
            behind = [f for f in live if incident or view.concerns(f, eid)]
            out.add(use["action"], "incident" if incident else view.targets[eid],
                    [technique.id, *(f["id"] for f in behind)],
                    strongest([standing, *(f["standing"] for f in behind)]))
    for number in response.locate:
        out.add("hunt", f"technique:{number}", [technique.id], standing)
    if response.triage:
        if "decide-sub-technique" in library.actions:
            out.add("decide-sub-technique", "incident", [technique.id], standing)
        else:
            unplanned("its sub-technique is to be decided and there is no action decide-sub-technique")


def _finding_steps(view, rules, finding, out):
    for default in rules.defaults:
        if default["finding"] != finding["kind"]:
            continue
        wanted = default["target"]
        found = set(finding["about"])
        if wanted == "device":
            found |= {h for e in finding["about"] if (h := view.host(e))}
        for eid in sorted((e for e in found if view.matches(e, wanted)), key=view.targets.get):
            observed = finding["standing"] != "suspected"
            if all(_condition(c, view, eid, observed) for c in default.get("when", [])):
                because = [finding["id"], *([finding["technique"]] if finding.get("technique") else [])]
                out.add(default["action"], view.targets[eid], because, finding["standing"])


def _host_steps(view, rules, out):
    """What the defaults give a compromised device is given to the host of whatever is shown to be hostile on it."""
    for eid in sorted((e for e in view.entities if view.kind(e) == "device"), key=view.targets.get):
        shown = [f for f in view.compromise(eid) if RANK[f["standing"]] >= RANK["probable"]]
        if not shown:
            continue
        because = [*(f["id"] for f in shown), *(f["technique"] for f in shown if f.get("technique"))]
        for default in rules.defaults:
            if default["finding"] == "compromised" and default["target"] == "device" \
                    and all(_condition(c, view, eid, True) for c in default.get("when", [])):
                out.add(default["action"], view.targets[eid], because, strongest(f["standing"] for f in shown))


def done_rows(view):
    """(step id, what the record says of it) for each [[done]], sorted."""
    rows = []
    for row in view.record.data.get("done", []):
        target = "incident" if row["target"] == "incident" else view.targets[row["target"]]
        rows.append((f"{row['action']}@{target}", {k: row[k] for k in DONE_KEYS if k in row}))
    return sorted(rows, key=lambda r: (r[0], str(sorted(r[1].items()))))


def steps(record, library, rules, implied):
    """(the steps sorted by id, what is not planned)."""
    view, out, not_planned = View(record, implied), _Steps(library), {}
    # the loss of the directory's own account is the identity plane compromised: what the rules name for that (the
    # rotation of the directory's secrets) is what answers it, whatever the answer says
    lost = {"answer:identity_plane_compromised=yes"} if derive.directory_lost(record, implied) else set()
    for entry in rules.always:
        if all(c in lost or _condition(c, view, None, False) for c in entry.get("when", [])):
            out.add(entry["action"], "incident", [], "suspected")
    for entry in record.techniques():
        _technique_steps(view, library, entry, out, not_planned)
    for finding in view.findings:
        _finding_steps(view, rules, finding, out)
    _host_steps(view, rules, out)
    for key, done in done_rows(view):
        if key in out.found and out.found[key].done is None:
            out.found[key].done = done
    return ([out.found[key] for key in sorted(out.found)], [not_planned[key] for key in sorted(not_planned)])
