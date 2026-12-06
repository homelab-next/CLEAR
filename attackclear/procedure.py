"""Which steps need a procedure, the key a procedure is known by, and where a trusted one comes from (design 7.1, 7.2).

A procedure is tied to its product and version: the key says both, and what a record does not say is "unknown", never
guessed.
"""

import datetime
import hashlib
import json
import re
from pathlib import Path

from . import answer, approval, danger, trust
from .model import EFFECTS, IDENTITY_ROLES, REVERSIBLE

# what a step does that has to be looked up: removing, rebuilding, resetting or rotating, restoring. Lifting a measure,
# enabling an account and returning to service are not: the binding says how a measure is undone (owner's default)
PROCEDURAL = ("remove", "rebuild", "credential-reset", "second-reset", "restore")
# whatever else it is, what contains, keeps, looks or verifies never waits for research
NEVER = ("contain", "preserve-volatile", "preserve-durable", "preserve-logs", "locate", "verify")
# the kinds of entity whose product can be asked for by a step
HOLDERS = ("device", "user", "resource")
# a thing planted in an application is of the application on its host
OF_THE_HOSTS = ("web-shell", "mail-rule")
MISSING = {"device": ("platform", "product", "version"), "user": ("product", "version"),
           "resource": ("platform", "product"), "incident": ("product", "version"),
           None: ("platform", "product", "version")}


def procedural(action):
    classes = set(action.classes)
    return action.effect != "read-only" and bool(classes & set(PROCEDURAL)) and not classes & set(NEVER)


def slug(text):
    """Lower case, letters, digits and dots kept, every run of anything else one "-"."""
    return re.sub(r"[^a-z0-9.]+", "-", str(text).lower()).strip("-.")


def _about(product):
    return {"name": product["name"], "vendor": product.get("vendor"), "version": product.get("version"),
            "edition": product.get("edition"), "role": product.get("role", "other"),
            "may_leave": product.get("may_leave", False) is True}


def facts(record, target):
    """What is known of what a step on this target would act on, or None for a hunt. "kind": what holds the product
    ("device", "user", "resource", "incident" or None); "establish": the target a read-only step can ask, or None;
    "of": the product the thing belongs to, where that is another than what it runs on; "also": further such names;
    "missing": what the record does not say."""
    if target.startswith("technique:"):
        return None
    other = {"vendor": None, "edition": None, "role": None}
    of, also, holder = None, [], None
    if target == "incident":
        # what is done to the whole incident is done in its identity system, where the record names one
        system = next((p for p in record.products("incident") if p.get("role") in IDENTITY_ROLES), None)
        found = {"platform": None, "product": None, "version": None}
        if system:
            found.update(product=system["name"], version=system.get("version"))
            other = {name: system.get(name) for name in other}
        kind, establish = "incident", "incident"
    else:
        eid = record.eid_of(target)
        if eid is None:
            return None
        own, row = record.entity(eid)
        holder = eid
        while holder is not None and record.entity(holder)[0] not in HOLDERS:
            held = record.entity(holder)[1]
            holder = next((held[k] for k in ("device", "on", "held_on") if held.get(k)), None)
        kind = None if holder is None else record.entity(holder)[0]
        establish = None if holder is None else record.step_target(holder)
        found = {name: value for name, value in record.platform_of(eid).items() if name != "build"}
        roles = ("operating-system",) + (IDENTITY_ROLES if own == "user" else ())
        about = [p for p in record.products(eid) if p.get("role") not in roles]
        if not about and own == "persistence" and row.get("kind") in OF_THE_HOSTS and holder is not None:
            about = [p for p in record.products(holder) if p.get("role") not in roles]
        if about:
            of, also = _about(about[0]), [p["name"] for p in about[1:]]
        if holder is not None:
            wanted = IDENTITY_ROLES if kind == "user" else ("operating-system",)
            system = next((p for p in record.products(holder) if p.get("role") in wanted
                           and p["name"].casefold() == str(found["product"]).casefold()), None)
            if system:
                other = {name: system.get(name) for name in other}
            if kind == "device":
                other["role"] = "operating-system"
    if str(found["platform"]).casefold() == "unknown":
        found["platform"] = None
    missing = [name for name in MISSING[kind] if not found[name]]
    planted = row.get("kind") if target != "incident" and own == "persistence" else None
    return {**found, **other, "kind": kind, "establish": establish, "of": of, "also": also, "missing": missing,
            "persistence": planted}


def key(action_name, found):
    """"<action>/<product>/<version>", and "/<of>/<of-version>" where the thing is of another product; None for a hunt.
    A part the record does not say is "unknown"; with no product the platform, where known, keeps keys of different
    platforms apart."""
    if found is None:
        return None
    product = slug(found["product"] or "")
    if found["kind"] == "resource" and product and found["platform"]:
        product = slug(f"{found['platform']} {found['product']}")
    if not product:
        platform = slug(found["platform"] or "")
        product = f"unknown-{platform}" if platform else "unknown"
    parts = [action_name, product, slug(found["version"] or "") or "unknown"]
    if found["of"]:
        parts += [slug(found["of"]["name"]) or "unknown", slug(found["of"]["version"] or "") or "unknown"]
    return "/".join(parts)


def strictest(action, floors):
    """(effect, reversible) of a step: the action's and every procedure step's, whichever says more."""
    pairs = [(action.effect, action.reversible), *floors]
    return max((e for e, _ in pairs), key=EFFECTS.index), max((r for _, r in pairs), key=REVERSIBLE.index)


def covers(found, version, applies_to, versions="exact"):
    """Why a procedure approved for a version does not cover what the facts of a step say; None where it does.
    applies_to: the name of the product the answer applies to. Nothing the record does not say is covered."""
    if found["missing"]:
        return f"the record does not say: {', '.join(found['missing'])}; add it and plan again"
    of = found["of"]
    if of and not of.get("version"):
        return f"the record does not say the version of {of['name'][:60]}; add it and plan again"
    wanted = of["version"] if of and str(applies_to).casefold() == of["name"].casefold() else found["version"]
    if wanted is None:
        return None             # a resource has no version to cover
    if version == wanted or (versions == "major" and version == wanted.split(".")[0]):
        return None
    return f"approved for version {version[:40]}, and the record says {wanted[:40]}"


def values(record, target, placeholders):
    """{placeholder: {"value", "hazardous"}} of one step's own target: what a person or an executor passes as data,
    never as part of a command."""
    eid = record.eid_of(target)
    if eid is None:
        return {}
    kind, row = record.entity(eid)
    holder = next((row[k] for k in ("device", "on", "held_on") if row.get(k)), None)
    held = (kind, row) if holder is None else record.entity(holder)
    device = row if kind == "device" else held[1] if held[0] == "device" else None
    named = {"user": ("account", "name"), "file": ("file_path", "path"), "persistence": ("persistence_name", "name"),
             "resource": ("resource", "uid"), "dataset": ("dataset", "name")}
    found = {}
    if kind in named and row.get(named[kind][1]):
        value = row[named[kind][1]]
        if kind == "user" and row.get("domain"):
            value = f"{row['domain']}\\{value}"
        found[named[kind][0]] = value
    if device is not None:
        found["device"] = device.get("hostname") or device.get("uid") or next(iter(device.get("ip", [])), None)
    return {name: {"value": str(value), "hazardous": danger.hazardous(value)}
            for name, value in sorted(found.items()) if name in placeholders and value}


def _excerpts(research, checked, row):
    out = []
    for locator in row.get("at", []):
        sid = locator.partition(":")[0]
        source = research.provenance.get(sid, {})
        out.append({"at": locator, "text": answer.excerpt(research, locator), "level": checked["levels"].get(sid),
                    "host": trust.host(source), "url": source.get("url"), "retrieved": source.get("retrieved")})
    return out


def view(research, checked, got, key):
    """What the plan carries of an approved answer: what each part says and the excerpts that bear it out."""
    found = research.answer
    steps = []
    for row in found["step"]:
        effect, reversible = checked["floors"][row["n"]]
        steps.append({
            "n": row["n"], "do": row["do"], "command": row.get("command"), "shell": row.get("shell"),
            "effect": effect, "reversible": reversible, "breaks": row.get("breaks"),
            "visible": row.get("visible", False), "basis": row.get("basis"), "by": row.get("by"),
            "at": row.get("at", []), "excerpt": _excerpts(research, checked, row),
            "danger": checked["classes"].get(row["n"], []),
            # no command reference yet (task 43): a command is checked by nobody but the approvers
            "check": "no-reference" if "command" in row else None})

    def rows(name, *keys):
        return [{**{k: row.get(k) for k in keys}, "excerpt": _excerpts(research, checked, row)}
                for row in found.get(name, [])]

    chosen = dict(item.partition("=")[::2] for item in got["chose"])
    return {
        "key": key, "sha256": answer.sha256(research), "state": "approved", "origin": "incident",
        "applies": {k: found["applies"].get(k, []) for k in ("product", "versions", "not_for")},
        "approved": {"by": got["by"], "date": got["date"], "version": got["version"]},
        "prerequisites": rows("prerequisite", "text", "tool", "hash"),
        "steps": steps,
        "verification": rows("verification", "text", "command", "shell"),
        "rollback": rows("rollback", "of", "text", "command", "shell"),
        "breaks": rows("breaks", "text"),
        "blind": rows("blind", "text"),
        "conflicts": [{"id": c["id"], "about": c["about"], "chosen": chosen.get(c["id"]),
                       "positions": [{"id": p["id"], "says": p["says"],
                                      "excerpt": _excerpts(research, checked, p)}
                                     for p in found.get("position", []) if p["conflict"] == c["id"]]}
                      for c in found.get("conflict", [])],
        "gaps": [{"item": g["item"], "searched": g["searched"]} for g in found.get("gap", [])],
        "automated": False,
    }


def stale(research, as_of, limits):
    """Why a procedure is too old for the date given, or None."""
    if as_of is None:
        return None
    day = datetime.date.fromisoformat(as_of)
    cited = {locator.partition(":")[0] for _, _, row in answer.rows(research.answer) for locator in row.get("at", [])}
    for sid in sorted(cited):
        row = research.provenance.get(sid, {})
        if "retrieved" in row:
            age = (day - datetime.date.fromisoformat(row["retrieved"][:10])).days
            if age > limits["advisory_age_days" if row.get("advisory") else "max_age_days"]:
                return f"the source {sid} was retrieved {age} days before {as_of}"
    return None


class Store:
    """Where a trusted procedure comes from: the incident folder's approved answers and the binding's runbooks (the
    libraries come later). A folder that is broken or hostile makes its procedure "refused" and nothing else: it never
    stops a plan, since containment does not wait for research."""

    def __init__(self, incident=None, library=None, public=None, binding=None, as_of=None, sources=None, models=(),
                 set_aside=()):
        # set_aside: what the linter found of the folder, when it was not believed
        self.incident, self.library, self.public, self.set_aside = incident, library, public, list(set_aside)
        self.binding, self.as_of = binding or {}, as_of
        self.sources, self.models = sources, tuple(models)
        self._judged, self._read = {}, set()

    def runbook(self, action_name):
        """{"title", "owner"} of the environment's own tested way, or None."""
        bound = self.binding.get("action", {}).get(action_name, {})
        return {"title": bound["runbook"], "owner": bound["runbook_owner"]} if "runbook" in bound else None

    def versions(self):
        """How much of a version a research request may say: "exact", "major" or "none"."""
        return self.binding.get("research", {}).get("versions", "exact")

    def _note(self, folder):
        """The hashes of what is in a research folder, by names that say nothing of this machine."""
        paths = [folder.parent / "approvals.toml", folder / "answer.toml", folder / "manifest.json",
                 folder / "provenance.toml"]
        if (folder / "sources").is_dir() and not (folder / "sources").is_symlink():
            paths += sorted((folder / "sources").iterdir())[:answer.MAX_CAPTURES * 2]
        for path in paths:
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= answer.MAX_CAPTURE:
                name = path.relative_to(folder.parent).as_posix()
                self._read.add((name, hashlib.sha256(path.read_bytes()).hexdigest()))

    def judge(self, key, asked, action, record, bundle, library, found):
        """{"state", "why": [...], "procedure": the view or None, "floors"} of a key, by the folder of the request this
        incident would write now. found: the facts of each step that waits."""
        out = {"state": "needed", "why": [], "procedure": None, "floors": []}
        self._judged[key] = out
        if self.incident is None or asked is None:
            out["why"] = [f"the folder was set aside, as the linter finds it: {line[:240]}"
                          for line in self.set_aside[:3]]
            return out
        root = Path(self.incident, "research")
        folder = root / asked["id"]
        if root.is_symlink() or not (folder.exists() or folder.is_symlink()):
            return out
        try:
            self._note(folder)
            research = answer.Research(folder)
            if research.answer is None:
                return out
            table = trust.load_table(library.data_dir, self.sources)
            checked = approval.checks_of(research, asked, library, record, bundle, table, self.models)
            try:
                rows = approval.read(root)
            except ValueError as error:
                rows, out["why"] = [], [str(error)[:300]]
            models = (*self.models, *record.data.get("proposed_by", []))
            state = approval.standing(research, rows, action, checked, models)
            out["state"], out["why"] = state, out["why"] + checked["problems"][:10]
            if state != "approved":
                out["why"] += approval.counted(research, rows, action, checked, models)["why"][:10]
                return out
            got = approval.counted(research, rows, action, checked, models)
            from .request import load_rules
            old = stale(research, self.as_of, load_rules(library.data_dir)["limits"])
            applies = research.answer["applies"]["product"]
            short = [why for f in found if (why := covers(f, got["version"], applies, self.versions()))]
            if old or short:
                out["state"], out["why"] = "stale" if old else "checked", [old] if old else sorted(set(short))
                return out
            out["procedure"] = view(research, checked, got, key)
            out["floors"] = [checked["floors"][n] for n in sorted(checked["floors"])]
        except (ValueError, OSError, LookupError, TypeError, AttributeError, RecursionError) as error:
            out.update(state="refused", why=[str(error)[:300]], procedure=None, floors=[])
        return out

    def trusted(self, key, action_name):
        judged = self._judged.get(key)
        return judged["procedure"] if judged else None

    def floors(self, key):
        """The (effect, reversible) of each step of an approved procedure."""
        return self._judged[key]["floors"] if key in self._judged else []

    def state(self, key):
        return self._judged[key]["state"] if key in self._judged else "needed"

    def sha256(self):
        """Of what was read to decide."""
        text = json.dumps(sorted(self._read), separators=(",", ":"))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
