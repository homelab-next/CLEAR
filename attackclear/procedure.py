"""Which steps need a procedure, the key a procedure is known by, and where a trusted one comes from (design 7.1, 7.2).

A procedure is tied to its product and version: the key says both, and what a record does not say is "unknown", never
guessed.
"""

import hashlib
import re

from .model import ENTITY_KINDS, IDENTITY_ROLES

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
        entities = {row["id"]: (kind, row) for kind in ENTITY_KINDS for _, row in record.entities(kind)}
        eid = next(e for e in sorted(entities) if record.step_target(e) == target)
        own, row = entities[eid]
        holder = eid
        while holder is not None and entities[holder][0] not in HOLDERS:
            held = entities[holder][1]
            holder = next((held[k] for k in ("device", "on", "held_on") if held.get(k) in entities), None)
        kind = None if holder is None else entities[holder][0]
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
    planted = entities[eid][1].get("kind") if target != "incident" and own == "persistence" else None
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


class Store:
    """Where a trusted procedure comes from. In this stage only the binding's runbooks count: nothing reads an answer
    yet, so every researched key is "needed"."""

    def __init__(self, incident=None, library=None, public=None, binding=None, as_of=None):
        self.incident, self.library, self.public = incident, library, public
        self.binding, self.as_of = binding or {}, as_of

    def runbook(self, action_name):
        """{"title", "owner"} of the environment's own tested way, or None."""
        bound = self.binding.get("action", {}).get(action_name, {})
        return {"title": bound["runbook"], "owner": bound["runbook_owner"]} if "runbook" in bound else None

    def versions(self):
        """How much of a version a research request may say: "exact", "major" or "none"."""
        return self.binding.get("research", {}).get("versions", "exact")

    def trusted(self, key, action_name):
        return None

    def state(self, key):
        return "needed"

    def sha256(self):
        """Of what was read to decide: nothing yet."""
        return hashlib.sha256(b"[]").hexdigest()
