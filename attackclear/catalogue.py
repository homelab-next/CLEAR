"""CLEAR's responses and actions as a library-catalogue/1 snapshot, for another library to match its tasks against.

One item for each written response (kind "response": the technique's ID, its name, the sections it has something in
and the status of each platform) and one for each action (kind "action": its name, its title, one status and the
action_effect it carries). The snapshot holds no section's text, and it reads no binding, no record and nothing of an
incident, so nothing private can reach it. Nothing in it comes from the clock or the machine: the same data folder
gives the same bytes. A response or an action that fails its checks is not served, so it is not listed.
"""

import json

from . import __version__, checks, contract, status
from .model import SECTIONS, UnknownTechnique

SCHEMA = "library-catalogue/1"


def _written(technique, name):
    """Whether the response has something of its own under this section."""
    response = technique.response
    if name == "summary":
        return True
    if name == "mitigations":
        return bool(technique.mitigations)
    if response.external:
        return name == "uses"
    if name == "uses":
        return bool(response.uses or response.triage)
    if name == "sources":
        return bool(response.uses)
    return bool(getattr(response, name))


def _response(technique):
    texts = {name: technique.section(name) for name in SECTIONS if _written(technique, name)}
    item = {"id": technique.id, "kind": "response", "title": technique.name, "sections": list(texts),
            "status": status.words_of(technique),
            # the hash a review or a test record names, so a record can be joined to its item
            "response_sha256": technique.response.sha256}
    item["sha256"] = contract.sha256({**item, "sections": texts})
    return item


def _action(library, name):
    action = library.actions[name]
    return {"id": name, "kind": "action", "title": action.title, "sections": [],
            "status": status.of_action(library, name), "action_effect": action.effect,
            "reversible": action.reversible, "sha256": action.sha256}


def build(library, taken=None):
    """(the snapshot, the IDs of what is rejected and so left out).

    taken: the date the snapshot says it was taken; left out when none is given. content_sha256 is of everything else
    but that date.
    """
    items = [_action(library, name) for name in library.actions]
    rejected = sorted(library.rejected_actions)
    for path in sorted(library.data_dir.glob("responses/*.toml")):
        try:
            technique = library.technique(path.stem)
        except UnknownTechnique:
            rejected.append(path.stem)      # a response of a technique that is not in ATT&CK
            continue
        if technique.rejected or technique.response is None:
            rejected.append(path.stem)
        else:
            items.append(_response(technique))
    items.sort(key=lambda item: item["id"])
    found = {"schema": SCHEMA, "library": contract.TOKEN, "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = contract.sha256(found)
    if taken is not None:
        if checks.as_date(taken) is None:
            raise ValueError(f"a date is YYYY-MM-DD, not {taken!r}")
        found["taken"] = taken
    return found, rejected


def dumps(found):
    """ASCII only, so that no locale changes the bytes."""
    return json.dumps(found, sort_keys=True, indent=1, ensure_ascii=True)
