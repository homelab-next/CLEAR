"""How far written content can be trusted: computed from records, never typed.

A record names the hash of what it is about (library.py), so editing a response, an action it names, MITRE's
mitigations or a rules file leaves the earlier reviews and test runs behind; a test run also names the binding it went
through, by name and hash. An author's review of their own work does not count, and a pass by a `model:` or a `persona:`
is kept as a note only: it raises nothing. Its fail counts like anyone's.
"""

from .checks import as_date, load
from .model import PROCEDURE_STATES, STATUSES, ModuleRejected, UnknownBinding, same

__all__ = ["PROCEDURE_STATES", "STATUSES", "of", "of_action", "of_procedure", "of_rules"]


def _latest(entries):
    # by date; of two on one day the later in the file
    return sorted(entries, key=lambda e: as_date(e["date"]))[-1] if entries else None


def _raises(review):
    """Whether a review may raise a status: a pass by a model or a simulated seat may not."""
    kind = review["reviewer"].strip().lower().partition(":")[0].strip()
    return review["verdict"] != "pass" or kind not in ("model", "persona")


def _reviewed(records, sha256, authors):
    """Whether the latest review that counts, of this hash and by someone who wrote none of it, passes."""
    authors = {a.strip().lower() for a in authors}
    review = _latest([r for r in records.get("review", [])
                      if r["sha256"] == sha256 and r["reviewer"].strip().lower() not in authors and _raises(r)])
    return review is not None and review["verdict"] == "pass"


def _binding_stands(library, run):
    """Whether the binding a run went through is still there, passes its checks and is unchanged."""
    try:
        library.binding(run["binding"])
    except (UnknownBinding, ModuleRejected):
        return False
    return run["binding_sha256"] == library.binding_hash(run["binding"])


def of(technique, platform):
    """external, skeleton, drafted, reviewed or tested, of a technique on one platform."""
    if technique.external:
        return "external"
    if not technique.written_for(platform):
        return "skeleton"
    response = technique.response
    if not _reviewed(technique.records, response.sha256, [response.author]):
        return "drafted"
    run = _latest([t for t in technique.records.get("test", [])
                   if t["sha256"] == response.sha256 and same(t["platform"], platform)])
    if run is not None and run["removed"] is True and run["residue_found"] is False \
            and run["broke_unlisted"] is False and run["rollback_ok"] != "no" \
            and _binding_stands(technique.library, run):
        return "tested"
    return "reviewed"


def of_action(library, name):
    action = library.action(name)
    records = library.records(f"actions/{name}", tests=False)
    return "reviewed" if _reviewed(records, action.sha256, [action.author]) else "drafted"


def of_rules(library):
    files = library.rules_files()
    if not files:
        return "drafted"
    # a rules file need not name an author; one that does cannot review them
    authors = [data["author"] for data, broken in map(load, files)
               if not broken and isinstance(data.get("author"), str)]
    return "reviewed" if _reviewed(library.records("rules", tests=False), library.rules_hash(), authors) else "drafted"


def words_of(technique, platform=None):
    """{platform in lower case: status} of the technique's platforms, or of the one asked for (nothing when it does not
    list that one). What every answer and the catalogue say."""
    return {name.lower(): of(technique, name) for name in technique.platforms
            if platform is None or same(name, platform)}


def of_procedure(entry, rows, as_of, library, models=()):
    """A library procedure's state, computed from its records and the date given (one of PROCEDURE_STATES): proposed
    where it is only a lead, refused, checked, approved, stale, proven (a verified use and no failure since) or
    tested (a lab's run)."""
    from . import proclib
    return proclib.judge(entry, rows, library, as_of, models)["state"]
