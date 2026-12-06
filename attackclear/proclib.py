"""The procedure library (design 7.10): what was researched and approved once is not researched again, and nothing of an
incident goes with it.

A library root has the shape of a data folder:

    ROOT/procedures/<key with "/" as "--">--r<n>.toml   the answer, and key, rev, supersedes beside it
    ROOT/procedures/<the same name>/                    its captures, provenance.toml and request.json
    ROOT/records/procedures/<key with "/" as "-">.toml  [[approval]], [[recheck]], [[use]]

A revision is its hash (answer.sha256) and is never edited: a better one is the next revision, which names the hash it
replaces. An approval for a library is an act of its own ("right in general for these versions"): it carries the record
id "library", so it counts nowhere else, and an approval of an incident counts nowhere here.

The public library (ROOT = the data folder) holds leads, never procedures: no command, no capture, the excerpts within
their caps and invented products only. A lead says what to look for and where. It is never trusted, never carried by a
plan as approved, and never marks a step done.
"""

import datetime
import hashlib
import json
import re
import tomllib
from pathlib import Path

from . import answer, approval, request, sources, tomlout, trust
from .model import ProcedureRejected

LIBRARY = "library"
SCHEMA = "clear-lead/1"
RECORDS = ("approval", "recheck", "use", "test")
OUTCOMES = ("verified", "failed", "broke-unlisted", "rolled-back")
MAX_FILE = 400_000
MAX_REVISIONS = 200
# what the public folder may hold: invented products only (their names begin so), and none of these words
INVENTED = "example"
DENIED = ("password", "passphrase", "secret key", "private key", "api key", "bearer", "begin rsa", "begin openssh")
NAME = re.compile(r"[a-z0-9][a-z0-9.-]*(--[a-z0-9][a-z0-9.-]*)*--r[1-9][0-9]{0,5}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,39}")
STEP_ID = re.compile(r"[a-z0-9-]+@[a-z]+:\S+")


def name_of(key, rev):
    return f"{key.replace('/', '--')}--r{rev}"


def records_name(key):
    return key.replace("/", "-")


def family(key):
    """The key without its versions: what the action does and to which product, which every revision of it shares."""
    parts = key.split("/")
    return (parts[0], parts[1] if len(parts) > 1 else "", parts[3] if len(parts) > 3 else "")


# --- versions ---

def _numbers(version):
    return [int(p) if p.isdigit() else p for p in re.split(r"[.-]", version)]


def _less(one, other):
    """Part by part, numbers as numbers; a number is below a word, so a missing part is the least."""
    for a, b in zip(one, other):
        if a != b:
            if isinstance(a, int) and isinstance(b, int):
                return a < b
            return str(a) < str(b) if type(a) is type(b) else isinstance(a, int)
    return len(one) < len(other)


def version_in(version, spec):
    """Whether a version is covered by a list of: an exact version, "12.*" (any version under 12), or a closed range
    "12.0..12.9". Compared by parts as numbers, so 12.10 comes after 12.9. Nothing else matches."""
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        return False
    have = _numbers(version)
    for item in spec if isinstance(spec, (list, tuple)) else []:
        if not isinstance(item, str) or not item:
            continue
        if ".." in item:
            low, _, high = item.partition("..")
            if _VERSION.fullmatch(low) and _VERSION.fullmatch(high) and not _less(have, _numbers(low)) \
                    and not _less(_numbers(high), have):
                return True
        elif item.endswith(".*"):
            head = _numbers(item[:-2]) if _VERSION.fullmatch(item[:-2]) else None
            if head and have[:len(head)] == head and len(have) > len(head):
                return True
        elif item == version or (_VERSION.fullmatch(item) and _numbers(item) == have):
            return True
    return False


# --- reading the library ---

def _dir(root):
    return Path(root, "procedures")


def _toml_file(path):
    return tomllib.loads(sources.read_regular(path, MAX_FILE).decode("utf-8"))


class Entry:
    """One revision, read once. Anything wrong with it is in `problems`; it is then not offered and not approved."""

    def __init__(self, root, path):
        self.root, self.file, self.name = Path(root), Path(path), Path(path).stem
        self.key = self.rev = self.supersedes = self.sha256 = None
        self.research = self.request = self.rows = None
        self.public, self.problems = False, []
        try:
            data = _toml_file(self.file)
            self.key, self.rev = data.pop("key", None), data.pop("rev", None)
            self.supersedes = data.pop("supersedes", "")
            self.public = data.get("schema") == SCHEMA
            if not isinstance(self.key, str) or not isinstance(self.rev, int) or isinstance(self.rev, bool) \
                    or not isinstance(self.supersedes, str):
                raise ValueError("a revision says its key (text), its rev (a whole number) and what it supersedes")
            if not NAME.fullmatch(self.name) or self.name != name_of(self.key, self.rev):
                raise ValueError(f"the file name is not the key and rev ({name_of(self.key, self.rev)[:200]})")
            if self.public:
                self.rows = data
                self.sha256 = _lead_sha256(data)
            else:
                folder = self.file.with_suffix("")
                self.research = answer.Research(folder, answer=data)
                self.sha256 = answer.sha256(self.research)
                self.request = json.loads(sources.read_regular(folder / "request.json", MAX_FILE).decode("utf-8"))
                if not isinstance(self.request, dict) or self.request.get("sha256") != data.get("request_sha256") \
                        or self.request.get("id") != data.get("request"):
                    raise ValueError("request.json is not the request this answer is to")
        except (ValueError, OSError, LookupError, TypeError, ProcedureRejected, RecursionError,
                tomllib.TOMLDecodeError) as error:
            self.problems.append(str(error)[:300])

    @property
    def family(self):
        return family(self.key) if isinstance(self.key, str) else None


def _lead_sha256(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                                     default=str).encode("ascii")).hexdigest()


def entries(root, key=None):
    """Every revision under root/procedures that is a file of this name, of the key where one is given (any version of
    its family). A root with none, or a folder that is a link, has none."""
    folder = _dir(root)
    if folder.is_symlink() or not folder.is_dir():
        return []
    found = []
    for path in sorted(folder.iterdir())[:MAX_REVISIONS]:
        if path.suffix == ".toml" and path.is_file() and not path.is_symlink():
            found.append(Entry(root, path))
    if key is not None:
        found = [e for e in found if e.family == family(key)]
    return found


def records(root, key):
    """{"approval", "recheck", "use", "test": [rows]} of a key's records file; a file that is not one raises
    ProcedureRejected."""
    path = Path(root, "records", "procedures", f"{records_name(key)}.toml")
    out = {name: [] for name in RECORDS}
    if not (path.exists() or path.is_symlink()):
        return out
    try:
        data = _toml_file(path)
    except (ValueError, tomllib.TOMLDecodeError) as error:
        raise ProcedureRejected(f"{path.name}: {str(error)[:200]}") from None
    if set(data) - set(RECORDS) or not all(isinstance(data.get(k, []), list) and all(
            isinstance(r, dict) for r in data.get(k, [])) for k in RECORDS):
        raise ProcedureRejected(f"{path.name}: holds [[approval]], [[recheck]], [[use]] and [[test]] rows")
    for row in data.get("recheck", []):
        if not (isinstance(row.get("sha256"), str) and isinstance(row.get("date"), str)
                and isinstance(row.get("by"), str) and isinstance(row.get("changed"), list)):
            raise ProcedureRejected(f"{path.name}: a recheck says its sha256, date, by and what changed")
    for row in data.get("use", []):
        if set(row) != {"sha256", "date", "version", "outcome"} or row["outcome"] not in OUTCOMES \
                or not all(isinstance(v, str) for v in row.values()):
            raise ProcedureRejected(f"{path.name}: a use says its sha256, date, version and outcome, and nothing else")
    out.update({k: data.get(k, []) for k in RECORDS if k != "approval"})
    out["approval"] = approval.read(Path(path).parent, path.name, also=("recheck", "use", "test"))
    return out


# --- staleness ---

def renewed(entry, rows):
    """The latest day this revision's sources were looked at again and found unchanged, or None."""
    days = [r["date"] for r in rows["recheck"] if r["sha256"] == entry.sha256 and not r["changed"]
            and _day(r["date"]) is not None]
    return max(days) if days else None


def _day(text):
    try:
        return datetime.date.fromisoformat(str(text)[:10])
    except ValueError:
        return None


def stale(entry, rows, as_of, limits, checks_now=()):
    """Why this revision is too old to use on the date given: [] where it is not. as_of None says so and nothing
    more: no clock is read. checks_now: what it no longer passes (the trust table, the danger table, the reference)."""
    if as_of is None:
        return ["no date given"]
    today = _day(as_of)
    if today is None:
        return ["no date given"]
    out = []
    found = entry.research
    cited = {at.partition(":")[0] for _, _, row in answer.rows(found.answer) for at in row.get("at", [])}
    again = _day(renewed(entry, rows))
    for sid in sorted(cited):
        source = found.provenance.get(sid, {})
        got = _day(source.get("retrieved", ""))
        if got is None:
            continue
        got = max(got, again) if again else got
        age = (today - got).days
        if age > limits["advisory_age_days" if source.get("advisory") else "max_age_days"]:
            out.append(f"the source {sid} was retrieved {age} days before {as_of}")
    return out + [f"it no longer passes: {line[:200]}" for line in checks_now]


# --- judging a revision ---

def _asked(entry):
    return entry.request


def judge(entry, rows, library, as_of, models=(), table=None, reference=None, effects=None):
    """{"state", "why", "checked", "got"} of one revision of a private library: proposed (it does not pass), refused,
    checked (it passes), approved (by the people it needs, for its own hash), stale, and from approved on proven or
    tested by what its records say."""
    out = {"state": "refused", "why": list(entry.problems), "checked": None, "got": None}
    if entry.public:
        return {**out, "state": "proposed", "why": ["a public lead holds no command and no capture: it is not a procedure"]}
    if entry.problems:
        return out
    try:
        limits = request.load_rules(library.data_dir)["limits"]
        action = library.actions[family(entry.key)[0]]
        checked = approval.checks_of(entry.research, entry.request, library, None, None,
                                     table or trust.load_table(library.data_dir), models, reference=reference,
                                     effects=effects)
        checked["record_id"] = LIBRARY
        if checked["problems"]:
            return {**out, "why": checked["problems"][:10], "checked": checked}
        old = stale(entry, rows, as_of, limits)
        got = approval.counted(entry.research, rows["approval"], action, checked, models)
        state = "approved" if got["approved"] else "checked"
        out.update(state=state, why=[] if got["approved"] else got["why"][:10], checked=checked, got=got)
        if old:
            out.update(state="stale", why=old)
            return out
        if state == "approved":
            out["state"] = _earned(entry, rows)
    except (ValueError, KeyError, LookupError, TypeError, ProcedureRejected) as error:
        out.update(state="refused", why=[str(error)[:300]])
    return out


def _earned(entry, rows):
    """approved, proven or checked, by the uses of exactly this revision after it was approved: the last of a verified
    use and a failed or broke-unlisted one decides. tested: a lab's run of exactly this revision that removed what it
    set out to and broke nothing unlisted (design section 5); CLEAR runs none of it."""
    uses = [u for u in rows["use"] if u["sha256"] == entry.sha256]
    failed = max((i for i, u in enumerate(uses) if u["outcome"] in ("failed", "broke-unlisted")), default=-1)
    verified = max((i for i, u in enumerate(uses) if u["outcome"] == "verified"), default=-1)
    if failed > verified:
        return "checked"
    if verified < 0:
        return "approved"
    runs = [t for t in rows["test"] if t.get("sha256") == entry.sha256]
    if runs and runs[-1].get("removed") is True and runs[-1].get("residue_found") is False \
            and runs[-1].get("broke_unlisted") is False and runs[-1].get("rollback_ok") != "no":
        return "tested"
    return "proven"


def covers(found, applies):
    """Why a procedure does not cover what a step's facts say; None where it does. The version of the product the
    answer applies to, listed or in a listed range and not in `not_for`."""
    if found["missing"]:
        return f"the record does not say: {', '.join(found['missing'])}; add it and plan again"
    of = found["of"]
    wanted = of.get("version") if of and str(applies.get("product", "")).casefold() == of["name"].casefold() \
        else found["version"]
    if of and not of.get("version"):
        return f"the record does not say the version of {of['name'][:60]}; add it and plan again"
    if wanted is None:
        return None
    if not version_in(wanted, applies.get("versions", [])) or version_in(wanted, applies.get("not_for", [])):
        return f"it applies to {', '.join(applies.get('versions', []))[:80]}, and the record says {wanted[:40]}"
    return None


def best(key, roots, library, as_of, found=(), models=(), table=None, reference=None, effects=None):
    """(the entry offered or None, its judgement, notes). Of every revision of the key's family in each root, in
    order: the highest approved, unstale revision that covers what the steps' facts say. Revisions of one number that
    differ and both qualify are a conflict, carried as a note and offering neither. A revision that does not cover the
    version is not offered at all."""
    notes, candidates = [], []
    for root in roots:
        if root is None:
            continue
        try:
            for entry in entries(root, key):
                if entry.public:
                    continue
                rows = records(root, entry.key)
                if any(covers(f, entry.research.answer.get("applies", {})) for f in found) if found and not entry.problems \
                        else False:
                    continue
                candidates.append((entry, judge(entry, rows, library, as_of, models, table, reference, effects)))
        except ProcedureRejected as error:
            notes.append(f"{Path(root).name}: {str(error)[:200]}")
    if not candidates:
        return None, None, notes
    live = [(e, j) for e, j in candidates if j["state"] in ("approved", "proven", "tested")]
    if live:
        top = max(e.rev for e, _ in live)
        same = [(e, j) for e, j in live if e.rev == top]
        if len({e.sha256 for e, _ in same}) > 1:
            notes.append(f"two different files of revision r{top} both qualify: a person chooses between them")
            return None, same[0][1] | {"state": "checked", "why": notes[-1:]}, notes
        return (*same[0], notes)
    # nothing qualifies: the latest says why
    entry, judged = max(candidates, key=lambda c: (c[0].rev, c[0].sha256))
    return None, judged, notes


# --- writing: the one place that does ---

def _write_records(root, key, rows):
    path = Path(root, "records", "procedures", f"{records_name(key)}.toml")
    if path.is_symlink():
        raise ProcedureRejected("a records file is a link")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(tomlout.dumps({k: rows[k] for k in RECORDS if rows[k]}), encoding="utf-8")


def append(root, key, table, row):
    """One row at the end of a table of a key's records file."""
    rows = records(root, key)
    rows[table] = [*rows[table], row]
    _write_records(root, key, rows)


def write_revision(root, key, rev, folder, asked, supersedes="", answer_data=None):
    """Put a research folder (its captures, provenance and answer) into the library as revision rev of key. Nothing is
    read from or written to anywhere else, and a revision that is there is never replaced."""
    root, folder = Path(root), Path(folder)
    name = name_of(key, rev)
    target, file = _dir(root) / name, _dir(root) / f"{name}.toml"
    if target.exists() or file.exists() or target.is_symlink() or file.is_symlink() or _dir(root).is_symlink():
        raise ProcedureRejected(f"{name} is already in the library: a revision is never edited")
    found = answer.Research(folder)
    data = dict(found.answer if answer_data is None else answer_data)
    (target / "sources").mkdir(parents=True)
    for path in sorted((folder / "sources").iterdir()) if (folder / "sources").is_dir() else []:
        (target / "sources" / path.name).write_bytes(sources.read_regular(path, answer.MAX_CAPTURE))
    for part in ("manifest.json", "provenance.toml"):
        if (folder / part).is_file():
            (target / part).write_bytes(sources.read_regular(folder / part, answer.MAX_CAPTURE))
    (target / "request.json").write_text(json.dumps(asked, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    file.write_text(tomlout.dumps({"key": key, "rev": rev, "supersedes": supersedes, **data}), encoding="utf-8")
    return Entry(root, file)


def approve(root, entry, library, by, role, date, version, chose, acknowledged, cleared, models=(), *, sha256,
            asserted=(), overridden=(), reference=None, effects=None):
    """Append one person's approval of this revision, for the library. sha256: what the approver was shown; anything
    that would approve nothing raises ProcedureRejected and writes nothing."""
    if entry.problems or entry.public or sha256 != entry.sha256:
        raise ProcedureRejected("the procedure is not the one that was shown, or it is not a procedure: " +
                                ("; ".join(entry.problems) if entry.problems else "show it again"))
    action = library.actions[family(entry.key)[0]]
    checked = approval.checks_of(entry.research, entry.request, library, None, None,
                                 trust.load_table(library.data_dir), models, reference=reference, effects=effects)
    checked["record_id"] = LIBRARY
    if checked["problems"]:
        raise ProcedureRejected("the answer fails its checks, so it is not approved: " + "; ".join(checked["problems"][:10]))
    row = {"procedure_sha256": entry.sha256, "request_sha256": checked["request_sha256"], "record_id": LIBRARY,
           "by": by.strip(), "role": role, "date": date, "version": version, "chose": sorted(chose),
           "acknowledged": sorted(acknowledged), "cleared": sorted(cleared), "asserted": sorted(asserted),
           "overridden": sorted(overridden)}
    if found := approval._row_problems(entry.research, row, action, checked, models):
        raise ProcedureRejected("; ".join(found))
    append(root, entry.key, "approval", row)


def leads(data_dir, key):
    """What the public library says to look for, for a key's family: the highest revision's key, rev and hash. A lead
    is a pointer for a researcher, never a procedure."""
    found = [e for e in entries(data_dir, key) if e.public and not e.problems]
    top = max(found, key=lambda e: e.rev, default=None)
    return None if top is None else {"key": top.key, "rev": top.rev, "sha256": top.sha256, "origin": "public"}


def _walk(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def _text(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _text(v)
    elif isinstance(value, list):
        for v in value:
            yield from _text(v)


def lead_problems(entry, limits):
    """What makes a file of the public library more than a lead: a command, a capture, an excerpt over its limit, a
    word of the denied list, a product that is not invented, an approval, an incident id or a step id."""
    out, rows = [], entry.rows
    if not entry.public:
        return ["it is not a lead: a public file has the schema " + SCHEMA]
    if any(k in ("command", "shell") for k, _ in _walk(rows)):
        out.append("a public file holds no command: commands live in the environment's procedures and bindings")
    if any(k in ("approval", "approvals", "record_id", "by", "researcher", "retrieved_by") for k, _ in _walk(rows)):
        out.append("an approval, a name or an incident id does not travel")
    names = [entry.key.split("/")[1] if entry.key.count("/") >= 1 else "",
             *(entry.key.split("/")[3:4]), str((rows.get("applies") or {}).get("product", ""))]
    for name in names:
        if name and not slug_of(name).startswith(INVENTED):
            out.append(f"{name[:60]!r} is not an invented product: for now only invented products are public")
    total = {}
    for row in rows.get("excerpt", []):
        text = row.get("text", "") if isinstance(row, dict) else ""
        if len(text) > limits["excerpt"]:
            out.append(f"an excerpt of {row.get('at')} is over {limits['excerpt']} characters")
        total[str(row.get("at", "")).partition(":")[0]] = total.get(str(row.get("at", "")).partition(":")[0], 0) + len(text)
    out += [f"the excerpts of {sid} are over {limits['source']} characters together" for sid, n in sorted(total.items())
            if n > limits["source"]]
    for text in _text(rows):
        low = text.casefold()
        out += [f"it holds {word!r}, which is denied" for word in DENIED if word in low]
        if STEP_ID.search(text):
            out.append("it holds a step id of a plan")
    return sorted(set(out))


def slug_of(text):
    return re.sub(r"[^a-z0-9.]+", "-", str(text).lower()).strip("-.")
