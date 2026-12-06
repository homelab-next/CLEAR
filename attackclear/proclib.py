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
import unicodedata
from pathlib import Path

from . import answer, approval, request, sources, tomlout, trust
from .model import ProcedureRejected

LIBRARY = "library"
SCHEMA = "clear-lead/1"
RECORDS = ("approval", "recheck", "use", "test")
OUTCOMES = ("verified", "failed", "broke-unlisted", "rolled-back")
MAX_FILE = 400_000
MAX_REVISIONS = 100          # revisions of one key
MAX_FILES = 2000             # revision files in a library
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
                if not request.recomputed(self.request):
                    raise ValueError("request.json is not what its own hash says: it was changed after approval")
        except (ValueError, OSError, LookupError, TypeError, ProcedureRejected, RecursionError,
                tomllib.TOMLDecodeError) as error:
            self.problems.append(str(error)[:300])

    @property
    def family(self):
        return family(self.key) if isinstance(self.key, str) else None


def _lead_sha256(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                                     default=str).encode("ascii")).hexdigest()


def _revision_number(name):
    tail = name.rpartition("--r")[2]
    return int(tail) if tail.isdigit() else 0


def entries(root, key=None):
    """Every revision under root/procedures that is a file of this name, of the key where one is given (any version of
    its family), in order of key and revision number. A root with none, or a folder that is a link, has none. The cap
    comes after the filter: more than MAX_REVISIONS revisions of one key, or MAX_FILES files, is refused by name,
    never cut."""
    folder = _dir(root)
    if folder.is_symlink() or not folder.is_dir():
        return []
    paths = [p for p in folder.iterdir() if p.suffix == ".toml" and p.is_file() and not p.is_symlink()]
    if len(paths) > MAX_FILES:
        raise ProcedureRejected(f"{folder.parent.name or 'the library'} holds {len(paths)} revision files, over {MAX_FILES}: "
                                "nothing is offered until it is pruned")
    paths.sort(key=lambda p: (p.stem.rpartition("--r")[0], _revision_number(p.stem), p.name))
    per_key = {}
    for path in paths:
        name = path.stem.rpartition("--r")[0]
        per_key[name] = per_key.get(name, 0) + 1
    if over := sorted(n for n, count in per_key.items() if count > MAX_REVISIONS):
        raise ProcedureRejected(f"{over[0][:80]} has more than {MAX_REVISIONS} revisions: nothing of it is offered "
                                "until it is pruned")
    found = [Entry(root, path) for path in paths]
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
    days = []
    for r in rows["recheck"]:
        if r["sha256"] != entry.sha256 or r["changed"] or _day(r["date"]) is None:
            continue
        day, seen = _day(r["date"]), _day(r.get("retrieved", ""))
        # a re-reading counts only up to the day after the newest of the captures it was made from
        days.append(min(day, seen + datetime.timedelta(days=1)) if seen else day)
    return max(days).isoformat() if days else None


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
            # a source nobody dated is as old as it could be (the README: stale when no date was given)
            out.append(f"the source {sid} has no retrieval date")
            continue
        if (today - got).days < 0:
            out.append(f"the source {sid} was retrieved {(got - today).days} days after {as_of}: the date given is too early")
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
        if late := approval.approved_after(rows["approval"], entry.sha256, as_of):
            return {**out, "why": [f"the date given, {as_of}, is before the approval of {late}"], "checked": checked}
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


def _set_aside(entry, candidates):
    """Whether a higher revision of the family failed in use (or broke something unlisted) after this one was last
    approved: a failure of a revision stops every lower one from being offered until a person approves it again."""
    own = [r["date"] for r in records(entry.root, entry.key)["approval"] if r.get("procedure_sha256") == entry.sha256]
    for other, _ in candidates:
        if other.rev <= entry.rev or other.problems or other.public:
            continue
        failed = [u["date"] for u in records(other.root, other.key)["use"] if u["sha256"] == other.sha256
                  and u["outcome"] in ("failed", "broke-unlisted")]
        if failed and not any(day > max(failed) for day in own):
            return True
    return False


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
    live = [(e, j) for e, j in live if not _set_aside(e, candidates)]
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
    listed = []
    for entry in found.entries:         # only what the manifest lists, under the name the bundle stores it by
        stored = sources._stored(entry["id"], entry["name"])
        (target / "sources" / stored).write_bytes(sources.read_regular(folder / "sources" / stored, answer.MAX_CAPTURE))
        listed.append({**entry, "name": stored})
    if found.entries:
        manifest = {"schema": sources.SCHEMA, "sources": listed}
        (target / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    if (folder / "provenance.toml").is_file():
        (target / "provenance.toml").write_bytes(sources.read_regular(folder / "provenance.toml", answer.MAX_CAPTURE))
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


# --- promotion: what goes to a library, and what never does ---

def _prefixes(forbidden):
    found = {}
    for words, value in forbidden.items():
        joined = "".join(words)
        for n in range(1, len(joined) + 1):
            found.setdefault(joined[:n], set()).add((joined, value))
    return found


def _unquote(text):
    """A text with each %XX (two hex digits) read as the byte it stands for, once; what is not valid UTF-8 is left."""
    def byte_run(found):
        data = bytes(int(h, 16) for h in re.findall(r"%([0-9a-fA-F]{2})", found.group(0)))
        return data.decode("utf-8", "replace")
    return re.sub(r"(?:%[0-9a-fA-F]{2})+", byte_run, text)


def _hits(text, index):
    """The values of the incident that a text holds, written apart or together, never as part of a longer word. A text
    is read as it is and again with its percent-encoding decoded once and its full-width forms made plain."""
    out = set()
    plain = unicodedata.normalize("NFKC", _unquote(str(text)))
    for said in {str(text), plain}:
        tokens = request._words(said)
        for start in range(len(tokens)):
            run = ""
            for token in tokens[start:]:
                run += token
                if run not in index:
                    break
                out |= {value for joined, value in index[run] if joined == run}
    return out


def _strings(value, where=""):
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, f"{where} {k}".strip())
    elif isinstance(value, list):
        for n, v in enumerate(value, 1):
            yield from _strings(v, f"{where} {n}".strip())


def leaks(research, forbidden, record_id, step_ids):
    """What of the incident is in a procedure, as lines that say where: an identity value or candidate, the incident's
    id, a step id of its plan, in the answer, the provenance or any capture."""
    index = _prefixes(forbidden)
    out = []
    body = {k: v for k, v in research.answer.items() if k not in ("schema", "request", "request_sha256")}
    for where, text in [*_strings(body, "answer"), *_strings(list(research.provenance.values()), "provenance")]:
        out += [f"{where}: holds {value[:100]!r}, which is of the incident" for value in sorted(_hits(text, index))]
        if STEP_ID.search(text) or any(i in text for i in step_ids):
            out.append(f"{where}: holds a step id of the plan")
        if record_id and record_id in text:
            out.append(f"{where}: holds the incident's id")
    for entry in research.entries:
        out += [f"manifest {entry['id']}: its file name holds {value[:100]!r}, which is of the incident"
                for value in sorted(_hits(entry["name"], index))]
        text = "\n".join(str(line) for line in research.lines(entry["id"]))
        out += [f"capture {entry['id']}: holds {value[:100]!r}, which is of the incident"
                for value in sorted(_hits(text, index))]
    return out


def promote(research, asked, key, forbidden, record_id, step_ids, library, to, *, public=False,
            problems_of_answer=(), models=()):
    """Put an answer into a library as the next revision of its key: (the entry, or for public the lead's file). It
    refuses what holds anything of the incident, and what does not pass its checks. Nothing travels with it that
    says whose it was: no approval, no incident id, no step id. Approval for a library is a new act."""
    if problems_of_answer:
        raise ProcedureRejected("the answer does not pass its checks: " + "; ".join(problems_of_answer[:5]))
    kept = {sources._stored(e["id"], e["name"]) for e in research.entries}
    folder = Path(research.folder, "sources")
    if folder.is_dir() and (extra := sorted(p.name for p in folder.iterdir() if p.name not in kept)):
        raise ProcedureRejected(f"the sources folder holds files the manifest does not list ({', '.join(extra)[:200]}): "
                                "only what is listed is scanned, and nothing else goes into a library")
    if found := leaks(research, forbidden, record_id, step_ids):
        raise ProcedureRejected("it holds something of the incident, and what leaves is generic: " + "; ".join(found[:5]))
    existing = [e for e in entries(to, key) if not e.problems]
    top = max((e for e in existing if e.public == public), key=lambda e: e.rev, default=None)
    rev, replaces = (top.rev + 1, top.sha256) if top else (1, "")
    if public:
        return write_lead(to, key, rev, replaces, research)
    return write_revision(to, key, rev, research.folder, asked, replaces, answer_data=research.answer)


def lead_rows(research, key, rev, replaces, limits=None):
    """The lead a public library keeps of an answer: its statements without a command, the places and hashes of what it
    cites, and what each cited line says where that is no command, within the limits."""
    limits = limits or {"excerpt": 300, "source": 2000}
    found = research.answer

    def plain(row, *keep):
        return {k: row[k] for k in keep if k in row}

    cited = {}
    for _, _, row in answer.rows(found):
        for at in row.get("at", []):
            cited.setdefault(at.partition(":")[0], set()).add(at)
    used = {e["id"]: e for e in research.entries}
    sources_ = [{"id": sid, "url": research.provenance[sid].get("url", ""), "retrieved": research.provenance[sid].get(
        "retrieved", ""), "sha256": used[sid]["sha256"]} for sid in sorted(cited) if sid in used
        and research.provenance.get(sid, {}).get("url")]
    out = {"schema": SCHEMA, "key": key, "rev": rev, "supersedes": replaces,
           "applies": plain(found["applies"], "product", "versions", "not_for", "at"),
           "prerequisite": [plain(r, "text", "at") for r in found.get("prerequisite", [])],
           "step": [plain(r, "n", "do", "effect", "reversible", "breaks", "visible", "at") for r in found.get("step", [])],
           "verification": [plain(r, "text", "at") for r in found.get("verification", [])],
           "rollback": [plain(r, "of", "text", "at") for r in found.get("rollback", [])],
           "breaks": [plain(r, "text", "at") for r in found.get("breaks", [])],
           "blind": [plain(r, "text", "at") for r in found.get("blind", [])],
           "gap": [plain(r, "item", "searched") for r in found.get("gap", [])],
           "source": sources_}
    # the lines that say a command are not copied: only what the statements say, and a line that is no command
    commanded = {at for table in ("step", "verification", "rollback") for r in found.get(table, []) if "command" in r
                 for at in r.get("at", [])}
    spent, excerpt = {}, []
    for table in ("prerequisite", "breaks", "blind", "step", "verification", "rollback"):
        for row in found.get(table, []):
            for at in row.get("at", []):
                if at in commanded or any(e["at"] == at for e in excerpt):
                    continue
                text = answer.excerpt(research, at)[:limits["excerpt"]]
                sid = at.partition(":")[0]
                if text and spent.get(sid, 0) + len(text) <= limits["source"] and any(
                        s["id"] == sid for s in sources_):
                    spent[sid] = spent.get(sid, 0) + len(text)
                    excerpt.append({"at": at, "text": text})
    out["excerpt"] = excerpt
    return {k: v for k, v in out.items() if v != []}


def write_lead(root, key, rev, replaces, research):
    """The public library's file for a revision: a lead, which `check` must pass or nothing is written."""
    rows = lead_rows(research, key, rev, replaces)
    name = name_of(key, rev)
    folder = _dir(root)
    file = folder / f"{name}.toml"
    if folder.is_symlink() or file.exists() or file.is_symlink():
        raise ProcedureRejected(f"{name} is already in the library: a revision is never edited")
    folder.mkdir(parents=True, exist_ok=True)
    file.write_text(tomlout.dumps(rows), encoding="utf-8")
    found = Entry(root, file)
    bad = found.problems or lead_problems(found, {"excerpt": 300, "source": 2000})
    if bad:
        file.unlink()
        raise ProcedureRejected("not for the public library: " + "; ".join(bad[:5]))
    return found


# --- looking again, and recording a use ---

def _must_not_renew(name, research, new):
    """Why this person may not say a re-reading found nothing changed; None where they may."""
    from . import principal
    if not approval.person(name) or principal.kind_of(name) not in (None, "person") or principal.mixed_script(name):
        return f"{name[:100]!r} is not a person's name: only a person renews"
    researchers = {approval.person(research.answer.get("researcher", "")),
                   *(approval.person(p.get("retrieved_by", "")) for p in research.provenance.values()),
                   *(approval.person(p.get("retrieved_by", "")) for p in new.provenance.values()),
                   *(approval.person(p.get("by", "")) for p in new.provenance.values())}
    if approval.person(name) in researchers:
        return f"{name[:100]} did the research or took the new captures, and whoever looked does not renew"
    return None


def _moment(text):
    """When a capture says it was retrieved, as a UTC time; None where it does not say so in a form that can be read."""
    try:
        got = datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return got if got.tzinfo else got.replace(tzinfo=datetime.timezone.utc)


def _fresh(entry, new, date, limit, today):
    """(why the new captures are not a new reading of the cited pages, or None; the newest retrieval time of those it
    reads). A new reading: each cited address is there with a retrieval time later than the old capture's and within `limit` days before the date, the date
    is no later than the day after the newest of them (nor later than today where today is given), and they are not
    the old captures again."""
    from . import checks
    when = checks.as_date(date)
    old = {row.get("url"): row for row in entry.research.provenance.values() if row.get("url")}
    news = {row.get("url"): sid for sid, row in new.provenance.items() if row.get("url")}
    cited = {entry.research.provenance.get(at.partition(":")[0], {}).get("url")
             for _, _, row in answer.rows(entry.research.answer) for at in row.get("at", [])} - {None}
    newest = None
    for url in sorted(cited & set(news)):
        got, before = _moment(new.provenance[news[url]].get("retrieved")), _moment(old[url].get("retrieved"))
        if got is None:
            return f"a new capture of {url[:80]} does not say when it was retrieved", None
        if before is not None and got <= before:
            return f"the new capture of {url[:80]} is not later than the one the procedure cites: a re-reading is new", None
        if (when - got.date()).days > limit:
            return f"the new capture of {url[:80]} is more than {limit} days before {date}", None
        newest = got if newest is None or got > newest else newest
    if newest is not None and when > newest.date() + datetime.timedelta(days=1):
        return f"{date} is later than the day after the newest new capture ({newest.date().isoformat()})", None
    if today is not None and when > today:
        return f"{date} is in the future", None
    ours = {(e["sha256"], str(entry.research.provenance.get(e["id"], {}).get("retrieved")))
            for e in entry.research.entries}
    theirs = {(e["sha256"], str(new.provenance.get(e["id"], {}).get("retrieved"))) for e in new.entries}
    if theirs and theirs <= ours:
        return "the new captures are the procedure's own captures again, not a new reading", None
    return None, newest.isoformat() if newest else ""


def renew(root, entry, folder, by, date, *, limit=30, today=None):
    """Compare what the procedure cites with new captures of the same addresses. Every cited span unchanged: a recheck
    row that renews it. A span that changed (or whose page is not in the folder) is reported and the revision stays
    stale: it goes back to full research. Returns the spans that changed."""
    from . import checks
    if entry.public or entry.problems:
        raise ProcedureRejected("only a procedure of a library is renewed")
    if checks.as_date(date) is None:
        raise ProcedureRejected("the date is a real calendar date, YYYY-MM-DD")
    new = answer.Research(folder)
    if why := _must_not_renew(by, entry.research, new):
        raise ProcedureRejected(why)
    why, seen = _fresh(entry, new, date, limit, today)
    if why:
        raise ProcedureRejected(f"not renewed: {why}")
    by_url = {row.get("url"): sid for sid, row in new.provenance.items() if row.get("url")}
    changed = []
    for _, _, row in answer.rows(entry.research.answer):
        for at in row.get("at", []):
            old_sid, _, rest = at.partition(":")
            url = entry.research.provenance.get(old_sid, {}).get("url")
            if not url:
                continue            # a local document is not looked at again from here
            moved = by_url.get(url)
            try:
                same = moved is not None and answer.excerpt(new, f"{moved}:{rest}") == answer.excerpt(entry.research, at)
            except ValueError:
                same = False
            if not same and at not in changed:
                changed.append(at)
    append(root, entry.key, "recheck", {"sha256": entry.sha256, "date": date, "by": by.strip(), "changed": changed,
                                         **({"retrieved": seen} if seen else {})})
    if changed:
        raise ProcedureRejected("a cited span changed, so the procedure is not renewed and goes back to research: "
                                + ", ".join(changed[:10]))
    return changed


def used(root, key, library, outcome, date, version, *, sha256):
    """Record that the procedure for a version of a key was used: a row of exactly four keys, with no incident, host or
    person in it. It is recorded against the revision whose hash is given (the one the plan carried), which must be of
    the key's family and cover the version; a newer revision is never charged with another's use."""
    from . import checks
    if outcome not in OUTCOMES:
        raise ProcedureRejected(f"the outcome is one of {', '.join(OUTCOMES)}")
    if checks.as_date(date) is None:
        raise ProcedureRejected("the date is a real calendar date, YYYY-MM-DD")
    found = [e for e in entries(root, key) if not e.public and not e.problems and e.sha256 == sha256]
    if not found:
        raise ProcedureRejected(f"no revision of {key} has the hash {str(sha256)[:64]}: the plan says the hash it carried")
    top = found[0]
    applies = top.research.answer["applies"]
    if not version_in(version, applies.get("versions", [])) or version_in(version, applies.get("not_for", [])):
        raise ProcedureRejected(f"{top.name} does not cover version {version[:40]}")
    judged = judge(top, records(root, top.key), library, date)
    if judged["state"] == "stale" or not (judged["got"] or {}).get("approved"):
        raise ProcedureRejected(f"{top.name} is not approved on {date}, so no use of it is recorded")
    append(root, top.key, "use", {"sha256": top.sha256, "date": date, "version": version, "outcome": outcome})
    return top


# --- a supplied runbook, offered to the library as an answer to be checked and approved ---

def key_of(action, product, version):
    """The key of a procedure for an action on a product and a version, as the plan names it."""
    return f"{action}/{slug_of(product)}/{slug_of(version)}"


def runbook_answer(item, action, request_, source, date, who):
    """(the answer's data) of a supplied runbook: its steps as the person's own words, quoted from the lines of the pack
    source that say them, with the labels of the action itself and never lower. What the runbook does not say is a gap,
    said so: nothing is invented to fill a place."""
    at = [f"{source}:{span}" for span in item["spans"]]
    steps = []
    for number, row in enumerate(item["steps"], 1):
        text = row["text"]
        entry = {"n": number, "do": text, "effect": action.effect, "reversible": action.reversible,
                 "breaks": "not stated by the runbook", "visible": bool(action.visible), "at": at}
        # a command in backticks is a command of the answer, so the danger screen and the reference see it
        commands = re.findall(r"`([^`\n]{1,300})`", text)
        if commands:
            entry["command"] = commands[0]
            entry["shell"] = "posix"
        steps.append(entry)
    said = {"schema": answer.SCHEMA, "request": request_["id"], "request_sha256": request_["sha256"],
            "researcher": who, "result": "partly",
            "applies": {"product": request_["product"]["name"], "versions": [request_["product"].get("version") or "unknown"],
                        "not_for": [], "at": at},
            "step": steps,
            "gap": [{"item": name, "searched": "the runbook supplied by the organisation does not say"}
                    for name in ("prerequisites", "verify", "rollback", "breaks", "blind", "conflicts")]}
    return said
