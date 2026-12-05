# Build notes

Where the plan was silent, wrong or ambiguous, the reading taken. `decisions.md` still overrides everything.

## Task 1
- `README.md`, `LICENSE`, `NOTICE` and `.gitignore` were already there; only `NOTICE` gained the ATT&CK line.
- No cached STIX file was in HUNT's cache: the pinned file was downloaded from `build.URL` and its hash checked.
- `__main__.py` imports `cli`, which arrives in Task 7.
- The no-action test forbids more than the plan lists (also `importlib`, `multiprocessing`, `pty`, `posix`,
  `builtins`, `eval`, `exec`, `__import__`, `os.fork`, `os.kill`, `os` passed on as a value), because each is another
  way to the same two things.
- `test_hygiene.py` is a check of the repository, copied from HUNT: it passed as soon as it was written.

## Task 3
- `target` also takes `"technique"`: Task 21's `hunt` action targets a technique, which the Task 3 list leaves out.
- `reversible != "no"` needs `rollback`, taken to the letter: a read-only action (which must be `yes`) says in one
  line that there is nothing to undo.
- `classes` and `platforms` must not be empty. `needs` is optional. `author` is capped at 100, as in HUNT.
- The command-line pattern is applied to `do`, `verify` and `rollback` only, as listed; `title`, `breaks`, `needs`
  and `visible_how` are left to review. The pattern also refuses a semicolon between words.

## Task 4
- In `[[uses]]` every key but `when` is required, `platform` too.
- `function:` and `type:` take only the design's values (`model.DEVICE_FUNCTIONS`, whose list ends in "…" in the design
  and is closed here; `model.USER_TYPES`), so a misspelt condition is refused instead of never holding.
- A parent technique may have entity `uses` when it has `[[triage]]`; without triage, only incident `uses`.
- The command-line pattern is applied to `residue`, `blind`, `why`, `claim` and `external` (also prose), not to
  `weakness` or a triage `if`.
- `ref:` sources are HUNT's: sigma, splunk, atomic, car, hearth; such a basis is not read for denied terms.
- A response that names an action whose file is rejected is rejected too.

## Task 5
- `sources` (a section HUNT fills from credits) lists the `basis` values the response's uses rest on.
- A rejected action raises `ModuleRejected` from `Library.action`; an unknown one `UnknownAction`.
- `tested` takes the single latest run of the hash on the platform; if that run's binding is gone or changed, an
  earlier run does not stand in for it.
- Rules files have no required author, so any reviewer's pass counts unless a rules file names that reviewer under
  `author`. An empty `rules/` is never `reviewed`.
- `check` also reads `rules/` (readable TOML, denied terms) until Task 15 gives it a format.

## Task 6
- `how`, `approver` and `automated` are required for a bound action; `window` and `[defaults]` are optional.
- `synthetic-stack` binds no action: the actions arrive with Task 21, which should add its `[action.*]` entries.

## Task 7
- `get --binding` prints `missing actions here: ...` before the status line, as HUNT prints missing evidence.
- `hash` takes exactly one of an ID, `--rules` or `--action`; `--binding` only with an ID.
- A technique's sections are `summary, mitigations, residue, uses, implies, locate, harden, assess, blind, sources`;
  a whole `get` shows all but `mitigations`.

## State after Stage 1
- No action or response module is shipped yet (Tasks 21 and 22), so on the shipped data every technique is a
  `skeleton` or `external`.
