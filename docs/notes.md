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
