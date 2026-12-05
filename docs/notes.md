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
