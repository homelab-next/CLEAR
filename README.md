# CLEAR: Contain, Locate, Eradicate, And Restore

Turns an incident into an ordered response plan. It takes no action: a person, CASE or another executor does.

Apache License 2.0. Python 3.11 or later and its standard library only. The package is `attackclear`; the command is
`clearplan` once installed, or `python3 -m attackclear` from a clone.

Uses MITRE ATT&CK (Enterprise 20.1, https://attack.mitre.org), © The MITRE Corporation, under MITRE's terms of use: the full notice is in `NOTICE` and `docs/licences.md`.

## Status

Version 0.1.0. Built through the planner, the scenarios and the library of approved procedures. **Not yet safe to give
real approvers** (see `docs/status.md`).

- Written response modules for ATT&CK techniques, and the actions they are built from, all `drafted`: a model wrote
  them and no person has reviewed them (`python3 -m attackclear catalogue --json` lists each with its status). Nothing is `reviewed` or `tested`, and no lab exists.
- Ten invented incidents, each planned, read as a responder and attacked with faults the linter must refuse.
- Optional model assistance is built (`attackclear.extract` proposes a record, `attackclear.draft` drafts a module); it only
  proposes, and everything works without it.
- Treat a plan as a careful checklist to be read, not as advice to be followed.
- Before the steps of any response stands one short opening, the same for every technique and `drafted` like all of
  it: four questions that ask first whether the alert is an attack at all (`attackclear/opening.py`).

## Try it

From a clone of this repository (nothing to install):

```sh
python3 -m attackclear check                                   # prints "clean" for each part
python3 -m attackclear get T1053.005                           # the status first, then the response
python3 -m attackclear plan attackclear/data/scenarios/phished-workstation --person-authored --format md
python3 -m attackclear scenarios                               # every shipped incident: planned and linted
python3 -m attackclear describe --json                         # what CLEAR emits, for a program
```

The plan names the weakest status it rests on (`rests on: 37 drafted`). `--help` says what each command takes.

## Commands

| command | what it does |
|---|---|
| `intake`, `record` | copy sources into a new incident folder; check and show the incident record |
| `plan`, `lint`, `next`, `diff` | the ordered plan of a record; check a plan; what may start now; what a new plan changes |
| `approval`, `handover` | what an approver is shown; what is still to be hunted, hardened and re-tested |
| `research` | what has to be looked up, answers taken in as hostile data, and the library of approved procedures |
| `improvement`, `afteraction` | the hand-off record of what an incident taught; the skeleton of an after-action report |
| `get`, `action`, `list`, `gaps`, `check`, `hash` | read, check and find gaps in the written responses and actions |
| `catalogue`, `describe` | the `library-catalogue/1` snapshot and what CLEAR emits, for programs |
| `context ...` | bring your own plans, runbooks and policies in one private folder |
| `scenarios` | run every shipped scenario |
| `attackclear.mcp` | a read-only MCP server (stdio) |

## What it does not do

CLEAR plans and never acts: it runs no command of a procedure and changes no system. Planning reads no network. Only
`attackclear/build.py` and `tools/refcache/fetch.py` download, and only `attackclear.extract` and `attackclear.draft` call a
model; a person runs each of them. Whoever does the work is the executor (`docs/executor.md`). A `--data` folder is trusted like code, so use only a data folder
you would run. Owner-specific data lives in a separate private folder (`--context`, `FAMILY_PRIVATE_DIR`), never in
this repository.

## In the family

CLEAR reads a hunt outcome from HUNT as a source when a person declares it at intake. See
[the family page in HUB](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/usage.md`: the commands, the JSON and MCP interfaces for programs, and what is trusted.
- `docs/status.md`: what is built, what each trust status means, and what is not yet safe.
- `docs/context.md`: bringing your own material, and the private folder.
- `docs/design.md`, `docs/plan.md`, `docs/decisions.md`: the design, the build plan and the decisions.
- `docs/executor.md`: the contract with whoever does the work.
- `docs/research.md`: research and the library of approved procedures.
- `docs/contract.md`: the library contract. `docs/testing.md`: how the content is tested.
- `docs/licences.md`: licences and the MITRE ATT&CK notice. This repository is Apache License 2.0 (`LICENSE`, `NOTICE`).

Tests: `python3 -m unittest discover -s tests` from the repository's folder (the whole suite is slow).

Before a push: `tools/check` (the privacy scan, the copies, the suite).
Pre-push hook: `tools/install-prepush-hook.sh`.
