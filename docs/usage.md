# Using CLEAR

The commands, the JSON and MCP interfaces for programs, and what is trusted. The README holds the first few commands.

## Use
`python3 -m attackclear <command>`: `intake`, `record`, `plan`, `lint`, `next`, `diff`, `approval`, `handover`,
`improvement` (`new`, `check`), `afteraction`, `research` (`request`, `capture`, `new-answer`, `locate`, `check`, `show`, `compare`, `approve`, `status`, and for the
library of approved procedures `promote`, `library`, `approve-library`, `recheck`, `renew`, `used`), `scenarios`, `check`,
`get`, `action`, `list`, `catalogue`, `describe`. `--help` says what each takes. `docs/executor.md`
is the contract with whoever does the work.

## For programs
Another program reads CLEAR through documented JSON, never through the text. `docs/contract.md` is the contract every
library of the family follows (contract number 1).

- `python3 -m attackclear describe --json`: what CLEAR emits (schemas, commands, tools, status words with their tier,
  sections, `action_effect` words, gates). It reads no data folder.
- `python3 -m attackclear catalogue --json [--date YYYY-MM-DD]`: every written response and every action as a
  `library-catalogue/1`, with its trust status and, for an action, its `action_effect`. Nothing private is in it.
  Strat2Task reads it as it is. A part that fails its checks is left out and named on standard error, with exit 3.
- `--json` on `get`, `action`, `list`, `hash`, `candidates`, `record check` and `record show` prints one
  `library-answer/1` and nothing else; a failure is an answer with the same exit code. `plan --json` is
  `plan --format json`. Exit 0 is done, 1 refused, 2 input it does not know, 3 served but incomplete.
- A plan step says `action_effect` beside `effect`; `effect` is kept in `clear-plan/1` and leaves at `clear-plan/2`.
- `python3 -m attackclear.mcp [--data DIR]`: a read-only MCP server (stdio) with `clear_describe`, `clear_find`,
  `clear_get`, `clear_lint`, `clear_list`, `clear_next`, `clear_plan`, `clear_approval` (what an approver is shown),
  `clear_research_request` (the requests; nothing is written) and `clear_research_show` (the approver's view without the hash to approve by or the list to acknowledge: `research show` on the command line gives a person both). Each result has the text, which starts with
  the status, and `structuredContent`, the same answer `--json` prints. No tool confirms, approves or answers: who a
  person is comes from the host as a principal (`person:NAME`, `persona:NAME`; `model:NAME` confirms and approves
  nothing). The incident folder, the executor's ledger, the table of trusted hosts and the declaration that a person wrote
  the record come from `CLEAR_INCIDENT`, `CLEAR_LEDGER`, `CLEAR_SOURCES` and `CLEAR_PERSON_AUTHORED` in the
  environment of whoever starts the server, never from a tool's argument. `CLEAR_PERSON_AUTHORED` declares anything only
  as `1`, `true` or `yes`; unset, empty, `0`, `false` and `no` are not a declaration, and any other value stops the server.
- `tests/test_contract.py` holds CLEAR to the contract and `tests/contract_shapes.json` to its own past: a key that
  goes away or changes type fails until the schema's number goes up.

## What is trusted
A folder given as `--data` is **trusted like code**: its actions, rules, intake table and bindings decide what a plan
says, and it is read without the caps and link checks that sources get. The linter keeps a hostile rules file from
breaking a safety invariant, not from adding steps or wording of its own. It is not a defended boundary: use only a
data folder you would run.
