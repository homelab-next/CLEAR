# CLEAR: Contain, Locate, Eradicate, And Restore

Turns an incident into an ordered response plan. It takes no action: a person, CASE or another executor does.

> Status: being built. See `docs/design.md`, `docs/plan.md` and `docs/decisions.md`.

## Use
`python3 -m attackclear <command>`: `intake`, `record`, `plan`, `lint`, `next`, `diff`, `approval`, `handover`,
`research` (`request`, `capture`, `new-answer`, `locate`, `check`, `show`, `compare`, `approve`, `status`), `scenarios`, `check`, `get`, `action`, `list`. `--help` says what each takes. `docs/executor.md`
is the contract with whoever does the work.

## What is trusted
A folder given as `--data` is **trusted like code**: its actions, rules, intake table and bindings decide what a plan
says, and it is read without the caps and link checks that sources get. The linter keeps a hostile rules file from
breaking a safety invariant, not from adding steps or wording of its own. It is not a defended boundary: use only a
data folder you would run.
