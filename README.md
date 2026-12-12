# CLEAR: Contain, Locate, Eradicate, And Restore

Turns an incident into an ordered response plan. It takes no action: a person, CASE or another executor does.

CLEAR is a public library; owner-specific data lives in a separate private overlay (`FAMILY_PRIVATE_DIR` / `--context`).

> Status: built through the scenarios and the library of approved procedures; not yet safe to give real approvers
> (see "Status" below). See `docs/design.md`, `docs/plan.md`, `docs/decisions.md` and `docs/testing.md`.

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

## Bring what you have

You may already have a response plan, runbooks, tool preferences, policies or a list of what is protected. None of it is
required, and none has to be in a particular shape: put it in one private folder (outside this repository; the same
folder serves every library of the family) and name it with `--context DIR` or `FAMILY_PRIVATE_DIR`. CLEAR reads the
shared top of the folder and its own `clear/` subfolder, and writes nothing into it. Without `--context` every command
prints what it always did; with it the plan is the same plan with caution and annotation added (a window, a holder, a
decision before a step that uses a forbidden tool, the two-person gate on a protected target), each one said in a
`context` block, and the linter checks the result is at least as strict as the plan without it. The full text is
`docs/context.md`.

```sh
printf 'Isolate the host from the network.\nReset the password of the account.\n' > notes.txt
python3 -m attackclear context intake my-context notes.txt            # takes text and Markdown in, with locators
python3 -m attackclear context candidates my-context                  # what code finds in it
python3 -m attackclear context brief my-context --mode plan           # a library-brief/1 for an agent or a person to answer
python3 -m attackclear context check my-context                       # checks context.toml item by item; nothing is required
python3 -m attackclear context show my-context                        # the pack as CLEAR reads it
python3 -m attackclear plan attackclear/data/scenarios/phished-workstation --person-authored --context my-context --format md
python3 -m attackclear scenarios --context tests/fixtures/context/fit
```

An agent's answer is a `library-proposal/1`; `context check my-context proposal.toml` keeps what is quoted from your
documents and drops the rest with the reason, and the kept items wait as `proposed`. Items that only add caution or
annotate (a window, a holder, a forbidden tool, a protected target) count at once and are labelled; items that choose
(a preferred tool, a criticality, an order among steps the rules leave free) count when a person accepts them, at a
terminal, with `context accept my-context ITEM --by person:name --date YYYY-MM-DD`. No agent and no MCP tool can. A
supplied plan is laid over the generated one with `plan --adopt plan`: its wording, people, tools and free order are
adopted, and no gate, `action_effect` or rule-held order; a step that maps to nothing is kept and gated as destructive. A
supplied runbook for one action is offered to the procedure library with `context promote`, as a revision that is not
approved. Nothing in a pack lowers a rule or changes a status word.

## What is trusted
A folder given as `--data` is **trusted like code**: its actions, rules, intake table and bindings decide what a plan
says, and it is read without the caps and link checks that sources get. The linter keeps a hostile rules file from
breaking a safety invariant, not from adding steps or wording of its own. It is not a defended boundary: use only a
data folder you would run.

## Status

### What is built
- Optional incident declaration and risk factors in the record, and `rules/severity.toml` (LOW, MODERATE, HIGH, CRITICAL)
  computing a severity that only adds caution: more approvers on steps that change something, never a changed order
  (design 1.6, I49). Not declared: the plan says so and names the default.
- For a declared incident, `comms[]`: decision points owned by a role (leadership, legal, regulators, providers, public
  affairs, human resources, and the legal hold), with a deadline only where a private `[[obligation]]` table in the
  binding gives one; no wording of a message. And a recovery order by the business priority a record states (design 1.7).
- `improvement/1`, the hand-off record of what an incident taught about a library's content (lessons, what the plan
  lacked, changes proposed for CLEAR, HUNT or HARDEN): `clearplan improvement new` prints a template and
  `improvement check FILE [--plan PLAN] [--json]` checks it (`docs/contract.md`, 16).
- `clearplan afteraction --plan P --ledger L`: the skeleton of an after-action report, a pure function of a plan and its
  executor's ledger (timeline, step and decision outcomes, refusals, timings between recorded times, gaps; nothing
  invented), for people to complete (design 1.8).
- The planner: an incident record in, an ordered plan out (design 2; rules R01 to R24, invariants I01 to I44), with
  the linter written apart from it and the plan byte-identical on every run.
- Response modules for 20 ATT&CK techniques and 63 actions, all `drafted` (a model wrote them; no person has reviewed
  them), and ten invented incidents, each planned, read as a responder and attacked with faults the linter must refuse (`python3 -m attackclear scenarios`, `docs/testing.md`).
- Research, with no model and no network: a request that holds nothing of the incident, an answer taken in as hostile
  data, grounding of every statement in a cited line, source trust computed from the host, the danger screen, a command
  reference, and approval by hash by the people an action needs (`docs/research.md`).
- The library of approved procedures: revisions that are never edited, applicability by version, staleness by the age of
  what they cite, promotion that refuses anything of the incident, a public copy that holds leads and no command,
  recheck, renewal and the record of a use. A library procedure enters a plan only if it is approved for exactly its hash,
  unstale on the date given, and covers the version, and the linter checks that again by itself.
- The read-only MCP server and the shared contract (`docs/contract.md`).
- Not built: model assistance (extraction and drafting). Everything works without it.

### What each trust status means
Content (a response, an action, the rules), computed from records and never typed:
- `external`: reconnaissance or resource development, outside the organisation; there is nothing to clear.
- `skeleton`: only MITRE's mitigations; nothing written.
- `drafted`: written, and it passes the checks. Nobody has reviewed it. **Every module shipped is at this status.**
- `reviewed`: a person who is not its author read this exact hash and passed it.
- `tested`: in a lab, the steps ran in order and HUNT's plan then found nothing, nothing broke beyond what is stated and
  each rollback worked. No lab exists yet, so nothing is `tested`: `reviewed` is the ceiling.

A plan says the weakest status it rests on, and marks each step with its module's.

A record is `filled` or `confirmed` (a person, by hash). A procedure is `needed`, `proposed`, `refused`, `checked`
(passes every check now), `approved` (by the people it needs, for exactly this hash), `proven` (approved, used and
verified, and no failure since), `tested` (a lab) or `stale` (older than 180 days, or 30 for an advisory, or no date was
given). Nothing makes a procedure run by itself: a step's own gate is asked every time.

### Actions that share a name with HARDEN's

`lockout-check` and `hand-over` are the names of an action here and of one in HARDEN, and they are meant to differ: each
library's actions are its own text for its own phase. Here `lockout-check` is a step of a response (a person checks that
responders keep a way in before a protected account is acted on) and `hand-over` gives what is still to be hunted,
hardened and re-tested to its owners; HARDEN's are steps of a change lifecycle (`kind`, `verify` and `breaks` fields, no
`approver`, `domain` or `platforms`). What they share is the class (`lockout-check`, `handover`), which is what the two
libraries read across; neither reads the other's action by that name. The `author` tag is provenance and is each library's
own form (`claude-sonnet-5-5` here and in HUNT, `model:assistant` in HARDEN); it is not compared across them. A test
(`tests/test_same_names.py`) lists the shared names, so a new collision is a failure until someone says it is meant.

### What is not yet safe
- **Real approvers need an authenticated host.** `--by NAME` is free text at the bare command line, and an approval is a
  row in a file that anyone who can write the folder can write. CLEAR reads a name one way everywhere and refuses the
  researcher, a model and a simulated seat, but it cannot tell that whoever typed `person:NAME` is that person. A host
  that embeds CLEAR must bind `--by` to an authenticated principal, and gate `research approve`, `approve-library`, `renew`,
  `used`, `confirm` and the files they write (`approvals.toml`, `confirmations.toml`, the library's records).
- The library folder and a `--data` folder are trusted like code. A private library should be outside every repository,
  writable only by whoever may approve.
- Nothing here has been run against a real environment. No command of a procedure has been executed by CLEAR and none will
  be; whether a command does what its step says is the approver's to read, with its excerpt.
- The response content is a model's draft. Until a person has reviewed it and a lab has tested it, treat a plan as a
  careful checklist to be read, not as advice to be followed.
- The command reference is a pinned extract of public documentation and can be incomplete for a version; a person may
  say so (`--override`), and the plan then calls that command unverified.
- Contradictory reports, weak identities and unknown answers are planned as the cautious branch. That is why a plan can
  look heavy for a small incident: it says so (assumptions, held-out steps, decisions) and a person decides.

## MITRE ATT&CK

The files under `attackclear/data/attack/` reproduce content of MITRE ATT&CK.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Licence

Apache License 2.0 (`LICENSE`). MITRE ATT&CK content is used under MITRE's terms (above and in `NOTICE`).
