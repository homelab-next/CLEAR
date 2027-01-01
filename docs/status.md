# Status: what is built, what each status means, and what is not yet safe

## What is built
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
- Written response modules for ATT&CK techniques, and the actions they are built from, all `drafted` (a model wrote
  them; no person has reviewed them; `python3 -m attackclear catalogue --json` lists each with its status), and ten invented incidents, each planned, read as a responder and attacked with faults the linter must refuse (`python3 -m attackclear scenarios`, `docs/testing.md`).
- Research, with no model and no network: a request that holds nothing of the incident, an answer taken in as hostile
  data, grounding of every statement in a cited line, source trust computed from the host, the danger screen, a command
  reference, and approval by hash by the people an action needs (`docs/research.md`).
- The library of approved procedures: revisions that are never edited, applicability by version, staleness by the age of
  what they cite, promotion that refuses anything of the incident, a public copy that holds leads and no command,
  recheck, renewal and the record of a use. A library procedure enters a plan only if it is approved for exactly its hash,
  unstale on the date given, and covers the version, and the linter checks that again by itself.
- The read-only MCP server and the shared contract (`docs/contract.md`).
- Model assistance, optional: `python3 -m attackclear.extract` proposes an incident record from the sources of an incident folder, and `python3 -m attackclear.draft` drafts a response module, each with a model behind an OpenAI-compatible endpoint. Both only propose: nothing counts until a person confirms or reviews it. Everything works without it.

## What each trust status means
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

## Actions that share a name with HARDEN's

`lockout-check` and `hand-over` are the names of an action here and of one in HARDEN, and they are meant to differ: each
library's actions are its own text for its own phase. Here `lockout-check` is a step of a response (a person checks that
responders keep a way in before a protected account is acted on) and `hand-over` gives what is still to be hunted,
hardened and re-tested to its owners; HARDEN's are steps of a change lifecycle (`kind`, `verify` and `breaks` fields, no
`approver`, `domain` or `platforms`). What they share is the class (`lockout-check`, `handover`), which is what the two
libraries read across; neither reads the other's action by that name. The `author` tag is provenance and is each library's
own form (`claude-sonnet-5-5` here and in HUNT, `model:assistant` in HARDEN); it is not compared across them. A test
(`tests/test_same_names.py`) lists the shared names, so a new collision is a failure until someone says it is meant.

## What is not yet safe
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
