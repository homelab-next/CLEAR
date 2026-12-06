# The executor's contract

CLEAR plans. It never takes an action, contacts nothing and writes no ledger. An executor (CASE, any other agent, or a
person) does the work under these rules.

## What an executor may do
1. Execute only what `next` returns, from a plan whose hash the ledger names.
2. Obtain each gate's approval from a person, showing CLEAR's text for the step (`approval PLAN NODE`): what, on what,
   effect, what breaks, how to roll back, why now, on what evidence. A group is one request covering its members.
3. Put each decision to the role that decides it. No answer means "do not proceed". The notification decision (legal)
   has one more answer, `no data involved`, which only the incident lead may give: it closes the decision without legal
   when nothing calls for a notification, and the ledger takes it for that decision and no other.
4. Record every step in a ledger.
5. Treat a refused, skipped or failed step as never having happened: nothing that waits for it starts.
6. Halt on a failed verification or any stop condition of the plan, add what happened to the record, plan again.

## What an executor never does
- An agent **never runs `record confirm`** and **never writes `confirmations.toml`**. Confirming a record is a
  person's act, and the file that holds it is writable by anyone who can write the incident folder. CASE must gate
  both: the command and the file are outside what any of its agents may do.
- It never edits a plan, a record's confirmation or a procedure approval, and never answers a decision itself.
- A ledger line never confirms a record or approves a procedure: only the next plan says either is done.

## The ledger (`clear-ledger/1`)
One JSON object a line. The first names the plan:

    {"schema": "clear-ledger/1", "plan_sha256": "<the plan's sha256>"}

Each other says what became of one node; the latest line of a node counts:

    {"node": "isolate-host@device:ws-0142", "state": "verified", "by": "j.doe", "at": "2026-03-03T11:02:00Z",
     "evidence": "the console shows it isolated"}

- States: `approved`, `running`, `done`, `verified`, `failed`, `skipped`, `rolled-back`, and for a decision only
  `answered`, with `"answer"`: `proceed`, `plan again`, `do not proceed` or `stop`.
- A step that only reads counts when `done`; any other when `verified`.
- A research step's `evidence` names the folder it returned (its request id).
- `failed`, `rolled-back`, `plan again` and `stop` halt everything. So does a line saying a step ran before what it
  waits for was done.

A communications decision point of the plan (`comms[]`, design 1.7) may be answered in the ledger like a decision, with
`state` `answered` and one of the answers the plan lists for it (`hold` or `release` for the legal hold; `required` or
`not required` for the others). Nothing waits for it, and a plan's `due` is the time by which it should be answered.

A new plan needs a new ledger. What was done goes into the record as `[[done]]`, by a person, so that the new plan says
so; what was done out of order is planned again.

## One walk through
    clearplan plan DIR --format json --out plan.json      # exit 3: served, and incomplete
    printf '{"schema":"clear-ledger/1","plan_sha256":"%s"}\n' "<sha256 of plan.json>" > ledger.jsonl
    clearplan next plan.json --ledger ledger.jsonl        # the responder channel, the captures, the hunts, research
    clearplan approval plan.json group:containment        # what the approver of the one move is shown
    ...append a line for each step run and each decision answered, and ask `next` again...
    clearplan diff plan.json new-plan.json                # after the record changed

`next` is a pure function of the plan and the ledger. `lint PLAN --record DIR` checks a plan again before it is used.

## After the incident
`clearplan afteraction --plan plan.json --ledger ledger.jsonl` prints the skeleton of an after-action report from the
plan and its ledger: what the ledger recorded, with its times, and nothing else. A person completes it, and what a
library's content should learn goes back as an `improvement/1` record.

## Research
`clearplan research request DIR` writes one request for each key the plan researches (`--show` prints the exact bytes
first and writes nothing). **A request is all a researcher is given**: no record, no plan, no source, no name. The
researcher reads from outside the affected network, with nothing of the environment in reach, and treats every page as
data. If a product value would carry something of the incident, nothing is written and the command exits 1.

What comes back is a folder `DIR/research/<request id>/`:
- `sources/` and `manifest.json`: every page used, captured as text;
- `provenance.toml`: for each source its `url`, `retrieved` (UTC), `retrieved_by`, `publisher` and `title`;
- `answer.toml` (`schema = "clear-answer/1"`): statements, each citing lines of a capture; where the sources do not
  say, a gap.

`clearplan research check` judges what comes back (form, captures, citations, commands, trust of each host, the danger
screen), a person approves it with `research approve`, and the next `plan` carries the procedure on the same step ids:
`research-procedure` and `approve-procedure` of its key are then done, and the step's labels are the strictest of its
action's and its procedure's. `docs/research.md` is the contract for whoever researches and what an approver looks at.

- An agent **never runs `research approve`** and never writes `approvals.toml`: like `confirmations.toml` it is
  writable by anyone who can write the incident folder, so CASE gates both the command and the file. A ledger line
  never approves a procedure; only the next plan says it is approved.
- Approving a method is not approving its use: the step's own gate is asked when it is executed. A procedure is never
  automated until a use of it is on record.
- A procedure that changes after approval (the answer, a capture, the provenance) is no longer approved; a failed
  verification or a withdrawn procedure is a stop condition, and both steps are open again in the next plan.
