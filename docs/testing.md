# Testing: how a response and a procedure earn their status

Goal: anyone (a person, CASE or another executor) can repeat a test later, on updated content, and get the same answer for
the same inputs. **CLEAR runs nothing.** It holds the content, the record of each review and test, and a plan that says
what to do; an executor does the running, and CLEAR reads what it reports.

There are four kinds of testing, from the cheapest to the dearest. Each says what it can show and what it cannot.

| What | How | What it shows | What it does not |
|---|---|---|---|
| The planner | scenarios, the linter, mutations, fuzzing (below) | the order of a plan is right for an invented incident | that a step does what its text says |
| A written response | `drafted` -> `reviewed` (a second person, by hash) | the content passes its checks and a second pair of eyes read it | that it removes anything |
| A response in a lab | `tested` (below) | the steps, run in order, took the technique away and broke nothing unlisted | anything about another environment |
| A procedure | `proven`, `tested` (below) | it was used, and worked, in this environment | anything about a version nobody has used it for |

## Content status, per response and platform

`external`, `skeleton`, `drafted`, `reviewed`, `tested` (design section 5). The status is computed from records and never
typed. A response's hash covers its file, every action it names and MITRE's mitigations for its technique; a change to
any of them leaves the earlier reviews and test runs behind and the status falls back by itself.

- `drafted`: the file passes its checks (`python3 -m attackclear check`).
- `reviewed`: the latest review of this hash passes, and the reviewer is not an author of the response (names compared by
  their letters and digits only). A pass by `model:NAME` or `persona:NAME` stays in the record and raises nothing; a fail
  by one counts.
- `tested`: the latest test run of this hash on this platform has `removed = true`, `residue_found = false`,
  `broke_unlisted = false` and `rollback_ok` other than `no`, and the binding it went through still exists, passes its
  checks and has the hash the run recorded.

Records live in `data/records/<technique>.toml` (a response) or `data/records/actions/<action>.toml` and
`data/records/rules.toml` (an action, the rules), as `[[review]]` and `[[test]]` rows. Add new rows at the end.

```toml
[[review]]
sha256 = "<64 hex digits: the hash the review is of>"
reviewer = "a name"
date = "2026-03-05"
verdict = "pass"                 # or "fail"; the latest of this hash decides
notes = "what was read"

[[test]]
sha256 = "<the response's hash>"
platform = "Windows"             # one the response is written for
binding = "synthetic-stack"      # the environment's binding the steps ran through
binding_sha256 = "<its hash>"
data_build = "<what fixed the run: lab image, product build, snapshot id>"
runner = "a name, or the executor"
date = "2026-03-05"
removed = true                   # the technique was gone afterwards (HUNT's plan for it found nothing)
residue_found = false            # nothing the response says it leaves behind was found, and nothing else either
broke_unlisted = false           # nothing broke beyond the `breaks` the steps state
rollback_ok = "yes"              # "yes", "no" or "n/a": each rollback the response claims was shown to work
```

## A lab (HUNT's safety rules, restated unchanged)

CLEAR's `tested` is the same test as HUNT's, run the other way round: HUNT performs the technique, CLEAR's response is
carried out on top of it, and HUNT's own plan for the technique is the proof that it is gone.

- Attack tests run **only** on throwaway lab machines made for it. Never on a work, production or personal machine.
- The lab has no route to any real network. Internet, if a test needs it, goes to a stand-in you control.
- Snapshot before, revert after. A machine that ran an attack test is never reused without reverting.
- A person approves each run (technique, test IDs, machine). The executor refuses without it.
- Tests that destroy data, firmware or hardware, or that cannot be reverted, are listed as `manual-only` and not automated.

What a run is carried out with is fixed and recorded in `data_build`: the technique's test (HUNT's, pinned by commit and
GUID), the response's hash, the binding and its hash, the lab image and its snapshot, the collectors and their
configuration, and the clock (every run records its UTC start and end). A canary, a harmless known action, runs first in
every session: if its record does not arrive the run is **invalid**, not failed.

The procedure of a run, the same every time:
1. Check that the response, the binding, HUNT's test and the pinned commit all resolve. Stop if any does not.
2. Get a person's approval for this run.
3. Revert the lab to its snapshot, run the canary, then perform the technique.
4. Have HUNT's plan find it. If it finds nothing, stop: the test did not start from a technique that was there.
5. Carry out the response's steps in order, each only as its own gate allows (design section 4), and write down what each
   did and what broke.
6. Have HUNT's plan look again. It must find nothing (`removed`). Look for what the response says it leaves behind
   (`residue_found`). Run each rollback the response claims (`rollback_ok`).
7. Revert the lab. Write the `[[test]]` row.

## A procedure: `proven` and `tested`

A procedure is how one thing is cleared for one product and version (design section 7). Its states, computed from its
records and the date given (`status.of_procedure`):

`needed` -> `proposed` -> `checked` -> `approved` -> `proven` -> `tested`, and `stale` whenever the date given is too far
from what it cites.

- `checked`: the answer passes the checks of section 7.5 to 7.7 (grounding, source levels, the danger screen, the
  command reference), here and now.
- `approved`: the people the action needs approved exactly this hash, neither of them its researcher.
- `proven`: approved, with a recorded use of exactly this revision whose outcome is `verified`, and no `failed` or
  `broke-unlisted` use after the last verified one. A use is a row with four keys and nothing else: `sha256`, `date`,
  `version`, `outcome`. It carries no incident, no host and no person. `rolled-back` is neither, so it changes nothing.
  `clearplan research used LIBDIR KEY --outcome verified --date D --version V` writes it.
- A `failed` or `broke-unlisted` use after approval returns the procedure to `checked`: a person looks at it again, and a
  verified use after that makes it `proven` again.
- `tested`: proven, and a `[[test]]` row of exactly this revision in the lab, with the same four results as a response's.
  Until a lab exists nothing is called `tested`: `reviewed` and `proven` are the ceiling.

`proven` is the one that lets a plan stop asking for research again where the environment has used the procedure before;
it never makes a step automatic. A procedure with no verified use is never automated, and a verified one is only as
automated as its own gate and the executor's say.

## When to test again

| Something changed | What falls back, by itself |
|---|---|
| A response, an action it names or its technique's mitigations | the response's review and test runs |
| The rules, the danger table, the trust table | the rules' review; every procedure's `checked` is judged again at its next load, and one that no longer passes stops being offered |
| A binding | the test runs that went through it |
| A revision of a procedure | nothing is edited in place: the next revision has its own hash and is `checked` until approved |
| The date: a source cited is older than 180 days (30 for an advisory) | the procedure is `stale`, is not offered, and the plan researches again |
| A product version outside `applies` | the procedure is not offered for that version |

What to do about a stale procedure: `research recheck LIBDIR KEY` writes a request that holds only the addresses and the
hashes of the pages it cites. Take new captures of the same addresses (the same way as any research), then
`research renew LIBDIR KEY FOLDER --by NAME --date D`: if every cited span reads the same, one person who is neither the
researcher nor whoever took the new captures renews it. If one span changed, it is reported and the procedure stays stale
and goes back to full research.

## Testing the planner (no lab, no model)

`data/scenarios/<name>/` holds invented sources (`sources/`, `manifest.json`), the correct record (`record.toml`) and
`expect.toml`. `python3 -m attackclear scenarios` runs them all; the tests run them too. For every scenario:

- the record passes its checks and its places, and the plan builds;
- the plan meets what `expect.toml` says: `include`, `exclude`, `before` (A must precede B), `unordered` (A must not
  precede B: what waits for nothing), `together` (one group), `held_out`, `partial`, `decisions`, `gates`, `repeated`,
  `harden`, `research` and `keyed` (the keys of what is researched), `waits` (a step waits for the approval of a key),
  `no_research`, `return_to_hunt`, `behind_decision` (a person approves before anything changes, and a decision stands
  before what cannot be undone), `mostly_read_only`, and `variant` (the same incident with one more asserted finding);
- the linter finds nothing in the plan, and the plan is byte-identical on a second run and on three shuffles of the
  record's tables;
- every `[[mutation]]` is refused with the invariant it names (a dropped or reversed edge, a removed step, a step left out
  of its group, a removed approver or rollback, a lowered gate, a dropped decision, a skipped group end, and for
  procedures a dropped approval edge, a research edge into containment, a forged approval, a shifted excerpt, a raised
  level, a lowered effect, an automated procedure, a value of another target, an altered request);
- there are at least five `before` pairs, five mutations of at least three different invariants, and at least one
  procedural step with its expected key (a scenario that holds research back says so and gives it in a variant).

A scenario is written from the incident's sources, not from the plan: invent the sources, write the record a careful
person would write from them, then build the plan and **read it as an incident responder**: what would I do first, what
would I be stopped from doing, what is missing, what would I not understand. Anything wrong is fixed in the content or the
rules (never by loosening a safety invariant: skip it and say so) and the scenario is run again.

Beyond the scenarios: a seeded random subset of a record's entities must still give an acyclic, lint-clean plan; a
contradictory rules file raises an error that names the cycle; the research files are fuzzed (`CLEAR_FUZZ=2000`), and a
plan fuzz builds thousands of invented records and checks the order of every plan with a check that shares no code with
the planner or the linter.

## What none of this shows

That a command does what its step says (an approver reads it, with its excerpt, and a second person for anything that
cannot be undone), that a lab matches an environment, or that the content is complete. A plan says the weakest status it
rests on, and marks each step with its module's.
