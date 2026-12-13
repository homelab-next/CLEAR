# Bring what you have: the context pack

Nothing a library of this family does needs a document in a particular shape. A person or an organisation may have
plans, lists, tool preferences, policies, objectives or past incident reports. This text says how such material is
taken in, how far it is trusted, and what it may change. It is the same in every library that adopts it, but for the
library's own list of parts (`describe --json`, key `context`).

## Bring what you have

You may already have a response plan, runbooks, tool preferences, policies or a list of what is protected. None of it is
required, and none has to be in a particular shape: put it in one private folder (outside this repository; the same
folder serves every library of the family) and name it with `--context DIR` or `FAMILY_PRIVATE_DIR`. CLEAR reads the
shared top of the folder and its own `clear/` subfolder, and writes nothing into it. Without `--context` every command
prints what it always did; with it the plan is the same plan with caution and annotation added (a window, a holder, a
decision before a step that uses a forbidden tool, the two-person gate on a protected target), each one said in a
`context` block, and the linter checks the result is at least as strict as the plan without it. The full text is
the rest of this page, `docs/context.md`.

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

## 1. A soft edge and a strict core

| Ring | What is in it | Rule |
|---|---|---|
| Material | whatever the organisation has, in any form | accepted as it is; never rejected for its shape; data, never instructions |
| Interpretation | an agent, an MCP client, a person or plain code reads the material and proposes records | every proposed item is quoted from a span with a locator, or marked `inferred`; it says who produced it |
| Core | the checked records, safety rules, gates, hashes, status words | unchanged; nothing supplied can lower a rule or pass a gate |

"Required" is replaced by "changes the result". Each library publishes a capability table (`describe.context`): with
this input you get this, without it you get this default, stated. A missing input never fails a command. It produces a
named default, a note of what was not available and what that costs, a question a person could answer, and a `fit`
word (`generic`, `partly-fitted`, `fitted`). Fit is not trust: a pack never changes a status word, a hash or a plan's
text. Without `--context` the output of every command is byte for byte what it was; a test holds hashes taken from the code before.

## 2. The one private folder

There is one private folder for the whole family, outside every repository (it may be a private repository of its
own). It is named by `--context DIR` or by the environment variable `FAMILY_PRIVATE_DIR`; the flag wins.

```
private-folder/
  context.toml  sources/  acceptances.toml     the shared top level: the pack, read by every library
  clear/                                       CLEAR's own: what it reads, below
  hunt/  strat2task/  harden/  assess/ ...     each library's own subfolder, read by that library only
```

A library reads the shared top level and its own subfolder, and nothing else. It never writes into the folder; the
only writes are the explicit commands a person runs (`context intake`, `context accept`) into a folder named on the
command line. Everything made with the folder is marked `private`; nothing from it is in a public catalogue,
`describe`, or committed file.

CLEAR's own `clear/`:

| File | Stands for | When the flag is given |
|---|---|---|
| `clear/binding.toml` | `--binding NAME`: how each action is done here (a plan calls it `environment`) | the flag wins |
| `clear/obligations.toml` | `[[obligation]]` rows, added to the binding's own | kept: with the flag, they are added to the named binding's rows (the flag wins per key, the table is not dropped), and the plan's `context.notes` says so |
| `clear/procedures/` | `--procedures DIR`: the environment's library of approved procedures | the flag wins |
| `clear/sources.toml` | `--sources FILE`: a private table of trusted hosts | the flag, or `CLEAR_SOURCES` of the MCP server, wins |
| `clear/context.toml` | CLEAR's own items, in the schema of the pack (its preferred tools, for one) | read after the shared top |

A broken file of the folder refuses no plan. `clear/binding.toml` or `clear/obligations.toml` that cannot be used (an
unknown action, `hours = 0`, not TOML) is left out alone, and the plan says so in `context.notes` with the default it
stands for: no environment binding (every action reads as not said here), or no deadline. A file of the pack that is not
TOML, is nested more than 32 levels deep (or so deeply that the reader gives up), or is too large is not read, with a note,
and the plan is made as if it held nothing.

The incident folder, the executor's ledger and the research folder are never in the private folder: they stay the
folders they were, named as before.

## 3. The pack

```
context.toml          the checked items (schema library-context/1), one [[part]] table to an item
sources/              text with locators (S1:L4), written by `context intake`; sources/manifest.json lists it
acceptances.toml      which items a person accepted, by hash: [[acceptance]] rows
proposals/*.toml      what an interpreter proposed (library-proposal/1): the items that pass the checks are read as proposed
anything else         material; never read as an item or as an instruction
```

An empty folder is valid. A folder with one document is valid. A single `context.toml` with no documents is valid. No
part and no field is required. Three schemas: `library-context/1` (TOML), `library-brief/1` (JSON, written by a
library for an interpreter) and `library-proposal/1` (TOML, written by an interpreter for a library).

Parts: `plan`, `tests`, `tools`, `guidance`, `objectives`, `people`, `obligations`, `inventory`, `telemetry`,
`incidents`, `constraints`, `severity`, `exceptions`, `threats`, `notes`. A library ignores a part it does not read and
lists it under `unused`, so nothing a person brought vanishes silently.

### Provenance on every item

| Field | Values |
|---|---|
| `id` | a token, unique in the pack |
| `origin` | `supplied` (a person typed it), `interpreted` (an interpreter proposed it), `derived` (code computed it from another library's document); `default` is only ever in an output |
| `by` | `person:`, `model:` or `persona:` and a name; for `derived`, `<library>:<what>` |
| `basis` | `cited` (quoted from a source), `asserted` (a person's say-so), `inferred` (the producer's own reading) |
| `cites`, `quote` | locators and the literal words; code checks that the quote is in the cited span |
| `as_of` | a date, given and never read from a clock |

An item's **state** is computed, never typed: `accepted` (a row in `acceptances.toml` holds its hash, by a `person:`
who is not its author), `proposed` (it passes the checks), `stale` (accepted, then the item or a cited source changed,
or `as_of` is old), `refused` (it fails a check, or would lower a rule). A model can never write `asserted`, never
sign an item as a person (an item of a proposal takes the principal of its file; the proposal's `by` is the author), never
write an acceptance, and an acceptance is a person's act at a terminal, never an agent's or a tool's.

### What counts before a person accepts

| An item that | Example | Acted on when |
|---|---|---|
| only adds caution | a forbidden tool, a change window, a protected asset | `proposed`, labelled |
| only annotates | a runbook shown beside a plan, a past incident | `proposed`, labelled |
| chooses among things the rules leave free | an order, a preferred tool, a priority | `accepted` only; until then it is listed as `suggested` |
| would relax anything | a gate removed, a status relabelled | never: `refused` |

A test holds this in every library: the output made with a pack is at least as strict as the output made without it.

## 4. The interpreter

An interpreter is whatever does the reading: an agent, a local model, a person, plain code. A library never needs one
and never trusts one.

- It receives a `library-brief/1` from `context brief DIR --mode PART` (or the read-only MCP tool): the form to fill, the
  library's vocabulary, the rules, and the source lines as quoted data.
- It returns a `library-proposal/1`.
- `context check DIR FILE` validates it in code, item by item. An item that fails is dropped with its reason; the rest
  are kept. Checks: form and caps; the quote is in the cited span (folded for case, spacing, quote marks and
  hyphenation) and every number in the item is there too; `inferred` stays on the item; no `asserted`, state or
  acceptance from a model; IDs are spelled exactly as the vocabulary has them, else the item is kept unmapped and the
  nearest is offered; a value shaped like a secret is replaced by its locator; every text is one printable line; a field
  that would lower a rule is refused; `brief_sha256` that no longer matches is a note.
- With no model and no agent: `context new` prints the commented template, `context candidates` lists what code finds in
  the documents, a person fills the file, and `context check` runs the same checks.

## 5. The `context` block of an output

Every output made with `--context` carries `context`: `pack_sha256`, `fit`, `used`, `suggested` (with `why_not`),
`defaults` (each with why and what would close it), `missing` (with what it costs), `refused`, `unused` and
`questions`. Text output gains one line, `context: partly-fitted (4 used, 1 suggested, 2 defaults, 1 refused)`.

## 6. Privacy

A link in a pack is never read through (`context.toml`, `acceptances.toml`, `proposals/`, `sources/` and the files in
them), as in `clear/`. A line of a source shaped like a password, a key or a token is replaced in a brief and at `intake`;
a hash is kept, since it is an indicator.

A pack is private by its schema, and so is everything made with one. A pack says `forbid_remote_models = false` to allow
a remote model to see a brief; absent, a remote model is not allowed, because a pack names real people, assets and
incidents. A holder's name appears only inside a private document, beside the role. Shipped examples use invented data.

## 7. CLEAR's parts

`people`, `constraints`, `tools`, `inventory`, `plan` and `guidance` are read; `severity` and `obligations` are named
and not read yet. The table is in `clearplan describe --json`, key `context`: for each part what you get with it and
what is used without it. A part CLEAR does not read is listed under `unused`, so nothing is lost.

`clearplan plan INCIDENT --context DIR` builds the plan of the record as always, and lays the pack over it. It only adds
caution or annotates:

| Part | Effect on the `clear-plan/1` (additions only) | Counts when |
|---|---|---|
| `people` | `steps[].approver_holder`; a role nobody holds is a `context.questions` row; `by_party` for what a party may do | proposed; `may_act` accepted |
| `constraints` | `window` on a step; a freeze puts a decision before its steps; an approval constraint makes a gate the stricter | proposed |
| `tools` | a forbidden tool puts a decision before the steps whose how names it; a preferred one is `tool_hint` | forbidden proposed; preferred accepted |
| `inventory` | a target listed as protected gets the two-person gate (`target_protected`); `criticality` | protected proposed; criticality accepted |
| `guidance` | a rule of a policy shows beside the steps of its action (`steps[].guidance`) | proposed |
| `plan` | with `--adopt plan`: see below | wording and people proposed; tool and order accepted |

Never, in any state: a step or an edge removed, a gate lowered, an `action_effect` changed, an ordering rule relaxed, the
danger screen skipped, a record confirmed, a procedure approved. An item that would is refused with the rule that holds (an item is read for what it does to the plan, not for its words: "never skip the approval" is a duty and is kept; zero-width characters and look-alike letters are folded away before the words are read)
(`no approval needed for isolation` is refused, and the gate is unchanged). A group is one move, so a decision before one
of its steps is before all of it. Every `clear-plan/1` made with a pack has a `context` block, and the text starts its
header with `context: partly-fitted (4 used, 1 suggested, 2 defaults, 0 refused)` and marks each default.

`clearplan lint PLAN --record INCIDENT --context DIR` builds the plain plan of the record again, never trusting the plan's own
`context` block, and refuses (I52) a plan that lost a step, an edge, a decision, a group member or a stop condition of
it, has a weaker gate, or a changed `action_effect`, `effect` or `reversible`. `clearplan scenarios --context DIR` has a
pack column: every scenario passes with the pack.

### Containment is never held by an item no person accepted

A freeze, a forbidden tool, an approval constraint and a protected target hold or gate steps. In an intrusion that is going
on, containment, keeping evidence, opening a channel and looking are emergency steps: an item that is only proposed (and
above all one a model proposed) never puts a decision before them, never delays them and never raises their gate. Such an
item holds and gates only the steps that eradicate or restore (eradication, rebuild, restore, return). A person who has
accepted the item by its hash may hold or gate any step. What an unaccepted item would have done to an emergency step is
listed in `context.suggested` with the reason. The linter holds it (I52).

### A supplied response plan

`plan --context DIR --adopt plan` lays the pack's `plan` item (about `clear`, with `steps[]` each with the action it
`maps_to`) over the generated plan. Each supplied step that maps to an action the record calls for carries its words and
role in `steps[].supplied` (and its tool, when a person has accepted the item); a supplied order that a rule holds is
listed in `adoption.reordered` with the rule's ID and CLEAR's order stands; among steps the rules leave free the supplied
order is adopted when the item is accepted. A step the rules need and the supplied plan lacks stays (`added_by_rule`);
one the record does not show is `not_planned`. A supplied step that maps to nothing is kept as a step of its own, with no
`action_effect` (every reader treats that as destructive), the two-person gate and a place after the record's
confirmation and all containment (I53). A supplied line that says a check is not needed is refused. A step's id comes from its place in the plan, never from the
number its author gave it: a repeated or missing number refuses nothing, keeps every step, and is listed in
`adoption.conflicts` and in `context.notes`.

Every supplied line, accepted, proposed or written by a model, passes the same danger screen as a research command, for its
wording and its tool: a class refused whoever says it (`fetch-and-run`, `obscured`, `outside-subject`) refuses the line; any
other class, or wording that says something changes where the step it maps to only looks or is not gated, keeps the line as
a step of its own, as strict as an unmapped one, with the reason. A tool the table does not know only looks is a tool that
changes something, so a step that only looks does not carry it. Guidance rule text, a tool's name and a window's text are
screened for the refused classes too (I54, written apart from the fitting).

`clearplan context promote DIR ITEM --to LIBDIR --product P --version V --by NAME --date D` offers a runbook (a `plan` item
that maps to one action and cites lines of one source) to the procedure library: it goes through the checks of `research
check` (the cited lines must say the product and the version, the danger screen, the command reference) and lands as a
revision that is not approved. Approving it stays `research approve-library`, by hash, by the people the action needs.

Remote models: a pack that does not say `forbid_remote_models = false` has no line or item sent to the client of the MCP
server (`clear_context_brief`, `clear_context_check`, `clear_context_show`, read-only; the folder is `FAMILY_PRIVATE_DIR` of
the server and never an argument).

The same holds for every tool that builds the plan (`clear_plan`, `clear_approval`, `clear_next`, `clear_lint`, the research
tools): the server's environment decides, never an argument. Where the pack does not say `forbid_remote_models = false`, no
part of the private folder is laid over the plan the client sees (no holder's name, no policy or supplied wording, no
tool or window text). The plan is the plain plan of the record; the plan made with the pack is made on the command line.
