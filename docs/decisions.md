# Owner decisions (these override design.md and plan.md where they differ)

Dated 2026-12-05.

- Package `attackclear`, command `clearplan`. Licence Apache-2.0. Public library; owner-specific data lives in a separate private overlay (`FAMILY_PRIVATE_DIR` / `--context`).
- The ordering rules R01–R23 are approved, with these changes:
  - **R12:** a small incident (one machine, no sign of spread, no identity involvement) lets the incident lead settle scope in
    one step. A hunt result showing spread reopens it.
  - **R07:** when containment cannot all happen at once, the plan gives an explicit order (identity, then network paths, then
    machines) and says the attacker may notice.
  - **R04:** if it cannot be told whether harm is active, treat it as active and isolate.
- Default strategy `contain-first`. Rebuild rather than clean where privileged code execution is confirmed.
- No command lines in public modules. The eight approver roles; two people for destructive or not fully reversible steps.
- Real incident text is never sent to a remote model.
- OCSF version **1.10.0** (the version HUNT's binding uses), not 1.3.0.
- CLEAR adopts `hunt-outcome/1` and HUNT will be asked to emit it. Incident folders live outside every repository.
- Monitoring period 30 days.
- CLEAR only produces plans. It never takes an action.
- Each library ships its own read-only MCP server, in the same shape as HUNT's (add after the command line exists).

## Added 2026-12-05, later
- **Containment with a doubtful item while harm is active:** contain at once everything that is certain; hold only the doubtful item for a person's decision. The plan says containment is partial and the attacker may notice. When harm is not active, the whole group still waits.
- **Identity plane compromised with nothing identified to contain:** stop for a person's decision and send the hunt back to find the foothold. Do not rotate directory secrets first.
- **How to clear something is usually not known in advance.** Research of source documentation is a required part of CLEAR, not an optional extra: removal and restore methods are looked up for the incident at hand. CLEAR still takes no action and makes no network contact; an executor does the research.

## Added 2026-12-05: which contradictions hold containment
- **only contradictions about WHICH machine or account this is, or WHETHER the activity happened, hold containment. Contradictions about details (times, time zones, sizes and the like) are still put to a person, but containment steps that are contain-phase AND fully reversible AND not destructive go ahead while harm may be active; removal, reset, rebuild, restore and anything not fully reversible still wait for every contradiction.**
- Safeguards: a contradiction counts as a detail only if explicitly classified so (an explicit kind in the record, or a derived kind where code can prove it is only about time or detail); unclassified or unknown kind holds everything; a `detail` mark proposed by a model takes effect only when a person has confirmed that exact record; identity contradictions and same-named accounts are never details; a contradiction on a finding's occurrence, status or technique is "whether it happened". `active_harm = no` keeps holding everything.

## Added 2026-12-06
- **Severity words** LOW, MODERATE, HIGH, CRITICAL, tweakable in `rules/severity.toml`. Severity only adds caution: more approvers, tighter communications deadlines. It never relaxes an ordering rule or a gate.
- **Three roles** beside the eight, in `rules/roles.toml`: `public-affairs`, `hr`, `provider`.
- Everything about a declaration, a communications obligation, an after-action report or an improvement is optional input: nothing is required or refused for lack of it, and the plan states the default it used.

## Added 2026-12-06: the one private folder
- **One private folder for the family**, named by `--context DIR` or `FAMILY_PRIVATE_DIR`. CLEAR reads its top level (the
  context pack) and its own `clear/` subfolder (its environment binding, obligations table, runbooks, trusted hosts and
  own items). A flag, or `CLEAR_SOURCES` of the MCP server, that names the same thing wins over the folder. The incident
  folder, the ledger and the research folder stay apart, named as before.
- **A pack only adds caution or annotates.** It never lowers a status, relaxes an ordering rule, a gate or a person-only
  rule, changes an `action_effect` or skips the danger screen; an item that would is refused. Without a context, every
  output is byte for byte what it was.
- **The linter holds it** (I52): it builds the plain plan again and checks the fitted plan has every step, edge, decision,
  group member and stop condition and no weaker gate. It is written without the code that fits.
- **A supplied plan** is mapped onto CLEAR's own actions and laid over the generated plan: wording, people, tools and free
  order are adopted (tool and order when a person accepted the mapping); rule-held order, gates and `action_effect` are
  not. A step that maps to nothing is kept and gated as destructive, after the confirmation and all containment (I53).
- **Supplied words are screened as commands are** (I54): wording and tool of every supplied line, accepted or not, and
  the text of guidance, a tool name and a window, pass the danger screen; a refused class refuses the line, and any danger
  never sits on a step that only looks.
- **A supplied runbook** enters the procedure library as an unapproved revision, through the checks of research; approving
  it is the existing approval, by hash.
- Cautious proposed items apply at once, labelled; items that choose wait for a person's acceptance, by hash, at a
  terminal. Remote models are forbidden unless the pack says `forbid_remote_models = false`.
- **Containment is never held by an unaccepted item** (owner ruling): a freeze, a forbidden tool, an approval constraint or
  a protected target that no person accepted by hash holds or gates only steps that eradicate or restore; never
  containment, evidence, a channel or a look. A model's proposal is never a person's acceptance (I52).
- **No pack text to a client that may not have it**: every MCP tool that builds a plan lays nothing of a pack that forbids
  remote models over it; the host's environment decides, not an argument.
- `improvement/1` has an optional `phase` (`hunt`, `clear`, `harden`, `assess`, `other`), for a lessons repository.

## Added 2026-12-07: HARDEN's hold requests
- **`--hardening FILE`** (and `clear/hardening.json` of the private folder) is an optional `harden-plan/1`: for each
  `handover.clear[]` row that matches, by exact target, a lift step of CLEAR (class `lift`, restore phase, no group), CLEAR puts
  a person's decision `decision:hardening:<target>` before it, default "do not proceed", naming the HARDEN verification steps.
  A row with no lift step is listed under `hardening_unmatched`. The file is hostile data (bounded, schema checked, one
  printable line each, unknown keys ignored with a note); nothing is required or refused.
- **It only adds caution** and never holds containment: nothing before the restore phase waits for it. Without the flag every
  output is byte for byte what it was. The linter holds it twice, apart from the code that lays it: I52 (monotonic, now also
  for a plan with a `hardening` block) and I55 (the hold's own rule).
