# Owner decisions (these override design.md and plan.md where they differ)

Dated 2026-12-05.

- Package `attackclear`, command `clearplan`. Licence Apache-2.0. Private repository to start.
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
