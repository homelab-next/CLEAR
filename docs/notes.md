# Build notes

Where the plan was silent, wrong or ambiguous, the reading taken. `decisions.md` still overrides everything.

## Task 1
- `README.md`, `LICENSE`, `NOTICE` and `.gitignore` were already there; only `NOTICE` gained the ATT&CK line.
- No cached STIX file was in HUNT's cache: the pinned file was downloaded from `build.URL` and its hash checked.
- `__main__.py` imports `cli`, which arrives in Task 7.
- The no-action test forbids more than the plan lists (also `importlib`, `multiprocessing`, `pty`, `posix`,
  `builtins`, `eval`, `exec`, `__import__`, `os.fork`, `os.kill`, `os` passed on as a value), because each is another
  way to the same two things.
- `test_hygiene.py` is a check of the repository, copied from HUNT: it passed as soon as it was written.

## Task 3
- `target` also takes `"technique"`: Task 21's `hunt` action targets a technique, which the Task 3 list leaves out.
- `reversible != "no"` needs `rollback`, taken to the letter: a read-only action (which must be `yes`) says in one
  line that there is nothing to undo.
- `classes` and `platforms` must not be empty. `needs` is optional. `author` is capped at 100, as in HUNT.
- The command-line pattern is applied to `do`, `verify` and `rollback` only, as listed; `title`, `breaks`, `needs`
  and `visible_how` are left to review. The pattern also refuses a semicolon between words.

## Task 4
- In `[[uses]]` every key but `when` is required, `platform` too.
- `function:` and `type:` take only the design's values (`model.DEVICE_FUNCTIONS`, whose list ends in "…" in the design
  and is closed here; `model.USER_TYPES`), so a misspelt condition is refused instead of never holding.
- A parent technique may have entity `uses` when it has `[[triage]]`; without triage, only incident `uses`.
- The command-line pattern is applied to `residue`, `blind`, `why`, `claim` and `external` (also prose), not to
  `weakness` or a triage `if`.
- `ref:` sources are HUNT's: sigma, splunk, atomic, car, hearth; such a basis is not read for denied terms.
- A response that names an action whose file is rejected is rejected too.

## Task 5
- `sources` (a section HUNT fills from credits) lists the `basis` values the response's uses rest on.
- A rejected action raises `ModuleRejected` from `Library.action`; an unknown one `UnknownAction`.
- `tested` takes the single latest run of the hash on the platform; if that run's binding is gone or changed, an
  earlier run does not stand in for it.
- Rules files have no required author, so any reviewer's pass counts unless a rules file names that reviewer under
  `author`. An empty `rules/` is never `reviewed`.
- `check` also reads `rules/` (readable TOML, denied terms) until Task 15 gives it a format.

## Task 6
- `how`, `approver` and `automated` are required for a bound action; `window` and `[defaults]` are optional.
- `synthetic-stack` binds no action: the actions arrive with Task 21, which should add its `[action.*]` entries.

## Task 7
- `get --binding` prints `missing actions here: ...` before the status line, as HUNT prints missing evidence.
- `hash` takes exactly one of an ID, `--rules` or `--action`; `--binding` only with an ID.
- A technique's sections are `summary, mitigations, residue, uses, implies, locate, harden, assess, blind, sources`;
  a whole `get` shows all but `mitigations`.

## State after Stage 1
- No action or response module is shipped yet (Tasks 21 and 22), so on the shipped data every technique is a
  `skeleton` or `external`.

## Task 8
- Further caps, all refusing: 100 sources, 64 MB together, file name 200, JSON depth 64, a pointer 2 000 characters.
- A bundle keeps only a plain extension of a file's name; the name itself is in the manifest, unprintables replaced.
- `span` of a record is its values, one per line, and the keys that are data (not a plain field name), so that field
  names cannot ground an entity. `items` yields one item per value, with its pointer.

## Task 9
- Technique IDs are reported as written, not lower-cased (an ID is taken only as MITRE spells it).
- Each candidate also has `count`. UNC paths are `windows-path`. Only a URL's or e-mail's own occurrence hides its
  host from `domain`. A line over `MAX_SPAN` yields candidates but cannot be cited by line.

## Task 10
- A persistence says where it lives in `on` (device, resource or user), required; the design names no key.
- `process.device`, `process.user`, `file.device`, `dataset.held_on` are entity ids.
- `key(kind, entity, others=None)`: `others` gives the device of a process and the place of a persistence.
- `[answers]` stays one level: `<question>_at` or `<question>_by` beside the answer; yes and no need one.
- `done.target` may be `incident`. `record.problems` needs the known actions, and no action file ships yet, so a
  record with `[[done]]` is refused on the shipped data until Task 21.
- Further caps: 5 000 rows per other table, 200 entries per list, 8 MB per record file.

## Task 11
- The design's `logged-on` finding for adm.kline on WS-0142 cites `S1:L4`, which says "that laptop": it cannot pass the
  citation rule the plan states, so the fixture cites `S1:L1` too. The rule was not loosened.
- **Which rules a record is held to** (`grounding.strict`): the rules for a model (strict grounding and
  `model_authored_problems`) unless (a) `confirmations.toml` confirms exactly this record's hash, or (b)
  `--person-authored` declares it for that run and the record has no `proposed_by`. `author` never counts.
  `--model-author NAME`, when NAME is the author or in `proposed_by`, keeps the model rules even over a confirmation.
  `proposed_by` is a new top-level key: whatever takes a model's answer into a record (Task 34) must set it. It is a
  marker in the file, so someone editing the file can remove it; the strict default does not depend on it.
- The design's example record passes only as a person's (two findings name a technique no line spells).
- A value does not ground as a part of a longer value of its kind (host, domain, address, URL, path, account, uid).
  `DOMAIN\name` still grounds the name and the domain.
- `model_authored_problems(record, bundle=None)`: without the bundle every confirmed finding is reported. It also
  reports `by`, `inferred`, `ends` and `scope-first`.
- Grounded beyond identity: `user.domain`, `process.parent` and `cmd_line` (piecewise around `[cut]`), `file.name`,
  `resource.account`, a protected name that cites a place. Not grounded: pid, port, type, region, criticality,
  sensitivity, a technique's platform and `on`, free text (`note`, `why`, `what`).
- `secrets` also finds credentials inside a URL. The base64 rule for `cmd_line` also hits long paths without dots.

## Task 12
- Isolation, for the `time` contradiction, is a done `isolate-host`; only times ending in Z are compared. A finding the
  person marks `ends = true` counts too.
- `standing` contradictions are not raised between findings naming different techniques.
- `implied` follows `[[technique]]` entries only; `given = "standing:suspected"` means at least suspected.
- `from` is per target: the dump and that user's own `logged-on`. `unknowns` also returns the record's `[[unknown]]`.

## Task 13
- OCSF 1.10.0, checked 2026-12-05 at https://schema.ocsf.io/1.10.0/api/classes/ (authentication 3002, process_activity
  1007, network_activity 4001, scheduled_job_activity 1006, file_activity 1001, detection_finding 2004) and
  /api/objects/ (device, user, process, file, network_endpoint, resource_details, job, actor, evidences, attack,
  sub_technique, os, fingerprint). 2004 gives no finding, so it is not in the table.
- `evidences[]` is walked too: a detection finding has its process and endpoints there, not at the top.
- `attacks[].sub_technique.uid` is taken before `technique.uid`. A technique with no known platform is `unknown`.
- A failed event is no finding; a logon without a success status, or with no destination, is only suspected.
- Hunt outcome: `confirm` and `open` give the technique (observed, suspected); `refute` gives only a refuted finding,
  not an observed technique as the plan's sentence could be read. `carry.host` must be on its own line.
- `merge` keeps both sides of a differing single value as a `[[contradiction]]` of that one entity. Past 50 places an
  entry is cited again only for a new value.

## Task 14
- `record new [DIR]`: prints the template, or writes `DIR/record.toml`.
- Everything printed from a record or a source has control characters escaped.
- `intake` warns, and goes on, when `--out` is inside a repository.
- `record confirm` also refuses `--by` equal to `--model-author` or to a name in `proposed_by`.

## Task 15
- `then` also takes `"any"` (`before` and `gate`): R01, R18, R19 and R22 are about every changing step, whatever its
  class. `where` also takes `then:eradication` (the action's phase is `eradicate`), for R12. The design's rules could
  not be said without them.
- Containment is one group: a `together` rule has `then = "contain"` exactly when its group is `containment`, and that
  group needs `fallback = ["identity", "network", "machines"]` and a `warning` holding "attacker may notice" (R07).
- A rule that would make containment (or all that is visible) wait for a capture or a hunt needs
  `answer:active_harm=no` in `when` (R04); a contradiction gate (`then:contradicted`) is the one exception.
- `active_harm` must have `cautious = "yes"`, and `holds` says yes for it whatever the file says. A cautious value is
  `yes` or `no`; an `answer:` condition names `yes` or `no` only, since `unknown` is replaced before it is compared.
- `one_step_when_small` is the R12 change: on a gate whose decision is `scope-settled` only.
- `rules.load` refuses a missing file or an `order.toml` with no rule: a plan is never made from a part of them.

## Task 17
- A technique observed counts as `probable` and one suspected as `suspected` when no finding of it is about the target.
- A `when` of a use or a default: all must hold. `answer:active_harm=yes` also holds while the answer is unknown (R04);
  every other `answer:` condition is compared with what the record says.
- An entity of which every finding is refuted is targeted by no technique.
- A use targets an entity the technique is on, what it lives on, or what lives on it (endpoints also through
  `connected`). With `[[triage]]` only the incident-level uses of the parent are taken.
- `standing:observed` of a default holds for a finding at least `probable`.
- A needed action that does not exist (`hunt` included) raises `PlanConflict`: a locate step is never dropped.
- `derive.implied` still raises on a rejected response, so `plan.build` refuses it; `select.steps` alone names it in
  `not_planned`. Dropping its implications would lose exposed credentials.
- `derive.out_of_order` stays empty: done actions out of order are `Ordered.repeated` (Task 18).

## Task 18
- Every `ensure` and `informed_by` step is added first, until nothing more is; edges come after, so an added step is held
  to the same rules.
- A `before` rule does not make a step that is itself of the `first` class wait for others of it (containment is not
  "attacker-visible after containment"). A rule ordering two members of one group raises `PlanConflict`, as does a step
  in two groups.
- `ensure` on a finding relation adds one step on each related entity that passes the `first:` filters and has none. A
  step that cannot exist (a memory capture of an account) is returned in `unmet`, never silently left out.
- A group also gets the edges to its approval node from whatever precedes its members: approval comes after, for example,
  the record's confirmation.
- What lives on a protected or weakly identified entity counts as that entity for `then:protected` and
  `then:weak-identity`.
- R23: a done step is repeated when a step or decision a rule put directly before it is not done. A decision is never
  done; what a group's barrier added is not counted.
- R07 tiers, by the action: `identity` if its domain is identity or its target an account; `network` if its domain is
  network or its target an endpoint; else `machines`. A cloud key revocation must be written with domain `identity`.
- R12, "small": exactly one device; no account or resource entity; no identity kind of persistence; no `logged-on` or
  `credential-exposed` finding; no technique of lateral movement or credential access; `identity_plane_compromised` and
  `privileged_credential_exposed` answered `no` (unknown is not `no`); `management_plane_compromised` not `yes`.
  Otherwise every locate step precedes `decision:scope-settled`.

## Task 19
- Stricter than the plan: for I12 and I14 "a decision among its ancestors" is a decision directly before the step that
  is not about the whole incident (`scope-settled`, `identity-plane`, `restore-point`). Otherwise every eradication
  would pass I12 by being behind `scope-settled`.
- Added invariants: I18 (R07: containment is one group, with the order identity, network, machines and the notice that
  the attacker may notice), I19 (R04: every compromised device is contained; unless `active_harm = no`, no capture,
  hunt or `scope-settled` precedes containment, except behind a contradiction's decision; with `no`, capture precedes
  isolation), I20 (R12: one step only when small, otherwise every locate step precedes `scope-settled`; the incident
  lead decides), I21 (a contradiction is listed and decided before any change on what it touches).
- I01 also holds `after` equal to the edges, waves later than all predecessors and every decision's default "do not
  proceed"; I02 also holds a step's labels equal to its action's and `done` backed by the record; I09 also refuses a
  member preceding a member.
- The linter uses `derive` (implied findings, contradictions) so that a plan cannot leave them out; it imports none of
  `rules`, `order`, `select`, `graph`.
- `tests/fixtures/plans/valid.json` was drawn edge by edge by a throwaway script, not by `order.py`.

## Task 20
- `order.apply` takes `confirmed` (what is said of the record's confirmation) and `Ordered` gives the step ids on a
  protected entity. A confirmation of another hash raises `PlanRejected`.
- A hold for `min_status` (`decision:held:<step>`) does not count as the decision I12 or I14 asks for.
- The plan also has `record_confirmed`, `min_status`, `repeated`, `unmet`, `done_unmatched`; each step `title`,
  `evidence` ({reason: locators}), `visible_how`, `status`, `responses`, `held`. `after` names every direct
  predecessor, steps, decisions and groups alike. `standing` is {"weakest", "counts", "rules"}.
- Stop conditions are in `plan.py`, not a data file.
- `locate` and `triage` of a served response are planned even when it has no use for the record's platform. (Found by
  the spread test: the hunts were lost, and with them what scope must wait for.)

## R10 and R15 in the linter (after Task 20)
- I22 (R10): unless `identity_plane_compromised = no`, `decision:identity-plane` precedes every credential reset, with a
  technique hunt and all that informs it before the decision. If `yes`: the step
  `rotate-directory-secrets@incident` exists, is gated for two, and every `remove` or `rebuild` in domain `identity` or on
  a device of function `directory` precedes every reset.
- I23 (R15): every step of phase `eradicate` is followed by a `verify` step on its target, on what that lives on, or on
  the incident for an incident step; a `return` or `lift` step waits for the verifications of what is on its entity and
  of incident-wide eradications.
- `[[always]]` also takes `when`, `answer:` conditions only (literal, as in a use): without it no rule file could plan
  the directory-wide rotation.
- **Required of Task 21**, or the plan is refused: a verify action for every eradication it can select (device, account,
  persistence, incident, ...), selected wherever the eradication is; `before verify -> return`; the directory-wide
  rotation under `when = ["answer:identity_plane_compromised=yes"]`; `before remove` and `before rebuild` ->
  `credential-reset` under the same condition (a rule's condition also holds while the answer is unknown).
- **Required of Task 21:** `revoke-cloud-key` has domain `identity` (R07's first tier). The check refuses it otherwise
  (`checks.IDENTITY_TIER_ACTIONS`, tested by `test_a_cloud_key_is_revoked_in_the_identity_tier`).

## The linter's coverage of the rules
Written from the design's rule table, without the rules engine.

| Rule | Invariants | Coverage | What is not judged, and what the plan would need to carry to judge it |
|---|---|---|---|
| R01 | I08 | full | |
| R02 | I17 | partial | that both the out-of-band channel and the tested access are there: one class (`responder-access`) covers both; two classes would tell them apart |
| R03 | I04 | full | |
| R04 | I19 | full | |
| R05 | I13 | partial | which logs are the relevant ones, and when a disk image is warranted: each log or image step would need to say what it keeps for which artefact |
| R06 | I10 | full | |
| R07 | I18, I19 | partial | devices, accounts, attacker endpoints, keys (`key-or-token`, or an exposed resource) are required; a malicious process or file and other persistence are not |
| R08 | I05 | full | |
| R09 | I24, I07 | full | disabling and revoking are known by the action ids `disable-account`, `revoke-sessions` |
| R10 | I22 | partial | "cleaned first" is read as every removal or rebuild in domain `identity` or on a `directory` device; the record names no identity-plane footholds as such |
| R11 | I25 | partial | the identity system is `user.domain` (one group if any is unnamed); that the clean path is used, not only checked first; "same window" rests on the reset action carrying class `revoke-sessions` |
| R12 | I07, I20 | full | |
| R13 | I06 | full | |
| R14 | I16, I26 | partial | the plan carries `earliest_compromise` and each restore step `restore_before`; the point chosen exists only at execution: the ledger's answer would need its time, and `next` would compare |
| R15 | I23 | full | |
| R16 | I27, I23 | partial | a lift is required only where its target returns to service; whether a block is kept after monitoring is decided later |
| R17 | I11, I28 | partial | the lock-out check is required before changes; a read-only step on a protected entity gets the second approver only |
| R18 | I12 | full | |
| R19 | I14 | full | |
| R20 | I29 | partial | which logs are the transfer evidence (any `preserve-logs` step counts); whether what left holds secrets: the rotation is required only when `data_left = yes` |
| R21 | I30, I19 | full | |
| R22 | I21 | full | |
| R23 | I31, I02 | partial | order is judged by the plan's edges that no group barrier added, and no eradication stays done; the times of what was done are not compared (they would be needed for every predecessor) |

New plan fields: `earliest_compromise`, and `restore_before` on each step (null unless the action restores).
New classes: `preserve-logs` (logs alone do not count as `preserve-durable` for I13), `revoke-sessions` (the action ends
sessions and tokens).

**Further required of Task 21**, or the plan is refused:
- `revoke-sessions` and `reset-credential` carry class `revoke-sessions`; `preserve-logs` carries `preserve-logs` and not
  `preserve-durable`; a log action for the incident too (artefacts held by an account or resource).
- Rules: `preserve-logs -> remove` (relate `on`) and `-> destroys-disk`; `clean-path -> credential-reset`;
  `preserve-logs -> data-loss`; a gate `notification` (decider `legal`) before `handover`, informed by the action that
  establishes what left, while `data_left != no`; `contain -> lift` (same) and `verify -> lift`.
- Selected: a hand-over in every plan; `rotate-exposed-secrets` when `data_left = yes`; a lift for every isolation
  whose device returns; session revocation for compromised as well as exposed accounts; containment for malicious
  endpoints and stolen keys.

The case once open here (nothing to contain, and an attacker-visible step refused by I10 with no plan served) is closed:
`test_safety.NothingToContainIsStillPlanned` and `NoFootholdOnTheIdentityPlane`.

## Task 21 (partial containment) and the independent review before it
- Doubts that hold a step out: `then:contradicted`, `then:weak-identity`, `then:irreversible` (only with a decision in
  front of it, which is R18's for what is below confirmed). `then:suspected` was dropped: a suspected device is isolated.
- `min-status` and lock-out: neither holds a step out; the whole group waits for them (design 2.6).
- `then:` filters apply whether or not a step is recorded done: a done step that is doubtful is held out too.
- Every group carries `partial` and `held_out`; a partial one also `warning`. With every containment step held out there
  is no group, and the plan's `no_group` holds `held_out` and the warning.
- "Resets and scope wait for the held step" is an edge from the held step. (Superseded by the second review: a refused
  or dropped step is **not** closed; see below.)
- A device is compromised when it, or anything living on it, has a `compromised`, `malicious`, `persistence-present` or
  `executed` finding (selection, R08, I05, I19, I23). It gets the `compromised` device defaults.
- A compromised device returns, or a measure on it is lifted, only after its containment, an eradication on it or
  `decision:cleared:<device>`, and a verification of it after both. With no verify step on it, neither return nor lift
  is planned, and `unmet` says so. This is in the engine, not in the rules file.
- A decision node has `about` (the targets it is about). Only a decision about a step's own target, drawn by more than a
  group's barrier, answers I12 and I14.
- A time with a `time_precision` bounds `earliest_compromise` by the start of what it states (changed by the second
  review: a time whose text does not end in `Z`, date-only ones included, by the day before the date it starts at; a
  precision that is not one of year to second, `as written` included, or no date, gives a null bound; a suspected
  finding's time counts, a refuted one's does not). Whenever `restore_before` is null, `decision:restore-point` stands
  before every restore step, `backups_clean = yes` or not (engine, not rules file); I26 requires the bound or that
  decision.
- R12 "small" also needs `management_plane_compromised = no` and no device of function `directory` or `management`.
- A compromised directory with `identity_plane_compromised = no` is a contradiction of kind `answer`: the rules take the
  answer as unknown; it is decided before every reset and before changing the directory, never before cutting it off.
  Changed by the second review: a compromise only a technique implies raises it too (the implied findings are passed to
  `derive.contradictions`, by the planner, the linter and the `record` commands).

## Task 22 (no foothold) and the stop for one
- Built into the engine, not the rules file: `plan:has=`, `plan:lacks=` and `standalone` of plan.md were **not** added,
  because the review changed the key from "nothing to contain" and a rules file must not be able to leave the stop out.
- `decision:foothold` (incident lead, default "do not proceed") and `return_to_hunt = true` when any of: the identity
  plane is answered `yes` and no foothold on it is identified; harm is not answered `no` and there is no containment
  step; an attacker-visible step exists with no containment step. It gates every eradicate, restore and handover step
  and, with nothing contained, every attacker-visible one.
- A foothold on the identity plane (widened by the second review, below): a compromised device of function `directory`;
  an `admin` or `break-glass` account that is compromised; an `account`, `key-or-token`, `mfa-device`, `app-consent` or `cloud-role` persistence on a user
  or resource, found at least probably. A compromised workstation or ordinary account is not one.
- Without one, no step of class `credential-reset` is planned except `rotate-exposed-secrets`, which waits behind
  `decision:foothold`; each other is in `unmet`, and incident-wide verifications with nothing to verify are left out.
- The decision waits for every technique hunt: those selected, those the record's unknowns name, if neither gives any
  then T1003, T1078, T1098, T1556, T1484 and T1558, and for the identity case what the `identity-plane` gate names.

## The linter after the review
I05 and I19 take the wider "compromised device"; I10 allows a visible step with nothing contained only behind
`decision:foothold`, and with every containment step held out only after all of them; I12 and I14 need a decision about
the step's own target that is not a barrier's copy; I18 judges what is held out (it recomputes the doubt); I19 also
requires the stop when harm may be active and nothing is contained; I20, I21 and I22 treat a directory as above; I22
forbids any reset with no foothold on the identity plane (I29 then asks no rotation of exposed secrets); I23 also holds
what comes back to containment, cleaning and verification; I26 computes the bound itself.

## Random records (2026-12-05)
With the test rules, the only refusals left were content the test rules lack (containment of a resource or a key, a log
step for what lives on a resource or account); with those added, none of 8 000 was refused, and none with harm possibly
active had neither containment nor `return_to_hunt`. They are requirements of Task 27.

## Second independent review
- **Come-back rule:** any device that is isolated (a containment step on the device itself), however weakly it is
  suspected, and any device at least probably compromised: containment (all of it), then something that cleans it or
  `decision:cleared:<device>`, then a verification after both, then the return or lift (I23). This replaces "a
  suspicion: the rules' own order stands" for a device the plan isolates.
- **Refusing is not answering:** a containment step that is refused, dropped or failed is not a satisfied
  prerequisite. Everything after it stays blocked until the record changes and the plan is made again. Each decision's
  "do not proceed" option carries `blocks` (every step and decision that waits for it); I18 requires it of every
  decision in front of containment, I05 that it names each reset of an account that logged on to the device. A held-out
  step is also waited for by every rebuild and every other step the attacker can see.
- **Foothold, widened:** also, at probable or above: the credential of an `admin`, `break-glass` or directory-service
  account exposed (not only compromised); a compromised device of function `management`; T1003.006 (replication of the
  directory), T1558.001 or T1558.002 (forged tickets), either as an observed technique with a standing finding or none,
  or on a finding. A record has no type for the directory's own account: it is the account named or aliased `krbtgt` or
  `krbtgt_<number>`, domain ignored. Another `service` account is not one.
- **Rotation of what left:** `rotate-exposed-secrets@incident` is never dropped; with no foothold it is behind
  `decision:foothold` (and `decision:identity-plane`), and I29 requires it as ever.
- **Verification with nothing to verify:** with no foothold, a verification of an account whose reset is not planned
  is behind `decision:foothold` (kept rather than dropped: it may be the only verification of something removed from
  that account) (I22).

## Missing or in the wrong order (design 2.3)
- "Missing" means no step anywhere in the plan that would satisfy the invariant for that thing. (Changed by the third
  review: it was judged by the step's own target, so a wrong order was served as incomplete.)
- I22 (no directory rotation), I29, I07, I12, I14, I16, I20, I21 and I26 stay refusals although something may be absent:
  they are faults of the rules file, not of one thing in the record.
- I40, not I32: design 7.12 already gives I32 to I39 to research.
- The linter says what waits (`lint.Missing.waits`), the planner only adds those edges, and the linter judges the result
  by the same sets: a set that is too small there is not caught by the second pass. Its tests name the members.
- Nothing is ever removed to make a plan fit: waiting was always enough.
- Exit code 3. `clearplan plan` was added now, without `--out` (Task 31).
- Wrong or too narrow before this: "Required of Task 21" says a missing verify, log or containment action refuses the
  plan; it now makes it incomplete.

## Random records after the second review (2026-12-05)
With the test rules plus two restore orderings the test content lacks (remove, rebuild before restore), and gaps in the
selection on purpose: 10 000 valid random records and then 9 000 with an independent check, none refused, none with
harm possibly active and neither containment nor `return_to_hunt`, and no served plan with a return or lift before an
isolation of its device, a reset before an isolation of a device the account logged on to, a decision whose refusal
releases something, or a return of, or reset beside, an uncontained device without its person's decision. About 45 in
100 were incomplete, from those gaps: Task 27's content is held to "none incomplete".

## Third review
- **Narrower foothold (design 2.6):** replication, a forged ticket and the loss of `krbtgt` count only where they name
  an account other than `krbtgt`, or a directory device, that a containment step of the plan acts on. This replaces
  what "Foothold, widened" says of T1003.006, T1558.001, T1558.002 and the directory's own account. A record's
  technique with an empty `on` and no finding is therefore never a foothold.
- **No time, no bound:** a finding that is not refuted, of a state kind or `executed`, with no `time`, makes
  `earliest_compromise` null (R14, I26): it may be older than every time stated. The relations `on`, `logged-on` and
  `connected` need none, and implied findings are not asked.
- **Order, not incompleteness (I13, I23):** an incident-wide log step, a disk image of the host or a verification of
  the host that is in the plan and comes at the wrong time is refused. The planner draws those edges itself
  (`keep_and_check`), and those from what preserves a thing on a disk to what destroys the disk, so that no gap in a
  rules file turns into a refused plan. I13 does not ask that every artefact on a disk has a step of its own: where it
  has none, the image of the disk holds it.
- **Suspected and not isolated (I23):** a device with any standing finding of compromise is held to the come-back rule,
  isolated or not. Where no step isolates it, that is something missing (incomplete), and the cleaning or the person's
  decision and the verification are asked for all the same. This replaces "a suspicion: the rules' own order stands".
- **Which account is the directory's own:** the account's `name` only, ASCII, `krbtgt` or `krbtgt_<number>`, with a
  domain (the `domain` field or before a backslash) or a SID ending in 502. One-sided on purpose: an account named
  `krbtgt` with neither is not taken to be it (so its exposure draws nothing else in), and is still never counted as
  something to contain or as a privileged account. This replaces "named or aliased, domain ignored".

## The directory service's own account (2026-12-05)
Sources, read 2026-12-05:
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-default-user-accounts: the KRBTGT
  account "can't be deleted, and the account name can't be changed" and "can't be enabled in Active Directory".
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password:
  "You should perform this operation twice. You must wait 10 hours between password resets"; 10 hours is the default
  maximum ticket lifetime, and where that is configured longer the wait must be greater than it. The procedure is for
  writable domain controllers, not read-only ones, whose accounts are krbtgt_<number>.

Before this the planner selected, and I18 demanded, disabling and revoking the sessions of an exposed `krbtgt`. Now:
- No step disables, revokes, resets, re-enables or "verifies dead" such an account, whatever selects it; each is listed
  in `unmet` (engine: `derive.directory_account`; linter: its own `directory_kind`, I18, a refusal).
- The domain's own (`krbtgt`, told as in "Which account is the directory's own"), at least probably taken, is the
  identity plane compromised: what the rules select under `identity_plane_compromised=yes` (the directory-wide
  rotation and its verification) is selected whatever the answer; with the answer "no" it is a contradiction; and
  design 2.6 applies: with nothing on the plane to contain, nothing is rotated or reset (`decision:foothold`).
- The second change is its own action, `rotate-directory-secrets-again` (class `second-reset`, new), after the first,
  gated for two, in no group (I22). That the wait has passed is the approvers' to see: a plan has no clock.
- A read-only controller's `krbtgt_<number>`, an account called krbtgt that cannot be placed (no domain, no relative
  id) and the relative id 502 under another name get nothing: the plan is **incomplete** (I18) and a person decides.
  A suspicion alone draws neither. `.\krbtgt`, domain "." and `krbtgt@host` are local accounts, handled as any other.

## Task 27: the shipped rules and actions
All of it is `drafted`, written by claude-sonnet-5-5.

R24, `rules/research.toml`, the research and establish actions came with Task 26, and `synthetic-stack` gives
`rebuild-host` a runbook.

**The rules.** `why` begins with the design rule's number; ids from R50 are further rows of one design rule. R23 has no
row (the engine does it). One class is new (`second-reset`, see the directory account). R04 has no `ensure`: an
`ensure` would list "capture memory does not apply" for every account contained while harm is known not to be active;
memory capture is instead selected for every device with a hostile finding.

**Actions added beyond the plan's list:** `check-network` (informs R22), `preserve-incident-logs` (the log action for
the incident that the artefacts of accounts and resources need; in every plan), `preserve-file` (I13 for `remove-file`),
`restrict-resource` (containment of a resource, I18), `remove-implant` (persistence kinds `implant` and `other`),
`rotate-directory-secrets-again`, and `verify-host`, `verify-resource`, `verify-file-removed`, `verify-rotation` (a
verification for every eradication; `verify-absent` takes a persistence only).

**Selection.** No default asks for an answer. A compromised device gets containment and evidence only: the way back
comes from the response that removes something. An account that is compromised or exposed is disabled, its sessions
ended, its credential changed, verified and then enabled again.

**Two things the content showed, fixed in engine and linter separately:** a contradiction about a process, file or
persistence also stands before whatever rebuilds or wipes what it lives on (I21); an account is enabled again only
after a step that changes its credential (I27: with no foothold the reset is held, and the enabling was planned
without it).

**Shipped and selected by nothing:** `restrict-lateral` (the milder alternative a person chooses), `lift-block` (the
block is handed to HARDEN to keep or lift), `rotate-service-credential` (a select condition cannot say "not a service
account", so `reset-credential` covers service accounts and says how), `rebuild-resource`, `settle-scope` (the
decision `scope-settled` is a node of its own), `decide-notification` (so is `notification`), `verify-resource`.

**Gaps a person must see** (none makes a plan incomplete, because no invariant asks for them): a compromised device
that no response covers stays isolated with nothing that removes or returns it; a compromised resource stays
restricted; `config-changed` and `data-accessed` select no action of their own.

**Random records** (`tests/test_content.py`, 4 000 seeds): none refused; the only incomplete plans are the named case.
- **Named incomplete case:** a record with a directory service account that nothing here handles (`krbtgt_<number>`,
  a `krbtgt` that cannot be placed, relative id 502 under another name), found at least probably compromised or its
  credential exposed. The plan says it lacks a step that "changes the secret of this directory service account, for
  which no procedure is written". No shipped action may do it: Microsoft's procedure is for the writable domain
  controllers' `krbtgt` only.

`Library.ruleset()` reads the rules once for each library: reading them for every plan read the 706 skeletons twice.

## Task 28: scenarios and the first responses
- `expect.toml` also names the `binding` the scenario is planned with (`synthetic-stack`, for the rebuild's runbook).
  FS-02's system and version are its log's own line, appended as `S3:L4` so that no earlier locator moved.
- `harden` is checked against the responses of the record's observed techniques: the plan's `handover` is Task 29.
- A mutation may have `also` (further faults of the same wrongness): the I06 order is held by several paths.
- **The scenario's record is the design's example plus** `[[technique]]` rows for T1021.001, T1053.005 and T1566.001
  (a technique named only on a finding pulls no response) and two findings about the endpoint (`connected` to WS-0142,
  `malicious`): without them nothing blocks the address.
- **The plan's expectation that the containment group holds both isolations and both disablings predates design 2.6.**
  Harm is unknown, so both isolations and adm.kline are held out (the contradiction touches them). `expect.toml` holds
  that; `tests/test_scenarios.py` holds the one group of all of it with `active_harm = no`.
- Rules added: R69 to R71 (R16): the hand-over follows containment, verification and monitoring. Without them it was
  planned before anything was contained.

### Read as a responder: what looks wrong and is not fixed
1. While harm may be active, the two machines that most need isolating wait for a person to settle a time-zone
   discrepancy in a note, while m.ortiz is disabled and the address blocked, which tells the attacker. The doubt rule
   of design 2.6 does not ask whether the contradiction bears on the step.
2. A technique already observed is never hunted elsewhere (`select`: a `locate` entry the record holds is skipped), so
   nothing looks for the same scheduled task or remote desktop use on other hosts, and `scope-settled` can be
   answered without it. The design's example expects both hunts.
3. A technique named only on a finding pulls no response, and an entity with no state finding (the endpoint, the
   dropped program, the process) gets no step and no line saying so.
4. No action removes the phishing message from mailboxes.
5. With the identity plane unanswered, the resets wait for the rebuild and every removal (R10's cautious branch), days
   in practice; the accounts stay disabled meanwhile.
6. `decision:unconfirmed` is asked in wave 0, before anything that could inform it.

## Fixes after the full review (2026-12-05)
- A process launch (class 1007) is no finding: it yields its entities and its technique. `executed` is hostile and is
  said by a person or a model.
- A hunt outcome is declared at intake (`--kind NAME=hunt-outcome`), never read from a file's content; an undeclared
  one is a `report` and `intake` says so. HUNT is to be asked for a named hunter in `hunt-outcome/1`.
- `plan` runs the check of `record check` (form, grounding, secrets) and takes `--person-authored` and
  `--model-author`; it needs the incident folder's sources.
- Only a person says: a non-cautious answer (`model.CAUTIOUS`, held in code so no rules file widens it), a done step,
  and what was already a person's. `record confirm --by NAME` allows entries asserted by exactly NAME (never by a
  proposer or the named model); `plan` and `record check` read the same name from the confirmation of that hash. A cited
  done row must name its target, so the example's now cites line 1 too.
- Removed: `derive.out_of_order`; the actions `settle-scope`, `decide-notification`, `rotate-service-credential`,
  `restrict-lateral`, `lift-block`, `rebuild-resource` (nothing selected them; `verify-resource` stays for the resource's
  way back); the questions `attacker_active`, `regulated_data_involved`, `responder_channel_trusted` (nothing read
  them; a record naming one is now refused). A `[[default]]` takes a list of findings, and `persistence` with no kind
  for what does not remove; the selection is the same, in 43 rows.
- **R22 restored** (design 2.6). An earlier change narrowed R22 and I21 to containment steps a contradiction "bears
  on", by the step's reasons, and said the owner had approved that. The owner had not: the one approved exception is that
  intake's two uids for one hostname are isolated at once while harm may be active. R22 and I21 also cover, which they
  never did, changes to anything living on a disputed entity. The record keeps no mark of who derived a contradiction,
  so engine and linter, each on its own, take it for intake's only if every listed row about just that device is word
  for word what intake writes, cites a source and names no person; a hand or a model that writes exactly that gets the
  isolation, and nothing else, at once. A record holds one entry for a hostname, so there is one isolation step, on the
  hostname.
- Every `[[technique]]` not wholly refuted is hunted (`hunt@technique:<its id>`), observed or not, written for or not,
  and no `locate` entry is skipped because the record holds it. Such a hunt for what was seen does not suppress the
  fixed list of hunts that look for a foothold when the record leads to none.
- **Nothing in the record goes unmentioned.** A technique named on a standing finding needs its `[[technique]]` row
  (`record check` prints it). The plan's `untouched` lists each entity no step is on, with why (I44; 32 to 43 are
  taken or reserved for research). A reason is judged in this order: all refuted, covered by a rebuild of its host, no
  finding at all, else the findings select nothing.
- **`quarantine-mail`** (with a drafted T1566.002) is containment on `incident`. It counts as containment for order,
  and not for "is anything contained": with no containment step on something the record names, the plan still stops at
  `decision:foothold` and returns to the hunt, and what the attacker can see still waits there (engine and I10, I19).
- **Narrowed rows (design's R10 as the linter always read it).** R53 and R54 carry `first:identity-plane` (the action's
  domain is identity, or the target or its host is a directory). R63 and R65 (verify before return and lift) are three
  rows each (`same`, `on`, `logged-on`); the engine itself puts a verification of the incident before everything that
  comes back, so a rules file without that no longer makes a refused plan. I22 and I23 are unchanged.
- `then:unconfirmed` makes one decision per target, `decision:unconfirmed:<target>`, naming ids and standings, informed
  by what keeps something of the target; before an eradication or a restore it also follows scope (not where it also
  stands before containment: scope would wait for itself).
- A compromised device's defaults hold the way back; with nothing that cleans it, `decision:cleared:<device>` (three
  answers, each with what it means) stands before the verification and the return. Not an automatic rebuild.
- **What a reader is shown.** Ids are never cut; other text that is cut says how much. An entity's name in a step id
  is capped at 300 characters (`record check`; the adapter leaves such an entity out with a note) rather than the
  review's 150, so that a real Windows path fits. Done steps are listed under "Taken as done" and marked in the wave
  tables. Every option of a decision says what it means; the contradiction, identity, scope, unconfirmed, identify,
  foothold and cleared decisions also offer "plan again". Endpoints may be protected. Collecting evidence leaves no
  reusable privileged credential behind; `isolate-host` no longer offers a weaker measure under its id.
- **A group has a node and an end.** `group:<id>` (approval; all that precedes any member precedes it) and
  `group:<id>:done` (after every member; all that follows any member hangs from it); each group in the plan has
  `done_wave`. No predecessor-member or member-follower pair is written, except a decision directly before a member and
  what a rule drew before a step the record says is done (I31 judges by those). I09 holds the shape: nothing follows one
  member only. 80 hosts with their accounts: 970 steps, about 3 100 edges, 1.5 s (before: 150 000 edges, 25 s).
- **A resource's way back** is held as a device's (engine and I23, each on its own): `lift-restriction` and
  `verify-resource` are defaults of a compromised resource, behind `decision:cleared:resource:<uid>` where nothing
  cleans it. A resource whose credential is only exposed stays restricted until a person adds to the record.

## Tasks 23 to 26: research in the graph
- **Which steps need a procedure is told by class**, not by phase: `remove`, `rebuild`, `credential-reset`,
  `second-reset`, `restore`, effect not read-only, and nothing that also contains, keeps, looks or verifies. Lifting a
  measure, enabling an account and returning to service need none (owner's default).
- **What is done to the whole incident has a key too** (the directory rotation, its second change, the rotation of what
  left): from the `[[product]]` about `["incident"]` of role `directory` or `identity-provider`, else
  `<action>/unknown/unknown` with `establish-product-of-incident` before the research.
- **Keys.** With no product, a known platform keeps keys apart (`unknown-linux`); a resource's key holds provider and
  type. A web shell or mail rule is of the application on its host; any other thing only of a product said to be about
  it (and a device of a product about the device).
- **A request that would leak is not written and the plan is still served** (the plan says to raise `RequestRejected`:
  that would hold containment back, which research never does). The entry has `request = null` and `refused`; the steps
  go on waiting. `research request` exits 1.
- **The leak check** reads the product fields (the rest is the library's fixed text and closed vocabularies). Beside
  every identity value and candidate it takes the name a path ends in, whose profile or share it is in, the sides of an
  account or address, a host's own label, the record's id, and every name the record gives as `by` or author. Words are
  compared written apart or together. `vendor` and `edition` are checked but not grounded.
- **Approval** is decided by the approver role of the action the key is for (design 7.9); the shipped
  `approve-procedure` says `incident-lead` and the plan overrides it per key.
- **Lint** I32, I33, I39 are in `lint_research.py`. It works out which step needs a procedure and its key itself, and
  gathers the forbidden values itself; the request's bytes are rebuilt with `request.build` and `procedure.facts`, whose
  key must be the linter's. I33 also holds `scope-settled` and `foothold` free of research. 7.12's command check and
  R15 line are renumbered I41 and I42 (I40 was taken).
- `--min-status` holds nothing in front of research or the establishing of a product.

## Task 29: the handover
- `plan["handover"]`: `hunt`, `harden`, `if_confirmed`, `temporary`, `temporary_with_no_lift`, `assess` (`claims`,
  `undetected`, `monitor`), `open_research`.
- A hunt carries every device, account, resource and address of the incident: it starts from all that is known. A
  technique already observed has `scope = "elsewhere"` and `known_on`.
- `claims` are every verification of the plan, and the responses' `[[assess]]` lines of the observed techniques, one
  per holder of what each was on.
- `undetected` needs the sources' kinds, so it is null where `plan.build` is given no bundle (the command gives it one).
- The monitoring period is the binding's `monitor_days`, else 30. Accounts and blocked addresses have no monitoring
  step; `monitor.also_watch` names them.

## Task 30: ledger, next, diff
- Stricter than the plan's words: a ledger line never satisfies `confirm-record` or `approve-procedure`; without a
  confirmed record nothing that changes is offered; a node recorded as run (or answered proceed) before what it waits
  for halts everything. "A decision answered stop" is read as `plan again` or `stop`; `do not proceed` blocks what waits
  for it and nothing else, so that one refusal does not stop containment elsewhere.
- `diff` also gives `changed_groups` and `unblocked`.
- A confirmation is a file anyone with the folder can write; `executor.md` says an agent never runs `record confirm`
  or writes `confirmations.toml`, and that CASE gates both (review L8).

## Task 31: the command line
- `plan` takes `--out` and `--as-of`. `--procedures` and `--reference` are not offered: nothing reads either yet (tasks
  37 and 43), and an option that does nothing would read as one that had been honoured.
- `research request` writes all requests or none: one key refused stops all of them. It takes `--binding`, since a
  runbook decides which keys are researched.
- `next`, `diff`, `approval` and `handover` read only a plan whose `sha256` is that of its content.
- The scenario harness moved into the package (`attackclear/scenarios.py`) so that the command runs what the tests run.
- A candidate is printed to 300 characters, the rest counted (review L6); the README says `--data` is trusted like code
  (L7).

## Which contradictions hold containment (decisions.md)
- The mark is `kind = "detail"` on a `[[contradiction]]` row. Other words are accepted by `record check` and mean
  nothing, so that a misspelt kind holds containment and does not refuse the record.
- It counts only on a confirmed record, whoever wrote it: nothing that changes may run before confirmation anyway, so
  this costs nothing and no mark is judged by who is said to have written it.
- No derived contradiction is a detail: for each, code cannot rule out another machine, another account or that it did
  not happen. None is added.
- "Fully reversible" is the action's `reversible = "yes"`: disabling, ending sessions, isolating, blocking and
  quarantining go ahead; `revoke-cloud-key` (partly) waits.
- Engine (`order.is_detail`) and linter (`lint.a_detail`) judge it separately; `clearplan lint` also refuses a plan
  that says it is confirmed where the folder holds no confirmation.
- **The sample scenario's time-zone note is marked a detail.** Unconfirmed, its plan is as before: both isolations and
  adm.kline's disabling and session ending are held out. Confirmed, containment is one group of all of it, nothing held
  out and no longer "partial"; `decision:c:listed:d1+f5` still stands before the rebuild, the task's removal and the
  resets.

## Tasks 32 to 39: research answers (Stage 4)
Built: `answer.py` (the folder and its form, grounding), `trust.py`, `danger.py`, `approval.py`, the planner's reading of
an approved procedure (`procedure.Store.judge`, `plan._approved`), lint I34 to I38 and I42 (in `lint_research.py`,
which reads the folder again through `answer`, `trust`, `danger` and `approval` and never through `Store`), the command
line (`research capture|new-answer|locate|check|show|compare|approve|status`), `docs/research.md`, and the scenario
`unknown-removal`. Rules files added: `rules/sources.toml` (invented hosts), `rules/danger.toml`.

**Where the design was read strictly, and why (each can be loosened by the owner; none was loosened here).**
- **The pair stays in the graph when its procedure is approved.** The edges, step ids and waves do not change; the
  pair is marked `done = {by, date, procedure_sha256}` and the removal carries the procedure. So `diff` shows a step
  unblocked and `ledger` needs nothing new.
- **Labels reach the rules.** A procedure's floor can make a step more than its action says (a destructive step in a
  changing action). The order is made again with those labels (`order.apply(labels=)`) until they settle, so a rule
  that asks "irreversible?" sees the raised label; the linter holds each step to the strictest of its action and its
  procedure (`lint.action`).
- **A procedure never covers what the record does not say.** If the record lacks the product or version of what a step
  acts on (or the version of the product it is "of"), an approval does not unblock it, whatever version the approver
  states; the plan says what to add. The design's "the approver states the version" for an unknown version is read as
  "and the plan is then made again once the record says it".
- **Trust is judged on the sources that bear a thing out.** A weaker source cited beside a strong one carries nothing:
  the command and every technical word must be in the strong span. Two `established` publishers must each bear the
  command out, on two hosts with two publishers. A step called read-only that has a command is held to the level of a
  changing step (nothing checks that a command only reads); a verification with a command and a rollback likewise; no
  step is held to less than its action. `applies` is held to the action's level. `weakens-defence` and `grants-access`
  need the class to be in the excerpt of a vendor or local source, and every cited source to be one.
- **A source's address is the researcher's word.** Code never fetches it. The host is computed from the URL (https, a
  host of at least two labels ending in letters; no user, port, address, punycode, non-ASCII letter, backslash);
  suffixes match whole labels. The approver is told to open each address. This is the main residual risk of the stage.
- **`local` is a claim too** (the researcher writes the provenance). A local source must be acknowledged by name
  (`local:S3`) by both approvers, which also makes two approvers necessary.
- **A person's asserted step stands only if that person is among those who approve.** A model that writes
  `basis = "asserted", by = "someone"` cannot make that someone say it. `--model` names are refused as approvers.
- **A conflict names the position its steps follow** (`followed`); an approval choosing another is refused: the answer
  is written again. Each approver carries every acknowledgement, choice and clearance, not just one of them.
- **Danger screen**: after folding (NFKC, case, no hidden characters). One plain command per step: `; & | < > backtick
  $( ${` in a command are `obscured`. A letter outside ASCII in the answer's own words is refused (it can pass for one of
  ours). A verification only looks: any class in it is refused. Classes found in what a cited page says beside the
  statement are acknowledged by name. A tool may be obtained only as a prerequisite with `tool` and the vendor's `hash`.
- **The command reference (Tasks 40 to 43).** With `--reference DIR` each command is checked for the request's
  product and version: `validated` is not unverified and its table effect joins the floor (an unlabelled one counts as
  destructive); `unknown-command` and `unknown-option` are problems, lifted only by `research approve --override
  step-N` (recorded in the row, then `unverified`); `not-checkable` and `no-reference` are `unverified` (acknowledged,
  two people, never automated). Without `--reference` every command is `no-reference` as before. A command that the
  reference calls read-only is **not** made read-only by it: only the danger table's exact forms do that, so nothing
  was loosened. The plan's step `check` is `{"<product>/<version>": result}`; I41 recomputes it in the linter.
  A key names one product and version, so one procedure covers one system; a plan whose approved procedure is refused
  by the reference for that system goes back to `checked` (steps wait) rather than being refused.
  `misses.toml` (command name, shell, product, version) is appended by `research check --reference`.
- **The tripwire is read only for cited sources.** A captured page that holds text for a model and is cited by nothing
  changes nothing. One that is cited grounds nothing until each approver clears it by name.
- **A broken or hostile folder never stops a plan.** Any failure reading a folder makes that key `refused` (or
  `checked`), and the plan is served with the steps waiting. If the linter reads the folder differently from the
  planner, nothing of it is believed and the plan is built again without the folder (`plan.RESEARCHED`).
- **Not done:** the incident folder is not taken before a binding's runbook (design 7.1 order): a runbook key has no
  request, so no folder is looked for. Libraries, staleness of library procedures, recheck, promotion (Tasks 44 and 45).
  `--procedures`, `--reference` are not offered. Staleness is judged for the incident folder only when `--as-of` is
  given. `research compare` takes one other `answer.toml` and writes nothing.

**Fuzz** (`tests/test_fuzz_research.py`, `CLEAR_FUZZ=<n>`, default 150): every random record whose keys can be researched
has a generated answer approved by two people; the plan is built again, linted, and judged from its edges alone
(waves rise along every edge, nothing that contains, keeps or looks has research above it, no label went down, gates
follow labels, a carried procedure has its approval done as it, same step ids).


## The command reference (Tasks 40 to 43): sources and licences (checked 2026-12-06)

Read from each repository's own licence file by the build worker: PowerShell-Docs CC-BY-4.0 (docs, `LICENSE.md`) and
MIT (code); windowsserverdocs CC-BY-4.0 and MIT for code; botocore Apache-2.0; azure-rest-api-specs MIT;
google-api-python-client Apache-2.0; azure-cli MIT; aws-cli Apache-2.0; tldr CC-BY-4.0 (scripts MIT). All permit
extracting names and flags into a private, uncommitted cache. **Left out, and why:** tldr (no parser: nothing may show
an option exists); aws-cli and azure-cli (their command trees are Python, not data); Linux and macOS manual pages
(licences differ per package and were not confirmed: `index_man.py` reads a folder the person supplies and fetches
nothing). Azure and GCP models describe REST APIs, not the `az` and `gcloud` command trees (no machine-readable form of
those was found), so they are indexed as API operations (shell `other`) and `az`/`gcloud` lines stay `no-reference`.
Open gaps: an OS name and version is not mapped to the PowerShell version it ships (file the index under the OS
product); shipped `pins.toml` has commits but no archive hashes until the owner runs `fetch.py --record` once; the
effect labels in `effects.toml` are drafted by a model and unreviewed. Real samples fetched and indexed in a private
temp folder (STS model, one Azure locks spec, the KMS discovery document, two cmdlet pages, one Windows command page,
three local manual pages) parsed correctly; nothing was kept.

## A setting that is put back (R84 to R87, I56)
`restore-setting` and `restore-resource-setting` have the class `put-back`. No default selects them: only a written
response does. The class is its own because `restore` asks for a restore point (R14) and `reestablish` comes after the
verification (R81). Their phase is `restore`, not `eradicate`: putting a setting back is not cleaning, so it never counts
as what cleaned a compromised machine (I23).
- I56: a put-back comes after every removal from its target and from what lives on it, and after its rebuild, and before
  the target is verified, returns or has a measure lifted.

## Declaration, communications and recovery order (I49 to I51)
These are not rules of order: they are things the linter holds true of what the plan adds, each read again from the
record, the rules and the binding without the planner's help.
- I49: the plan's severity is the one the record's declaration, risk factors and `rules/severity.toml` give, and no step that changes anything has a gate below that severity's floor.
- I50: `comms[]` holds the decision points the rules list for the declaration, each for its role and answers, with the deadline the declaration, the private obligations table and the severity give, and nothing but the decision (no wording of a message).
- I51: `recovery_order` is the order of wave (each row's wave is its step's wave in the fitted plan) and stated business priority of the steps that restore or return, or a gap note where the record states no priority.
Nothing here adds an edge or a decision to the plan, so no order rule, gate or invariant is changed by a declaration.

## The opening before the steps (2027-01-01)
Three cases that turned out harmless showed why a response must ask first: each text begins where an attack is certain,
and some steps that change or remove something carry no condition. One change in the program, not in the texts: a
short fixed opening now stands before step 1 wherever the steps of a response are shown — the `uses` section
(`get`, and the whole response), and the plan output, whose JSON is the plan and whose Markdown is `render.markdown`.
It asks what is really known (the machine, the account, the program, the time, and the machine behind a relay),
whether the alert is ours (a planned test or an owner's change), whether the trace is already gone, and that every
step that isolates, changes, removes or resets needs the yes of the person who decides. Under 90 words, the same for
every technique, in `attackclear/opening.py` so that no response file, rule or context pack can change it.

- Not a step: no number, no heading of its own, no place in the graph, so a step's number and its wave stay as
  they were; the hash of a plan and the catalogue's hash of a text change, because what the reader gets has
  changed. It carries the library's own status, `drafted` (`STATUS`, and the `status` of the JSON field).
- In JSON it is its own field, `opening`, beside `text` in a `library-answer/1` and beside the steps in `clear-plan/1`;
  `text` and the steps are untouched. Added it to `fit.apply` and `hardening.lay`, which lay things over a plan and
  re-hash it.
- Not in the other sections, and not in `render.approval` (what an approver is shown for one step).
- One section is read before the opening is asked — `implies`, whose JSON `text` a reader meets first — so it shows
  `opening.HOLDS` as its first line when it has content, and carries it in JSON as `condition` beside `text`; an
  empty `implies` stays as it is and carries no `condition`.
- The library's data files are untouched: the opening is code, not content.

## A plan made with a context (I52 to I54)
- I52: a plan with a `context` block is held to the plan of the same record without one, which `lint --record` builds again
  and never takes from the plan: every step, edge, decision, group member and stop condition of the plain plan is in it, no
  gate (of a step or a group) is weaker (an unknown word is the strictest), and no `action_effect`, `effect` or
  `reversible` differs. `clearplan scenarios --context DIR` runs it for every scenario.
- I53: a step of a supplied plan that maps to nothing has `action` `supplied`, no `action_effect`, the `destructive`
  effect, the two-person gate, and waits for the record's confirmation and for all containment.
- I54: what a pack or a supplied plan says is screened as a command is, again and apart from the fitting: a class refused
  whoever says it is in no step's `supplied`, `guidance`, `window`, `approval` or tool; no danger class, no wording that says
  something changes and no tool unknown to only look sits on a step of an action that only looks or has no gate.
None adds a rule of order: they hold true of what a pack may add.
