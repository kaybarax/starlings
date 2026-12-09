# Lane model contract

**Status:** provisional contract for the managed-lane work. It states the lane
model that managed-lane mode builds on. Sections are marked as implemented or
as design where the behaviour is not yet wired into commands. The default
0.2 batch-lane behaviour described in [operations.md](operations.md) is
unchanged.

## Lanes are the primary unit

A **lane** is a durable workstream: a named line of related work that the
authority integrates as a unit. It is the unit that Starlings tracks,
assembles, reviews, stages, orders and reports on. Everything else is
attached to a lane:

- **Identity.** A lane has a stable lane ID that never changes. Its name is
  unique within one authority. The ID, not the name and not any executor
  label, is what tip history, assignments, dependencies, stage groups,
  readiness, reviews and provenance refer to.
- **Tip.** A lane has exactly one current tip, the exact commit the authority
  last recorded for it. Every tip change is recorded in order with the previous
  tip and the cause, so the lane's history can be replayed without Git reflogs.
- **Tasks.** A task is assigned to one lane. The assignment records the exact
  lane tip the task starts from, so a handoff can be checked for ancestry from
  that tip.
- **Ownership.** A lane has one owner principal at a time. Changing the owner
  appends to the lane's ownership history; it never creates a new lane and
  never discards tip history, reviews or provenance.

Lanes are not branches that happen to exist. A lane exists because the
authority recorded it, and a lane branch (where one is published) is a
projection of the recorded tip, not the source of truth.

## Harnesses are execution metadata

A **harness** is the agent runtime that executes work: one tool, one
installation, one launcher. Starlings records the harness as metadata on the
principals and assignments it launches. A harness is never a lane identity, an
authority identity or a review identity. In particular:

- A harness may own **zero** lanes (for example a harness that only reviews),
  **one** lane, or **many** lanes at once. One harness running several lanes
  is an ordinary configuration, not an exception.
- Several harnesses may contribute to one lane over time. Reassigning a lane
  or a task from one harness to another changes only the owner or assignee
  records; the lane ID, its tip history and its reviews stay the same.
- A harness label confers no authority. Operation authority comes from the
  roles of the authenticated principal (see
  [socket-authorization.md](socket-authorization.md)). A harness label is
  recorded so that policy can ask for a reviewer on a different harness, and
  so that reports can say which runtime did what.
- Removing a harness from a roster does not need a lane migration. Its lanes
  remain, with their history, and can be assigned to another principal.

"The lanes of a harness" is therefore a query (the lanes whose current owner
or active assignments name that harness), not a stored relation that would
have to be kept consistent.

## Relation to 0.2 batch lanes

In the default 0.2 mode, a lane is scoped to one batch: `batch prepare`
creates it from the batch's pinned staging commit, `lane freeze` makes it
terminal, and the next batch prepares new lanes. Those batch lanes keep their
existing refs (`refs/starlings/<batch>/lanes/<lane>`), commands and
semantics. The durable lane model above is what the managed-lane mode adds;
it does not reinterpret existing batch lanes.

## Managed-lane mode is a versioned opt-in

**Implemented:** policy selection and validation. **Design:** lane operations
and publication.

Managed-lane mode is selected only by the closed `[lanes]` table in policy
schema 2:

```toml
schema = 2

[lanes]
schema = 1
mode = "managed"
```

- **Default.** A policy without `[lanes]` keeps 0.2 batch lanes. Lane refs
  stay in the authority's private `refs/starlings/<batch>/lanes/` namespace,
  nothing about lanes is published, and a mirror policy keeps its 0.2
  `authority sync`, `authority publish` and `authority discard` semantics.
  Upgrading Starlings does not enable managed lanes.
- **Orthogonal to topology.** `[managed]` selects the release topology (one
  trunk target or the staging and release pair); `[lanes]` selects how lanes
  live and are published. Managed lanes combine with either topology and
  either authority mode.
- **Publication.** Managed lanes are published only through the authority.
  With `authority.mode = "local-bare"` they are authority refs only
  (`publication = "authority"`). With `authority.mode = "mirror"` the
  authority also publishes lane branches upstream (`publication = "mirror"`);
  agents never push lane branches themselves, and lane-branch movement the
  authority did not make is parked and explained, as for the release targets.
  Branch naming and the publication and verification steps are defined with
  their implementation.
- **Fail closed.** Unknown fields, other `[lanes]` schema versions, other
  modes and `[lanes]` under policy schema 1 are policy errors. Nothing infers
  the mode from branch names, remote layout or the presence of a harness.
- **Batches under managed lanes.** Under a trusted managed-lane policy,
  `batch prepare` makes only two kinds of 0.2 batch, and refuses anything
  else with status `blocked` (exit status 5, the same as the other
  unsupported-topology refusals) and code `unsupported`, writing nothing, so
  the opted-in mode is never silently replaced by batch lanes:
  - `--lanes release` prepares a release batch. Only release planning,
    `run`, `check` and `promote` apply to it, so a release under `[lanes]`
    goes through the same plan, run, check and promote path, signed receipt
    and journalled promotion as any other release, and `starlings release`
    runs that chain end to end on a mirror authority. `--lanes release`
    always means the release batch, so a managed lane named `release` is
    landed by its lane ID (`--lanes <lane ID>`). A batch's kind is decided by
    its recorded prepare request, which for a landing batch also names the
    stage it lands, never by its lane names.
  - The name or ID of one managed lane with an open stage prepares that
    lane's landing batch (see "Landing a single lane" below). Only `stage`,
    staging planning, `run`, `check` and `promote` apply to it.

  Task assignment, handoff, assembly, `lane resolve` and `freeze` refuse
  both kinds as `unsupported`, because managed lanes carry their own tasks,
  assembly and stages. A batch prepared earlier under batch lanes stops the
  same way once its authority trusts a managed-lane policy: `task assign`,
  `task handoff`, `batch assemble`, `lane resolve`, `freeze`, `stage` and
  `plan` refuse it as `unsupported` and write nothing, and its existing
  plans and receipts are stale because they name the earlier policy digest,
  so `promote`, `release` and `publish` cannot advance it.
- **API enum.** The frozen API 1.0 `Policy.authorityMode` enum lists
  `"managed-lane"` beside `"mirror"` and `"local-bare"`. `authorityMode`
  reports `authority.mode`; the `"managed-lane"` value is reserved and unused,
  because lane mode is orthogonal to the authority mode. API 1.1 keeps it
  reserved: the managed-lane port reports and accepts no authority mode.
  Lane mode may be exposed through an additive field in a later API minor
  version. No method returns a `Policy` resource yet.

`starlings.policy.lane_mode` reads the selector and returns
`LaneMode(mode, schema, publication)`. The tests are in
`tests/test_lane_policy.py`.

## Batch lifecycle under rolling lanes

**Implemented:** the lifecycle rules in `starlings.lanes` (pure functions over
observed state; tests in `tests/test_lane_lifecycle.py`). **Design:** wiring
them to the lane tables and commands.

In managed-lane mode lanes roll: they are not frozen terminally, and a batch
is one integration episode over durable lanes rather than the lanes'
lifetime. A batch pins one shared head of the integration target (the staging
branch, or the trunk under trunk-only) and every lane taking part starts or
refreshes from that head.

### When a batch ends

A batch may end only when all three hold:

1. no release window on its targets is open, parked, closing or ambiguous;
2. no stage request of the batch is queued (queued requests keep their
   durable handles; they reach a terminal outcome or are cancelled, and are
   never silently moved to another batch); and
3. no lane has a stage request or staged candidate in flight.

Unintegrated lane work, open assignments and parked lanes do **not** hold a
batch open. Ending a batch never rewrites a lane ref, discards a tip or
deletes history. `lanes.batch_end` returns the decision with stable reason
codes `active-release-window`, `queued-stage-request` and
`lane-stage-pending`.

### What carries into the next batch

In managed-lane mode **every lane carries**: its ID, tip and tip history,
owner and ownership history, open assignments (each still bound to the exact
tip it started from), dependencies and stage-group membership, and parked
state with its reason. Reviews carry as history; each stays bound to the exact
head it reviewed and authorizes nothing else. **Readiness does not carry**:
ready state and first-ready order are bound to an exact lane tip and target
head, so a lane becomes ready again, with a new first-ready record, against
the next batch's pinned head. `lanes.carry_over` reports this per lane, and
refuses while the batch cannot end.

**Readiness order is not kept across a boundary.** Lanes that were ready but
not yet staged lose their first-ready position: their new order in the next
batch follows when each becomes ready again, which depends on when its checks
re-run, not on the earlier order. This is deliberate: readiness always names
the head it was established against. The store records the new readiness as
a new row even when tip and target head are unchanged (the earlier row stays
as cleared history), so a later change can choose to keep the prior position
without a schema change.

In the default batch mode **nothing carries**: lanes belong to their batch, as
in 0.2. Work left on an old batch's lane refs stays there and is not moved
into the next batch.

### Aligned batch boundary

An **aligned batch boundary** is a batch end at which every lane is fully
integrated and quiet and the targets agree:

- the batch can end (the three conditions above);
- the release target equals the integration target (staging equals release;
  under trunk-only this holds trivially because they are one ref); and
- every lane tip is contained in the integration target, with no open
  assignment, park or pending stage on any lane.

At an aligned boundary the next batch starts every lane from the same head
and carries nothing but identity and history. It is the only point at which
the lane mode may be switched on or off and the point a cutover is taken
from. `lanes.aligned_boundary` and `lanes.mode_change_allowed` add the reason
codes `release-behind-integration`, `lane-unintegrated`,
`lane-open-assignments` and `lane-parked`. Every aligned boundary is a batch
end; a batch end with carried work is not aligned.

## Lane state tables

**Implemented:** store schema 19, migration `add-durable-lane-tables`
(tests in `tests/test_store_migrations.py`). **Design:** the commands that
write these tables.

The durable lane model is stored in eight tables. They are additive: the
batch-scoped 0.2 `lanes` table keeps its shape and meaning.

| Table | Holds | Mutability |
| --- | --- | --- |
| `lane_identities` | Lane ID, authority, name (unique per authority), creator | Immutable |
| `lane_tips` | Ordered tip history per lane: sequence, tip, previous tip (required after the first entry), cause (`initialize`, `assemble`, `resolve`, `refresh`, `accept-external`), batch and operation | Append-only |
| `lane_owners` | Ordered owner history per lane: principal, harness label, reason | Append-only |
| `lane_assignments` | Task assignments: lane, task, principal, harness label and the exact lane tip the task starts from; a reassignment supersedes exactly one earlier assignment | Append-only |
| `lane_dependencies` | Cross-lane task prerequisites (a lane never depends on itself) | Withdrawn once by timestamp; no other column changes; never deleted |
| `lane_stage_groups` | Named atomic stage groups, one name per authority | Closed once by timestamp; no other column changes; never deleted |
| `lane_stage_group_members` | Ordered lane members of a group | Immutable |
| `lane_ready` | First-ready records: a durable sequence per exact lane tip, target ref and target head; at most one open (uncleared) record per tuple | Cleared once with a reason; no other column changes; never deleted |

Update and delete guards are SQLite triggers. The only updates allowed are
the one-way sets of `withdrawn`, `closed`, or `cleared` with `clear_reason`,
from NULL; un-withdrawing, reopening, un-clearing or rewriting any other
column is refused. The partial unique index `lane_ready_open` allows one open
record per lane, tip, target ref and target head, so a lane cleared at a
batch boundary can become ready again for the same tuple with a new
first-ready record. The Store refuses to open a database whose triggers,
that index or table definitions differ from the expected schema. The current tip and owner of a lane are the highest-sequence rows; no
mutable copy is kept that could disagree with the history. Cycle detection,
readiness ordering and group membership rules are enforced by the code that
writes these rows, not by the schema alone.

## Session principals, authorship and reviewer identity

**Implemented:** cooperative minting, resolution and attribution in
`starlings.principals` with store schema 20, migration
`add-session-principals-and-lane-attribution` (tests in
`tests/test_session_principals.py`). **Design:** the `principal.session.mint`
API method, the socket handshake and enforced mode.

### What the authority already provides

The authority API contract and startup configuration already fix the role and
session rules; this section reuses them rather than restating new ones:

- **Closed role vocabulary.** `coordinator`, `staging`, `worker`, `reviewer`,
  `policy_role`, `distinct_approver_role` and `operator`, shared by the
  protected-operation table, the cooperative startup record and the socket
  map (see [socket-authorization.md](socket-authorization.md)).
- **Role grants.** An account principal's roles come only from trusted
  startup configuration: the cooperative startup record's `cooperativeRoles`
  (audited as `role.grant`, `not_enforced_cooperative`) or, in enforced mode,
  the root-owned uid-to-role map. No request grants a role, and
  `coordinator` and `distinct_approver_role` are granted only that way.
- **Who may mint.** The `principal.session.mint` row of
  `protected-operations-v1.json` requires `coordinator` and carries the
  constraints: mintable roles, the subset rule, the 24-hour maximum, binding
  to the configuration generation and one-time token disclosure. The code
  reads these constraints from the table.
- **Presentation.** The frozen handshake carries an optional `sessionToken`;
  any token the server does not accept refuses with `expired_authority`.

### What session principals add

- **Principal records.** A minted session principal is an immutable row with
  an opaque principal ID, the caller-chosen session ID, the issuer (the
  minting principal), its roles, an optional harness label, the authority
  mode and configuration generation, creation and expiry times and the ID of
  its audit event. Only a SHA-256 digest of the token is stored; the token is
  returned once, in the mint result, and never appears in the store or the
  audit log. An identical retry returns the principal without a token; a
  different request for the same session ID is an `idempotency_conflict`.
- **Minting rules.** Minting is cooperative-mode only for now: the table row
  binds an enforced session to the minting peer uid, which arrives with the
  socket transport, so an enforced context is refused as `unsupported` (and
  the store requires a peer uid on any enforced row and forbids one on a
  cooperative row). The caller must hold `coordinator`, checked first; the
  minted roles must be mintable session roles that the caller itself holds;
  expiry must be in the future and at most 24 hours after the mint. A session
  context never holds `coordinator`, so a session cannot mint further
  sessions.
- **Audit.** Every mint attempt is audited as a `principal-session-mint`
  event. A mint is `minted` with the new principal ID, in the same
  transaction as the principal record; an identical retry is `replayed`;
  every refusal (mode, authorization, role escalation, role shape, expiry or
  idempotency conflict) is `denied` with the error code and reason. A
  refusal by the coordinator or role-subset rule records the authority
  evaluation as `denied_role`.
- **Resolution.** A presented token resolves only while it is unexpired and
  only under the same mode and configuration generation it was minted under.
  The resolved session gives a context with the session's principal ID and
  roles and without local-state-owner standing.
- **Shapes.** The mint result for a new session is the API `SessionGrant`
  shape (`principal`, `sessionToken`) and the principal is the API
  `Principal` shape. The in-process call differs from the API 1.0 declarations
  in two ways: it takes an optional `harness` label that the `principalMint`
  request does not carry (the API needs an additive minor field for it), and
  an identical retry returns only `{"principal": ...}`, the replayed
  operation's view without the token, not a `SessionGrant`.
- **Authorship and reviewer identity.** Authors (role `worker`) and reviewers
  (role `reviewer`) are recorded against an exact lane, task and head, with
  their principal, session and harness label, each with an audited
  `lane-attribution` event. A review needs the recorded authors of that exact
  head and is refused for any of them, by principal or by session, whatever
  harness label or Git identity is involved. A refused self-review is
  audited as a `lane-attribution` event with outcome `denied` and reason
  `self-review`. Once a head has any recorded review, no further author can
  be added to it (refused and audited with reason `author-after-review`):
  this is the conservative choice, because a review covers the authors
  recorded when it was given, and a new author needs a new head. Recording
  re-checks a session principal's expiry, mode and configuration generation
  against the caller's context and refuses a stale one with
  `expired_authority`. A separate session on the same harness is a valid
  reviewer, the generic minimum; policy options that require a different
  harness or a human are defined with review binding.

### Limits

These are cooperative identities. On one uid every process can present any
token it can read, so distinct principals rest on honest minting by the
launcher; they are recorded and checked, not enforced against a misbehaving
coordinator. The `principal.session.mint` method is declared in the API
contract but not advertised in `supportedMethods`; exposing it is an API
minor-version change. Session revocation is not part of this schema.

## Managed-lane operations

**Implemented** in `starlings.managed_lanes` as in-process operations (tests
in `tests/test_managed_lanes.py`). **Design:** the CLI and API surface for
them. Every operation first requires that the authority's trusted policy opts
in to managed lanes; otherwise it refuses with `untrusted-policy` or
`not-managed-lanes` and writes nothing.

### Lane identity and ownership

- `create_lane` records a lane with an opaque, permanent ID (`lane_` and 32
  hexadecimal digits) and its first owner. The name is unique per authority;
  an identical repeat returns the same lane and a different one is refused as
  `lane-exists`. A lane is looked up by ID or name, never by harness label.
- `set_owner` reassigns a lane to another principal and harness label by
  appending to the ownership history. The lane ID, tip history, assignments,
  reviews and provenance stay attached to the lane ID.
- `lanes_for_harness` answers "the lanes of a harness" as a query over current
  owners and active assignments. One harness may run many lanes; a harness
  may run none.

### Lane tips and rolling batches

- A managed lane's tip is held in the authority at
  `refs/starlings/@lanes/<lane name>`, a namespace no batch name can reach.
  The recorded tip (`lane_tips`) is the truth and the ref its projection.
  Every tip change records an intent, moves the refs in one `update-ref
  --stdin` transaction that verifies each expected old tip, then appends the
  tips and removes the intents. A refused transaction writes nothing; an
  interrupted one is finished or dropped from the intent, and only by a
  holder of the lane lease. A reader without the lease (for example the
  pre-check in `open_batch`) never finishes or drops an intent: it reports
  `write-in-flight` and leaves it to the next lease holder. A lane ref that
  differs from the record without an intent to explain it parks the lane as
  `lane-diverged`.
- `open_batch` reads the integration target head once (the staging branch,
  or the trunk under trunk-only), records it as the batch's pinned head and
  brings every named lane in from that head: a new lane is initialized at it,
  an integrated lane moves to it (cause `refresh`), and a lane carrying
  unintegrated work keeps its tip and is recorded as carried; it must refresh
  from the pinned head before it can become ready. `join_lane` adds a lane to
  an open batch from the same pinned head, even after the target has moved.
  There is at most one open batch per authority.
- `end_batch` applies the lifecycle rules above (`lanes.batch_end`) to the
  recorded state, ends the batch and clears open readiness with reason
  `batch-ended`; lanes, tips, assignments and parks carry.

### Assignment and handoff

- `assign_task` assigns a task to a lane of the open batch and records the
  exact lane tip the task starts from (the recorded tip, checked against the
  authority ref under the lane lease). The worker gets a worktree on branch
  `starlings-lanes/<lane>/<task>` at that tip in the coordinator object store.
  A task name has one active assignment per authority (`claimed` otherwise),
  and task names are unique per authority: a task already included in a lane
  is never assigned again (`task-included`). A repeated identical assignment
  returns the same assignment and recreates its worktree if it is missing.
- `reassign_task` moves a task to another principal or harness label. The new
  assignment supersedes exactly one earlier assignment and keeps the same
  start tip; earlier handoffs, attributions and tips stay recorded.
- `handoff` records a task head for assembly. The head must descend from the
  task's recorded start tip and differ from it (`ancestry` otherwise); this
  replaces the 0.2 rule that a head descends from the batch base. The head is
  fetched from the task branch into the authority and pinned by
  `refs/starlings/@tasks/<lane>/<task>`. A task already included in its lane
  takes no further handoff. Given the caller's context and the worker's
  authenticated identity (`context`, `actor`: a live session principal), the
  actor must be the task's assignee (its principal ID or session ID is the
  assignment's principal; `blocked/not-assignee` otherwise) and is recorded
  as an author of the exact head (`principals.record_author`, which needs the
  `worker` role) before the task ref or handoff row is written; a refused
  author writes nothing (`blocked/handoff-author-refused`), and a repeat keeps
  the earlier record. The author is never derived from the assignment's
  principal ID. The CLI and the lane client port always pass the presented
  session and refuse a handoff without one (`session-required`).

### Assembly

`assemble` includes reviewed task handoffs into a lane under the lane lease
(`managed-lane:<authority>:<lane ID>`). A second assembler of the same lane is
refused as `lease-held`; lanes are assembled independently. Pending handoffs
(the latest handoff of each active assignment whose task is not yet included)
are taken in handoff order. A handoff is included only when its exact head
has a passing review (see the review seam below), touches no path the
policy's `[assembly] excluded` globs name, and merges cleanly with the lane
tip: a head that descends from the tip becomes the tip, otherwise a merge
commit of tip and head does. Each inclusion is its own compare-and-swap tip
write whose operation ID is the handoff ID, which is how a task is known to
be included. A writer whose lease was taken over fails the swap
(`lane-moved`) or the record (`lease-lost`) and records nothing; an
interrupted write is finished by the next lease holder. Skipped handoffs
stay pending with `unreviewed`, `review-not-passed`, `excluded-path` or
`conflict`. A parked or staged lane is not assembled.

**Review seam.** `review_satisfied(ctx, lane_id, task, head, *, gate="task")`
answers `(ok, reason)` as an adapter over review binding
(`review_binding.review_decision`, see [Review binding](#review-binding))
under the policy the authority trusts now: the exact head needs recorded
authors, no rejecting verdict and a `pass` recorded after every author by a
reviewer independent of all of them at the gate's level. Assembled task
heads use the `task` gate; a refresh resolution (`@refresh`) and an accepted
outside tip (`@external`) use the `staging` gate. The reason is the first
review-binding reason, with `review-missing` reported as `unreviewed` and
`review-rejected` as `review-not-passed`; `authors-missing`,
`review-stale`, `authors-changed` and `reviewer-not-independent` keep their
names. `handoff` records the presented worker session as author of the
handed-off head (see above); a library caller that passes no `actor` records
none, and the head is then refused as `authors-missing` until an author is
recorded.

### Ready state and first-ready order

Managed lanes are never frozen. `mark_ready` records, under the lane lease,
that the lane's exact current tip is ready to stage against the current
integration target head. It refuses (`not-ready`, with reasons) a parked lane,
a tip the target already contains (`nothing-to-stage`), a tip that does not
contain the target head (`refresh-required`), pending handoffs
(`handoff-pending`), any lane tip not yet in the target whose review is not
satisfied (an assembled task head, or a refresh resolution reviewed under the
task name `@refresh`), and unsatisfied prerequisites (see the dependency seam
below). A repeat for the same tip and target head returns the same record; a
readiness against an older target head is cleared as `superseded`. Readiness
is cleared when the lane tip moves (`tip-moved`), when the lane stages
(`staged`) and at a batch end (`batch-ended`), and a lane becomes ready again
with new work: the ready state is reusable.

`stage` takes the staging lease, which is the integration target's lease
(`target:<authority>:<target ref>`, shared with batch-lane staging and
promotion, and refused while a release window is unresolved). Only while it
holds that lease does it read the open readiness of the batch's lanes in
recorded first-ready order (`first_ready`, then the durable sequence), not
lane names or join order, so lanes that became eligible at the same instant
are ordered by the sequence the store assigned. A second stager is refused as
`lease-held`. Like batch-lane staging, `stage` is also refused while durable
stage requests are queued behind a release window
(`staging_queue.require_no_backlog`). Each candidate is revalidated
immediately before staging under its lane lease; a stale one loses its
readiness with the reason and the next is considered. A lane whose lease
another operation holds is not stale: `stage` stops with `blocked/lease-held`
naming that lane and stages nothing, so a later lane never overtakes a lane
that is still validly first-ready. At most one lane is staged per call: the
stage records the exact lane tip and target head and the readiness record it
came from. Open stages whose tip the target now contains end as `landed`.

### Landing a single lane

A stage is a recorded candidate; it lands on the integration target through
the lane's landing batch, so a single lane reaches the target only through
the paths that already land batch candidates. Nothing new writes the target:

1. `batch prepare <batch> --lanes <lane name or ID> --authority <path>`
   prepares the landing batch of the lane's open stage. It requires the
   trusted policy (`untrusted-policy` otherwise), an open stage
   (`not-staged`), the stage still current (the lane unparked, its recorded
   tip and its authority ref equal to the staged tip; `stale-source`
   otherwise) and the target still at the stage's target head
   (`target-moved`: refresh the lane and land the refreshed stage). The
   batch's base is that target head and its one lane is frozen at the staged
   tip, so it needs no assignment, assembly or freeze. Trunk-only topology
   is refused as `trunk-promotion-required`. A repeated prepare returns the
   recorded batch, also after the stage has landed.
2. `stage <batch> --lanes <lane>` builds the candidate, a merge of the target
   head and the staged tip with the tip's tree, so the target's first-parent
   history stays a chain of recorded candidates. On an ungated target it
   writes the target exactly as batch-lane staging does: under the target
   lease, release-window admission, park, provenance and hook guards, with
   the candidate recorded as intent before the compare-and-swap ref write
   and reconciled by the next `stage` after a crash. On a gated target it
   records a pending candidate and writes nothing.
3. On a gated target, `plan <batch> --gate staging`, `run`, `check` and
   `promote` land the candidate with a signed receipt (or, for an
   approval-only gate, an independent approval of the lane's recorded
   author principals) and one journalled ref transaction. Only `promote`
   advances a gated target.

Under the target lease, `stage` and `promote` both recheck that the stage is
still open and current; `promote` also puts the authority lane ref at the
staged tip as a verify line in its ref transaction, so a lane moved after the
check fails the transaction and nothing is written. A refreshed stage ends
the old one as `refreshed`, so a landing batch prepared for it can no longer
land; the refreshed stage gets a new landing batch. The transaction that
records the landing (the staging candidate in `stage`, the journal outcome in
`promote`, and the same completion in `recover` and in operator resolution)
also ends the stage as `landed`, and `lanes status` then reports the lane
`integrated`.

**Publishing single-lane landings.** On a mirror authority, `authority
publish` also publishes single-lane landings. When the authority's release
branch has nothing to publish and its integration (staging) branch is ahead
of the upstream, it publishes that branch, under every target lease, the
release-window admission and the park guard, exactly as for a release:

- every first-parent commit the authority adds over the upstream staging
  head must be a single-lane landing. On a gated staging target that is a
  landed staging promotion whose proof still checks out, with the same
  checks as a release promotion. Its recorded edge must verify as of the
  promotion intent (promotion record, staged-candidate provenance, real
  parents and tree, plan and policy trusted at intent, approvals valid at
  intent, the test-weakening proof, and the approval authorization or the
  receipt evidence and signature). Then, now: a CI receipt still passing and
  valid, or stale only because the target has since moved on to contain it,
  with the plan's required approvals still live, or an approval-only proof
  with enough live independent approvals. Where a release must still be
  exactly the authority's release head, a landing must lie on the
  first-parent path to the authority's staging head, whose other commits
  are verified as landings of the same publication. On an ungated target it is a staged
  candidate of a landing batch with recorded staged-candidate provenance. A
  staging gate protects its target when its scope is not `none`, when it
  requires approvals, or when it cannot be read; then the ungated rule never
  applies. Anything else is refused as `unverified-landing` and nothing is
  pushed;
- the push is one atomic, fast-forward-only push of the staging branch, with
  an exact-value lease on both upstream branches (the release branch is
  pinned at its current value), journalled as intent before it is sent and
  decided by an exact read-back; Git's exit status alone never decides it;
- an interrupted publication is settled by the next `authority publish` from
  the read-back before anything else: complete when the upstream holds the
  published head, failed when it still holds the old one, and refused as
  `publish-unconfirmed` otherwise.

A moved upstream is refused as `upstream-moved`. Once the landing is
published, `starlings release` (which follows the upstream) releases it like
any other staging head. Lane branches are not pushed by this publication;
`lanes publish` publishes them.

### Revalidation before staging

`revalidate` runs for each candidate in first-ready order, under both the
staging lease and the lane lease, after the order is read and immediately
before the stage is recorded. It rechecks every input readiness rested on and
reports each stale one:

- readiness: the record is still open (`readiness-cleared`, with why), the
  batch is still open (`batch-ended`) and the lane still in it;
- candidate: the authority lane ref equals the recorded tip (an unexplained
  difference parks the lane as `lane-diverged`), the lane is unparked
  (`lane-parked`) and the tip is the ready tip (`candidate-moved`);
- review: every lane tip not yet in the target still has a satisfied review
  (`review-stale`);
- dependencies: the prerequisite seam still answers satisfied
  (`prerequisites-unsatisfied`);
- target: the integration target head is still the ready target head
  (`target-moved`).

A stale candidate loses its readiness with the first reason and the next lane
in order is considered.

**Dependency seam.** `prerequisites_satisfied(ctx, gov, lane_row)` answers
`(ok, reasons)` and is called by `mark_ready` and `revalidate`. It is an
adapter over the dependency graph (see [The staging seam](#the-staging-seam)):
it reads the authority's active edges, observes every task they name with
`managed_lanes.task_state` against the current integration target head and
returns the `lane_deps.prerequisites_satisfied` decision and its reasons. A
task is `integrated` when its included handoff head is in the target head;
otherwise `parked` while its lane has an open park, `staged` or `ready` when
the lane's open stage or readiness covers that head, and `pending` when it is
assigned but not yet included or not ready. A task its lane has never been
assigned is missing. The atomic group stage also passes the other members as
`staging_with` and every member's tip in the group candidate
(`candidate_tips`): a member task whose included head that tip contains is
`ready`.

### Refresh from a moved target

`refresh` takes a moved integration target into one lane without ending the
batch. It is refused while the target is parked or stage requests are queued,
holds the staging lease and then the lane lease, ends open stages
the target now contains as `landed`, and then:

- a lane tip the target contains fast-forwards to the target head;
- a clean merge whose lane changes and target changes (both measured from
  their merge base) touch disjoint paths leaves every reviewed lane change
  exactly as reviewed, so the merge commit is written at once (cause
  `refresh`) with no new review. A lane staged against the old target head is
  re-staged on the refreshed tip in the same first-ready position, and the new
  stage's `refreshed_from` names the stage it replaces (which ends as
  `refreshed`). Re-staging is staging: the batch, park, review and
  prerequisite checks of revalidation run first, and if any fails the stage
  ends as `refresh-stale` instead (the result lists why) and the lane is made
  ready and staged again through the normal path. A criss-cross history with
  more than one merge base is never treated as clean: it parks for review;
- a merge that conflicts parks the lane as `refresh-conflict`, and a clean
  merge over paths both sides changed parks it as `refresh-review`. The lane
  tip does not move, readiness is cleared and any open stage ends as
  `refresh-parked`. The result names a resolution branch and worktree on the
  parked tip with the target head fetched beside it.

`submit_resolution` submits a resolution head for a refresh park. The head
must descend from both the parked lane tip and the recorded target head. The
resolver (`actor`, with the `worker` role) is recorded as an author of that
exact head under the task name `@refresh`, so the resolver's own review of it
is refused, and the head is pinned at
`refs/starlings/@resolutions/<lane>/<park ID>`. `resolve_refresh` clears the
park only with that submitted head and an exact passing review of it under
`@refresh` by someone other than its authors. The head becomes the lane tip
(cause `resolve`), the park is resolved, and the lane is marked ready and
staged again through the normal path; readiness and revalidation keep
requiring that review.

### Publication

- With `publication = "mirror"` (managed lanes under a mirror authority),
  `publish_lanes` publishes each lane's recorded tip as the upstream branch
  `lanes/<lane name>`. Agents never push lane branches; the authority does,
  with one atomic, non-forced push of every lane whose upstream branch still
  holds the value the authority last published there (or is absent before the
  first publication). Each publication is recorded in `lane_publications`
  with the remote value the push replaced, as the upstream reported it in
  the push's porcelain output (not only the value read before the push). A
  refused push publishes and records
  nothing (`publish-refused`). A branch that already holds the authority's
  recorded tip without a record (a push that landed before its record) is
  recorded as recovered.
- A managed-lane mirror policy whose targets are `lanes` or start with
  `lanes/` would collide with the published lane branches. Policy validation
  refuses it, so it can never be trusted; the operations also refuse it
  (`lane-branch-collision`) as a second check.
- `publish_lanes` pushes `lanes/*` branches only. It is not serialized against
  an open release window because it writes no release or staging ref.
- With a local-bare authority (`publication = "authority"`) the lane refs are
  authority refs only and `publish_lanes` pushes nothing.
- The network commands (`ls-remote`, `fetch`, `push`) are in `upstream.py`
  (`lane_branch_heads`, `fetch_lane_branches`, `push_lane_branches`).

### Verification on every sync

`verify_lanes` checks every managed lane against the record, and `authority
sync` runs it after every successful sync when the trusted policy opts in to
managed lanes (the sync result then carries a `lanes` section; a default
policy's sync result is unchanged). The targets are synced and journalled
first, so a lane check that cannot finish (for example a failed `ls-remote`)
never fails the sync: the `lanes` section carries `error` instead and the
next sync checks again. The `lanes` section is not part of the frozen API 1.0
`authority.sync` result; the service mapping drops it until a later API minor
version exposes it.

- Each lane is checked under its lane lease, so only a lease holder finishes
  or drops an in-flight write and records a recovered publication. A lane
  whose lease another operation holds is listed under `deferred` and checked
  on the next sync.
- The authority lane ref must equal the recorded tip; otherwise the lane is
  parked as `lane-diverged`.
- With mirror publication each upstream lane branch must hold the tip the
  authority last published there, or the authority's own current tip (a
  publication that landed before its record, which is then recorded). Any
  other value is movement the authority did not make. The lane is parked as
  `external-movement` with how it moved: `merge-into-lane` (a merge whose
  first parent is the published tip, as a provider pull-request merge makes;
  the merged parents are listed), `fast-forward` (commits pushed directly),
  `rewind`, `rewrite` (a force-push), `created` or `deleted`.
- Nothing read from the upstream becomes a lane tip. A parked lane is not
  republished over the outside change, and other lanes are unaffected. An
  open park is kept, not duplicated, on the next sync.
- Only branches of lanes that have a tip are checked. An upstream `lanes/<x>`
  branch with no matching lane is not reported in this version.

### Resolving movement parks

`resolve_lane_park(ctx, authority, lane, action=..., context=..., reason=...)`
resolves a `lane-diverged` or `external-movement` park. The authority
depends on the action and never goes below the protected-operation table:
`discard` keeps the recorded tip and follows `recovery.resolve`
(`coordinator`); `accept` makes an outside commit the lane tip, an
out-of-band history acceptance, and follows `history.accept_out_of_band`
(`uid-0`), decided by the same function the authority service uses for that
row (`service.uid0_satisfied`): in cooperative mode only the local state
owner (the account context, never a session principal, whatever its roles),
and in enforced mode never on the in-process path, because uid 0 is proven
only by the authenticated connector, which the lane client port does not
provide. The accepting operator is also recorded as the `@external` author,
which needs the `worker` role. Every attempt is written to the audit log as a
`lane-park-resolution` event: `denied` for a missing role, `refused` with the
refusal code for any later refusal, `intent` before a discard moves an
authority lane ref, and `resolved`. The park must still describe the current
state (`park-outdated` otherwise) and nothing else is written on a refusal.

- `discard` keeps the recorded lane tip. A diverged authority lane ref is moved
  back to it in one compare-and-swap transaction that also keeps the outside
  commit at `refs/discarded/lanes/<lane>/<park ID>`. If that write landed but
  the resolution was not recorded (a crash in between), a repeated discard
  sees the ref at the recorded tip with the outside commit kept, and resolves
  and audits the park; it is recorded `recovered` only when a discard of
  that park audited its `intent` first. A lane ref that was deleted and then
  put back at the recorded tip by something else, with no discard intent, is
  resolved with `restored: "outside"`, never as recovered. Starlings never
  force-pushes an upstream lane branch: an `external-movement` park resolves
  only once the branch again holds the tip the authority last published there
  (the operator restores it; `upstream-still-moved` until then), or once it is
  absent, in which case the recorded tip is pushed again (a non-forced create)
  and recorded.
- `accept` makes the outside commit the lane tip with cause `accept-external`
  (for an upstream branch, after checking the branch still holds it and
  fetching it, and recording it as the published value). The accepting
  operator is recorded as an author of that exact head under the task name
  `@external`, so the lane cannot be ready until someone else records a
  passing review of it there.

### Public CLI and client port

Every operation above is reachable through `starlings lanes ...` and
`starlings session mint`, which call the in-process lane client port
(`service_lanes.LaneClient`) the way other commands reach the authority
service. Authority API 1.1 defines and freezes that port as its own section
of the contract (see "API 1.1: the managed-lane port" in
[authority-api.md](authority-api.md)); its methods are not authority service
methods. Roles, sessions and outputs are described in
[cli-lanes.md](cli-lanes.md).

### Operation tables

Store schema 21, migration `add-managed-lane-batches-handoffs-parks-and-stages`
(tests in `tests/test_store_migrations.py`), adds the records the operations
write beside the schema-19 lane tables:

| Table | Holds | Mutability |
| --- | --- | --- |
| `managed_lane_batches` | A rolling batch: authority, integration target ref, the pinned shared head, policy digest | Ended once; one open batch per authority |
| `managed_lane_batch_lanes` | Which lanes joined a batch, with the tip each joined at and whether it carried unintegrated work | Immutable |
| `lane_tip_intents` | The one in-flight lane tip write per lane (old tip, new tip, cause), recorded before the ref update | Working record, removed when the tip is recorded or the write is dropped |
| `lane_handoffs` | A task head handed off from an exact assignment and its start tip | Immutable |
| `lane_parks` | Why a lane is parked (`lane-diverged`, `external-movement`, `refresh-conflict`, `refresh-review`) and the explanation | Resolved once; one open park per lane |
| `lane_stages` | A staged lane candidate: exact lane tip and target head, the first-ready record it was chosen from, and the stage it refreshed | Ended once; one open stage per lane |
| `lane_publications` | Each lane branch tip the authority published upstream, with the remote value it replaced | Append-only |

## Cross-lane prerequisites

**Implemented:** `starlings.lane_deps` (tests in
`tests/test_lane_dependencies.py`). **Design:** the commands and API methods
that declare dependencies and report them.

A dependency says that one lane's task needs another lane's task first. It is
stored in `lane_dependencies` and written only by `lane_deps.add_dependency`
and `lane_deps.withdraw_dependency`, which need the `coordinator` role
(dependencies are declared with assignments, the `assignment.create` row of
the protected-operation table). Every declaration, withdrawal and refusal is
audited as a `lane-dependency` event.

- **Lane-level acyclic graph.** Lanes are the staging unit, so the graph is
  checked at lane level. A dependency that would let a lane reach itself
  through prerequisites is refused with reason `dependency-cycle` and the
  cycle named (for example `schema -> ui -> api -> schema`). Mutually
  dependent work is staged as one atomic stage group, not expressed as a
  cycle.
- **One authority.** Both lanes must exist under the same authority; a lane
  never depends on itself.
- **Withdrawal.** A withdrawn dependency keeps its row and withdrawal time and
  is not re-declared; a later need is declared on a new task.

### The staging seam

Staging asks one pure question before it stages a lane, at revalidation and
after a refresh:

```python
lane_deps.prerequisites_satisfied(edges, tasks, lane_id, *, staging_with=frozenset()) -> Decision
```

- `edges` is `lane_deps.active_edges(store, authority)`, a tuple of
  `Edge(lane_id, task, prerequisite_lane_id, prerequisite_task)`.
- `tasks` is a tuple of `TaskState(lane_id, task, state)` observed by the
  caller, with `state` one of `integrated` (in the integration target),
  `staged`, `ready`, `pending`, `parked` or `superseded` (replaced, with no
  current candidate of its own).
- `staging_with` names the other lanes of the atomic group being staged.

A prerequisite is satisfied when its task is `integrated` or `staged`, or its
lane is staged in the same group and its task is `ready`. Edges of a
dependent task that is itself integrated or superseded no longer apply. The
`Decision` is `ok` or carries reasons with stable codes and the lane, task and
prerequisite named: `dependency-cycle` (the lane is on a cycle; the lanes are
listed), `prerequisite-missing` (no known candidate), `prerequisite-parked`,
`prerequisite-superseded`, `prerequisite-blocked` (the prerequisite's lane is
on a cycle) and `prerequisite-pending` (not yet staged or integrated). Each
lane is decided independently (`lane_deps.evaluate`), so a cycle, a park or a
missing prerequisite holds only the lanes that depend on it. A refresh does
not change the graph: the decision is recomputed from the task states the
refresh produced.

## Atomic stage groups

**Implemented:** group definition and combined candidates in
`starlings.stage_groups` with store schema 22, migration
`add-lane-group-candidates-reviews-and-publications` (tests in
`tests/test_stage_groups.py`). **Design:** the commands and API methods.

- **Chosen by the staging authority.** Only a caller holding the `staging`
  role (the `candidate.stage` row) names a group, with two to sixteen distinct
  lanes of one authority, in order. A lane is in at most one open group. An
  identical retry returns the group; another use of the name is refused.
  Closing a group keeps its rows, candidates and reviews. Every creation,
  closure, build and refusal is audited as a `lane-stage-group` event.
- **One combined candidate.** `stage_groups.build_candidate` reads the exact
  current tip of every member from the lane tip history and the exact target
  head from the authority, and merges the member tips in member order on top
  of the target. The result is one commit whose first parent is the target
  head and whose other parents are the member tips, so first-parent history
  of the target gains exactly one commit for the whole group. Nothing moves a
  ref. A member tip that is missing from the authority or already in the
  target refuses the build; a conflict refuses it as `parked_conflict` with
  reason `member-conflict`, the lane and the paths.
- **Exact inputs.** The candidate row is immutable and its ID is a digest of
  the group, target ref, target head and ordered member tips: rebuilding from
  identical inputs returns the same candidate, and any moved input builds a
  new one. `stage_groups.candidate_status` reports a candidate as current, or
  stale with `target-moved`, `member-moved` (expected and observed tip),
  `superseded` or `group-closed`.

### Group review binding

**Implemented:** `stage_groups.record_group_review` and
`stage_groups.group_review_decision` (tests in `tests/test_group_review.py`).

A group is reviewed as its combined result, never member by member.

- **What a review binds.** A group review row binds the exact candidate (so
  the exact target head, member tips and combined commit), the reviewer
  principal, session and harness label, the verdict and the full set of
  author principals of the work the group adds. Those authors are every
  author attribution on a member lane whose head is contained in the member
  tip and not in the target, or whose head is not in the authority at all
  (it cannot be shown to lie outside the candidate). Every commit a member
  adds must lie at or below one of that member's attributed heads; a member
  with a commit above its last attributed head, or with no recorded author,
  cannot be reviewed (`unattributed-member`), because the unrecorded author
  of that commit could otherwise review the group. The one exception is a
  merge the managed-lane operations made themselves
  (`stage_groups.system_merges`): a commit recorded as a lane tip with cause
  `assemble` or `refresh`, with exactly two parents that are each attributed
  work (or such a merge), and whose tree is exactly the clean merge of those
  parents. It adds no authored content, so it needs no author; a recorded
  merge whose tree differs from the clean merge stays unattributed. The
  decision does not depend on the order Git lists the commits in: a merge
  whose parent is another such merge is accepted once that parent is.
- **Who may review.** A live principal with the `reviewer` role that is
  independent of every author: not an author principal, not an author's
  session and not a session minted by an author principal (reason
  `self-review`). The last rule is conservative: in cooperative mode every
  session is minted by the coordinator, so work the coordinator authors
  itself cannot be reviewed by a session it minted. Recording against a
  stale candidate is refused as `stale_candidate`. Every recorded and
  refused group review is audited as a `lane-group-review` event.
- **When it is valid.** `group_review_decision` is `ok` only while the
  candidate is current, no reviewer of it gave `fail` or `request_changes`,
  and a `pass` review is bound to exactly the current author set by a
  reviewer still independent of it. A moved target or member tip reports
  `candidate-stale` with the moved inputs: the group is rebuilt (a new
  candidate) and the rebuilt result is reviewed again. An author recorded
  after the review reports `authors-changed`.

### All-or-nothing group stage and publication

**Implemented:** `starlings.group_publish` with the generic
`upstream.remote_refs` read-back and `upstream.push_atomic` (tests in
`tests/test_group_publish.py`). **Design:** the staging flow and commands
that call it.

- **Stage (the staging seam).** `group_publish.stage_group(ctx, context,
  candidate_id, *, extra_updates=(), owner=None, seconds=600,
  allow_unprotected=False, release_permit=None, hook=None)`
  (`ctx` is the command context, `context` the caller's authority context)
  needs the `staging` role, a trusted managed-lane policy whose integration
  (staging) branch is the candidate's target (a managed trunk is refused:
  only release promotion writes it), a current candidate and an `ok`
  `group_review_decision` under that policy. Under the target lease it
  revalidates every member's recorded prerequisites from the authority's own
  dependency graph, never from the caller: it asks the dependency seam
  (`managed_lanes.prerequisites_satisfied`) for every member with the other
  members as `staging_with` and each member's tip in the candidate, so a
  member task whose included head that tip contains counts as `ready`. A
  member with a prerequisite outside the group that is not staged or
  integrated, or that is parked or missing, is refused as
  `missing_dependency` (`prerequisites-unsatisfied`, with the reasons per
  member) before any journal row. It passes the same guards as
  `stage`: it holds the target lease `target:<authority>:<ref>` (shared with
  `stage`, `promote`, trust and protect), whose admission refuses a write
  inside an open release window or ahead of a queued stage request
  (`batches.stage_write_admission`); it refuses a parked target, a target
  with an ambiguous promotion and an enrolled target whose current head its
  provenance does not explain; and it writes through the authority's
  protect hook, which admits exactly the journalled updates (each ref, old
  and new value) while the stage intent is open. Like every journalled
  intent, this admits any process that makes exactly that write while the
  intent is open; the result is the same as the authorized write, and
  `reconcile` records it. A member lane with an open managed-lane park is
  refused (`member-parked`). It moves the target from the candidate's exact
  target head to the combined commit, and verifies any `extra_updates`
  `(ref, new, expected old)`, in one `git update-ref --stdin` transaction:
  the target moves only if every verified ref still holds its value. The
  intent journals
  the group review IDs and the trusted policy digest that authorized the
  write. Whichever path records the stage `applied` (the stage itself,
  `reconcile` after process death, or an operator `resolve`) records, in the
  same transaction, staged-candidate provenance for the combined commit
  from that journal (a `Candidate` with the target head as first parent and
  an `Assembly` naming each member lane at its tip and the group review), so
  a later provenance check explains the new head after a recovery as after
  an uninterrupted stage.
- **What a group may write.** Only the integration target. An extra update
  may name only the authority lane ref of one of its own member lanes
  (`managed_lanes.lane_ref`, `refs/starlings/@lanes/<lane name>`, the
  namespace the managed-lane operations own), the one exception to the
  refusal of the private `refs/starlings/` namespace. It must name its
  member's tip in the candidate (`lane-ref-not-member-tip`) as both new and
  expected old value: lane tips move only through the managed-lane tip
  writes (`managed_lanes.write_tips`), so a group verifies a lane ref and
  never moves it (`lane-ref-moves`). A lane ref that left its recorded tip
  fails the verification and the stage writes nothing; the managed-lane
  verification parks that lane. The release branch, every other configured
  target and the rest of `refs/starlings/` are refused (`gated-ref`); only
  `promote` writes the release branch. Any other ref is refused
  (`ref-not-allowed`). The protect hook guards only the configured targets,
  so it never sees a lane ref as protected. A retry of an applied stage with
  the same updates returns it; with different updates it is an
  `idempotency_conflict`.
- **Only an ungated target.** Only `promote` advances a gated target, and a
  group has no plan, receipt or promotion of its own. When the trusted
  policy's staging gate is protected (a `scope` other than `none`, or
  `approvals` above 0, the rule batch-lane `stage` applies), both the stage
  and the publication refuse with `policy_denied` (`gated-target`, status
  `blocked`, exit 5), audited once, before any journal row, ref write or
  push; this also covers publishing a stage applied while the gate was off.
  A gate that cannot be read counts as protected. The stage re-checks under
  the target lease that the policy it checked is still the trusted one
  (policy trust takes the same lease) and otherwise refuses as
  `stale_candidate` (`policy-changed`). `reconcile` and `resolve` still
  record the outcome of an earlier write, since they write no ref.
  Whichever path records a stage `applied` also ends, as `landed`, every
  open single-lane stage of the authority whose tip the combined commit
  contains, in the same transaction (`landedStages` in the outcome).
- **Publish.** `group_publish.publish_group(ctx, context, candidate_id, *,
  owner=None, seconds=600, release_permit=None, hook=None)` needs the
  `coordinator` role (the `authority.publish` row), a trusted managed-lane
  policy with `[authority] mode = "mirror"` (a batch-lane or local-bare
  policy is refused as `unsupported` before any push) and an `applied` local
  stage whose values the authority still holds. The upstream is the trusted
  policy's; the caller cannot name one. It holds every target lease (as
  `authority publish` does, with release-window admission) across the
  read-back, the intent, the push and the final read-back, re-checks them
  and every lane lease before the intent and before the push, and refuses a parked target or a changed trusted policy.
  Each verified lane ref is published as its member's lane branch
  `refs/heads/lanes/<lane name>` (`managed_lanes.lane_branch`; the authority
  lane ref itself is never pushed), under that lane's managed-lane lease:
  after finishing or dropping any interrupted lane tip write, the lane must
  be unparked, its staged tip must be a tip the managed-lane operations
  recorded for it, and its current recorded tip (which its authority lane
  ref must hold) must equal or contain the staged tip (`lane-moved`
  otherwise). A lane that advanced legitimately after the group stage
  therefore still publishes exactly its staged tip, a fast-forward its next
  publication continues from. When `publish_lanes` already published a later
  recorded tip of the lane that contains the staged tip (the upstream lane
  branch holds exactly the tip the authority last published there), the lane
  ref is verified rather than pushed: the journal records it with `new`
  equal to `old` (that later tip) and `staged` naming the staged tip, the
  target is published alone, and no lane publication is recorded again. Git
  never sends an up-to-date ref in a push, so a verified lane branch cannot be
  fenced inside the upstream's atomic transaction (not even by a lease whose
  old and new values are equal); instead its read-back right after the push
  must still show the verified value, and a branch that moved meanwhile makes
  the publication `ambiguous` (the outcome names it under `verifiedMoved`).
  A later `reconcile` decides by the refs the push moves. Its branch must not collide with a configured
  target (`lane-publication-unsupported`). The journal names each item
  twice, the authority ref (`ref`) and the upstream ref (`remote`). The
  upstream target must still hold the stage's expected old value; a lane
  branch must hold the tip the authority last published there (or already
  the staged tip). Every upstream ref must fast-forward from that value to
  the staged value; it is then sent one atomic push with an exact-value lease
  on every upstream ref name, so the upstream takes every ref or none. An
  upstream that already holds every staged value is recorded `applied`
  without a push; one that moved is refused before any push. Whichever path
  records the publication `applied` (the push, `reconcile` or `resolve`)
  records, in the same transaction and under the lane leases, each lane
  branch as a managed-lane publication (`lane_publications`), so the
  verification `authority sync` runs finds the branch at the value the
  authority last published and parks nothing.
- **Journal.** Both steps commit an `intent` row to
  `lane_group_publications` before the write and record the outcome after
  it from a read-back of every ref, with the exact per-ref values and, for a
  push, Git's per-ref porcelain report and exit status (both keyed by the
  upstream ref names). The outcome is decided by the refs the write moves (a
  verified ref is evidence of neither): every such ref at its new
  value is `applied`; every one at its expected old value is `not-applied`
  (except after a push that reported success, which is `ambiguous`); a
  push Git rejected for every ref is `not-applied` even when another writer
  moved one of the refs meanwhile; anything else, or an upstream that cannot
  be read, is `ambiguous`. An open `intent` or `ambiguous` row blocks another
  attempt for the same candidate and kind; a racing second attempt is
  refused as pending, re-checked inside the intent transaction.
  `group_publish.reconcile(ctx, context, publication_id)` (the `coordinator`
  role, as `recovery.reconcile`) decides an open or ambiguous row from a
  fresh read-back (locally, or from the trusted upstream) after process
  death or a lost acknowledgement, and leaves it ambiguous while the
  read-back is not decisive. `group_publish.resolve(ctx, context,
  publication_id, *, outcome, review)` is the audited operator resolution of
  an ambiguous row: `not-applied` on the operator's review, or `applied`
  only when the read-back shows exactly every new value (a later value that
  merely contains it is not evidence that this write applied, and is
  refused as `not-applied-exactly`); the decision, review and read-back are
  recorded with the row. Hook points:
  `group-before-write`, `group-after-write`, `group-before-push` and
  `group-after-push`.

## Review binding

**Implemented:** `starlings.review_binding` over the schema-20 attribution
records (tests in `tests/test_review_binding.py`). **Design:** the review
commands and API methods.

An ordinary review is bound to exactly what it reviewed:

- **Exact head.** A review names one lane, one task (or one conflict
  resolution) and one exact head commit, and authorizes nothing else.
- **Reviewer principal.** The review row records the reviewer's principal,
  session and harness label.
- **Every author principal.** A review needs the recorded authors of its
  exact head, and once reviewed the head takes no further author
  (`author-after-review`), so the author set a review covers is fixed.
  `review_binding.record_review` returns that set with the review and
  refuses a reviewer who is an author, an author's session or a session
  minted by an author of the head (reason `self-review`, audited as a
  `lane-attribution` refusal).

`review_binding.record_review(ctx, context, actor, *, lane_id, task, head,
verdict, gate="task")` records a review, and
`review_binding.review_decision(ctx, lane_id, task, head, *, gate="task")` is the check
staging makes for one task candidate. It returns disposition `valid` or
`parked`, with reasons `authors-missing`, `review-missing`, `review-stale`
(reviews exist only for earlier heads of the same task, listed in
`reviewedHeads`: the candidate changed), `review-rejected` (a `fail` or
`request_changes` verdict on the exact head), `authors-changed` and
`reviewer-not-independent`.

- **Changed candidates park.** A new head for a task, for example after
  further work or a refresh that changed reviewed content, has no review of
  its own and is parked as `review-stale` until a valid review of that exact
  head exists.
- **Conflict resolutions park.** A conflict resolution is reviewed as its
  own subject: its `task` is the resolution's identity (for example
  `resolution/<id>`) and its head the exact resolution commit, authored by
  whoever resolved it. It is parked until an independent reviewer reviews
  that exact commit; a different resolution commit needs its own review.

## Reviewer independence policy

**Implemented:** `policy.lane_review_policy` and the levels in
`review_binding.independence_refusal`, applied by `review_binding`,
`stage_groups` and `group_publish` (tests in
`tests/test_reviewer_independence.py`). The decision is ST-D16.

The author's own session is never eligible under any option. Independently
of the option, a reviewer is refused (`self-review`) when it is an author
principal, an author's session or a session minted by an author principal,
whatever harness label or Git identity either side uses: identity is the
recorded principal and session, never a commit's author name or email, and
a session's harness label is fixed when it is minted (re-minting a session
ID with another label is refused).

The options are policy, per lane review gate, in `[lanes]` schema 2:

```toml
[lanes]
schema = 2
mode = "managed"
task_reviewer = "session"        # option (a), the default
staging_reviewer = "harness"     # option (b) for group and resolution reviews
human_reviewers = ["principal-id"]
```

| Option | Level | A reviewer qualifies when | Refusal reason |
| --- | --- | --- | --- |
| (a) | `session` | it is a separate session or principal from every author | `self-review` |
| (b) | `harness` | additionally its harness label and every author's are known and its own differs from each, or it is a named human reviewer | `same-harness`, `harness-unknown` |
| (c) | `human` | additionally it is an account principal (never a session) named in `human_reviewers` | `human-required` |

- **Default.** Without `[lanes]`, with `[lanes]` schema 1 and with schema 2
  and no key, every gate requires option (a). The decision text makes (a)
  the generic minimum with (b) or (c) required per gate, so (a) is the
  safest default consistent with it; the self-review rules above hold under
  every option.
- **Versioned and explicit.** The keys exist only under `[lanes]` schema 2;
  raising a gate is a policy change that takes effect only through policy
  trust. Review decisions are evaluated under the current trusted policy, so
  a review recorded under a weaker policy stops counting
  (`reviewer-not-independent`) once a gate is raised.
- **Gates.** Task reviews use `task_reviewer`; group reviews and
  conflict-resolution reviews use `staging_reviewer`.
- **Only from the trusted policy.** The record and decision functions take
  the command context and read the levels themselves from the policy the
  lane's or group's authority trusts now
  (`review_binding.trusted_review_policy`); no caller passes levels in, so
  none can substitute weaker ones, and an authority that trusts no policy
  records and decides no lane review (`policy_denied`).
- **Direction.** A session minted by an author counts as that author. The
  reverse does not hold: an author session minted by the reviewer does not
  make the reviewer an author, so the account or coordinator that launches
  sessions may review work those sessions did, at every level including
  `human`. This is intended: the launcher (often the human) is the
  reviewer of last resort, and it is not one of the sessions that wrote the
  work.
- **`human` is cooperative-only.** In cooperative mode every process on the
  uid that presents no session token is the account principal, so an agent
  process can act as a listed human reviewer. Option (c) is therefore
  recorded, not enforced, until an enforced mode binds principals to peer
  uids.
- **Limit.** These are cooperative identities: on one uid a harness label
  and a human principal are what the coordinator and the trusted policy
  recorded, and they rest on honest principal minting by the launcher. The
  earlier `principals.record_review` applies only the author and session
  rules; lane reviews are recorded through `review_binding.record_review`.
