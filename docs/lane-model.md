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
- **Not yet operational.** Until managed-lane operations ship, `batch
  prepare` refuses a managed-lane policy with status `blocked` (exit status
  5, the same as the other unsupported-topology refusals) and code
  `unsupported` and writes nothing, so the opted-in mode is never silently
  replaced by batch lanes. A batch prepared earlier under batch lanes stops
  the same way once its authority trusts a managed-lane policy: `task
  assign`, `task handoff`, `batch assemble`, `lane resolve`, `freeze`,
  `stage` and `plan` refuse it as `unsupported` and write nothing, and
  its existing plans and receipts are stale because they name the earlier
  policy digest, so `promote`, `release` and `publish` cannot advance it.
- **API enum.** The frozen API 1.0 `Policy.authorityMode` enum lists
  `"managed-lane"` beside `"mirror"` and `"local-bare"`. `authorityMode`
  reports `authority.mode`; the `"managed-lane"` value is reserved and unused,
  because lane mode is orthogonal to the authority mode. Lane mode will be
  exposed through an additive field in a later API minor version. No method
  returns a `Policy` resource yet.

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
  takes no further handoff.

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

**Review seam.** `review_satisfied(store, lane_id, task, head)` answers
`(ok, reason)`: at least one recorded reviewer of the exact lane, task and
head, and every recorded verdict `pass` (`principals.record_review` already
refuses the head's authors). Review binding replaces this function without
changing its callers.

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

**Open: landing.** Nothing in these operations lands a staged candidate on the
integration target. A stage is a recorded candidate only; wiring
`lane_stages` into the gated promotion path (plan, run, check, `promote`) is
open and belongs to the managed-lane exit trial or the closure work. Until
then a stage ends as `landed` only when the target comes to contain its tip
by other means.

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
`(ok, reasons)` and is called by `mark_ready` and `revalidate`. This version
has no dependency graph and always answers satisfied; the dependency graph
replaces the function without changing its callers.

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
resolves a `lane-diverged` or `external-movement` park. It needs the
`coordinator` role. Every attempt is written to the audit log as a
`lane-park-resolution` event: `denied` for a missing role, `refused` with the
refusal code for any later refusal, `intent` before a discard moves an
authority lane ref, and `resolved`. The park must still describe the current
state (`park-outdated` otherwise) and nothing else is written on a refusal.

- `discard` keeps the recorded lane tip. A diverged authority lane ref is moved
  back to it in one compare-and-swap transaction that also keeps the outside
  commit at `refs/discarded/lanes/<lane>/<park ID>`. If that write landed but
  the resolution was not recorded (a crash in between), a repeated discard
  sees the ref at the recorded tip with the outside commit kept, and resolves
  and audits the park. Starlings never
  force-pushes an upstream lane branch: an `external-movement` park resolves
  only once the branch again holds the tip the authority last published there
  (the operator restores it; `upstream-still-moved` until then), or once it is
  absent, in which case the recorded tip is pushed again (a non-forced create)
  and recorded.
- `accept` makes the outside commit the lane tip with cause `accept-external`
  (for an upstream branch, after checking the branch still holds it and
  fetching it, and recording it as the published value). The accepting
  coordinator is recorded as an author of that exact head under the task name
  `@external`, so the lane cannot be ready until someone else records a
  passing review of it there.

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
