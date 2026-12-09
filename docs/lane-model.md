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
  prepare` refuses a managed-lane policy with exit status 2 and code
  `unsupported` and writes nothing, so the opted-in mode is never silently
  replaced by batch lanes.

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
| `lane_dependencies` | Cross-lane task prerequisites (a lane never depends on itself) | Withdrawn by timestamp, never deleted |
| `lane_stage_groups` | Named atomic stage groups, one name per authority | Closed by timestamp, never deleted |
| `lane_stage_group_members` | Ordered lane members of a group | Immutable |
| `lane_ready` | First-ready records: a durable sequence per exact lane tip, target ref and target head | Cleared with a reason, never deleted |

Update and delete guards are SQLite triggers; the Store refuses to open a
database whose triggers or table definitions differ from the expected
schema. The current tip and owner of a lane are the highest-sequence rows; no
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
- **Minting rules.** The caller must hold `coordinator`; the minted roles must
  be mintable session roles that the caller itself holds; expiry must be in
  the future and at most 24 hours after the mint. A session context never
  holds `coordinator`, so a session cannot mint further sessions.
- **Audit.** Every mint attempt that reaches authorization is audited: a
  `principal-session-mint` event with the requested roles and the outcome
  (`minted` with the new principal ID, or `denied` with the reason), written
  in the same transaction as the principal record.
- **Resolution.** A presented token resolves only while it is unexpired and
  only under the same mode and configuration generation it was minted under.
  The resolved session gives a context with the session's principal ID and
  roles and without local-state-owner standing.
- **Authorship and reviewer identity.** Authors (role `worker`) and reviewers
  (role `reviewer`) are recorded against an exact lane, task and head, with
  their principal, session and harness label, each with an audited
  `lane-attribution` event. A review needs the recorded authors of that exact
  head and is refused for any of them, by principal or by session, whatever
  harness label or Git identity is involved; a reviewer of a head cannot
  later be added as its author. A separate session on the same harness is a
  valid reviewer, the generic minimum; policy options that require a
  different harness or a human are defined with review binding.

### Limits

These are cooperative identities. On one uid every process can present any
token it can read, so distinct principals rest on honest minting by the
launcher; they are recorded and checked, not enforced against a misbehaving
coordinator. The `principal.session.mint` method is declared in the API
contract but not advertised in `supportedMethods`; exposing it is an API
minor-version change. Session revocation is not part of this schema.
