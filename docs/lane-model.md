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
