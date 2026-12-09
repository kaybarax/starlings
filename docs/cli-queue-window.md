# Queue and release-window recovery CLI

`enqueue` accepts one worker assignment into the active release window's
staging queue:

```text
starlings enqueue BATCH --lane LANE --assignment TASK
```

The assignment must belong to the selected batch and lane, and its owner must
match the authenticated service principal. The command returns schema-1
`pending` with the accepted operation handle and `release-window-queued` phase.
This records queued work; it does not stage a candidate or drain the queue. Use
`starlings inspect operation HANDLE` to follow the accepted request. If there is
no active release window, enqueue is refused without accepting an operation.

An abandoned release window is reconciled by its exact ID and an evidence
reference:

```text
starlings recover --window WINDOW_ID --evidence-ref REF
```

The service reads the stored window fence, frozen input digest, target version,
and observed target head before reconciling from durable journal and reference
state. The operator does not supply a requested outcome. A proven outcome
returns a closed, reconciled window: `not-applied` when the release landed
and published nothing (its only possible write was its own completed sync to
heads the upstream already had; the usual result after a release killed before it promoted, a
killed dry run or a pending run), or `landed` or `published` when the journal
and observed refs prove that. If the evidence is inconclusive, the command
returns `parked` with an ambiguous window; that window continues to hold the
release queue until it can be safely reconciled. The exact rule and what to do
for a window that stays ambiguous are in
[Clearing a stuck release window](release-runbook.md#clearing-a-stuck-release-window).

The existing batch forms remain available:

```text
starlings recover BATCH
starlings recover BATCH --resolve PROMOTION_ID --as landed|not-applied
```
