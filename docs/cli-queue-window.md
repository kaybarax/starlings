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
returns a closed, reconciled window. If the evidence is inconclusive, the
command returns `parked` with an ambiguous window; that window continues to
hold the release queue until it can be safely reconciled.

The existing batch forms remain available:

```text
starlings recover BATCH
starlings recover BATCH --resolve PROMOTION_ID --as landed|not-applied
```
