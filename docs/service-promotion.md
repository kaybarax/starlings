# Protected promotion through the service

`promotion.promote` is a durable protected mutation. Callers pass a plan ID,
an optional receipt ID, an idempotency key, and an exact fence. The fence pins
the current trusted-policy sequence and digest, plan candidate ID, target ref,
and observed target head. The target head for a new landing must equal the
candidate base. `promotion.fence.get` reads those values from the service's
bound authority; callers cannot select a path, target, principal, mode, or
candidate identity independently.

The service validates the fence before acceptance and again during owner
dispatch. The promotion owner checks it after acquiring the same target lease
used by trust and approval changes, then again immediately before its atomic
ref transaction. The owner still performs the receipt signature and check
revalidation, approval policy, source and provenance checks, protection-hook
check, journal intent, and compare-and-swap. A failed or stale fence cannot
report a landing. A late failure after journal intent records `not-applied`
and returns the actual promotion journal reference.

Approval-only plans omit `receiptId`. A receipt ID on such a plan, or a missing
receipt ID on a CI plan, is invalid. The owner records the approval-only
authorization proof; the service never fabricates a CI receipt. The result
artifact preserves the complete owner result for cooperative legacy
compatibility while the durable terminal carries a bounded projection and
artifact reference. Failed owner results carry the same immutable artifact
reference in error details when one can be stored.

An identical idempotency key and request replays the original durable operation
result. A fresh request can reattach to a prior landing only when the service
finds a landed journal row for the same plan, receipt or approval proof,
authority, target, candidate commit, and current observed head. It acquires the
target lease and rechecks those values before returning `repeated`; it does
not perform another ref transaction. A head at the candidate commit without
that exact journal proof is stale. A later external target movement is stale
too. Caller `owner` is only an optional operational lease label; the trusted
operation ID is the default. `leaseSeconds` is bounded to 1–86400 seconds.
This lets a later CLI invocation preserve legacy repeated-promotion behavior:
it can request a fresh fence and submit a new durable key, which reattaches to
the recorded landing without writing the ref again. Retrying the same accepted
key instead returns that operation's original outcome.

`allowUnprotected` is a single-operation conditional request for uid 0 in the
protected-operation matrix. Cooperative mode records the local-owner outcome
as `not_enforced_cooperative`. The bypass does not change caller identity or
skip receipt, approval, source, lease, journal, or ref compare-and-swap checks.
