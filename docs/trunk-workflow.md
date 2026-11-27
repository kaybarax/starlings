# Trunk-only release semantics (design)

**Status:** provisional contract for the future versioned managed-lane mode. This behavior is not implemented in 0.2.0. Existing schema-1 policy keeps its existing distinct staging and release refs and mirror sync/publish/discard behavior.

## Logical model

A trunk-only authority has one configured integration/release ref. There is no second staging branch and no alias that makes one physical ref pretend to be two independent refs. The ref is the protected trunk target. Lanes remain durable workstreams, but lane tips are not public release targets. A staged candidate is an immutable authority-held Git object/record derived from a recorded trunk head and selected frozen lane inputs; staging does not advance trunk.

The contract uses these terms:

- **Trunk head:** the exact object ID observed on the configured target when a release window opens or is reconciled.
- **Staged candidate:** a candidate record and commit/tree built against an exact trunk head, selected lane tips, policy digest, dependency/atomic-group closure and check plan.
- **Release window:** a durable operation-scoped lock over one observed trunk head. Stage requests accepted while it is open receive durable operation handles and queue in first-ready order.
- **Staged-only provenance:** any trunk advance that Starlings accepts must match a recorded candidate, passing receipt, required approval and completed promotion journal. A change on the provider without this record is out-of-band history and is parked for explicit uid-0 acceptance; it is never silently treated as staged.

## Window and candidate flow

Opening a window reads and records the current trunk object ID and obtains the target fence. Each queued request names its exact lane versions and dependencies. When ready, the service computes dependency closure and includes any required named atomic group as one candidate/review unit. It creates the candidate against the window's recorded trunk head, then records a deterministic check plan bound to that candidate, policy and toolchain/binding fingerprints. Required checks and reviews bind to the same candidate ID, expected trunk object ID and resource version.

The candidate may advance the trunk only after checks, required approvals and final current-head comparison pass. Promotion uses an expected-value ref update against the recorded trunk head, journals intent before the external write, and reads the ref back to resolve lost acknowledgement. At most one candidate can land on a given observed trunk head. After landing, the completed window closes and records its terminal head. Remaining queued stage requests keep their durable handles but are not silently transferred into the completed window. The next release window opens against the new exact head, freezes/validates its own inputs, and resumes eligible queued requests in first-ready order. It never reuses the previous candidate, window fence or review against a changed head.

If the remote trunk moves independently, the active candidate becomes stale and the window parks. Starlings fetches/reconciles under its target fence and reports the exact remote object and journal evidence. Only the explicit uid-0 out-of-band-history operation may accept an unexplained advance; acceptance records actor, old/new object IDs, reason, policy and audit entry. Otherwise the queue remains parked until an operator resolves the discrepancy. `authority discard` remains a separate protected administration operation and is not an implicit rollback for trunk-only release.

## Release and provenance interpretation

In trunk-only mode, `release` means the verified promotion of an accepted staged candidate to the one trunk ref. It does not mean pushing an already advanced staging ref to a separate release ref. `authority sync` reads/reconciles trunk and its journal. `authority.publish` remains available only when the effective policy advertises the legacy mirror capability; trunk-only mode does not advertise it and returns `unsupported` if called. Trunk-only release is the candidate promotion itself and has no second publish step. There is no staging ref whose ancestry can stand in for provenance. Provenance is the sequence of candidate/receipt/approval/promotion audit records tied to successive trunk heads.

A release-window queue is durable across client disconnect and process restart. Each entry has an operation handle and exact expected lane and trunk versions. Cancellation or conflict is recorded as an operation outcome; it does not delete history or silently change queue order. A dependency or atomic group is either represented in the candidate and review as a unit or the request remains parked with `missing_dependency`/`parked_conflict` remediation. A gate configured with `scope: none` may still require a recorded approval; zero selected checks does not bypass the approval or authority table.

## Compatibility and open implementation work

This mode is explicit, versioned and opt-in through the managed-lane policy schema. Upgrading a package does not infer it from branch names or remote layout. Existing schema-1 `authority.mode` is preserved: mirror policies retain separate staging/release refs and their sync/publish/discard recovery behavior; local-bare policies remain local-bare. Managed-lane/trunk-only behavior is an explicit, versioned opt-in.

Before implementation, MS1 must define the concrete policy keys, Git parent/commit construction, provider operation semantics, journal transitions, queue fairness under dependency constraints, and crash recovery. Those details must preserve expected-value ref fencing, immutable candidate identity, exact review binding, required approvals, deterministic check-plan comparison, and staged-only provenance. This contract does not claim that trunk-only release is available in current code.
