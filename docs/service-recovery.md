# Protected journal recovery through the service (provisional)

The service exposes general promotion journal recovery as a separate typed
variant of `recovery.reconcile`. It uses `resourceType=promotion-batch` and a
batch name bound to the service authority. The existing release-window
reconciliation keeps its `resourceType=release-window` request and handler;
the two contracts are disjoint. `recovery.resolve` uses
`resourceType=promotion` and names one ambiguous promotion in that batch.
Both mutations and `recovery.fence.get` require the coordinator role.

Call `recovery.fence.get` before acceptance. Batch recovery pins the actual
trusted-policy sequence and digest, a digest of the batch's stored recovery
journal, and a digest of its relevant observed refs. Explicit resolution also
pins the selected promotion row, exact target ref, and observed target head.
The service checks these values at acceptance and dispatch. The recovery owner
then checks the accepted private state vector and exact live owner lease before
each relevant effect. It advances the vector only after confirming the exact
row transitions performed by the existing promotion or lane owner. It does not
refresh the whole vector after an action, which would bless unrelated changes.

The coordinator role is server-bound. `owner` is an optional operational lease
label and never selects a principal or authority. `leaseSeconds` defaults to
600 and, when supplied, must be an integer from 1 through 86400. Durable
operation keys replay their original result.
The service delegates to the existing journal, promotion, batch-lane, and run
owners; it does not write target refs itself. Recovery does not rerun plans,
checks, promotions, pushes, or create receipts. Ambiguous outcomes remain
parked until an explicit `recovery.resolve` is accepted and the promotion owner
verifies the stored ancestry, tree, parents, and current target ref. The
caller-selected outcome is not evidence.

A successful or failed owner result is captured before the operation terminal
as a `recovery.result` immutable artifact bound to the actual batch and
authority. The terminal exposes a bounded summary, artifact reference, and
journal references; `artifact.read` rechecks batch ownership on every page.
Failures after partial recovery retain the owner result and confirmed actions
when the artifact can be stored. No raw SQL rows, private paths, or lease
secrets are returned in the bounded projection.

For a known structured owner failure, the full `recovery.result` artifact keeps
the original owner error tuple (`status`, `code`, `message`, and optional
`data`) under `payload.error`. Confirmed partial recovery remains separately
under `payload.data`; it does not replace the owner's error data. Owner error
messages and error data are available only through the authorized immutable
artifact read in the `legacy_cooperative` profile. The terminal error remains
a bounded catalog code, summary, and artifact reference. Unknown exceptions
remain generic interrupted outcomes and never become typed owner failures.

Live workers and held leases remain pending. Service recovery does not perform
guest cleanup until an approved trusted runtime configuration is available;
this is a capability limitation of this service path, not a change to legacy
CLI recovery behavior. Process cleanup boundaries are not claimed as enforced
by this milestone. The cooperative service contract and fictional local test
fixtures do not establish enforced-mode or operator-runtime guarantees.

The API contract and focused ClientPort fixtures cover typed acceptance,
replay, recovery, explicit resolution, and immutable result reads. They do not
by themselves establish legacy CLI routing or complete MS1-30 parity; CLI
composition and broader release gating remain separate work.
