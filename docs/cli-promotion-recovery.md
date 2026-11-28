# Promotion and recovery CLI ClientPort routing

The public `promote` and `recover` commands use the local cooperative
ClientPort adapter. Their argument parser and schema-1 JSON envelope stay
compatible with the existing CLI. The adapter obtains a fresh service fence
and submits one durable operation with a new per-invocation idempotency key;
it does not retry owner effects or reuse an earlier invocation key.

## Trusted startup and ownership

The server-side startup factory requires an existing private state directory,
validates the SQLite schema and integrity read-only, applies the existing
`starlings-service.json` contract, and rejects enforced mode until an
authenticated local service connector exists. The configured authority must
match the authority stored on the selected plan and batch before a
`batches.Context` opens and must still match when the service is created.
Promotion resolves the plan and its batch together; recovery resolves the
batch. The CLI does not treat caller paths, owner labels, resource IDs, or
principal names as proof of authority. The ClientPort handler performs no
Store, SQL, Git, or owner calls.

The current bootstrap uses the cooperative local process identity
`cooperative-local-owner` and the `policy_role` role only. The protected
operation matrix currently requires `staging` for ordinary promotion and
`coordinator` for recovery. Those commands therefore return the versioned
`policy_denied` service error unless a separately reviewed trusted startup
role configuration is introduced. The CLI does not mint either role or
reinterpret `--allow-unprotected` as a workaround. In cooperative mode an
explicit `--allow-unprotected` remains the existing API's
`not_enforced_cooperative` path; it is still recorded in the service audit.

## Fences and output

Promotion obtains `promotion.fence.get`, then submits `promotion.promote` with
the exact current resource version, ref, object ID, policy digest, and
candidate ID. Recovery obtains `recovery.fence.get`, then submits either
`recovery.reconcile` for `resourceType=promotion-batch` or `recovery.resolve`
for `resourceType=promotion` with the observed target fence. Caller `--owner`
and `--lease-seconds` are passed only as the existing operational labels.

Successful results are read through `artifact.read` and returned as full
schema-1 owner data, including paths and partial cleanup details that the
bounded service projection omits. Each page is bounded and checked against
its immutable typed reference, byte length, digest, cursor and JSON envelope.
No artifact file path is opened by the CLI.

When promotion captures an owner failure artifact, the CLI returns its exact
owner status, code, message, and data in the normal schema-1 error envelope.
Service admission, fence, and API failures use the service error's stable
version-1 code/message and carry a `serviceError.version` marker in `error.data`.
They are not represented as legacy owner failures.

The current recovery owner-failure artifact has a narrower error profile than
the promotion artifact: it preserves the owner status, code, owner data, and
full partial recovery result, but substitutes a service sentinel for the
original owner message. In that case the CLI returns the versioned service
error and includes the full recovery result plus an `ownerError` object with
`messageAvailable: false`. It does not claim to reconstruct a legacy error
message that was not captured by the service.

Recovery cleanup never starts a guest runtime. Live workers and guest cleanup
remain pending according to the recovery service's reported limitation.
