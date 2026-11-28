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

The cooperative bootstrap uses the fixed `cooperative-local-owner` identity.
An explicit schema-1 config keeps the existing `policy_role` assignment.
Schema 2 can carry an operator configured role set; the exact configured
snapshot is audited before a mutation is served. A positively proven raw
schema-6 legacy state can use the narrow migration bridge to the fixed
`policy_role`, `coordinator`, and `staging` set. The bridge does not activate
for pure reads, fresh stores, explicit schema-1 config, malformed state, or
enforced mode. These role bootstrap paths are provisional in this candidate
and remain pending independent review and root acceptance.

Normal promotion requires the configured `staging` role and recovery requires
`coordinator`, each through the existing authority matrix. The CLI does not
mint roles from command arguments or reinterpret `--allow-unprotected` as a
substitute. In cooperative mode an explicit `--allow-unprotected` remains the
existing API's separately audited `not_enforced_cooperative` path.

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

Recovery owner-failure artifacts preserve the owner status, code, message, and
optional data separately from the full partial recovery result. The CLI keeps
`error.data` exactly as captured from the owner, including scalar or list
values or omission. When the artifact also contains confirmed progress whose
complete JSON value differs from the original owner data, schema-1 JSON
includes it as an additive top-level
`recoveryResult` sibling; partial actions are never merged into the original
error data. Unknown owner exceptions remain generic parked service errors.

Recovery cleanup never starts a guest runtime. Live workers and guest cleanup
remain pending according to the recovery service's reported limitation.
