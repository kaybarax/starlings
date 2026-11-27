# Authority API contract v1 (design)

**Status:** provisional MS0 design; no service API or socket transport is implemented by this document. This contract follows the recorded JSON-RPC 2.0, length-prefixed Unix-socket, JSON Schema 2020-12 and standard-library-only decisions. Its version is `1.0`; the schema files in `src/starlings/schemas/` are the machine-readable draft and ship as package resources.

## Scope and callers

There is one authority API and one client port. The cooperative client calls the in-process service. The enforced client sends the same calls over the socket. CLI and the optional official MCP adapter use the client port; neither contains domain rules or authorization decisions. The socket adapter performs peer-credential mapping, frame validation and dispatch only. The API server validates every request and response at the boundary. This is a future architecture, not current behavior.

The current CLI reaches domain owners directly. Source inventory maps those owners to the future service boundary: `policy.trust` to `verifier.trust`; candidate and lane operations to `batches`; check planning and assessment to `verifier`; execution/cancellation to `runner`; approval, promotion and restoration to `promotion`; ref effects to `gitops` and `upstream`; protected-hook maintenance to `enforcement`; signatures to `signer`; and the composed legacy release sequence to `release`. These existing modules remain owners of their invariants. The service is a single dispatcher over them, not a second rules engine. It must call the same operation path whether a client invokes one method or a release workflow composes several methods. Current 0.2 behavior is unchanged by this design.

## Wire and version negotiation

A connection begins with the typed `handshake` JSON-RPC method before any API method is available. Its schema requires the API major, supported minor range (`minimum` and `maximum`), and required capability identifiers. The response reports the server major, supported range, selected highest common minor, available capabilities and schema identifiers. A major mismatch or empty range intersection returns a pre-negotiation JSON-RPC error with `incompatible_version` data and no API result schema; no operation method is accepted until negotiation succeeds. A different major or empty minor intersection rejects the connection before mutation. Capabilities are explicit identifiers; unknown required capabilities fail closed. Optional fields are ignorable only when the negotiated schema declares them optional.

Each subsequent frame is one JSON-RPC 2.0 message encoded as UTF-8 JSON, preceded by a four-byte unsigned big-endian byte length. Length excludes the prefix. Zero, over-limit, truncated, invalid UTF-8, invalid JSON, duplicate JSON object keys, and trailing bytes outside a frame are protocol errors and close the connection. The draft maximum is 16 MiB; implementations may choose a lower configured limit, never a higher one without a versioned contract review. One request per frame; responses use the JSON-RPC request id. Notifications are not used for mutations. Progress is read from the durable operation resource. The socket is local and peer credentials are checked on every accepted connection.

Every post-handshake API request declares `apiVersion: "1.0"` and `schemaId: "urn:starlings:authority-api:1"`. Every successful API result has the same version/schema fields around its typed resource data. Every post-handshake error carries the structured API error in JSON-RPC `error.data`; handshake negotiation failures use the pre-version JSON-RPC error shape. The shipped JSON Schema 2020-12 file defines request and result envelopes. Unknown required fields and unsupported method versions are rejected. The JSON Schema documents are normative for complete shape validation; example tests in this repository check contract coverage and representative invariants, not full JSON Schema conformance.

## Resources

The contract defines closed, typed shapes for effective policy, capabilities, principals, assignments, lanes, dependencies, candidates, reviews, operations, releases, receipts and audit records. IDs are opaque stable strings. Content-bound candidate, plan and receipt identities remain content-addressed and are not rewritten by API calls. An operation ID identifies lifecycle state, not content. Resource versions are monotonic for mutable records and are returned on reads; callers use `expectedVersion` for compare-and-set mutations.

An effective policy resource reports the resolved policy digest, policy schema, authority mode, targets, gate/capability summary and trust state. It does not claim that an opaque check binding has a structured contract. The capabilities resource reports supported API/schema ranges, mode, feature identifiers and explicit unsupported states. A principal contains a minted principal ID, role set, session id, issuer, creation/expiry, and audit reference. It is not an arbitrary caller-supplied role label.

Assignments bind task, durable lane/workstream, assigned principal, declared prerequisites, expected candidate/ref context and version. Dependencies identify source and target tasks plus an optional named atomic group. A lane reports identity, owner principal, status, head, frozen state, dependency summary and version. A candidate binds its immutable commit and tree, base commit, target ref and observed target head, lane inputs, policy digest and assembly identity. A review binds reviewer principal/session, exact candidate ID, exact target/ref expectation, verdict, policy gate and evidence reference. A release reports window ID, observed target head, ordered queued operation handles, state and reconciliation evidence. An audit record is append-only and identifies actor, operation, one or more mode-specific authority evaluations, exact resource/fence context, outcome and timestamp. For an enforced `uid-0` evaluation it records the actual kernel peer UID; for the cooperative record-only result it requires `not_enforced_cooperative` and omits the numeric UID field.

A receipt continues to bind the verified candidate, plan, target, base, commit/tree, policy, evidence/artifact digests, signer and toolchain. The current receipt schema remains unchanged until a separately reviewed versioned migration. These definitions describe API resources, not an assertion that all are present in 0.2 state today.

## Mutations and operation lifecycle

The v1 method identifiers are the `operation` values in `src/starlings/schemas/authority-api-v1.json`; the protected-operation matrix in `src/starlings/schemas/protected-operations-v1.json` is required to contain exactly the same mutation set. Methods cover setup, assignment/reassignment, task handoff, review, lane assembly/resolve/freeze, candidate stage/refresh, release window/queue/advance/close and a composed `release.execute`, check run/cancel, promotion, recovery, and administration. `release.execute` composes these same service calls and does not own duplicate domain rules. Every policy gate can specify `scope: none`; the API still records any approval required by the gate. A zero-check scope does not silently waive approval or operation authorization. Read-only inspection methods have no idempotency key and are listed separately in the schema.

Every mutation supplies a client-generated idempotency key, canonical arguments, authenticated principal context, and an `expected` fence containing the target resource version and, where refs are involved, exact ref name and observed object ID. Candidate-sensitive operations also name the candidate ID. The schema requires `expected.resourceVersion` on every mutation. Ref-affecting methods require `expectedRef` and a complete 40- or 64-character Git object ID in `expectedObjectId`; methods acting on an existing candidate also require `candidateId`. Candidate creation takes its exact base ref/head and frozen lane inputs without requiring a candidate ID that does not exist yet. The service rejects a missing or stale expected value before applying a protected write. It never resolves a stale reference by silently substituting a newer head.

The service durably records an operation handle before it reports acceptance. The handle includes operation ID, method, principal ID, idempotency key, canonical request digest, state, timestamps, current phase, result/resource links, and structured terminal error if any. A reconnecting client reads the handle and its bounded progress events; it does not repeat work by issuing a new key.

Exact retry rule: within the retained idempotency window, the same authenticated principal, method, key and canonical request digest returns the same operation handle and does not create another effect. Reuse of a key by a different principal, method or request digest returns `idempotency_conflict` and leaves the original operation untouched. The server stores the digest over normalized JSON with duplicate keys rejected; it does not include transport framing or JSON key order. A lost acknowledgement is resolved by retrying the identical request or reading the returned handle. External Git effects remain protected by expected-value ref updates and read-back reconciliation; the API must not claim cross-system atomicity.

Operation states are `accepted`, `queued`, `running`, `parked`, `succeeded`, `failed`, `cancel_requested`, `cancelled`, `ambiguous`, and `reconciled`. State transitions are recorded and monotonic except that `ambiguous` may resolve to `succeeded`, `failed`, or `reconciled` after evidence-backed reconciliation. Cancellation is cooperative: `cancel_requested` is not a promise that a child has stopped. A terminal operation retains its handle and audit evidence under policy retention.

## Stable errors and remediation

Every error result has a stable `code`, safe human-readable `message`, `retryable`, `remediation` with an action identifier and optional resource link, and optional structured details. Clients branch on `code`, never message text. Secrets, signer paths, raw credentials and unbounded process output are excluded.

| Code | Meaning | Retryable | Remediation action |
|---|---|---:|---|
| `policy_denied` | Effective policy does not authorize the request | no | `review_policy_or_request_approval` |
| `stale_candidate` | Candidate or expected ref no longer matches | no | `refresh_candidate_and_replan` |
| `stale_review` | Review does not bind the exact candidate/ref/version | no | `request_review_for_current_candidate` |
| `failed_check` | Required check completed unsuccessfully | no | `inspect_bounded_evidence_then_revise_candidate` |
| `parked_conflict` | Operation is parked on a concurrent or reconciliation conflict | no | `inspect_operation_and_reconcile` |
| `missing_dependency` | A required task or lane prerequisite is absent | no | `satisfy_or_redeclare_dependency` |
| `expired_authority` | Session principal or delegation expired/revoked/consumed | no | `read_operation_handle_or_retry_the_identical_accepted_request`; for a new action, mint authority and use a fresh key only after authoritative proof the prior request did not start or is terminal |
| `ambiguous_publication` | Remote acknowledgement/ref read-back does not establish outcome | no | `read_operation_and_reconcile_publication` |
| `idempotency_conflict` | Key was reused with different principal, method or request | no | `use_original_request_or_new_key` |
| `incompatible_version` | No compatible API minor/schema/capability | no | `upgrade_client_or_negotiate_supported_range` |
| `invalid_request` | Request shape or invariant is invalid | no | `correct_request` |

A retryable transport interruption does not change the operation result; clients recover by reading the handle or retrying the byte-semantically equivalent request with the same identity/method/key/digest tuple. A consumed or expired token does not make an accepted operation new: lookup or exact retry returns the existing handle. For an action that was never accepted, mint new authority and use a fresh key only after checking the operation store; never submit another publication to resolve uncertainty. `ambiguous_publication` is a durable state, not a reason to issue a fresh publish.

## Authorization model and honest limit

The socket maps OS peer UID to configured roles on each connection; an unmapped UID gets no role. The map is data/configuration, so later per-agent UIDs can be added without changing API code. A client-supplied principal ID is not proof of identity. A session principal is minted by a coordinator-authorized operation and every mint is audited. Within one shared UID, distinct session/principal labels depend on honest minting and launcher behavior; the OS cannot prove two agents are independent. A delegated token is a bearer capability on that UID, not a separate OS identity. The same table is evaluated in both modes, with explicit mode rules: in enforced mode, every `uid-0` row requires the kernel-authenticated peer UID to equal 0; a role, principal label, or delegation cannot satisfy it. In cooperative mode there is no socket peer credential, so a `uid-0` requirement is recorded as `not_enforced_cooperative` against the actual local state-owner context; no numeric UID is invented and the record does not claim that uid 0 authorized the action. In cooperative mode, an implemented and capability-advertised method may run for the actual local state owner under the existing cooperative trust model; its `uid-0` table check remains record-only and is never reported as root authorization. This covers legacy owner operations and MS1 cooperative operations such as baseline management once implemented. A method absent from negotiated capabilities returns `unsupported`. No request label or principal string creates root-like authority. Interface parity applies within a mode; the mode-specific `uid-0` result is an intentional, visible difference.

A delegation is single-use, expiring, audited and bound to one principal, operation, candidate, expected ref, expected object ID and fence/version. Consumption is atomic with the authorized operation record. Revoke is available to the grantor role or uid 0. Expired, revoked, already consumed or mismatched tokens fail closed.

The complete protected-operation authority and rationale are in `src/starlings/schemas/protected-operations-v1.json`. It includes all API mutations and the additional protected controls required by ST-D27. Policy may raise a gate's required authority to uid 0; policy may not lower the table's minimum. The table also maps the invocation-level `allowUnprotected` bypass on candidate staging, promotion, and the composed release operation to uid 0. This is a one-operation, audited request flag, not a persistent protection setting; the request uses the same table evaluator and cannot self-authorize. `test-weakening` and `contract-break` require an audited approver-role principal distinct from every author principal, with policy permitted to raise the gate to uid 0. On a single UID, distinctness depends on honest principal minting. The table is a design, not present enforcement.

## Provisional fields tied to pending probes

MS0-14, MS0-15 and MS0-16 remain unproved and no host UID, path, resource limit or successful outcome is assumed here. Until those probes and their review complete, these design details remain provisional:

- The check-runner peer UID identity and authority-to-check-runner socket/bundle exchange details (MS0-14).
- The check execution resource/capability report for an isolated Colima profile and its cleanup/liveness representation (MS0-15).
- Whether the Git capability is supplied by the system executable or a pinned toolchain and which authenticated role executes the relevant Git effects (MS0-16).

The JSON API names and version negotiation do not depend on those host-specific outcomes. If a probe changes a method boundary or authority claim, update this design and its schema through review before implementation.

## Example exchange

Handshake (before calling methods):

```json
{"jsonrpc":"2.0","id":1,"method":"handshake","params":{"apiMajor":1,"minorRange":{"minimum":0,"maximum":2},"requiredCapabilities":["authority.operations.v1"]}}
```

A successful handshake result reports the selected minor and server capabilities, for example: `{"jsonrpc":"2.0","id":1,"result":{"apiMajor":1,"supportedMinorRange":{"minimum":0,"maximum":0},"selectedMinor":0,"capabilityIds":["authority.operations.v1"],"schemaIds":["urn:starlings:authority-api:1"]}}`. A later task handoff call carries the negotiated version/schema identity, stable idempotency key, and the exact candidate/ref/version fence:

```json
{"jsonrpc":"2.0","id":2,"apiVersion":"1.0","schemaId":"urn:starlings:authority-api:1","method":"task.handoff","params":{"idempotencyKey":"01JEXAMPLEKEY0001","expected":{"resourceVersion":4,"expectedRef":"refs/heads/work/item-17","expectedObjectId":"c4f11f0000000000000000000000000000000000","candidateId":"candidate:sha256-abc"},"arguments":{"taskId":"task-17","candidateId":"candidate:sha256-abc","head":"c4f11f0000000000000000000000000000000000","reviewRequestId":"review-request-17","expectedVersion":4}}}
```

The response has `result.apiVersion`, `result.schemaId`, and a typed `result.data` operation resource whether the handoff finishes immediately or continues asynchronously; errors use the JSON-RPC `error.data` shape with the same API version and schema identifier. Repeating the identical call with the same authenticated principal and key returns that operation. Reusing the key for a different request returns `idempotency_conflict`.
