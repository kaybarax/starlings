# Authority service and client-port design

**Status:** provisional design. The cooperative in-process service and client port are implemented behind the modules listed below; the socket transport, enforced mode and MCP adapter remain unimplemented, and API v1 is not frozen.

## Single implementation

The service layer accepts typed API request objects, resolves the authenticated principal and required authority from the protected-operation matrix, validates expected versions/ref heads/candidate bindings, and dispatches to the current domain owner. It does not duplicate policy rules, Git rules, transaction logic, check execution, signature verification or release reconciliation.

The in-process client and socket client implement the same client-port interface and return the same typed response/error envelope. Trusted authority startup configuration fixes the service mode before the server accepts clients; each request holds an immutable reference to that authority context and configuration generation. The cooperative path calls the service object directly only when that authority instance is configured cooperative. The enforced path serializes the same request over the versioned socket transport, where the server maps peer UID to roles before dispatch; the direct cooperative entry path is disabled for an enforced instance. CLI and official MCP use only the client port. MCP is a separate optional client package; it is never loaded by the authority daemon. The socket adapter has framing, handshake, peer-credential mapping and bounded serialization responsibilities, but no domain rules.

The implemented cooperative modules are: `service.py` (the `AuthorityService` dispatcher, the `ClientPort` protocol with `call`, `submit`, `accept_operation`, `execute_operation` and `get_operation`, the `InProcessClient`, the immutable `AuthorityContext`, and typed `Request`/`Response` objects); `contracts.py` (typed resource, query, fence and trunk-candidate records); `operations.py` (`OperationManager`: durable operation handles, atomic idempotency-key reservation, canonical request digests, progress and terminal outcomes); `errors.py` (stable `ApiError` codes, bounded details and remediation); and the per-owner service boundary modules `service_quality.py`, `service_promotion.py`, `service_recovery.py`, `service_release.py`, `service_authority.py`, `service_inspection.py`, `service_artifacts.py`, `service_governance_read.py`, `service_provenance_read.py`, `service_recovery_window_read.py`, `service_weakening_read.py` and `service_compat_results.py`. Each boundary module translates typed requests to its existing domain owner and returns projections; none reimplements owner rules. The capabilities report lists `socket_transport` and `mcp_adapter` as deferred features.

## Current owner boundaries retained

| Concern | Existing owner to retain behind service | Evidence in current source |
|---|---|---|
| Policy parsing/trust and effective policy | `policy.py`, `verifier.py` | trust/plan paths and policy validation |
| State schema, transactions, request records and leases | `store.py` | schema-10 tables including durable operation records, idempotency keys and append-only audit events, ordered migration steps, `BEGIN IMMEDIATE`, request replay, lease fence |
| Task/lane/dependency/candidate assembly and staging | `batches.py` | batch owner operations and ref coordination |
| Git object/ref compare-and-swap | `gitops.py` | protected ref transactions |
| Check plan, receipt assessment and verification | `verifier.py` | deterministic plan and receipt checks |
| Run supervision/cancellation/evidence | `runner.py` | process admission, logs, artifacts, run rows |
| Approval, promotion, restoration and journal recovery | `promotion.py` | approvals and promotion intent/recovery |
| Mirror sync/publish/discard reconciliation | `upstream.py` | leased expected-ref push and read-back |
| Protected hooks and intent checks | `enforcement.py` | hook install/check-intent |
| Signing material/signature operations | `signer.py` | signer initialization and signing calls |
| Composed release orchestration | `release.py` | composition of existing owner calls; no independent rules |
| Public command parsing/rendering | `cli.py` | parser and dispatch; migrated commands call the `cli_*` ClientPort adapters (`cli_client.py`, `cli_governance.py`, `cli_authority.py`, `cli_release.py`, `cli_queue_window.py`, `cli_promotion_recovery.py`, `cli_inspection.py`) started through `cli_service_bootstrap.py`/`cli_mutation_bootstrap.py` |

No handler may call a second implementation or weaken a current owner invariant. Each service mutation is mapped to a domain owner or explicitly marked as a future owner when it is not present today. Composition across several owners uses durable operation progress and journaled recovery; it does not pretend SQLite and remote Git are one atomic transaction.

## Trusted authority mode and lifecycle

Service mode is an authority-instance setting sourced from the trusted registry/startup configuration, separate from project policy `authority.mode` (`mirror`, `local-bare`, or `managed-lane`). It is captured once before handshake and retained in the immutable request context for the complete request/operation lifetime. Enforced startup accepts only root-owned, non-agent-writable configuration whose digest matches the trusted authority registration; an absent, changed or malformed value fails closed. Cooperative mode retains local state-owner control and makes no tamper-resistance claim. The request schema is closed and has no service-mode field; the handshake accepts required capabilities only, not a desired mode. Client flags, header values, capability requests and session-principal data cannot select a transport path or replace the server context. The sole API exception is the protected `authority.mode.configure` operation, whose `deploymentMode` argument writes trusted configuration for a later process start; it cannot modify the immutable context serving that request. The handshake/capabilities response reports the server-selected mode and configuration generation.

For an existing schema-1 0.2 state with no service configuration, bootstrap records the explicit legacy-compatible default `deploymentMode: cooperative` and `modeSource: legacy_compat_default`. This applies only to a detected legacy state; it is not an enforced-mode fallback. A new installation requires an explicit setting. A registered enforced instance with absent, invalid or untrusted mode config fails closed and never falls back to direct cooperative service. Only reviewed protected admin configuration can change deployment mode. `authority.mode.configure` requires UID 0 in an enforced context, records the new mode/config generation and applies it only after controlled restart; it never mutates the active context. It is unsupported from cooperative mode because that context cannot prove UID 0. The initial cooperative-to-enforced migration is made by the reviewed root-owned installer/config path, not a cooperative request. This retains existing 0.2 owner operations and makes the transition explicit.

## Security and data-flow requirements

The socket adapter checks OS peer credentials and obtains configured roles from a uid-to-role map. It passes a server-authenticated context object to the service; caller JSON cannot set its own uid, roles, or authority. The cooperative client is explicitly weaker and has no socket peer credential. Both modes call the same authority-table evaluator, which returns an explicit mode-specific result. For an enforced `uid-0` row, the evaluator requires the kernel-reported peer UID 0; a role, label, or delegation cannot substitute. For both allowed and denied enforced `uid-0` evaluations, the audit records the actual kernel-reported peer UID; only an allowed `uid-0` result can have peer UID 0. A denied nonzero peer retains its actual UID as evidence. For a cooperative `uid-0` row, the evaluator records `not_enforced_cooperative` against the local state-owner context, omits the numeric UID field, and makes no claim that uid 0 authorized it. This preserves the 0.2 state-owner path and supports new cooperative operations such as the MS1 provenance baseline only after the method is implemented and advertised as a capability. In that mode, availability still grants no OS-level separation; the audit keeps the `uid-0` requirement visibly unmet. A method absent from capabilities returns `unsupported`, and no request label can make it available. Direct API, CLI and MCP parity is required within each mode; their explicit cross-mode authority result can differ. Enforced mode exposes protected state only through service resources and bounded bundle export; candidate execution remains a separate check-user concern. A candidate's port output is untrusted evidence and does not authenticate the candidate process.

Enforced-mode root-only actions are checked against the actual peer UID and protected-operation matrix. A role name alone cannot grant uid-0 authority. In cooperative mode, the same table entry is checked in record-only mode for legacy operations: the audit names the mode, required authority, `not_enforced_cooperative` result and local-owner context without fabricating a UID. Existing `policy trust` and signer initialization remain available as the 0.2 state-owner flow; their cooperative audit record is not an enforced uid-0 approval. New operations, including provenance-baseline setup, are available in cooperative mode only after their service implementation is capability-advertised; their uid-0 audit result remains `not_enforced_cooperative` until enforced mode. Coordinator principal minting, delegation mint/revoke, role grant, trust, signer changes, bypass, restore/import, provenance baseline and out-of-band acceptance are audited. Role distinctness on one shared uid is an honest-minting assumption, as stated in the threat model.

## Call lifecycle

1. Negotiate API major/minor and capabilities before calls.
2. Parse exactly one bounded frame; reject duplicate JSON keys and unknown required fields.
3. Resolve peer UID, roles and session/delegation context server-side.
4. Validate the complete request shape, operation authority, candidate identity and expected resource/ref fence.
5. For a mutation, atomically reserve the idempotency tuple and durable operation handle before acknowledging acceptance.
6. Dispatch to the domain owner and persist phase/result/audit evidence. For external ref effects, retain expected-value updates, journal intent and read-back reconciliation.
7. Return the same operation handle on an exact retry; return a structured error for mismatched key reuse.

This lifecycle is the contract the cooperative service implements: `operations.py` provides the generic durable handle and idempotent admission for every implemented mutation, so a client reconnect or an exact retry never replays an owner effect. The enforced socket transport must provide identical durable semantics before claiming wire-API durability.

## Source-backed transition notes

The source map finds no authenticated caller roles in the cooperative mode: `--owner` and `approve --by` are strings; a lease fences concurrency but does not prove identity. The private state directory and local hooks are not per-caller authorization. The service introduces the new authorization boundary the contract describes, and current cooperative CLI behavior must not be described as enforcing it.

`service_release.py` adapts the typed `release.execute` request to the same `release.release()` owner composition, so there is one authority path and no duplicate domain rules. The established 0.2 mirror sync/publish/discard flows remain default behavior for existing schema-1 policy; trunk-only managed mode is implemented as the additive, separately versioned opt-in described in `trunk-workflow.md`. See `authority-api.md`.
