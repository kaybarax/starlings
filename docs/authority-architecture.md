# Authority service and client-port design

**Status:** provisional MS0 design. This is a module-boundary proposal only; there is no service or socket implementation in the current source.

## Single implementation

The service layer accepts typed API request objects, resolves the authenticated principal and required authority from the protected-operation matrix, validates expected versions/ref heads/candidate bindings, and dispatches to the current domain owner. It does not duplicate policy rules, Git rules, transaction logic, check execution, signature verification or release reconciliation.

The in-process client and socket client implement the same client-port interface and return the same typed response/error envelope. Trusted authority startup configuration fixes the service mode before the server accepts clients; each request holds an immutable reference to that authority context and configuration generation. The cooperative path calls the service object directly only when that authority instance is configured cooperative. The enforced path serializes the same request over the versioned socket transport, where the server maps peer UID to roles before dispatch; the direct cooperative entry path is disabled for an enforced instance. CLI and official MCP use only the client port. MCP is a separate optional client package; it is never loaded by the authority daemon. The socket adapter has framing, handshake, peer-credential mapping and bounded serialization responsibilities, but no domain rules.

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
| Public command parsing/rendering | `cli.py` | parser and dispatch only today; future client-port adapter |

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

This lifecycle is a design contract. Existing 0.2 owner functions do not yet provide a generic durable operation for every mutation. The MS1 implementation must close that gap before claiming durable API semantics.

## Source-backed transition notes

The source map finds no authenticated caller roles today: `--owner` and `approve --by` are strings; a lease fences concurrency but does not prove identity. The private state directory and local hooks are not per-caller authorization. The planned service therefore introduces a new authorization boundary and must not describe current CLI behavior as enforcing it.

The current `release.release()` composes the same individual owners. It should become a client/service composition with no duplicate authority path. The established 0.2 mirror sync/publish/discard flows remain default behavior for existing schema-1 policy; trunk-only managed mode is additive and separately versioned. See `authority-api.md` and `trunk-workflow.md`.
