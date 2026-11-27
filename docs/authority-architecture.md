# Authority service and client-port design

**Status:** provisional MS0 design. This is a module-boundary proposal only; there is no service or socket implementation in the current source.

## Single implementation

The service layer accepts typed API request objects, resolves the authenticated principal and required authority from the protected-operation matrix, validates expected versions/ref heads/candidate bindings, and dispatches to the current domain owner. It does not duplicate policy rules, Git rules, transaction logic, check execution, signature verification or release reconciliation.

The in-process client and socket client implement the same client-port interface and return the same typed response/error envelope. The cooperative path calls the service object directly. The enforced path serializes the same request over the versioned socket transport, where the server maps peer UID to roles before dispatch. CLI and official MCP use only the client port. MCP is a separate optional client package; it is never loaded by the authority daemon. The socket adapter has framing, handshake, peer-credential mapping and bounded serialization responsibilities, but no domain rules.

## Current owner boundaries retained

| Concern | Existing owner to retain behind service | Evidence in current source |
|---|---|---|
| Policy parsing/trust and effective policy | `policy.py`, `verifier.py` | trust/plan paths and policy validation |
| State schema, transactions, request records and leases | `store.py` | schema-6 tables, `BEGIN IMMEDIATE`, request replay, lease fence |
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

## Security and data-flow requirements

The socket adapter checks OS peer credentials and obtains configured roles from a uid-to-role map. It passes a server-authenticated context object to the service; caller JSON cannot set its own uid, roles, or authority. The cooperative client is explicitly weaker and cannot claim OS-enforced separation. Both modes use the same policy/table check. Enforced mode exposes protected state only through service resources and bounded bundle export; candidate execution remains a separate check-user concern. A candidate's port output is untrusted evidence and does not authenticate the candidate process.

Root-only actions are checked against the actual peer uid and protected-operation matrix. A role name alone cannot grant uid-0 authority. Coordinator principal minting, delegation mint/revoke, role grant, trust, signer changes, bypass, restore/import, provenance baseline and out-of-band acceptance are audited. Role distinctness on one shared uid is an honest-minting assumption, as stated in the threat model.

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
