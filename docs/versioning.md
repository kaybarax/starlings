# Versioning and migration plan

Starlings has several independent compatibility surfaces. Each version is explicit, validated before use, and migrated only by a deterministic, documented path. The published 0.2.0 baseline is package 0.2.0, policy schema 1, store schema 6, and receipt schema 1 (plan records are schema 2). The current source store schema is 14, which adds durable operations, idempotency keys, audit events, release-window state, immutable provenance storage, explicit active-baseline pointers, persistent provenance parks and reviewed external-transition records without changing policy, receipt or plan records.

The published baseline values are defined by the package metadata, [`policy.py`](../src/starlings/policy.py), [`store.py`](../src/starlings/store.py), and [`contracts.py`](../src/starlings/contracts.py). The current CLI JSON envelope is emitted in [`cli.py`](../src/starlings/cli.py). SQLite store migration through schema 14 is implemented; policy and wire protocol rules remain separate versioned surfaces.

## Versioned surfaces

| Surface | Baseline | Planned next contract | Compatibility rule |
|---|---|---|---|
| Package | `0.2.0` | Version chosen at the publication gate | Package version is not a substitute for any data or protocol version. |
| Policy | Schema 1 | Schema 2 adds the optional, closed `[port]` binding (`schema = 1`, `argv = [...]`) | Schema 1 remains supported with its existing required `authority.mode`, opaque `[checks]` bindings, and mirror/local-bare behavior. Weakening detection for opaque bindings is `unsupported`, never passed. A schema-2 port binding is explicit; no contract is inferred from opaque argv. Managed-lane mode keys are not accepted until their separately implemented versioned contract is shipped. |
| Check-port contract | Response schema 1; port binding schema 1 | A code-owned version-1 contract record protects the complete trusted `[port]` binding and protocol | Its fingerprint covers the binding and a canonical record of protocol/response schema IDs, verbs, invocation rules, limits and exit meanings; the canonical digest of the shipped `check-adapter-v1.json` is included. Protocol semantic changes update the record and use a new version as needed. Candidate content never supplies the trusted binding or contract. |
| State store | Published baseline schema 6; current source schema 14 | Schema 14 adds immutable reviewed provenance-park resolutions | Schema 10 adds append-only audit events while preserving the schema-9 DDL and idempotency index as frozen migration inputs. Schema 11 preserves schema-10 tables and audit triggers as frozen migration inputs, then adds release windows and immutable provenance records in one ordered transactional transition. Schema 12 preserves schema-11 DDL and provenance triggers, then adds an immutable release-window input record and active-baseline pointer in one ordered transactional transition. Schema 13 preserves schema-12 DDL and ledger markers, then adds append-only persistent provenance parks and a nonunique target index. Schema 14 preserves schema-13 park rows and adds an immutable content-addressed reviewed external-transition resolution per park. |
| Content records | Receipt schema 1; plan schema 2; other record schemas are explicit in each record | Version any changed record shape independently | Record schema participates in content identity. A change that alters canonical fields or meaning uses a new schema and new ID; never reinterpret an old ID. |
| Authority API | No socket API in 0.2 | API major/minor handshake; JSON-RPC 2.0 with length-prefixed framing | Major must match. Negotiate a mutually supported minor and capabilities; reject incompatible majors before mutations. |
| API schemas | None in 0.2 | Shipped JSON Schema 2020-12 documents | Each request/response schema has a stable identifier/version. Validate inputs and outputs at the boundary. |
| MCP adapter | No official MCP adapter in 0.2 | Adapter declares its MCP protocol/schema version and required API range | Client-side optional package; it uses the authority client port and must not invent server behavior. |
| Hooks | Generated local hooks in 0.2 | Hook manifest records format version and digest | Unknown or mismatched format/digest is an enforcement failure requiring explicit repair, never silently accepted. |
| CLI and JSON | Existing command surface; `--json` envelope schema 1 | Preserve commands where semantics remain equivalent; retain envelope schema 1 while its shape and meaning remain stable | Existing machine-readable output already declares schema 1. Version structured output when shape or meaning changes; consumers that require a known contract reject unknown versions. |

The API transport, schema format, managed-lane opt-in, and mirror default follow the recorded product decisions. Compatibility promises in this document apply only to contracts with implemented tests and release evidence.

## Proposed deterministic migration acceptance rules

These are design and acceptance requirements for migration behavior. The SQLite Store implements the store-specific rules through schema 14; policy and other record migrations remain separate work.

1. Read and validate a source version before changing data. A missing, duplicated, malformed, negative, or unsupported version is an error. Do not guess from table shape or silently initialize over a non-empty unknown store.
2. For the SQLite store, migrate one version at a time in a transaction, in a fixed order. Each step validates its preconditions and postconditions. A failure rolls back that step and leaves the previous schema usable. Record the resulting schema only after the migration succeeds. The schema ledger records each transition actually applied; a fresh database records only its current initialization marker, and a directly initialized schema-7 database retains that marker when migrated forward.
3. Migration must preserve existing records and their externally visible identities wherever the data model permits. If a new representation cannot preserve meaning exactly, stop and require an explicit operator migration; never discard or synthesize approvals, receipts, refs, or journal outcomes.
4. Policy migration is a pure, deterministic transformation. Preserve every existing value, including the required schema-1 `authority.mode`. Existing mirror policies remain mirror; existing local-bare policies remain local-bare. Schema 1 policies map to schema 2 with managed-lane mode disabled. Do not infer a port contract from an opaque legacy binding. Keep the binding available and mark weakening comparison unsupported until a supported explicit binding is supplied.
5. SQLite store migration supports a read-only preview, an in-place transactional update, a retained online backup, and input/output digests over normalized SQL and data records. The backup also records a physical file digest for integrity; physical SQLite bytes are not promised to be identical across SQLite coordination states.
6. Unknown newer schema versions are not downgraded. An older binary must refuse a newer store, policy, receipt, API major or hook format without writing to it. Downgrade requires a separately designed and reviewed reverse migration; it is not implied by forward migration.
7. Validate migrated data with the target schema and integrity checks before enabling writes. On any mismatch, fail closed and retain the original bytes and evidence for recovery.

## API and MCP negotiation

The socket connection begins with a version handshake before any operation. Both sides state API major, supported minor range, and capability identifiers. The server accepts only an equal major and selects the highest mutually supported minor. If there is no compatible major or minor, it rejects the connection before any operation. Mutating calls are unavailable until negotiation succeeds.

API request and response objects carry a schema identifier/version. Unknown required fields, malformed frames, unsupported operation versions, and unknown capability requirements are rejected with a structured compatibility error. A client may ignore explicitly optional fields only when the negotiated schema says they are optional. The MCP adapter reports its own protocol version and required API range, translates to the same API operations, and does not bypass authorization or schema validation.

## Receipts and content identity

A signed receipt binds a versioned canonical payload. The verifier selects the parser by the receipt's declared kind and schema, validates the complete known shape, recomputes the content ID and verifies the signature under the corresponding rules. Unknown versions, missing fields, extra fields where the schema is closed, invalid types, or non-canonical identity mismatches are invalid; they are never upgraded by changing the signed payload.

A later receipt format that adds or changes signed fields receives a new receipt schema. Existing schema-1 receipts remain verifiable under their original parser while that parser is supported. A new verifier may report a legacy receipt as valid, stale or unsupported according to its existing evidence and trust context; it must not rewrite or re-sign the receipt. Retention duration and eventual removal of old verifiers require a separately documented release policy.

## Release gates for a version change

Every migration or protocol change needs source and target fixtures, positive and negative compatibility tests, deterministic normalized-output comparison, interrupted-migration recovery, and evidence tied to the candidate commit. Package metadata, policy schema, store schema, content records, API and MCP protocol versions are reported independently. The public package version remains gated by the recorded publication decision.
