# Compatibility statement

This statement describes how the planned API, policy and managed-lane work relates to Starlings 0.2.0. The published compatibility baseline is package 0.2.0 with policy schema 1, state store schema 6, receipt schema 1, plan schema 2, existing local hooks, and the existing CLI. The current source store is schema 22. Opt-in retry behavior uses Plan 4/5; legacy Plan 2/3 identities and core check-port schema 1 remain unchanged. This compatibility statement does not claim that all 0.2.0 compatibility checks or release qualification have passed.

## Defaults and policy files

An existing schema-1 policy retains its required `authority.mode`: mirror policies keep the existing 0.2 mirror workflow, and local-bare policies remain local-bare. Upgrading Starlings alone does not enable managed lanes, change branch publication, or alter staging and release semantics. Managed-lane behavior is an explicit, versioned opt-in. A policy migration preserves the original authority mode, upstream, branch names, checks, limits, approvals, and opaque binding values.

**Versioned compatibility change: first use on a fresh state root.** In 0.2.0, the first `starlings release` or `policy trust` on an absent state root created the private state implicitly. The current source keeps the reviewed local-service setup design instead: a fresh state root receives no implicit startup configuration or cooperative roles (see the local cooperative startup row in [versioning.md](versioning.md#versioned-surfaces)). Before first use the operator writes the startup record `starlings-service.json` (startup-record schema 1 or 2, described in [local-service-bootstrap.md](local-service-bootstrap.md#operator-startup-record)) in a mode-0700 state directory and then runs `starlings signer init`, which creates the state store. Until both exist, `release` and `policy trust` exit 2 with their existing error codes (`invalid` and `service_configuration`), and the message names the startup record, that document and `starlings signer init`. The new first-use order is shown in the README and in [operations.md](operations.md#one-command-release). This applies to every new mirror or local-bare project, including one with a schema-1 policy. Existing 0.2.0 state (store schema 6 or its exact documented migration prefix) is unaffected: its first mutation uses the one-time legacy bridge and needs no record.

Gate `approvals` keep their 0.2 meaning for schema-1 CI gates in cooperative mode: distinct `approve --by` labels count toward the threshold, and a repeated label is the same approval. The labels are recorded as `legacy-label` approvals and audited `not_enforced_cooperative`; they are not identity proof (see [operations.md](operations.md#approvals-promotion-and-recovery)). Approval-only plans, managed trunk plans, schema-2 policies and enforced mode count only distinct trusted principals. The service API carries the label as the additive optional `approval.create` argument `legacyLabel`.

Schema-1 opaque port bindings remain usable where their existing contract is accepted. Because Starlings cannot compare a structured base and head plan for an opaque binding, weakening detection is reported as unsupported. Unsupported is not equivalent to passed and does not manufacture a `test-weakening` result. The operator may retain the old behavior or provide a supported explicit binding through ordinary policy review. Changing the binding or its protected contract remains a protected policy change.

Schema 2 introduces the `[port]` binding, the closed `[managed]` topology selector and the closed `[lanes]` selector for managed-lane mode (see the policy, managed topology selector and managed-lane mode rows in [versioning.md](versioning.md#versioned-surfaces)). The exact key names and validation are defined by the policy schema shipped with the implementation. Unknown schema versions, malformed values, a missing required authority mode, or a managed-lane key under an incompatible schema fail closed with an actionable diagnostic. No mode is inferred from a branch name or remote configuration.

## State and receipts

The Store migrates supported schemas through 21 to schema 22 in fixed adjacent steps. The schema ledger records each transition actually applied; a fresh schema-22 database records its initialization marker without inventing prior transitions. Schemas 8 through 10 added durable operation records, idempotency keys and append-only cooperative audit events; schema 11 added release windows and immutable provenance records; schema 12 added immutable release-window inputs and explicit per-target active-baseline pointers; schema 13 adds immutable persistent provenance parks; schema 14 adds immutable reviewed resolutions that bind one park to one exact external history transition; schema 17 adds immutable retry-attempt start and outcome rows; schema 18, migration `record-trunk-candidate-inputs-and-outputs`, adds immutable trunk candidate inputs, outputs, plan bindings and merge-conflict records; schema 19, migration `add-durable-lane-tables`, adds the durable managed-lane tables (lane identities, tip history, ownership history, task assignments with start tips, cross-lane dependencies, atomic stage groups and first-ready records) without changing the batch-scoped `lanes` table; schema 20, migration `add-session-principals-and-lane-attribution`, adds immutable cooperative session principals (token digest only) and immutable authorship and reviewer records bound to an exact lane, task and head; schema 21, migration `add-managed-lane-batches-handoffs-parks-and-stages`, adds managed-lane batches pinned to one shared head, task handoffs, lane parks, staged lane candidates and lane branch publications; schema 22, migration `add-lane-group-candidates-reviews-and-publications`, adds immutable atomic stage group candidates, group reviews and the stage and publication journal for groups. Existing operation, idempotency, park and provenance history remains intact. Before migration writes, the Store creates a recoverable SQLite online backup, including committed WAL data. Backup files and metadata are retained under the private state root. An interrupted or failed migration rolls back to the source schema, and the verified backup remains available. Missing, malformed, non-empty unversioned, or newer schemas are refused before persistent database changes.

Audit events record a correlation ID, operation and method IDs, cooperative identity source, mode generation and configuration digest, authority evaluation, sanitized refs/digests, and outcomes. Event rows are append-only through the Store API and SQLite update/delete guards. The cooperative owner controls the database and can alter the schema, so this is not tamper resistance or enforced identity. Direct legacy CLI calls are recorded as the cooperative state owner; they do not claim independent agent roles. No raw arguments, private paths, remote credentials, or raw Git stderr are stored in audit records.

Existing schema-1 receipts and schema-2 plans retain their original content identities and are checked with their original format rules. They are not rewritten during store migration. A receipt unsupported by the installed verifier is reported unsupported, never silently accepted as valid. New receipt fields or semantics require a new receipt schema, and new APIs or clients negotiate their own versions separately.

## Hooks and protected refs

Existing 0.2 hooks continue their documented local-bare behavior in cooperative mode. They are a guard against accidents and unjournaled updates when intact; they do not create credential separation. Enforced service mode applies its own service authorization and hook-integrity checks. An absent, modified, symlinked, unknown-version, or mismatched hook on an authority recorded as protected blocks the protected operation until repaired or an explicitly authorized bypass is used. It must not be interpreted as an unprotected success.

A migration or upgrade does not silently change the protected ref set or accept unexplained remote history. Existing 0.2 mirror sync and discard semantics remain the default for schema-1 policy. Schema migration alone does not enroll a provenance baseline. Only an explicit active-baseline selection enables per-target history verification; no selected baseline is reported as unsupported in legacy mode and blocks operations that explicitly require provenance. An unexplained head on an enrolled target is durably parked and remains blocked until the uid-0 `history.accept_out_of_band` operation reviews that exact park and records an immutable external-transition proof. The cooperative service records `not_enforced_cooperative`; it does not attest an OS uid. Acceptance does not move refs or the baseline pointer. Mirror acceptance is fenced to the exact retained fetched `refs/upstream/<branch>` snapshot; it performs no network request. Ordinary sync still reconciles only a fast-forward; diverged or non-fast-forward endpoints keep both refs unchanged and return the existing staging-ahead or release-ahead remediation. Ordinary baseline selection cannot clear an unresolved park. Any new mode that changes lane publication or provenance is explicit and versioned.

## CLI and structured output

Existing 0.2 commands retain their names and meanings when those meanings remain applicable. In particular, the current `release`, `authority sync`, `authority publish`, and `authority discard` flows keep their mirror semantics under the default policy. New service, API or managed-lane operations are additive and explicitly selected. If an old command cannot safely preserve its semantics in a new mode, it returns a clear compatibility error rather than silently performing a different operation.

The CLI additions since 0.2.0 are these, each explicitly selected:

- new commands `enqueue BATCH --lane LANE --assignment TASK`, `inspect operation HANDLE` and `inspect release-window`, `provenance baseline` and `provenance accept-history`, and `test-weakening approve|revoke`;
- `recover --window WINDOW_ID --evidence-ref REF` (with optional `--continue-provider`), beside the unchanged `recover BATCH` and `recover BATCH --resolve PROMOTION_ID --as landed|not-applied`;
- the managed-lane commands `lanes ...` and `session mint`, which run only under a trusted `[lanes]` opt-in and are served by the managed-lane port of authority API 1.1. Since that port was defined as API 1.1 they also include `lanes group reconcile PUBLICATION` and `lanes group resolve PUBLICATION --outcome applied|not-applied --review REF` (coordinator), which settle an ambiguous group publication. A refusal's `apiCode` is always a frozen API error code; a lane that is not ready now maps to `stale_review`, `stale_candidate`, `missing_dependency` or `parked_conflict` when its holds are all of that one class, and otherwise to `invalid_request`, no longer always to `parked_conflict`. `lanes status` and `lanes explain` may add the reason `target-moved-since-stage` to a staged or refreshed lane without changing its state. The command reads `STARLINGS_SESSION_TOKEN` from a copy of its environment and no longer removes it from the process environment;
- `--batch` on `release` and on `authority sync`, selecting one exact registered batch for a managed trunk-only policy (never inferred);
- `promote --receipt` is now optional: it is still given for every CI-gated plan, and omitted only for an approval-only plan, which 0.2.0 did not have.

One existing command gains an authorization rule: `release --publish` needs the `coordinator` role in addition to `staging`, the same role standalone `authority publish` needs. A startup record whose `cooperativeRoles` grant `staging` without `coordinator` is refused with `policy_denied` (exit 5) before any release window opens, and the message names the missing role. The CLI `error.data` for that refusal adds `stopped_at`, `required_roles` and `missing_roles`; these fields are additive. Releases without `--publish`, and the default roles (`coordinator`, `policy_role`, `staging`), are unchanged. `release --approve` records the authenticated service principal; `--by` remains accepted as a legacy label only.

Human-readable help may gain options. Machine-readable JSON keeps a declared output schema version. The current release `data` object permits the documented optional additions below while preserving its existing fields. Adding a required field, removing a field, changing a field's type or requiredness, or changing its meaning is a versioned contract change; clients that require an unknown version fail closed. CLI and MCP clients both call the same authority API in enforced mode and must receive equivalent policy decisions.

For the current CLI `--json` schema-1 envelope, the current development
release result in `data` adds the optional metadata keys
`release_window: {id: string}` and
`release_inputs: {digest: string, candidate_id: string, plan_id: string}`.
These fields describe the durable release window and the digest and identifiers
of the frozen release inputs. They are optional additions; the published 0.2.0
release result does not contain them. Their addition preserves the schema-1
envelope and its existing result fields, but this comparison does not establish
that every external consumer accepts unknown `data` keys. Removing a field,
changing its type or meaning, or making an optional field required changes the
output contract and requires versioning.

Per-check run results likewise carry the optional key `failure_class`: each
`starlings run --json` `data.checks[]` entry has `failure_class` and
`metrics.failure_class`, and the qualification index embeds the same entries
as `runs[].run_checks[]`. The value is null unless a named infrastructure
failure class of the MS1-28 retry classification applies:
`runner_start_error` or `runner_supervision_error` (observed by Starlings) or
`dependency_unavailable` (claimed by a project adapter under an explicit
`[retry]` policy, see [check-adapter.md](check-adapter.md#explicit-retry-extension)).
It is present, and null for ordinary passed or failed checks, even without
`[retry]`. The published 0.2.0 run result does not contain it; it is an
optional addition under the same rules as the release metadata above.

## Compatibility guarantees and limits

- Policy schema 1 and the existing 0.2 mirror behavior remain supported through the documented migration path.
- Supported Store schemas through 21 migrate forward to schema 22; unsupported future versions are not opened for writes.
- Existing receipts are verified under their original schema and are never rewritten to appear current.
- Authority API `1.0` is frozen for the MS1 surface listed in `src/starlings/schemas/authority-api-v1.0-freeze.json`; later API additions arrive as negotiated minor versions, and a narrowing change needs a new major (see [authority-api.md](authority-api.md)). The freeze does not make enforced mode available.
- Existing hooks remain defense in depth in cooperative mode; hook presence is not evidence of a one-Mac security boundary.
- Existing commands are preserved or receive an explicit migration/error path; no command silently switches authority mode.
- Compatibility does not guarantee arbitrary third-party scripts that depend on undocumented output, internal database tables, or private implementation details.
- A migration cannot recover records or Git objects already deleted outside Starlings. Backups and restore qualification remain operational requirements.
