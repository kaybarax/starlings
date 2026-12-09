# Changelog

## Unreleased

### Added

- Authority API `1.0` is frozen for the MS1 surface. The new package resource `schemas/authority-api-v1.0-freeze.json` lists the frozen methods (the 20 mutations and 21 reads the cooperative service advertises), each method's result binding, the 108 `$defs` shapes they reach, error codes with their remediation actions and protected-operation table rows, and pins a SHA-256 digest of each; the test pins the whole record file. Every frozen read now names a `responseSchema`, every frozen mutation a `mutationResults` entry, and the `ApiResponse` data union, now an `anyOf` because recovery result shapes overlap, holds exactly those result shapes; draft resource shapes no frozen method returns are no longer union members. The frozen wire shapes now describe what the cooperative service returns: `resource.list` takes `batch` and `resourceType` (`lane` or `candidate`; `assignment` and any other type now return `unsupported`) and returns `ResourceList`, and `capabilities.get` takes no parameters and its result now also carries `apiVersion`, `unsupported` and `deferredFeatures`. No CLI `--json` output changes. Declared methods the service does not advertise, the reserved methods, the internal runner socket and any check-execution or toolchain-custody report stay outside the frozen surface. See "API v1 freeze" in `docs/authority-api.md`.
- Per-check `run --json` results (`data.checks[]`, and `runs[].run_checks[]` in the qualification index) carry the optional `failure_class` and `metrics.failure_class`: null unless a named infrastructure failure class (`runner_start_error`, `runner_supervision_error`, or the adapter-claimed `dependency_unavailable` under `[retry]`) applies.
- New commands: `starlings enqueue BATCH --lane LANE --assignment TASK` (queue an owned assignment behind the active release window; returns pending with an operation handle), `starlings inspect operation HANDLE` and `starlings inspect release-window [WINDOW_ID]` (read-only), `starlings provenance baseline` and `starlings provenance accept-history` (select a reviewed baseline; accept one exact parked external history edge), and `starlings test-weakening approve|revoke`. See `docs/cli-queue-window.md`, `docs/cli-authority-provenance.md` and `docs/operations.md`.
- `starlings recover --window WINDOW_ID --evidence-ref REF` reconciles an abandoned release window from the durable journal, promotions, audit and refs. A window whose release landed and published nothing (no promotion, no publish or provider intent, no push or ref transaction, no other unresolved journal row since it opened, protected refs at their frozen values or at the heads its own completed sync fast-forwarded them to; managed-trunk syncs included) closes as `reconciled` with resolution `not-applied`; this covers a release killed during sync, planning or checks, a killed dry run, and a parked pending run. Anything not provable stays `ambiguous` and keeps blocking the authority; see "Clearing a stuck release window" in `docs/release-runbook.md`.
- `starlings release --batch BATCH` (and `authority sync --batch`) selects one exact registered batch for a managed trunk-only policy; no batch is inferred.
- State store schema 18 (migration `record-trunk-candidate-inputs-and-outputs`): immutable trunk candidate inputs, outputs, plan bindings and merge-conflict records. Supported earlier schemas migrate forward in fixed steps behind a verified online backup; see `docs/compatibility.md`.

### Changed

- First use on a fresh state root now needs the operator startup record `starlings-service.json` in the private state directory and then `starlings signer init`, before `starlings release` or `policy trust`; Starlings no longer creates that state implicitly. The refusals name the record, `docs/local-service-bootstrap.md` and `starlings signer init`. State created by an earlier 0.2.0 install keeps working without a record. See "Plug it into a project" in the README and `docs/compatibility.md`.
- `approve --by` keeps its 0.2 counting in cooperative mode: for a CI gate under a schema-1 policy, distinct labels count toward the gate's `approvals`, so `approvals = 2` is met by two differently labelled approvals. They are recorded as `legacy-label` approvals with `identity_kind` and `enforcement: "not_enforced_cooperative"` in the result and in the audit record, and are never identity proof. Approval-only plans, managed trunk plans, schema-2 policies and enforced mode record and count only trusted principals; label approvals recorded in cooperative mode do not count once the authority runs in enforced mode. A label equal to the authenticated principal's name is refused.
- `starlings release --publish` now needs the `coordinator` role as well as `staging`, the same role standalone `authority publish` needs. A startup record whose `cooperativeRoles` grant `staging` without `coordinator` is refused with `policy_denied` before any release window opens; add `coordinator` to publish. Releases without `--publish` and the default roles (`coordinator`, `policy_role`, `staging`) are unchanged.
- The library call `release(..., approve=<label>)` on a managed trunk policy is now refused with `label-approval-unsupported` before the release window opens: trunk gates count only trusted-principal approvals. The CLI is unaffected; `--approve` records the authenticated principal.
- `promote --receipt` is now optional: give it for a CI-gated plan; omit it for an approval-only plan, which lands on its recorded approval authorization.
- `recover` gains `--window` (above). `recover BATCH` and `recover BATCH --resolve PROMOTION_ID --as landed|not-applied` keep their meaning and now run through the authority service.
- `release --approve REVIEW` records the approval as the authenticated service principal (`identity_kind` `trusted-principal`); `--by` is accepted only as a legacy label and no longer selects the approver.
- A `release` refused for a missing role now names the step and the role, for example that `release --publish` needs `coordinator`; the code stays `policy_denied` (exit 5). The CLI `error.data` for this refusal, previously empty, now carries `stopped_at` (`authorization`), `required_roles` and `missing_roles` (empty when the client cannot report its roles); the fields are additive and the API is unchanged.
- A release that loses its window lease stops before its next step (`lease-lost`), and a window error raised while recording a stop no longer hides the error that stopped the release.
- A promotion whose ref write lands after another coordinator recorded it `not-applied` is now recorded `ambiguous` (`ambiguous-landing`) instead of leaving a journal that contradicts the ref.
- A state store that has recorded an operation under an enforced authority now fails closed (`enforced-context-required`) when approvals are counted or a cooperative owner path starts outside that authority's enforced service operation, instead of falling back to cooperative counting.

## 0.2.0 (2026-11-24, tag `v0.2.0`)

Starlings can now be plugged into a project with a `starlings.toml` and one check command, with no project-side driver code.

### Added

- `starlings release [--dry-run | --publish] [--approve <review>]`: sync the mirror authority, prepare a batch named after the release and staging heads, plan, run and check the release gate, re-read the upstream heads, promote and publish. A passing dry run's receipt is reused. Every stop names the step, the code and what the exit status means.
- `[authority] mode = "mirror"` with `upstream` and `publish_staging`, and the commands `authority sync`, `authority publish` (one atomic, never forced push) and `authority discard` (sets an unpublishable promotion aside under `refs/discarded/`). The local bare repository remains the only authority. All network Git lives in the new `upstream.py`; credentials in URLs are refused in the policy and redacted in output.
- Check placeholders `{base}`, `{head}` and `{context}`. The context file gives a check the plan, candidate, gate and the plan's live approvals, so checks never read the state database.
- `[environment]` with `home = "isolated" | "operator"` and `pass = [...]` for native checks, covered by the trusted policy digest and recorded in each check's evidence.
- `[identity]` with `name` and `email` for the commits Starlings creates.
- Approvals a run's checks were shown are bound into the receipt through the retained context file. A receipt whose consumed approval was revoked or expired is stale, so it is not promoted, reused or published.
- `requires_starlings = ">=x.y"` in the policy.
- Default state directory `~/.local/state/starlings/projects/<project>` and default mirror authority `authority.git` inside it.

### Changed

- The `STARLINGS_COMMIT_NAME` and `STARLINGS_COMMIT_EMAIL` environment variables, which existed only on an unreleased branch, are replaced by `[identity]`.
- `batch prepare` accepts the policy bytes from the caller, so `starlings release` uses the policy at the staging head rather than the working directory.
