# MS1-30 existing-seam compatibility

This note records the service boundary used by the subsequent CLI adapter for
`policy trust`, `stage`, `approve`, `revoke`, and `authority sync/publish/discard`.
It is provisional MS1-30 integration evidence, not an API freeze or a claim that
all CLI paths have been ported.

## Owner snapshots

Each owner call stores its complete `(status, result)` tuple, or its structured
failure `{status, code, message, data}`, in a digest-bound typed result artifact.
Kinds are the method name plus `.result`; stage artifacts bind to the existing
batch, approval create/revoke artifacts bind to the existing plan, and trust or
authority mirror artifacts bind to an opaque ID derived by the server from its
configured authority. Every payload also carries the accepted operation ID and
method. Artifact reads re-check that operation/method/resource binding and the
current authority scope on every page. A same-authority client may read the
artifact regardless of principal; a different authority or mode generation
cannot.

The service response keeps a compact summary and a typed `resultArtifact` ref.
Structured owner failures retain the historical owner status/code and a result
artifact ref in the bounded API error details. The full immutable snapshot is
paged through `artifact.read`; a same-key replay returns the original operation
and its original snapshot without calling the owner again. The full snapshot
cap is 32 MiB; oversized snapshots fail explicitly and are not truncated.
When capture fails after the owner returned, the operation records a bounded
`resultCaptureError` with the owner status; an identical replay returns that
same terminal outcome without calling the owner again.

Historical private paths can appear in full artifacts only in
`legacy_cooperative` mode. Enforced mode does not capture or read those
artifacts. The regular API summary omits private paths, upstream URLs and owner
prose. This profile boundary is an intentional compatibility limit, not a claim
of pathless enforced-mode CLI parity.

## Arguments and identity

- `policy trust` forwards `owner` and `leaseSeconds` to `verifier.trust`.
- `stage` forwards `resolution`, `review`, `allowUnprotected`, and
  `leaseSeconds` to `batches.stage`. `allowUnprotected` uses the conditional
  uid-0 authority evaluation. In cooperative mode it is recorded without
  enforcement; enforced mode denies it without the required authority.
- `stage --owner` is now an operational trace label stored with the accepted
  request and returned as `ownerLabel`. The admission lease owner remains the
  server-created durable operation ID. This explicit compatibility difference
  preserves the queue's operation-bound admission capability; the trace label
  never acts as principal, authority, or lease token. Audit events reference
  the operation ID and request digest; the literal label stays in the durable
  accepted request and result rather than being duplicated in audit events.
- `approval.create` records the authenticated service principal, except for
  one restored 0.2 compatibility case. The CLI forwards its legacy `--by`
  label as the optional `legacyLabel` argument, which can never assert
  identity. In cooperative mode, for a CI-gate plan under a schema-1 policy
  outside a managed trunk, the service passes the label to the retained 0.2
  owner `promotion.approve`, which records an `identity_kind='legacy-label'`
  approval; distinct labels count toward the gate's `approvals` threshold as
  they did in 0.2. Before that write the service appends an audit
  `dispatch-intent` with an `approval.create.legacy-label` evaluation whose
  result is `not_enforced_cooperative` and which carries only a label digest.
  The `approval.create` role check is unchanged. In every other case (enforced
  mode, approval-only plans, trunk plans, schema-2 policies) the label is
  ignored: for configured task, staging, or release CI gates, the owner accepts
  a trusted-principal grant only when the accepted `approval.create`
  evaluation authorizes that principal, and approval-only plans retain their
  author-independence rule. A release-window permit is separately required
  when a composed release needs it.
- `approval.revoke` forwards `owner` and `leaseSeconds` to the existing revoke
  owner. `authority.sync/publish/discard` already forward those arguments; their
  bounded regular summaries remain pathless while the full cooperative result
  is available as an artifact.

No SQLite migration or caller-selected result path was added. Product owner
status classes remain distinct in snapshots so the CLI adapter can map them to
the historical schema-1 status and exit codes.
