# Read-only CLI inspection

The local cooperative service exposes two inspection paths through its typed
ClientPort. Both require the existing private service configuration and current
state schema. Inspection opens the database read-only and fails closed when the
configured authority, schema, or resource binding cannot be established.

```sh
starlings --json inspect operation op_0123456789abcdef
starlings --json inspect release-window --id window_0123456789abcdef
starlings --json inspect release-window --active
starlings --json inspect release-window --active --target refs/heads/main
```

The stable JSON envelope uses `schema: 1`, `ok`, and `data` on success. The
resource projection includes only bounded operation metadata, progress and
terminal outcome fields, or the release window's identity, target, state,
outcome, version and timestamps. Unknown and foreign-authority identifiers use
the same `not_found` error so the command does not disclose cross-authority
existence. If several windows are active, `--active` requires `--target` rather
than choosing one. A read never executes an accepted operation, drains the staging
queue, reconciles a window, restores state, creates an operation, or evaluates a
receipt. Frozen inputs, raw paths, request bodies, artifact contents, secrets,
leases and authority filesystem paths are not returned.

Each inspection request through the typed service uses one SQLite read snapshot.
The CLI includes schema validation and authority binding in that snapshot. A
direct in-process caller's existing transaction supplies the snapshot when
present. Commits from another connection after a snapshot is established are
visible to subsequent requests.

The in-process CLI adapter is available only for cooperative configuration.
An enforced configuration continues to require its authenticated service
connector; this command does not claim native enforcement proof.
