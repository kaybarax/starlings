# Socket authorization: the uid-to-role map

**Status:** provisional MS0 design (MS0-23, item m10). No socket transport is
implemented. This note fixes how the enforced-mode authority socket resolves an
authenticated peer into a service context so that later agent uids plug in as
configuration, per the recorded ST-D25 choice: the current gate is ST-D23 alone
and the map is data, not code.

## What the socket authenticates

The kernel peer credential of an accepted connection yields exactly one fact:
the peer's uid. On one Mac, that separates the operator's privileged path (uid
0), the configured client account, and every other user. It cannot separate two
agents running under one uid; distinct worker, reviewer and coordinator
principals on a shared uid remain minted principals and scoped bearer tokens
whose distinctness rests on honest principal minting, as stated in the threat
model. The map therefore resolves *accounts*, not agents; finer identity is
layered on top by coordinator-minted session principals and single-operation
delegations.

## The map

The uid-to-role map is a versioned configuration file owned by the trusted
service installation, for example `socket-authorization.json` beside the rest
of the root-owned startup configuration under the service state root. It is
UTF-8 JSON with a closed field set:

```json
{
  "schema": 1,
  "entries": {
    "501": {"principalId": "operator-client", "roles": ["coordinator", "policy_role", "staging"]}
  }
}
```

Rules:

- Keys are decimal uid strings; values bind one `principalId` to a list of
  roles drawn only from the closed role vocabulary shared with the cooperative
  startup record: `coordinator`, `staging`, `worker`, `reviewer`,
  `policy_role`, `distinct_approver_role`, `operator`.
- Only grantable roles can appear in the map. The protected-operation table's
  non-grantable levels are `uid-0`, `grantor-or-uid-0`, `service_policy` and
  `any-client`.
- uid 0 is never a map entry. A `uid-0` table row is satisfied only by the
  kernel-reported peer uid, and no configuration can grant it.
- Duplicate keys, unknown fields, non-integer uids, a uid key of `"0"` or any
  key that parses to uid 0, unknown or non-string roles, a symlinked file,
  wrong ownership, permissive modes, or a digest mismatch prevent startup.
  The map never falls back to an implicit or cooperative identity.

The daemon's trusted startup configuration names the map path and its expected
SHA-256 digest. The digest is verified before the listener accepts
connections, on the same fail-closed rule as the enforced startup
configuration: a missing, malformed, changed or untrusted map means the socket
never opens. Changing the map is a protected administrative act governed by
the uid-0 `role.grant` row: the map is root-owned startup configuration,
changed only through the reviewed root-owned configuration path, and it takes
effect only after a controlled restart under a new configuration generation;
no API request carries or changes the map. A context already minted for a
connection is immutable for that connection's lifetime.

## Evaluation order

1. Filesystem gate: the socket directory is `root:_starlings_clients` mode
   0750 and the socket is mode 0660 in that group; the check user is not a
   member. This is a coarse connection ACL only — group membership grants no
   role.
2. At accept, the listener reads the kernel peer credential once and keeps it
   immutable for the connection.
3. Peer uid 0 yields the privileged context directly with an empty role set.
   It satisfies `uid-0` when the table, a conditional rule or effective policy
   requires it, and satisfies the uid-0 branch of `grantor-or-uid-0`. It may use
   `any-client` reads. Ordinary role-gated operations require a context with
   the required role.
4. Any other unmapped uid is refused before the version handshake. The
   listener closes the connection and records a bounded connect event with
   peer uid and time. It records no request content and creates no context or
   operation.
5. A mapped uid yields an `AuthorityContext` whose `principal_id` and `roles`
   come from the map entry, with `local_state_owner` false and the enforced
   mode configuration. The adapter passes that server-created context to the
   service. The listener rejects fields that claim the caller's uid, principal,
   roles or service mode. A method can declare a target field in its request
   schema. For example, `delegation.mint` uses `arguments.principalId` to identify
   the recipient of the grant. The caller still needs coordinator authority.
   If the handshake carried a `sessionToken`, the server checks it against
   its stored digest and expiry, and requires that it was minted on a
   connection from the same peer uid under the current configuration
   generation; any generation change, including a map change, invalidates
   earlier sessions. A valid token replaces the account principal with the
   session principal and its minted roles for the rest of the connection;
   minted roles are always a subset of the minting caller's roles and never
   include `coordinator` or `distinct_approver_role`, which only `role.grant`
   (uid 0) can assign. Any token the server does not accept refuses the
   handshake with `expired_authority` and never falls back to the account
   context.
6. Every dispatch then evaluates the same protected-operation table under the
   enforced `modeRules`: `uid-0` rows require the recorded peer uid to equal
   0, role rows require the role in the context, and the evaluation records
   the actual kernel peer uid for allowed and denied results alike.

A mapped principal with an empty role list can use `any-client` reads, subject
to each resource's checks. To perform a protected operation, it needs an
explicit path allowed by the effective authority rules. A validated delegation
can authorize only its bound operation when the effective rule permits
delegation. For `delegation.revoke`, the authenticated principal can satisfy
`grantor-or-uid-0` by matching the stored grantor.

The current cooperative validator rejects reserved identity and mode field
names, including `principalId`, at the top level of `arguments` and `expected`.
`delegation.mint` and `delegation.revoke` are declared in the API contract and
absent from the service's supported methods, as is `principal.session.mint`,
whose closed `arguments.roles` list the cooperative validator would also
reject. Implementing them will require
method-specific validation of subject fields and authorization based on the
trusted caller context.

## Plugging in later agents

When a later stage runs agents under their own uids, the system administrator
adds each authorized account to the OS group `_starlings_clients` so it can
reach the socket. The administrator adds a map entry binding the uid to a
minted principal id and its assigned roles, then deploys a new configuration
generation through a controlled restart. These steps use the existing API,
service and adapter code. Agents sharing a uid share the account mapping.

## Boundaries and non-goals

- The check runner (`_starlings_check`, ST-D26) authenticates on its own
  socket with its own uid map; it is not an entry in this map and holds no
  roles here.
- Cooperative mode has no peer credential; it keeps the existing
  `starlings-service.json` bootstrap and never reads this map. Socket startup
  resolves roles from authenticated peer credentials only and must not reuse
  cooperative role assignments.
- Connection identity comes from the kernel peer uid. Supplementary groups,
  session names and executable paths confer no operation authority.
- The server binds caller identity, roles and mode. It validates any delegated
  credential against the authenticated context and operation scope.

## Parity

Direct API, CLI and MCP clients share this authorization boundary: all of them
reach the service through the client port, and within enforced mode their
decisions for the same context are identical. The recorded cross-mode
difference for `uid-0` rows (`authorized_enforced`/`denied_enforced` versus
`not_enforced_cooperative`) is intentional and unchanged.
