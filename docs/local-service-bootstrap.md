# Local CLI service bootstrap

The quality commands and the promotion/recovery commands use the local
`ClientPort`. They do not open the state store themselves. Trusted startup
resolves each resource's authority from validated stored rows and binds the
service to that exact authority.

## Operator startup record

For a new schema-17 authority, place a mode-0600, operator-owned file named
`starlings-service.json` in the private state root. The state root must be
operator-owned and mode 0700 or stricter. The record is UTF-8 JSON with closed
fields. Schema 1 is:

```json
{"authority":"/absolute/path/to/authority.git","deploymentMode":"cooperative","modeGeneration":"local-v1","schema":1}
```

Schema 1 remains byte and shape compatible; its fixed cooperative owner has
only `policy_role`. Schema 2 adds an operator-selected `cooperativeRoles` list:

```json
{"authority":"/absolute/path/to/authority.git","cooperativeRoles":["coordinator","policy_role","staging"],"deploymentMode":"cooperative","modeGeneration":"local-v2","schema":2}
```

The closed role vocabulary is `coordinator`, `staging`, `worker`, `reviewer`,
`policy_role`, `distinct_approver_role`, and `operator`. Duplicate, unknown,
or non-string entries fail closed. `uid-0`, `service_policy`, and
`grantor-or-uid-0` cannot be configured. The service context always uses the
single `cooperative-local-owner` principal and `local_state_owner=True`;
configuration cannot set a principal, UID, peer credential, or caller role.
Roles satisfy only their exact existing protected-operation rows. They do not
change the authority table, satisfy conditional UID-0 bypasses, establish
independent authorship, or claim kernel identity or enforced privilege.
Weakening self-approval remains denied for the fixed principal.

The canonical SHA-256 digest covers the complete config record, including its
roles. A changed role set requires a fresh `modeGeneration`; reusing a
generation with different content fails closed. Before a client is served,
each schema-2 role generation receives one durable idempotent append-only
`role.grant` evaluation with `requiredAuthority: uid-0` and
`result: not_enforced_cooperative`. The record identifies the fixed local
owner, carries the exact roles and config generation/digest, and omits
`peerUid`. It is not evidence of root authorization. Audit failure denies
startup.

Duplicate JSON keys, extra fields, incorrect types, symlinks, incorrect
ownership, or permissive file modes fail startup. The configured absolute
authority must match the authority stored on the requested resource. The
built-in demo and qualification drivers write their explicit cooperative
records only inside fresh tool-owned state; they refuse to adopt existing
state or replace an existing startup record.

This in-process entry point supports only `cooperative`. An explicit
`enforced` record fails closed because this build has no authenticated local
service connector. It never falls back to cooperative mode. Future socket
startup must resolve roles from authenticated peer credentials and must not
use cooperative role assignments.

## Existing 0.2 compatibility

When the startup record is absent, a pure read can use the legacy cooperative
default after read-only validation of a raw schema-6 store or an exact
resumable migration prefix beginning with the documented 0.2.0 schema-6 to
schema-7 transition (`7/create-migration-ledger`). A fresh schema-17
initialization marker, unknown or malformed migration history, missing or
ambiguous stored authority, and explicit configuration do not qualify. Pure
reads do not create config, persist a grant, or migrate the store.

On the first mutating CLI startup only, a positively proven legacy owner may
receive a one-time schema-2 record containing exactly `policy_role`,
`coordinator`, and `staging`, bound to the actual authority stored on the
requested resource. The grant is recorded before the mutation client is
served. Startup is serialized and retryable; it never adopts an unregistered
authority or overwrites an existing config. Explicit schema-1 configuration
stays policy-role-only. This narrow bridge preserves ordinary 0.2 recovery,
mirror, and staging effects through the unchanged authority matrix without
claiming UID-0 authorization or distinct principals. The bridge is a startup
migration rule, not an implemented public `role.grant` endpoint; durable
multi-principal minting remains later milestone work.

CLI `--by` and `--owner` values are not used to create authority or identity.
