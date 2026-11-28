# Local CLI service bootstrap

The `plan`, `run`, `cancel`, and `check` commands use the local `ClientPort`.
They do not open the state store themselves. The trusted local factory opens an
existing private state directory, resolves the resource's authority from the
stored batch, plan, run, or receipt, and binds the service to that exact
authority.

## Operator startup record

For a new schema-17 authority, place a mode-0600, operator-owned file named
`starlings-service.json` in the private state root. The state root must be
operator-owned and mode 0700 or stricter. The record is UTF-8 JSON with these
closed fields:

```json
{"authority":"/absolute/path/to/authority.git","deploymentMode":"cooperative","modeGeneration":"local-v1","schema":1}
```

The file's SHA-256 digest is computed from canonical JSON field ordering and
separators, so key order and insignificant whitespace do not change the
trusted mode-configuration digest. Duplicate keys, extra fields, incorrect
types, symlinks, incorrect ownership, or permissive file modes fail startup.
The configured absolute authority must match the authority stored on the
requested resource.

The built-in demo and qualification drivers create this explicit cooperative
record only in their fresh private state after creating the matching local
bare authority. They refuse to adopt existing state or replace an existing
startup record.

This in-process entry point supports only `cooperative`. An explicit
`enforced` record fails closed because this build has no authenticated local
service connector. It never falls back to cooperative mode. The cooperative
factory maps the one local state owner to the existing `policy_role` quality
capability so legacy planning, running, and receipt checking remain available.
This records the cooperative local-owner model; it does not create a separate
approver, assert a numeric UID, or claim OS identity separation. CLI `--by` and
`--owner` values are not used to create authority.

## Existing 0.2 compatibility

When the startup record is absent, the factory enables the legacy cooperative
default for a read-only-validated raw schema-6 store or a valid resumable
migration prefix beginning with the documented 0.2.0 schema-6 to schema-7
transition (`7/create-migration-ledger`). This lets the normal Store migration
resume from an interrupted upgrade. Freshly initialized stores and unknown or
malformed migration histories do not satisfy that proof and need the explicit
startup record. Malformed configuration never falls back to legacy mode.

The quality ClientPort subset is supported for this local cooperative entry
point. Other MS1 commands are still on their existing path pending the
remaining CLI conversion work.
