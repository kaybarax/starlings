# Authority and provenance CLI adapters

The authority mirror, provenance, and test-weakening commands use the local
trusted ClientPort startup. Mutations first request a typed service fence and
submit one durable operation with that exact expected vector. A read or startup
failure stops before submission. Cooperative audit identity comes from trusted
startup (`cooperative-local-owner`); CLI labels such as `--owner` remain lease
or trace labels and do not assert a principal. Cooperative authority outcomes
are reported as `not_enforced_cooperative`, never as enforced access control.

## Mirror authority

```text
starlings authority sync [--authority PATH] [--owner LABEL] [--lease-seconds N]
starlings authority publish [--authority PATH] [--owner LABEL] [--lease-seconds N]
starlings authority discard [--authority PATH] [--force] [--owner LABEL] [--lease-seconds N]
```

Each command reads `authority.fence.get`, then submits its corresponding
`authority.sync`, `authority.publish`, or `authority.discard` operation. The
adapter preserves the existing force and lease arguments. The legacy
schema-1 result is reconstructed only from the digest- and length-checked
`legacy_cooperative` artifact when its kind, method, resource, and operation
handle match. A pending/parked or uncertain publication is returned with its
truthful status and handle; the CLI does not retry it.

First-use `sync` can create the local bare authority only after the accepted
owner operation runs. The fence read itself does not create it.

## Provenance review

```text
starlings provenance baseline --target-ref refs/heads/BRANCH --reason REASON
starlings provenance accept-history --target-ref refs/heads/BRANCH \
  --park-id PARK_ID --source-direction local|upstream --review REASON \
  [--evidence-ref REF ...]
```

`baseline` obtains the exact observed target head and current baseline version
from `provenance.fence.get`. `accept-history` supplies the selected park and
direction to the same typed read; the service returns the exact accepted head,
baseline, park pair, and local/other head vector. The CLI forwards those values
unchanged and adds the operator review reason and evidence references. Both
commands are separately audited decisions. An upstream selection is supported
only for a configured mirror authority.

## Test-weakening review

```text
starlings test-weakening approve PLAN_ID [--review REF] [--expires-in SECONDS]
starlings test-weakening revoke GRANT_ID
```

Approval selects exactly one stored weakening comparison linked to the plan;
revocation selects exactly one active grant. The service read supplies the
canonical candidate and comparison identifiers and the target ref/head fence.
The CLI does not accept actor identity flags. A self-author or otherwise
unauthorized approval is refused by the service's fixed-principal and policy
checks, and revocation is limited to the selected grant.

These commands use the schema-1 JSON envelope and existing exit mapping. New
provenance and weakening result data is the bounded typed ClientPort projection;
the mirror commands preserve the established owner result shape through their
authenticated compatibility artifact.
