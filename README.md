# AgentSecrets rotation adapters

This repository publishes **rotation recipes**. A recipe tells the AgentSecrets
resolver how to mint a new credential, prove the new credential works, and
retire the old one. It is data, not executable code shipped inside the resolver.

No credential value is stored here. Ever. Descriptors and fixtures use
`CANARY_*` sentinels, and CI fails on any secret-shaped string.

## How rotation reaches a customer

1. A maintainer contributes a descriptor and recorded fixtures.
2. CI vets the descriptor: schema, hosts, auth, extraction, fixture replay,
   secret scan. Anything the gate cannot decide is rejected.
3. A human reviews the exact bytes and applies `verdict:list`. That verdict is a
   required check on the pull request.
4. Merge publishes **availability**. The version becomes listed, signed, and
   pinnable. No existing rotation changes.
5. A tenant opts in per rotation arm with a pin:
   `<id>@<version>#sha256:<hex>`. The resolver fetches the descriptor, checks
   the hash, checks the signature, and executes it in an isolated child with
   that tenant's own credential.

Availability is not activation. Listing a version never migrates a customer.

## What is in here

| Path | Meaning |
| --- | --- |
| `schema/adapter-v1.json` | Structural contract for a descriptor. |
| `adapters/<id>/<version>.yaml` | One immutable recipe. A fix is a new version. |
| `adapters/<id>/fixtures/*.json` | Recorded request/response pairs used by the gate. |
| `tools/gate/` | Static checks, drift classification, fixture replay, canary scan. |
| `tools/publish/` | Registry regeneration, signatures, approval attestations. |
| `registry.json` | CI-generated index. Do not hand-edit. |

## Trust model

The content hash in the tenant's pin is the root of trust. The registry index
only says where to fetch bytes. A descriptor runs only when all of these hold:

- the registry signature verifies against an operator-configured key,
- the descriptor's canonical hash equals the pin and the directory entry,
- a signed approval attestation binds the exact hash to a named reviewer,
- the schema and host/auth rules still pass at execution time.

A public key printed in `registry.json` is evidence, not authority. Trust comes
from the configured key set. A missing or bad signature, hash, or attestation
fails closed with the same opaque error.

## Run the checks locally

Python 3.12.

```bash
pip install -r tools/requirements.txt

python tools/gate/gate.py check adapters/postgres/1.0.0.yaml
python tools/gate/gate.py check --all
python tools/gate/gate.py drift adapters/postgres/1.0.0.yaml
python tools/gate/replay.py adapters/postgres/1.0.0.yaml
python tools/gate/gate.py scan-secrets
python tools/publish/regen.py --check
python -m pytest tools/ -q
```

`replay.py` is the check people forget. It proves the recorded fixtures satisfy
the descriptor's own assertions, so a false assertion fails in CI instead of on
a live rotation.

## Contribute an adapter

1. Copy the shape of `adapters/postgres/1.0.0.yaml` for SQL or
   `adapters/cloudflare-api-token/1.2.0.yaml` for HTTP.
2. Add `fixtures/mint.json`, `fixtures/test.json`, and `fixtures/retire.json`.
   The test must prove the **minted** credential authenticates. Retire must
   tolerate an already-gone credential.
3. Use only `CANARY_*` values for anything secret-shaped.
4. Document least privilege in the PR description.
5. Run every command above. Then open the PR and wait for the gate and the
   human verdict check.

A version is immutable. To change behaviour, add a new version.

## Lifecycle

```
draft -> in_review -> listed -> revoked
```

- `draft` becomes `in_review` after the gate passes and the branch merges.
- `in_review` becomes `listed` only with a human `verdict:list` or a
  `Registry-Verdict: list` commit trailer.
- `listed` versions are signed and pinnable.
- `revoked` is a registry operation. Deleting a descriptor without revoking it
  fails the publish job on purpose.

## Signing and approval

Listed versions are signed with Ed25519 over the raw content-hash bytes. The
signing seed lives in CI as `REGISTRY_SIGNING_KEY` (64 hex characters). Without
a configured key, publish leaves versions signature-pending and loud, never
falsely signed.

Each listed version also carries a signed approval attestation with the
approver, PR number, timestamp, and content hash. A version without a valid
attestation cannot be listed.

See `CONTRIBUTING.md` for the full submission checklist.
