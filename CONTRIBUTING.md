# Contributing adapters

## Before you write anything

1. Read the descriptor spec (normative prose in the docs repo,
   `adapter-registry/01-adapter-spec.md`; structural schema here:
   `schema/adapter-v1.json`).
2. Pick the closest template: `adapters/postgres/1.0.0.yaml` (database /
   `sql` ops) or `adapters/cloudflare-api-token/1.2.0.yaml` (REST / `http`
   ops). Copy the shape, not the values.

## Submission checklist (PR must include all of these)

- [ ] `adapters/<id>/<version>.yaml` — valid against `schema/adapter-v1.json`,
      semver version, new version (no overwriting published versions).
- [ ] `adapters/<id>/fixtures/{mint,test,retire}.json` (`precheck.json` if
      declared) — recorded request/response pairs using `CANARY_*` sentinels
      for all secret-shaped values. **No real credentials anywhere** — CI
      scans for secret-shaped strings and fails closed.
- [ ] Least-privilege permissions documented in the PR description (what scopes
      the minted credential needs and why — advisory, but reviewers read it).

## Run the gate yourself first

Identical checks run in CI, so there is no reason to guess:

```bash
pip install -r tools/requirements.txt
python tools/gate/gate.py check adapters/<your-id>/<your-version>.yaml
python tools/gate/replay.py adapters/<your-id>/<your-version>.yaml
python tools/gate/gate.py scan-secrets
python -m pytest tools/ -q
```

The replay command checks that recorded fixtures actually satisfy the
descriptor's assertions. It fails on a false assertion or a request that does
not match the declared method, host, and path.

The gate rejects on: schema violations, wildcard/IP/loopback/own-infrastructure
hosts, unknown auth primitives, header injection attempts, admin credentials in
URLs, `minted_credential` outside test steps, more than one extracted field,
non-mint `extract`, tests without assertions, non-idempotent retire, missing or
malformed fixtures, an extraction path that does not resolve against your mint
fixture, and any secret-shaped string outside `CANARY_*`.

## What happens after you open the PR

1. **Automated gate** (CI, minutes): gate unit tests → JSON Schema → static
   host/auth/extraction checks → fixture contract → fixture replay → canary
   scan. Failure = job summary + exit code, fix and push. CI also labels the PR
   with its drift class (`drift:major`, `drift:minor`, `drift:patch`,
   `drift:new-adapter`).
2. **Human review.** The `verdict:list` label, or a `Registry-Verdict: list`
   commit trailer, is a required check on the PR. Apply it only after reviewing
   the exact bytes.
3. **Publish.** Merge into `main` re-gates the merged bytes, fills the content
   hash, moves the version to `in_review` or `listed` according to the verdict,
   and writes a signed approval attestation with the approver, PR number,
   timestamp, and content hash. Publish refuses to list a version without a
   valid attestation.
4. **Availability ≠ activation.** Nobody's existing rotations change — tenants
   opt in per arm with a diff. That rule is load-bearing; it is not negotiable.

Without a `verdict:list` signal the PR cannot merge. Silence is not approval.

## Ground rules

- One extracted credential field per adapter. If your provider needs more,
  open an issue — don't smuggle extra fields through `track`.
- Retire must be idempotent (tolerate already-gone).
- Test must prove the *minted* credential authenticates, not just that the
  API is reachable.
- Never list our infrastructure, localhost, IPs, or non-HTTPS endpoints.
- Versions are immutable. A fix = a new version.
