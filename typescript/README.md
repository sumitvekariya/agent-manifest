# Agent Manifest verifier for TypeScript

A second implementation of Agent Manifest verification (spec section 5), written to agree with the Python reference on the AM-VEC conformance vectors. It verifies only: there is no signing or issuance.

It runs on WebCrypto alone, with no runtime dependencies, no network access and no file access. It needs Node.js 20 or later, or another runtime whose WebCrypto implements Ed25519.

Scope and placement were agreed on [#482](https://github.com/agentrust-io/agent-manifest/issues/482).

## Status

This is the first step: version 0.1 manifests, which carry a detached signature block. The package is `private` and unpublished. Publishing under `@agentrust-io` waits until the v0.2 COSE vectors pass too.

| Vectors in `python/tests/vectors/index.json` | Count | Here |
|---|---:|---|
| v0.1 manifests, and `AM-VEC-COSE-014` (a v0.2 document in the v0.1 envelope) | 26 | Run; every asserted field matches |
| `AM-VEC-004` (revocation), `AM-VEC-019` (signed delegation chain) | 2 | Not run; listed with reasons |
| v0.2 COSE envelopes | 15 | Not run; the COSE path is the next step |

## Use

```js
import { verifyManifest } from "@agentrust-io/agent-manifest-verify";

const result = await verifyManifest(manifest, {
  system_prompt_hash: "sha256:…",
  policy_bundle_hash: "sha256:…",
  model_version: "claude-3",
  trusted_keys: { [keyId]: publicKeyBase64url },
  trusted_key_issuers: { [keyId]: ["spiffe://trust.example/signing-authority"] },
});

if (result.result !== "VALID") {
  // result.mismatch_details and result.warnings say why
}
```

The context and the result use the spec's member names, so a vector's `context` object can be passed as it is and the result compared with its `expected` block. `verifyManifest` takes an optional third argument, `{ now: Date }`, to fix the verification time.

## What it checks

In the reference's order, so both report the same first failure:

1. Version gate (spec 2.4).
2. Schema: the manifest is validated against the reference model's own JSON Schema export, with the reference's tolerance for legacy omissions. See [Schema](#schema).
3. Validity window (`issued_at <= now < expires_at`).
4. Envelope and crypto-profile downgrade (spec 4.2). A v0.2 document with a detached block is refused.
5. Issuer key authorization, then the Ed25519 signature over the RFC 8785 pre-image (spec 5.3.3, 3.6).
6. Artifact hash bindings, enforcement mode, configuration assurance, poisoning-scan rules, memory-baseline TTL and drift policy.
7. HITL approvals: lifetime, method against risk tier at Level 2, and each `approval_signature`.
8. Attestation binding (`manifest_hash_in_report`) and a caller-supplied appraisal.
9. Transparency evidence supplied by the caller.

## What it does not check

A check this version cannot perform never produces `VALID` and never shows as a pass.

| Not checked | What you get |
|---|---|
| Revocation | A warning on every result. No `REVOKED` verdict. |
| Delegation chains | `delegation_chain: UNVERIFIABLE` and an overall `UNVERIFIABLE`, with or without keys |
| Tool catalog Merkle tree (a `tool_manifest` that lists `tools`) | `UNVERIFIABLE`, with a warning |
| Audit-chain continuity proofs (spec 3.2.7.1) | A diverged root is `UNVERIFIABLE`, never `EXTENDED` |
| ML-DSA-65 and hybrid signatures | `UNVERIFIABLE`, as in a reference build without post-quantum support |
| Hardware attestation reports | `attestation_verified` is true only through a caller-supplied appraisal, as in the reference |
| v0.2 COSE envelopes (bytes) | `verifyManifest` throws `UnsupportedInputError` |

A mismatch found elsewhere still decides the result: `MISMATCH` outranks `UNVERIFIABLE`, as in the reference.

## Where it differs from the reference

Each of these makes this verifier stricter, never more lenient.

- **Numbers.** JavaScript has one number type, so the canonicalizer cannot tell the integer `10**21` from the float `1e21`. The reference refuses the first and serializes the second. This refuses every integer-valued number outside ±(2^53 − 1).
- **Timestamps.** The reference reads `issued_at` and `expires_at` with one parser and a HITL approval's `approved_at` with another, and each accepts forms the other refuses. Each reader here accepts a subset of what its reference counterpart accepts: ISO 8601 extended format. Both refuse epoch-second strings and basic format.
- **Type coercion.** The reference's model accepts a numeric string for an integer and similar coercions. This refuses them.

## Schema

`schema/manifest.schema.json` is the reference model's JSON Schema, written by `scripts/export_schema.py`. The verifier interprets it directly, so the two schema gates read one definition. The rules JSON Schema cannot express, the model validators in `models.py`, are ported by hand in `src/schema.ts`.

After a change to `python/src/agent_manifest/models.py`, run from the repository root:

```
python typescript/scripts/export_schema.py
```

CI runs the same script with `--check` and fails on a stale export.

## Tests

```
cd typescript
npm ci
npm test
```

- `tests/vectors.test.mjs` runs the vectors, unmodified, from `python/tests/vectors/`. A vector passes only if `result` and every sub-field it asserts match.
- `tests/not-run.json` lists the vectors not run, with a reason each. The suite fails if a vector in the index is neither run nor listed, if a listed ID leaves the index, or if a listed vector starts passing.
- `tests/canonicalize.test.mjs` ports `python/tests/test_canonicalize.py`, one test per Python test, under the same names.
- `tests/units.test.mjs` and `tests/verify.test.mjs` cover the schema gate, the timestamp readers and the capability gaps.
- `tests/scan-subject-binding.test.mjs` runs cases `c1` and `c1b` of the vendored `scan-subject-binding-v0` fixture, as `python/tests/test_poisoning_scan.py` does. The fixture is outside `index.json`, so these two are counted apart from the AM-VEC vectors. The test also checks the fixture's bytes against the digest in its README.
- `tests/differential.test.mjs` covers the comparison rules of the differential run, described below.

## Differential run

The vectors assert a few fields each. The differential run compares whole results on a wider corpus: the 27 vectors that carry a manifest document and need no revocation store, each as committed and under 40 mutations, in 10 verifier configurations. It needs the reference SDK installed.

```
python differential/generate_cases.py
node differential/run.mjs
node differential/controls.mjs
```

On the current tree: 11,070 cases, 10,624 identical in the overall result, the three `*_verified` flags, every `fields_verified` entry and the mismatch field names. The other 446 fall in two declared classes, delegation chains (310) and ML-DSA-65 (136), both listed above. The run fails on any difference outside those classes, and on any `VALID` here where the reference says otherwise.

A case in a declared class is not excused from comparison. For each class, `differential/compare.mjs` derives from the reference's result the exact result this verifier must return: for a delegation chain, `delegation_chain: UNVERIFIABLE`, no mismatch recorded for the chain, and the overall result that follows; for ML-DSA-65, no `signature` mismatch, and `UNVERIFIABLE` when that was the only one. Every other member is compared as usual, so a wrong `signature_verified` on a delegation case fails the run. `differential/controls.mjs` checks this on the corpus: it changes one member of an accepted result at a time and requires the comparison to refuse each. `tests/differential.test.mjs` tests the same rules without the corpus.
