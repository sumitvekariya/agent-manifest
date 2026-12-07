// verifyManifest behaviour that no AM-VEC vector covers: what this version
// refuses, reports as a capability gap, or warns about on every result.
//
// Manifests here are signed with the vectors' test key (Ed25519 seed 00..1f,
// python/tests/vectors/generate.py), whose public half is in keys.json.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { signingPreImage, UnsupportedInputError, verifyManifest } from "../dist/index.js";

const VECTORS_DIR = new URL("../../python/tests/vectors/", import.meta.url);
const vector = (id) => JSON.parse(readFileSync(fileURLToPath(new URL(`${id}.json`, VECTORS_DIR)), "utf8"));
const base = vector("AM-VEC-001");

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const PKCS8_PREFIX = Uint8Array.from(Buffer.from("302e020100300506032b657004220420", "hex"));
const signingKey = await crypto.subtle.importKey(
  "pkcs8",
  Uint8Array.from([...PKCS8_PREFIX, ...SEED]),
  { name: "Ed25519" },
  false,
  ["sign"],
);

async function sign(manifest) {
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signingKey, signingPreImage(manifest)));
  manifest.signature = { ...base.manifest.signature, signature_value: Buffer.from(signature).toString("base64url") };
  return manifest;
}

/** AM-VEC-001's manifest with *changes* applied, re-signed. */
async function signed(changes = {}) {
  const manifest = structuredClone(base.manifest);
  delete manifest.signature;
  return sign({ ...manifest, ...changes });
}

const iso = (ms) => new Date(ms).toISOString().replace(".000Z", "Z");

test("the re-signing helper reproduces AM-VEC-001's signature", async () => {
  const manifest = await signed();
  assert.equal(manifest.signature.signature_value, base.manifest.signature.signature_value);
});

test("a COSE envelope is refused outright in this version, not given a verdict", async () => {
  await assert.rejects(verifyManifest(new Uint8Array([0xd2]), base.context), UnsupportedInputError);
});

test("every result states that revocation was not checked", async () => {
  const result = await verifyManifest(base.manifest, base.context);
  assert.equal(result.result, "VALID");
  assert.ok(result.warnings.some((w) => w.startsWith("revocation was not checked")));
});

test("a nested value outside its schema bounds is MISMATCH, never VALID", async () => {
  const snapshot = "sha256:" + "d".repeat(64);
  const manifest = await signed({
    artifacts: {
      ...base.manifest.artifacts,
      memory_baseline: { snapshot_hash: snapshot, approved_at: "2025-01-01T00:00:00Z", ttl_seconds: 3153600000 },
    },
  });
  const result = await verifyManifest(manifest, { ...base.context, memory_snapshot_hash: snapshot });
  assert.equal(result.result, "MISMATCH");
  assert.deepEqual(result.mismatch_details.map((d) => d.field), ["schema:artifacts.memory_baseline.ttl_seconds"]);
});

test("a small-order trusted key is refused as a malformed key, never used", async () => {
  const keyId = base.manifest.signature.key_id;
  const context = { ...base.context, trusted_keys: { [keyId]: Buffer.alloc(32).toString("base64url") } };
  const result = await verifyManifest(base.manifest, context);
  assert.equal(result.result, "MISMATCH");
  assert.equal(result.signature_verified, false);
  assert.deepEqual(result.mismatch_details.map((d) => d.field), ["signature"]);
});

test("an ML-DSA-65 signature is UNVERIFIABLE here, as in a reference build without the [pq] extra", async () => {
  const manifest = structuredClone(base.manifest);
  manifest.signature.algorithm = "ML-DSA-65";
  const result = await verifyManifest(manifest, base.context);
  assert.equal(result.result, "UNVERIFIABLE");
  assert.ok(result.warnings.some((w) => w.includes("ML-DSA-65 is not supported")));
});

test("a tool catalog with tools listed is UNVERIFIABLE: the catalog tree is not computed in this version", async () => {
  const catalog = "sha256:" + "f".repeat(64);
  const manifest = await signed({
    artifacts: {
      ...base.manifest.artifacts,
      tool_manifest: { catalog_hash: catalog, tools: [] },
    },
  });
  const result = await verifyManifest(manifest, { ...base.context, tool_catalog_hash: catalog });
  assert.equal(result.result, "UNVERIFIABLE");
  assert.equal(result.fields_verified.tool_manifest, "MATCH");
  assert.ok(result.warnings.some((w) => w.includes("tool catalog")));
});

test("a delegation chain is UNVERIFIABLE even when delegation keys are supplied", async () => {
  const chain = vector("AM-VEC-019").manifest.delegation_chain;
  const manifest = await signed({ delegation_chain: chain });
  const context = { ...base.context, delegation_public_keys: vector("AM-VEC-019").context.delegation_public_keys };
  const result = await verifyManifest(manifest, context);
  assert.equal(result.result, "UNVERIFIABLE");
  assert.equal(result.fields_verified.delegation_chain, "UNVERIFIABLE");
  assert.ok(result.warnings.some((w) => w.includes("delegation chains are not evaluated")));
});

test("audit-chain continuity evidence is not evaluated: a diverged root is UNVERIFIABLE, not MISMATCH", async () => {
  const signedRoot = "sha256:" + "c".repeat(64);
  const manifest = await signed({
    artifacts: { ...base.manifest.artifacts, decision_trace: { audit_chain_root: signedRoot } },
  });
  const context = {
    ...base.context,
    audit_chain_root: "sha256:" + "9".repeat(64),
    audit_chain_continuity: { signed_tree_size: 1, current_tree_size: 2 },
  };
  const result = await verifyManifest(manifest, context);
  assert.equal(result.result, "UNVERIFIABLE");
  assert.ok(result.warnings.some((w) => w.includes("continuity")));
});

test("a signed manifest valid for 30 minutes verifies VALID, as in the reference (spec 3.1 says otherwise; reported on #482)", async () => {
  const now = Date.now();
  const manifest = await signed({ issued_at: iso(now - 10 * 60_000), expires_at: iso(now + 20 * 60_000) });
  const result = await verifyManifest(manifest, base.context);
  assert.equal(result.result, "VALID");
});

test("the verification time can be fixed by the caller", async () => {
  const at = new Date("2100-01-01T00:00:00Z");
  const result = await verifyManifest(base.manifest, base.context, { now: at });
  assert.equal(result.result, "EXPIRED");
  assert.equal(result.verified_at, "2100-01-01T00:00:00.000Z");
});
