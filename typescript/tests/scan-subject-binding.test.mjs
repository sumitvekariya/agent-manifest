// Supplementary conformance: cases c1 and c1b of scan-subject-binding-v0.
//
// The fixture is vendored under python/tests/vectors/scan-subject-binding-v0/
// and is not in index.json, so these two cases are named and counted apart
// from the AM-VEC vectors. They are the two that the manifest-level rule of
// spec 3.2.5 decides; python/tests/test_poisoning_scan.py runs the same two.
// The fixture is read in place, and its bytes are checked against the digest
// its README records.
//
// As in the Python tests, each case's rag_corpus block is carried by a
// manifest that is valid in every other respect (AM-VEC-001's, re-signed with
// the vectors' test key), and the context names the same corpus root. Only the
// scan's subject binding can then decide the result.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyManifest } from "../dist/index.js";
import { signWithTestKey } from "./signing.mjs";

const VECTORS_DIR = new URL("../../python/tests/vectors/", import.meta.url);
const read = (name) => readFileSync(fileURLToPath(new URL(name, VECTORS_DIR)));

const fixtureBytes = read("scan-subject-binding-v0/vectors.json");
const fixture = JSON.parse(fixtureBytes.toString("utf8"));
const base = JSON.parse(read("AM-VEC-001.json").toString("utf8"));

const C1 = "c1_scan_of_A_presented_with_B_unbound";
const C1B = "c1b_scan_of_A_presented_with_B_bound";
const BINDING = "rag_corpus.poisoning_scan.subject_digest";
const SCAN_MEMBERS = ["scanner_version", "scanned_at", "result", "subject_digest"];
const ENTRY_ID = "rekor-scan-subject-binding-entry";

const corpus = (caseId) => fixture.cases[caseId].manifest.body.rag_corpus;

/** Verifies AM-VEC-001's manifest carrying *caseId*'s scan beside *merkleRoot*, at *level*. */
async function verifyCase(caseId, level, merkleRoot = corpus(caseId).merkle_root) {
  const given = corpus(caseId).poisoning_scan;
  const scan = Object.fromEntries(SCAN_MEMBERS.filter((name) => name in given).map((name) => [name, given[name]]));
  const manifest = structuredClone(base.manifest);
  delete manifest.signature;
  manifest.artifacts.rag_corpus = { merkle_root: merkleRoot, poisoning_scan: scan };
  await signWithTestKey(manifest, base.manifest.signature);
  // Level 1 and above require transparency evidence; the entry is not a signed member.
  manifest.transparency_log_entry = {
    log_id: "0".repeat(64),
    log_index: 1,
    entry_uuid: ENTRY_ID,
    integrated_time: 1735689600,
    inclusion_proof: { checkpoint: "signed-checkpoint", hashes: [], tree_size: 1 },
  };
  return verifyManifest(manifest, {
    ...base.context,
    rag_corpus_merkle_root: merkleRoot,
    conformance_level: level,
    verified_transparency_entry_ids: [ENTRY_ID],
    transparency_evidence_manifest_id: manifest.manifest_id,
  });
}

const bindingMismatches = (result) => result.mismatch_details.filter((d) => d.field === BINDING);

test("the vendored fixture has the bytes its README records", () => {
  const recorded = /sha256 `([0-9a-f]{64})`/.exec(read("scan-subject-binding-v0/README.md").toString("utf8"));
  assert.ok(recorded, "The README of scan-subject-binding-v0 does not contain a sha256 digest of vectors.json.");
  assert.equal(createHash("sha256").update(fixtureBytes).digest("hex"), recorded[1]);
});

test("c1 and c1b are the cases this file takes them for", () => {
  for (const caseId of [C1, C1B]) {
    const expected = fixture.cases[caseId].expect;
    assert.equal(expected.result_only_check, "VALID", caseId);
    assert.equal(expected.subject_bound_check, "CANNOT_ESTABLISH", caseId);
    assert.equal(corpus(caseId).poisoning_scan.result, "clean", caseId);
  }
  assert.ok(!("subject_digest" in corpus(C1).poisoning_scan));
  assert.notEqual(corpus(C1B).poisoning_scan.subject_digest, corpus(C1B).merkle_root);
});

// c1: corpus B's root with corpus A's clean scan and no subject_digest. A
// verifier that reads only the scan result says VALID.

test("c1 at Level 0 is VALID: an absent subject_digest is permitted there", async () => {
  const result = await verifyCase(C1, 0);
  assert.equal(result.result, "VALID");
  assert.deepEqual(result.mismatch_details, []);
});

for (const level of [1, 2]) {
  test(`c1 at Level ${level} is not VALID: the scan names no subject`, async () => {
    const result = await verifyCase(C1, level);
    assert.equal(result.result, "MISMATCH");
    assert.deepEqual(result.mismatch_details.map((d) => d.field), [BINDING]);
  });
}

// c1b: the same scan naming corpus A's root as subject_digest, beside corpus B's merkle_root.

for (const level of [0, 1, 2]) {
  test(`c1b at Level ${level} is not VALID: the scan names another corpus`, async () => {
    const result = await verifyCase(C1B, level);
    assert.equal(result.result, "MISMATCH");
    assert.deepEqual(result.mismatch_details.map((d) => d.field), [BINDING]);
    assert.equal(bindingMismatches(result)[0].actual_hash, corpus(C1B).poisoning_scan.subject_digest);
  });
}

test("control: corpus A's root with A's own scan is VALID at Level 1", async () => {
  const result = await verifyCase(C1B, 1, corpus(C1B).poisoning_scan.subject_digest);
  assert.equal(result.result, "VALID");
});
