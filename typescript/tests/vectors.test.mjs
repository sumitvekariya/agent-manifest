// Conformance: this verifier against the language-neutral AM-VEC vectors.
//
// The vectors are read from python/tests/vectors/ exactly as committed; nothing
// here rewrites them. A vector passes only when the overall `result` and every
// sub-field the vector asserts match: `signature_verified`,
// `attestation_verified` and each `fields_verified` entry, compared one by one.
// The right verdict with the wrong `signature_verified` is a failure.
//
// Vectors this version does not run are listed, with a reason each, in
// tests/not-run.json. The accounting test below fails when the index and that
// list drift apart in either direction, and when a listed vector starts
// passing, so a vector can neither be skipped silently nor stay listed after
// it works.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyManifest } from "../dist/index.js";

const VECTORS_DIR = new URL("../../python/tests/vectors/", import.meta.url);
const readJson = (url) => JSON.parse(readFileSync(fileURLToPath(url), "utf8"));

const index = readJson(new URL("index.json", VECTORS_DIR));
const notRun = readJson(new URL("./not-run.json", import.meta.url)).not_run;
const entries = index.vectors;
const indexIds = new Set(entries.map((entry) => entry.id));
const loadVector = (entry) => readJson(new URL(entry.file, VECTORS_DIR));

function subject(vector) {
  if ("envelope_hex" in vector) {
    return Uint8Array.from(Buffer.from(vector.envelope_hex, "hex"));
  }
  return vector.manifest;
}

/** Every way *result* differs from what *vector* asserts; empty when it matches. */
function differences(vector, result) {
  const expected = vector.expected;
  const found = [];
  if (result.result !== expected.result) {
    found.push(`result: expected ${expected.result}, got ${result.result}`);
  }
  for (const name of ["signature_verified", "attestation_verified"]) {
    if (name in expected && result[name] !== expected[name]) {
      found.push(`${name}: expected ${expected[name]}, got ${result[name]}`);
    }
  }
  for (const [field, want] of Object.entries(expected.fields_verified ?? {})) {
    const got = result.fields_verified[field];
    if (got !== want) {
      found.push(`fields_verified.${field}: expected ${want}, got ${got}`);
    }
  }
  return found;
}

test("every vector in the index is run or listed in not-run.json, and nothing else is listed", () => {
  const unknown = Object.keys(notRun).filter((id) => !indexIds.has(id));
  assert.deepEqual(unknown, [], "not-run.json lists IDs that index.json no longer has");
  for (const [id, reason] of Object.entries(notRun)) {
    assert.ok(typeof reason === "string" && reason.length > 0, `${id} is listed without a reason`);
  }
});

for (const entry of entries) {
  if (Object.hasOwn(notRun, entry.id)) {
    test(`${entry.id} is listed as not run, and does not pass`, async () => {
      const vector = loadVector(entry);
      let result;
      try {
        result = await verifyManifest(subject(vector), vector.context);
      } catch {
        return; // refused outright: certainly not passing
      }
      assert.notDeepEqual(
        differences(vector, result),
        [],
        `${entry.id} now passes; remove it from tests/not-run.json`,
      );
    });
    continue;
  }

  test(entry.id, async () => {
    const vector = loadVector(entry);
    assert.ok(!vector.revoke, `${entry.id} needs a revocation store; list it in not-run.json`);
    const result = await verifyManifest(subject(vector), vector.context);
    assert.deepEqual(differences(vector, result), [], `${entry.id}: ${vector.description}`);
  });
}
