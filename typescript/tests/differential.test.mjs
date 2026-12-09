// The comparison behind the differential run (differential/compare.mjs).
//
// The run accepts a difference from the reference only inside two declared
// classes. These tests pin what "inside" means: the exact result each
// capability gap predicts, with every other member still compared. The results
// are written by hand in the shape of real corpus cases, so this file needs
// neither Python nor differential/build/cases.json.

import { test } from "node:test";
import assert from "node:assert/strict";

import { classify, compared } from "../differential/compare.mjs";

const DELEGATION = "delegation chain not evaluated";
const MLDSA = "ML-DSA-65 not supported";

/** A compared result shaped like AM-VEC-001/none/as-is; *changes* override it. */
function result({ fields = {}, ...changes } = {}) {
  return {
    result: "VALID",
    signature_verified: true,
    attestation_verified: false,
    transparency_verified: false,
    fields: {
      system_prompt: "MATCH",
      policy_bundle: "MATCH",
      tool_manifest: "NOT_BOUND",
      model_identity: "MATCH",
      rag_corpus: "NOT_BOUND",
      memory_baseline: "NOT_BOUND",
      decision_trace: "NOT_BOUND",
      supply_chain: "NOT_BOUND",
      delegation_chain: "NOT_PRESENT",
      hitl_record: "NOT_REQUIRED",
      ...fields,
    },
    mismatch_fields: [],
    ...changes,
  };
}

// AM-VEC-019/none/as-is: the reference evaluates the chain, this verifier does not.
const chainValid = () => result({ fields: { delegation_chain: "VALID" } });
const chainUnverifiable = (changes = {}) =>
  result({ result: "UNVERIFIABLE", ...changes, fields: { delegation_chain: "UNVERIFIABLE", ...changes.fields } });

// AM-VEC-001/alg-mldsa/as-is: the reference appraises the signature and finds a mismatch.
const signatureMismatch = (others = []) =>
  result({ result: "MISMATCH", signature_verified: false, mismatch_fields: [...others, "signature"].sort() });
const signatureNotAppraised = (changes = {}) =>
  result({ result: "UNVERIFIABLE", signature_verified: false, ...changes });

test("compared() takes the members the run compares from a verifier result", () => {
  const verifierResult = {
    result: "MISMATCH",
    signature_verified: true,
    attestation_verified: false,
    transparency_verified: false,
    fields_verified: { system_prompt: "MISMATCH" },
    mismatch_details: [{ field: "system_prompt" }, { field: "hitl_record" }],
    warnings: ["not compared"],
  };
  assert.deepEqual(compared(verifierResult), {
    result: "MISMATCH",
    signature_verified: true,
    attestation_verified: false,
    transparency_verified: false,
    fields: { system_prompt: "MISMATCH" },
    mismatch_fields: ["hitl_record", "system_prompt"],
  });
});

test("equal results are identical, inside a class or outside", () => {
  assert.deepEqual(classify("AM-VEC-001/none/as-is", result(), result()), { kind: "identical" });
  assert.deepEqual(classify("AM-VEC-019/issuer-null/as-is", result(), result()), { kind: "identical" });
});

// --- Delegation: what the gap predicts.

test("a chain the reference evaluated and this verifier reports UNVERIFIABLE is the delegation difference", () => {
  assert.deepEqual(classify("AM-VEC-019/none/as-is", chainValid(), chainUnverifiable()), { kind: "known", name: DELEGATION });
});

for (const outranked of ["VALID", "INCOMPLETE", "ATTESTATION_UNAVAILABLE", "UNVERIFIABLE"]) {
  test(`delegation: the reference's ${outranked} is UNVERIFIABLE here`, () => {
    const reference = result({ result: outranked, fields: { delegation_chain: "VALID" } });
    assert.equal(classify("AM-VEC-019/none/as-is", reference, chainUnverifiable()).kind, "known");
  });
}

test("delegation: a mismatch on the chain alone is UNVERIFIABLE here, with no mismatch", () => {
  const reference = result({ result: "MISMATCH", fields: { delegation_chain: "INVALID" }, mismatch_fields: ["delegation_chain"] });
  assert.equal(classify("AM-VEC-019/drop-issuer/no-keys", reference, chainUnverifiable()).kind, "known");
});

test("delegation: another mismatch keeps the result MISMATCH", () => {
  const reference = result({
    result: "MISMATCH",
    signature_verified: false,
    fields: { delegation_chain: "INVALID" },
    mismatch_fields: ["delegation_chain", "signature.issuer"],
  });
  const here = chainUnverifiable({ result: "MISMATCH", signature_verified: false, mismatch_fields: ["signature.issuer"] });
  assert.equal(classify("AM-VEC-019/drop-issuer/as-is", reference, here).kind, "known");
});

test("delegation: a missing signature stays SIGNATURE_MISSING", () => {
  const reference = result({ result: "SIGNATURE_MISSING", signature_verified: false, fields: { delegation_chain: "VALID" } });
  const here = chainUnverifiable({ result: "SIGNATURE_MISSING", signature_verified: false });
  assert.equal(classify("AM-VEC-019/no-signature/as-is", reference, here).kind, "known");
});

// --- ML-DSA-65: what the gap predicts.

test("ML-DSA-65: a signature mismatch alone is UNVERIFIABLE here, with no mismatch", () => {
  assert.deepEqual(classify("AM-VEC-001/alg-mldsa/as-is", signatureMismatch(), signatureNotAppraised()), { kind: "known", name: MLDSA });
});

test("ML-DSA-65: another mismatch keeps the result MISMATCH", () => {
  const here = signatureNotAppraised({ result: "MISMATCH", mismatch_fields: ["hitl_record"] });
  assert.equal(classify("AM-VEC-001/alg-mldsa/enforce-hitl", signatureMismatch(["hitl_record"]), here).kind, "known");
});

test("a case in both classes must show both differences, and counts under the first", () => {
  const reference = result({ ...signatureMismatch(), fields: { delegation_chain: "VALID" } });
  const here = chainUnverifiable({ signature_verified: false });
  assert.deepEqual(classify("AM-VEC-019/alg-mldsa/as-is", reference, here), { kind: "known", name: DELEGATION });
});

// --- Refusals: a difference the gap does not predict is unexpected, in a class or not.

test("the reviewer's control: signature_verified flipped inside the delegation class is unexpected", () => {
  const here = chainUnverifiable({ signature_verified: false });
  assert.equal(classify("AM-VEC-019/none/as-is", chainValid(), here).kind, "unexpected");
});

test("an unrelated fields entry that differs inside a class is unexpected", () => {
  const here = chainUnverifiable({ fields: { system_prompt: "MISMATCH" } });
  assert.equal(classify("AM-VEC-019/none/as-is", chainValid(), here).kind, "unexpected");
});

test("an extra mismatch field inside a class is unexpected", () => {
  const here = signatureNotAppraised({ result: "MISMATCH", mismatch_fields: ["system_prompt"] });
  assert.equal(classify("AM-VEC-001/alg-mldsa/as-is", signatureMismatch(), here).kind, "unexpected");
});

test("a mismatch field the gap does not explain, dropped inside a class, is unexpected", () => {
  assert.equal(
    classify("AM-VEC-001/alg-mldsa/enforce-hitl", signatureMismatch(["hitl_record"]), signatureNotAppraised()).kind,
    "unexpected",
  );
});

test("attestation_verified flipped inside a class is unexpected", () => {
  const here = signatureNotAppraised({ attestation_verified: true });
  assert.equal(classify("AM-VEC-001/alg-mldsa/as-is", signatureMismatch(), here).kind, "unexpected");
});

test("transparency_verified flipped inside a class is unexpected", () => {
  const here = chainUnverifiable({ transparency_verified: true });
  assert.equal(classify("AM-VEC-019/none/as-is", chainValid(), here).kind, "unexpected");
});

test("the result left at the reference's VALID, with the chain UNVERIFIABLE, is unexpected", () => {
  const here = chainUnverifiable({ result: "VALID" });
  assert.equal(classify("AM-VEC-019/none/as-is", chainValid(), here).kind, "unexpected");
});

test("UNVERIFIABLE where a remaining mismatch decides the result is unexpected", () => {
  const here = signatureNotAppraised({ mismatch_fields: ["hitl_record"] });
  assert.equal(classify("AM-VEC-001/alg-mldsa/enforce-hitl", signatureMismatch(["hitl_record"]), here).kind, "unexpected");
});

test("a chain the reference did not evaluate predicts no difference", () => {
  const reference = result({ result: "MISMATCH", signature_verified: false, mismatch_fields: ["schema:issuer"] });
  const here = chainUnverifiable({ signature_verified: false });
  assert.equal(classify("AM-VEC-019/issuer-null/as-is", reference, here).kind, "unexpected");
});

test("an ML-DSA-65 case with no signature mismatch in the reference predicts no difference", () => {
  const reference = signatureNotAppraised();
  const here = signatureNotAppraised({ fields: { policy_bundle: "MISMATCH" } });
  assert.equal(classify("AM-VEC-001/alg-mldsa/no-keys", reference, here).kind, "unexpected");
});

test("the delegation difference on a case outside AM-VEC-019 is unexpected", () => {
  assert.equal(classify("AM-VEC-001/none/as-is", chainValid(), chainUnverifiable()).kind, "unexpected");
});

test("the ML-DSA-65 difference on a case that is not alg-mldsa is unexpected", () => {
  assert.equal(classify("AM-VEC-001/none/as-is", signatureMismatch(), signatureNotAppraised()).kind, "unexpected");
});

test("VALID here where the reference is not VALID is unexpected, inside a class too", () => {
  const reference = result({ result: "INCOMPLETE", fields: { delegation_chain: "VALID" } });
  const here = result({ fields: { delegation_chain: "UNVERIFIABLE" } });
  assert.equal(classify("AM-VEC-019/none/level1", reference, here).kind, "unexpected");
});

test("an error on either side is unexpected, inside a class too", () => {
  const error = { error: "TypeError: not a manifest" };
  assert.equal(classify("AM-VEC-019/none/as-is", chainValid(), error).kind, "unexpected");
  assert.equal(classify("AM-VEC-019/none/as-is", error, chainUnverifiable()).kind, "unexpected");
  assert.equal(classify("AM-VEC-019/none/as-is", error, error).kind, "unexpected");
});

// --- What the report needs.

test("an unexpected verdict inside a class carries the result that was expected", () => {
  const verdict = classify("AM-VEC-019/none/as-is", chainValid(), chainUnverifiable({ signature_verified: false }));
  assert.deepEqual(verdict.expected, chainUnverifiable());
});

test("classifying does not change the reference result", () => {
  const reference = result({ ...signatureMismatch(), fields: { delegation_chain: "VALID" } });
  const before = structuredClone(reference);
  classify("AM-VEC-019/alg-mldsa/as-is", reference, chainUnverifiable({ signature_verified: false }));
  assert.deepEqual(reference, before);
});
