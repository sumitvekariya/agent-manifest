// The comparison the differential run applies, kept apart from run.mjs so that
// tests/differential.test.mjs and controls.mjs can exercise it without a corpus.
//
// A result here is the compared part of a verifier result: the overall result,
// the three *_verified flags, every fields_verified entry and the sorted
// mismatch field names. A side that raised is { error } instead.

/** The compared part of a VerificationResult from this verifier. */
export function compared(r) {
  return {
    result: r.result,
    signature_verified: r.signature_verified,
    attestation_verified: r.attestation_verified,
    transparency_verified: r.transparency_verified,
    fields: r.fields_verified,
    mismatch_fields: r.mismatch_details.map((d) => d.field).sort(),
  };
}

export const view = (r) =>
  JSON.stringify([r.result, r.signature_verified, r.attestation_verified, r.transparency_verified, r.fields, r.mismatch_fields]);

const without = (list, item) => list.filter((entry) => entry !== item);

// The classes in which this verifier may differ from the reference. Each is a
// check this version reports it cannot perform. `expect` turns the reference's
// result into the exact result this verifier must return for a case in the
// class; classify() then compares every member, so a difference the gap does
// not predict is not excused by the case being in the class.
export const KNOWN = [
  {
    name: "delegation chain not evaluated",
    reason: "AM-VEC-019 carries a signed delegation chain. This version reports any chain UNVERIFIABLE.",
    applies: (id) => id.startsWith("AM-VEC-019/"),
    // Where the reference evaluated the chain, this verifier reports it
    // UNVERIFIABLE and records no mismatch for it. The overall result follows
    // the order at the end of src/verify.ts: a remaining mismatch, then a
    // missing signature, then UNVERIFIABLE, which comes before INCOMPLETE,
    // ATTESTATION_UNAVAILABLE and VALID.
    expect(reference) {
      const chain = reference.fields.delegation_chain;
      if (chain !== "VALID" && chain !== "INVALID") {
        return reference;
      }
      const mismatch_fields = without(reference.mismatch_fields, "delegation_chain");
      let result = "UNVERIFIABLE";
      if (mismatch_fields.length > 0) {
        result = "MISMATCH";
      } else if (reference.result === "SIGNATURE_MISSING") {
        result = "SIGNATURE_MISSING";
      }
      return { ...reference, result, fields: { ...reference.fields, delegation_chain: "UNVERIFIABLE" }, mismatch_fields };
    },
  },
  {
    name: "ML-DSA-65 not supported",
    reason:
      "The signature block names ML-DSA-65. A reference build with post-quantum support appraises it; this version reports UNVERIFIABLE, as a reference build without that support does.",
    applies: (id) => id.split("/")[1] === "alg-mldsa",
    // The reference appraises the signature and records a mismatch for it.
    // This verifier records none, and is UNVERIFIABLE when that was the only
    // mismatch.
    expect(reference) {
      if (!reference.mismatch_fields.includes("signature")) {
        return reference;
      }
      const mismatch_fields = without(reference.mismatch_fields, "signature");
      return { ...reference, result: mismatch_fields.length > 0 ? reference.result : "UNVERIFIABLE", mismatch_fields };
    },
  },
];

/**
 * How this verifier's result for case *id* stands against the reference's:
 * `identical`, `known` (exactly the difference its class predicts, counted
 * under the first class that applies) or `unexpected`.
 */
export function classify(id, reference, typescript) {
  if (reference.error || typescript.error) {
    return { kind: "unexpected", why: "The reference or the TypeScript verifier stopped with an error." };
  }
  if (view(typescript) === view(reference)) {
    return { kind: "identical" };
  }
  // Implied by the comparison below; kept as its own check because it is the
  // one difference that must never pass.
  if (typescript.result === "VALID" && reference.result !== "VALID") {
    return { kind: "unexpected", why: "The TypeScript verifier returned VALID, but the reference did not return VALID." };
  }
  const classes = KNOWN.filter((k) => k.applies(id));
  if (classes.length === 0) {
    return { kind: "unexpected", why: "The results are different, and this case is not in a declared class." };
  }
  const expected = classes.reduce((result, k) => k.expect(result), reference);
  if (view(typescript) === view(expected)) {
    return { kind: "known", name: classes[0].name };
  }
  const predicts = classes.length === 1 ? "the declared class predicts" : "the declared classes predict";
  const names = classes.map((k) => k.name).join(", ");
  return {
    kind: "unexpected",
    why: `The TypeScript verifier did not return the result that ${predicts} (${names}).`,
    expected,
  };
}
