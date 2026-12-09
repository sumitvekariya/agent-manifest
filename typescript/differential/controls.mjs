// Negative controls for the differential comparison, on the real corpus.
//
// run.mjs accepts a difference from the reference inside two declared classes.
// Each control here takes one such case, checks that this verifier's result is
// accepted as it stands, changes one member of that result, and requires the
// comparison to refuse it. A change that is still accepted means a regression
// of that kind could pass run.mjs unnoticed; this script then exits 1.
//
// Run after generate_cases.py, from typescript/:  node differential/controls.mjs

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyManifest } from "../dist/index.js";
import { classify, compared } from "./compare.mjs";

const cases = JSON.parse(readFileSync(fileURLToPath(new URL("./build/cases.json", import.meta.url)), "utf8"));

const flip = (member) => (r) => ({ ...r, [member]: !r[member] });
const withField = (name, value) => (r) => ({ ...r, fields: { ...r.fields, [name]: value } });

const CONTROLS = [
  // The perturbation from the review of 49da90a on agentrust-io/agent-manifest#482.
  { id: "AM-VEC-019/none/as-is", change: "The control sets signature_verified to the opposite value.", perturb: flip("signature_verified") },
  { id: "AM-VEC-019/none/as-is", change: "The control sets fields.system_prompt to MISMATCH.", perturb: withField("system_prompt", "MISMATCH") },
  { id: "AM-VEC-019/none/as-is", change: "The control sets result to VALID. The reference result is also VALID.", perturb: (r) => ({ ...r, result: "VALID" }) },
  { id: "AM-VEC-019/none/level1", change: "The control sets result to VALID. The reference result is INCOMPLETE.", perturb: (r) => ({ ...r, result: "VALID" }) },
  { id: "AM-VEC-019/drop-issuer/as-is", change: "The control removes all entries from mismatch_fields.", perturb: (r) => ({ ...r, mismatch_fields: [] }) },
  { id: "AM-VEC-019/alg-mldsa/as-is", change: "The control sets transparency_verified to the opposite value.", perturb: flip("transparency_verified") },
  { id: "AM-VEC-001/alg-mldsa/as-is", change: "The control sets attestation_verified to the opposite value.", perturb: flip("attestation_verified") },
  {
    id: "AM-VEC-001/alg-mldsa/as-is",
    change: "The control adds system_prompt to mismatch_fields.",
    perturb: (r) => ({ ...r, mismatch_fields: [...r.mismatch_fields, "system_prompt"].sort() }),
  },
  { id: "AM-VEC-001/alg-mldsa/enforce-hitl", change: "The control sets fields.hitl_record to APPROVED.", perturb: withField("hitl_record", "APPROVED") },
];

let failed = 0;
for (const control of CONTROLS) {
  const found = cases.find((c) => c.id === control.id);
  if (!found) {
    console.log(`FAIL  ${control.id}: The corpus does not contain this case.`);
    failed++;
    continue;
  }
  const ts = compared(await verifyManifest(found.manifest, found.context));
  // The case must be one the run accepts as a declared difference; otherwise
  // the control would not exercise an exception.
  const asItStands = classify(found.id, found.py, ts).kind;
  if (asItStands !== "known") {
    console.log(`FAIL  ${control.id}: The unchanged result is not a known difference. The comparison classified it as "${asItStands}".`);
    failed++;
    continue;
  }
  const perturbed = classify(found.id, found.py, control.perturb(ts)).kind;
  if (perturbed === "unexpected") {
    console.log(`PASS  ${control.id}: ${control.change} The comparison refused the changed result.`);
  } else {
    console.log(`FAIL  ${control.id}: ${control.change} The comparison accepted the changed result and classified it as "${perturbed}".`);
    failed++;
  }
}

console.log(`Controls: ${CONTROLS.length}. Failed controls: ${failed}.`);
process.exit(failed === 0 ? 0 : 1);
