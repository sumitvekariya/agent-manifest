// Runs the TypeScript verifier over differential/build/cases.json and compares
// each result with the reference's. Compared: the overall result, the three
// *_verified flags, every fields_verified entry and the mismatch field names.
//
// A difference is accepted only inside a class declared in compare.mjs, each
// of which is a check this version reports it cannot perform, and only when
// the result is exactly the one that class predicts from the reference's.
// Anything else, or a VALID from this verifier where the reference says
// otherwise, fails. controls.mjs checks that perturbed results are refused.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyManifest } from "../dist/index.js";
import { classify, compared, KNOWN } from "./compare.mjs";

const BUILD = new URL("./build/", import.meta.url);
const cases = JSON.parse(readFileSync(fileURLToPath(new URL("cases.json", BUILD)), "utf8"));

const counts = Object.fromEntries(KNOWN.map((k) => [k.name, 0]));
const unexpected = [];
let identical = 0;
for (const c of cases) {
  let ts;
  try {
    ts = compared(await verifyManifest(c.manifest, c.context));
  } catch (error) {
    ts = { error: `${error.name}: ${error.message}` };
  }
  const verdict = classify(c.id, c.py, ts);
  if (verdict.kind === "identical") {
    identical++;
  } else if (verdict.kind === "known") {
    counts[verdict.name]++;
  } else {
    unexpected.push({ id: c.id, why: verdict.why, reference: c.py, typescript: ts, expected: verdict.expected });
  }
}

const report = { cases: cases.length, identical, known: counts, unexpected };
writeFileSync(fileURLToPath(new URL("report.json", BUILD)), JSON.stringify(report, null, 2));
console.log(`cases: ${cases.length}`);
console.log(`identical: ${identical}`);
for (const k of KNOWN) {
  console.log(`known difference, ${k.name}: ${counts[k.name]}`);
}
console.log(`unexpected: ${unexpected.length}`);
for (const u of unexpected.slice(0, 20)) {
  console.log(`  ${u.id}: reference ${u.reference.error ?? u.reference.result}, typescript ${u.typescript.error ?? u.typescript.result}. ${u.why}`);
}
process.exit(unexpected.length === 0 ? 0 : 1);
