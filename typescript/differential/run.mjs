// Runs the TypeScript verifier over differential/build/cases.json and compares
// each result with the reference's. Compared: the overall result, the three
// *_verified flags, every fields_verified entry and the mismatch field names.
//
// A difference is accepted only when it falls in a class listed in KNOWN, each
// of which is a check this version reports it cannot perform. Anything else,
// or a VALID from this verifier where the reference says otherwise, fails.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyManifest } from "../dist/index.js";

const BUILD = new URL("./build/", import.meta.url);
const cases = JSON.parse(readFileSync(fileURLToPath(new URL("cases.json", BUILD)), "utf8"));

const KNOWN = [
  {
    name: "delegation chain not evaluated",
    reason: "AM-VEC-019 carries a signed delegation chain. This version reports any chain UNVERIFIABLE.",
    matches: (id) => id.startsWith("AM-VEC-019/"),
  },
  {
    name: "ML-DSA-65 not supported",
    reason:
      "The signature block names ML-DSA-65. A reference build with post-quantum support appraises it; this version reports UNVERIFIABLE, as a reference build without that support does.",
    matches: (id) => id.split("/")[1] === "alg-mldsa",
  },
];

const view = (r) =>
  JSON.stringify([r.result, r.signature_verified, r.attestation_verified, r.transparency_verified, r.fields, r.mismatch_fields]);

const counts = Object.fromEntries(KNOWN.map((k) => [k.name, 0]));
const unexpected = [];
let identical = 0;
for (const c of cases) {
  let ts;
  try {
    const r = await verifyManifest(c.manifest, c.context);
    ts = {
      result: r.result,
      signature_verified: r.signature_verified,
      attestation_verified: r.attestation_verified,
      transparency_verified: r.transparency_verified,
      fields: r.fields_verified,
      mismatch_fields: r.mismatch_details.map((d) => d.field).sort(),
    };
  } catch (error) {
    ts = { error: `${error.name}: ${error.message}` };
  }
  if (!ts.error && !c.py.error && view(ts) === view(c.py)) {
    identical++;
    continue;
  }
  const known = KNOWN.find((k) => k.matches(c.id));
  const unsafe = ts.result === "VALID" && c.py.result !== "VALID";
  if (known && !unsafe && !ts.error) {
    counts[known.name]++;
  } else {
    unexpected.push({ id: c.id, reference: c.py, typescript: ts });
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
  console.log(`  ${u.id}: reference ${u.reference.error ?? u.reference.result}, typescript ${u.typescript.error ?? u.typescript.result}`);
}
process.exit(unexpected.length === 0 ? 0 : 1);
