// Signs a manifest with the vectors' test key (Ed25519 seed 00..1f,
// python/tests/vectors/generate.py). The vectors' contexts trust its public
// half, so a test can change a signed member of a vector and still present a
// correctly signed manifest.

import { signingPreImage } from "../dist/index.js";

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const PKCS8_PREFIX = Uint8Array.from(Buffer.from("302e020100300506032b657004220420", "hex"));
const signingKey = await crypto.subtle.importKey(
  "pkcs8",
  Uint8Array.from([...PKCS8_PREFIX, ...SEED]),
  { name: "Ed25519" },
  false,
  ["sign"],
);

/** Sets `manifest.signature` to *block* with a fresh `signature_value`, and returns the manifest. */
export async function signWithTestKey(manifest, block) {
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signingKey, signingPreImage(manifest)));
  manifest.signature = { ...block, signature_value: Buffer.from(signature).toString("base64url") };
  return manifest;
}
