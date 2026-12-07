/**
 * Ed25519 over WebCrypto, with the reference's key and signature checks.
 *
 * Mirrors `_signing.Ed25519Verifier`: a public key must be 32 bytes and not one
 * of the eight small-order points (CRYPTO-005), and a signature must be 64
 * bytes before it reaches the platform (SIGN-001). Node.js verifies through
 * OpenSSL, as the reference's `cryptography` does, so both apply the same
 * cofactorless equation.
 */

import { decodeBase64url } from "./base64url.js";
import { hex } from "./jcs.js";

const SMALL_ORDER_POINTS = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]);

/** A key or encoding the reference would refuse with ValueError. */
export class MalformedError extends Error {
  override name = "MalformedError";
}

function subtle(): SubtleCrypto {
  const value = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
  if (value === undefined) {
    throw new Error("this runtime exposes no WebCrypto (globalThis.crypto.subtle)");
  }
  return value;
}

/**
 * Verify an Ed25519 signature given as base64url text.
 *
 * Returns `true` or `false` for a signature that does or does not verify, and
 * throws MalformedError for a key or signature encoding the reference refuses
 * before verifying.
 */
export async function verifyEd25519(
  publicKeyB64: unknown,
  signatureB64: unknown,
  message: Uint8Array,
): Promise<boolean> {
  const publicKey = decodeBase64url(publicKeyB64);
  if (publicKey === null) {
    throw new MalformedError("public key is not canonical unpadded base64url");
  }
  if (publicKey.length !== 32 || SMALL_ORDER_POINTS.has(hex(publicKey))) {
    throw new MalformedError(
      "Invalid Ed25519 public key: key is a small-order subgroup element (torsion point) and MUST be rejected.",
    );
  }
  const signature = decodeBase64url(signatureB64);
  if (signature === null) {
    throw new MalformedError("signature is not canonical unpadded base64url");
  }
  if (signature.length !== 64) {
    return false;
  }
  let key: CryptoKey;
  try {
    key = await subtle().importKey("raw", publicKey as Uint8Array<ArrayBuffer>, { name: "Ed25519" }, false, ["verify"]);
  } catch (error) {
    throw new MalformedError("public key is not an Ed25519 key this runtime accepts", { cause: error });
  }
  try {
    return await subtle().verify(
      { name: "Ed25519" },
      key,
      signature as Uint8Array<ArrayBuffer>,
      message as Uint8Array<ArrayBuffer>,
    );
  } catch {
    return false;
  }
}
