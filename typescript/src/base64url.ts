/**
 * base64url without padding, decoded as `_signing._b64url_decode` decodes it:
 * the URL-safe alphabet only, no `=`, a length that is not 1 more than a
 * multiple of 4, and zero unused trailing bits, so one byte string has exactly
 * one accepted spelling.
 */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const DECODE = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < ALPHABET.length; i++) {
    table[ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

/** Decode *value*, or return `null` when it is not canonical unpadded base64url. */
export function decodeBase64url(value: unknown): Uint8Array | null {
  if (typeof value !== "string" || value.length % 4 === 1) {
    return null;
  }
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 128 || DECODE[unit] === -1) {
      return null;
    }
  }
  const rest = value.length % 4;
  if (rest !== 0) {
    const last = DECODE[value.charCodeAt(value.length - 1)] as number;
    if ((last & (rest === 2 ? 0b1111 : 0b11)) !== 0) {
      return null;
    }
  }
  const out = new Uint8Array(Math.floor((value.length * 3) / 4));
  let buffer = 0;
  let bits = 0;
  let index = 0;
  for (let i = 0; i < value.length; i++) {
    buffer = ((buffer << 6) | (DECODE[value.charCodeAt(i)] as number)) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[index++] = (buffer >> bits) & 0xff;
    }
  }
  return out;
}
