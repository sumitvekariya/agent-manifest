/**
 * RFC 8785 JSON Canonicalization Scheme, as the Python reference applies it.
 *
 * Mirrors python/src/agent_manifest/_canonicalize.py:
 *
 * - Object members sort by the UTF-16 code units of their names (RFC 8785
 *   section 3.2.3). JavaScript string comparison is exactly that order.
 * - Strings escape U+0022, U+005C and U+0000 to U+001F and nothing else, with
 *   the short forms for backspace, tab, line feed, form feed and carriage
 *   return (RFC 8785 section 3.2.2.2). No Unicode normalization.
 * - Numbers use the ECMAScript Number-to-String form (RFC 8785 section
 *   3.2.2.3), which is what `String(number)` produces; negative zero is `0`.
 * - With `excludeNone` (the default, spec section 2.3) an object member whose
 *   value is `null` is left out, at every depth. A `null` inside an array
 *   stays.
 * - A value nested more than 64 levels below the root is refused, as the
 *   reference refuses it.
 *
 * Refused with a CanonicalizationError:
 *
 * - an integer-valued number outside -(2**53 - 1) to 2**53 - 1. The reference
 *   refuses such integers. JavaScript cannot tell an integer from an
 *   integer-valued float, so this also refuses floats the reference accepts,
 *   such as 1e21; see tests/canonicalize.test.mjs;
 * - NaN and the infinities;
 * - a string or member name holding an unpaired surrogate;
 * - anything that is not JSON data: undefined, functions, symbols, bigints,
 *   class instances, array holes, and symbol-keyed members.
 */

import { isPlainObject, unpairedSurrogateAt, utf8 } from "./text.js";

export class CanonicalizationError extends Error {
  override name = "CanonicalizationError";
}

export interface CanonicalizeOptions {
  /** Leave out object members whose value is null. Default true. */
  excludeNone?: boolean;
}

/** The widest integer range RFC 8785 serializes without collisions. */
export const MAX_SAFE_INTEGER = 9007199254740991;

/** The reference's nesting bound (DOS-006 in _canonicalize.py). */
export const MAX_DEPTH = 64;

const SHORT_ESCAPES: Record<number, string> = {
  0x08: "\\b",
  0x09: "\\t",
  0x0a: "\\n",
  0x0c: "\\f",
  0x0d: "\\r",
  0x22: '\\"',
  0x5c: "\\\\",
};

function quote(value: string): string {
  if (unpairedSurrogateAt(value) !== -1) {
    throw new CanonicalizationError("lone UTF-16 surrogate is not valid I-JSON / RFC 8785");
  }
  let out = '"';
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit < 0x20 || unit === 0x22 || unit === 0x5c) {
      out += value.slice(start, i);
      out += SHORT_ESCAPES[unit] ?? `\\u00${unit.toString(16).padStart(2, "0")}`;
      start = i + 1;
    }
  }
  return `${out}${value.slice(start)}"`;
}

function number(value: number): string {
  if (!Number.isFinite(value)) {
    throw new CanonicalizationError(`RFC 8785 does not permit NaN or Infinity (${String(value)})`);
  }
  if (Number.isInteger(value) && Math.abs(value) > MAX_SAFE_INTEGER) {
    throw new CanonicalizationError(
      `integer ${String(value)} is outside the safe integer domain RFC 8785 can serialize ` +
        `(+/-${MAX_SAFE_INTEGER}): distinct integers past that bound share one canonical form`,
    );
  }
  return Object.is(value, -0) ? "0" : String(value);
}

function serialize(value: unknown, excludeNone: boolean, depth: number, parts: string[]): void {
  if (depth > MAX_DEPTH) {
    throw new CanonicalizationError(`JSON nesting depth exceeds maximum of ${MAX_DEPTH}`);
  }
  if (value === null) {
    parts.push("null");
    return;
  }
  switch (typeof value) {
    case "boolean":
      parts.push(value ? "true" : "false");
      return;
    case "number":
      parts.push(number(value));
      return;
    case "string":
      parts.push(quote(value));
      return;
    case "object":
      break;
    default:
      throw new CanonicalizationError(`a ${typeof value} is not JSON-serializable under RFC 8785`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalizationError("JSON object key of type symbol is not a string under RFC 8785");
  }
  if (Array.isArray(value)) {
    parts.push("[");
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i)) {
        throw new CanonicalizationError(`array hole at index ${i} is not JSON-serializable`);
      }
      if (i > 0) {
        parts.push(",");
      }
      serialize(value[i], excludeNone, depth + 1, parts);
    }
    parts.push("]");
    return;
  }
  if (!isPlainObject(value)) {
    throw new CanonicalizationError("only plain JSON objects and arrays are JSON-serializable under RFC 8785");
  }
  const names = Object.keys(value);
  // Every name is checked, including those whose null value is about to be
  // left out, as the reference does.
  for (const name of names) {
    if (unpairedSurrogateAt(name) !== -1) {
      throw new CanonicalizationError("lone UTF-16 surrogate is not valid I-JSON / RFC 8785");
    }
  }
  names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  parts.push("{");
  let first = true;
  for (const name of names) {
    const member = value[name];
    if (excludeNone && member === null) {
      continue;
    }
    if (!first) {
      parts.push(",");
    }
    first = false;
    parts.push(quote(name), ":");
    serialize(member, excludeNone, depth + 1, parts);
  }
  parts.push("}");
}

/** The RFC 8785 text of *value*. */
export function canonicalJson(value: unknown, options: CanonicalizeOptions = {}): string {
  const parts: string[] = [];
  serialize(value, options.excludeNone ?? true, 0, parts);
  return parts.join("");
}

/** The RFC 8785 bytes of *value*: UTF-8, no trailing newline. */
export function canonicalize(value: unknown, options: CanonicalizeOptions = {}): Uint8Array {
  return utf8(canonicalJson(value, options));
}

function subtle(): SubtleCrypto {
  const value = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
  if (value === undefined) {
    throw new Error("this runtime exposes no WebCrypto (globalThis.crypto.subtle)");
  }
  return value;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest("SHA-256", data as Uint8Array<ArrayBuffer>));
}

export function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

/** Canonicalize *value* and return `"sha256:<64 hex>"`. */
export async function canonicalHash(
  value: unknown,
  options: CanonicalizeOptions & { algorithm?: string } = {},
): Promise<string> {
  const algorithm = options.algorithm ?? "sha256";
  if (algorithm === "shake256") {
    throw new CanonicalizationError(
      "shake256 is not supported by this verifier: WebCrypto has no SHAKE256",
    );
  }
  if (algorithm !== "sha256") {
    throw new CanonicalizationError(`Unsupported algorithm ${JSON.stringify(algorithm)}. Use 'sha256'.`);
  }
  return `sha256:${hex(await sha256(canonicalize(value, options)))}`;
}
