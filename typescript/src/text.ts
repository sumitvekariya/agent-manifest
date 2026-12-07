/** Small helpers for untrusted JSON-shaped input. */

/** Offset of the first unpaired UTF-16 surrogate in *value*, or -1. */
export function unpairedSurrogateAt(value: string): number {
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return i;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      return i;
    }
  }
  return -1;
}

/**
 * True for an object created by JSON.parse or an object literal: a prototype of
 * `Object.prototype` (from any realm) or `null`. Arrays, class instances, Maps,
 * Dates and the like are not JSON objects.
 */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as object | null;
  return proto === null || Object.getPrototypeOf(proto) === null;
}

/** An own member of a plain object, never an inherited one. */
export function own(object: Record<string, unknown>, name: string): unknown {
  return Object.hasOwn(object, name) ? object[name] : undefined;
}

const ENCODER = new TextEncoder();

export function utf8(value: string): Uint8Array {
  return ENCODER.encode(value);
}

/** True when *value* is a string of ASCII characters only. */
export function isAscii(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}
