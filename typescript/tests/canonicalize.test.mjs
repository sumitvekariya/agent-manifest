// RFC 8785 canonicalization: a port of python/tests/test_canonicalize.py.
//
// Every Python test has one test here, under the same name, so a reviewer can
// read the two files side by side. These are the #322 regression cases (UTF-16
// key order, ECMAScript number formatting, the safe-integer bound, no
// normalization, the escape set) plus the rest of that file.
//
// Two places cannot be a straight port, and each says why where it occurs:
//
// - JavaScript has one number type. Python separates int from float, so it
//   refuses the integer 2**53 and accepts the float 1e16. After JSON.parse the
//   two are the same kind of value, and this canonicalizer refuses every
//   integer-valued number outside +/-(2**53 - 1), as trace-spec's TypeScript
//   verifier does. Five float cases from the Python suite are therefore refused
//   here, and are asserted as refusals.
// - A JavaScript object key is always a string, so the non-string-key test is
//   ported as its nearest JavaScript equivalent, a symbol-keyed member.

import { test } from "node:test";
import assert from "node:assert/strict";

import { canonicalHash, canonicalize, CanonicalizationError } from "../dist/index.js";

const decode = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);
const canon = (value, options) => decode(canonicalize(value, options));
const refuses = (fn, pattern) =>
  assert.throws(fn, (error) => error instanceof CanonicalizationError && pattern.test(error.message));

// ---------------------------------------------------------------------------
// Spec Appendix D test vector
// ---------------------------------------------------------------------------

const APPENDIX_D_INPUT = {
  version: "0.1",
  issued_at: "2026-06-23T09:00:00Z",
  agent_id: "spiffe://trust.example/agent/kyc/prod-001",
};
const APPENDIX_D_CANONICAL =
  '{"agent_id":"spiffe://trust.example/agent/kyc/prod-001"' +
  ',"issued_at":"2026-06-23T09:00:00Z","version":"0.1"}';
const APPENDIX_D_SHA256 = "b83293348255f4427dc030478f354b83f4f82662223be0926ad9f2db946b5319";

test("test_appendix_d_canonical_form", () => {
  assert.equal(canon(APPENDIX_D_INPUT), APPENDIX_D_CANONICAL);
});

test("test_appendix_d_sha256", async () => {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(APPENDIX_D_CANONICAL)),
  );
  assert.equal(Buffer.from(digest).toString("hex"), APPENDIX_D_SHA256);
});

test("test_appendix_d_canonical_hash", async () => {
  assert.equal(await canonicalHash(APPENDIX_D_INPUT), `sha256:${APPENDIX_D_SHA256}`);
});

// ---------------------------------------------------------------------------
// Key ordering
// ---------------------------------------------------------------------------

test("test_keys_sorted_lexicographic", () => {
  assert.equal(canon({ z: 1, a: 2, m: 3 }), '{"a":2,"m":3,"z":1}');
});

test("test_nested_keys_sorted", () => {
  assert.equal(canon({ b: { y: 1, x: 2 }, a: 0 }), '{"a":0,"b":{"x":2,"y":1}}');
});

test("test_unicode_key_ordering", () => {
  // U+00E9 sorts after "e".
  assert.equal(canon({ "é": 1, e: 2 }), '{"e":2,"é":1}');
});

// ---------------------------------------------------------------------------
// Whitespace
// ---------------------------------------------------------------------------

test("test_no_whitespace", () => {
  const out = canon({ a: 1, b: [1, 2, 3] });
  assert.ok(!out.includes(" ") && !out.includes("\n") && !out.includes("\t"));
});

// ---------------------------------------------------------------------------
// Null handling (spec section 4.3)
// ---------------------------------------------------------------------------

test("test_null_excluded_by_default", () => {
  assert.equal(canon({ a: 1, b: null, c: 3 }), '{"a":1,"c":3}');
});

test("test_null_included_when_opted_in", () => {
  assert.equal(canon({ a: 1, b: null }, { excludeNone: false }), '{"a":1,"b":null}');
});

test("test_nested_null_excluded", () => {
  assert.equal(canon({ outer: { present: 1, absent: null } }), '{"outer":{"present":1}}');
});

// ---------------------------------------------------------------------------
// Boolean serialization
// ---------------------------------------------------------------------------

test("test_boolean_true", () => {
  assert.equal(canon({ v: true }), '{"v":true}');
});

test("test_boolean_false", () => {
  assert.equal(canon({ v: false }), '{"v":false}');
});

test("test_bool_not_confused_with_int", () => {
  assert.equal(canon({ a: true, b: 1 }), '{"a":true,"b":1}');
});

// ---------------------------------------------------------------------------
// String escaping
// ---------------------------------------------------------------------------

test("test_null_byte_escaped", () => {
  assert.equal(canon({ v: "\u0000" }), '{"v":"\\u0000"}');
});

test("test_unit_separator_escaped", () => {
  assert.equal(canon({ v: "\u001f" }), '{"v":"\\u001f"}');
});

test("test_backslash_escaped", () => {
  assert.equal(canon({ v: "\\" }), '{"v":"\\\\"}');
});

test("test_double_quote_escaped", () => {
  assert.equal(canon({ v: '"' }), '{"v":"\\""}');
});

test("test_tab_newline_escaped", () => {
  assert.equal(canon({ v: "\t\n" }), '{"v":"\\t\\n"}');
});

test("test_escapes_exactly_the_ecmascript_set_and_no_more", () => {
  assert.equal(canon({ v: " " }), '{"v":" "}');
  assert.equal(canon({ v: " " }), '{"v":" "}');
  assert.equal(canon({ v: "\u007f" }), '{"v":"\u007f"}');
  assert.equal(canon({ v: "\u009f" }), '{"v":"\u009f"}');
  assert.equal(canon({ v: "\u001f" }), '{"v":"\\u001f"}');
  assert.equal(canon({ v: " " }), '{"v":" "}');
});

test("test_regular_unicode_verbatim", () => {
  assert.equal(canon({ v: "é" }), '{"v":"é"}');
});

// ---------------------------------------------------------------------------
// Normalization: the canonicalizer must not do any
// ---------------------------------------------------------------------------

test("test_does_not_normalize_values", () => {
  const precomposed = "café";
  const decomposed = "café";
  assert.notEqual(canon({ v: precomposed }), canon({ v: decomposed }));
  assert.deepEqual(
    canonicalize({ v: decomposed }),
    new Uint8Array([...Buffer.from('{"v":"cafe'), 0xcc, 0x81, ...Buffer.from('"}')]),
  );
});

test("test_does_not_normalize_keys_into_a_duplicate", () => {
  const doc = { "café": 1, "café": 2 };
  const out = canon(doc);
  assert.deepEqual(JSON.parse(out), doc);
  assert.equal(out, '{"café":1,"café":2}');
});

// ---------------------------------------------------------------------------
// Integer domain
// ---------------------------------------------------------------------------

test("test_rejects_integers_outside_the_safe_domain", () => {
  // 2**53 + 1 is not a JavaScript number: the literal reads as 2**53. That is
  // the collision the bound exists to prevent, and why it is refused here.
  for (const n of [2 ** 53, -(2 ** 53), 2 ** 53 + 1, 1e30]) {
    refuses(() => canonicalize({ v: n }), /safe integer domain/);
  }
});

test("test_accepts_the_safe_domain_boundary", () => {
  assert.equal(canon({ v: 2 ** 53 - 1 }), '{"v":9007199254740991}');
  assert.equal(canon({ v: -(2 ** 53 - 1) }), '{"v":-9007199254740991}');
});

// ---------------------------------------------------------------------------
// Arrays
// ---------------------------------------------------------------------------

test("test_array_order_preserved", () => {
  assert.equal(canon([3, 1, 2]), "[3,1,2]");
});

test("test_nested_array", () => {
  assert.equal(canon([[1, 2], [3, 4]]), "[[1,2],[3,4]]");
});

test("test_empty_array", () => {
  assert.equal(canon([]), "[]");
});

test("test_empty_object", () => {
  assert.equal(canon({}), "{}");
});

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

test("test_integer", () => {
  assert.equal(canon({ v: 42 }), '{"v":42}');
});

test("test_negative_integer", () => {
  assert.equal(canon({ v: -7 }), '{"v":-7}');
});

test("test_float_integer_value_no_decimal", () => {
  // Python passes the float 1.0. JSON.parse("1.0") is the number 1.
  assert.equal(canon({ v: JSON.parse("1.0") }), '{"v":1}');
});

test("test_float_nan_raises", () => {
  refuses(() => canonicalize({ v: NaN }), /NaN/);
});

test("test_float_infinity_raises", () => {
  refuses(() => canonicalize({ v: Infinity }), /Infinity/);
});

// ---------------------------------------------------------------------------
// Number formatting follows ECMA-262 Number::toString (RFC 8785 3.2.2.3)
// ---------------------------------------------------------------------------

const ECMASCRIPT_CASES = [
  [1e-6, "0.000001"],
  [1e-7, "1e-7"],
  [5e-8, "5e-8"],
  [-1e-7, "-1e-7"],
  [1e15, "1000000000000000"],
  [0.0, "0"],
  [-0.0, "0"],
];

// The Python suite passes these as floats and expects them serialized. Each is
// an integer-valued number of magnitude 2**53 or more, which a JavaScript
// canonicalizer cannot tell apart from the integers the safe-domain test
// refuses, so this implementation refuses them too. Reported on #482.
const REFUSED_HERE_ACCEPTED_BY_PYTHON = [
  [1e16, "10000000000000000"],
  [1e20, "100000000000000000000"],
  [1e21, "1e+21"],
  [1.5e21, "1.5e+21"],
  [123456789012345680000.0, "123456789012345680000"],
];

test("test_float_matches_ecmascript_tostring", async (t) => {
  for (const [value, expected] of ECMASCRIPT_CASES) {
    await t.test(String(value), () => {
      assert.equal(canon({ v: value }), `{"v":${expected}}`);
    });
  }
  for (const [value, pythonForm] of REFUSED_HERE_ACCEPTED_BY_PYTHON) {
    await t.test(`${String(value)} (Python: ${pythonForm}; refused here)`, () => {
      refuses(() => canonicalize({ v: value }), /safe integer domain/);
    });
  }
});

test("test_float_exponent_not_zero_padded", () => {
  assert.equal(canon({ v: 1e-7 }), '{"v":1e-7}');
});

// ---------------------------------------------------------------------------
// Key order is UTF-16 code-unit order (RFC 8785 3.2.3)
// ---------------------------------------------------------------------------

test("test_key_sort_uses_utf16_code_unit_order", () => {
  const supplementary = "\u{1F600}";
  const bmpHigh = "";
  const out = canon({ [bmpHigh]: 2, [supplementary]: 1 });
  assert.ok(out.indexOf(supplementary) < out.indexOf(bmpHigh));
});

// ---------------------------------------------------------------------------
// @context / @type as ordinary fields
// ---------------------------------------------------------------------------

test("test_context_type_ordinary", () => {
  const out = canon({
    "@context": "https://manifest.agentrust-io.com/v0.2/context.json",
    "@type": "AgentManifest",
    manifest_id: "test",
  });
  assert.ok(out.startsWith('{"@context"'));
  assert.ok(out.includes('"@type"'));
  assert.ok(out.includes('"manifest_id"'));
});

// ---------------------------------------------------------------------------
// Hash algorithms
// ---------------------------------------------------------------------------

test("test_shake256_length", async () => {
  // WebCrypto has no SHAKE256, and the verifier needs only SHA-256 in v1, so
  // this implementation names the algorithm it cannot compute instead of
  // returning a digest of the wrong kind.
  await assert.rejects(
    canonicalHash({ v: 1 }, { algorithm: "shake256" }),
    (error) => error instanceof CanonicalizationError && /shake256 is not supported/.test(error.message),
  );
});

test("test_unsupported_algorithm_raises", async () => {
  await assert.rejects(
    canonicalHash({ v: 1 }, { algorithm: "md5" }),
    (error) => error instanceof CanonicalizationError && /Unsupported/.test(error.message),
  );
});

test("test_non_string_dict_key_raises_type_error", () => {
  // JavaScript has no non-string keys. A symbol-keyed member is the case that
  // Object.keys would leave out silently, so it is refused instead.
  refuses(() => canonicalize({ [Symbol("k")]: "v" }), /not a string/);
});

test("test_lone_surrogate_raises_explicit_value_error", async (t) => {
  const payloads = [{ k: "\ud800" }, { k2: "\udfff" }, { "\ud800": "v" }, ["\udc00"]];
  for (const payload of payloads) {
    await t.test(JSON.stringify(payload), () => {
      refuses(() => canonicalize(payload), /lone UTF-16 surrogate/);
    });
  }
  refuses(() => canonicalize("\ud800"), /lone UTF-16 surrogate/);
});
