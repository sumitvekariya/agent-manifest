// Unit tests for the pieces under verifyManifest. Expected values come from the
// Python reference (python/src/agent_manifest) wherever it defines one; each
// test names the reference function it mirrors.

import { test } from "node:test";
import assert from "node:assert/strict";

import { decodeBase64url } from "../dist/base64url.js";
import { parseApprovalTimestamp, parseManifestTimestamp } from "../dist/time.js";
import { schemaViolations } from "../dist/schema.js";
import { canonicalize, CanonicalizationError } from "../dist/index.js";

// ---------------------------------------------------------------------------
// base64url: _signing._b64url_decode
// ---------------------------------------------------------------------------

test("base64url decodes canonical unpadded input", () => {
  assert.deepEqual(decodeBase64url(""), new Uint8Array());
  assert.deepEqual(decodeBase64url("AQID"), new Uint8Array([1, 2, 3]));
  assert.deepEqual(decodeBase64url("-_8"), new Uint8Array([0xfb, 0xff]));
});

test("base64url refuses what the reference refuses", () => {
  for (const bad of ["+/8", "AQ==", "AQIDB", "AR", "AQ\n", " AQID", null, 7]) {
    assert.equal(decodeBase64url(bad), null, JSON.stringify(bad));
  }
});

// ---------------------------------------------------------------------------
// Timestamps: _verify._parse_timestamp and _delegation._parse_hitl_approval_timestamp
// ---------------------------------------------------------------------------

const MICROS_2025 = 1735689600000000n; // 2025-01-01T00:00:00Z

test("manifest timestamps parse as the reference's _parse_timestamp does", () => {
  const cases = [
    ["2025-01-01T00:00:00Z", MICROS_2025],
    ["2025-01-01t00:00:00z", MICROS_2025],
    ["2025-01-01T00:00:00", MICROS_2025], // naive reads as UTC
    ["2025-01-01 00:00:00Z", MICROS_2025],
    ["2025-01-01", MICROS_2025],
    ["2025-01-01T05:30:00+05:30", MICROS_2025],
    ["2025-01-01T00:00:00.1234567Z", MICROS_2025 + 123456n], // truncated to microseconds
  ];
  for (const [text, micros] of cases) {
    assert.equal(parseManifestTimestamp(text)?.utcMicros, micros, text);
  }
});

test("manifest timestamps the reference rejects are rejected", () => {
  for (const bad of ["", "2025-13-01T00:00:00Z", "2025-01-01T24:00:00Z", "2025-01-01T00:00:60Z", "2025-02-29", 5]) {
    assert.equal(parseManifestTimestamp(bad), null, String(bad));
  }
});

test("epoch-second strings are not accepted (a documented difference from the reference)", () => {
  assert.equal(parseManifestTimestamp("1769904000"), null);
});

test("approval timestamps require an offset, as _parse_hitl_approval_timestamp does", () => {
  assert.equal(parseApprovalTimestamp("2025-01-01T00:00:00Z")?.utcMicros, MICROS_2025);
  assert.equal(parseApprovalTimestamp("2025-01-01 00:00:00Z")?.utcMicros, MICROS_2025);
  assert.equal(parseApprovalTimestamp("2025-01-01T05:30:00+05:30")?.utcMicros, MICROS_2025);
  for (const bad of ["2025-01-01t00:00:00z", "2025-01-01T00:00:00", "2025-01-01", ""]) {
    assert.equal(parseApprovalTimestamp(bad), null, bad);
  }
});

test("an offset timestamp keeps its local wall time for the year-9999 bound", () => {
  const parsed = parseApprovalTimestamp("9999-12-31T23:00:00+05:30");
  assert.equal(parsed.localMicros - parsed.utcMicros, 19800000000n);
});

// ---------------------------------------------------------------------------
// Schema gate: _verify._strict_schema_violations over the reference's exported
// JSON Schema (schema/manifest.schema.json), with its legacy-omission filter
// and the model validators the export cannot express.
// ---------------------------------------------------------------------------

const H = (c) => "sha256:" + c.repeat(64);

/** The legacy shape the vectors use: artifact bindings with most members omitted. */
function manifest(overrides = {}) {
  return {
    manifest_id: "018f4a3b-2c1d-7e5f-a8b9-0d1e2f3a4b5c",
    agent_id: "spiffe://trust.example/agent/kyc/prod",
    version: "0.1",
    issued_at: "2025-01-01T00:00:00Z",
    expires_at: "2025-06-01T00:00:00Z",
    issuer: "spiffe://trust.example/signing-authority",
    crypto_profile: "standard",
    artifacts: {
      system_prompt: { hash: H("a") },
      policy_bundle: { hash: H("b") },
      model_identity: { model_hash: null, version: "claude-3", deployment_type: "api" },
    },
    ...overrides,
  };
}
const locations = (m) => schemaViolations(m).map(([loc]) => loc);
const withArtifact = (name, binding) => {
  const m = manifest();
  m.artifacts[name] = binding;
  return m;
};

test("the vectors' legacy shape has no violations: nested omissions are tolerated", () => {
  assert.deepEqual(schemaViolations(manifest()), []);
});

test("an unknown top-level member is refused (extra=forbid)", () => {
  assert.deepEqual(locations(manifest({ surprise: 1 })), ["surprise"]);
});

test("evidence_requirements is extra unless the experimental profile is declared", () => {
  assert.deepEqual(locations(manifest({ evidence_requirements: {} })), ["evidence_requirements"]);
  assert.deepEqual(locations(manifest({ evidence_requirements: null })), []);
});

test("required top-level claims fail closed when missing", () => {
  for (const name of ["manifest_id", "agent_id", "issued_at", "expires_at", "artifacts"]) {
    const m = manifest();
    delete m[name];
    assert.ok(locations(m).includes(name), name);
  }
});

test("issuer may be omitted on v0.1 only", () => {
  const v01 = manifest();
  delete v01.issuer;
  assert.deepEqual(locations(v01), []);
  const v02 = manifest({ version: "0.2" });
  delete v02.issuer;
  assert.deepEqual(locations(v02), ["issuer"]);
});

test("manifest_id must be a UUIDv7", () => {
  assert.deepEqual(locations(manifest({ manifest_id: "018f4a3b-2c1d-4e5f-a8b9-0d1e2f3a4b5c" })), ["manifest_id"]);
  assert.deepEqual(locations(manifest({ manifest_id: "018f4a3b-2c1d-7e5f-a8b9-0d1e2f3a4b5c\n" })), ["manifest_id"]);
});

test("crypto_profile and profile take their enumerated values", () => {
  assert.deepEqual(locations(manifest({ crypto_profile: "quantum" })), ["crypto_profile"]);
  assert.deepEqual(locations(manifest({ profile: "partial" })), ["profile"]);
});

test("unparseable validity timestamps are schema violations", () => {
  assert.deepEqual(locations(manifest({ expires_at: "soon" })), ["expires_at"]);
});

test("a full-binding manifest must bind system_prompt, policy_bundle and model_identity", () => {
  const m = manifest();
  delete m.artifacts.policy_bundle;
  assert.deepEqual(locations(m), ["artifacts"]);
  m.artifacts.policy_bundle = null;
  assert.deepEqual(locations(m), ["artifacts"]);
});

test("artifacts takes only the eight binding names, each an object or null", () => {
  assert.deepEqual(locations(withArtifact("future_artifact", { hash: H("f") })), ["artifacts.future_artifact"]);
  assert.deepEqual(locations(withArtifact("rag_corpus", H("e"))), ["artifacts.rag_corpus"]);
  assert.deepEqual(locations(withArtifact("rag_corpus", null)), []);
});

test("a nested value outside its bounds is refused: ttl_seconds above 90 days", () => {
  const m = withArtifact("memory_baseline", { snapshot_hash: H("d"), approved_at: "2025-01-01T00:00:00Z", ttl_seconds: 3153600000 });
  assert.deepEqual(locations(m), ["artifacts.memory_baseline.ttl_seconds"]);
});

test("a nested value of the wrong pattern or enumeration is refused", () => {
  assert.deepEqual(locations(withArtifact("system_prompt", { hash: "md5:abc" })), ["artifacts.system_prompt.hash"]);
  const m = manifest({ signature: { algorithm: "RSA", key_id: "k", key_type: "software", signed_at: "2025-01-01T00:00:00Z", signature_value: "AA" } });
  assert.deepEqual(locations(m), ["signature.algorithm"]);
});

test("an unknown member of a nested object is refused", () => {
  assert.deepEqual(locations(withArtifact("system_prompt", { hash: H("a"), note: "x" })), ["artifacts.system_prompt.note"]);
});

test("a missing approval_duration_seconds is never a tolerated omission", () => {
  const m = manifest({ hitl_record: { required: true, approvals: [{ approved_at: "2025-01-01T00:00:00Z", approved_scope: {} }] } });
  assert.deepEqual(locations(m), ["hitl_record.approvals.0.approved_scope.approval_duration_seconds"]);
  m.hitl_record.approvals[0].approved_scope.approval_duration_seconds = 0;
  assert.deepEqual(locations(m), ["hitl_record.approvals.0.approved_scope.approval_duration_seconds"]);
});

test("an approver_id must not be a SPIFFE URI (spec 3.5)", () => {
  const m = manifest({ hitl_record: { required: true, approvals: [{ approver_id: "spiffe://x/y", approved_scope: { approval_duration_seconds: 60 } }] } });
  assert.deepEqual(locations(m), ["hitl_record.approvals.0.approver_id"]);
});

test("an empty delegation_chain means no delegation and is not a violation", () => {
  assert.deepEqual(locations(manifest({ delegation_chain: [] })), []);
  assert.deepEqual(locations(manifest({ delegation_chain: null })), []);
});

// A model validator runs only once every member of its own object is valid, as
// in pydantic. On the legacy shape, where members are missing, it does not run.
const COMPLETE_MODEL = {
  provider: "anthropic", model_id: "claude", version: "claude-3", deployment_type: "api",
  model_attestation_type: "provider-asserted", bound_at: "2025-01-01T00:00:00Z", model_hash: null,
};

test("model_identity conditionality runs on a complete binding (spec 3.2.4)", () => {
  assert.deepEqual(locations(withArtifact("model_identity", COMPLETE_MODEL)), []);
  assert.deepEqual(locations(withArtifact("model_identity", { ...COMPLETE_MODEL, model_hash: H("1") })), ["artifacts.model_identity"]);
  assert.deepEqual(locations(withArtifact("model_identity", { ...COMPLETE_MODEL, deployment_type: "local" })), ["artifacts.model_identity"]);
});

test("model_identity conditionality does not run on the legacy shape", () => {
  assert.deepEqual(locations(withArtifact("model_identity", { model_hash: H("1"), version: "v", deployment_type: "api" })), []);
});

test("memory_baseline conditionality runs on a complete binding (spec 3.2.6)", () => {
  const complete = {
    baseline_id: "018f4a3b-2c1d-7e5f-a8b9-0d1e2f3a4b5c", memory_type: "persistent", store: "s",
    approved_at: "2025-01-01T00:00:00Z", drift_policy: "deny-on-drift", bound_at: "2025-01-01T00:00:00Z",
    snapshot_hash: H("d"), ttl_seconds: 3600,
  };
  assert.deepEqual(locations(withArtifact("memory_baseline", complete)), []);
  const { ttl_seconds: _ttl, ...noTtl } = complete;
  assert.deepEqual(locations(withArtifact("memory_baseline", noTtl)), ["artifacts.memory_baseline"]);
  assert.deepEqual(locations(withArtifact("memory_baseline", { ...complete, memory_type: "none" })), ["artifacts.memory_baseline"]);
});

test("signature conditionality runs on a complete block (spec 3.6)", () => {
  const block = { algorithm: "Ed25519", key_id: "k", key_type: "software", signed_at: "2025-01-01T00:00:00Z" };
  assert.deepEqual(locations(manifest({ signature: block })), ["signature"]);
  assert.deepEqual(locations(manifest({ signature: { ...block, signature_value: "AA" } })), []);
});

// The validity-window length (spec 3.1) is a manifest-level model validator, so
// in the reference it runs only on a manifest with no field error anywhere,
// tolerated omissions included. The vectors' legacy shape never reaches it:
// AM-VEC-003 expires before it is issued and expects EXPIRED, AM-VEC-001 runs
// to 2099 and expects VALID. This mirrors that, and it is reported on #482.
test("the validity-window length is not checked on the legacy shape, as in the reference", () => {
  assert.deepEqual(locations(manifest({ expires_at: "2025-01-01T00:30:00Z" })), []);
  assert.deepEqual(locations(manifest({ expires_at: "2099-12-31T23:59:59Z" })), []);
});

test("the validity-window length is checked on a manifest with no omissions at all", () => {
  const artifacts = {
    system_prompt: { hash: H("a"), version: "1", classification: "internal", bound_at: "2025-01-01T00:00:00Z" },
    policy_bundle: { hash: H("b"), policy_language: "cedar", version: "1", enforcement_mode: "enforce", bound_at: "2025-01-01T00:00:00Z" },
    model_identity: COMPLETE_MODEL,
  };
  const complete = manifest({ artifacts });
  if (locations(complete).length > 0) {
    assert.fail(`fixture is not schema-complete: ${JSON.stringify(schemaViolations(complete))}`);
  }
  assert.deepEqual(locations(manifest({ artifacts, expires_at: "2025-01-01T00:30:00Z" })), [""]);
  assert.deepEqual(locations(manifest({ artifacts, expires_at: "2099-12-31T23:59:59Z" })), [""]);
});

// ---------------------------------------------------------------------------
// Canonicalization beyond the Python test file: the nesting bound
// ---------------------------------------------------------------------------

function nest(depth, leaf) {
  let value = leaf;
  for (let i = 0; i < depth; i++) {
    value = { k: value };
  }
  return value;
}

test("the nesting bound is the reference's: depth 64 is accepted, 65 refused", () => {
  // Checked against _canonicalize.canonicalize: a value 65 levels below the
  // root is refused, unless it is a null member, which is dropped first.
  canonicalize(nest(64, 1));
  assert.throws(() => canonicalize(nest(65, 1)), CanonicalizationError);
  assert.throws(() => canonicalize(nest(65, {})), CanonicalizationError);
  canonicalize(nest(65, null));
});
