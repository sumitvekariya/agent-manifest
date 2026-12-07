/**
 * The verification engine for v0.1 manifests (detached signature block).
 *
 * A port of `verify_manifest` in python/src/agent_manifest/_verify.py. The
 * checks run in the reference's order, so both report the same first failure
 * for the same manifest, and each section names the reference rule it mirrors.
 *
 * Where this version cannot perform a check the reference performs, it says so
 * and never returns VALID:
 *
 * - v0.2 COSE envelopes (bytes) are refused with UnsupportedInputError.
 * - Revocation is not checked; every result carries a warning.
 * - A delegation chain, a tool catalog that lists its tools, and audit-chain
 *   continuity evidence are capability gaps: the result is UNVERIFIABLE with a
 *   warning naming the check, unless a mismatch already decides it.
 * - ML-DSA-65 and hybrid signatures are not verified, as in a reference build
 *   without the [pq] extra: UNVERIFIABLE with a warning.
 */

import { MalformedError, verifyEd25519 } from "./crypto.js";
import { canonicalize, CanonicalizationError, hex, sha256 } from "./jcs.js";
import { COMPOSITION_ONLY_PROFILE, schemaViolations } from "./schema.js";
import { isAscii, isPlainObject, own } from "./text.js";
import { addSeconds, dateMicros, parseApprovalTimestamp, parseManifestTimestamp } from "./time.js";
import type {
  FieldResult,
  FieldsVerified,
  HitlResult,
  MismatchDetail,
  VerificationContext,
  VerificationResult,
  VerifyOptions,
} from "./types.js";

/** Thrown for input this version does not verify at all. */
export class UnsupportedInputError extends Error {
  override name = "UnsupportedInputError";
}

export const SUPPORTED_MANIFEST_VERSIONS = new Set(["0.1", "0.2"]);
const COSE_MANIFEST_VERSION = "0.2";

/** `_signing.SIGNED_FIELDS`: the members the v0.1 signature covers (spec 3.6). */
export const SIGNED_FIELDS = [
  "@context",
  "@type",
  "manifest_id",
  "previous_manifest_id",
  "agent_id",
  "agent_instance_id",
  "version",
  "min_verifier_version",
  "issued_at",
  "expires_at",
  "issuer",
  "crypto_profile",
  "profile",
  "unbound_artifacts",
  "source_bundle",
  "artifacts",
  "delegation_chain",
  "hitl_record",
  "prior_transparency_log_entry",
  "log_retention",
  "data_scope",
  "operational_lifecycle",
  "intent",
] as const;

const KNOWN_SIGNATURE_ALGORITHMS = new Set(["Ed25519", "ML-DSA-65", "hybrid-Ed25519-ML-DSA-65"]);
const PROFILE_SIGNATURE_ALGORITHMS: Record<string, Set<string>> = {
  standard: KNOWN_SIGNATURE_ALGORITHMS,
  "post-quantum": new Set(["ML-DSA-65", "hybrid-Ed25519-ML-DSA-65"]),
};

const JCS_SAFE_INTEGER = 9007199254740991;

export const REVOCATION_WARNING =
  "revocation was not checked: this verifier takes no revocation store, so a revoked manifest is not reported REVOKED";

/**
 * The RFC 8785 bytes a v0.1 signature covers: `_signing.signing_pre_image`.
 * Only SIGNED_FIELDS are kept, and `hitl_record.approvals` is replaced by `[]`
 * because approvals attach after signing and carry their own signatures.
 */
export function signingPreImage(manifest: Record<string, unknown>): Uint8Array {
  const subset: Record<string, unknown> = {};
  for (const name of SIGNED_FIELDS) {
    if (Object.hasOwn(manifest, name)) {
      subset[name] = manifest[name];
    }
  }
  const hitl = subset.hitl_record;
  if (isPlainObject(hitl)) {
    subset.hitl_record = { ...hitl, approvals: [] };
  }
  return canonicalize(subset);
}

/** Python truthiness for JSON values. */
function truthy(value: unknown): boolean {
  if (value === null || value === undefined || value === false || value === 0 || value === "") {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (isPlainObject(value)) {
    return Object.keys(value).length > 0;
  }
  return true;
}

/** `dict.get(name) or {}` for a member that should be an object. */
function object(value: unknown): Record<string, unknown> {
  return isPlainObject(value) ? value : {};
}

function stringMap(value: unknown, name: string): Record<string, string> {
  if (value === undefined || value === null) {
    return {};
  }
  if (!isPlainObject(value)) {
    throw new TypeError(`context.${name} must be an object`);
  }
  return value as Record<string, string>;
}

function stringSet(value: unknown, name: string): Set<string> {
  if (value === undefined || value === null) {
    return new Set();
  }
  if (typeof value === "string" || typeof (value as Iterable<string>)[Symbol.iterator] !== "function") {
    throw new TypeError(`context.${name} must be an array or another iterable of strings`);
  }
  return new Set(value as Iterable<string>);
}

/** Constant-shape equality of two ASCII strings, as `hmac.compare_digest` is used. */
function digestEqual(a: unknown, b: unknown): boolean {
  if (!isAscii(a) || !isAscii(b) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function describe(value: unknown): string {
  return typeof value === "string" ? value : `<non-string: type=${value === null ? "null" : typeof value}>`;
}

/** `_signature_key_issuer_mismatch`: is *keyId* authorized for the manifest's issuer? */
function issuerMismatch(
  manifest: Record<string, unknown>,
  keyId: string,
  trustedKeyIssuers: Record<string, string[]> | null,
): MismatchDetail | null {
  if (trustedKeyIssuers === null) {
    return null;
  }
  const issuer = own(manifest, "issuer");
  if (typeof issuer !== "string" || issuer === "") {
    return {
      field: "signature.issuer",
      expected_hash: "<manifest issuer authorized for signature key>",
      actual_hash: "<missing manifest issuer>",
    };
  }
  const allowed = own(trustedKeyIssuers, keyId);
  if (!Array.isArray(allowed) || allowed.length === 0) {
    return {
      field: "signature.issuer",
      expected_hash: `<key_id=${keyId} authorized for issuer=${JSON.stringify(issuer)}>`,
      actual_hash: "<key_id has no issuer authorization>",
    };
  }
  if (!allowed.includes(issuer)) {
    return {
      field: "signature.issuer",
      expected_hash: `<issuer in trusted_key_issuers[${JSON.stringify(keyId)}]>`,
      actual_hash: `<issuer=${JSON.stringify(issuer)}>`,
    };
  }
  return null;
}

/** `_delegation._check_hitl_approval_duration`: true for a valid approval_duration_seconds. */
function validApprovalDuration(duration: unknown): duration is number {
  return typeof duration === "number" && Number.isInteger(duration) && duration >= 1 && duration <= JCS_SAFE_INTEGER;
}

/** `_delegation._approval_pre_image`. */
function approvalPreImage(
  manifestId: string,
  approval: Record<string, unknown>,
): Uint8Array {
  const pre: Record<string, unknown> = {
    manifest_id: manifestId,
    approved_at: approval.approved_at,
    approved_scope: approval.approved_scope,
    approver_id: approval.approver_id,
  };
  const method = own(approval, "approval_method");
  if (method !== undefined && method !== null) {
    pre.approval_method = method;
  }
  return canonicalize(pre);
}

/**
 * `_delegation.verify_hitl_approval` after the duration and expiry checks the
 * caller has already made: shapes, then the signature over the approval
 * pre-image. True only for an authenticated approval.
 */
async function approvalSignatureValid(
  approval: Record<string, unknown>,
  manifestId: string,
  publicKeyB64: string,
): Promise<boolean> {
  for (const name of ["approved_scope", "approved_at", "approver_id", "approval_signature"]) {
    if (!Object.hasOwn(approval, name)) {
      return false;
    }
  }
  if (
    !isPlainObject(approval.approved_scope) ||
    typeof approval.approved_at !== "string" ||
    typeof approval.approver_id !== "string" ||
    typeof approval.approval_signature !== "string"
  ) {
    return false;
  }
  try {
    return await verifyEd25519(publicKeyB64, approval.approval_signature, approvalPreImage(manifestId, approval));
  } catch (error) {
    if (error instanceof MalformedError || error instanceof CanonicalizationError) {
      return false;
    }
    throw error;
  }
}

function freshFields(): FieldsVerified {
  return {
    system_prompt: "NOT_BOUND",
    policy_bundle: "NOT_BOUND",
    tool_manifest: "NOT_BOUND",
    model_identity: "NOT_BOUND",
    rag_corpus: "NOT_BOUND",
    memory_baseline: "NOT_BOUND",
    decision_trace: "NOT_BOUND",
    supply_chain: "NOT_BOUND",
    delegation_chain: "NOT_PRESENT",
    hitl_record: "NOT_REQUIRED",
  };
}

function isUint8Array(value: unknown): value is Uint8Array {
  return Object.prototype.toString.call(value) === "[object Uint8Array]";
}

/**
 * Verify a v0.1 manifest against *context*.
 *
 * Returns a verdict for any manifest object, however malformed. Throws
 * UnsupportedInputError for a v0.2 COSE envelope (bytes), which this version
 * does not verify, and TypeError for input that is not a manifest object or a
 * context of the wrong shape.
 */
export async function verifyManifest(
  manifest: unknown,
  context: VerificationContext = {},
  options: VerifyOptions = {},
): Promise<VerificationResult> {
  if (isUint8Array(manifest)) {
    throw new UnsupportedInputError(
      "v0.2 COSE envelopes are not verified by this version; only v0.1 manifest objects are",
    );
  }
  if (!isPlainObject(manifest)) {
    throw new TypeError("verifyManifest takes a manifest object");
  }
  const now = options.now ?? new Date();
  const nowMicros = dateMicros(now);
  const trustedKeys = stringMap(context.trusted_keys, "trusted_keys");
  const trustedKeyIssuers =
    context.trusted_key_issuers === undefined || context.trusted_key_issuers === null
      ? null
      : (stringMap(context.trusted_key_issuers, "trusted_key_issuers") as unknown as Record<string, string[]>);
  const approverKeys = stringMap(context.approver_public_keys, "approver_public_keys");
  const delegationKeys = stringMap(context.delegation_public_keys, "delegation_public_keys");
  const attestationHashes = stringSet(context.verified_attestation_manifest_hashes, "verified_attestation_manifest_hashes");
  const transparencyEntryIds = stringSet(context.verified_transparency_entry_ids, "verified_transparency_entry_ids");
  const conformanceLevel = context.conformance_level ?? 0;
  const strictArtifacts = context.strict_artifact_verification ?? true;

  const fields = freshFields();
  const result: VerificationResult = {
    manifest_id: "unknown",
    verified_at: now.toISOString(),
    challenge_nonce: context.challenge_nonce ?? null,
    result: "VALID",
    signature_verified: false,
    transparency_verified: false,
    attestation_verified: false,
    fields_verified: fields,
    configuration_assurance: "NOT_ASSESSED",
    hitl_admissibility: { status: "UNDECIDABLE", reason: "verification_incomplete" },
    mismatch_details: [],
    warnings: [REVOCATION_WARNING],
    correlation: null,
  };

  // --- Version negotiation (spec 2.4): read only the discriminator first.
  if (!SUPPORTED_MANIFEST_VERSIONS.has(own(manifest, "version") as string)) {
    result.result = "INCOMPATIBLE_VERSION";
    return result;
  }

  const rawId = own(manifest, "manifest_id");
  const manifestId = typeof rawId === "string" ? rawId : "unknown";
  result.manifest_id = manifestId;
  const agentUid = own(manifest, "agent_id");
  if (typeof agentUid === "string" && agentUid !== "") {
    const instance = own(manifest, "agent_instance_id");
    result.correlation = {
      agent_uid: agentUid,
      agent_instance_uid: typeof instance === "string" ? instance : null,
      manifest_id: manifestId,
    };
  }
  const mismatches: MismatchDetail[] = [];
  const capabilityGaps: string[] = [];

  // --- Schema (fail closed); see schema.ts.
  const violations = schemaViolations(manifest);
  if (violations.length > 0) {
    result.result = "MISMATCH";
    result.mismatch_details = violations.map(([loc, msg]) => ({
      field: loc ? `schema:${loc}` : "schema",
      expected_hash: "<schema-valid manifest>",
      actual_hash: `<${msg}>`,
    }));
    return result;
  }

  // --- Revocation: not checked in this version (REVOCATION_WARNING).

  // --- Validity window (spec 5.3: issued_at <= now < expires_at). The schema
  // gate has already refused an unreadable timestamp.
  const issued = parseManifestTimestamp(own(manifest, "issued_at"));
  const expires = parseManifestTimestamp(own(manifest, "expires_at"));
  if (issued !== null && expires !== null) {
    if (issued.utcMicros > nowMicros) {
      result.result = "MISMATCH";
      result.mismatch_details = [
        {
          field: "validity.issued_at",
          expected_hash: "<issued_at at or before verification time>",
          actual_hash: `<${String(own(manifest, "issued_at"))}>`,
        },
      ];
      return result;
    }
    if (expires.utcMicros <= nowMicros) {
      result.result = "EXPIRED";
      return result;
    }
  }

  // --- Envelope and crypto-profile downgrade (spec 4.2). A 0.2 manifest with
  // a detached v0.1 block claims the new version with the old envelope (ADR-0011).
  let sigBlock = object(own(manifest, "signature"));
  let signatureMissing = !truthy(own(manifest, "signature"));
  if (truthy(sigBlock) && own(manifest, "version") === COSE_MANIFEST_VERSION) {
    mismatches.push({
      field: "signature",
      expected_hash: `<COSE envelope for manifest version ${COSE_MANIFEST_VERSION}>`,
      actual_hash: "<v0.1 detached signature block>",
    });
    sigBlock = {};
    signatureMissing = false;
  }
  let profileDowngrade = false;
  let issuerAuthorizationUndetermined = false;
  if (truthy(sigBlock)) {
    const declaredProfile = own(manifest, "crypto_profile") ?? "standard";
    const permitted = PROFILE_SIGNATURE_ALGORITHMS[declaredProfile as string];
    const declaredAlgorithm = own(sigBlock, "algorithm");
    if (declaredAlgorithm === undefined || declaredAlgorithm === null) {
      profileDowngrade = true;
      mismatches.push({ field: "signature.algorithm", expected_hash: "<algorithm declared>", actual_hash: "<algorithm absent>" });
    } else if (
      permitted !== undefined &&
      KNOWN_SIGNATURE_ALGORITHMS.has(declaredAlgorithm as string) &&
      !permitted.has(declaredAlgorithm as string)
    ) {
      profileDowngrade = true;
      mismatches.push({
        field: "signature.algorithm",
        expected_hash: `<crypto_profile=${String(declaredProfile)} permits ${[...permitted].sort().join("|")}>`,
        actual_hash: `<algorithm=${String(declaredAlgorithm)}>`,
      });
    }
  }

  // --- Signature (CRYPTO-004, spec 5.3). Issuer key authorization completes
  // before the signature is verified (spec 5.3.3).
  if (truthy(sigBlock) && truthy(trustedKeys) && !profileDowngrade) {
    const algorithm = own(sigBlock, "algorithm") ?? "Ed25519";
    const rawKeyId = own(sigBlock, "key_id") ?? "";
    const keyId = typeof rawKeyId === "string" ? rawKeyId : "";
    const publicKey = typeof rawKeyId === "string" ? own(trustedKeys, keyId) : undefined;
    if (publicKey === undefined) {
      mismatches.push({
        field: "signature",
        expected_hash: `<key_id=${String(rawKeyId)} in trusted_keys>`,
        actual_hash: "<key_id not found in trusted_keys>",
      });
    } else {
      const notAuthorized = issuerMismatch(manifest, keyId, trustedKeyIssuers);
      if (notAuthorized !== null) {
        mismatches.push(notAuthorized);
      } else if (trustedKeyIssuers === null) {
        issuerAuthorizationUndetermined = true;
      } else if (algorithm === "Ed25519") {
        try {
          if (await verifyEd25519(publicKey, own(sigBlock, "signature_value") ?? "", signingPreImage(manifest))) {
            result.signature_verified = true;
          } else {
            mismatches.push({ field: "signature", expected_hash: "<valid signature>", actual_hash: "<invalid signature>" });
          }
        } catch (error) {
          if (!(error instanceof MalformedError || error instanceof CanonicalizationError)) {
            throw error;
          }
          mismatches.push({ field: "signature", expected_hash: "<valid signature>", actual_hash: `<malformed: ${error.message}>` });
        }
      } else if (algorithm === "ML-DSA-65" || algorithm === "hybrid-Ed25519-ML-DSA-65") {
        result.warnings.push(
          `signature algorithm ${algorithm} is not supported by this verifier, so the signature could not be appraised`,
        );
      } else {
        mismatches.push({
          field: "signature",
          expected_hash: "<known algorithm: Ed25519|ML-DSA-65|hybrid-Ed25519-ML-DSA-65>",
          actual_hash: `<unknown algorithm: ${JSON.stringify(algorithm)}>`,
        });
      }
    }
  }

  // --- Artifact hashes. A bound artifact with no runtime value is NOT_BOUND
  // and recorded, so strict mode can return INCOMPLETE (VERIFY-001).
  const artifacts = object(own(manifest, "artifacts"));
  const unverifiedBound: string[] = [];
  const check = (name: string, signed: unknown, runtime: unknown): FieldResult => {
    if (signed === undefined || signed === null) {
      return "NOT_BOUND";
    }
    if (runtime === undefined || runtime === null) {
      unverifiedBound.push(name);
      return "NOT_BOUND";
    }
    if (digestEqual(signed, runtime)) {
      return "MATCH";
    }
    mismatches.push({ field: name, expected_hash: describe(signed), actual_hash: describe(runtime) });
    return "MISMATCH";
  };

  const sp = object(artifacts.system_prompt);
  fields.system_prompt = check("system_prompt", own(sp, "hash"), context.system_prompt_hash);

  const pb = object(artifacts.policy_bundle);
  fields.policy_bundle = check("policy_bundle", own(pb, "hash"), context.policy_bundle_hash);
  const declaredMode = own(pb, "enforcement_mode");
  if (declaredMode !== undefined && declaredMode !== null && fields.policy_bundle !== "NOT_BOUND") {
    const runtimeMode = context.enforcement_mode ?? null;
    if (runtimeMode === null || declaredMode !== runtimeMode) {
      mismatches.push({
        field: "policy_bundle.enforcement_mode",
        expected_hash: describe(declaredMode),
        actual_hash: runtimeMode === null ? "<not provided>" : runtimeMode,
      });
      fields.policy_bundle = "MISMATCH";
    }
  }

  const tm = object(artifacts.tool_manifest);
  fields.tool_manifest = check("tool_manifest", own(tm, "catalog_hash"), context.tool_catalog_hash);
  if (own(tm, "catalog_hash") != null && Object.hasOwn(tm, "tools")) {
    // Spec 3.2.3: the root also commits to the listed tools. Computing that
    // tree is not in this version.
    capabilityGaps.push(
      "the tool catalog lists its tools, and this verifier does not compute the catalog Merkle tree (spec 3.2.3) to check catalog_hash against them",
    );
  }

  const mi = object(artifacts.model_identity);
  const modelHash = own(mi, "model_hash");
  fields.model_identity = check("model_identity", truthy(modelHash) ? modelHash : own(mi, "version"), context.model_version);

  const rc = object(artifacts.rag_corpus);
  fields.rag_corpus = check("rag_corpus", own(rc, "merkle_root"), context.rag_corpus_merkle_root);

  // --- Configuration assurance (spec 3.2.1.1).
  const assurance = object(own(sp, "assurance_test"));
  const assuranceResult = own(assurance, "result");
  if (assuranceResult === "passed") {
    result.configuration_assurance = "PASSED";
  } else if (assuranceResult === "flagged") {
    result.configuration_assurance = "FLAGGED";
    mismatches.push({
      field: "system_prompt.assurance_test",
      expected_hash: "<result: passed or not-assessed>",
      actual_hash: "<result: flagged>",
    });
  } else if (assuranceResult === "not-assessed") {
    result.warnings.push(
      "system_prompt.assurance_test.result is 'not-assessed'; the approved prompt's behaviour has not been assessed",
    );
  }

  // --- Poisoning scan (spec 3.2.5.1), subject binding first (issue #472).
  const scan = object(own(rc, "poisoning_scan"));
  const scanResult = own(scan, "result");
  const subjectDigest = own(scan, "subject_digest") ?? null;
  let scanUnbound = false;
  if (truthy(scan) && subjectDigest !== null && subjectDigest !== own(rc, "merkle_root")) {
    scanUnbound = true;
    mismatches.push({
      field: "rag_corpus.poisoning_scan.subject_digest",
      expected_hash: String(own(rc, "merkle_root") ?? "None"),
      actual_hash: String(subjectDigest),
    });
  } else if (subjectDigest === null && (scanResult === "clean" || scanResult === "flagged") && conformanceLevel >= 1) {
    scanUnbound = true;
    mismatches.push({
      field: "rag_corpus.poisoning_scan.subject_digest",
      expected_hash: String(own(rc, "merkle_root") ?? "None"),
      actual_hash: "<absent>",
    });
  }
  if (!scanUnbound && scanResult === "flagged") {
    mismatches.push({
      field: "rag_corpus.poisoning_scan",
      expected_hash: "<result: clean or not-scanned>",
      actual_hash: "<result: flagged>",
    });
  } else if (!scanUnbound && scanResult === "not-scanned") {
    if (conformanceLevel >= 1) {
      mismatches.push({ field: "rag_corpus.poisoning_scan", expected_hash: "<result: clean>", actual_hash: "<result: not-scanned>" });
    } else {
      result.warnings.push("rag_corpus.poisoning_scan.result is 'not-scanned'; scan before Level 1 conformance");
    }
  }

  // --- Memory baseline: drift policy at Level 2+, then TTL, then the hash.
  const mb = object(artifacts.memory_baseline);
  if (truthy(mb)) {
    if (conformanceLevel >= 2 && own(mb, "drift_policy") === "log-only") {
      mismatches.push({
        field: "memory_baseline.drift_policy",
        expected_hash: "<deny-on-drift or alert-on-drift at Level 2+>",
        actual_hash: "<log-only>",
      });
    }
    const ttl = own(mb, "ttl_seconds");
    const approvedAt = own(mb, "approved_at");
    let baselineExpired = false;
    if (truthy(ttl) && truthy(approvedAt)) {
      // A TTL that cannot be evaluated counts as elapsed, never as current.
      const approved = parseManifestTimestamp(approvedAt);
      const until = approved === null || typeof ttl !== "number" ? null : addSeconds(approved, ttl);
      baselineExpired = until === null || nowMicros > until;
    }
    fields.memory_baseline = baselineExpired
      ? "EXPIRED"
      : check("memory_baseline", own(mb, "snapshot_hash"), context.memory_snapshot_hash);
  }

  // --- Decision trace (spec 3.2.7 / 3.2.7.1).
  const dt = object(artifacts.decision_trace);
  const signedRoot = own(dt, "audit_chain_root");
  const runningRoot = context.audit_chain_root;
  if (signedRoot == null || runningRoot == null) {
    fields.decision_trace = check("decision_trace", signedRoot, runningRoot);
  } else if (digestEqual(signedRoot, runningRoot)) {
    fields.decision_trace = "MATCH";
  } else if (context.audit_chain_continuity != null) {
    fields.decision_trace = "MISMATCH";
    capabilityGaps.push(
      "audit_chain_continuity was supplied, and this verifier does not evaluate continuity proofs (spec 3.2.7.1), so a diverged audit chain root cannot be shown to be EXTENDED",
    );
  } else {
    fields.decision_trace = "MISMATCH";
    mismatches.push({ field: "decision_trace", expected_hash: describe(signedRoot), actual_hash: describe(runningRoot) });
  }

  const sc = object(artifacts.supply_chain);
  fields.supply_chain = check("supply_chain", own(sc, "container_image_digest"), context.container_image_digest);

  // --- Delegation chain (VERIFY-002): not evaluated in this version.
  if (truthy(own(manifest, "delegation_chain"))) {
    fields.delegation_chain = "UNVERIFIABLE";
    result.warnings.push(
      truthy(delegationKeys)
        ? "delegation_public_keys were supplied, but delegation chains are not evaluated by this verifier"
        : "a delegation chain is present and no delegation_public_keys were supplied; delegation chains are not evaluated by this verifier",
    );
  } else if (context.require_delegation) {
    mismatches.push({ field: "delegation_chain", expected_hash: "<delegation chain present>", actual_hash: "<delegation chain absent>" });
  }

  // --- HITL (spec 3.5, 5.3). One approval that clears every check suffices;
  // failing approvals do not stop the ones after them (HITL-004).
  const hitl = own(manifest, "hitl_record");
  if (truthy(hitl) && isPlainObject(hitl)) {
    const rawApprovals = own(hitl, "approvals");
    const approvals = truthy(rawApprovals) ? (Array.isArray(rawApprovals) ? rawApprovals : [rawApprovals]) : [];
    if (!truthy(own(hitl, "required")) && !context.enforce_hitl) {
      fields.hitl_record = "NOT_REQUIRED";
    } else if (approvals.length === 0) {
      if (context.enforce_hitl) {
        mismatches.push({ field: "hitl_record", expected_hash: "<approval present>", actual_hash: "<none>" });
      }
      fields.hitl_record = "MISSING";
    } else {
      let approved = false;
      let insufficient = false;
      let invalid = false;
      let unverifiable = false;
      let expired = false;
      for (const approval of approvals) {
        if (!isPlainObject(approval) || !isPlainObject(own(approval, "approved_scope"))) {
          invalid = true;
          continue;
        }
        const scope = approval.approved_scope as Record<string, unknown>;
        const duration = own(scope, "approval_duration_seconds") ?? 0;
        if (!validApprovalDuration(duration)) {
          invalid = true;
          continue;
        }
        const at = parseApprovalTimestamp(own(approval, "approved_at") ?? "");
        const until = at === null ? null : addSeconds(at, duration);
        if (until === null || nowMicros > until) {
          expired = true;
          continue;
        }
        if (conformanceLevel >= 2) {
          const tier = own(scope, "risk_tier");
          const method = own(approval, "approval_method");
          if (method === "software-key" || ((tier === "high" || tier === "critical") && method !== "hardware-key")) {
            insufficient = true;
            continue;
          }
        }
        const approverId = own(approval, "approver_id");
        if (typeof approverId !== "string") {
          invalid = true;
          continue;
        }
        const approverKey = own(approverKeys, approverId);
        if (approverKey === undefined) {
          unverifiable = true;
          continue;
        }
        if (!(await approvalSignatureValid(approval, manifestId, approverKey as string))) {
          invalid = true;
          continue;
        }
        approved = true;
        break;
      }
      let status: HitlResult;
      if (approved) {
        status = "APPROVED";
      } else if (invalid) {
        mismatches.push({
          field: "hitl_record.approval_signature",
          expected_hash: "<valid approval signature bound to this manifest>",
          actual_hash: "<invalid or malformed approval signature>",
        });
        status = "INVALID";
      } else if (insufficient) {
        mismatches.push({
          field: "hitl_record",
          expected_hash: "<approval method sufficient for declared risk tier>",
          actual_hash: "<approval method insufficient>",
        });
        status = "APPROVAL_INSUFFICIENT";
      } else if (expired) {
        mismatches.push({ field: "hitl_record", expected_hash: "<valid unexpired approval>", actual_hash: "<approval expired or unparseable>" });
        status = "EXPIRED";
      } else if (unverifiable) {
        status = "UNVERIFIABLE";
        result.warnings.push("HITL approval could not be authenticated: no trusted approver key is available for its approver_id");
      } else {
        mismatches.push({ field: "hitl_record", expected_hash: "<valid unexpired approval>", actual_hash: "<no approval satisfied requirements>" });
        status = "EXPIRED";
      }
      fields.hitl_record = status;
    }
  } else if (context.enforce_hitl) {
    fields.hitl_record = "MISSING";
    mismatches.push({ field: "hitl_record", expected_hash: "<hitl_record with valid approval>", actual_hash: "<hitl_record absent>" });
  }

  if (fields.hitl_record === "NOT_REQUIRED") {
    result.hitl_admissibility = { status: "NOT_REQUIRED", reason: "approval_not_required" };
  } else if (fields.hitl_record === "APPROVED") {
    result.hitl_admissibility = { status: "UNDECIDABLE", reason: "current_state_evidence_unavailable" };
  } else {
    result.hitl_admissibility = { status: "UNDECIDABLE", reason: "approval_checks_not_satisfied" };
  }

  // --- Attestation binding (HW-010, spec 3.3). The binding is necessary, not
  // sufficient: attestation_verified also needs an independent appraisal the
  // caller supplies, bound to this manifest.
  const attestationPresent = Object.hasOwn(manifest, "attestation");
  const attestationBlock = own(manifest, "attestation");
  if (attestationPresent) {
    const subset: Record<string, unknown> = {};
    for (const [name, member] of Object.entries(manifest)) {
      if (name !== "attestation" && name !== "transparency_log_entry") {
        subset[name] = member;
      }
    }
    let expectedHash: string | null;
    try {
      expectedHash = `sha256:${hex(await sha256(canonicalize(subset)))}`;
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) {
        throw error;
      }
      expectedHash = null;
    }
    let matches = false;
    let reported: string;
    if (expectedHash === null) {
      reported = "<manifest pre-image outside canonicalization domain>";
    } else if (!isPlainObject(attestationBlock)) {
      reported = `<attestation present but not an object: type=${attestationBlock === null ? "null" : typeof attestationBlock}>`;
    } else if (!Object.hasOwn(attestationBlock, "manifest_hash_in_report")) {
      reported = "<manifest_hash_in_report missing>";
    } else {
      const value = attestationBlock.manifest_hash_in_report;
      if (typeof value === "string" && value !== "" && isAscii(value)) {
        matches = digestEqual(value, expectedHash);
        reported = value;
      } else {
        reported = `<malformed manifest_hash_in_report: type=${value === null ? "null" : typeof value}>`;
      }
    }
    if (matches) {
      if (context.attestation_evidence_manifest_id === manifestId && attestationHashes.has(expectedHash as string)) {
        result.attestation_verified = true;
      } else {
        result.warnings.push(
          "attestation block binds this manifest but no independent hardware appraisal was supplied; attestation_verified reflects the binding only, not hardware provenance",
        );
      }
    } else {
      mismatches.push({
        field: expectedHash === null ? "attestation.manifest_hash_in_report" : "attestation",
        expected_hash: expectedHash ?? "<RFC 8785 canonicalizable manifest pre-image>",
        actual_hash: reported,
      });
    }
  }

  // --- Transparency (spec 3.6, 5.3). Only an independently appraised entry
  // ID, bound to this manifest, makes transparency_verified true.
  const requireTransparency = Boolean(context.require_transparency) || conformanceLevel >= 1;
  const entry = own(manifest, "transparency_log_entry");
  let transparencyPresent = false;
  if (isPlainObject(entry)) {
    const entryId = own(entry, "entry_uuid");
    transparencyPresent = typeof entryId === "string" && entryId !== "";
    if (context.transparency_evidence_manifest_id === manifestId && transparencyEntryIds.has(entryId as string)) {
      result.transparency_verified = true;
    }
  }
  let transparencyUnverifiable = false;
  if (requireTransparency && transparencyPresent && !result.transparency_verified) {
    result.warnings.push(
      "transparency receipt is present but was not independently verified against a trusted transparency-service policy",
    );
    transparencyUnverifiable = true;
  } else if (requireTransparency && !transparencyPresent) {
    result.warnings.push("no transparency receipt was supplied");
  }

  for (const gap of capabilityGaps) {
    result.warnings.push(gap);
  }

  // --- Final result. VALID requires a verified signature and nothing this
  // verifier could not check (spec 5.3).
  result.mismatch_details = mismatches;
  if (mismatches.length > 0) {
    result.result = "MISMATCH";
  } else if (signatureMissing) {
    result.result = "SIGNATURE_MISSING";
  } else if (!result.signature_verified) {
    result.result = "UNVERIFIABLE";
    if (issuerAuthorizationUndetermined) {
      result.warnings.push(
        "issuer key authorization could not be determined: no trusted_key_issuers policy was supplied, so the signature was not verified (spec 5.3.3)",
      );
    }
  } else if (transparencyUnverifiable) {
    result.result = "UNVERIFIABLE";
  } else if (fields.delegation_chain === "UNVERIFIABLE" || fields.hitl_record === "UNVERIFIABLE") {
    result.result = "UNVERIFIABLE";
  } else if (capabilityGaps.length > 0) {
    result.result = "UNVERIFIABLE";
  } else if (own(manifest, "profile") === COMPOSITION_ONLY_PROFILE) {
    result.result = "INCOMPLETE";
  } else if (requireTransparency && !transparencyPresent) {
    result.result = "INCOMPLETE";
  } else if (strictArtifacts && unverifiedBound.length > 0) {
    result.result = "INCOMPLETE";
  } else if (context.enforce_attestation && !result.attestation_verified) {
    result.result = "ATTESTATION_UNAVAILABLE";
  } else if (context.enforce_attestation && own(attestationBlock as Record<string, unknown>, "audit_key_sealed") !== true) {
    result.result = "ATTESTATION_UNAVAILABLE";
    result.warnings.push("enforce_attestation is set but attestation.audit_key_sealed is not true (spec 5.3)");
  } else if (context.enforce_attestation && own(object(artifacts.decision_trace), "audit_key_sealed") !== true) {
    result.result = "ATTESTATION_UNAVAILABLE";
    result.warnings.push(
      "enforce_attestation is set but the signed artifacts.decision_trace.audit_key_sealed is not true; the attestation block's copy is not covered by the signature (spec 3.2.7, 5.3)",
    );
  }

  if (unverifiedBound.length > 0) {
    result.warnings.push(
      `artifact bindings NOT verified (no runtime hashes provided for ${[...unverifiedBound].sort().join(", ")}); VALID reflects signature only`,
    );
  }
  return result;
}
