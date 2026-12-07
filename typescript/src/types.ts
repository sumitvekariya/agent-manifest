/**
 * Verification inputs and results.
 *
 * Member names are the spec's and the reference SDK's (snake_case), not
 * camelCase: `VerificationContext` maps one to one onto the `context` object of
 * every AM-VEC vector, and `VerificationResult` onto the spec section 5.2
 * result, so both cross the language boundary unchanged.
 */

export type OverallResult =
  | "VALID"
  | "MISMATCH"
  | "EXPIRED"
  | "REVOKED"
  | "INCOMPLETE"
  | "ATTESTATION_UNAVAILABLE"
  | "INCOMPATIBLE_VERSION"
  | "SIGNATURE_MISSING"
  | "UNVERIFIABLE";

export type FieldResult = "MATCH" | "MISMATCH" | "NOT_BOUND" | "EXPIRED" | "EXTENDED";

export type DelegationResult = "VALID" | "INVALID" | "NOT_PRESENT" | "UNVERIFIABLE";

export type ConfigurationAssurance = "PASSED" | "FLAGGED" | "NOT_ASSESSED";

export type HitlResult =
  | "APPROVED"
  | "EXPIRED"
  | "NOT_REQUIRED"
  | "MISSING"
  | "APPROVAL_INSUFFICIENT"
  | "INVALID"
  | "UNVERIFIABLE";

export interface HitlAdmissibilityResult {
  status: "UNDECIDABLE" | "NOT_REQUIRED";
  reason:
    | "verification_incomplete"
    | "approval_not_required"
    | "current_state_evidence_unavailable"
    | "approval_checks_not_satisfied";
}

export interface MismatchDetail {
  field: string;
  expected_hash: string;
  actual_hash: string;
}

export interface FieldsVerified {
  system_prompt: FieldResult;
  policy_bundle: FieldResult;
  tool_manifest: FieldResult;
  model_identity: FieldResult;
  rag_corpus: FieldResult;
  memory_baseline: FieldResult;
  decision_trace: FieldResult;
  supply_chain: FieldResult;
  delegation_chain: DelegationResult;
  hitl_record: HitlResult;
}

export interface AgentCorrelation {
  agent_uid: string;
  agent_instance_uid: string | null;
  manifest_id: string;
}

export interface VerificationResult {
  manifest_id: string;
  verified_at: string;
  challenge_nonce: string | null;
  result: OverallResult;
  signature_verified: boolean;
  transparency_verified: boolean;
  attestation_verified: boolean;
  fields_verified: FieldsVerified;
  configuration_assurance: ConfigurationAssurance;
  hitl_admissibility: HitlAdmissibilityResult;
  mismatch_details: MismatchDetail[];
  warnings: string[];
  correlation: AgentCorrelation | null;
}

/**
 * What the caller knows about the running agent, and which keys it trusts.
 * Every member is optional and defaults as in the reference SDK.
 */
export interface VerificationContext {
  system_prompt_hash?: string | null;
  policy_bundle_hash?: string | null;
  enforcement_mode?: string | null;
  tool_catalog_hash?: string | null;
  model_version?: string | null;
  rag_corpus_merkle_root?: string | null;
  memory_snapshot_hash?: string | null;
  audit_chain_root?: string | null;
  /** Accepted, not evaluated in this version: see README. */
  audit_chain_continuity?: unknown;
  container_image_digest?: string | null;
  challenge_nonce?: string | null;
  purpose?: string | null;
  verifier_id?: string | null;
  enforce_hitl?: boolean;
  enforce_attestation?: boolean;
  min_slsa_level?: number;
  /** key_id (sha256 hex of the public key bytes) to base64url public key. */
  trusted_keys?: Record<string, string>;
  /** key_id to the issuers authorized to sign with it. Absent means no policy. */
  trusted_key_issuers?: Record<string, string[]> | null;
  delegation_public_keys?: Record<string, string>;
  /** approver_id to base64url Ed25519 public key. */
  approver_public_keys?: Record<string, string>;
  verified_transparency_entry_ids?: Iterable<string>;
  verified_transparency_receipt_hashes?: Iterable<string>;
  transparency_evidence_manifest_id?: string | null;
  /** Manifest hashes an independent hardware appraisal passed. */
  verified_attestation_manifest_hashes?: Iterable<string>;
  attestation_evidence_manifest_id?: string | null;
  require_transparency?: boolean;
  strict_artifact_verification?: boolean;
  require_delegation?: boolean;
  conformance_level?: number;
}

export interface VerifyOptions {
  /** The verification time. Defaults to the current time. */
  now?: Date;
}
