/**
 * The schema gate: `_verify._strict_schema_violations`.
 *
 * The reference validates a manifest against its pydantic model and fails
 * closed on every error except legacy omissions nested inside the document.
 * This does the same against the model's own JSON Schema export
 * (schema/manifest.schema.json, written by scripts/export_schema.py), so both
 * gates read one definition:
 *
 * 1. The export is interpreted here. It uses a small keyword set (`type`,
 *    `properties`, `required`, `additionalProperties`, `items`, `anyOf` with a
 *    null branch, `$ref`, `enum`, `const`, `pattern`, bounds and lengths, and
 *    the `date-time` format), and an unknown keyword is an error, not a skip.
 * 2. The rules the export cannot express are ported by hand below: the model
 *    validators of models.py. As in pydantic, each runs only when every member
 *    of its own object validated, so a manifest-level rule (the validity-window
 *    length, the profile rules, the delegation depth) runs only on a manifest
 *    with no error anywhere, tolerated omissions included.
 * 3. The reference's filter is applied: a missing member below the top level
 *    is tolerated, except `approval_duration_seconds`; a missing top-level
 *    `issuer` is tolerated on v0.1 only.
 *
 * Where pydantic coerces (a numeric string for an integer, an epoch number for
 * a timestamp), this refuses. It is never more lenient than the reference.
 */

import { MANIFEST_SCHEMA } from "./generated/manifest-schema.js";
import { isPlainObject } from "./text.js";
import { parseManifestTimestamp } from "./time.js";

export const EVIDENCE_REQUIREMENTS_PROFILE = "evidence-requirements-experimental-v1";
export const COMPOSITION_ONLY_PROFILE = "composition-only";

export type Violation = [location: string, message: string];

type Json = Record<string, unknown>;
type Path = (string | number)[];
interface Finding {
  loc: Path;
  /** "missing" is the one kind the legacy filter may tolerate. */
  kind: "missing" | "invalid";
  msg: string;
}

const ROOT = MANIFEST_SCHEMA as Json;
const DEFS = (ROOT.$defs ?? {}) as Record<string, Json>;

const KNOWN_KEYWORDS = new Set([
  "$defs", "$ref", "additionalProperties", "anyOf", "const", "default", "description", "enum",
  "exclusiveMinimum", "format", "items", "maxItems", "maxLength", "maximum", "minItems",
  "minLength", "minimum", "pattern", "properties", "required", "title", "type",
]);
const KNOWN_FORMATS = new Set(["date-time", "uuid"]);
const PATTERNS = new Map<string, RegExp>();

function pattern(source: string): RegExp {
  let compiled = PATTERNS.get(source);
  if (compiled === undefined) {
    compiled = new RegExp(source);
    PATTERNS.set(source, compiled);
  }
  return compiled;
}

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  if (typeof value === "object") return isPlainObject(value) ? "object" : "unsupported";
  return typeof value;
}

/** Validate *value* against *schema*, appending every finding to *out*. */
function validate(schema: Json, value: unknown, loc: Path, out: Finding[]): void {
  for (const keyword of Object.keys(schema)) {
    if (!KNOWN_KEYWORDS.has(keyword)) {
      throw new Error(`manifest schema uses the keyword ${keyword}, which this verifier does not implement`);
    }
  }
  if (typeof schema.$ref === "string") {
    const name = schema.$ref.replace("#/$defs/", "");
    const target = DEFS[name];
    if (target === undefined) {
      throw new Error(`manifest schema refers to the unknown definition ${name}`);
    }
    const before = out.length;
    validate(target, value, loc, out);
    if (out.length === before) {
      MODEL_VALIDATORS[name]?.(value as Json, loc, out);
    }
    return;
  }
  if (Array.isArray(schema.anyOf)) {
    const branches = schema.anyOf as Json[];
    const others = branches.filter((branch) => branch.type !== "null");
    if (value === null && others.length < branches.length) {
      return;
    }
    if (others.length !== 1) {
      throw new Error("manifest schema has a union this verifier does not implement");
    }
    validate(others[0] as Json, value, loc, out);
    return;
  }
  const invalid = (msg: string) => out.push({ loc, kind: "invalid", msg });
  const actual = typeOf(value);
  if (typeof schema.type === "string") {
    const ok = schema.type === actual || (schema.type === "number" && actual === "integer");
    if (!ok) {
      invalid(`Input should be a valid ${schema.type}`);
      return;
    }
  }
  if ("const" in schema && value !== schema.const) {
    invalid(`Input should be ${JSON.stringify(schema.const)}`);
    return;
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    invalid(`Input should be ${schema.enum.map((v) => JSON.stringify(v)).join(" or ")}`);
    return;
  }
  if (typeof value === "string") {
    const length = [...value].length;
    if (typeof schema.minLength === "number" && length < schema.minLength) {
      invalid(`String should have at least ${schema.minLength} characters`);
    }
    if (typeof schema.maxLength === "number" && length > schema.maxLength) {
      invalid(`String should have at most ${schema.maxLength} characters`);
    }
    if (typeof schema.pattern === "string" && !pattern(schema.pattern).test(value)) {
      invalid(`String should match pattern ${schema.pattern}`);
    }
    if (typeof schema.format === "string") {
      if (!KNOWN_FORMATS.has(schema.format)) {
        throw new Error(`manifest schema uses the format ${schema.format}, which this verifier does not implement`);
      }
      // "uuid" always comes with a pattern, checked above.
      if (schema.format === "date-time" && parseManifestTimestamp(value) === null) {
        invalid("Input should be a valid datetime");
      }
    }
  }
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      invalid(`Input should be greater than or equal to ${schema.minimum}`);
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      invalid(`Input should be less than or equal to ${schema.maximum}`);
    }
    if (typeof schema.exclusiveMinimum === "number" && value <= schema.exclusiveMinimum) {
      invalid(`Input should be greater than ${schema.exclusiveMinimum}`);
    }
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      invalid(`List should have at least ${schema.minItems} items`);
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      invalid(`List should have at most ${schema.maxItems} items`);
    }
    if (isPlainObject(schema.items)) {
      value.forEach((item, index) => validate(schema.items as Json, item, [...loc, index], out));
    }
  }
  if (isPlainObject(value)) {
    const properties = (schema.properties ?? {}) as Record<string, Json>;
    for (const name of (schema.required ?? []) as string[]) {
      if (!Object.hasOwn(value, name)) {
        out.push({ loc: [...loc, name], kind: "missing", msg: "Field required" });
      }
    }
    for (const [name, member] of Object.entries(value)) {
      const memberSchema = Object.hasOwn(properties, name) ? properties[name] : undefined;
      if (memberSchema !== undefined) {
        validate(memberSchema, member, [...loc, name], out);
      } else if (schema.additionalProperties === false) {
        out.push({ loc: [...loc, name], kind: "invalid", msg: "Extra inputs are not permitted" });
      } else if (isPlainObject(schema.additionalProperties)) {
        validate(schema.additionalProperties, member, [...loc, name], out);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Model validators of models.py that JSON Schema cannot express. Each is called
// only when its object produced no finding, so every required member is present
// and well typed. A member the object omits reads as its schema default.
// ---------------------------------------------------------------------------

function member(definition: string, object: Json, name: string): unknown {
  if (Object.hasOwn(object, name)) {
    return object[name];
  }
  const schema = ((DEFS[definition]?.properties ?? {}) as Record<string, Json>)[name];
  return schema?.default ?? null;
}

const present = (value: unknown) => value !== null && value !== undefined && value !== "";

type ModelValidator = (object: Json, loc: Path, out: Finding[]) => void;

function rule(definition: string, check: (get: (name: string) => unknown) => string | null): ModelValidator {
  return (object, loc, out) => {
    const msg = check((name) => member(definition, object, name));
    if (msg !== null) {
      out.push({ loc, kind: "invalid", msg });
    }
  };
}

const MODEL_VALIDATORS: Record<string, ModelValidator> = {
  // ApprovedScope._duration_matches_shared_check: the schema's `integer >= 1`
  // plus the JCS safe-integer bound of _check_hitl_approval_duration.
  ApprovedScope: (object, loc, out) => {
    const duration = object.approval_duration_seconds;
    if (typeof duration === "number" && duration > 9007199254740991) {
      out.push({ loc: [...loc, "approval_duration_seconds"], kind: "invalid", msg: "approval_duration_seconds is out of range" });
    }
  },
  HitlApproval: rule("HitlApproval", (get) =>
    get("approver_identity_type") === "oidc" && !present(get("approver_oidc_issuer"))
      ? "approver_oidc_issuer is REQUIRED when approver_identity_type is 'oidc' (spec Section 3.5)"
      : null,
  ),
  AssuranceTest: rule("AssuranceTest", (get) =>
    get("result") !== "not-assessed" && get("assessed_at") === null
      ? "assessed_at is REQUIRED when result is 'passed' or 'flagged' (spec Section 3.2.1.1)"
      : null,
  ),
  PolicyBundleBinding: rule("PolicyBundleBinding", (get) =>
    (get("policy_language") === "yaml-agt" || get("policy_language") === "composite") && get("agt_version") === null
      ? "agt_version is REQUIRED for this policy_language (spec Section 3.2.2)"
      : null,
  ),
  ModelIdentityBinding: rule("ModelIdentityBinding", (get) => {
    const deployment = get("deployment_type");
    if (deployment === "api" || deployment === "third-party-api") {
      if (get("model_hash") !== null) return "model_hash MUST be null for an API deployment (spec Section 3.2.4)";
      if (get("model_attestation_type") !== "provider-asserted") {
        return "model_attestation_type MUST be 'provider-asserted' when model_hash is null (spec Section 3.2.4)";
      }
      return null;
    }
    if (get("model_hash") === null) return "model_hash is REQUIRED for this deployment_type";
    if (get("model_attestation_type") !== "hash-bound") {
      return "model_attestation_type MUST be 'hash-bound' when model_hash is non-null (spec Section 3.2.4)";
    }
    return null;
  }),
  MemoryBaselineBinding: rule("MemoryBaselineBinding", (get) => {
    const type = get("memory_type");
    if (type === "none") {
      if (get("snapshot_hash") !== null) return "snapshot_hash MUST be null when memory_type is 'none' (spec Section 3.2.6)";
    } else if (get("snapshot_hash") === null) {
      return "snapshot_hash is REQUIRED for this memory_type (spec Section 3.2.6)";
    }
    if ((type === "persistent" || type === "shared") && get("ttl_seconds") === null) {
      return "ttl_seconds is REQUIRED when memory_type is 'persistent' or 'shared' (spec Section 3.2.6)";
    }
    if (type === "shared" && get("shared_memory_owner") === null) {
      return "shared_memory_owner is REQUIRED when memory_type is 'shared' (spec Section 3.2.6)";
    }
    return null;
  }),
  DecisionTraceBinding: rule("DecisionTraceBinding", (get) => {
    const first = parseManifestTimestamp(get("first_entry_at"));
    const last = parseManifestTimestamp(get("last_entry_at"));
    return first !== null && last !== null && first.utcMicros > last.utcMicros
      ? "first_entry_at must not be after last_entry_at"
      : null;
  }),
  ManifestSignature: rule("ManifestSignature", (get) => {
    const hybrid = present(get("classical_signature")) || present(get("pq_signature"));
    if (get("algorithm") === "hybrid-Ed25519-ML-DSA-65") {
      return present(get("classical_signature")) && present(get("pq_signature"))
        ? null
        : "classical_signature and pq_signature are REQUIRED for the hybrid algorithm (spec Section 3.6)";
    }
    if (!present(get("signature_value"))) return "signature_value is REQUIRED for this algorithm (spec Section 3.6)";
    return hybrid ? "classical_signature and pq_signature are only valid for the hybrid algorithm (spec Section 3.6)" : null;
  }),
};

const NESTED_ARTIFACTS = [
  "system_prompt", "policy_bundle", "tool_manifest", "model_identity",
  "rag_corpus", "memory_baseline", "decision_trace", "supply_chain",
];
const ARTIFACT_NAMES = [...NESTED_ARTIFACTS, "delegation_chain", "hitl_record"];
const FULL_BINDING_REQUIRED = ["system_prompt", "policy_bundle", "model_identity"];

const HOUR_MICROS = 3_600n * 1_000_000n;
const YEAR_MICROS = 365n * 24n * HOUR_MICROS;

/** `_full_binding_violation`, which the reference re-checks on the raw document. */
function fullBindingViolation(manifest: Json): string | null {
  const profile = manifest.profile ?? null;
  if (profile !== null && profile !== EVIDENCE_REQUIREMENTS_PROFILE) {
    return null;
  }
  const artifacts = manifest.artifacts;
  if (!isPlainObject(artifacts)) {
    return null;
  }
  const missing = FULL_BINDING_REQUIRED.filter((name) => (artifacts[name] ?? null) === null);
  return missing.length === 0 ? null : `full-binding manifest is missing required artifacts: ${missing.join(", ")}`;
}

/** Manifest's own model validators; called only on a manifest with no finding at all. */
function manifestRules(manifest: Json): string[] {
  const found: string[] = [];
  const issued = parseManifestTimestamp(manifest.issued_at);
  const expires = parseManifestTimestamp(manifest.expires_at);
  if (issued !== null && expires !== null) {
    const window = expires.utcMicros - issued.utcMicros;
    if (window < HOUR_MICROS) {
      found.push("expires_at must be at least 1 hour after issued_at");
    } else if (window > YEAR_MICROS) {
      found.push("expires_at must not be more than 365 days after issued_at");
    }
  }

  const profile = manifest.profile ?? null;
  const artifacts = manifest.artifacts as Json;
  const bound = new Set(NESTED_ARTIFACTS.filter((name) => (artifacts[name] ?? null) !== null));
  if ((manifest.delegation_chain ?? null) !== null) bound.add("delegation_chain");
  if ((manifest.hitl_record ?? null) !== null) bound.add("hitl_record");
  const declared = (manifest.unbound_artifacts ?? null) as string[] | null;
  if (profile === null || profile === EVIDENCE_REQUIREMENTS_PROFILE) {
    if (profile !== null && (manifest.version !== "0.2" || (manifest.evidence_requirements ?? null) === null)) {
      found.push("experimental requirements need v0.2 and a signed block");
    } else if (declared !== null) {
      found.push("unbound_artifacts is only valid when profile is 'composition-only'");
    } else {
      const missing = fullBindingViolation(manifest);
      if (missing !== null) found.push(missing);
    }
  } else {
    const names = declared ?? [];
    const overlap = names.filter((name) => bound.has(name)).sort();
    const undeclared = ARTIFACT_NAMES.filter((name) => !bound.has(name) && !names.includes(name)).sort();
    if (names.length === 0) {
      found.push("unbound_artifacts must be non-empty for profile 'composition-only'");
    } else if (new Set(names).size !== names.length) {
      found.push("unbound_artifacts must not contain duplicates");
    } else if (overlap.length > 0) {
      found.push(`artifacts cannot be both bound and declared unbound: ${overlap.join(", ")}`);
    } else if (undeclared.length > 0) {
      found.push(`composition-only manifest omits artifacts without declaring them unbound: ${undeclared.join(", ")}`);
    }
  }

  const chain = manifest.delegation_chain;
  if (Array.isArray(chain) && chain.length > 0) {
    const grant = (chain[0] as Json).scope_grant as Json;
    const rootMax = member("ScopeGrant", grant, "max_delegation_depth") as number;
    if (chain.length - 1 > rootMax) {
      found.push(`delegation_chain depth ${chain.length - 1} exceeds root max_delegation_depth ${rootMax}`);
    } else {
      const wrong = chain.findIndex((hop, index) => (hop as Json).hop !== index);
      if (wrong !== -1) found.push(`delegation_chain[${wrong}].hop is ${String((chain[wrong] as Json).hop)}, expected ${wrong}`);
    }
  }
  return found;
}

/** Every fail-closed schema violation in *manifest*: `[location, message]` pairs. */
export function schemaViolations(input: Record<string, unknown>): Violation[] {
  // An empty or null chain means "no delegation"; the model wants it omitted.
  let manifest = input;
  const chain = input.delegation_chain;
  if (chain === null || chain === undefined || (Array.isArray(chain) && chain.length === 0)) {
    manifest = Object.fromEntries(Object.entries(input).filter(([name]) => name !== "delegation_chain"));
  }
  const legacyV01 = manifest.version === "0.1";
  const experimental = manifest.profile === EVIDENCE_REQUIREMENTS_PROFILE;

  const findings: Finding[] = [];
  validate(ROOT, manifest, [], findings);
  // Manifest._evidence_requirements_opt_in.
  if ((manifest.evidence_requirements ?? null) !== null && !experimental) {
    findings.push({ loc: ["evidence_requirements"], kind: "invalid", msg: "Extra inputs are not permitted" });
  }
  // HitlApproval._approver_id_must_not_be_spiffe, a field validator: it runs
  // whenever approver_id is a string, whatever else the approval is missing.
  const approvals = isPlainObject(manifest.hitl_record) ? manifest.hitl_record.approvals : null;
  if (Array.isArray(approvals)) {
    approvals.forEach((approval, index) => {
      if (isPlainObject(approval) && typeof approval.approver_id === "string" && approval.approver_id.startsWith("spiffe://")) {
        findings.push({
          loc: ["hitl_record", "approvals", index, "approver_id"],
          kind: "invalid",
          msg: "approver_id MUST NOT be a SPIFFE URI (spec Section 3.5)",
        });
      }
    });
  }
  if (findings.length === 0) {
    return manifestRules(manifest).map((msg) => ["", msg]);
  }

  const violations: Violation[] = [];
  for (const { loc, kind, msg } of findings) {
    const tolerated =
      !experimental &&
      kind === "missing" &&
      (loc.length > 1 || (loc.length === 1 && loc[0] === "issuer" && legacyV01)) &&
      loc[loc.length - 1] !== "approval_duration_seconds";
    if (!tolerated) {
      violations.push([loc.map(String).join("."), msg]);
    }
  }
  const missingBinding = fullBindingViolation(manifest);
  if (missingBinding !== null && !violations.some(([, msg]) => msg.startsWith("full-binding manifest is missing"))) {
    violations.push(["artifacts", missingBinding]);
  }
  return violations;
}
