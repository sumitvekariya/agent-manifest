"""Differential corpus: mutated v0.1 manifests, with the reference SDK's verdict for each.

Every v0.1 vector that needs no revocation store is crossed with a set of
manifest mutations and a set of verifier configurations. A mutation that changes
a signed member re-signs with the vectors' test key (seed 00..1f, see
python/tests/vectors/generate.py), so the case tests the rule it names and not a
broken signature. The reference's result for each case is written beside the
inputs; run.mjs runs the TypeScript verifier over the same inputs and compares.

Run from typescript/, with the reference SDK installed:

    python differential/generate_cases.py
    node differential/run.mjs
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = Path(__file__).resolve().parent / "build"
sys.path.insert(0, str(ROOT / "python"))
from agent_manifest import _verify as V
from tests.vectors.generate import _sign

VEC = ROOT / "python/tests/vectors"
index = json.loads((VEC / "index.json").read_text())["vectors"]
vectors = [json.loads((VEC / e["file"]).read_text()) for e in index]
vectors = [v for v in vectors if "manifest" in v and not v.get("revoke")]

def resign(m):
    m = copy.deepcopy(m)
    m.pop("signature", None)
    return _sign(m)

CTX = {
  "as-is": lambda c: c,
  "no-keys": lambda c: {**c, "trusted_keys": {}},
  "no-issuer-policy": lambda c: {k: v for k, v in c.items() if k != "trusted_key_issuers"},
  "lenient": lambda c: {**c, "strict_artifact_verification": False},
  "enforce-hitl": lambda c: {**c, "enforce_hitl": True},
  "enforce-attestation": lambda c: {**c, "enforce_attestation": True},
  "level1": lambda c: {**c, "conformance_level": 1},
  "level2": lambda c: {**c, "conformance_level": 2},
  "require-transparency": lambda c: {**c, "require_transparency": True},
  "require-delegation": lambda c: {**c, "require_delegation": True},
}

DEL = object()


def m_set(path, value, sign=True):
    def f(m):
        m = copy.deepcopy(m)
        t = m
        for p in path[:-1]:
            t = t.setdefault(p, {})
        if value is DEL:
            t.pop(path[-1], None)
        else:
            t[path[-1]] = value
        return resign(m) if sign else m
    return f



def H(c):
    return "sha256:" + c * 64


MUT = {
  "none": lambda m: m,
  "tamper-unsigned": m_set(["agent_id"], "spiffe://evil", sign=False),
  "drop-issuer": m_set(["issuer"], DEL),
  "issuer-null": m_set(["issuer"], None),
  "extra-member": m_set(["x_extra"], 1),
  "v02-detached": m_set(["version"], "0.2"),
  "pq-profile": m_set(["crypto_profile"], "post-quantum"),
  "alg-missing": m_set(["signature", "algorithm"], DEL, sign=False),
  "alg-unknown": m_set(["signature", "algorithm"], "RSA", sign=False),
  "alg-mldsa": m_set(["signature", "algorithm"], "ML-DSA-65", sign=False),
  "keyid-unknown": m_set(["signature", "key_id"], "00" * 32, sign=False),
  "sig-padded": m_set(["signature", "signature_value"], "AAAA====", sign=False),
  "sig-short": m_set(["signature", "signature_value"], "AAAA", sign=False),
  "no-signature": m_set(["signature"], DEL, sign=False),
  "signature-null": m_set(["signature"], None, sign=False),
  "bad-uuid": m_set(["manifest_id"], "not-a-uuid"),
  "future-issued": m_set(["issued_at"], "2099-01-01T00:00:00Z"),
  "bad-expires": m_set(["expires_at"], "tomorrow"),
  "naive-expires": m_set(["expires_at"], "2099-12-31T23:59:59"),
  "drop-policy": m_set(["artifacts", "policy_bundle"], DEL),
  "unknown-artifact": m_set(["artifacts", "future_artifact"], {"hash": H("f")}),
  "enforcement-mode": m_set(["artifacts", "policy_bundle", "enforcement_mode"], "enforce"),
  "assurance-flagged": m_set(["artifacts", "system_prompt", "assurance_test"], {"result": "flagged"}),
  "assurance-passed": m_set(["artifacts", "system_prompt", "assurance_test"], {"result": "passed"}),
  "rag-clean-unbound": m_set(["artifacts", "rag_corpus"], {"merkle_root": H("e"), "poisoning_scan": {"result": "clean"}}),
  "rag-subject-wrong": m_set(["artifacts", "rag_corpus"], {"merkle_root": H("e"), "poisoning_scan": {"result": "clean", "subject_digest": H("1")}}),
  "rag-not-scanned": m_set(["artifacts", "rag_corpus"], {"merkle_root": H("e"), "poisoning_scan": {"result": "not-scanned"}}),
  "mem-logonly": m_set(["artifacts", "memory_baseline"], {"snapshot_hash": H("d"), "drift_policy": "log-only"}),
  "mem-ttl-live": m_set(["artifacts", "memory_baseline"], {"snapshot_hash": H("d"), "approved_at": "2025-01-01T00:00:00Z", "ttl_seconds": 3153600000}),
  "supply-chain": m_set(["artifacts", "supply_chain"], {"container_image_digest": H("7")}),
  "trace-sealed": m_set(["artifacts", "decision_trace"], {"audit_chain_root": H("c"), "audit_key_sealed": True}),
  "attest-null": m_set(["attestation"], None, sign=False),
  "attest-nohash": m_set(["attestation"], {"platform": "tpm"}, sign=False),
  "attest-wrong": m_set(["attestation"], {"platform": "tpm", "manifest_hash_in_report": H("0")}, sign=False),
  "tlog-entry": m_set(["transparency_log_entry"], {"entry_uuid": "abc"}, sign=False),
  "hitl-empty": m_set(["hitl_record"], {"required": True, "approvals": []}),
  "hitl-notrequired": m_set(["hitl_record"], {"required": False, "approvals": []}),
  "hitl-baddur": m_set(["hitl_record"], {"required": True, "approvals": [{"approved_at": "2025-01-01T00:00:00Z", "approved_scope": {"approval_duration_seconds": 0}}]}),
  "hitl-naive": m_set(["hitl_record"], {"required": True, "approvals": [{"approved_at": "2025-01-01T00:00:00", "approved_scope": {"approval_duration_seconds": 3600}}]}),
  "hitl-nokey": m_set(["hitl_record"], {"required": True, "approvals": [{"approver_id": "mailto:bob@example.com", "approved_at": "2025-01-01T00:00:00Z", "approved_scope": {"approval_duration_seconds": 3153600000}, "approval_signature": "AA"}]}),
  "hitl-overflow": m_set(["hitl_record"], {"required": True, "approvals": [{"approver_id": "mailto:alice@example.com", "approved_at": "2025-01-01T00:00:00Z", "approved_scope": {"approval_duration_seconds": 9007199254740991}, "approval_signature": "AA"}]}),
}

cases = []
for v in vectors:
    for mname, mut in MUT.items():
        m = mut(v["manifest"])
        for cname, cf in CTX.items():
            ctx = cf(copy.deepcopy(v["context"]))
            try:
                r = V.verify_manifest(m, V.VerificationContext(**ctx), V.RevocationStore())
                py = {"result": r.result.value, "signature_verified": r.signature_verified,
                      "attestation_verified": r.attestation_verified, "transparency_verified": r.transparency_verified,
                      "fields": {k: getattr(r.fields_verified, k).value for k in type(r.fields_verified).model_fields},
                      "mismatch_fields": sorted(d.field for d in r.mismatch_details)}
            # Any exception is an outcome to record: verify_manifest is meant to
            # return a verdict for every manifest, so one that raises is a finding.
            except Exception as e:  # noqa: BLE001
                py = {"error": f"{type(e).__name__}: {e}"[:200]}
            cases.append({"id": f"{v['id']}/{mname}/{cname}", "manifest": m, "context": ctx, "py": py})
BUILD.mkdir(exist_ok=True)
(BUILD / "cases.json").write_text(json.dumps(cases))
print(len(cases), "cases;", sum("error" in c["py"] for c in cases), "reference exceptions")
