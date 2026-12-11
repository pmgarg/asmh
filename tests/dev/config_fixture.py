"""Shared builder-test configuration: a complete effective configuration that meets CR-0003 and the CR-0004 floors.
The two policy documents are DEVELOPMENT FIXTURES registered only through the test fixture in conftest.py; the real
approved-policy register (asmh/core/contracts/approved-policies.json) holds only owner-approved documents (governance/policies/), never these fixtures."""
from asmh.core.interfaces import record_digest

TRUST_DOC = {"min_slsa": 3, "fixture": "builder-test only"}
ADMISSION_DOC = {"allow_unpinned": False, "fixture": "builder-test only"}


def policy(pid, doc):
    return {"policy_id": pid, "digest": record_digest(doc), "document": doc}


TRUST = policy("dev-trust-fixture", TRUST_DOC)
ADMISSION = policy("dev-admission-fixture", ADMISSION_DOC)
DEV_POLICIES = (
    {"key": "provenance.trust_policy", "policy_id": TRUST["policy_id"], "digest": TRUST["digest"],
     "approved_by": "test-fixture", "decision_ref": "none", "status": "ACTIVE"},
    {"key": "dependencies.admission_policy", "policy_id": ADMISSION["policy_id"], "digest": ADMISSION["digest"],
     "approved_by": "test-fixture", "decision_ref": "none", "status": "ACTIVE"},
)
ROUTES = {"SOURCE_CODE": ["p1", "p2"], "SPEC": ["p1", "p2"], "PROMPT_TRACE": ["p1"], "PROJECT_MEMORY": ["p1"],
          "TEST_DATA": ["p1"], "SECRET": [], "CUSTOMER_DATA": [], "EVIDENCE_AUDIT": ["p1"]}
DENY_FLOOR = ["DENY-DESTRUCTIVE-FS", "DENY-PRIVILEGE-ESCALATION", "DENY-REMOTE-CONTENT-TO-SHELL",
              "DENY-WRITE-OUTSIDE-WORKSPACE", "DENY-SIGNER-ACCESS", "DENY-EVENT-LOG-ACCESS",
              "DENY-CLOUD-METADATA-ENDPOINTS"]
NON_WAIVABLE = ["REQ-1", "REQ-2", "ARC-2", "FUN-1", "FUN-2", "APV-1", "APV-2", "SEC-1", "SEC-2", "SUP-1", "SUP-2",
                "CMP-1", "OPS-1", "APV-3"]

BASE = {
    "sandbox.network_default_deny": True, "broker.secret_isolation": True, "policy.fail_closed": True,
    "tiers.separation": True, "sanitizer.enabled": True, "approvals.separation_of_duties": True,
    "budget.suspend_on_exhaustion": True, "audit.event_chain": True, "privacy.redaction": True,
    "memory.project_isolation": True, "identity.token_ttl": 900, "defect_reports.cap": 20,
    "egress.allowlist_policy": ["api.provider.example", "pypi.org"],
    "signer.allowed_identities": ["asmh-build-service", "asmh-verification-controller"],
    "gateway.provider_per_data_class": ROUTES,
    "policy.deny_floor": DENY_FLOOR + ["force-push"], "approvals.required_kinds": ["SPEC", "DISCOVERY", "ESCALATION",
                                                                                  "RELEASE"],
    "gates.non_waivable_items": NON_WAIVABLE,
    "provenance.trust_policy": TRUST, "dependencies.admission_policy": ADMISSION,
}
