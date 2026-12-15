"""Re-review 16, section 8 "fails on the original": behavioural probes of the CP16-04 and CP16-05 negative cases
against main af97e7a. Run from a checkout of af97e7a (PYTHONPATH=that checkout). Each line prints what the original
code did with the attack input; "ACCEPTED" is the defect the corresponding test in tests/dev/test_dep_sources.py,
test_dep_controller.py or test_signer_deploy.py now refuses. The new tests themselves cannot be collected on af97e7a
(asmh.security.dep_sources, asmh.security.pep740 and asmh.security.project_signer do not exist there)."""
from __future__ import annotations

import json
import sys
import tempfile
import urllib.request
from pathlib import Path

from asmh.security import dep_controller as dc
from asmh.security import dep_install as di


def line(case: str, outcome: str, detail: str = "") -> None:
    print(f"{case:<48} {outcome:<9} {detail}")


# CP16-04 (1) approved name with an unauthorized endpoint: the controller checks the registry *name* only
try:
    r = dc.PypiRegistry("https://169.254.169.254", registry="pypi")       # metadata address under an approved name
    line("registry_name_with_unapproved_endpoint", "ACCEPTED", f"base={r.base} registry={r.registry}")
except Exception as e:  # noqa: BLE001 - the probe reports either outcome
    line("registry_name_with_unapproved_endpoint", "refused", repr(e))

# (2) artifact URL outside the approved destinations; (4) no resolved-address check (the opener gets a URL only)
asked: list[str] = []
rel = {"info": {"license_expression": "MIT"}, "vulnerabilities": [],
       "urls": [{"packagetype": "bdist_wheel", "filename": "x-1.0-py3-none-any.whl", "yanked": False,
                 "url": "https://attacker.example/x-1.0-py3-none-any.whl", "digests": {"sha256": "0" * 64}}]}


def opener(url: str):
    asked.append(url)
    if url.endswith("/pypi/x/json"):
        return 200, json.dumps({"releases": {}}).encode()
    if url.endswith("/pypi/x/1.0/json"):
        return 200, json.dumps(rel).encode()
    return 200, b"not a wheel"


reg = dc.PypiRegistry("https://pypi.org", registry="pypi", opener=opener)
fa = reg.fetch("x", "1.0", Path(tempfile.mkdtemp()), dc.default_environment())
out = [u for u in asked if "attacker.example" in u]
line("artifact_url_outside_approved_destinations", "ACCEPTED" if out else "refused", f"downloaded from {out}")
line("unauthorized_resolved_address", "UNCHECKED",
     "opener(url) is called with a URL; no address is resolved or checked before urllib connects")

# (3) redirects: the default opener follows them without any check
h = [type(x).__name__ for x in urllib.request.build_opener().handlers]
line("redirect_outside", "ACCEPTED" if "HTTPRedirectHandler" in h else "refused",
     "urllib.request.urlopen follows 30x with HTTPRedirectHandler (no destination check)")

# provenance: never checked for PyPI
line("publisher_provenance", "NOT_CHECKED", f"publisher_verified={fa.facts.get('publisher_verified')!r}")

# scratch admission reused for a product; revocation; merge boundary
fields = set(di.ClosureAdmission.__dataclass_fields__)
line("scratch_admission_reused_for_product", "ACCEPTED" if "scope" not in fields else "refused",
     f"ClosureAdmission fields have no scope: {'scope' not in fields}; install() has no purpose")
line("revoked_admission", "NO_CONTROL" if not hasattr(di.EngineDependencyAdmissions, "revoke") else "present",
     "EngineDependencyAdmissions has no revoke()")
line("merge_boundary_recheck", "NO_CONTROL" if not hasattr(dc.DependencyController, "merge_check") else "present",
     "DependencyController has no merge-time check of the tree's dependencies")

# CP16-05 one key per identity for every project; a store of project B accepts B evidence by A's key
sys.path.insert(0, ".")
from asmh.security.api import SignerKeyRegister, SigningService, generate_key_pair  # noqa: E402
from asmh.thread.api import EvidenceProducer, EvidenceStore, EvidenceVerifier  # noqa: E402
from tests.dev.policy_fixtures import ensure_tools  # noqa: E402

ensure_tools()
trust = json.loads(Path("governance/policies/asmh-trust-policy-v3.json").read_text())
d = Path(tempfile.mkdtemp())
ctrl = "asmh-verification-controller"
svc = SigningService({ctrl: generate_key_pair(d / "k", "pw")}, trust_policy=trust)
CTRL = ctrl


def evidence(project: str, n: int) -> dict:
    """A K5 verification-evidence record of `project` (the record shape the verification controller produces)."""
    return {"id": f"evd_01J0SGN{n:019d}", "version": 1, "project_id": project, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-14T00:00:00.000Z", "created_by": {"id": CTRL, "kind": "service"},
            "scope": "CRITERION",
            "subject": {"requirement": {"id": "req_01J0SGN0000000000000000000", "version": 1,
                                        "criterion_id": "req_01J0SGN0000000000000000000.AC1"},
                        "source_commit": "a" * 40, "artifact_digests": ["sha256:" + "b" * 64]},
            "test_suite": {"tier": 2, "suite_id": "protected-ac1", "digest": "sha256:" + "c" * 64},
            "environment_digest": "sha256:" + "e" * 64,
            "policy_bundle": {"version": "1.0.0-phase1.3", "digest": "sha256:" + "d" * 64},
            "verifier": {"kind": "service", "identity": CTRL, "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": "PASS", "details": "1/1", "logs_digest": "sha256:" + "f" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}



pa, pb = "prj_01J0SGNA000000000000000000", "prj_01J0SGNB000000000000000000"
prod = EvidenceProducer(svc)
ea, eb = prod.produce(evidence(pa, 1)), prod.produce(evidence(pb, 2))
same = ea["signatures"][0]["keyid"] == eb["signatures"][0]["keyid"]
line("one_key_across_projects", "ACCEPTED" if same else "refused", f"same keyid for {pa[:12]} and {pb[:12]}: {same}")
v = EvidenceVerifier(trust, SignerKeyRegister.from_records(svc.public_keys()))
EvidenceStore(d / "b.sqlite", v, project_id=pb).append_evidence(eb)
line("key_not_bound_to_project", "ACCEPTED", "B's store accepts evidence signed by the key that also signs A's")
line("rotation_and_key_revocation", "NO_CONTROL" if not hasattr(svc, "rotate") else "present",
     "no rotate/revoke-key; signer_deploy has only `serve`")
