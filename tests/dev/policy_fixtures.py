"""Shared fixtures for the policy engine and bundle tests (S1.4.1, S1.4.2).

Keys are synthetic, generated per test session with the pinned cosign; they stand for an author and a security
approver and never represent the owner. The pinned OPA and cosign binaries are fetched (digest-checked) if missing,
so these tests run, never skip, in CI.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

PRJ = "prj_01J00000000000000000000000"
RUN = "run_01J00000000000000000000000"
TSK = "tsk_01J00000000000000000000000"


def ensure_tools() -> None:
    import fetch_policy_tools
    for name in ("opa", "cosign"):
        fetch_policy_tools.ensure(name)


def make_keys(tmp: Path):
    from asmh.security.api import generate_key_pair
    keys = {name: generate_key_pair(tmp / name, f"pw-{name}") for name in ("alice", "sam", "mallory", "bot")}
    return keys


def trust_for(keys, *, extra=()):
    from asmh.policy.api import PolicyTrust
    roles = {"alice": ("human", ["policy_author"]), "sam": ("human", ["security_approver"]),
             "mallory": ("human", ["policy_author"]), "bot": ("service", ["security_approver"])}
    recs = [{"keyid": k.keyid, "public_key_pem": k.public_key_pem, "principal": n, "kind": roles[n][0],
             "roles": roles[n][1]} for n, k in keys.items()] + list(extra)
    return PolicyTrust.from_records(recs)


def copy_base(dest: Path) -> Path:
    """The base bundle in force without its owners' signatures (the tests sign with synthetic keys)."""
    from asmh.policy.api import BASE_BUNDLE
    shutil.copytree(BASE_BUNDLE, dest, ignore=shutil.ignore_patterns("signatures"))
    return dest


PROPOSED = ROOT / "tests/dev/data/proposed"          # drafts for the owner; nothing here is signed or in force


OLD_BUNDLE = ROOT / "tests/dev/data/bundle-1.0.0-phase1.3"       # the base bundle before CR-0057 and CR-0059 (serial 1), as it was


def copy_phase4(dest: Path) -> Path:
    """The base bundle with the rules of the later phases, unsigned (signed by the owner: signed_1_2_0; the bundle in force for phase 2
    denies every deploy): CR-0112, who deploys and with which approval; CR-0110, who plans the repair of an incident; CR-0120, each kind of
    write on the repository host; CR-0150, that a builder may send a coordination notice."""
    copy_base(dest)
    for rules in ("deploy.rego", "host.rego", "main.rego"):
        shutil.copy(PROPOSED / "policy-phase4" / rules, dest / "policy" / rules)
    data = json.loads((dest / "data.json").read_text())
    data["config"]["services"] |= {"release_controller": "asmh-release-controller", "issue_tracker": "asmh-issue-tracker"}
    data["config"]["proposal_kinds"]["task_graph.update"]["task_kinds"].append("OPERATIONS")
    data["config"]["proposal_kinds"]["coordination_notice.submit"] = {"roles": ["builder"], "task_kinds": ["IMPLEMENTATION", "REPAIR"]}
    (dest / "data.json").write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    cases = json.loads((dest / "examples" / "decisions.json").read_text())
    for case in cases:
        if case["name"] == "deploy_deny_r31":                   # a person never deploys, whoever they are
            case.update(name="deploy_by_a_person", expect={"decision": "DENY", "reason": "deploy_only_by_release_controller"})
    (dest / "examples" / "decisions.json").write_text(json.dumps(cases, indent=1) + "\n")
    meta = json.loads((dest / "bundle.json").read_text())
    set_meta(dest, version="1.2.0-phase4.0", serial=3, **{k: [*meta[k], "asmh.host"] for k in ("packages", "mandatory")})
    return dest


SIGNED_1_2_0 = ROOT / "tests/dev/data/proposed-policy-1.2.0"


def signed_1_2_0():
    """The registry with the bundle 1.2.0 as its two signers signed it (31 December 2026), under the register of the signers' real keys."""
    from asmh.policy.api import PolicyBundleRegistry
    from asmh.policy.bundle import PolicyTrust
    ensure_tools()
    reg = PolicyBundleRegistry(PolicyTrust.from_file(ROOT / "governance/policies/policy-signers.json"))
    reg.load(SIGNED_1_2_0)
    return reg


def copy_old(dest: Path) -> Path:
    """The base bundle that was in force before owner decisions 6 and 10, unsigned."""
    shutil.copytree(OLD_BUNDLE, dest)
    return dest


def admission_v5() -> dict:
    """The admission policy in force (CR-0057)."""
    return json.loads((ROOT / "governance/policies/asmh-dependency-admission-v5.json").read_text())


def sign(bundle: Path, keys, author="alice", reviewer="sam"):
    from asmh.policy.api import sign_bundle
    return sign_bundle(bundle, author=author, author_signer=keys[author], reviewer=reviewer,
                       reviewer_signer=keys[reviewer], decision_ref="test-decision")


def set_meta(bundle: Path, **changes) -> None:
    p = bundle / "bundle.json"
    meta = json.loads(p.read_text())
    meta.update(changes)
    p.write_text(json.dumps(meta, indent=1))
    if "version" in changes:
        (bundle / ".manifest").write_text(json.dumps({"revision": changes["version"]}))


def permissive_bundle(dest: Path, serial: int = 1) -> Path:
    """A bundle whose decision point allows EVERYTHING (an attacker's or a mistaken bundle): the deny floor must still
    hold under it (AT-FR-POL-09)."""
    copy_base(dest)
    (dest / "policy" / "main.rego").write_text(
        "package asmh.main\n\nimport rego.v1\n\n"
        'decision := {"decision": "ALLOW", "reasons": ["permissive_test_bundle"], "obligations": []}\n')
    for f in (dest / "tests").iterdir():
        f.unlink()
    (dest / "tests" / "main_test.rego").write_text(
        "package asmh.main_test\n\nimport rego.v1\n\nimport data.asmh.main\n\n"
        'test_allow_all if main.decision.decision == "ALLOW"\n')
    ex = json.loads((dest / "examples" / "decisions.json").read_text())
    for e in ex:
        e["expect"] = {"decision": "ALLOW", "reason": "permissive_test_bundle"}
    (dest / "examples" / "decisions.json").write_text(json.dumps(ex))
    set_meta(dest, version=f"9.9.{serial}-permissive", serial=serial)
    return dest


def action_input(atype: str, target: str, params: dict, *, subject: dict | None = None, data_classes=(),
                 risk="LOW", budget=5.0) -> dict:
    from asmh.core.api import record_digest
    subj = subject or {"principal": "builder-1", "kind": "agent_role", "role": "builder", "run_id": RUN,
                       "task_id": TSK, "task_kind": "IMPLEMENTATION", "fencing_token": 1}
    return {"action": {"type": atype, "target": target, "params_digest": record_digest(params), "params": params},
            "subject": subj,
            "project": {"id": PRJ, "profile": ["web_saas"], "risk_class": risk, "lifecycle_state": "IMPLEMENTATION"},
            "data_classes": list(data_classes), "budget": {"remaining_usd": budget},
            "context": {"time": "2026-12-12T00:00:00Z"}, "history": {"prior_denials_same_params": 0}}


AGENT = {"principal": "builder-1", "kind": "agent_role", "role": "builder", "run_id": RUN, "task_id": TSK,
         "task_kind": "IMPLEMENTATION", "fencing_token": 1}
CONTROLLER = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}
BROKER = {"principal": "asmh-secret-broker", "kind": "service", "role": "broker"}
MEMORY = {"principal": "asmh-memory-service", "kind": "service", "role": "memory"}
HUMAN = {"principal": "owner-1", "kind": "human", "role": "owner"}


def signed_answer(rid: str, who: str, verdict: str = "APPROVE") -> dict:
    """The answer of a signed round as `ApprovalService.grant` / `deny` get it, for tests of what follows such an answer (CR-0079: a question to the
    security approver takes no other one). The round itself, with real keys and refused forgeries: tests/dev/test_p2_security_approver.py."""
    from asmh.core.api import record_digest
    return {"decision": record_digest({"approval": rid, "signer": who, "verdict": verdict}), "item": f"approval/{rid}", "verdict": verdict, "signer": who}
