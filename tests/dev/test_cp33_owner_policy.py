"""CP32 final closure decisions, "Policy activation" (FR-POL-03, FR-POL-04): the E05 $0 run and the paid trial put in
force only the base bundle signed by the policy signers' register of the PROTECTED governance ref
(tests/dev/owner_policy.py). An unsigned bundle, one signed with the synthetic development keys, and a register that is
not on the governance ref are each refused before anything is composed."""
from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path

import pytest

from tests.dev import owner_policy as OP
from tests.dev.policy_fixtures import copy_base

ROOT = Path(__file__).resolve().parents[2]


def _register(policy_trust) -> bytes:
    return json.dumps({"signers": [{"keyid": k, "public_key_pem": e.public_key_pem, "principal": e.principal,
                                    "kind": e.kind, "roles": sorted(e.roles)} for k, e in policy_trust.entries.items()]
                      }).encode()


def test_an_unsigned_bundle_is_refused(tmp_path):
    b = copy_base(tmp_path / "base")
    with pytest.raises(OP.OwnerPolicyRefused, match="carries no owner signatures"):
        OP.owner_signed_policy(bundle=b, register=(ROOT / OP.REGISTER_PATH).read_bytes())


def test_the_shipped_bundle_has_no_test_key_signature_that_would_pass():
    """The checkout's base bundle is either unsigned (refused: no signatures) or signed by the registered owner
    signers; it never carries a signature that a development key made."""
    sig = Path(OP.ROOT, "asmh/policy/bundles/base/signatures/bundle.dsse.json")
    if not sig.is_file():
        with pytest.raises(OP.OwnerPolicyRefused, match="carries no owner signatures"):
            OP.owner_signed_policy(register=(ROOT / OP.REGISTER_PATH).read_bytes())
    else:
        _, _, act = OP.owner_signed_policy(register=(ROOT / OP.REGISTER_PATH).read_bytes())
        assert act["author"] == "prateek" and act["security_approver"] == "neha", act


def test_a_bundle_signed_with_development_keys_is_refused_by_the_owner_register(signed_base):
    """The synthetic alice/sam signatures verify against the development trust, never against the owner's register."""
    with pytest.raises(OP.OwnerPolicyRefused, match="not signed by the registered signers"):
        OP.owner_signed_policy(bundle=signed_base, register=(ROOT / OP.REGISTER_PATH).read_bytes())


def test_a_bundle_signed_by_the_registered_signers_is_put_in_force(signed_base, policy_trust):
    from asmh.policy.bundle import bundle_digest, read_bundle_files
    trust, path, act = OP.owner_signed_policy(bundle=signed_base, register=_register(policy_trust))
    assert path == signed_base and set(trust.entries) == set(policy_trust.entries)
    assert act["digest"] == bundle_digest(read_bundle_files(signed_base))
    assert (act["author"], act["security_approver"], act["decision_ref"]) == ("alice", "sam", "test-decision")
    assert act["version"] == json.loads((signed_base / "bundle.json").read_text())["version"]


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout


def _repo_with_origin(tmp_path: Path, *, governance_register: bytes | None) -> Path:
    origin, work = tmp_path / "origin", tmp_path / "work"
    _git(tmp_path, "init", "-q", "--bare", str(origin))
    _git(tmp_path, "init", "-q", str(work))
    for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
        _git(work, "config", k, v)
    reg = work / OP.REGISTER_PATH
    reg.parent.mkdir(parents=True)
    reg.write_text(json.dumps({"signers": [{"principal": "checkout-copy"}]}))
    _git(work, "add", "-A")
    _git(work, "commit", "-q", "-m", "checkout")
    _git(work, "remote", "add", "origin", str(origin))
    if governance_register is not None:
        _git(work, "checkout", "-q", "-b", OP.GOVERNANCE_REF)
        reg.write_bytes(governance_register)
        _git(work, "commit", "-q", "-am", "governance")
        _git(work, "push", "-q", "origin", f"HEAD:refs/heads/{OP.GOVERNANCE_REF}")
        _git(work, "checkout", "-q", "-")
    return work


def test_the_register_is_read_from_the_protected_governance_ref_never_the_checkout(tmp_path):
    work = _repo_with_origin(tmp_path, governance_register=b'{"signers": [{"principal": "governance-copy"}]}')
    assert json.loads(OP.protected_register(work))["signers"][0]["principal"] == "governance-copy"


def test_no_governance_ref_refuses_the_run(tmp_path):
    work = _repo_with_origin(tmp_path, governance_register=None)
    with pytest.raises(OP.OwnerPolicyRefused, match="protected governance ref could not be fetched"):
        OP.protected_register(work)


def _calls_in(path: Path, func: str) -> list[ast.Call]:
    tree = ast.parse(path.read_text("utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == func)
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call)]


def _policy_bundle_args(calls: list[ast.Call]) -> list[str]:
    return [ast.unparse(k.value) for c in calls for k in c.keywords if k.arg == "policy_bundle"]


@pytest.mark.parametrize("path, func", [("tests/dev/kvm_eval_trial.py", "test_e05_full_product_sdlc_on_one_composed_plane_at_zero_charge"),
                                        ("tests/dev/kvm_real_model_trial.py", "_drive"),
                                        ("tests/dev/kvm_rm_research_slice.py", "test_the_research_to_code_slice"),
                                        ("tests/dev/kvm_rm_slice2_t2.py", "test_the_paired_simdjson_extension_task")])
def test_the_protected_and_paid_compositions_load_only_the_owner_signed_bundle(path, func):
    calls = _calls_in(ROOT / path, func)
    assert any(ast.unparse(c.func).endswith("owner_signed_policy") and not c.args and not c.keywords for c in calls)
    args = _policy_bundle_args(calls)
    assert args and all("signed_base" not in a and "policy_trust" not in a for a in args), args
