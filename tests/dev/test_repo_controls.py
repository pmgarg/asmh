"""IR07: enforcement is read from the host's answer, never assumed. Builder tests."""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_repo_controls", ROOT / "tools/check_repo_controls.py")
crc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crc)

FULL = {"required_pull_request_reviews": {"require_code_owner_reviews": True, "required_approving_review_count": 1,
                                          "dismiss_stale_reviews": True},
        "required_status_checks": {"strict": True, "contexts": [
            "baseline-integrity", "python", "eval-corpus", "formal", "ajv-differential", "contract-validator",
            *[f"contract-validator-full ({i})" for i in range(8)]]},
        "enforce_admins": {"enabled": True}, "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False}}


def test_full_protection_enforced():
    assert set(crc.evaluate(FULL).values()) == {"ENFORCED"}


def test_empty_protection_not_enforced():
    r = crc.evaluate({})
    assert r["pr_required"] == r["code_owner_review"] == r["required_checks"] == "NOT_ENFORCED"


def test_non_strict_or_missing_check_not_enforced():
    p = {**FULL, "required_status_checks": {**FULL["required_status_checks"], "strict": False}}
    assert crc.evaluate(p)["required_checks"] == "NOT_ENFORCED"     # checks could pass on a stale base
    p = {**FULL, "required_status_checks": {"strict": True, "contexts": ["python"]}}
    assert crc.evaluate(p)["required_checks"] == "NOT_ENFORCED"


def test_admin_bypass_and_force_push_not_enforced():
    p = {**FULL, "enforce_admins": {"enabled": False}, "allow_force_pushes": {"enabled": True}}
    r = crc.evaluate(p)
    assert r["enforce_admins"] == r["no_force_push"] == "NOT_ENFORCED"


def test_a_required_check_is_matched_by_its_exact_name():
    """P0EV-05: a shard or a push-run name never stands in for the check it starts like."""
    ctx = FULL["required_status_checks"]["contexts"]

    def state(contexts):
        return crc.evaluate({**FULL, "required_status_checks": {"strict": True, "contexts": contexts}})["required_checks"]
    assert state(ctx) == "ENFORCED"
    assert state([c for c in ctx if c != "python"] + ["python-shard (0)", "python [push]"]) == "NOT_ENFORCED"
    assert state([c for c in ctx if c != "contract-validator"]) == "NOT_ENFORCED"
    for i in range(8):
        assert state([c for c in ctx if c != f"contract-validator-full ({i})"]) == "NOT_ENFORCED"
