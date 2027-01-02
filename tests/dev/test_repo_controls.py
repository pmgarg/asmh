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


NOBODY = {"bypassPullRequestAllowances": {"totalCount": 0}, "bypassForcePushAllowances": {"totalCount": 0}}


def test_full_protection_enforced():
    r = crc.evaluate(FULL, NOBODY)
    assert set(r) == set(crc.CONTROLS) and set(r.values()) == {"ENFORCED"}


def test_a_setting_the_host_did_not_report_is_unknown():
    """DEC28-11: each setting has three answers, and a missing one is never the restriction."""
    for key, control in (("allow_force_pushes", "no_force_push"), ("allow_deletions", "no_deletion"), ("enforce_admins", "enforce_admins")):
        for gone in ({}, {key: None}, {key: {}}, {key: {"enabled": None}}, {key: {"enabled": "false"}}):
            r = crc.evaluate({**{k: v for k, v in FULL.items() if k != key}, **gone}, NOBODY)
            assert r.pop(control) == "UNVERIFIABLE" and set(r.values()) == {"ENFORCED"}, (key, gone)
        on = key == "enforce_admins"
        assert crc.evaluate({**FULL, key: {"enabled": not on}}, NOBODY)[control] == "NOT_ENFORCED"
    for key, control in (("require_code_owner_reviews", "code_owner_review"), ("required_approving_review_count", "min_one_approval"),
                         ("dismiss_stale_reviews", "dismiss_stale")):
        rv = {k: v for k, v in FULL["required_pull_request_reviews"].items() if k != key}
        assert crc.evaluate({**FULL, "required_pull_request_reviews": rv}, NOBODY)[control] == "UNVERIFIABLE"
    checks = {k: v for k, v in FULL["required_status_checks"].items() if k != "strict"}
    assert crc.evaluate({**FULL, "required_status_checks": checks}, NOBODY)["required_checks"] == "UNVERIFIABLE"


def test_who_may_pass_the_rules_by_is_asked():
    def state(rule, **named):
        rv = {**FULL["required_pull_request_reviews"], **named}
        return crc.evaluate({**FULL, "required_pull_request_reviews": rv}, rule)["no_bypass"]
    assert state(NOBODY) == "ENFORCED"
    assert state(None) == state({}) == state({"bypassPullRequestAllowances": {"totalCount": 0}}) == "UNVERIFIABLE"
    for k in NOBODY:
        assert state({**NOBODY, k: {"totalCount": 1}}) == "NOT_ENFORCED"
    assert state(None, bypass_pull_request_allowances={"users": [{"login": "x"}], "teams": [], "apps": []}) == "NOT_ENFORCED"


def _status(monkeypatch, capsys, prot, rule):
    monkeypatch.setattr(crc, "gh", lambda path: (True, prot if path.endswith("/protection") else []))
    monkeypatch.setattr(crc, "bypass_rule", lambda repo, branch: rule)
    monkeypatch.setattr(crc.sys, "argv", ["x", "o/r"])
    try:
        crc.main()
    except SystemExit as e:
        return e.code, crc.json.loads(capsys.readouterr().out)["status"]


def test_the_command_is_green_only_when_everything_is_reported(monkeypatch, capsys):
    assert _status(monkeypatch, capsys, FULL, (NOBODY, "")) == (0, "ENFORCED")
    assert _status(monkeypatch, capsys, FULL, (None, "refused")) == (1, "NOT_ENFORCED_OR_UNVERIFIABLE")
    assert _status(monkeypatch, capsys, {k: v for k, v in FULL.items() if k != "allow_deletions"}, (NOBODY, ""))[0] == 1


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
