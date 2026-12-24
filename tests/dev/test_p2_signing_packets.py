"""The packets the owner signs for decisions 1, 4, 6 and 10 of 2026-12-24 (CR-0055, CR-0057, CR-0059): what each draft in
tests/dev/data/proposed changes, and that it works once signed. Every signature here is made with synthetic keys of this run through
the owner's own tools (tools/policy_sign.py, tools/reviewer_cli.py).

TRUST: nothing in tests/dev/data/proposed is in force: the loader needs two registered signatures, the policy register needs the
owner's entry, a trial needs the owner's signed review of the exact protocol digest. Anyone who can commit can change a draft; these
tests tie each draft to the version in force and to its approved change, and the digest file to the content. Probed: unsigned, one
signature, altered after signing, altered with its digest file, the older bundle after the newer one, the older policy version, the
approval of the older protocol."""
from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, record_digest, thaw
from asmh.evals import operator as O
from asmh.evals.approval_review import RunnerApprovalReviewer
from asmh.evals.protocol import check_protocol, load_protocol, protocol_digest, run_authorised, verify_protocol_review
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust, load_credential, provision
from asmh.policy.api import BASE_BUNDLE, BundleRefused, PolicyBundleRegistry, PolicyTrust, bundle_digest, read_bundle_files
from asmh.security import admission as A
from tests.dev.policy_fixtures import AGENT, PROPOSED, ROOT, admission_v5, copy_next, set_meta, sign
from tests.dev.test_p2_source_archives import REPO, _controller, host, proposed_registry  # noqa: F401 (fixtures)
from tests.dev.test_policy_sign_cli import _cli, _prompt, _register, ceremony  # noqa: F401 (fixture)

V4 = json.loads((ROOT / "governance/policies/asmh-dependency-admission-v4.json").read_text())
ARCHIVE_RULE = "\t\"other\": `^[0-9a-f]{40}\\.[0-9a-f]{40}$`,\n"


def _reviewer_cli():
    spec = importlib.util.spec_from_file_location("reviewer_cli", ROOT / "tools/reviewer_cli.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------ the base policy bundle (decisions 6 and 10)
def test_the_next_bundle_is_the_bundle_in_force_plus_the_two_approved_changes():
    old, new = read_bundle_files(BASE_BUNDLE), read_bundle_files(PROPOSED / "base-next")
    changed = {f for f in old.keys() | new.keys() if old.get(f) != new.get(f)}
    assert changed == {".manifest", "bundle.json", "data.json", "policy/deps.rego", "tests/main_test.rego"}
    a, b = json.loads(old["data.json"]), json.loads(new["data.json"])
    a["config"]["deps"]["registries"].append("other")
    assert a == b
    a, b = json.loads(old["bundle.json"]), json.loads(new["bundle.json"])
    assert b["serial"] > a["serial"] and {**a, "serial": 0, "version": ""} == {**b, "serial": 0, "version": ""}
    rego = [x for x in new["policy/deps.rego"].decode().splitlines(True) if x != ARCHIVE_RULE and "CR-0057" not in x]
    assert "".join(rego) == (PROPOSED / "10-bundle/deps.rego").read_text()                          # the change of decision 10
    assert new["tests/main_test.rego"].decode().startswith((PROPOSED / "10-bundle/main_test.rego").read_text())
    want = (PROPOSED / "base-next.digest").read_text().strip()
    assert want == bundle_digest(new)
    assert subprocess.run(["sh", "tools/bundle_digest.sh", str(PROPOSED / "base-next")], cwd=ROOT, capture_output=True,
                          text=True, check=True).stdout.strip() == want                             # what each signer runs


def test_the_two_signatures_make_the_next_bundle_loadable_and_nothing_less_does(ceremony, tmp_path, capsys):  # noqa: F811
    cli = _cli()
    d, keys = ceremony
    reg = _register(cli, d, keys, capsys, {"prateek": "author", "sasha": "security_approver"})
    trust = PolicyTrust.from_file(reg)

    def signed(name, reviews=True, change=None):
        b = copy_next(tmp_path / name)
        assert cli.main(["sign", "--bundle", str(b), "--as", "author", "--principal", "prateek", "--reviewer", "sasha", "--decision-ref",
                         "CR-0057 CR-0059", "--key", str(d / "machine-prateek/cosign.key")], prompt=_prompt("pw-prateek")[0]) == 0
        if reviews:
            assert cli.main(["cosign-review", "--bundle", str(b), "--principal", "sasha", "--register", str(reg), "--key",
                             str(d / "machine-sasha/cosign.key")], prompt=_prompt("pw-sasha")[0], confirm=lambda _t: "approve") == 0
        if change:
            change(b)
        return b
    r = PolicyBundleRegistry(trust)
    try:
        for bad in (copy_next(tmp_path / "unsigned"), signed("one", reviews=False),
                    signed("altered", change=lambda b: set_meta(b, version="1.1.0-other"))):
            with pytest.raises(BundleRefused):
                r.load(bad)
        good = signed("good")
        assert cli.main(["verify", "--bundle", str(good), "--register", str(reg)]) == 0
        capsys.readouterr()
        assert r.load(good).digest == (PROPOSED / "base-next.digest").read_text().strip()
    finally:
        r.close()


def test_the_next_bundle_replaces_the_one_in_force_and_never_the_other_way(policy_keys, policy_trust, signed_base, tmp_path):
    b = copy_next(tmp_path / "next")
    sign(b, policy_keys)
    r = PolicyBundleRegistry(policy_trust)
    try:
        r.load(signed_base)
        assert r.load(b).serial == 2
        with pytest.raises(BundleRefused, match="serial"):
            r.load(signed_base)
        assert r.active()[0].serial == 2
    finally:
        r.close()


# ------------------------------------------------------------------ the admission policy and the first archive (decision 6)
def test_the_next_admission_policy_only_adds_source_archives():
    v5 = admission_v5()
    assert {k for k in V4.keys() | v5.keys() if V4.get(k) != v5.get(k)} == {
        "policy_id", "supersedes", "amends_for", "sources", "approved_sources", "source_archives", "policy_versions"}
    assert v5["approved_sources"].startswith(V4["approved_sources"]) and v5["sources"] == [*V4["sources"], "CR-0057"]
    assert v5["policy_versions"] == {**V4["policy_versions"], "supersedes_on_registration": V4["policy_id"]}
    assert v5["supersedes"] == V4["policy_id"]


def test_the_next_admission_policy_counts_only_once_the_register_names_it(monkeypatch, tmp_path):
    v5 = admission_v5()
    with pytest.raises(PolicyDenied):
        A.verified_policy(v5)                                                                       # not in force today
    reg = json.loads((ROOT / "asmh/core/contracts/approved-policies.json").read_text())
    entry = json.loads((PROPOSED / "asmh-dependency-admission-v5.register-entry.json").read_text())
    assert entry["digest"] == record_digest(v5) and entry["approved_by"] is None and entry["decision_ref"] is None
    for p in reg["policies"]:
        if p["policy_id"] == V4["policy_id"]:
            p.update(status="SUPERSEDED", superseded_by=v5["policy_id"])
    reg["policies"].append(entry)
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/approved-policies.json").write_text(json.dumps(reg))
    monkeypatch.setattr(A.resources, "files", lambda _pkg: tmp_path)
    with pytest.raises(PolicyDenied, match="names no owner decision"):                              # the entry as drafted, not yet approved
        A.verified_policy(v5)
    entry.update(approved_by="TEST owner", decision_ref="TEST")
    (tmp_path / "contracts/approved-policies.json").write_text(json.dumps(reg))
    assert A.verified_policy(v5) == v5
    for bad in (V4, {**v5, "source_archives": {**v5["source_archives"], "decided_by": "reviewer"}}):
        with pytest.raises(PolicyDenied):
            A.verified_policy(bad)


def test_the_owner_sees_every_fact_of_the_archive_and_decides_it_with_the_signing_tool(
        proposed_registry, host, tmp_path, capsys, monkeypatch):  # noqa: F811
    """The packet of the running trial, tools/reviewer_cli.py approval-review and the port that applies the signed answer."""
    w, ctl = _controller(proposed_registry, host, tmp_path)
    lock, sha = host.pin(host.commit({"a": "1"}))
    out = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
    assert ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha).approval_id == out.approval_id    # asked once
    key = tmp_path / "owner.json"
    entry = provision(key, "olivia", OWNER_APPROVER, now="2026-12-24T00:00:00Z")
    p = SimpleNamespace(store=w.engine.store, cp=SimpleNamespace(approvals=w.svc, engine=w.engine))
    port = RunnerApprovalReviewer(p, SimpleNamespace(decide=lambda a: None), tmp_path / "reviews",
                                  ReviewerTrust(ReviewerRegister([entry]), [load_credential(key)]), log=lambda _s: None)
    with w.engine.store.read() as u:
        ask = {**thaw(u.projections.get("approval", out.approval_id).data), "id": out.approval_id}      # what the conductor passes
    port.decide(ask)
    d = tmp_path / "reviews" / out.approval_id
    (shown,) = json.loads((d / "packet.json").read_text())["content"].values()
    (item,) = shown["view"]["closure"]
    assert (item["version"], item["sha256"]) == (lock[0]["version"], sha[REPO]) and item["facts"]["malicious"] is None
    v = item["facts"]["versions"][item["version"]]
    assert v["licence"] is None and v["vulns"] is None and "licence" in shown["effect"]
    cli = _reviewer_cli()
    assert cli.main(["approval-review", "--packet", str(d / "packet.json"), "--out", str(d / "decision.json"), "--credential-file",
                     str(key), "--verdict", "APPROVE"], confirm=lambda t: re.search(r"Type exactly: (.*)", t)[1]) == 0
    port.decide(ask)
    assert not port.refused and port.decided[0]["verdict"] == "APPROVE"
    assert ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha).status == "ADMITTED"
    host.licence = "GPL-3.0-only"                                                                   # another fact: another decision
    again = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
    assert again.status == "APPROVAL_REQUIRED" and again.approval_id != out.approval_id


# ------------------------------------------------------------------ the evaluation protocol (decisions 1 and 4)
def _v4():
    import yaml
    return yaml.safe_load((PROPOSED / "vertical-slice-protocol-v4.yaml").read_text())


def test_the_next_protocol_changes_the_operator_rule_and_one_qualification_item():
    old, new = copy.deepcopy(thaw(load_protocol())), _v4()
    assert check_protocol(new) == [] and new["version"] == old["version"] + 1
    rule = new["human_steps"]
    assert rule["operator_rule_digest"] == O.rule_digest(O.load_rule(2)) and rule["operator_rule"].endswith(O.RULE_FILES[2])
    assert (ROOT / rule["operator_rule"]).is_file() and O.RuleCheck(new, None).rule["version"] == 7
    items = new["slices"][1]["qualification_required"]
    i = next(i for i, x in enumerate(items) if "pinned-offline-build" in x)
    assert "asmh/verify/images/cxx-verifier" in items[i]["pinned-offline-build"] and (ROOT / "asmh/verify/images/cxx-verifier").is_dir()
    items[i] = old["slices"][1]["qualification_required"][i]
    new["version"] = old["version"]
    rule.update({k: old["human_steps"][k] for k in ("operator_rule", "operator_rule_digest")})
    assert new == old


def test_the_owners_signed_review_covers_exactly_the_next_protocol(tmp_path):
    cli, key, out = _reviewer_cli(), tmp_path / "owner.json", tmp_path / "review.json"
    entry = provision(key, "Prateek", OWNER_APPROVER, now="2026-12-24T00:00:00Z")
    trust = ReviewerTrust(ReviewerRegister([entry]), [load_credential(key)])
    new, old = _v4(), thaw(load_protocol())
    phrase = f"approved {protocol_digest(new)[7:19]}"
    args = ["protocol-review", "--credential-file", str(key), "--decision", "APPROVED", "--decision-ref", "CR-0055", "--out", str(out),
            "--protocol", str(PROPOSED / "vertical-slice-protocol-v4.yaml")]
    assert cli.main(args, confirm=lambda t: phrase if protocol_digest(new) in t else "") == 0
    review = verify_protocol_review(json.loads(out.read_text()), trust)
    with pytest.raises(PolicyDenied, match="QA pre-attested"):                                      # the approval holds; the next gate is QA's
        run_authorised(new, review, "SLICE-2")
    with pytest.raises(PolicyDenied, match="different protocol digest"):
        run_authorised(old, review, "SLICE-2")
