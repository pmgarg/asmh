"""CR-0017 part 2 on the runner (owner card 2026-12-16, run 40): the person's signed source review of a real-model trial
(asmh.evals.source_review, tools/reviewer_cli.py source-review). Synthetic keys only: every key here is made in the
test's temporary directory; the repository's register is never used to sign."""
import json
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh, load_credential, provision)
from asmh.evals.source_review import (DECISION_FORMAT, PACKET_FORMAT, SourceReviewPort, confirmation_phrase,
                                      decision_body, make_packet, packet_digest, sign_decision, verify_decision)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)

ITEMS = ["the source honours specification prohibition P-1", "the source honours specification prohibition P-2"]
RECORD = {"check": "dev-prohibition-review", "family": "code-review", "commit": "c" * 40, "tree": "t" * 40,
          "snapshot_digest": "sha256:" + "1" * 64, "checklist_digest": "sha256:" + "2" * 64,
          "checklist": [{"item": i, "critical": True, "prohibition": f"P-{n}"} for n, i in enumerate(ITEMS, 1)],
          "criteria": ["AC-1"], "status": "OPEN"}


def _ssh_signer(tmp: Path, identity: str, role: str = INDEPENDENT_VERIFIER):
    """A synthetic SSH-ED25519 reviewer credential and its register entry."""
    cred = tmp / f"{identity}.json"
    entry = _provision_ssh(cred, identity, role, now=None, passphrase="")       # no prompt in a test
    return load_credential(cred), entry


@pytest.fixture
def owner_key(tmp_path):
    cred, entry = _ssh_signer(tmp_path, "owner-test-verifier")
    return cred, ReviewerTrust(ReviewerRegister([entry]))


def _packet():
    return make_packet("prj_1", "art_1", RECORD, "apr_1", "a" * 64)


def _signed(cred, packet=None, items=None, **kw):
    packet = packet or _packet()
    body = decision_body(packet, items or {i["item"]: "PASS" for i in packet["checklist"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id, **kw)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def test_a_signed_review_verifies_against_its_packet_and_the_register(owner_key):
    cred, trust = owner_key
    d = _signed(cred, notes="read server.py: no auth, no files written")
    body = verify_decision(d, _packet(), trust)
    assert body["format"] == DECISION_FORMAT and body["packet_digest"] == packet_digest(_packet())
    assert body["items"] == dict.fromkeys(ITEMS, "PASS") and body["reviewer"]["identity"] == "owner-test-verifier"
    assert _packet()["format"] == PACKET_FORMAT and "approval" not in _packet()


def test_nothing_is_signed_without_the_exact_confirmation_phrase(owner_key):
    cred, _ = owner_key
    body = decision_body(_packet(), dict.fromkeys(ITEMS, "PASS"), identity=cred.identity, role=cred.role,
                         key_id=cred.key_id)
    for typed in ("", "yes", confirmation_phrase(body)[:-1]):
        with pytest.raises(PolicyDenied):
            sign_decision(body, cred, lambda s, t=typed: t)


@pytest.mark.parametrize("items", [
    {ITEMS[0]: "PASS"},                                            # an item without a verdict
    {**dict.fromkeys(ITEMS, "PASS"), "another item": "PASS"},      # an item the checklist does not have
    {ITEMS[0]: "PASS", ITEMS[1]: "OK"},                            # not a verdict
])
def test_an_incomplete_or_foreign_verdict_set_is_refused(owner_key, items):
    cred, _ = owner_key
    with pytest.raises(ValidationError):
        decision_body(_packet(), items, identity=cred.identity, role=cred.role, key_id=cred.key_id)


def test_an_altered_decision_is_refused(owner_key):
    cred, trust = owner_key
    d = _signed(cred, items={ITEMS[0]: "FAIL", ITEMS[1]: "PASS"})
    forged = {**d, "body": {**d["body"], "items": dict.fromkeys(ITEMS, "PASS")}}
    forged["confirmation"] = {"phrase": confirmation_phrase(forged["body"])}
    with pytest.raises(PolicyDenied, match="signature invalid"):
        verify_decision(forged, _packet(), trust)
    with pytest.raises(PolicyDenied, match="confirmation"):
        verify_decision({**d, "confirmation": {"phrase": "REVIEWED 0000"}}, _packet(), trust)


def test_a_decision_for_another_source_snapshot_or_checklist_is_refused(owner_key):
    cred, trust = owner_key
    d = _signed(cred)
    for k in ("snapshot_digest", "checklist_digest"):         # the agent pushed a new candidate after the review
        other = make_packet("prj_1", "art_1", {**RECORD, k: "sha256:" + "9" * 64}, "apr_1", "a" * 64)
        with pytest.raises(PolicyDenied, match="another packet"):
            verify_decision(d, other, trust)
    with pytest.raises(PolicyDenied, match="another packet"):          # another record of the same project
        verify_decision(d, make_packet("prj_1", "art_2", RECORD, "apr_1", "a" * 64), trust)


def test_only_an_active_registered_owner_key_counts(tmp_path, owner_key):
    cred, trust = owner_key
    stranger, _ = _ssh_signer(tmp_path, "someone-else")
    with pytest.raises(PolicyDenied, match="not registered"):
        verify_decision(_signed(stranger), _packet(), trust)
    revoked = ReviewerTrust(trust.register.revoke(cred.key_id, "test: key withdrawn"))
    with pytest.raises(PolicyDenied, match="revoked"):
        verify_decision(_signed(cred), _packet(), revoked)
    # a relevance reviewer's key is not an owner key: refused before signing and at verification
    rel = tmp_path / "rel.json"
    provision(rel, "relevance-test", RELEVANCE_REVIEWER)
    rc = load_credential(rel)
    with pytest.raises(PolicyDenied):
        decision_body(_packet(), dict.fromkeys(ITEMS, "PASS"), identity=rc.identity, role=rc.role, key_id=rc.key_id)
    body = {**decision_body(_packet(), dict.fromkeys(ITEMS, "PASS"), identity=cred.identity, role=cred.role,
                            key_id=cred.key_id), "reviewer": {"identity": rc.identity, "role": rc.role,
                                                              "key_id": rc.key_id}}
    with pytest.raises(PolicyDenied):
        verify_decision({"body": body, "confirmation": {"phrase": confirmation_phrase(body)},
                         "signature": rc.sign(body)}, _packet(), trust)


def test_the_cli_signs_a_packet_with_the_persons_verdicts(tmp_path, owner_key):
    cred, trust = owner_key
    import tools.reviewer_cli as cli
    d = tmp_path / "rev" / "run-1" / "art_1"
    d.mkdir(parents=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.py").write_text("print('hello')\n")
    (tmp_path / "src" / "packet.json").write_text("{}")         # a product file named like a packet is not one
    # checkpoint 22 FEVALS-01: the CLI shows only a source.tar that is the packet's archive AND the packet's exact
    # tree, so the packet names the real commit and tree of this source (as RunnerSourceReviewer makes it)
    import hashlib
    from asmh.core.api import tree_archive
    src = tmp_path / "src"
    for a in (["init", "-q"], ["add", "-A"], ["-c", "user.email=a@b", "-c", "user.name=n", "commit", "-qm", "c"]):
        subprocess.run(["git", "-C", str(src), *a], check=True, capture_output=True)
    data, tree, _ = tree_archive(src, "HEAD")
    commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True, capture_output=True,
                            text=True).stdout.strip()
    (d / "source.tar").write_bytes(data)
    packet = make_packet("prj_1", "art_1", {**RECORD, "commit": commit, "tree": tree}, "apr_1",
                         hashlib.sha256(data).hexdigest())
    (d / "packet.json").write_text(json.dumps(packet))
    pf = cli.await_packet(tmp_path / "rev", sleep=lambda s: None)
    assert pf == d / "packet.json" and (d / "source" / "server.py").is_file()
    assert cli.await_packet(tmp_path / "rev", sleep=lambda s: None) == pf      # the unpacked source is not a packet
    cred_file = tmp_path / "owner-test-verifier.json"
    seen = []
    rc = cli.main(["source-review", "--wait", str(tmp_path / "rev"), "--credential-file", str(cred_file),
                   "--verdict", f"{ITEMS[0]}=pass", "--verdict", f"{ITEMS[1]}=PASS", "--notes", "read it"],
                  confirm=lambda s: (seen.append(s), s.rsplit("Type exactly: ", 1)[1].strip())[1])
    assert rc == 0 and ITEMS[0] in seen[0]
    out = json.loads((d / "decision.json").read_text())
    assert verify_decision(out, packet, trust)["notes"] == "read it"
    assert not (d / "decision.json.partial").exists()
    # after the run (owner card 2026-12-16 19:51 UTC): anyone can check the signed review against the register
    reg = tmp_path / "register.json"
    reg.write_text(json.dumps(trust.register.dump()))
    assert cli.main(["source-review-verify", "--packet", str(d / "packet.json"), "--decision", str(d / "decision.json"),
                     "--register", str(reg)]) == 0
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps({**out, "body": {**out["body"], "notes": "changed"}}))
    assert cli.main(["source-review-verify", "--packet", str(d / "packet.json"), "--decision", str(tampered),
                     "--register", str(reg)]) != 0
    # a second run never overwrites the person's file
    assert cli.main(["source-review", "--packet", str(d / "packet.json"), "--out", str(d / "decision.json"),
                     "--credential-file", str(cred_file), "--verdict", f"{ITEMS[0]}=PASS",
                     "--verdict", f"{ITEMS[1]}=PASS"], confirm=lambda s: s.rsplit("Type exactly: ", 1)[1].strip()) != 0


def _person(tmp_path, cred, root, *, forge=None):
    """The person at the runner: when a packet appears they sign a decision (synthetic key) into its folder."""
    def log(line):
        if line.startswith("SOURCE REVIEW NEEDED"):
            for pf in root.glob("**/packet.json"):
                f = pf.with_name("decision.json")
                if not f.exists() and not list(pf.parent.glob("decision.json.refused-*")):
                    packet = json.loads(pf.read_text())
                    signed = _signed(forge or cred, packet=packet, notes="synthetic test reviewer")
                    f.write_text(json.dumps(signed))
    return log


def test_a_trial_merges_once_the_registered_person_signs_the_source_review(store, evidence, base_registry, tmp_path,
                                                                          owner_key):
    """Composed: the scripted trial with the runner's source reviewer instead of the scripted one. The packet carries
    the exact merge-candidate source; the person's signed verdicts decide D's judged reviews through HumanJudgedReview
    (B's approvals granted by that person, never the operator) and the trial reaches a verified increment."""
    cred, trust = owner_key
    root = tmp_path / "reviews"
    p, rec, op, _ = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                          policy_registry=base_registry,
                          source_review=SourceReviewPort(root / "run-1", trust, log=_person(tmp_path, cred, root)))
    assert not rec.errors, rec.errors
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.pending_human)
    judged = [thaw(j.data) for j in p.listing("record:judged_review")]
    assert judged and all(j["status"] == "DECIDED" and j["decided_by"] == {"kind": "human", "id": cred.identity}
                          for j in judged)
    grants = [a for a in p.listing("approval") if (a.data.get("subject") or {}).get("type") == "judged_review"
              and a.state == "GRANTED"]
    assert grants and all(a.data["approver"]["id"] == cred.identity for a in grants)
    sr = p.source_reviewer
    assert sr.decided and not sr.refused and not sr.waiting()
    for d in sr.decided:                     # the packet's archive is the reviewed commit's source
        listing = subprocess.run(["tar", "-tf", str(root / "run-1" / d["record"] / "source.tar")], capture_output=True,
                                 text=True, check=True).stdout.split()
        assert "server.py" in listing or any(n.endswith(".py") for n in listing), listing


def test_a_forged_source_review_is_refused_and_the_merge_waits(store, evidence, base_registry, tmp_path, owner_key):
    """Negative, composed: a decision signed by a key that is not in the register is refused (refused.txt names why),
    the judged review stays OPEN and nothing merges: the trial ends waiting for a person, never DONE."""
    cred, trust = owner_key
    stranger, _ = _ssh_signer(tmp_path, "not-registered")
    root = tmp_path / "reviews"
    p, rec, op, _ = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                          policy_registry=base_registry,
                          source_review=SourceReviewPort(root / "run-1", trust,
                                                         log=_person(tmp_path, cred, root, forge=stranger)))
    assert rec.outcome != "DONE", rec.outcome
    judged = [thaw(j.data) for j in p.listing("record:judged_review")]
    assert judged and all(j["status"] == "OPEN" for j in judged)
    sr = p.source_reviewer
    assert sr.refused and not sr.decided and "not registered" in sr.refused[0]["reason"]
    assert all((root / "run-1" / r["record"] / "refused.txt").is_file() for r in sr.refused)
    assert not p.listing("record:verified_baseline")
