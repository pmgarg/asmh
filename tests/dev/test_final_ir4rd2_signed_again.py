"""FR-04-8 (Fcold-04, CP23-04): a requirement review or a stakeholder map whose signer's key was revoked qualifies again when the same person
signs the unchanged decision with an ACTIVE key; before, no signature helped and the qualified trial was refused at its very end."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from asmh.core.api import ReadView
from asmh.evals.requirement_review import SignedRequirementReview
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerTrust, load_credential, provision
from asmh.req.api import qualified_review_problems, stakeholder_map_body, sign_stakeholder_map, stakeholder_map_packet
from tests.dev.test_cp22d_requirement_review import draft, smap, to_requirements
from tests.dev.test_cp23_fix_review import _confirm, _review_approval, _sign_review, keys  # noqa: F401
from tests.dev.test_cp24_requirement_review_crash import _boot, _crashed_after_consume
from tests.dev.test_integration_flow import Clock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))


def _new_key(tmp_path, keys):                                                                       # noqa: F811
    reg = keys.trust.register.revoke(keys.cred["olivia"].key_id, "synthetic test: key reported lost")
    e = provision(tmp_path / "keys" / "olivia-2.json", "olivia", OWNER_APPROVER)
    new = load_credential(tmp_path / "keys" / "olivia-2.json")
    return new, ReviewerTrust(reg.add(e), [keys.cred["olivia"], keys.cred["rita"], new])


def _problems(p, trust):
    with p.cp.store.read() as u:
        return qualified_review_problems(ReadView(u), p.prj, trust)


def test_the_signature_of_the_settled_ask_qualifies_the_review(tmp_path, keys, monkeypatch):       # noqa: F811
    """The key was revoked between the decision and its settlement: only the settled row holds the new signature."""
    s, _ = _crashed_after_consume(tmp_path, keys, monkeypatch)
    new, trust = _new_key(tmp_path, keys)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj, trust=trust)
    rr2.step(p2.prj)                                                                                # VOID: asked again
    (s.d / "decision.json").write_text(json.dumps(_sign_review(p2, new, packet=s.packet)))
    rr2.step(p2.prj)
    assert [a.state for a in _review_approval(p2)] == ["GRANTED"]
    assert not [x for x in _problems(p2, trust) if x.startswith("requirement review")]


def _decided(tmp_path, keys):                                                                       # noqa: F811
    p, rr = _boot(tmp_path, keys, Clock())
    elic = to_requirements(p)
    root = tmp_path / "rv" / p.prj
    rr.propose_map(p.prj, smap())
    c = keys.cred["olivia"]
    (root / "stakeholder-map.json").write_text(json.dumps(sign_stakeholder_map(stakeholder_map_body(
        stakeholder_map_packet(p.prj, smap()), identity="olivia", role=c.role, key_id=c.key_id), c, _confirm)))
    rid = draft(p, elic, title="Approve expense", key="d1")
    p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key="s1")
    rr.step(p.prj)
    (ra,) = _review_approval(p)
    d = root / ra.data["subject"]["id"]
    (d / "decision.json").write_text(json.dumps(_sign_review(p, c)))
    rr.step(p.prj)
    assert _problems(p, keys.trust) == []
    return p, root, d


@pytest.mark.parametrize("state", ["REQUIREMENTS", "VERIFICATION"])
def test_a_key_revoked_later_is_repaired_by_signing_both_again(tmp_path, keys, state):              # noqa: F811
    import reviewer_cli
    p, root, d = _decided(tmp_path, keys)
    new, trust = _new_key(tmp_path, keys)
    p.cp.reviewer_trust = p.req.reviewer_trust = trust
    if state == "VERIFICATION":                                     # long after discovery and the review
        with p.store.transaction() as u:
            pj = u.projections.get("project", p.prj)
            u.projections.put(type(pj)(**{**{f: getattr(pj, f) for f in pj.__dataclass_fields__}, "state": state, "version": pj.version + 1}),
                              expected_version=pj.version)
    before = [p.proj("record:stakeholder_map", p.prj), p.proj("record:requirement_review", d.name)]
    bad = _problems(p, trust)
    assert len(bad) == 2 and all("sign-again" in x for x in bad)
    rr = SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None)
    for folder, name in ((root, "stakeholder-map.json"), (d, "decision.json")):
        (old,) = folder.glob(f"{name}.ingested-*")
        assert reviewer_cli.main(["sign-again", "--signed", str(old), "--out", str(folder / name),
                                  "--credential-file", str(tmp_path / "keys" / "olivia-2.json")], confirm=_confirm) == 0
    out = rr.step(p.prj)
    assert len([x for x in out if "signed again" in x]) == 2, out
    assert _problems(p, trust) == [] and [a.state for a in _review_approval(p)] == ["GRANTED"]
    assert [p.proj("record:stakeholder_map", p.prj), p.proj("record:requirement_review", d.name)] == before
    assert _problems(p, keys.trust) == []                           # the first signature still counts where its key does


def test_only_the_same_decision_by_the_same_person_is_taken(tmp_path, keys):                        # noqa: F811
    p, root, d = _decided(tmp_path, keys)
    new, trust = _new_key(tmp_path, keys)
    p.cp.reviewer_trust = p.req.reviewer_trust = trust
    rr = SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None)
    (old,) = d.glob("decision.json.ingested-*")
    packet = {**json.loads((d / "packet.json").read_text()), "ask": json.loads(old.read_text())["body"]["ask"]}
    other = {i: {"verdict": "PASS", "evidence": "something else"} for i in packet["items"]}
    for signed in (_sign_review(p, new, verdicts=other, packet=packet),                             # other words
                   _sign_review(p, keys.cred["rita"], packet=packet),                               # another person
                   _sign_review(p, keys.cred["olivia"], packet=packet, verdicts=None)):             # the revoked key
        (d / "decision.json").write_text(json.dumps(signed))
        out = rr.step(p.prj)
        assert any("refused" in x for x in out) and not (d / "decision.json").exists(), out
        assert any(x.startswith("requirement review") for x in _problems(p, trust))
