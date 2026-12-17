"""Checkpoint 21 equivalent-defect search (same class as cold review 3 N3-04): the registered qualification producer
(tools/qualify_slice.py) verifies the owner's signed batch preregistration against the reviewer register of the
PROTECTED governance ref (the workflow's $ASMH_REVIEWER_REGISTER copy in the runner's temp directory, or --register),
never the dispatched checkout's governance/reviewers/register.json: a register inside the checkout, a missing one or
none at all is refused before anything is observed. Synthetic keys only."""
import json
import sys
from pathlib import Path

import pytest

from tests.dev.test_qualify_slice import _report, prereg, world  # noqa: F401 (fixture)
from tests.dev.test_vertical_slice_protocol import trust

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_slice as Q  # noqa: E402

CHECKOUT_REGISTER = ROOT / "governance" / "reviewers" / "register.json"


_REAL_TRUST = Q._trust          # the producer's own register loading (test_qualify_slice stands in a synthetic one)


def _governance_copy(tmp: Path) -> Path:
    """The synthetic owner's register as the workflow fetches it: a file in the runner's temp directory."""
    f = tmp / "runner-temp" / "reviewer-register.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(trust().register.dump()))
    return f


def test_the_checkout_register_is_never_the_default(monkeypatch):
    assert not hasattr(Q, "DEFAULT_REGISTER")
    monkeypatch.delenv(Q.REGISTER_ENV, raising=False)
    with pytest.raises(SystemExit, match="N3-04.*no reviewer register"):
        Q.governance_register(None)
    with pytest.raises(SystemExit, match="N3-04.*no reviewer register"):
        Q._trust(None)


@pytest.mark.parametrize("how", ["argument", "environment"])
def test_a_register_inside_the_checkout_is_refused(monkeypatch, how):
    monkeypatch.delenv(Q.REGISTER_ENV, raising=False)
    for inside in (CHECKOUT_REGISTER, ROOT / "tools" / ".." / "governance" / "reviewers" / "register.json",
                   ROOT / "not-there.json"):
        if how == "environment":
            monkeypatch.setenv(Q.REGISTER_ENV, str(inside))
            arg = None
        else:
            arg = inside
        with pytest.raises(SystemExit, match="inside the dispatched checkout"):
            Q.governance_register(arg)


def test_a_missing_or_malformed_register_is_refused(tmp_path, monkeypatch):
    monkeypatch.delenv(Q.REGISTER_ENV, raising=False)
    with pytest.raises(SystemExit, match="not a file"):
        Q.governance_register(tmp_path / "absent.json")
    bad = tmp_path / "bad.json"
    for text in ("{}", "not json", json.dumps({"format": "something-else", "entries": []})):
        bad.write_text(text)
        with pytest.raises(SystemExit, match="not a valid reviewer register"):
            Q.governance_register(bad)
    monkeypatch.setenv(Q.REGISTER_ENV, "   ")
    with pytest.raises(SystemExit, match="no reviewer register"):
        Q.governance_register(None)


def test_the_cli_refuses_before_observing_anything(world, tmp_path, monkeypatch):  # noqa: F811
    p, s, art, rootfs, _ = world
    pre = tmp_path / "prereg.json"
    pre.write_text(json.dumps(prereg(world)))
    out = tmp_path / "out"
    base = ["--slice", s["id"], "--item", "benchmark-environment", "--artefacts", str(art), "--rootfs", str(rootfs),
            "--preregistration", str(pre), "--out", str(out)]
    monkeypatch.delenv(Q.REGISTER_ENV, raising=False)
    observed = []
    monkeypatch.setattr(Q, "report", lambda *a, **k: observed.append(1) or {})
    with pytest.raises(SystemExit, match="no reviewer register"):
        Q.main(base)
    with pytest.raises(SystemExit, match="inside the dispatched checkout"):
        Q.main(base + ["--register", str(CHECKOUT_REGISTER)])
    monkeypatch.setenv(Q.REGISTER_ENV, str(CHECKOUT_REGISTER))
    with pytest.raises(SystemExit, match="inside the dispatched checkout"):
        Q.main(base)
    with pytest.raises(SystemExit, match="not a file"):
        Q.main(base + ["--register", str(tmp_path / "absent.json")])
    assert not observed and not out.exists()


def test_the_preregistration_verifies_only_against_the_governance_copy(world, tmp_path, monkeypatch):  # noqa: F811
    """With the producer's real register loading: no register (or the checkout's) refuses the report; the governance
    ref's copy outside the checkout, by --register or $ASMH_REVIEWER_REGISTER, is the register the owner's signature is
    verified against. (The synthetic owner key is HMAC: the verifier is also given that key, and only for entries the
    loaded register holds; the register itself is always the loaded file.)"""
    import asmh.evals.reviewers as RV
    real, loaded = RV.ReviewerTrust, []
    creds, copy = list(trust()._keys.values()), _governance_copy(tmp_path)

    def with_synthetic_keys(register, credentials=()):
        loaded.append(register.dump())
        return real(register, [c for c in creds if register.find(c.identity, c.role, c.key_id)])
    monkeypatch.setattr(Q, "_trust", _REAL_TRUST)
    monkeypatch.setattr(RV, "ReviewerTrust", with_synthetic_keys)
    monkeypatch.delenv(Q.REGISTER_ENV, raising=False)
    with pytest.raises(SystemExit, match="N3-04"):
        _report(world, "ablation-control-equivalence")
    with pytest.raises(SystemExit, match="inside the dispatched checkout"):
        _report(world, "ablation-control-equivalence", register=CHECKOUT_REGISTER)
    assert not loaded                                     # nothing was ever read from the checkout
    rep = _report(world, "ablation-control-equivalence", register=copy)
    assert rep["preregistration_digest"].startswith("sha256:") and loaded == [json.loads(copy.read_text())]
    monkeypatch.setenv(Q.REGISTER_ENV, str(copy))
    assert _report(world, "ablation-control-equivalence") == rep and len(loaded) == 2
    # a governance register that does not hold the owner's key refuses the preregistration
    other = tmp_path / "other.json"
    other.write_text(json.dumps({**json.loads(copy.read_text()),
                                 "entries": [e for e in json.loads(copy.read_text())["entries"]
                                             if e["role"] != RV.OWNER_APPROVER]}))
    with pytest.raises(SystemExit, match="preregistration refused"):
        _report(world, "ablation-control-equivalence", register=other)
