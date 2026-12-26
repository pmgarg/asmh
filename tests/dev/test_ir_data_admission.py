"""Internal review SW4-07 (CR-0025, CR-0029): the owner's signed data admission reaches a running trial, and a later process of the
trial can still verify the admission it was started with.

Trusts: the reviewer register of the plane (governance) and, for a synthetic request only, the public key of the synthetic owner
in the trial's authenticated carry. Untrusted: the files. Probes: ABSENT, EMPTY, malformed, another signer, ALTERED, a revoked key."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable
from tests.dev.k5_fixtures import synthetic_owner_key, typed_phrase
from tests.dev.owner_signing import owner_key, owner_register
from tests.dev.test_cp27_phase1_data_admission import _world

DATASET = {"description": "expense-approval API synthetic fixture", "source": "tests/dev"}


def channel(tmp_path, arrivals, wait_s=60.0):
    """The channel; `arrivals`: one function per poll, run while it sleeps (the owner's file arrives, settled)."""
    from asmh.evals.api import DataAdmissionChannel
    now, todo = [0.0], list(arrivals)

    def sleep(s):
        now[0] += s
        if todo:
            todo.pop(0)()
    return DataAdmissionChannel(tmp_path / "adm", provenance="SYNTHETIC_FIXTURE", dataset=DATASET, wait_s=wait_s,
                                clock=lambda: now[0], sleep=sleep, log=lambda m: None)


def test_the_owners_signed_admission_file_is_what_admits_the_data(tmp_path, identity_keys):
    from asmh.core.api import sign_data_statement
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    q, *_ = _world(tmp_path / "w", identity_keys, "absent")
    entry, cred = synthetic_owner_key("olivia")
    q.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([entry]))
    d = tmp_path / "adm" / q.prj

    def put(raw):
        (d / "admission.json").write_text(raw)
        os.utime(d / "admission.json", (1, 1))

    def signed(credential, **change):
        doc = sign_data_statement(json.loads((d / "packet.json").read_text()), credential, typed_phrase)
        doc["body"].update(change)
        return json.dumps(doc)
    rita = owner_key("rita")[1]
    bad = ["{", "[]", "[" * 100_000, "{}", '{"body": 5, "signature": 5}', '{"body": {"attested_by": 7}, "signature": "x"}',
           json.dumps({"body": {"attested_by": {"identity": "olivia"}}, "signature": "\ud800"})]
    arrivals = [*(lambda b=b: put(b) for b in bad), lambda: put(signed(rita)), lambda: put(signed(cred, provenance="PUBLIC")),
                lambda: put(signed(cred))]
    with pytest.raises(Unavailable, match="no valid signed data admission"):           # ABSENT: nothing is admitted
        channel(tmp_path, []).admit(q.cp, q.prj)
    assert q.cp.data_admission_problems(q.prj)
    got = channel(tmp_path, arrivals, wait_s=600).admit(q.cp, q.prj)
    assert got["provenance"] == "SYNTHETIC_FIXTURE" and q.cp.data_admission_problems(q.prj) == []
    names = sorted(f.name.split("-")[0] for f in d.iterdir() if not f.name.endswith("reason.txt"))
    assert names.count("admission.json.refused") == len(bad) + 2 and names.count("admission.json.applied") == 1, names
    # a later generation takes the committed admission and asks nobody; a key that no longer counts is never replaced by a file
    channel(tmp_path, []).admit(q.cp, q.prj)
    q.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([{**entry, "status": "REVOKED"}]))
    with pytest.raises(PolicyDenied, match="not valid"):
        channel(tmp_path, []).admit(q.cp, q.prj)


def test_the_driver_carries_only_a_synthetic_key_to_the_next_process(tmp_path, identity_keys, monkeypatch):
    """The key of the governance register is never carried: revoked there, it stops at the next resume."""
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    from tests.dev import kvm_real_model_trial as K
    from tests.dev.test_cp27_phase1_data_admission import _admit
    q, *_ = _world(tmp_path / "w", identity_keys, "absent")
    _admit(q)
    governance = SimpleNamespace(trust=owner_register(), principals={"olivia-owner": {}})
    entries = K._synthetic_owners(q, governance)
    assert [e["identity"] for e in entries] == ["olivia"] and "private" not in json.dumps(entries).lower()
    same = SimpleNamespace(trust=q.cp.reviewer_trust, principals={"olivia": {}})
    assert K._synthetic_owners(q, same) == []
    q.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([owner_key()[0]]))            # the next process: the governance register only
    assert q.cp.data_admission_problems(q.prj)                                          # before the fix: every model call refused
    K._known_synthetic_owners(q.cp, entries)
    assert q.cp.data_admission_problems(q.prj) == [] and q.cp.reviewer_trust.register.find("olivia-owner", "OWNER_APPROVER")
    assert K._admission_report(q.cp, q.prj, governance)["key"].startswith("SYNTHETIC")
    monkeypatch.setenv("ASMH_DATA_ADMISSION", "owner")
    assert K._data_admission({}, tmp_path, governance).dir == tmp_path / "data-admission"
    with pytest.raises(RuntimeError):
        K._data_admission({}, tmp_path, None)
    monkeypatch.setenv("ASMH_DATA_ADMISSION", "yes")
    with pytest.raises(RuntimeError):
        K._data_admission({}, tmp_path, governance)
    monkeypatch.delenv("ASMH_DATA_ADMISSION")
    assert K._data_admission({}, tmp_path, governance) is None
