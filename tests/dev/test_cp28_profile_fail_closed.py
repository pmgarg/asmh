"""Checkpoint 28, CP27-01 (P1, CP26-02 / CR-0029, NFR-PR-06): a phase profile PROBLEM closes every direct data-class
gate, not only the code floor.

Reviewer finding (checkpoint 27 re-review, section 4): `data_profile()` on a missing / modified / invalid
governance/phase-profile.json returns an EMPTY admitted set, but `class_refusal()` / `store_class_refusal()` checked
only the intersection with the refused set (the code floor CUSTOMER_DATA when the profile is unusable). An ordinary
class (SOURCE_CODE, SPEC, TEST_DATA, EVIDENCE_AUDIT, ...) was therefore still ALLOWED on the direct store and gateway
paths while the profile was absent or altered: the state store (asmh/core/store.py _phase_class_gate), the artifact
and evidence stores (asmh/thread/stores.py _phase_gate), the protected store (asmh/security/privacy.py
ProtectedStore.write), the sealed log (asmh/security/project_crypto.py SealedLog.append) and the direct
RoutedGateway (asmh/security/model_routes.py _phase_floor). Composed project admission refused; CUSTOMER_DATA stayed
refused.

Required (and tested here): the profile problem is checked FIRST (refuse every class when the profile is absent,
empty, altered, an older copy or unparseable), then every requested valid class must be in the profile's ADMITTED set;
the distinct validation of invalid and SECRET tags and the owner-signed project admission (CR-0029) stay as they are.
Every negative asserts that no byte was written (no event, no object file, no row, no log file) or forwarded (zero
requests on the offline recording transport).

TRUST ANCHOR. The gates trust governance/phase-profile.json read from THIS code's repository root
(asmh.core.data_admission.PHASE_PROFILE_PATH, a module constant: no plane field, environment variable, working
directory or caller argument names another file) and accepted only when its sha256 equals PHASE_PROFILE_DIGEST (code,
changed only by a reviewed change; the file is owner-protected under governance/ via CODEOWNERS). Who can write it: the
owner (file) and a reviewed code change (pin); neither alone changes what a phase admits.

Probes (each against every direct path): ABSENT (no file), EMPTY (zero bytes), ALTERED TOGETHER WITH ITS OWN METADATA
(the classes changed and the document's own description / owner_decision / a self-declared sha256 rewritten to match
the new body), OLDER COPY (an earlier-shaped profile of the same format that also admitted CUSTOMER_DATA: no older
version of the file was ever committed, so the copy is synthesised), ALTERNATE PATH (a byte-near copy at another
path) and ALTERNATE ROOT (the configured file absent while a well-formed admitting profile sits in the working
directory's governance/). The profile location is moved with a monkeypatch of the module constant, the same mechanism
the reviewer's probe used; production has no hook for it.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, ValidationError, new_id
from asmh.core import data_admission as DA
from asmh.core.eventlog import EventDraft
from asmh.core.transitions import CREATED_TYPE
from asmh.security.api import RoutedGateway, RunRequirements
from tests.dev.test_cp25_at_nfr_pr_06 import PUBLIC, Offline, _body
from tests.dev.test_evidence import PRJ, record, signer, verifier, producer  # noqa: F401

SVC = {"id": "asmh-cp", "kind": "service"}
NEGATIVE_CASES = ["absent", "empty", "altered-with-metadata", "older-copy", "alternate-path", "alternate-root"]
ORDINARY = ("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "EVIDENCE_AUDIT")


# ------------------------------------------------------------------------------------------------------ helpers
def _use_profile(case, tmp_path, monkeypatch):
    """Point the module constant at the profile of `case` ("pinned" = the real governance file, unchanged)."""
    real = DA.PHASE_PROFILE_PATH.read_bytes()
    d = tmp_path / "profiles"
    d.mkdir(exist_ok=True)
    target = d / "phase-profile.json"
    if case == "pinned":
        return
    if case == "absent":
        target = d / "missing" / "phase-profile.json"
    elif case == "empty":
        target.write_bytes(b"")
    elif case == "altered-with-metadata":
        doc = json.loads(real)
        doc["phases"]["1"]["admitted_classes"] = sorted(set(doc["phases"]["1"]["admitted_classes"]) | {"CUSTOMER_DATA"})
        doc["description"] = "altered: admits customer data"
        doc["owner_decision"] = "2026-12-22 00:00:00 UTC decision card (forged)"
        body = json.dumps(doc, indent=1, sort_keys=True)
        doc["sha256"] = "sha256:" + hashlib.sha256(body.encode()).hexdigest()   # its own metadata, recomputed
        target.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    elif case == "older-copy":
        doc = json.loads(real)
        doc["owner_decision"] = "2026-12-20 decision card (CR-0025 interim)"
        doc["change_request"] = "CR-0025"
        doc["phases"]["1"]["admitted_classes"] = sorted(K for K in DA.K5_DATA_CLASSES if K != "SECRET")
        target.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    elif case == "alternate-path":
        target.write_bytes(real + b"\n")
    elif case == "alternate-root":
        target = d / "missing" / "phase-profile.json"                 # the configured file is gone ...
        cwd = tmp_path / "cwd"
        (cwd / "governance").mkdir(parents=True)                      # ... and an admitting one sits in the cwd
        (cwd / "governance" / "phase-profile.json").write_bytes(real)
        monkeypatch.chdir(cwd)
        monkeypatch.setenv("ASMH_PHASE_PROFILE", str(cwd / "governance" / "phase-profile.json"))
    else:
        raise AssertionError(case)
    monkeypatch.setattr(DA, "PHASE_PROFILE_PATH", target)
    assert DA.phase_profile_problem(), case


def _files(root):
    return sorted(p for p in root.rglob("*") if p.is_file()) if root.exists() else []


def _rows(db, table):
    c = sqlite3.connect(os.fspath(db))
    try:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        c.close()


# -------------------------------------------------------------------------------- (0) the reviewer's probe
@pytest.mark.parametrize("case", ["missing", "modified-{}"])
def test_reviewer_probe_store_class_refusal_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch,
                                                                                              case):
    """The reviewer's exact-function probe on the public entry points: with PHASE_PROFILE_PATH at a missing file or at
    a file holding `{}`, provenance PUBLIC is refused and CUSTOMER_DATA is refused (as before), and SOURCE_CODE must be
    refused too. Pre-fix: store_class_refusal('SOURCE_CODE', 1) returned (ALLOWED)."""
    q = tmp_path / "profile.json"
    if case == "modified-{}":
        q.write_text("{}")
    monkeypatch.setattr(DA, "PHASE_PROFILE_PATH", q)
    assert DA.provenance_refusal("PUBLIC", 1)
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        DA.store_class_refusal("CUSTOMER_DATA", 1)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-refuses-ordinary-class
        DA.store_class_refusal("SOURCE_CODE", 1)
    for cl in ORDINARY:
        assert DA.class_refusal([cl], 1), cl
    assert DA.data_refusal("task", {"data_classes": ["SOURCE_CODE"]}, None, 1)
    assert DA.data_refusal("record:note", {"data_class": "SPEC"}, None, 1)


def test_reviewer_probe_positive_the_pinned_profile_admits_ordinary_classes_and_refuses_the_floor():
    """POSITIVE (exact pinned profile): PUBLIC provenance admitted, every ordinary class allowed, CUSTOMER_DATA refused;
    SECRET and unknown tags are still left to the stores' own distinct validation (not named by this gate)."""
    assert DA.phase_profile_problem() is None
    assert DA.provenance_refusal("PUBLIC", 1) is None
    for cl in ORDINARY:
        DA.store_class_refusal(cl, 1)
        assert DA.class_refusal([cl], 1) is None, cl  # AT-NFR-PR-06: POSITIVE pinned-profile-admits-ordinary-class
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        DA.store_class_refusal("CUSTOMER_DATA", 1)
    assert DA.class_refusal(["SECRET"], 1) is None and DA.class_refusal(["not-a-class"], 1) is None
    assert DA.class_refusal([], 1) is None


# ------------------------------------------------------------------- (1) positive: every direct path, pinned file
def test_pinned_profile_every_direct_path_accepts_an_ordinary_class(tmp_path, producer, verifier):  # noqa: F811
    """POSITIVE: with the exact pinned governance profile every direct store accepts an ordinary class (bytes written)
    and the direct RoutedGateway forwards one SOURCE_CODE request."""
    from asmh.security.privacy import Kms, ProtectedStore
    from asmh.security.project_crypto import ProjectCipher, SealedLog
    from asmh.thread.api import ArtifactStore, EvidenceStore
    assert DA.phase_profile_problem() is None
    st = SqliteStateStore(tmp_path / "state.db")
    before = _last_seq(st)
    _state_write(st, "SOURCE_CODE")
    assert _last_seq(st) == before + 1
    st.close()
    arts = ArtifactStore(tmp_path / "arts")
    d = arts.put(b"synthetic source", data_class="SOURCE_CODE")
    assert arts.get(d) == b"synthetic source"
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    assert _rows(tmp_path / "ev.sqlite", "evidence") == 1
    ev.close()
    kms = Kms(tmp_path / "kms.sqlite")
    ps = ProtectedStore(tmp_path / "data.sqlite", kms)
    rid = ps.write(PRJ, "TEST_DATA", b"synthetic row")
    assert ps.read(PRJ, rid) == b"synthetic row"
    log = SealedLog(tmp_path / "logs", ProjectCipher(kms))
    assert log.append(PRJ, {"data_class": "EVIDENCE_AUDIT", "line": "synthetic"}) == 0
    assert log.path(PRJ).exists()
    up = Offline()
    g = _gateway(up)
    assert g.handle("/v1/messages", {}, _body("claude-haiku-5-5", user="refactor the parser"))[0] == 200  # AT-NFR-PR-06: POSITIVE pinned-profile-direct-paths-accept-ordinary-class
    assert len(up.requests) == 1


# ------------------------------------------------------------------- (2) negatives: every probe x every direct path
def _last_seq(st):
    with st.read() as u:
        return u.events.last_seq()


def _state_write(st, data_class):
    rid = new_id("art")
    after = {"entity_type": "record:note", "entity_id": rid, "state": "RECORDED", "version": 1,
             "data": {"data_class": data_class, "text": "synthetic"}}
    with st.transaction() as u:
        u.events.append(EventDraft(PRJ, CREATED_TYPE, "record:note", rid, SVC, {"projection": after},
                                   subject_version=1, idempotency_key=f"note:{rid}"))


def _gateway(up):
    return RoutedGateway("r-cp28", RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), {}, {"public": up})


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_state_store_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch, case):
    """State store (asmh/core/store.py _phase_class_gate): an event whose record carries SOURCE_CODE is refused when the
    profile is unusable; no event is appended. Pre-fix: appended."""
    st = SqliteStateStore(tmp_path / "state.db")
    before = _last_seq(st)
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-state-store-refuses-ordinary-class
        _state_write(st, "SOURCE_CODE")
    assert _last_seq(st) == before
    st.close()


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_artifact_store_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch, case):
    """Artifact store (asmh/thread/stores.py _phase_gate): no object file written. Pre-fix: written."""
    from asmh.thread.api import ArtifactStore
    _use_profile(case, tmp_path, monkeypatch)
    root = tmp_path / "arts"
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-artifact-store-refuses-ordinary-class
        ArtifactStore(root).put(b"synthetic source", data_class="SOURCE_CODE")
    assert _files(root) == []
    # the distinct tag validation stays first: an invalid tag is a ValidationError, SECRET its own refusal
    with pytest.raises(ValidationError):
        ArtifactStore(root).put(b"x", data_class="not-a-class")
    with pytest.raises(PolicyDenied, match="vault"):
        ArtifactStore(root).put(b"x", data_class="SECRET")
    assert _files(root) == []


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_evidence_store_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch, case, producer,  # noqa: F811
                                                                          verifier):  # noqa: F811
    """Evidence store (asmh/thread/stores.py EvidenceStore.append_evidence): signed EVIDENCE_AUDIT evidence is refused,
    no row stored. Pre-fix: stored."""
    from asmh.thread.api import EvidenceStore
    env = producer.produce(record())
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-evidence-store-refuses-ordinary-class
        ev.append_evidence(env)
    ev.close()
    assert _rows(tmp_path / "ev.sqlite", "evidence") == 0


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_protected_store_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch, case):
    """Protected store (asmh/security/privacy.py ProtectedStore.write): no record, no data key. Pre-fix: written."""
    from asmh.security.privacy import Kms, ProtectedStore
    kms = Kms(tmp_path / "kms.sqlite")
    ps = ProtectedStore(tmp_path / "data.sqlite", kms)
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-protected-store-refuses-ordinary-class
        ps.write(PRJ, "TEST_DATA", b"synthetic row")
    assert _rows(tmp_path / "data.sqlite", "rec") == 0
    with pytest.raises(ValidationError):
        ps.write(PRJ, "not-a-class", b"x")
    with pytest.raises(PolicyDenied, match="vault"):
        ps.write(PRJ, "SECRET", b"x")


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_sealed_log_refuses_an_ordinary_class_without_a_valid_profile(tmp_path, monkeypatch, case):
    """Sealed log (asmh/security/project_crypto.py SealedLog.append): no log file, no line. Pre-fix: appended."""
    from asmh.security.privacy import Kms
    from asmh.security.project_crypto import ProjectCipher, SealedLog
    log = SealedLog(tmp_path / "logs", ProjectCipher(Kms(tmp_path / "kms.sqlite")))
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-sealed-log-refuses-ordinary-class
        log.append(PRJ, {"data_class": "EVIDENCE_AUDIT", "line": "synthetic"})
    assert not log.path(PRJ).exists() and _files(tmp_path / "logs") == []


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_direct_routed_gateway_forwards_nothing_without_a_valid_profile(tmp_path, monkeypatch, case):
    """Direct RoutedGateway (asmh/security/model_routes.py _phase_floor): a gateway built under the pinned profile
    refuses its next SOURCE_CODE call once the profile is unusable, and no gateway is built while it is; zero requests
    reach the offline transport. Pre-fix: forwarded."""
    up = Offline()
    g = _gateway(up)
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-direct-gateway-forwards-nothing
        g.handle("/v1/messages", {}, _body("claude-haiku-5-5", user="refactor the parser"))
    with pytest.raises(PolicyDenied, match="phase profile"):
        _gateway(up)
    assert up.requests == []


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_engine_write_rule_refuses_ordinary_classes_without_a_valid_profile(tmp_path, monkeypatch, case):
    """Equivalent-defect audit, the engine's write rule (asmh.core.data_admission.data_refusal, called for every
    write by asmh.core.enablement.refusal): a task naming SOURCE_CODE and a record tagged SPEC are refused while the
    profile is unusable (pre-fix: allowed); with the pinned profile both pass."""
    assert DA.data_refusal("task", {"data_classes": ["SOURCE_CODE"]}, None, 1) is None
    assert DA.data_refusal("record:note", {"data_class": "SPEC"}, None, 1) is None
    _use_profile(case, tmp_path, monkeypatch)
    assert "phase profile" in (DA.data_refusal("task", {"data_classes": ["SOURCE_CODE"]}, None, 1) or "")  # AT-NFR-PR-06: NEGATIVE profile-problem-engine-write-rule-refuses-ordinary-class
    assert "phase profile" in (DA.data_refusal("record:note", {"data_class": "SPEC"}, None, 1) or "")
