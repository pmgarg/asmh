"""Checkpoint 27 round 2, CR-0029 (owner decision 2026-12-21 11:07:43 UTC, CP26-02 option A + R3-a): phase 1 data
admission is an OWNER-SIGNED attestation, the phase profile is an owner-protected governance file, and the stores
refuse every class the phase does not admit whatever the data protection status.

Owner decision (decision card, verbatim option): "Owner-signed attestation" - "You sign a data statement per project
with your owner key; the phase profile moves to a governance file. Stores also refuse customer data in phase 1."

What the checks TRUST and who can write it (trust anchor):

* the plane's composed reviewer register (ControlPlane.reviewer_trust: on a runner the PROTECTED governance ref's copy
  of governance/reviewers/register.json, owner-only through CODEOWNERS): an ACTIVE OWNER_APPROVER SSH-ED25519 public
  key verifies the statement with the register alone (no key on the plane). Written only by the owner.
* governance/phase-profile.json, read from the code's own repository root and pinned by its sha256 in
  asmh/core/data_admission.py (PHASE_PROFILE_DIGEST): the file is owner-protected (governance/), the pin is code (a
  reviewed change); a file that is absent, empty, altered or an older copy refuses every admission and every use.
* the plane's trusted directory (the signer is a human with the owner role) and the committed project (the signer is
  one of its owners; the statement names its id, its committed request_ref digest and repository).

Synthetic keys only: every key here is made by ssh-keygen in the test's tmp directory (empty passphrase). The owner's
real key is never generated, read or used, and nothing is signed as the owner.
"""
from __future__ import annotations

import json
import re

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, SqliteStateStore, new_id, thaw
from asmh.core.store import projection
from asmh.security.api import RunRequirements
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp25_at_nfr_pr_06 import PRIVATE, PUBLIC, Offline, _body, _gateway_for, _no_upstream_bytes
from tests.dev.test_cp26_nfr_pr_06_cr0025 import OK_ENC, _protect

OWNER = IF.OWNER                                   # "olivia": human owner in the directory and of the flow's project
SRC = RunRequirements(frozenset({"SOURCE_CODE"}))
FIXTURE = {"description": "expense-approval API synthetic fixture", "source": "tests/dev/test_integration_flow.py"}


# ------------------------------------------------------------------------------------------------------ helpers
def _world(tmp_path, identity_keys, protection="absent"):
    from tests.dev.test_cp27_phase1_data_admission import _world as w
    return w(tmp_path, identity_keys, protection)


def _key(tmp_path, identity, role="OWNER_APPROVER", algorithm="SSH-ED25519"):
    """A SYNTHETIC signer key made in tmp (never the owner's): (public register entry, loaded credential)."""
    from asmh.evals.reviewers import HMAC, load_credential, provision, _provision_ssh
    d = tmp_path / "synthetic-keys"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = d / f"{identity}-{role}-{algorithm}.json"
    if algorithm == HMAC:
        entry = provision(path, identity, role)
    else:
        entry = _provision_ssh(path, identity, role, now=None, passphrase="")
    return entry, load_credential(path)


def _trust(p, *entries):
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    p.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([dict(e) for e in entries]))
    return p.cp.reviewer_trust


def _cli():
    import sys
    from tests.dev.test_integration_flow import ROOT
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


def _phrase(summary: str) -> str:
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


def _signed(p, cred, provenance="SYNTHETIC_FIXTURE", dataset=FIXTURE, project=None):
    """The owner's step on their own machine (here: a synthetic key): reviewer_cli's data-admission signing of the
    plane's packet."""
    CLI = _cli()
    packet = p.cp.data_admission_packet(project or p.prj, provenance=provenance, dataset=dataset)
    return CLI.data_admission(cred, packet, confirm=_phrase)


def _owner(tmp_path, p):
    entry, cred = _key(tmp_path, OWNER["id"])
    _trust(p, entry)
    return entry, cred


def _admitted(tmp_path, identity_keys, protection="absent"):
    p, task, run, lease = _world(tmp_path, identity_keys, protection)
    entry, cred = _owner(tmp_path, p)
    rec = p.cp.admit_project_data(p.prj, _signed(p, cred))
    return p, task, run, entry, cred, rec


def _call(gw):
    return gw.handle("/v1/messages", {}, _body("claude-haiku-5-5", user="refactor the parser"))


def _refused(p, run, match=None):
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied, match=match):
        _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))
    assert _no_upstream_bytes(ups)


# ------------------------------------------------------------------- (1) behavioural probes on the old entry points
def test_an_unsigned_attestation_naming_the_owner_admits_nothing(tmp_path, identity_keys):
    """PROBE unsigned (R1 of the CR draft). The checkpoint 27 interim admitted the project when in-process code named a
    human owner (`admit_project_data(..., by=OWNER)`); nothing proved that this person attested it. Now an admission
    without the owner's signed statement is refused and the run gets no gateway. Pre-fix: admitted, forwarded."""
    p, task, run, _ = _world(tmp_path, identity_keys)
    with pytest.raises(PolicyDenied, match="signed"):  # AT-NFR-PR-06: NEGATIVE unsigned-owner-attestation-refused
        p.cp.admit_project_data(p.prj, provenance="SYNTHETIC_FIXTURE", dataset=FIXTURE, by=OWNER)
    _refused(p, run, "no data admission")


def test_an_admission_record_written_in_process_without_a_signed_statement_is_refused(tmp_path, identity_keys):
    """PROBE unsigned, ALTERNATE PATH: the engine's own write of record:data_admission with the owner as actor (the
    interim's record shape, as any in-process holder of the engine could write it). Refused at the write; and a record
    put straight into the store is refused at every use. Pre-fix: the engine wrote it and every use admitted it."""
    from asmh.core.api import record_digest
    p, task, run, _ = _world(tmp_path, identity_keys)
    proj = p.proj("project", p.prj)
    body = {"phase": RUNTIME_PHASE, "provenance": "SYNTHETIC_FIXTURE", "dataset": FIXTURE, "attested_by": dict(OWNER),
            "subject": {"project_id": p.prj, "request_ref": thaw(proj.data.get("request_ref")),
                        "repository": proj.data.get("repository")}}
    body["binding_digest"] = record_digest(body)
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE in-process-admission-record-without-signature-refused
        p.eng.put_record("data_admission", p.prj, body, project_id=p.prj, actor=dict(OWNER),
                         idempotency_key=f"data-admission:{p.prj}", expected_version=0)
    _refused(p, run)


@pytest.mark.parametrize("protection", ["absent", "proved"])
def test_stores_refuse_customer_data_writes_in_phase1_whatever_the_protection(tmp_path, identity_keys, protection):
    """R3-a: every store refuses a CUSTOMER_DATA write in phase 1, on a development plane (no data protection composed)
    and on a plane whose protection is PROVED. Pre-fix: the development plane's stores (no cipher, no gate) and the
    proved plane's protected store accepted it."""
    from asmh.security.privacy import Kms, ProtectedStore
    from asmh.thread.api import ArtifactStore
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    with pytest.raises(PolicyDenied, match="runtime phase 2"):  # AT-NFR-PR-06: NEGATIVE store-refuses-customer-data-in-phase1
        p.eng.put_record("note", new_id("art"), {"project_id": p.prj, "data_class": "CUSTOMER_DATA",
                                                 "text": "customer row (synthetic)"},
                         project_id=p.prj, actor=IF.SVC, idempotency_key="cust")
    with pytest.raises(PolicyDenied, match="runtime phase 2"):
        ArtifactStore(tmp_path / "arts").put(b"customer row (synthetic)", data_class="CUSTOMER_DATA")
    kms = Kms(tmp_path / "kms.sqlite")
    with pytest.raises(PolicyDenied, match="runtime phase 2"):
        ProtectedStore(tmp_path / "data.sqlite", kms).write(p.prj, "CUSTOMER_DATA", b"customer row (synthetic)")
    if protection == "proved":
        dp = p.cp._data_protection
        assert p.cp.data_protection_problems() == []
        with pytest.raises(PolicyDenied, match="runtime phase 2"):
            dp.store.write(p.prj, "CUSTOMER_DATA", b"customer row (synthetic)")
        with pytest.raises(PolicyDenied, match="runtime phase 2"):
            dp.artifact_store(p.prj).put(b"customer row (synthetic)", data_class="CUSTOMER_DATA")
        rid = dp.store.write(p.prj, "TEST_DATA", b"synthetic row")          # an admitted class goes on
        assert dp.store.read(p.prj, rid) == b"synthetic row"
    assert ArtifactStore(tmp_path / "arts").put(b"synthetic", data_class="TEST_DATA")


# ------------------------------------------------------------------------------- (2) the signed attestation
def test_an_owner_signed_statement_admits_and_its_signature_is_stored(tmp_path, identity_keys):
    """POSITIVE: the owner signs the plane's packet with their OWNER_APPROVER SSH-ED25519 key (synthetic here); the
    plane verifies it against the register and stores the signed statement in the write-once record; a run proceeds."""
    p, task, run, entry, cred, rec = _admitted(tmp_path, identity_keys)
    assert rec["provenance"] == "SYNTHETIC_FIXTURE" and rec["phase"] == RUNTIME_PHASE
    data = thaw(p.proj("record:data_admission", p.prj).data)
    st = data["statement"]
    assert st["body"]["attested_by"]["key_id"] == entry["key_id"] and "BEGIN SSH SIGNATURE" in st["signature"]
    assert st["body"]["project_id"] == p.prj and st["body"]["provenance"] == "SYNTHETIC_FIXTURE"
    ups = {"public": Offline()}
    assert _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))[0] == 200  # AT-NFR-PR-06: POSITIVE owner-signed-admission-runs
    assert len(ups["public"].requests) == 1


def test_wrong_role_and_wrong_identity_are_refused(tmp_path, identity_keys):
    """PROBE wrong role / identity: the owner's INDEPENDENT_VERIFIER key; an OWNER_APPROVER key of a person who is not
    an owner of the project (directory or project); a statement that names the owner but is signed with another
    registered key; an HMAC owner key (the plane would need the secret to verify). All refused; nothing admitted."""
    p, task, run, _ = _world(tmp_path, identity_keys)
    iv_entry, iv = _key(tmp_path, OWNER["id"], "INDEPENDENT_VERIFIER")
    m_entry, mallory = _key(tmp_path, "mallory")
    pat_entry, pat = _key(tmp_path, "pat")                        # in the directory, but product_owner only
    o_entry, owner = _key(tmp_path, OWNER["id"])
    _trust(p, m_entry, pat_entry, o_entry)
    from asmh.evals.reviewers import OWNER_APPROVER
    for cred in (mallory, pat):
        with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE wrong-signer-identity-refused
            p.cp.admit_project_data(p.prj, _signed(p, cred))
    good = _signed(p, owner)
    as_iv = {"body": {**good["body"], "attested_by": {"identity": OWNER["id"], "role": "INDEPENDENT_VERIFIER",
                                                      "key_id": iv_entry["key_id"]}}}
    as_iv["signature"] = iv.sign(as_iv["body"])                   # a valid signature of the owner's verifier key
    _trust(p, m_entry, pat_entry, iv_entry)                        # one identity never holds both roles in one register (decision H)
    with pytest.raises(PolicyDenied, match="OWNER_APPROVER"):  # AT-NFR-PR-06: NEGATIVE wrong-signer-role-refused
        p.cp.admit_project_data(p.prj, as_iv)
    _trust(p, m_entry, pat_entry, o_entry)
    forged = {"body": {**good["body"], "attested_by": {"identity": OWNER["id"], "role": OWNER_APPROVER,
                                                       "key_id": m_entry["key_id"]}}}
    forged["signature"] = mallory.sign(forged["body"])
    with pytest.raises(PolicyDenied):
        p.cp.admit_project_data(p.prj, forged)
    CLI = _cli()
    with pytest.raises(PolicyDenied):                             # the CLI refuses the wrong role before signing
        CLI.data_admission(iv, p.cp.data_admission_packet(p.prj, provenance="PUBLIC", dataset=FIXTURE),
                           confirm=_phrase)
    h_entry, hmac_owner = _key(tmp_path / "h", OWNER["id"], algorithm="HMAC-SHA256")
    _trust(p, h_entry)
    as_hmac = {"body": {**good["body"], "attested_by": {"identity": OWNER["id"], "role": OWNER_APPROVER,
                                                        "key_id": h_entry["key_id"]}}}
    as_hmac["signature"] = hmac_owner.sign(as_hmac["body"])     # a valid MAC, but the plane holds no key to check it
    with pytest.raises(PolicyDenied, match="SSH-ED25519"):
        p.cp.admit_project_data(p.prj, as_hmac)
    _refused(p, run, "no data admission")


def test_a_revoked_owner_key_admits_nothing_and_stops_every_use(tmp_path, identity_keys):
    """PROBE revoked key: a statement signed with a key revoked in the register is refused; a project admitted under a
    key that is revoked afterwards is refused at its next model call and at every new gateway (re-verified at use)."""
    from asmh.evals.reviewers import ReviewerTrust
    p, task, run, entry, cred, _ = _admitted(tmp_path, identity_keys)
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _call(gw)[0] == 200
    p.cp.reviewer_trust = ReviewerTrust(p.cp.reviewer_trust.register.revoke(entry["key_id"], "lost laptop (synthetic)"))
    with pytest.raises(PolicyDenied, match="revoked"):  # AT-NFR-PR-06: NEGATIVE revoked-owner-key-stops-every-use
        _call(gw)
    _refused(p, run, "revoked")
    assert len(ups["public"].requests) == 1
    q, _t, _r, _ = _world(tmp_path / "q", identity_keys)
    q.cp.reviewer_trust = p.cp.reviewer_trust
    with pytest.raises(PolicyDenied, match="revoked"):
        q.cp.admit_project_data(q.prj, _signed(q, cred))


def test_an_altered_statement_with_recomputed_digests_is_refused(tmp_path, identity_keys):
    """PROBE altered statement (ALTERED TOGETHER WITH ITS OWN METADATA): (a) a signed statement whose provenance is
    changed before admission; (b) the stored record's statement and its record fields rewritten in the store with the
    binding digest recomputed, also re-hashed into a fresh event-consistent copy; (c) no signature. All refused."""
    from asmh.core.api import record_digest
    p, task, run, _ = _world(tmp_path, identity_keys)
    _, cred = _owner(tmp_path, p)
    good = _signed(p, cred)
    bad = {**good, "body": {**good["body"], "provenance": "PUBLIC"}}
    with pytest.raises(PolicyDenied, match="signature"):  # AT-NFR-PR-06: NEGATIVE altered-signed-statement-refused
        p.cp.admit_project_data(p.prj, bad)
    for unsigned in ({"body": good["body"]}, {**good, "signature": ""}, {**good, "signature": None}, {}, None):
        with pytest.raises(PolicyDenied):
            p.cp.admit_project_data(p.prj, unsigned)
    p.cp.admit_project_data(p.prj, good)
    with p.store.transaction() as u:
        cur = u.projections.get("record:data_admission", p.prj)
        data = thaw(cur.data)
        data["statement"]["body"]["dataset"] = {"description": "production export", "source": "crm"}
        data["dataset"] = data["statement"]["body"]["dataset"]
        body = {k: v for k, v in data.items() if k not in ("binding_digest", "project_id")}
        data["binding_digest"] = record_digest(body)
        u.projections.put(projection("record:data_admission", p.prj, cur.state, cur.version, data, cur.last_seq))
    _refused(p, run)


def test_a_statement_for_another_project_or_repository_is_refused(tmp_path, identity_keys):
    """PROBE another project / repository (ALTERNATE ROOT): a valid statement of project A presented for project B; a
    statement whose project's repository (or request) changed after signing; a statement for another phase or profile.
    All refused."""
    from asmh.core.api import sign_data_statement
    a, *_ = _world(tmp_path / "a", identity_keys)
    b, task, run, _ = _world(tmp_path / "b", identity_keys)
    entry, cred = _owner(tmp_path, a)
    b.cp.reviewer_trust = a.cp.reviewer_trust
    st_a = _signed(a, cred)
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE statement-for-another-project-refused
        b.cp.admit_project_data(b.prj, st_a)
    st_b = _signed(b, cred)
    proj = b.proj("project", b.prj)
    b.eng.record_data("project", b.prj, {"repository": "https://example.invalid/other.git"},
                      expected_version=proj.version, project_id=b.prj, actor=IF.SVC, note="repository changed")
    with pytest.raises(PolicyDenied, match="repository"):  # AT-NFR-PR-06: NEGATIVE statement-for-another-repository-refused
        b.cp.admit_project_data(b.prj, st_b)
    packet = b.cp.data_admission_packet(b.prj, provenance="SYNTHETIC_FIXTURE", dataset=FIXTURE)
    for field, value in (("phase", RUNTIME_PHASE + 1), ("phase_profile_digest", "sha256:" + "0" * 64)):
        other = json.loads(json.dumps(packet))
        other["statement"][field] = value
        from asmh.core.api import record_digest
        other["statement_digest"] = record_digest(other["statement"])
        with pytest.raises(PolicyDenied):
            b.cp.admit_project_data(b.prj, sign_data_statement(other, cred, _phrase))
    _refused(b, run, "no data admission")


def test_an_admission_is_written_once_and_a_replayed_statement_changes_nothing(tmp_path, identity_keys):
    p, task, run, entry, cred, _ = _admitted(tmp_path, identity_keys)
    with pytest.raises(PolicyDenied, match="already"):
        p.cp.admit_project_data(p.prj, _signed(p, cred, "PUBLIC"))
    assert p.proj("record:data_admission", p.prj).version == 1


# ------------------------------------------------------------------------- (3) the phase profile governance file
@pytest.mark.parametrize("case", ["absent", "empty", "altered", "older", "alternate"])
def test_the_phase_profile_file_absent_or_altered_refuses_every_admission_and_use(tmp_path, identity_keys,
                                                                                  monkeypatch, case):
    """PROBE phase profile file: ABSENT, EMPTY, ALTERED (one byte), OLDER COPY (the profile of the interim, valid JSON
    that also admits CUSTOMER_DATA), ALTERNATE ROOT (a well-formed profile at another path, as a checkout or an
    environment would offer it). The code reads only its own governance/phase-profile.json and pins its digest: every
    case refuses every admission and every use of an existing admission (the plane reports it at start)."""
    from asmh.core import data_admission as DA
    p, task, run, entry, cred, _ = _admitted(tmp_path, identity_keys)
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _call(gw)[0] == 200
    real = DA.PHASE_PROFILE_PATH.read_bytes()
    # checkpoint 28 CP27-01: the second (unadmitted) project is committed while the pinned profile is in force; with
    # an unusable profile its SPEC project record is itself refused by the state store (asserted below)
    q, _t, _r, _ = _world(tmp_path / "q", identity_keys)
    alt = tmp_path / "governance" / "phase-profile.json"
    alt.parent.mkdir()
    if case == "absent":
        target = tmp_path / "governance" / "missing.json"
    elif case == "empty":
        alt.write_bytes(b"")
        target = alt
    elif case == "altered":
        alt.write_bytes(real.replace(b"SYNTHETIC_FIXTURE", b"SYNTHETIC_FIXTURF", 1))
        target = alt
    elif case == "older":
        doc = json.loads(real)
        doc["phases"]["1"]["admitted_classes"] = sorted(doc["phases"]["1"]["admitted_classes"] + ["CUSTOMER_DATA"])
        alt.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        target = alt
    else:
        alt.write_bytes(real + b"\n")
        target = alt
    monkeypatch.setattr(DA, "PHASE_PROFILE_PATH", target)
    assert DA.phase_profile_problem()
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE phase-profile-file-absent-or-altered-refuses-use
        _call(gw)
    _refused(p, run, "phase profile")
    assert any("phase profile" in x for x in p.cp.data_admission_problems(p.prj))
    with pytest.raises(PolicyDenied, match="phase profile"):
        _world(tmp_path / "r", identity_keys)
    q.cp.reviewer_trust = p.cp.reviewer_trust
    with pytest.raises(PolicyDenied, match="phase profile"):
        q.cp.data_admission_packet(q.prj, provenance="SYNTHETIC_FIXTURE", dataset=FIXTURE)
    with pytest.raises(PolicyDenied, match="phase profile"):
        q.cp.admit_project_data(q.prj, _signed(p, cred, project=p.prj))
    assert len(ups["public"].requests) == 1


def test_the_governance_profile_is_the_pinned_one_and_names_its_cr():
    """The file in force: its sha256 equals the code's pin, it is the CR-0029 profile (phases 1 and 2: synthetic or public data;
    CUSTOMER_DATA not admitted) and the CR record names it."""
    import hashlib
    from asmh.core import data_admission as DA
    raw = DA.PHASE_PROFILE_PATH.read_bytes()
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == DA.PHASE_PROFILE_DIGEST and DA.phase_profile_problem() is None
    doc = json.loads(raw)
    assert doc["change_request"] == "CR-0029"
    assert sorted(doc["phases"]["1"]["admitted_provenance"]) == ["PUBLIC", "SYNTHETIC_FIXTURE"]
    assert "CUSTOMER_DATA" not in doc["phases"]["1"]["admitted_classes"]
    prof = DA.data_profile(1)
    assert prof.problem is None and "CUSTOMER_DATA" in prof.refused_classes
    cr = (DA.PHASE_PROFILE_PATH.parents[1] / "governance/change-requests/CR-0029.md").read_text(encoding="utf-8")
    assert cr.splitlines()[0].startswith("# CR-0029 ") and "(APPROVED)" in cr.splitlines()[0]
    now = (DA.PHASE_PROFILE_PATH.parents[1] / "governance/change-requests/CR-0048.md").read_text(encoding="utf-8")
    assert "governance/phase-profile.json" in cr and "(APPROVED)" in now.splitlines()[0]
    assert DA.PHASE_PROFILE_DIGEST in now and doc["phases"]["2"] == doc["phases"]["1"]      # CR-0048: phase 2 as phase 1
    overlay = "CR-0029.nfr-pr-06-phase1-data-admission.md"
    assert overlay in cr and "Owner-signed attestation" in cr and "2026-12-21 11:07:43 UTC" in cr
    text = (DA.PHASE_PROFILE_PATH.parents[1] / "governance/change-requests" / overlay).read_text(encoding="utf-8")
    assert "CR-0025.nfr-pr-06-classification.md" in text and "signed" in text and "every store write" in text


def test_a_class_the_profile_does_not_admit_is_refused_by_the_stores(tmp_path, monkeypatch):
    """R3-a 'and any non-admitted class': the stores consult the governance profile's admitted classes (a class the
    profile drops is refused at the write; CUSTOMER_DATA stays refused even if the profile were to list it: code floor)."""
    from asmh.core import data_admission as DA
    from asmh.thread.api import ArtifactStore
    real = json.loads(DA.PHASE_PROFILE_PATH.read_bytes())
    real["phases"][str(RUNTIME_PHASE)]["admitted_classes"].remove("TEST_DATA")
    alt = tmp_path / "phase-profile.json"
    alt.write_text(json.dumps(real))
    import hashlib
    monkeypatch.setattr(DA, "PHASE_PROFILE_PATH", alt)
    monkeypatch.setattr(DA, "PHASE_PROFILE_DIGEST", "sha256:" + hashlib.sha256(alt.read_bytes()).hexdigest())
    with pytest.raises(PolicyDenied, match="TEST_DATA"):
        ArtifactStore(tmp_path / "arts").put(b"synthetic", data_class="TEST_DATA")
    assert ArtifactStore(tmp_path / "arts").put(b"spec", data_class="SPEC")
    real["phases"][str(RUNTIME_PHASE)]["admitted_classes"].append("CUSTOMER_DATA")
    alt.write_text(json.dumps(real))
    monkeypatch.setattr(DA, "PHASE_PROFILE_DIGEST", "sha256:" + hashlib.sha256(alt.read_bytes()).hexdigest())
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        ArtifactStore(tmp_path / "arts").put(b"customer (synthetic)", data_class="CUSTOMER_DATA")


# ------------------------------------------------------------------------- (4) the owner's offline procedure
def test_the_offline_export_sign_import_procedure_admits(tmp_path, identity_keys):
    """The owner's procedure end to end with the CLI (synthetic key in tmp, the confirmation phrase typed by the test):
    the runner writes the packet and exports a digest-bound request (no key); the owner verifies and signs it offline
    (sign-offline, SSH-ED25519 OWNER_APPROVER); the runner imports the signed decision once against its own request
    copy and the register; the plane admits the delivered statement (verified again)."""
    CLI = _cli()
    p, task, run, _ = _world(tmp_path, identity_keys)
    entry, cred = _owner(tmp_path, p)
    reg = tmp_path / "register.json"
    reg.write_text(json.dumps({"format": "asmh-reviewer-register/1", "entries": [entry]}))
    cred_file = tmp_path / "synthetic-keys" / f"{OWNER['id']}-OWNER_APPROVER-SSH-ED25519.json"
    run_dir = tmp_path / "runner"
    run_dir.mkdir(mode=0o700)
    (run_dir / "ledger").mkdir(mode=0o700)
    packet = p.cp.data_admission_packet(p.prj, provenance="PUBLIC", dataset=FIXTURE)
    (run_dir / "packet.json").write_text(json.dumps(packet))
    assert CLI.main(["export-request", "--kind", "data-admission", "--packet", str(run_dir / "packet.json"),
                     "--runner", "runner-1", "--out", str(run_dir / "request.json")]) == 0
    req = json.loads((run_dir / "request.json").read_text())
    from asmh.evals.owner_decision import check_request
    digest = check_request(req, expect_digest=None)["request_digest"]
    owner_dir = tmp_path / "owner-mac"
    owner_dir.mkdir(mode=0o700)
    (owner_dir / "request.json").write_text(json.dumps(req))
    shown = []
    assert CLI.main(["verify-request", "--request", str(owner_dir / "request.json"), "--expect-digest", digest]) == 0
    assert CLI.main(["sign-offline", "--request", str(owner_dir / "request.json"), "--expect-digest", digest,
                     "--credential-file", str(cred_file), "--out", str(owner_dir / "decision.json")],
                    confirm=lambda s: (shown.append(s), _phrase(s))[1]) == 0
    assert p.prj in shown[0] and "PUBLIC" in shown[0] and FIXTURE["description"] in shown[0]
    assert CLI.main(["import-decision", "--request", str(run_dir / "request.json"), "--decision",
                     str(owner_dir / "decision.json"), "--runner", "runner-1", "--register", str(reg), "--ledger",
                     str(run_dir / "ledger"), "--out", str(run_dir / "data-admission.json")]) == 0
    assert CLI.main(["data-admission-verify", "--statement", str(run_dir / "data-admission.json"), "--register",
                     str(reg)]) == 0
    rec = p.cp.admit_project_data(p.prj, json.loads((run_dir / "data-admission.json").read_text()))
    assert rec["provenance"] == "PUBLIC"
    ups = {"public": Offline()}
    assert _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))[0] == 200
    assert CLI.main(["import-decision", "--request", str(run_dir / "request.json"), "--decision",
                     str(owner_dir / "decision.json"), "--runner", "runner-1", "--register", str(reg), "--ledger",
                     str(run_dir / "ledger"), "--out", str(run_dir / "again.json")]) != 0     # once


def test_the_cli_refuses_to_sign_without_the_typed_phrase_or_with_an_hmac_key(tmp_path, identity_keys):
    CLI = _cli()
    p, task, run, _ = _world(tmp_path, identity_keys)
    _, cred = _owner(tmp_path, p)
    packet = p.cp.data_admission_packet(p.prj, provenance="SYNTHETIC_FIXTURE", dataset=FIXTURE)
    with pytest.raises(PolicyDenied, match="phrase"):
        CLI.data_admission(cred, packet, confirm=lambda s: "yes")
    _, hmac_owner = _key(tmp_path / "h", OWNER["id"], algorithm="HMAC-SHA256")
    with pytest.raises(PolicyDenied, match="SSH-ED25519"):
        CLI.data_admission(hmac_owner, packet, confirm=_phrase)
    altered = json.loads(json.dumps(packet))
    altered["statement"]["provenance"] = "PUBLIC"
    with pytest.raises(Exception, match="digest"):
        CLI.data_admission(cred, altered, confirm=_phrase)


def test_every_use_site_reverifies_the_signature(tmp_path, identity_keys):
    """Equivalent-defect audit, composed: the runtime start, the dependency controller and the arm-trial check all go
    through ControlPlane.data_admission, which re-verifies the stored signature: with the register emptied after the
    admission (the key no longer registered) each refuses."""
    from unittest.mock import MagicMock
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    p, task, run, entry, cred, _ = _admitted(tmp_path, identity_keys)
    assert p.cp.data_admission_problems(p.prj) == []
    p.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([]))
    assert p.cp.data_admission_problems(p.prj)
    p.cp.policy_engine = MagicMock()
    with pytest.raises(PolicyDenied):
        p.cp.dependency_controller(p.prj, registry=MagicMock(), org=MagicMock(), admission_policy={},
                                   wheelhouse=MagicMock())
    with pytest.raises(PolicyDenied):
        p.cp.run_data_admission(run)
    p.cp.reviewer_trust = None
    with pytest.raises(PolicyDenied, match="register"):
        p.cp.data_admission(p.prj)
