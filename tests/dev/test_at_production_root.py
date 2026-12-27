"""Checkpoint 24 round 4: the PRODUCTION composition root (asmh/evals/deployment.py, used by
asmh/evals/production.QualifiedTrialRunner) composes data protection (S1.13.1/S1.13.2/S1.13.4; NFR-PR-01/02/03/04/07)
and the protected QA signer register (S1.18.1; FR-VR-32/36, K07) onto a real ControlPlane, and the production runner
itself runs the backup job and the restore drill. Synthetic keys only (a random 32-byte custodian key, an Ed25519 QA
key generated in a temp dir): never a deployment or owner key.

Trust anchors (owner standing rule):
* the data-protection deployment file and the custodian key file: the runner service's configuration, outside the
  dispatched checkout (written by the owner); the encryption check reads the kernel mount table and the dm device tree
  (here a synthetic mount table and /sys tree, the same reader); never a flag.
* the QA signer register: the protected governance ref's governance/reviewers/qa-signers.json, fetched outside the
  checkout (written by the owner through the key ceremony), re-read at every use.
Probes: ABSENT (no file, no custodian key, no register), EMPTY (empty register, empty key file), OLDER COPY /
ALTERNATE PATH (the checkout's own register or a key inside the checkout), ALTERED (a key file readable by others; a
register entry whose key id is not its key's fingerprint; a DEVELOPMENT-only register for a qualified trial).
"""
from __future__ import annotations

import base64
import functools
import json
import os
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, new_id, thaw
from asmh.evals import deployment as D
from asmh.evals import production as P
from asmh.sched.composition import ControlPlane
from asmh.security.data_protection import encryption_status
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import DIRECTORY, SVC, Clock, evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_production_runner import conducted  # noqa: F401 (fixture)
from tests.dev.test_trial_results import p  # noqa: F401 (fixture)
from tests.dev.k5_fixtures import k5_project
from tests.dev.key_recovery_fixture import attest, key_service, new_key

ROOT = Path(__file__).resolve().parents[2]


def _fake_host(tmp, entries):
    """A mount table and /sys tree (as tests/dev/test_cp22d_data_protection.py): (mount, maj:min, dm uuid)."""
    mi = tmp / "mountinfo"
    lines = []
    for i, (mp, mm, uuid) in enumerate(entries):
        lines.append(f"{30 + i} 1 {mm} / {mp} rw,relatime - ext4 /dev/x{i} rw")
        dev = tmp / "sys" / "dev" / "block" / mm
        dev.mkdir(parents=True, exist_ok=True)
        if uuid is not None:
            (dev / "dm").mkdir(exist_ok=True)
            (dev / "dm" / "uuid").write_text(uuid + "\n")
    mi.write_text("\n".join(lines) + "\n")
    return {"mountinfo": str(mi), "sys_root": str(tmp / "sys")}


class Deployment:
    """What the owner provides, synthetically: one dm-crypt volume for the data (`enc`), a separate one for the KMS
    custodian (`custody`), the two key files (0600, 32 random bytes), the attested recovery and the data-protection file."""

    def __init__(self, tmp: Path):
        tmp = Path(os.path.realpath(tmp))
        self.enc, self.custody, self.etc = tmp / "enc", tmp / "custody", tmp / "etc"
        for d in (self.enc / "state", self.enc / "tmp", self.custody, self.etc):
            d.mkdir(parents=True, exist_ok=True)
        self.host = _fake_host(tmp / "host", [("/", "8:1", None),
                                              (str(self.enc), "253:0", "CRYPT-LUKS2-0123abcd-asmh"),
                                              (str(self.custody), "253:4", "CRYPT-LUKS2-4567ef01-custody")])
        self.status = functools.partial(encryption_status, **self.host)
        self.key = new_key(self.custody / "kms-custodian.key")            # synthetic: never a deployment key
        self.wrapping_key = new_key(self.custody / "kms-wrapping.key")
        self.ops = new_id("prj")
        self.doc = {"format": D.DATA_PROTECTION_FORMAT, "operations_project": self.ops,
                    "data_root": str(self.enc / "data"), "backups_root": str(self.enc / "backups"),
                    "drills_root": str(self.enc / "drills"), "evidence_root": str(self.enc / "evidence"),
                    "artifacts_root": str(self.enc / "artifacts"), "logs_dir": str(self.enc / "logs"),
                    "temp_dir": str(self.enc / "tmp"), "kms_custody_root": str(self.custody / "kms"),
                    "kms_custodian_key_file": str(self.key), "kms_master_key_file": str(self.wrapping_key)}
        self.config = self.write(self.doc)
        attest(self.config, self.doc)

    def write(self, doc, name="data-protection.json"):
        p = self.etc / name
        p.write_text(json.dumps(doc))
        return p

    def plane(self):
        return ControlPlane(SqliteStateStore(self.enc / "state" / "state.db"), DIRECTORY, Clock())


def compose(cp, config, **kw):
    """The production root with the owner's (test) signer register, as a deployment passes it (SEC-04)."""
    from tests.dev.test_approvals import owner_trust
    if "keys" not in kw and D.data_protection_config_problems(config, checkout=kw.get("checkout"))[1] == []:
        doc = json.loads(Path(config).read_text())
        try:
            kw["keys"] = key_service(doc, kw.get("encryption_status"))        # the keys lie with their service, as on a protected host
        except PolicyDenied:                                                  # one key twice: the root's own words count
            pass
    return D.compose_data_protection(cp, config, **{"owner_trust_of": owner_trust, "recovery_checks": NOT_HERE, **kw})


# this process is root and its clock is any: it "cannot read" the key files, and the synthetic backup is never too old
NOT_HERE = {"key_readable": lambda _path: False, "max_age_s": 1e12}


@pytest.fixture
def lifecycle_signer(identity_keys):
    from asmh.security.api import SigningService
    from tests.dev.test_evidence import TRUST
    return SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)


def _project(cp, pid):
    cp.engine.create("project", pid, project_id=pid, actor=SVC, idempotency_key=f"c-{pid}",
                     data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia",
                                        "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                        "wall_seconds": 3600}}))


def _records(cp, kind):
    with cp.store.read() as u:
        return [thaw(x.data) for x in u.projections.list(f"record:{kind}")]


# ------------------------------------------------------------------------------------------------ data protection
def test_at_nfr_pr_01_07_the_production_root_composes_data_protection_and_runs_backup_and_drill(tmp_path, lifecycle_signer):
    """Proves AT-NFR-PR-07 (the automated monthly restore test restores state, event log and evidence into a clean
    environment and reports measured RPO and RTO against targets) and AT-NFR-PR-01 (writes without a valid tag are
    rejected) on a plane composed by the PRODUCTION root from the owner's data-protection file, not by a test: every
    boundary path verified encrypted by the mount-table check, and the operations project's backup, restore drill,
    lifecycle and KMS backup run through the trial maintenance the production runner gives its conductor.

    Failing before (checkpoint 24 round 3, fd58a89): ImportError: cannot import name 'deployment' from 'asmh.evals'
    (no production root called ControlPlane.compose_data_protection or registered the backup job and drill)."""
    composes_backs_up_and_restores(Deployment(tmp_path), lifecycle_signer)


def composes_backs_up_and_restores(dep, lifecycle_signer):
    """The test above on ``dep`` (config, operations project, encryption check, plane). Returns the backup and drill records, which the
    protected host's drill (tests/dev/data_protection_drill.py) reports for the owner's own volumes."""
    from asmh.core.api import ValidationError
    cp = dep.plane()
    st = compose(cp, dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT,
                                   encryption_status=dep.status)
    assert st.composed and st.problems == [] and st.operations_project == dep.ops, st.as_report()
    assert cp.data_protection.custody is not None and cp.data_protection.backups is not None
    assert set(cp.data_protection.boundary) >= {"state store", "data root (KMS, protected store)", "evidence",
                                                "artifacts", "temporary files", "logs", "backups", "restore drills",
                                                "KMS custody"}
    _project(cp, dep.ops)
    trial = new_id("prj")
    _project(cp, trial)
    assert cp.data_protection_problems() == []                    # the composed (mount-table) check, sealed content
    with pytest.raises(ValidationError):                          # NFR-PR-01: an unclassified write is refused
        cp.engine.put_record("no_such_record_type", new_id("art"), {"x": 1}, project_id=trial, actor=SVC,
                             idempotency_key="untagged")
    jobs = D.trial_maintenance(cp, trial)
    assert isinstance(jobs, D.OperationsJobs)
    assert {f"operations.{j}" for j in D.DATA_PROTECTION_JOBS} <= set(jobs.jobs) and "lease_reap" in jobs.jobs
    ran = jobs.run_due()
    for j in D.DATA_PROTECTION_JOBS:
        assert ran[f"operations.{j}"] == "RAN", ran
    (backup,) = _records(cp, "backup")
    assert backup["project_id"] == dep.ops and "data" in backup["stores"] and "state" in backup["stores"]
    assert backup.get("kms_custody")                              # the KMS key backup at the separate custodian
    (drill,) = _records(cp, "restore_drill")
    assert drill["verdict"] == "PASS" and drill["problems"] == [] and drill["backup"] == backup["dir"]
    assert drill["events_restored"] == backup["events"] > 0
    assert drill["rto_s"] <= drill["rto_target_s"] and drill["rpo_s"] <= drill["rpo_target_s"]
    assert not any(Path(dep.doc["drills_root"]).iterdir())        # restored into a clean directory, then discarded
    assert list(Path(dep.doc["kms_custody_root"]).iterdir())      # the custodian copy is outside the data volume
    return backup, drill


def test_at_nfr_pr_07_the_production_runner_hands_its_conductor_the_backup_and_drill_jobs(p, conducted, monkeypatch,  # noqa: F811
                                                                                       tmp_path, lifecycle_signer):
    """Proves AT-NFR-PR-07 on the production runner's own path: QualifiedTrialRunner.run gives the trial's conductor
    the production root's maintenance (trial_maintenance: the operations project's backup and restore drill), and the
    conductor's round runs them (the round's jobs.run_due, asmh/evals/conductor.py): the plane's backup and PASS drill
    records exist after the trial. A caller-supplied `jobs` never replaces them.

    Failing before: Conductor got jobs=None on the runner path (cp.maintenance(trial project) only), so no backup or
    drill ran during a qualified trial."""
    from asmh.evals.conductor import Conductor
    from tests.dev.test_production_runner import World, _f
    dep = Deployment(tmp_path)
    real = dep.plane()
    compose(real, dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT,
                              encryption_status=dep.status)
    _project(real, dep.ops)
    w = World(p)
    # the runner's plane: maintenance, data protection and its check are the real plane's (the stand-in's engine
    # holds the trial project; the operations project and the jobs' records live in the real plane's store)
    w.cp.maintenance, w.cp.data_protection = real.maintenance, real.data_protection
    w.cp.data_protection_problems = real.data_protection_problems
    w.runner = w._runner()
    w.runner.conductor_kw["jobs"] = "a caller's jobs"            # never used: the runner pops it
    seen = []
    orig_round = Conductor.round

    def round_(self, rec):                                         # the conducted stand-in round + the real job turn
        seen.append(self.jobs)
        self.jobs.run_due()
        return orig_round(self, rec)
    monkeypatch.setattr(Conductor, "round", round_)
    w.runner.run(_f(w)["trial_id"])
    (jobs,) = {id(j): j for j in seen}.values()
    assert isinstance(jobs, D.OperationsJobs) and jobs.operations.project_id == dep.ops
    (drill,) = _records(real, "restore_drill")
    assert drill["verdict"] == "PASS" and len(_records(real, "backup")) == 1


def test_a_qualified_entry_refuses_and_a_development_run_records_every_missing_owner_piece(tmp_path, lifecycle_signer, caplog):
    """Fail closed: each owner piece absent or wrong refuses the QUALIFIED composition naming the exact configuration;
    the DEVELOPMENT composition returns (and logs) the same problems, never silently."""
    dep = Deployment(tmp_path)
    cases = {
        "absent file": (None, "no data-protection deployment file"),
        "missing file": (dep.etc / "nope.json", "does not exist"),
        "inside checkout": (ROOT / "governance" / "reviewers" / "register.json", "inside the dispatched checkout"),
        "no custodian key": (dep.write({k: v for k, v in dep.doc.items() if k != D.KEY_FILE}, "a.json"),
                             "OWNER: kms_custodian_key_file"),
        "no operations project": (dep.write({**dep.doc, "operations_project": ""}, "b.json"),
                                  "OWNER: operations_project"),
        "relative data root": (dep.write({**dep.doc, "data_root": "data"}, "c.json"), "OWNER: data_root"),
    }
    for name, (cfg, why) in cases.items():
        with pytest.raises(PolicyDenied, match=why):
            compose(dep.plane(), cfg, signer=lifecycle_signer, qualified=True, checkout=ROOT,
                                      encryption_status=dep.status)
        cp = dep.plane()
        st = compose(cp, cfg, signer=lifecycle_signer, qualified=False, checkout=ROOT,
                                       encryption_status=dep.status)
        assert not st.composed and any(why in x for x in st.problems), (name, st.problems)
        assert st.as_report()["holds"] is False and cp.data_protection is None
        assert why in caplog.text
    # ALTERED key file: empty, readable by others, inside the checkout
    for content, mode, why in ((b"", 0o600, "holds 0 bytes"), (os.urandom(32), 0o644, "readable or writable by "
                                                                                      "others")):
        dep.key.write_bytes(content)
        os.chmod(dep.key, mode)
        with pytest.raises(PolicyDenied, match=why):
            compose(dep.plane(), dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT,
                                      encryption_status=dep.status)
    dep.key.write_bytes(os.urandom(32))
    os.chmod(dep.key, 0o600)
    inside = dep.write({**dep.doc, D.KEY_FILE: str(ROOT / "pyproject.toml")}, "d.json")
    with pytest.raises(PolicyDenied, match="inside the dispatched checkout"):
        compose(dep.plane(), inside, signer=lifecycle_signer, qualified=True, checkout=ROOT,
                                  encryption_status=dep.status)
    # the owner's volume is not encrypted (the real mount table of this container): composed, but refused qualified
    with pytest.raises(PolicyDenied, match="storage encryption not verified"):
        compose(dep.plane(), dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT)
    st = compose(dep.plane(), dep.config, signer=lifecycle_signer, qualified=False, checkout=ROOT)
    assert st.composed and any("storage encryption not verified" in x for x in st.problems)


def test_the_trial_maintenance_refuses_a_plane_without_data_protection(tmp_path):
    cp = ControlPlane(SqliteStateStore(tmp_path / "s.db"), DIRECTORY, Clock())
    with pytest.raises(PolicyDenied, match="composes no data protection"):
        D.trial_maintenance(cp, new_id("prj"))


# ----------------------------------------------------------------------------------------- QA signer register
def _qa_key(tmp: Path):
    """A synthetic OpenSSH Ed25519 QA key (temp dir; never a real QA key)."""
    d = tmp / "qa-key"
    d.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "qa", "-f", str(d / "qa")], check=True)
    return d / "qa", (d / "qa.pub").read_text()


def _register(path: Path, entries):
    path.write_text(json.dumps({"format": "asmh-qa-signer-register/1", "entries": entries}))
    return path


def test_at_fr_vr_36_the_production_plane_verifies_qa_attestations_against_the_protected_register(
        tmp_path, store, evidence):  # noqa: F811
    """Proves the S1.18.1 production wiring of K07 (FR-VR-32/36 pre-attestation): the production root composes D's
    verification plane (production_verification_plane_of) whose ProductValidation reads the protected QA signer
    register file, re-read at every use: an attestation signed by the registered (synthetic) QUALIFIED QA key verifies;
    with the register emptied, revoked or replaced by a DEVELOPMENT entry, nothing verifies and the root refuses to
    compose a trial project's plane. The owner's key ceremony (the real entry) stays OWNER.

    Failing before: no production root passed qa_signers (only test harnesses composed qa_signers=lambda: None or a
    test register); ImportError: cannot import name 'deployment' from 'asmh.evals'."""
    from asmh.verify.api import QaSignerRegister, attestation_body, register_entry, sign_attestation
    from asmh.verify.qa_signers import verify_attestation
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verification_plane import _ports
    priv, pub = _qa_key(tmp_path)
    entry = register_entry(pub, "qa-person", use="QUALIFIED", registered_by="olivia", now="2026-12-19T00:00:00Z")
    reg = _register(tmp_path / "qa-signers.json", [entry])
    port = D.ProtectedQaSigners(reg, checkout=ROOT)
    assert port.problems() == [] and isinstance(port(), QaSignerRegister)
    p = IF.Platform(store, evidence=evidence)
    IF.to_implementation(p)
    ports = _ports(p, evidence, tmp_path)
    ports.pop("qa_signers")
    plane = D.production_verification_plane_of(p.cp, qa_signers=port, **ports)(p.prj)
    assert plane.product.qa_signers is port and plane.composed["merges"] is True
    template, _ = IF.slice_preattestation()
    body = attestation_body(template, qa_identity="qa-person", key_id=entry["key_id"],
                            criteria={IF.SLICE_REF: IF.crit()}, protocol_digest="sha256:" + "1" * 64,
                            scope="SLICE-1", attested_at="2026-12-19T01:00:00Z", use="QUALIFIED")
    att = sign_attestation(body, priv)
    assert verify_attestation(att, plane.product.qa_signers(), require_use="QUALIFIED") == []
    # EMPTY: the register file emptied (re-read at use): nothing verifies, the root refuses a new plane
    _register(reg, [])
    assert plane.product.qa_signers() is None
    assert verify_attestation(att, plane.product.qa_signers(), require_use="QUALIFIED")
    with pytest.raises(PolicyDenied, match="no ACTIVE QUALIFIED QA entry"):
        D.production_verification_plane_of(p.cp, qa_signers=port, **ports)(new_id("prj"))
    # ALTERED: revoked, DEVELOPMENT only, a key id that is not the key's fingerprint
    for bad, why in (([{**entry, "status": "REVOKED"}], "no ACTIVE QUALIFIED"),
                     ([{**entry, "use": "DEVELOPMENT"}], "no ACTIVE QUALIFIED"),
                     ([{**entry, "key_id": "ssh-ed25519:SHA256:" + "A" * 43}], "not valid")):
        _register(reg, bad)
        assert any(why in x for x in port.problems()) and port() is None, (bad, port.problems())
    # ABSENT / ALTERNATE PATH (the dispatched checkout's own register, empty there) / not a file
    for path, why in ((None, "no QA signer register"),
                      (ROOT / "governance" / "reviewers" / "qa-signers.json", "inside the dispatched checkout"),
                      (tmp_path / "missing.json", "not a file")):
        q = D.ProtectedQaSigners(path, checkout=ROOT)
        assert any(why in x for x in q.problems()) and q() is None
    with pytest.raises(PolicyDenied, match="ProtectedQaSigners"):
        D.production_verification_plane_of(p.cp, qa_signers=lambda: QaSignerRegister([entry]), **ports)


def test_the_qualified_runner_refuses_before_its_start_line_while_the_qa_register_has_no_entry(p, conducted):  # noqa: F811
    """S1.18.1 fail closed on the production runner: an empty (or DEVELOPMENT-only) protected register, or no
    protected register port at all, refuses the trial before its start line: nothing launches, nothing starts."""
    from tests.dev.test_production_runner import World, _f, _kw, synthetic_qa_register
    w = World(p)
    with pytest.raises(PolicyDenied, match="protected QA signer register composed"):
        P.QualifiedTrialRunner(**{**_kw(w), "qa_signers": lambda: None})
    for reg in (synthetic_qa_register(entries=0), synthetic_qa_register(use="DEVELOPMENT")):
        w = World(p)
        w.qa_signers = D.ProtectedQaSigners(reg, checkout=ROOT)
        w.runner = w._runner()
        trial = _f(w)["trial_id"]
        with pytest.raises(PolicyDenied, match="QA signer register: OWNER"):
            w.runner.run(trial)
        assert w.runtime.launches == 0 and trial not in w.reg.entries and w.created == []


def test_a_deployment_without_the_owners_signer_register_is_refused(tmp_path, lifecycle_signer):
    """SEC-04: no production caller composed the verifier, so a legal hold or key revocation could never be ordered."""
    dep = Deployment(tmp_path)
    kw = {"signer": lifecycle_signer, "checkout": ROOT, "encryption_status": dep.status, "owner_trust_of": None}
    with pytest.raises(PolicyDenied, match="no register of the owner's keys"):
        compose(dep.plane(), dep.config, qualified=True, **kw)
    st = compose(dep.plane(), dep.config, qualified=False, **kw)
    assert not st.composed and any("no register of the owner's keys" in x for x in st.problems)


# ------------------------------------------------------------------------------------------------ SEC-02
@pytest.fixture
def lived_in(tmp_path, lifecycle_signer, producer, verifier):  # noqa: F811
    """A protected plane whose trial project has evidence that its state names, and an artifact."""
    from types import SimpleNamespace
    from tests.dev.test_gates_composed import gate_evidence
    dep = Deployment(tmp_path)
    cp = dep.plane()
    compose(cp, dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT, encryption_status=dep.status)
    trial = new_id("prj")
    _project(cp, dep.ops)
    _project(cp, trial)
    dp = cp.data_protection
    artifact = dp.artifact_store(trial).put(b"artifact body", data_class="SPEC")
    store = dp.evidence_store(trial, verifier)
    eid = store.append_evidence(producer.produce(gate_evidence(trial, "SEC-1", "PASS")))
    cp.engine.put_record("verification_attempt", new_id("art"), {"project_id": trial, "evidence_ids": [eid]}, project_id=trial,
                         actor=SVC, idempotency_key="names-it")
    yield SimpleNamespace(dep=dep, cp=cp, dp=dp, trial=trial, eid=eid, store=store, artifact=artifact, b=dp.backups,
                          root=lambda k: Path(dep.doc[k]), backup=lambda b: Path(dep.doc["backups_root"]) / b["dir"])
    store.close()


def test_a_backup_holds_evidence_and_artifacts_and_the_drill_opens_them(lived_in):
    w = lived_in
    b = w.b.backup()
    assert b["files"] == {"artifacts": 2, "evidence": 1} and "lost" not in b                # the object and its class tag
    kept = w.backup(b) / "trees"
    assert (kept / "evidence" / f"{w.trial}.sqlite").is_file()
    assert b"artifact body" not in b"".join(f.read_bytes() for f in kept.rglob("*") if f.is_file())      # sealed there too
    assert w.b.drill()["verdict"] == "PASS"
    (kept / "evidence" / f"{w.trial}.sqlite").unlink()                                        # the backup itself damaged
    with pytest.raises(Exception, match="missing from the backup"):
        w.b.drill()


def test_the_drill_fails_when_the_evidence_was_lost_before_the_backup(lived_in):
    import shutil
    w = lived_in
    w.store.close()
    shutil.rmtree(w.root("evidence_root"))
    shutil.rmtree(w.root("artifacts_root"))
    b = w.b.backup()
    assert b["files"] == {"artifacts": 0, "evidence": 0}
    with pytest.raises(Exception, match="names 1 evidence records that the backup does not hold"):
        w.b.drill()


def test_a_store_file_or_row_lost_since_the_last_backup_is_recorded_and_fails_the_drill(lived_in):
    import sqlite3
    w = lived_in
    w.b.backup()
    obj = next(f for f in w.root("artifacts_root").rglob("*") if f.is_file() and not f.name.endswith(".class"))
    kept = obj.read_bytes()
    obj.unlink()
    lost = w.b.backup()
    assert lost["lost_count"] == 1 and obj.name in lost["lost"][0]["file"]
    w.b.backup()                                                                              # still said by a later one
    with pytest.raises(Exception, match="an earlier backup held are gone"):
        w.b.drill()
    obj.write_bytes(kept)                                                                     # put back from the backup
    assert "lost" not in w.b.backup() and w.b.drill()["verdict"] == "PASS"
    c = sqlite3.connect(w.root("evidence_root") / f"{w.trial}.sqlite", isolation_level=None)
    for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
        c.execute(f"DROP TRIGGER {name}")
    c.execute("DELETE FROM evidence")
    c.close()
    assert w.b.backup()["lost"] == [{"file": f"evidence/{w.trial}.sqlite", "rows": 1}]


def test_a_swapped_artifact_or_another_projects_evidence_fails_the_drill(lived_in):
    w = lived_in
    f = w.root("evidence_root") / f"{w.trial}.sqlite"
    w.store.close()
    f.rename(f.with_name(f"{w.dep.ops}.sqlite"))                                              # presented as another project's
    w.b.backup()
    with pytest.raises(Exception, match="does not open"):
        w.b.drill()
