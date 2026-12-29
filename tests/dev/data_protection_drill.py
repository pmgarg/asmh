"""The data-protection acceptance tests on the protected host itself (independent review of ce67b616, evidence (B): NFR-PR-01, 02, 03,
04, 07 and crypto-shredding), with synthetic records only.

:func:`run` reads WHERE the owner keeps the data (the deployment file of $ASMH_DATA_PROTECTION_CONFIG) and works in a new folder of its
own below each of those paths, so on the same encrypted volumes, checked by the kernel's own mount table. Its custodian key, project
keys, signer and records are made for the drill and deleted with it: the owner's key file is never opened, and no live file is changed
(the names, sizes and times of every live file are compared before and after). The tests are the ones CI runs on a temporary folder
(tests/dev/test_at_production_root.py, tests/dev/test_at_data_protection_composed.py); the periods pass on the drill's own clock."""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import SqliteStateStore, new_id
from asmh.evals import deployment as D
from asmh.sched.composition import ControlPlane

FORMAT = "asmh-data-protection-drill/1"
ARTIFACT, ANSWER = b"synthetic artifact body", "synthetic stored answer"
CANARIES = (b"prompt: approve expense 42", b"prompt under investigation", b"managers approve", ARTIFACT, ANSWER.encode())    # what is stored


def _live(roots: Mapping[str, Path], drill: str) -> dict[str, tuple]:
    """Every live file below the owner's paths (never opened): its size and times. The drill's own folders are not live files, and the
    temporary root belongs to whatever runs now."""
    out = {}
    for name, root in roots.items():
        if name == "temp_dir":
            continue
        for d, subs, files in os.walk(root):
            subs[:] = [s for s in subs if s != drill]
            for f in files:
                st = os.lstat(os.path.join(d, f))
                out[os.path.join(d, f)] = (st.st_size, st.st_mtime_ns, st.st_ino)
    return out


class _Deployment:
    """What tests/dev/test_at_production_root.py composes from: the drill's own deployment file on the owner's volumes."""

    def __init__(self, folders: Mapping[str, Path], status: Any):
        from tests.dev.key_recovery_fixture import attest, new_key
        self.ops, self.status, self.planes = new_id("prj"), status, []
        etc = folders["kms_custody_root"] / "etc"
        etc.mkdir(mode=0o700)
        self.config = etc / "data-protection.json"
        key, wrapping = new_key(etc / "synthetic-custodian.key"), new_key(etc / "synthetic-wrapping.key")
        self.state = folders["data_root"] / "state.db"
        self.doc = {"format": D.DATA_PROTECTION_FORMAT, D.OPERATIONS_PROJECT: self.ops, D.KEY_FILE: str(key),
                    D.MASTER_KEY_FILE: str(wrapping),
                    **{k: str(v / "root") for k, v in folders.items()}}
        self.config.write_text(json.dumps(self.doc), encoding="utf-8")
        attest(self.config, self.doc)

    def plane(self) -> ControlPlane:
        from tests.dev.test_integration_flow import DIRECTORY, Clock
        self.planes.append(ControlPlane(SqliteStateStore(self.state), DIRECTORY, Clock()))
        return self.planes[-1]


def _plaintext_in(folders: Mapping[str, Path]) -> list[str]:
    return sorted(f"{name}/{p.relative_to(root)}" for name, root in folders.items() for p in root.rglob("*")
                  if p.is_file() and any(c in p.read_bytes() for c in CANARIES))


def real_content(plane: tuple, work: Path) -> dict[str, int]:
    """What a trial leaves behind is protected as the records of the protected store are (SEC-02, SEC-03, SEC-04): a project's evidence
    file, artifact and stored answer are sealed, held by the backup and opened by the restore drill; the owner's hold, ordered with one
    signed file, keeps them; without it the owner's shred ends all three. Returns the numbers of files the backup held."""
    from asmh.core.api import PolicyDenied
    from asmh.evals.requirement_review import register_owners
    from asmh.policy.api import Directory, data_protection_authorizer
    from asmh.security.api import SignerKeyRegister
    from asmh.sched.api import OwnerOperations
    from asmh.thread.api import EvidenceProducer, EvidenceVerifier
    from tests.dev.k5_fixtures import SIGNING_OWNER
    from tests.dev.owner_signing import new_credential, owner_register
    from tests.dev.test_at_production_root import SVC, _project
    from tests.dev.test_evidence import TRUST
    from tests.dev.test_gates_composed import gate_evidence
    from tools import reviewer_cli
    p, ops, dp, signer, _tmp = plane
    cp, trial = p.cp, new_id("prj")
    _project(cp, trial)
    artifacts = dp.artifact_store(trial)
    artifact = artifacts.put(ARTIFACT, data_class="SPEC")
    evidence = dp.evidence_store(trial, EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys())))
    try:
        eid = evidence.append_evidence(EvidenceProducer(signer).produce(gate_evidence(trial, "SEC-1")))
        cp.engine.put_record("verification_attempt", new_id("art"), {"project_id": trial, "evidence_ids": [eid]}, project_id=trial,
                             actor=SVC, idempotency_key="names-it")
        with p.store.transaction() as u:
            u.idempotency.put("b2:run_1:permission", "k", "d", {"status": 200, "body": {"text": ANSWER}}, project_id=trial)
        assert cp.data_protection_problems() == [], cp.data_protection_problems()
        backup = dp.backups.backup()
        assert backup["files"]["evidence"] == 1 and backup["files"]["artifacts"] >= 1 and "lost" not in backup, backup
        assert dp.backups.drill()["verdict"] == "PASS"
        # the owner's own route: the plane's status file, one operation file signed with the owner's key
        owner = new_credential(work / "credential", SIGNING_OWNER["id"])      # an owner of the drill's project; deleted with the drill

        def trust() -> Any:
            return owner_register(owner)
        cp.directory = Directory({**cp.directory.principals, **register_owners(trust())})
        dp.owner_authorizer = data_protection_authorizer(trust)
        cp.owner_operations = OwnerOperations(cp, work / "owner", trust_of=trust)
        inbox = work / "owner" / ops

        def order(capability: str, operation: str, *target: str) -> str:
            cp.owner_operations.step(ops)
            args = ["owner-operation", "--project", trial, "--capability", capability, "--operation", operation, "--ref", "drill",
                    "--status", str(inbox / "status.txt"), "--credential-file", str(work / "credential"), "--hours", "1",
                    "--out", str(inbox / "op.json")]
            signed = reviewer_cli.main(args + [x for t in target for x in ("--target", t)], confirm=lambda s: s.split("Type exactly: ")[1])
            assert signed == 0, f"the owner's {operation} was not signed"
            return " ".join(cp.owner_operations.step(ops))
        assert "applied" in order("LEGAL_HOLD", "place", "scope=project", "reason=drill")
        assert "legal hold" in order("PROJECT_KEY_CONTROL", "shred", "reason=erasure")
        assert artifacts.get(artifact) == ARTIFACT and evidence.get(eid) is not None
        assert "applied" in order("LEGAL_HOLD", "release", "scope=project", "reason=drill over")
        assert "applied" in order("PROJECT_KEY_CONTROL", "shred", "reason=erasure")
        for read in (lambda: artifacts.get(artifact), lambda: evidence.get(eid)):
            try:
                read()
            except PolicyDenied:
                continue
            raise AssertionError("content of a shredded project was read")
        with p.store.read() as u:
            assert u.idempotency.get("b2:run_1:permission", "k") is None, "a shredded project's stored answer is still there"
    finally:
        evidence.close()
    return dict(backup["files"])


def run(identity_keys: Mapping, *, config: str | os.PathLike | None = None, checkout: Path | None = None, status: Any = None) -> dict:
    """The drill's record; an AssertionError or PolicyDenied when anything does not hold. ``config`` and ``status`` (the encryption
    check) exist for CI, which has no encrypted volume."""
    from asmh.core.api import PolicyDenied
    from asmh.security.api import SigningService, encryption_status, unencrypted_paths
    from tests.dev import test_at_data_protection_composed as C
    from tests.dev import test_at_production_root as R
    from tests.dev.test_evidence import TRUST
    # "away": the drill has keys of its own, and the owner's belong to the signer's user, which this process is not (run 52465542949)
    doc, problems = D.data_protection_config_problems(config or os.environ.get(D.DATA_PROTECTION_ENV), checkout=checkout, key_files="away")
    check = status or encryption_status
    if not problems:
        problems = unencrypted_paths({k: doc[k] for k in D.PATH_KEYS}, status=check)
    if problems:
        raise PolicyDenied("the drill needs the owner's data protection; nothing was written: " + "; ".join(problems))
    drill = f"asmh-drill-{new_id('art').split('_', 1)[1].lower()}"
    roots = {k: Path(doc[k]) for k in D.PATH_KEYS}
    before, folders = _live(roots, drill), {k: r / drill for k, r in roots.items()}
    out: dict[str, Any] = {"format": FORMAT, "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "records": "synthetic", "clock": "the drill's own (the retention and rotation periods do not pass in real time)",
                           "volumes": {k: {x: check(r)[x] for x in ("mount", "encrypted", "mechanism")} for k, r in roots.items()}}
    planes: list = []
    try:
        for f in folders.values():
            f.mkdir(mode=0o700, parents=True)
        signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
        dep = _Deployment(folders, status)
        planes = dep.planes
        backup, restored = R.composes_backs_up_and_restores(dep, signer)
        out["AT-NFR-PR-01"] = "PASS: an unclassified write was refused; every path of the boundary is on encrypted storage"
        out["AT-NFR-PR-07"] = {"verdict": "PASS", "stores": sorted(backup["stores"]),
                               **{k: restored[k] for k in ("events_restored", "rpo_s", "rpo_target_s", "rto_s", "rto_target_s")}}
        # a second plane whose retention and rotation periods the acceptance test passes on its clock
        own = {k: v / "second" for k, v in folders.items()}
        tmp = folders["temp_dir"] / "work"
        tmp.mkdir()
        (tmp / "backups").symlink_to(own["backups_root"])
        plane = C.compose_plane({**own, "encryption_status": status}, folders["data_root"] / "second.db", os.urandom(32), identity_keys, tmp)
        planes.append(plane[0].cp)
        assert plane[0].cp.data_protection_problems() == [], plane[0].cp.data_protection_problems()
        C.test_at_nfr_pr_02_03_retention_hold_and_backups_on_the_composed_plane(plane)
        out["AT-NFR-PR-02"] = "PASS: the expired record was deleted with a signed proof and no backup or key copy restores it"
        out["AT-NFR-PR-03"] = "PASS: the held record stayed; the crypto-shredded one keeps only its digest"
        C.test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project(plane)
        third = {k: v / "third" for k, v in folders.items()}
        work = folders["temp_dir"] / "content"
        work.mkdir()
        content = C.compose_plane({**third, "encryption_status": status}, folders["data_root"] / "third.db", os.urandom(32), identity_keys, work)
        planes.append(content[0].cp)
        out["evidence, artifacts and stored answers"] = {"verdict": "PASS", "files_in_backup": real_content(content, work)}
        found = _plaintext_in(folders)
        assert found == [], f"plaintext of a synthetic record on disk: {found}"
        out["AT-NFR-PR-04"] = "PASS: only TLS 1.3 was accepted; no synthetic record is readable in any file of the drill"
    finally:
        for cp in planes:                                  # their event-log shipping ends before its folders do
            if cp.data_protection is not None and cp.data_protection.backups is not None:
                cp.data_protection.backups.shipper.close()
            cp.store.close()
        for f in folders.values():
            shutil.rmtree(f, ignore_errors=True)
    left = [k for k, f in folders.items() if f.exists()]
    after = _live(roots, drill)
    changed = sorted(p for p in {*before, *after} if before.get(p) != after.get(p))
    assert not left and not changed, f"left behind: {left}; live files changed during the drill: {len(changed)}"
    out["live_files_unchanged"] = len(before)
    return out


__all__ = ["CANARIES", "FORMAT", "run"]
