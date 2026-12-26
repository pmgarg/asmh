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
CANARIES = (b"prompt: approve expense 42", b"prompt under investigation", b"managers approve", b"synthetic artifact body", b"synthetic stored answer")  # what the tests store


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
        self.ops, self.status = new_id("prj"), status
        etc = folders["kms_custody_root"] / "etc"
        etc.mkdir(mode=0o700)
        key, self.config = etc / "synthetic-custodian.key", etc / "data-protection.json"
        with open(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(os.urandom(D.CUSTODIAN_KEY_BYTES))
        self.state = folders["data_root"] / "state.db"
        self.config.write_text(json.dumps({"format": D.DATA_PROTECTION_FORMAT, D.OPERATIONS_PROJECT: self.ops, D.KEY_FILE: str(key),
                                           **{k: str(v / "root") for k, v in folders.items()}}), encoding="utf-8")

    def plane(self) -> ControlPlane:
        from tests.dev.test_integration_flow import DIRECTORY, Clock
        return ControlPlane(SqliteStateStore(self.state), DIRECTORY, Clock())


def _answer_and_shred(plane: tuple) -> None:
    """SEC-03 and SEC-04 on the drill's second plane: a stored API answer of a second project is sealed in the idempotency table; a signed
    hold (synthetic owner key) stops the project's signed shred, and after its signed release the shredded project's answer opens no more."""
    from types import SimpleNamespace
    from asmh.core.api import AsmhError, PolicyDenied, thaw
    from tests.dev.test_at_production_root import _project
    from tests.dev.test_cp23_fix_data import key_authorization, place_hold, release_hold
    w, pid, answer = SimpleNamespace(p=plane[0]), new_id("prj"), {"status": 200, "body": {"text": CANARIES[-1].decode()}}
    cp, scope = w.p.cp, f"k4:/projects/{pid}/answers"
    _project(cp, pid)
    rid = cp.data_protection.store.write(pid, "SPEC", b"managers approve")
    with cp.store.transaction() as u:
        u.idempotency.put(scope, "drill", "sha256:" + "0" * 64, answer)
    with cp.store.read() as u:
        assert thaw(u.idempotency.get(scope, "drill").response) == answer and u.idempotency.unsealed_count() == 0
    place_hold(w, pid, rid)
    shred = lambda: cp.shred_project(pid, reason="drill", authorization=key_authorization(w, "shred", pid))  # noqa: E731
    try:
        shred()
        raise AssertionError("a project under a signed legal hold was shredded")
    except PolicyDenied as e:
        assert "legal hold" in str(e), e
    release_hold(w, pid, rid)
    assert shred()["status"] == "SHREDDED"
    try:
        with cp.store.read() as u:
            u.idempotency.get(scope, "drill")
        raise AssertionError("the stored answer of a shredded project still opens")
    except AsmhError:
        pass


def _plaintext_in(folders: Mapping[str, Path]) -> list[str]:
    return sorted(f"{name}/{p.relative_to(root)}" for name, root in folders.items() for p in root.rglob("*")
                  if p.is_file() and any(c in p.read_bytes() for c in CANARIES))


def run(identity_keys: Mapping, *, config: str | os.PathLike | None = None, checkout: Path | None = None, status: Any = None) -> dict:
    """The drill's record; an AssertionError or PolicyDenied when anything does not hold. ``config`` and ``status`` (the encryption
    check) exist for CI, which has no encrypted volume."""
    from asmh.core.api import PolicyDenied
    from asmh.security.api import SigningService, encryption_status, unencrypted_paths
    from tests.dev import test_at_data_protection_composed as C
    from tests.dev import test_at_production_root as R
    from tests.dev.test_evidence import TRUST
    doc, problems = D.data_protection_config_problems(config or os.environ.get(D.DATA_PROTECTION_ENV), checkout=checkout)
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
    try:
        for f in folders.values():
            f.mkdir(mode=0o700, parents=True)
        signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
        dep = _Deployment(folders, status)
        backup, restored = R.composes_backs_up_and_restores(dep, signer)
        out["AT-NFR-PR-01"] = "PASS: an unclassified write was refused; every path of the boundary is on encrypted storage"
        out["AT-NFR-PR-07"] = {"verdict": "PASS", "stores": sorted(backup["stores"]),
                               **{k: restored[k] for k in ("events_restored", "events_shipped", "events_lost", "files_restored", "files_rpo_s", "separate_volume", "rpo_s", "rpo_target_s", "rto_s", "rto_target_s")}}
        # a second plane whose retention and rotation periods the acceptance test passes on its clock
        own = {k: v / "second" for k, v in folders.items()}
        tmp = folders["temp_dir"] / "work"
        tmp.mkdir()
        (tmp / "backups").symlink_to(own["backups_root"])
        plane = C.compose_plane({**own, "encryption_status": status}, folders["data_root"] / "second.db", os.urandom(32), identity_keys, tmp)
        assert plane[0].cp.data_protection_problems() == [], plane[0].cp.data_protection_problems()
        C.test_at_nfr_pr_02_03_retention_hold_and_backups_on_the_composed_plane(plane)
        out["AT-NFR-PR-02"] = "PASS: the expired record was deleted with a signed proof and no backup or key copy restores it"
        out["AT-NFR-PR-03"] = "PASS: the held record stayed; the crypto-shredded one keeps only its digest"
        C.test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project(plane)
        _answer_and_shred(plane)
        out["signed_hold_and_shred"] = "PASS: a signed hold stopped a signed shred; after its release the project's stored answers open no more"
        found = _plaintext_in(folders)
        assert found == [], f"plaintext of a synthetic record on disk: {found}"
        out["AT-NFR-PR-04"] = "PASS: only TLS 1.3 was accepted; no synthetic record is readable in any file of the drill"
    finally:
        for f in folders.values():
            shutil.rmtree(f, ignore_errors=True)
    left = [k for k, f in folders.items() if f.exists()]
    after = _live(roots, drill)
    changed = sorted(p for p in {*before, *after} if before.get(p) != after.get(p))
    assert not left and not changed, f"left behind: {left}; live files changed during the drill: {len(changed)}"
    out["live_files_unchanged"] = len(before)
    return out


__all__ = ["CANARIES", "FORMAT", "run"]
