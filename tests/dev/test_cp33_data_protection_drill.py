"""The protected host's data-protection drill (tests/dev/data_protection_drill.py) on a synthetic deployment: it proves the acceptance
tests on the owner's paths, touches no live file, leaves nothing behind, and writes nothing where a volume is not encrypted."""
from __future__ import annotations

import json
import os
import stat

import pytest

from asmh.core.api import PolicyDenied
from tests.dev import data_protection_drill as X
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_at_production_root import ROOT, Deployment


def _files(dep):
    return {str(p): (p.stat().st_mtime_ns, p.read_bytes()) for r in (dep.enc, dep.custody, dep.etc) for p in r.rglob("*") if p.is_file()}


@pytest.fixture
def dep(tmp_path):
    d = Deployment(tmp_path)
    for k in ("data_root", "backups_root", "kms_custody_root"):              # live data the drill must not touch
        (d.enc if k != "kms_custody_root" else d.custody).joinpath(d.doc[k].rsplit("/", 1)[1]).mkdir()
        with open(f"{d.doc[k]}/live.db", "wb") as f:
            f.write(b"live")
    return d


def test_the_drill_proves_the_acceptance_tests_on_the_owners_paths_and_leaves_no_trace(dep, identity_keys, monkeypatch):
    opened, real = [], X.Path.read_bytes
    monkeypatch.setattr(X.Path, "read_bytes", lambda p: (opened.append(str(p)), real(p))[1])
    before = _files(dep)
    opened.clear()
    out = X.run(identity_keys, config=dep.config, checkout=ROOT, status=dep.status)
    assert all(str(out[f"AT-NFR-PR-0{n}"]).startswith("PASS") for n in (1, 2, 3, 4)) and out["AT-NFR-PR-07"]["verdict"] == "PASS", out
    assert out["evidence, artifacts and stored answers"] == {"verdict": "PASS", "files_in_backup": {"artifacts": 2, "evidence": 1}}
    assert out["live_files_unchanged"] == 3 and all(v["encrypted"] for v in out["volumes"].values())
    assert str(dep.key) not in opened                                        # the owner's custodian key is never read
    assert _files(dep) == before
    assert not [p for r in (dep.enc, dep.custody) for p in r.rglob("asmh-drill-*")]
    assert not any(c.decode() in json.dumps(out) for c in X.CANARIES)


def test_the_owners_keys_may_belong_to_another_user_and_are_not_looked_at(dep, identity_keys):
    """The two keys are the signer's (owner choice A), so on the paid computer the drill refused itself (run 52465542949)."""
    from asmh.evals import deployment as D
    for k in (D.KEY_FILE, D.MASTER_KEY_FILE):
        X.Path(dep.doc[k]).unlink()
    assert X.run(identity_keys, config=dep.config, checkout=ROOT, status=dep.status)["AT-NFR-PR-07"]["verdict"] == "PASS"


def test_nothing_is_written_where_a_volume_is_not_encrypted_or_no_deployment_exists(dep, identity_keys, tmp_path):
    before = _files(dep)
    with pytest.raises(PolicyDenied, match="nothing was written.*storage encryption not verified"):
        X.run(identity_keys, config=dep.config, checkout=ROOT)                # this machine's real mount table
    with pytest.raises(PolicyDenied, match="nothing was written.*does not exist"):
        X.run(identity_keys, config=tmp_path / "none.json", checkout=ROOT, status=dep.status)
    assert _files(dep) == before


def test_a_live_file_that_changes_during_the_drill_fails_it(dep, identity_keys, monkeypatch):
    real = X._plaintext_in
    monkeypatch.setattr(X, "_plaintext_in", lambda f: (os.chmod(dep.key, stat.S_IRUSR | stat.S_IWUSR),
                                                       open(f"{dep.doc['data_root']}/live.db", "ab").write(b"x"), real(f))[2])
    with pytest.raises(AssertionError, match="live files changed during the drill: 1"):
        X.run(identity_keys, config=dep.config, checkout=ROOT, status=dep.status)


def test_plaintext_on_disk_fails_the_drill(dep, identity_keys, monkeypatch):
    from tests.dev import test_at_data_protection_composed as C
    real = C.test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project
    monkeypatch.setattr(C, real.__name__, lambda plane: ((plane[4] / "leak.txt").write_bytes(b"x" + X.CANARIES[0]), real(plane)))
    with pytest.raises(AssertionError, match="plaintext of a synthetic record on disk"):
        X.run(identity_keys, config=dep.config, checkout=ROOT, status=dep.status)
    assert not [p for r in (dep.enc, dep.custody) for p in r.rglob("asmh-drill-*")]
