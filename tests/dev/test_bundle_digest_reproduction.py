"""Re-review 17 (bundle signing evidence): the canonical bundle digest is independently reproducible with
tools/bundle_digest.sh (POSIX sh and sha256sum, no ASMH code), and equals asmh.policy.bundle_digest."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from asmh.policy.api import BASE_BUNDLE, bundle_digest, read_bundle_files

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "bundle_digest.sh"


def run(bundle: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", str(SCRIPT), str(bundle)], capture_output=True, text=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin"})


def test_script_reproduces_the_base_bundle_digest():
    r = run(BASE_BUNDLE)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == bundle_digest(read_bundle_files(BASE_BUNDLE))


def test_script_tracks_any_change_and_ignores_only_the_signature(tmp_path):
    b = tmp_path / "b"
    shutil.copytree(BASE_BUNDLE, b)
    before = run(b).stdout.strip()
    (b / "signatures").mkdir(exist_ok=True)
    (b / "signatures" / "bundle.dsse.json").write_text("{}")
    assert run(b).stdout.strip() == before == bundle_digest(read_bundle_files(b))
    p = next(b.glob("policy/*.rego"))
    p.write_bytes(p.read_bytes() + b"\n")
    after = run(b).stdout.strip()
    assert after != before and after == bundle_digest(read_bundle_files(b))


def test_script_refuses_links_and_unusual_paths(tmp_path):
    b = tmp_path / "b"
    shutil.copytree(BASE_BUNDLE, b)
    os.symlink("bundle.json", b / "policy" / "link.rego")
    assert run(b).returncode != 0
    (b / "policy" / "link.rego").unlink()
    (b / "examples" / 'we"ird.json').write_text("{}")
    assert run(b).returncode != 0


def test_script_refuses_a_missing_bundle(tmp_path):
    assert run(tmp_path / "nonexistent").returncode != 0


CHECK = ROOT / "tools" / "check_bundle_digest.sh"
RECORDED = BASE_BUNDLE.parent / (BASE_BUNDLE.name + ".digest")


def check(bundle: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", str(CHECK), str(bundle)], capture_output=True, text=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin"})


def test_recorded_digest_is_what_the_tree_holds_by_both_computations():
    """CP18 section 10: the digest recorded for signing review is reproduced by the shell script (the CI step) and
    by the loader's own computation."""
    recorded = RECORDED.read_text().splitlines()[0]
    assert check(BASE_BUNDLE).returncode == 0
    assert recorded == bundle_digest(read_bundle_files(BASE_BUNDLE)) == run(BASE_BUNDLE).stdout.strip()


def test_check_fails_on_any_drift_from_the_recorded_digest(tmp_path):
    b = tmp_path / "base"
    shutil.copytree(BASE_BUNDLE, b)
    shutil.copy(RECORDED, tmp_path / "base.digest")
    assert check(b).returncode == 0
    p = next(b.glob("policy/*.rego"))
    p.write_bytes(p.read_bytes() + b"# drift\n")
    r = check(b)
    assert r.returncode == 1 and "MISMATCH" in r.stderr
    (tmp_path / "base.digest").write_text("not-a-digest\n")
    assert check(b).returncode == 2
    (tmp_path / "base.digest").unlink()
    assert check(b).returncode == 2
