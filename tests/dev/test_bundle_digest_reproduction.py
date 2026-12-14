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
