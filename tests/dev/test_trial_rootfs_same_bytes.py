"""A real-model trial resumes only on the rootfs digest it began with, and every dispatch builds the rootfs again
(.github/workflows/real-model-trial.yml): two builds of the same content must give the same bytes (tools/rootfs_times.sh, the last
step of tools/build_trial_rootfs.sh). The tree's own times differ here as two `docker export`s of one image do."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FAKE = {**os.environ, "E2FSPROGS_FAKE_TIME": "1765411200", "PATH": os.environ["PATH"] + ":/usr/sbin:/sbin"}


@pytest.mark.skipif(not (shutil.which("mkfs.ext4", path=FAKE["PATH"]) and shutil.which("debugfs", path=FAKE["PATH"])),
                    reason="needs e2fsprogs")
def test_two_builds_of_one_tree_give_the_same_image(tmp_path):
    def build(n: int, times: bool, content: str = "x") -> str:
        tree, img = tmp_path / f"t{n}", tmp_path / f"{n}.ext4"
        for i in range(40):
            (tree / f"d{i}" / "e").mkdir(parents=True)
            (tree / f"d{i}" / "e" / "f").write_text(content * i)
            os.utime(tree / f"d{i}", (1.7e9 + n, 1.7e9 + n))
        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", "6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e01", "-E",
                        "hash_seed=6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e02", "-d", str(tree), str(img), "300M"], env=FAKE, check=True)
        if times:
            subprocess.run(["sh", str(ROOT / "tools/rootfs_times.sh"), str(img)], env=FAKE, check=True)
            fsck = subprocess.run(["e2fsck", "-fn", str(img)], env=FAKE, capture_output=True, text=True)
            assert fsck.returncode == 0, fsck.stdout
            assert {p.name for p in tmp_path.glob(f"{n}.ext4*")} == {f"{n}.ext4"}
        return hashlib.sha256(img.read_bytes()).hexdigest()
    assert build(1, False) != build(2, False)                          # why the step exists
    assert build(3, True) == build(4, True) != build(5, True, "y")     # and it hides no change of content
    assert "rootfs_times.sh /out/rootfs.ext4" in (ROOT / "tools/build_trial_rootfs.sh").read_text()
