"""P0C-05: the baseline check compares with approved constants, not only with the manifest and lock beside the files. Runs the real
tool on a copy of the baseline in a scratch repository."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
B = "design/baseline"


@pytest.fixture(scope="module")
def pristine(tmp_path_factory):
    d = tmp_path_factory.mktemp("vb") / "r"
    for p in (B, "design/baseline.lock.json", "implementation/baseline-inventory.json", "tools/verify_baseline.py"):
        (d / p).parent.mkdir(parents=True, exist_ok=True)
        names = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", p], capture_output=True, check=True).stdout.decode()
        for n in filter(None, names.split("\0")):
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / n, d / n)
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    subprocess.run(["git", "add", "-Af", "."], cwd=d, check=True)
    return d


@pytest.fixture
def copy(pristine, tmp_path):
    shutil.copytree(pristine, tmp_path / "r")
    return tmp_path / "r"


def run(d, **env):
    r = subprocess.run([sys.executable, "-I", "-B", "tools/verify_baseline.py"], cwd=d, capture_output=True, text=True,
                       env={**os.environ, **env})
    return r.returncode, r.stdout + r.stderr


def edit(d, name, old, new):
    p = d / name
    s = p.read_text()
    assert old in s
    p.write_text(s.replace(old, new))


def rewrite_metadata(d):
    m = json.loads((d / B / "release-manifest.json").read_text())
    for f in m["files"]:
        data = (d / B / f["path"]).read_bytes()
        f["sha256"], f["bytes"] = hashlib.sha256(data).hexdigest(), len(data)
    tree = hashlib.sha256("".join(f"{x['sha256']}  {x['path']}\n" for x in m["files"]).encode()).hexdigest()
    m["package_tree_sha256"] = tree
    (d / B / "release-manifest.json").write_text(json.dumps(m, indent=1))
    for name, get in (("design/baseline.lock.json", lambda x: x), ("implementation/baseline-inventory.json", lambda x: x["baseline"])):
        doc = json.loads((d / name).read_text())
        get(doc)["package_tree_sha256"] = tree
        (d / name).write_text(json.dumps(doc))


def test_the_approved_baseline_passes(copy):
    assert run(copy)[0] == 0


def test_a_removed_gate_with_every_record_beside_it_rewritten_fails(copy):
    edit(copy, B + "/05-contracts/gates.yaml", "mandatory: true", "mandatory: false")
    rewrite_metadata(copy)
    rc, out = run(copy)
    assert rc == 1 and "the tree is not the approved baseline's" in out and "names another tree" in out


@pytest.mark.parametrize("name,old,new", [("release-manifest.json", '"hypothesis": "', '"hypothesis": "0.'),
                                          ("19-release-manifest.md", "\n", "\n\n")])
def test_the_files_no_manifest_lists_are_checked(copy, name, old, new):
    edit(copy, f"{B}/{name}", old, new)
    rc, out = run(copy)
    assert rc == 1 and f"{name} is not the approved baseline's" in out


def test_another_tree_in_the_inventory_or_no_inventory_fails(copy):
    p = copy / "implementation/baseline-inventory.json"
    p.write_text(p.read_text().replace("d5572679", "00000000"))
    assert run(copy)[0] == 1
    p.unlink()
    assert run(copy)[0] == 1


def test_without_git_the_committed_files_cannot_be_checked_and_that_fails(copy, tmp_path):
    d = copy / B / "archive"
    d.mkdir()
    (d / "x.yaml").write_text("x")
    subprocess.run(["git", "add", "-Af", "."], cwd=copy, check=True)
    rc, out = run(copy)
    assert rc == 1 and "tracked:archive/x.yaml" in out
    shutil.rmtree(copy / ".git")
    rc, out = run(copy, GIT_CEILING_DIRECTORIES=str(tmp_path))
    assert rc == 1 and "git cannot list the committed files" in out


def test_a_second_manifest_in_a_folder_is_an_unlisted_file(copy):
    (copy / B / "05-contracts/release-manifest.json").write_text("{}")
    assert "05-contracts/release-manifest.json" in run(copy)[1] and run(copy)[0] == 1
