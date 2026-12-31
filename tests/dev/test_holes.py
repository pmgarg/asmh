"""Files made of holes cost nothing until a copy writes them out (asmh/core/holes.py; V-ZF-03, V-YEE-03)."""
from __future__ import annotations

import ast
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import holes
from asmh.evals import arm_runner as AR
from asmh.security import agent_vm as av

MB = 1 << 20


def disk(root) -> int:
    """MB that a folder's files take of the disk."""
    return sum(os.lstat(p).st_blocks * 512 for p in root.rglob("*") if p.is_file()) // MB


def hole(path, size, *parts):
    """A file that claims ``size`` bytes and holds ``parts``: (where, bytes)."""
    with open(path, "wb") as f:
        f.truncate(size)
        for at, data in parts:
            f.seek(at)
            f.write(data)


@pytest.fixture(autouse=True)
def _disk_has_holes(tmp_path):
    hole(tmp_path / "probe", 8 * MB)
    assert disk(tmp_path) == 0, "this disk keeps no holes, so nothing here can be shown on it"
    (tmp_path / "probe").unlink()


@pytest.mark.parametrize("size,parts", [(0, ()), (1, ((0, b"x"),)), (50 * MB, ()), (50 * MB, ((0, b"start"),)), (50 * MB, ((50 * MB - 3, b"end"),)),
                                        (50 * MB, ((7 * MB + 11, os.urandom(3 * MB)), (30 * MB, b"\0" * MB + b"x"))), (3 * MB, ((0, os.urandom(3 * MB)),))])
def test_a_copy_is_the_same_file_and_its_holes_cost_nothing(tmp_path, size, parts):
    src, dst = tmp_path / "a", tmp_path / "b"
    hole(src, size, *parts)
    os.chmod(src, 0o640)
    assert holes.copy_file(src, dst) == dst
    assert dst.read_bytes() == src.read_bytes() and stat.S_IMODE(dst.stat().st_mode) == 0o640
    assert dst.stat().st_mtime_ns == src.stat().st_mtime_ns and dst.stat().st_blocks <= src.stat().st_blocks + 64
    written = tmp_path / "c"
    written.write_bytes(src.read_bytes())                                   # as debugfs does: every hole written out
    os.chmod(written, 0o440)
    holes.dig(written)
    assert written.read_bytes() == src.read_bytes() and stat.S_IMODE(written.stat().st_mode) == 0o440
    assert holes.on_disk(written.stat()) <= sum(len(d) for _at, d in parts) + 4 * holes.SMALL * (len(parts) + 1)


@pytest.mark.parametrize("mode, copied", [(0o600, 0o644), (0o700, 0o755), (0o640, 0o644), (0o755, 0o755)])
def test_a_copy_for_all_can_be_read_by_every_user(tmp_path, mode, copied):
    (tmp_path / "a").write_text("x")
    os.chmod(tmp_path / "a", mode)
    holes.copy_for_all(tmp_path / "a", tmp_path / "b")
    assert (tmp_path / "b").read_text() == "x" and stat.S_IMODE((tmp_path / "b").stat().st_mode) == copied
    assert stat.S_IMODE((tmp_path / "a").stat().st_mode) == mode


def test_a_tree_is_copied_with_its_links_and_into_folders(tmp_path):
    a = tmp_path / "a"
    (a / "d").mkdir(parents=True)
    hole(a / "d/big", 40 * MB, (5, b"x"))
    (a / "to").symlink_to("d/big")
    shutil.copytree(a, tmp_path / "b", symlinks=True, copy_function=holes.copy_file)
    assert os.readlink(tmp_path / "b/to") == "d/big" and disk(tmp_path / "b") == 0 and (tmp_path / "b/d/big").stat().st_size == 40 * MB
    assert os.path.exists(holes.copy_file(a / "d/big", tmp_path / "b")) and (tmp_path / "b/big").stat().st_size == 40 * MB
    with pytest.raises(shutil.SameFileError):
        holes.copy_file(a / "d/big", a / "d/big")
    assert (a / "d/big").stat().st_size == 40 * MB


def test_a_folder_does_not_grow_with_the_holes_of_each_session(tmp_path, monkeypatch):
    """V-YEE-03: each session filled its drive with holes just below the limit, the copy wrote them out, and the next drive was twice as large."""
    monkeypatch.setattr(av, "MAX_CLAIMED_MIB", 100)
    host, img, empty = tmp_path / "ws", tmp_path / "ws.ext4", tmp_path / "empty"
    host.mkdir()
    (host / "a.py").write_text("x = 1\n")
    empty.touch()
    sizes = []
    for n in range(4):
        img.unlink(missing_ok=True)
        av.make_drive(img, host, spare_mib=40)
        sizes.append(img.stat().st_size // MB)
        room = sizes[-1] - sum(p.stat().st_size for p in host.iterdir()) // MB - 1
        for request in (f"write {empty} /big{n}", f"sif /big{n} size {room * MB}") if room > 0 else ():
            subprocess.run(["debugfs", "-w", "-R", request, str(img)], check=True, capture_output=True)
        av._copy_back(img, host, tmp_path / "scratch")
        assert disk(host) == 0, sizes
    assert max(sizes) <= 140 and (host / "a.py").read_text() == "x = 1\n" and (host / "big0").stat().st_size == 39 * MB


def test_a_drive_has_room_for_twice_what_is_really_there(tmp_path):
    ws, img = tmp_path / "ws", tmp_path / "i.ext4"
    ws.mkdir()
    (ws / "weights").write_bytes(os.urandom(30 * MB))
    hole(ws / "data.db", 90 * MB, (0, b"head"), (80 * MB, b"tail"))
    av.make_drive(img, ws, spare_mib=16)
    assert img.stat().st_size // MB == 2 * 120 + 16
    host = tmp_path / "host"
    host.mkdir()
    av._copy_back(img, host, tmp_path / "scratch")
    assert all((host / n).read_bytes() == (ws / n).read_bytes() for n in ("weights", "data.db")) and disk(host) == 30


# ------------------------------------------------------------------------------------------------ the development sandbox: the host's own folder
def test_many_small_files_of_holes_are_emptied_as_well(tmp_path, monkeypatch):
    monkeypatch.setattr(AR, "MAX_KEPT", 100 * MB)
    ws = tmp_path / "ws"
    ws.mkdir()
    for i in range(60):
        hole(ws / f"f{i}", 2 * MB)
    (ws / "calc.py").write_text("x = 1\n")
    (ws / "real").write_bytes(os.urandom(3 * MB))
    assert "together" in AR.drop_holes(ws)
    assert sum(p.stat().st_size for p in ws.iterdir()) < 4 * MB
    assert (ws / "calc.py").read_text() == "x = 1\n" and (ws / "real").stat().st_size == 3 * MB


def test_an_honest_folder_keeps_its_sparse_files_and_its_copies_cost_nothing(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    hole(ws / "data.db", 300 * MB, (0, b"head"))
    assert AR.drop_holes(ws) is None and (ws / "data.db").stat().st_size == 300 * MB
    iso = AR.NamespaceIsolation(tmp_path / "iso")
    copy = iso.workspace("k", ws)
    assert (copy / "data.db").stat().st_size == 300 * MB and disk(copy) == 0


@pytest.mark.parametrize("mode", [0o000, 0o300, 0o600])
def test_a_folder_the_agent_closed_hides_no_holes(tmp_path, mode):
    """As an ordinary user: skipped in silence (000, 300), or an error of the harness (600)."""
    ws = tmp_path / "ws"
    (ws / "d").mkdir(parents=True)
    hole(ws / "d/big", 200 << 30)
    os.chmod(ws / "d/big", 0)
    os.chmod(ws / "d", mode)
    assert "together" in AR.drop_holes(ws)
    assert (ws / "d/big").stat().st_size == 0


def test_a_product_module_of_holes_costs_the_harness_nothing(tmp_path):
    (tmp_path / "big.py").write_bytes(b"X = 1\n")
    os.truncate(tmp_path / "big.py", 200 * MB)
    AR._copy_product(tmp_path / "big.py", tmp_path / "to.py", "big.py", [])
    assert (tmp_path / "to.py").read_bytes()[:6] == b"X = 1\n" and (st := (tmp_path / "to.py").stat()).st_size == 200 * MB and holes.on_disk(st) < MB


# every copy in the product that writes holes out, and why nothing an agent, a candidate or its product made can be in it (V-WDD-06)
PLAIN_COPIES = {
    "adapters/experiments.py:_place": "an admitted dependency, installed by the controller",
    "core/holes.py:copy_file": "the copy itself, of links and of files without holes",
    "evals/arm_isolation.py:__init__": "the harness's own guest program",
    "evals/corpus.py": "the benchmark's own start and test files",
    "evals/late_recovery.py": "the controller's own state files",
    "evals/validity.py": "the benchmark's own start, hidden and reference files",
    "evals/away_backup.py:part_of": "the owner's sealed backup, whose archive holds every byte it writes",
    "evals/service_backup.py:_write": "the same: the services' own records from that backup",
    "policy/bundle.py": "the signed policy bundle",
    "release/targets.py:_door_up": "the harness's own router program",
    "security/agent_vm.py": "the console of the VM, bounded; the owner's own files for the guest",
    "security/dep_install.py": "admitted wheels",
    "security/restore.py": "the owner's backup",
    "verify/cli_runtime.py:_install": "a file of the frozen commit: git writes files without holes",
    "verify/guest/product_agent.py": "the image store the VM was started with",
    "verify/microvm.py": "the harness's own root file system",
    "verify/microvm_selftest.py": "the harness's own artefacts",
    "verify/product_deps.py:place": "admitted dependencies, installed by the controller",
    "verify/qualification.py": "the harness's own seeded trees",
    "verify/repository_commands.py:run_all": "a checkout of a commit: git writes files without holes",
    "verify/service.py:candidate_view": "the frozen commit: git writes files without holes",
}


def test_every_copy_of_what_somebody_else_made_keeps_its_holes():
    root, found = Path(holes.__file__).parents[1], set()
    for f in sorted(root.rglob("*.py")):
        tree = ast.parse(f.read_text("utf-8"))
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.Module))]:
            for c in ast.walk(fn):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name) and c.func.value.id == "shutil" \
                        and c.func.attr in ("copy", "copy2", "copyfile", "copyfileobj", "copytree") and "holes.copy_file" not in [ast.unparse(k.value) for k in c.keywords]:
                    found.add((str(f.relative_to(root)), getattr(fn, "name", "")))
    listed = {k.partition(":")[::2] for k in PLAIN_COPIES}
    new = {f"{f}:{fn}" for f, fn in found if fn and (f, fn) not in listed and (f, "") not in listed}
    assert not new, f"use holes.copy_file, or say here why the file cannot be made of holes: {sorted(new)}"
    assert {k for k in listed if k not in found} == set(), "no longer there"
