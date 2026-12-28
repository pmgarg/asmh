"""External review of 28 December 2026: DEC28-08 (one place per protected purpose), DEC28-09 (an unsafe trial directory is a refusal) and
DEC28-10 (a verdict file says PASS only after the last mandatory step)."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

from asmh.core.api import places
from asmh.evals import protected_roots as PR
from asmh.evals import standing_maintenance as SM
from asmh.evals import trial_resume as TR

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))


# ------------------------------------------------------------------------------------------------ DEC28-08
def _inventory(tmp, **other):
    where = {p: str(tmp / p) for p in PR.PURPOSES} | other
    return {"format": PR.FORMAT, "roots": [{"purpose": p, "path": str(at)} for p, at in where.items()]}


def _same(tmp):
    return {"grader_material": tmp / "evaluator_store"}


def _nested(tmp):
    return {"grader_material": tmp / "evaluator_store" / "grader"}


def _nested_before_it_exists(tmp):
    return {"evaluator_store": tmp / "later", "grader_material": tmp / "later" / "x" / "grader"}


def _link(tmp):
    (tmp / "alias").symlink_to(tmp / "evaluator_store")
    return {"grader_material": tmp / "alias"}


def _inside_a_link(tmp):
    (tmp / "alias").symlink_to(tmp / "evaluator_store")
    return {"grader_material": tmp / "alias" / "not-there-yet"}


def _link_to_the_folder_above(tmp):
    (tmp / "deep").symlink_to(tmp.parent)
    return {"grader_material": tmp / "deep"}


def _everything_in_one(tmp):
    return {p: tmp / "one" for p in PR.PURPOSES}


@pytest.mark.parametrize("roots", [_same, _nested, _nested_before_it_exists, _link, _inside_a_link, _link_to_the_folder_above, _everything_in_one])
def test_two_protected_purposes_never_share_a_place(tmp_path, roots):
    (tmp_path / "evaluator_store").mkdir()
    assert PR.problems(_inventory(tmp_path)) == []
    why = PR.problems(_inventory(tmp_path, **roots(tmp_path)))
    assert why and all("each purpose needs its own root" in w for w in why), why
    with pytest.raises(Exception, match="CP18-05"):
        PR.digest(_inventory(tmp_path, **{p: tmp_path / "evaluator_store" for p in PR.PURPOSES}))


def test_one_directory_under_two_names_is_one_place(tmp_path, monkeypatch):
    """A second mount of a directory has another name and no link; only the disk's own number of it tells."""
    for n in ("a", "b"):
        (tmp_path / n).mkdir()
    real, twin = os.stat, str(tmp_path / "b")
    monkeypatch.setattr(places.os, "stat", lambda p, **kw: real(tmp_path / "a" if str(p) == twin else p, **kw))
    assert places.shared({"x": tmp_path / "a", "y": tmp_path / "b"}) == [f"x ({tmp_path}/a) and y ({tmp_path}/b) are the same place"]
    assert places.shared({"x": tmp_path / "a", "y": tmp_path / "b/c"}) == [f"y ({tmp_path}/b/c) is inside x ({tmp_path}/a)"]


def test_a_place_that_cannot_be_looked_at_is_a_problem(tmp_path):
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    (why,) = places.shared({"x": tmp_path / "loop" / "a", "y": tmp_path / "b"})
    assert "cannot be compared" in why


def test_the_three_services_states_and_the_data_protection_folders_are_apart(tmp_path):
    from asmh.evals.deployment import PATH_KEYS, data_protection_config_problems
    from asmh.security import zones
    doc = {"runner_uid": os.getuid(), "format": zones.FORMAT, "python": "/nonexistent", "code": "/nonexistent"}
    for s in zones.SERVICES:
        (tmp_path / s).mkdir()
        doc[s] = {"user": "nobody", "state": str(tmp_path / s), "socket": str(tmp_path / "x.sock"), "register": str(tmp_path / "r")}

    def said():
        (tmp_path / "zones.json").write_text(json.dumps(doc))
        return [p for p in zones.separation_problems(tmp_path / "zones.json") if "the state of the" in p]
    if os.geteuid() == 0:                                        # root is refused before anything is compared
        zones_euid, os.geteuid = os.geteuid, lambda: 12345
    else:
        zones_euid = None
    try:
        assert said() == []
        (tmp_path / "alias").symlink_to(tmp_path / "signer")
        doc["broker"]["state"] = str(tmp_path / "alias" / "broker")
        (why,) = said()
        assert "the state of the broker" in why and "is inside the state of the signer" in why
    finally:
        if zones_euid is not None:
            os.geteuid = zones_euid

    cfg = {"format": "asmh-data-protection-deployment/1", "operations_project": "prj_x", **{k: str(tmp_path / k) for k in PATH_KEYS}}

    def folders():
        (tmp_path / "dp.json").write_text(json.dumps(cfg))
        return [p for p in data_protection_config_problems(tmp_path / "dp.json", checkout=None)[1] if "inside" in p or "same place" in p]
    assert folders() == []
    cfg["backups_root"] = cfg["data_root"]
    assert len(folders()) == 1 and "same place" in folders()[0]


# ------------------------------------------------------------------------------------------------ DEC28-09
def _unsafe_link(state):
    state.rename(state.with_name("elsewhere"))
    state.symlink_to(state.with_name("elsewhere"))


@pytest.mark.parametrize("make_unsafe, why", [(_unsafe_link, "is a link"), (lambda s: os.chmod(s, 0o777), "writable"),
                                              (lambda s: os.chmod(s.parent, 0o777), "writable")])
def test_an_unsafe_trial_directory_is_refused_not_skipped(tmp_path, monkeypatch, make_unsafe, why):
    monkeypatch.setattr(SM, "deployment_problems", lambda *a, **kw: [])
    root = tmp_path / "trials"
    state = root / "t1"
    state.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)
    (state / SM.STORE_FILE).write_bytes(b"x")
    make_unsafe(state)
    out = SM.maintain(root, "unused", signer=None, owner_trust_of=None, checkout=None)
    os.chmod(root, 0o700)
    assert why in out["t1"]["refused"] and "skipped" not in out["t1"]
    assert SM.problems(out)                                      # the timer's unit fails


def test_a_trial_that_another_process_holds_is_skipped(tmp_path, monkeypatch):
    def held(*a, **kw):
        raise TR.TrialHeld("held by another process")
    monkeypatch.setattr(TR, "lock_state", held)
    out = {"t1": SM.maintain_store(tmp_path, "unused", signer=None, owner_trust_of=None, checkout=None)}
    assert out == {"t1": {"skipped": "held by another process"}} and SM.problems(out) == []


# ------------------------------------------------------------------------------------------------ DEC28-10
def _full(X):
    ok = {"ok": True, "detail": ""}
    return {"failures": [], "completed": True, **{g: {n: ok for n in names} for g, names in X.CELLS.items()}, **{s: "x" for s in X.STEPS}}


def test_the_isolation_exercise_names_everything_a_pass_needs():
    import agent_vm_exercise as X
    src = (ROOT / "tools" / "agent_vm_exercise.py").read_text()
    guest = set(re.findall(r'(?<!_)cell\("([^"]+)",', src)) | {"no_tcp:" + h for h in ("10.0.2.2", "172.31.9.1", "1.1.1.1")} \
        | {"channel:control", "channel:model", "ro:/task/context-bundle/x", "ro:/asmh/run/config.json", "deps:pip", "deps:pip_index", "deps:npm", "deps:uv"}
    assert set(X.CELLS["cells"]) == {g for g in guest if not g.endswith(":")}
    host = set(re.findall(r'_cell\(cells, "([^"]+)"', src))
    assert set(X.CELLS["cancel_timeout_destroy"]) | set(X.CELLS["secret_scan"]) == host
    assert X.not_run(_full(X)) == []
    for group, names in X.CELLS.items():
        for n in names:
            rep = _full(X)
            del rep[group][n]
            assert X.not_run(rep) == [f"{group}: {n}"]
    for gone in (*X.STEPS, "completed"):
        rep = _full(X)
        del rep[gone]
        assert len(X.not_run(rep)) == 1
        X.judge(rep)
        assert rep["verdict"] == "FAIL"
    whole = _full(X)
    X.judge(whole)
    assert whole["verdict"] == "PASS"


@pytest.mark.parametrize("where", ["image", "start", "nothing"])
def test_an_exercise_that_stops_part_way_leaves_no_pass(tmp_path, monkeypatch, where):
    """Whatever ends it, an exception or the operator's Ctrl-C: the file of an older run is gone and this one says FAIL or is not there."""
    import agent_vm_exercise as X
    (tmp_path / X.REPORT).write_text('{"verdict": "PASS"}')

    def stop(*a, **kw):
        raise KeyboardInterrupt
    monkeypatch.setattr(X, "ensure_image", stop if where == "image" else lambda i: None)
    monkeypatch.setattr(X.tempfile, "mkdtemp", lambda **kw: str(tmp_path / "w"))
    (tmp_path / "w").mkdir()
    monkeypatch.setattr(X.av, "MicrovmRuntime", stop)
    with pytest.raises(KeyboardInterrupt):
        X.run(tmp_path, tmp_path, "image")
    f = tmp_path / X.REPORT
    assert not f.exists() if where == "image" else json.loads(f.read_text())["verdict"] == "FAIL"


def test_the_signer_exercise_that_stops_part_way_leaves_no_pass(tmp_path, monkeypatch):
    import signer_exercise as X
    (tmp_path / "signer.json").write_text('{"verdict": "PASS"}')

    def stop(*a, **kw):
        raise KeyboardInterrupt
    monkeypatch.setattr(X.subprocess, "Popen", stop)
    monkeypatch.setattr(X.subprocess, "run", stop)
    with pytest.raises(KeyboardInterrupt):
        X.run(tmp_path)
    assert json.loads((tmp_path / "signer.json").read_text())["verdict"] == "FAIL"


def test_the_role_probe_starts_without_an_older_verdict(tmp_path):
    import role_sandbox as X
    for n in ("summary.json", "agent-vm.json", "signer.json", f"{X.z4_roles()[0]}.json"):
        (tmp_path / n).write_text('{"verdict": "PASS"}')
    for n in ("firecracker", "vmlinux"):
        (tmp_path / n).write_bytes(b"not the pinned one")
    assert X.run_all(tmp_path, tmp_path / "rootfs", tmp_path, 9, list(X.z4_roles())) == 1
    assert not list(tmp_path.glob("*.json"))


def test_a_run_of_some_roles_is_no_pass_of_the_sandbox(tmp_path, monkeypatch):
    import role_sandbox as X
    role = X.z4_roles()[0]
    monkeypatch.setattr(X.bench_env, "_sha", lambda p: X.bench_env.FC_BINARY_SHA256 if p.name == "firecracker" else X.bench_env.PINS["vmlinux"][1])
    monkeypatch.setattr(X, "make_role_rootfs", lambda r, w: r)
    monkeypatch.setattr(X, "file_sha256", lambda p: "sha256:0")
    monkeypatch.setattr(X, "at_summary", lambda *a: {})
    monkeypatch.setattr(X, "boot_once", lambda *a: {"verdict": "PASS", "probe": {"cells": []}})
    assert X.run_all(tmp_path, tmp_path / "rootfs", tmp_path, 9, [role]) == 0
    assert json.loads((tmp_path / "summary.json").read_text())["verdict"] == "PARTIAL"


@pytest.mark.parametrize("step", ["boot", "trial"])
def test_a_benchmark_boot_starts_without_an_older_verdict(tmp_path, monkeypatch, step):
    import bench_env as X
    (tmp_path / "report.json").write_text('{"verdict": "TRIAL_COMPLETED"}')
    for n in ("firecracker", "vmlinux"):
        (tmp_path / n).write_bytes(b"not the pinned one")
    for name in ("require_replay_gate", "require_owner_signatures", "require_paid_identity"):
        monkeypatch.setattr(X, name, lambda *a, **kw: None)
    monkeypatch.setattr(X, "benchmark_reservation", lambda usd: ("r", tmp_path / "ledger"))
    if step == "boot":
        assert X.boot(tmp_path, tmp_path / "rootfs", tmp_path) == 1
    else:
        assert X.trial(tmp_path, tmp_path / "rootfs", tmp_path, 9, 1.0, "key") == 1
    assert not (tmp_path / "report.json").exists()
