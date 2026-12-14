"""Checkpoint 16 review CP16-02: the registered qualification producer (tools/qualify_slice.py) observes each SLICE-1
item and writes a report the item's predicate judges; nothing in it states a verdict. Synthetic development fixtures
only (fake artefact files, a synthetic variant store): never the evaluator's real held-out variants."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.protocol import qualification_report_verdict
from tests.dev.test_vertical_slice_protocol import _ready, configurations, proto

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_slice as Q  # noqa: E402


@pytest.fixture
def world(tmp_path, monkeypatch):
    art = tmp_path / "artefacts"
    art.mkdir()
    (art / "firecracker").write_bytes(b"synthetic firecracker")
    (art / "vmlinux").write_bytes(b"synthetic kernel")
    rootfs = tmp_path / "rootfs.ext4"
    rootfs.write_bytes(b"synthetic rootfs")
    pins = (Q.file_sha256(str(art / "firecracker")), Q.file_sha256(str(art / "vmlinux")))
    monkeypatch.setattr(Q, "_pins", lambda: pins)                   # the synthetic artefacts stand for the pins
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    for k, v in {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "qualify", "GITHUB_SHA": head}.items():
        monkeypatch.setenv(k, v)
    p = _ready(proto())
    s = p["slices"][0]
    return p, s, art, rootfs, tmp_path


def _report(world, item, **kw):
    p, s, art, rootfs, _ = world
    args = dict(artefacts=art, rootfs=rootfs, configurations=configurations(p, s), variants_dir=None,
                builder_roots=[])
    args.update(kw)
    return Q.report(p, s["id"], item, **args)


def test_benchmark_environment_is_recomputed_for_every_arm_from_the_artefacts(world):
    p, s, art, rootfs, _ = world
    confs = {a: {} for a in Q._slice_arms(p, s)}
    rep = _report(world, "benchmark-environment", configurations=confs)
    assert rep["producer"]["run_id"] == 4242 and rep["candidate"]["commit"] == os.environ["GITHUB_SHA"]
    assert rep["environment_digest"] == rep["observations"]["recomputed_environment_digest"]
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep) == ("PASS", "")
    confs["E"] = {"environment": {"mem_mib": 4096}}                       # one arm boots a bigger VM
    rep = _report(world, "benchmark-environment", configurations=confs)
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    confs.pop("E")                                                       # an arm the producer never observed
    rep = _report(world, "benchmark-environment", configurations=confs)
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    (art / "vmlinux").write_bytes(b"another kernel")                     # not the pinned artefact
    with pytest.raises(SystemExit, match="pinned"):
        _report(world, "benchmark-environment", configurations=confs)


def _variants(root: Path, s: dict, mode=0o700) -> Path:
    store = root / "evaluator-store"
    for v in sorted(set(s["seeded_defects"]) | set(s["false_alarm_controls"])):
        d = store / v
        d.mkdir(parents=True)
        (d / "patch.diff").write_text(f"synthetic variant {v}\n")
        os.chmod(d / "patch.diff", 0o600)
        os.chmod(d, mode)
    os.chmod(store, mode)
    return store


def test_hidden_variants_are_digested_in_the_evaluator_store_and_must_equal_the_registered_digest(world):
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    obs = rep["observations"]
    assert obs["evaluator_controlled"] is True and obs["builder_readable"] is False
    assert all(v.startswith("sha256:") for v in obs["variants"].values())       # digests only, no content
    assert "synthetic variant" not in str(rep)
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", rep)[0] == "FAIL"   # not registered
    s["hidden_variants"] = {"status": "FROZEN", "digest": obs["frozen_digest"]}
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", rep) == ("PASS", "")
    # a builder-reachable store, a world-readable store, a changed variant: FAIL
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp]))[0] == "FAIL"
    os.chmod(store, 0o755)
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[]))[0] == "FAIL"
    os.chmod(store, 0o700)
    first = sorted(store.iterdir())[0]
    (first / "patch.diff").write_text("changed after freezing\n")
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[]))[0] == "FAIL"


def test_ablation_equivalence_reads_the_arm_configurations(world):
    p, s, *_ = world
    confs = configurations(p, s)
    rep = _report(world, "ablation-control-equivalence", configurations=confs)
    assert qualification_report_verdict(p, s["id"], "ablation-control-equivalence", rep) == ("PASS", "")
    confs["F-minus-planning"]["controls"] = ["sandbox"]                     # a mandatory control dropped
    rep = _report(world, "ablation-control-equivalence", configurations=confs)
    assert qualification_report_verdict(p, s["id"], "ablation-control-equivalence", rep)[0] == "FAIL"


def test_the_producer_runs_only_as_the_registered_job_on_its_own_checkout(world, monkeypatch):
    monkeypatch.setenv("GITHUB_JOB", "python")
    with pytest.raises(SystemExit, match="registered producer job"):
        _report(world, "benchmark-environment")
    monkeypatch.setenv("GITHUB_JOB", "qualify")
    monkeypatch.setenv("GITHUB_SHA", "0" * 40)
    with pytest.raises(SystemExit, match="checkout"):
        _report(world, "benchmark-environment")
    monkeypatch.delenv("GITHUB_SHA")
    with pytest.raises(SystemExit, match="not a qualification item"):
        _report(world, "pinned-offline-build")
    rep = _report(world, "benchmark-environment")
    assert "verdict" not in rep and record_digest(rep).startswith("sha256:")
