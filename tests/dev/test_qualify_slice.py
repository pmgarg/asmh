"""Checkpoint 16 review CP16-02 and checkpoint 17 CP17-03: the registered qualification producer
(tools/qualify_slice.py) observes each SLICE-1 item on the arm configurations of the owner's SIGNED batch
preregistration (authenticated against the reviewer register, made for this checkout; nothing defaulted) and writes a
report the item's predicate judges; nothing in it states a verdict. Synthetic development fixtures only (fake artefact
files, synthetic keys, a synthetic variant store): never the evaluator's real held-out variants."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.protocol import qualification_report_verdict, slice_configuration_digest
from tests.dev.test_vertical_slice_protocol import _ready, proto, trust
from tests.dev import test_trial_results as TR

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_slice as Q  # noqa: E402


def _git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()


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
    monkeypatch.setattr(Q, "_trust", lambda register: trust())      # the synthetic owner key stands for the register
    head = _git("rev-parse", "HEAD")
    for k, v in {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "qualify", "GITHUB_SHA": head}.items():
        monkeypatch.setenv(k, v)
    p = _ready(proto())
    s = p["slices"][0]
    return p, s, art, rootfs, tmp_path


def prereg(world, edit=None, **kw):
    """The owner's signed SLICE-1 batch preregistration, for this checkout and the synthetic environment."""
    p, s, art, rootfs, _ = world
    env = Q.environment(art, rootfs).digest()

    def bind(b):
        b.update(harness_candidate={"commit": _git("rev-parse", "HEAD"), "tree": _git("rev-parse", "HEAD^{tree}")},
                 environment_digest=env)
        if edit:
            edit(b)
    return TR.prereg(p, ("SLICE-1",), edit=bind, **kw)


def _report(world, item, pre=None, **kw):
    p, s, art, rootfs, _ = world
    args = dict(artefacts=art, rootfs=rootfs, variants_dir=None, builder_roots=[])
    args.update(kw)
    return Q.report(p, s["id"], item, preregistration=pre or prereg(world), **args)


def _reconfigure(arm, **settings):
    from asmh.evals.results import arm_configuration

    def edit(b):
        c = b["arm_configurations"][arm]
        b["arm_configurations"][arm] = arm_configuration({**c["settings"], **settings}, model_id=c["model_id"])
    return edit


def test_benchmark_environment_is_recomputed_for_every_preregistered_arm_from_the_artefacts(world):
    p, s, art, rootfs, _ = world
    rep = _report(world, "benchmark-environment")
    assert rep["producer"]["run_id"] == 4242 and rep["candidate"]["commit"] == os.environ["GITHUB_SHA"]
    assert rep["environment_digest"] == rep["observations"]["recomputed_environment_digest"]
    assert rep["configuration_digest"] == slice_configuration_digest(p, s["id"], rep["observations"]["configurations"])
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep) == ("PASS", "")
    big = prereg(world, _reconfigure("E", environment={"mem_mib": 4096}))      # one arm boots a bigger VM
    rep = _report(world, "benchmark-environment", big)
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    other_env = prereg(world, lambda b: b.update(environment_digest="sha256:" + "6" * 64))
    rep = _report(world, "benchmark-environment", other_env)       # not the environment the owner preregistered
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    (art / "vmlinux").write_bytes(b"another kernel")                     # not the pinned artefact
    with pytest.raises(SystemExit, match="pinned"):
        _report(world, "benchmark-environment")


@pytest.mark.parametrize("why, kw, match", [
    ("an arm without a preregistered configuration", dict(edit=lambda b: b["arm_configurations"].pop("E")),
     "preregistration refused"),
    ("a preregistration for another harness candidate",
     dict(edit=lambda b: b.update(harness_candidate={"commit": "c3" * 20, "tree": "d4" * 20})), "not this checkout"),
    ("an ablation below the mandatory minimum",
     dict(edit=lambda b: b["arm_configurations"]["F-minus-planning"].update(controls=["sandbox"])),
     "preregistration refused"),
    ("signed by someone who is not the owner approver", dict(signer=("Mallory", "EVALUATION_SERVICE")),
     "preregistration refused"),
    ("changed after the owner signed it",
     dict(after_sign=lambda b: b["arm_configurations"]["F"]["settings"].update(planning="basic")),
     "preregistration refused"),
])
def test_configurations_come_only_from_the_authenticated_preregistration_of_this_checkout(world, why, kw, match):
    """CP17-03 items 1-2: missing, unauthenticated, altered or other-candidate configurations are refused."""
    with pytest.raises(SystemExit, match=match):
        _report(world, "ablation-control-equivalence", prereg(world, **kw))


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


def test_ablation_equivalence_reads_the_preregistered_arm_configurations(world):
    p, s, *_ = world
    rep = _report(world, "ablation-control-equivalence")
    assert qualification_report_verdict(p, s["id"], "ablation-control-equivalence", rep) == ("PASS", "")
    assert sorted(rep["observations"]["configurations"]) == Q._slice_arms(p, s)
    assert rep["preregistration_digest"].startswith("sha256:")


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
