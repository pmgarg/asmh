"""S2.6.1 (FR-RS-08, AT-FR-RS-08; LLD C09.14 G03; SR-16): the research_experiment profile in Firecracker microVMs, on the owner's KVM
runner only (named kvm_*.py: never collected by the suite). It passed on 2026-12-24 (workflow kvm-phase2, runs
51631859075 and 51644017287). No provider call: the model is scripted.

  ASMH_BENCH_ARTEFACTS=<dir with firecracker and the kernel> \\
  python -m pytest -q -s -p no:cacheprovider --basetemp=/tmp/ke tests/dev/kvm_research_experiment.py

(--basetemp: a socket path has at most 107 bytes.) The drill is the one of test_phase2_experiments.py: the owner's signed
budget, a leased run, the controller's replay. Here the run and the replay are each one microVM. Trusted: the sandbox and
isolation records, which only the sandbox manager and the VM runtime write. A host without /dev/kvm fails, it never skips."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from asmh.core.api import thaw
from asmh.research import api as R
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_experiments import records, signed_experiment, spikes
from tests.dev.test_phase2_research import plane  # noqa: F401
from tests.dev.test_phase2_research_sources import pi, pi_image  # noqa: F401


def test_a_signed_budget_leads_to_an_experiment_run_and_replayed_in_microvms(pi, tmp_path):  # noqa: F811
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
    assert os.access("/dev/kvm", os.R_OK | os.W_OK), "this test needs KVM"
    vms = tempfile.mkdtemp(prefix="asmh-vms-")
    rt = MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), vms)
    booted, once = [], rt.run_once

    def counted(*a, **kw):
        booted.append(once(*a, **kw))
        return booted[-1]
    rt.run_once = counted
    try:
        x = signed_experiment(pi, tmp_path, trial_kw={"runtime": rt, "sandbox_backend": MicrovmSandboxBackend})
        with x.f.p.store.read() as u:
            box = thaw(u.projections.get("record:sandbox", x.run).data)
            iso = thaw(u.projections.get("record:run_isolation", x.run).data)
        assert box["profile"] == R.EXPERIMENT_PROFILE and box["backend"]["kind"] == "microvm"
        assert box["stores"] == {"scratch_workspace": "rw", "product_snapshot": "ro", "dataset_registry": "ro", "context_bundle": "ro"}
        assert iso["isolation_class"] == "MICROVM" and iso["status"] != "BOOTING", iso
        assert spikes(x) == ["REPLAYED_CONSISTENT"], [thaw(p.data) for p in records(x.f, "spike_replay")]
        assert booted and booted[-1][0] == 0, booted                            # the replay was a microVM of its own
        assert not (x.root / "scratch" / x.task).exists()
    finally:
        shutil.rmtree(vms, ignore_errors=True)
