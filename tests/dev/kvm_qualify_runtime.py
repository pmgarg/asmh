"""The qualification of the agents' runtime for a run on this commit, on the owner's KVM computer (named kvm_*.py, so the ordinary test run never
collects it): the composed qualification of tests/dev/test_pi_composed_qualification.py with every agent run booted in a Firecracker microVM. No
model is called (a scripted agent answers behind the budgeted gateway) and nothing leaves the computer.

  ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> python -m pytest -q -p no:cacheprovider tests/dev/kvm_qualify_runtime.py

It leaves ~/.config/asmh/runtime-qualification.json (or $ASMH_RUNTIME_QUALIFICATION), which the path's launcher reads (kvm_real_path_trial.py,
argument `qualification`). It holds for the commit whose runtime it names and for 7 days. A qualification that is not complete writes no file."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from tests.dev import kvm_real_path_trial as L
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_pi_composed_qualification import qualify_composed
from tests.dev.test_run_mediation import Mediator, real_decider
from tests.dev.test_scripted_agent import _trial


def keep(report: dict, to: Path) -> None:
    """The report, whole or not at all, where only its owner reads it."""
    to.parent.mkdir(parents=True, exist_ok=True)
    part = to.with_name(to.name + ".part")
    part.unlink(missing_ok=True)
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(report, f, indent=1, sort_keys=True)
    part.replace(to)


def test_the_runtime_of_this_commit_is_qualified_in_a_microvm(pi_image, base_registry):  # noqa: F811
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
    to = Path(os.environ.get("ASMH_RUNTIME_QUALIFICATION") or L.QUALIFICATION).expanduser()
    base, vms, seen = Path(tempfile.mkdtemp(prefix="asmh-kq-")), Path(tempfile.mkdtemp(prefix="asmh-vms-")), {}      # short: AF_UNIX paths

    def policy_of(store):
        seen["asked"] = Mediator(real_decider(base_registry, store))
        return seen["asked"]
    kw = {"runtime": MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), str(vms)), "sandbox_backend": MicrovmSandboxBackend}
    try:
        for t, p, agent, _merges in _trial(base, policy_of, pi_kw=kw):
            assert t.adapter.rt.KIND == "microvm"
            report, *_ = qualify_composed(t, p, agent, seen["asked"], boot_s=900, now=datetime.now(timezone.utc))
        keep(report, to)
        assert not (why := L._qualification({"qualification": str(to)})), why                    # the launcher takes what stands there
        print(f"the runtime {report['adapter_digest']} is qualified: {to}")
    finally:
        shutil.rmtree(base, ignore_errors=True)
        shutil.rmtree(vms, ignore_errors=True)
