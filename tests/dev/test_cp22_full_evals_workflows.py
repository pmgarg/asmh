"""Checkpoint 22 full review FEVALS-04 (regression; lands with the protected workflow patch
cp22/FEVALS-04-workflows.patch): no job that a push (or any trigger other than the owner's manual dispatch) starts can be
scheduled on the asmh-paid runner, and no step that reads the provider key runs on anything but a dispatch.

GitHub runs a job on ANY runner whose labels include all of the job's runs-on labels, so a self-hosted job must carry
a label the paid runner does not have (`asmh-free`, owner step: carried only by the other KVM runner) unless it is a
dispatch-only `asmh-paid` job. Static, USD 0."""
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows"
PAID, FREE = "asmh-paid", "asmh-free"
KEY_MARKERS = ("check-key", "anthropic-api-key")


def _load(p):
    d = yaml.safe_load(p.read_text())
    on = d.get(True, d.get("on"))
    triggers = {on} if isinstance(on, str) else set(on or ())
    return d, triggers


def _labels(job):
    r = job.get("runs-on")
    return {r} if isinstance(r, str) else set(r or ())


def test_no_push_triggered_job_can_land_on_the_paid_runner():
    bad = []
    for p in sorted(WF.glob("*.yml")):
        d, triggers = _load(p)
        dispatch_only = triggers == {"workflow_dispatch"}
        for name, job in (d.get("jobs") or {}).items():
            labels = _labels(job)
            if "self-hosted" not in labels:
                continue
            if PAID in labels:
                if not dispatch_only or FREE in labels:
                    bad.append((p.name, name, "asmh-paid job not dispatch-only", sorted(triggers)))
            elif FREE not in labels:
                bad.append((p.name, name, "self-hosted job without asmh-free may land on the paid runner",
                            sorted(labels)))
    assert bad == []


def test_no_key_reading_step_runs_without_an_owner_dispatch():
    bad = []
    for p in sorted(WF.glob("*.yml")):
        d, triggers = _load(p)
        for name, job in (d.get("jobs") or {}).items():
            for step in job.get("steps") or ():
                text = " ".join(str(step.get(k) or "") for k in ("run", "name"))
                if not any(m in text for m in KEY_MARKERS):
                    continue
                gated = "github.event_name == 'workflow_dispatch'" in str(step.get("if") or "") \
                    or triggers == {"workflow_dispatch"}
                if not gated or PAID not in _labels(job):
                    bad.append((p.name, name, step.get("name")))
    assert bad == []
