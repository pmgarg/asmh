"""CP17-03: `agent_run_launch(kind, adapter=...)` returns the (image, flags) an agent run of each task kind boots
with, computed by the adapter's own `launch_spec`, the one computation its `_launch` boots (B's
probe_store_unreachable boots exactly these flags and searches the guest for a canary planted next to the
evaluator's hidden-variant store). Here: the flags equal what a real start passes the runtime, per kind, and no
flag mounts a host path outside the run's own directories."""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.adapters.api import AGENT_RUN_KINDS, agent_run_launch
from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.container.stores import STORE_MOUNT, expected_workspace
from asmh.adapters.pi.adapter import PiAdapter
from asmh.adapters.workspaces import KIND_ROLE, run_profile
from asmh.core.api import PolicyDenied

PROFILE = "art_01JF0000000000000000000000"
RUN = "run_01QPRBQPRBQPRBQPRBQPRBQPRB"


class Recorder:
    """A sandbox runtime (the launcher interface of compat / B's MicrovmRuntime) that records what it is asked to boot."""
    KIND = "microvm"

    def __init__(self):
        self.started = []

    def name_for(self, rid):
        return f"asmh-{rid}"

    def exists(self, name):
        return False

    def start_detached(self, name, image, argv, flags):
        self.started.append((image, list(argv), list(flags)))
        return True, ""


def _adapter(cls, tmp_path, rt, profile):
    kw = {"workspace_root": tmp_path / "ws", "model_profiles": [PROFILE], "bundle_resolver": lambda ref: b"{}",
          "runtime": rt, "profile_of": lambda request: profile}
    if cls is ContainerAdapter:
        return ContainerAdapter(image="img:probe", runtime_argv=["true"], **kw)
    a = PiAdapter(endpoints=None, token_for=lambda rid: "t", manifest_resolver=lambda ref: None,
                  model_gateway_for=lambda r: None, **kw)
    a._prepare_run = lambda request, bundle: None     # sockets/config need a committed run; the flags do not
    return a


def _cases():
    out = [(k, None) for k in AGENT_RUN_KINDS if k != "VERIFICATION_JOB"]
    return out + [("VERIFICATION_JOB", "TEST_AUTHORING"), ("VERIFICATION_JOB", "TRACE_DISCOVERY")]


@pytest.mark.parametrize("cls", [ContainerAdapter, PiAdapter])
@pytest.mark.parametrize("kind,assurance", _cases())
def test_the_probe_flags_are_exactly_what_a_real_start_boots(tmp_path, cls, kind, assurance):
    profile = run_profile({"kind": kind, "role": KIND_ROLE.get(kind, "planner"), "assurance_type": assurance})
    rt = Recorder()
    a = _adapter(cls, tmp_path, rt, profile)
    image, flags = agent_run_launch(kind, adapter=a, assurance_type=assurance, run_id=RUN)
    assert not rt.started and not (tmp_path / "ws").exists()          # nothing created or booted
    ref = flags[flags.index("-w") + 1]
    want = expected_workspace(profile, RUN)              # what k1_workspace_of puts in the real start request
    ws = {"ref": want.get("ref", "projects/qualification-probe"), "mode": want["mode"]}
    assert ref == STORE_MOUNT.get(ws["ref"], "/workspace")
    req = {"run_id": RUN, "task_id": "tsk_01QPRBQPRBQPRBQPRBQPRBQPRB", "role": KIND_ROLE.get(kind, "planner"),
           "task_kind": kind, "workspace": ws}
    a._launch(req, b"{}")
    assert rt.started == [(image, a._run_argv(req), flags)]
    hosts = [f.split(":", 1)[0] for i, f in enumerate(flags) if i and flags[i - 1] == "-v"]
    roots = [tmp_path / "ws", a._bundles, a._stores] + ([a._runs_root, Path(__file__).resolve().parents[2] / "asmh"]
                                                        if cls is PiAdapter else [])
    for h in hosts:
        assert any(Path(h) == r or r in Path(h).parents for r in roots), (kind, h)
    if assurance == "TEST_AUTHORING":
        assert "/assurance" in ref and "/workspace" not in " ".join(flags)


def test_unknown_kinds_and_a_missing_assurance_type_are_refused(tmp_path):
    a = _adapter(ContainerAdapter, tmp_path, Recorder(), "planner")
    for kind, at in (("RELEASE", None), ("VERIFICATION_JOB", None), ("DESIGN", "TEST_AUTHORING")):
        with pytest.raises(PolicyDenied):
            agent_run_launch(kind, adapter=a, assurance_type=at)
