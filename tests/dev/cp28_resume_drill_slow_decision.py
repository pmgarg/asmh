"""Checkpoint 28 (CI run 51006703182 shard 7): the CP19-01 drill (tests/dev/cp19_resume_drill.py, run as TWO processes
by tests/dev/test_cp28_resume_superseded_candidate.py; never collected alone) with ONE slow permission decision.

`ASMH_DRILL_SLOW_TOOL` = "<tool>:<path>": in the start process, the permission decision of the FIRST tool call of an
IMPLEMENTATION (builder) run with that tool and `params.path` is made slower than the K1 decision window, exactly as a
loaded runner makes it (the decision thread is late; nothing else changes). The B2 endpoint then settles the request
as the logged DENY fail_closed endpoint_timeout (CP27-03) and the runtime's tool call fails closed: the run commits
without that file. Every other decision, and the whole resume process, is untouched. No production code is changed:
the slow thread wraps the composed RunPermissionDecider from the outside, as a slow PDP would be."""
import os
import threading
import time

import pytest

from asmh.adapters.sdk import PERMISSION_TIMEOUT_S
from asmh.policy.run_permissions import RunPermissionDecider
from tests.dev.cp19_resume_drill import test_resume, test_start  # noqa: F401 (the drill's two phases)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures; keys kept in the state)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture; used with ASMH_DRILL_PI)

SLOW = os.environ.get("ASMH_DRILL_SLOW_TOOL")         # e.g. "write_file:calc/__init__.py"
SLOWED = os.environ.get("ASMH_DRILL_SLOWED", "")      # file the slowed request is recorded in (tool, path, run)


@pytest.fixture(autouse=True)
def _one_slow_decision(request, monkeypatch):
    if not SLOW or request.node.name != "test_start":
        yield
        return
    tool, path = SLOW.split(":", 1)
    inner, lock, done = RunPermissionDecider.decide, threading.Lock(), []

    def decide(self, run, req, **kw):
        hit = False
        if not done and req.get("tool") == tool and (req.get("params") or {}).get("path") == path:
            try:                                        # only the matching request pays for this read
                kind = (self.context_of(run) or {}).get("task_kind")
            except Exception:                           # noqa: BLE001 - the real decider reports it
                kind = None
            with lock:
                hit = kind == "IMPLEMENTATION" and not done
                if hit:
                    done.append((tool, path, run.run_id))
        if hit:
            time.sleep(PERMISSION_TIMEOUT_S * 2)       # the decision thread is late (a loaded runner)
            if SLOWED:
                with open(SLOWED, "w") as f:
                    f.write(f"{tool} {path} {run.run_id}\n")
        return inner(self, run, req, **kw)
    monkeypatch.setattr(RunPermissionDecider, "decide", decide)
    yield
