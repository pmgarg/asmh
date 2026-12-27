"""P0B-01 to P0B-10 (internal review, phase 0): the evidence, signing and requirement tools.

Trusted: the owner register AND this plane's directory (P0B-01), GitHub's job log (02), the author's signed manifest with the
hash-chained access log (07), a report's own digest (10: it finds a careless change; who can write the file can also write the
digest, so the retained reports stay bound by the commit). All records here are synthetic."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.policy.api import PLANE_OPERATIONS
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_cp23_project_encryption import world  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_owner_data_operations import key_authorization, w  # noqa: F401
from tests.dev.test_owner_operations import ops  # noqa: F401
from tests.dev.test_z6_ingestion import SET, env  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fr_ev04_reconcile as REC  # noqa: E402
import integration_checkpoint as IC  # noqa: E402
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402


# ---------------------------------------------------------------------------------------------------- P0B-01
def _body(clock, cap, op, project, target):
    now = clock.dt()
    return {"capability": cap, "operation": op, "projects": [project], "target": target, "decision_ref": "d", "nonce": new_id("evt"),
            "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()}


def test_a_registered_key_of_no_owner_of_this_plane_orders_nothing(ops):  # noqa: F811
    stranger = owner_key("other-owner")
    ops.trust = owner_register(owner_key()[0], stranger[0])
    ch, ran = ops.cp.owner_operations, []
    for k in ch.handlers:
        ch.handlers[k] = lambda p, t, g, k=k: ran.append(k) or {"ok": 1}
    for cap, op in list(ch.handlers):
        with pytest.raises(PolicyDenied, match="no human owner of this plane"):
            ch.apply(ops.prj, signed_operation(_body(ops.cp.clock, cap, op, ops.prj, {"reason": "r"}), key=stranger))
    assert ran == []
    for cap, op in list(ch.handlers):
        ch.apply(ops.prj, signed_operation(_body(ops.cp.clock, cap, op, ops.prj, {"reason": "r"})))
    assert ran == list(ch.handlers)


@pytest.mark.parametrize("cap, op", [(c, o) for c, names in PLANE_OPERATIONS.items() for o in names])
def test_an_operation_of_the_plane_needs_an_owner_of_the_plane(w, cap, op):  # noqa: F811
    cp = w.p.cp
    cp.directory = type(cp.directory)({k: v for k, v in cp.directory.principals.items() if "owner" not in cp.directory.human_roles(k)})
    status = w.dp.kms.project_status(w.a)
    with pytest.raises(PolicyDenied, match="no human owner of this plane"):
        if cap == "LEGAL_HOLD":
            target = {"plane": w.ops, "scope": "project", "reason": "r"}
            getattr(cp, f"{op}_legal_hold")(w.a, "project", reason="r",
                                            authorization=key_authorization(w, op, w.a, capability=cap, target=target))
        else:
            method = {"revoke": cp.revoke_project_key, "reinstate": cp.reinstate_project_key, "shred": cp.shred_project}[op]
            method(w.a, reason="r", authorization=key_authorization(w, op, w.a))
    assert w.dp.kms.project_status(w.a) == status and w.dp.store.holds(w.a) == []
