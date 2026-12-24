"""Checkpoint 24 changed-test audit (checkpoint 23 independent review: "show why each assertion removal/replacement is
legitimate"; candidates/integration/cp24-changed-test-audit.md). The audit classified every removed assert/raises/
skip/xfail line of 36d7e25..1d081dd and 1d081dd..469654d. Four removals were WEAKENED: the behaviour the old line
checked still exists in production, but no test checked it any more. This file restores an equal-or-stronger
assertion for each, with a positive control beside every negative so that a guard refusing everything fails too.

W1 tests/dev/test_scheduler.py:111/197 (1d081dd): six task shapes (no criteria, a legacy `req@2` reference, an
   OPERATIONS task on the project request, a job whose creator is a bare id, a job with another role, a job with
   another basis) moved from "the scheduler BLOCKS it" to "the K5 schema refuses it at write". The write refusal is
   stronger at the boundary, but SchedulerGuards.task_authorized still carries the AUTH-2/3/4 checks for these shapes
   (a row written before K5 validation, or by a path that skips it, reaches only the guard) and nothing tested them.
W2 tests/dev/test_api_cli.py:174 (1d081dd): `hold_reason is None` after a release was dropped with no replacement.
   Production now keeps the last K5 hold class on release (asmh/sched/project.py, _set_hold); the restored test pins
   that exact behaviour and that the scheduler's hold guard reads only on_hold.
W3 tests/dev/test_requirement_checklist.py:26 (1d081dd): `"complete" not in text.lower()` was relaxed to a regex that
   lets "completed", "completion" and "_complete" through; the strict form still holds on 469654d, so it is restored.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.sched.project import HOLD_REASONS
from asmh.sched.scheduler import SchedulerGuards
from tests.dev.test_api_cli import env, new_project  # noqa: F401  (env is the CLI fixture, both stores)

ROOT = Path(__file__).resolve().parents[2]
VC = {"id": "asmh-verification-controller", "kind": "service"}
REQ = "req_" + "1" * 26


# ------------------------------------------------------------------------------------------ W1: the scheduler guard

class _View:
    """A read view holding one APPROVED requirement (version 2, criterion .AC1) and one accepted project."""

    def __init__(self, project=None):
        self.objs = {("requirement", REQ): SimpleNamespace(state="APPROVED",
                                                           data={"version": 2, "criteria": [f"{REQ}.AC1"]}),
                     ("project", "prj_x"): SimpleNamespace(state="OPERATIONS",
                                                           data=project or {"request_accepted": True,
                                                                            "on_hold": False})}

    def projection(self, machine, eid):
        return self.objs.get((machine, eid))


def _auth(data, phase=6, project=None):
    ctx = SimpleNamespace(view=_View(project), entity=SimpleNamespace(data={"project_id": "prj_x", **data}))
    r = SchedulerGuards(enabled_phase=phase).task_authorized(ctx)
    return (r, "") if r is True else r


IMPL_OK = {"kind": "IMPLEMENTATION", "role": "builder", "authorization_basis": {"kind": "APPROVED_REQUIREMENTS"},
           "requirement_refs": [{"id": REQ, "version": 2}], "acceptance_criteria_refs": [f"{REQ}.AC1"]}
OPS_OK = {"kind": "OPERATIONS", "role": "builder", "authorization_basis": {"kind": "INCIDENT", "incident_id": "inc_1"},
          "requirement_refs": [{"id": REQ, "version": 2}]}
JOB_OK = {"kind": "VERIFICATION_JOB", "role": "verifier", "created_by": dict(VC),
          "authorization_basis": {"kind": "ASSURANCE_ORDER"}}


@pytest.mark.parametrize("good", [IMPL_OK, OPS_OK, JOB_OK], ids=["impl", "ops", "job"])
def test_w1_positive_control_each_well_formed_shape_is_authorized(good):
    assert _auth(good) == (True, "")


@pytest.mark.parametrize("label, data, why", [
    ("no_criteria", dict(IMPL_OK, acceptance_criteria_refs=[]), "acceptance_criteria_refs empty"),
    ("no_criteria_key", {k: v for k, v in IMPL_OK.items() if k != "acceptance_criteria_refs"},
     "acceptance_criteria_refs empty"),
    ("legacy_ref_form", dict(IMPL_OK, requirement_refs=[f"{REQ}@2"]), "unknown"),
    ("ops_on_project_request", dict(OPS_OK, authorization_basis={"kind": "PROJECT_REQUEST"}), "AUTH-3"),
    ("ops_incident_without_item", dict(OPS_OK, authorization_basis={"kind": "INCIDENT"}), "AUTH-3"),
    ("job_bare_id", dict(JOB_OK, created_by="asmh-verification-controller"), "AUTH-4"),
    ("job_human_principal", dict(JOB_OK, created_by={"id": VC["id"], "kind": "human"}), "AUTH-4"),
    ("job_wrong_role", dict(JOB_OK, role="builder"), "AUTH-4: role builder"),
    ("job_wrong_basis", dict(JOB_OK, authorization_basis={"kind": "PROJECT_REQUEST"}), "AUTH-4"),
])
def test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first(label, data, why):
    """Equal to the removed `... == {"BLOCKED"}` lines: T01's task_authorized guard (the one that kept these tasks
    BLOCKED before checkpoint 24) refuses each shape by its AUTH rule, independent of the write-time schema."""
    ok, reason = _auth(data)
    assert ok is False and why in reason, (label, reason)


# ------------------------------------------------------------------------------------------ W2: release of a hold

def test_w2_a_released_hold_is_off_keeps_its_last_k5_class_and_no_longer_holds_the_scheduler(env):  # noqa: F811
    pid = new_project(env)
    code, p = env.run("t-owner", "projects", "hold", pid, "--body", json.dumps({"reason": "budget review"}))
    assert code == 0 and p["on_hold"] is True and p["hold_reason"] == "BUDGET"
    code, p = env.run("t-owner", "projects", "release-hold", pid, "--body", json.dumps({"reason": "done"}))
    assert code == 0 and p["on_hold"] is False
    code, p = env.run("t-contrib", "projects", "get", pid)
    # the removed line asserted hold_reason None; production keeps the last K5 class (on_hold false): pin it exactly,
    # and that it is a K5 enum value (the project schema has no null hold_reason)
    assert p["on_hold"] is False and p["hold_reason"] == "BUDGET" and p["hold_reason"] in HOLD_REASONS, p
    g = SchedulerGuards()
    ctx = SimpleNamespace(view=SimpleNamespace(projection=lambda m, e: SimpleNamespace(state="IMPLEMENTATION",
                                                                                    data=p)),
                          entity=SimpleNamespace(data={"project_id": pid}))
    assert g.project_not_on_hold(ctx)[0] is True                      # the retained class never holds the scheduler
    code, p2 = env.run("t-owner", "projects", "hold", pid, "--body", json.dumps({"reason": "INCIDENT: outage"}))
    assert code == 0 and p2["on_hold"] is True and p2["hold_reason"] == "INCIDENT"   # a new hold replaces the class
    ctx.view = SimpleNamespace(projection=lambda m, e: SimpleNamespace(state="IMPLEMENTATION", data=p2))
    assert g.project_not_on_hold(ctx)[0] is False                     # positive control: a hold does hold it


# ------------------------------------------------------------------------------------------ W3: the checklist report

def test_w3_the_report_never_says_complete_in_any_form():
    sys.path.insert(0, str(ROOT / "tools"))
    import requirement_checklist as RC
    text = RC.render(RC.checklist("1"), "1")
    assert "DONE" in text and "PARTIAL" in text                       # positive control: the report has its rows
    # the removed line: the report never says "complete" in any form (complete, completed, completes, completion...)
    # as its own word. Checkpoint 30: a test node id the report cites may contain it inside an identifier (for example
    # tests/dev/test_pi_composed_qualification.py::test_an_incomplete_composed_qualification_starts_no_run, cited by
    # the protected ledger, so it cannot be renamed); an identifier is not a claim, so letters, digits or "_" before it
    # exclude it, exactly as test_requirement_checklist.py::test_the_report_never_says_complete does
    low = text.lower()
    assert not re.search(r"(?<![a-z0-9_])complet", low), re.search(r".{80}(?<![a-z0-9_])complet.{40}", low)
    # and the prose word "incomplete" is no exemption either: only an identifier (letters, digits or "_" around it)
    assert not re.search(r"(?<![a-z0-9_])incomplet", low), re.search(r".{80}(?<![a-z0-9_])incomplet.{40}", low)


# ------------------------------------------------------------------------------- W4: the lost-key retirement step

from tests.dev.test_cp21_replay_seal import (_owner, _regressed, _replay_checks, forget, legacy, producer, record,  # noqa: E402,F401,E501
                                             run, seal_key, signer, unseal, verifier)
from asmh.evals import run_archive as RA  # noqa: E402
from asmh.evals.run_archive import replay  # noqa: E402


def test_w4_an_unsigned_retire_key_writes_nothing_and_the_owner_signed_one_replaces_the_lost_key(run, seal_key,  # noqa: F811
                                                                                                 capsys, monkeypatch):
    """tests/dev/test_cp21_replay_seal.py:593/665/722 (36d7e25) asserted `--retire-key --yes` (unsigned) == 0. CP22-04
    made the step owner-signed and those lines now pass --authorization; the reverse (the unsigned step is refused and
    writes nothing) was asserted only for retire_archive/record_inventory/adopt/migrate (test_cp23_archive_roots.py).
    Restored for retire_key, with the signed step as the positive control."""
    root = run.tmp / "archive"
    d = _regressed(run, "ku")
    os.unlink(seal_key)
    shutil.rmtree(d)
    assert replay(root)["key"]["status"] == "KEY_LOST"
    capsys.readouterr()
    rc = _replay_checks().main(["--retire-key", "--yes", str(root)])
    out = capsys.readouterr().out
    assert rc == 2 and "--authorization" in out, (rc, out)
    assert not seal_key.exists() and replay(root)["key"]["status"] == "KEY_LOST"          # nothing written
    with pytest.raises(RA.InventoryError, match="OWNER_AUTHORIZATION refused"):
        RA.retire_key(root, write=True)
    assert not seal_key.exists()
    ow = _owner(run.tmp, monkeypatch)
    auth = ow.file(ow.sign(RA.retire_key(root)["request"]))
    assert _replay_checks().main(["--retire-key", "--yes", "--authorization", str(auth), str(root)]) == 0
    assert seal_key.is_file() and replay(root)["key"]["status"] == "HELD"
