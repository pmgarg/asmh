"""Admission check 9 (real-model run 14): a planned task whose own fields already fail its lease (T03) is refused at
task_graph.update with findings the planner can fix in the same run. Run 14's PLANNING run had its three
IMPLEMENTATION tasks ACCEPTED, then the first stayed READY until the trial stalled: nothing told the planner why."""
from __future__ import annotations

import pytest

from asmh.sched.admission import PlannerAdmission, Rejected
from tests.dev.test_integration_flow import BUDGET, Platform, build_item, store, to_planning  # noqa: F401

SERVED = {"egress_control", "fs_confinement", "secret_isolation"}


def runtime_for(task):
    return "pi" if set(task.get("required_policies") or ()) <= SERVED else None


def _submit(p, planner, item, adm, key="g1"):
    return adm.submit(planner.entity_id, planner.data["lease_token"],
                      {"objectives": ["o1"], "add_tasks": [item], "remove_task_ids": []}, idempotency_key=key)


def test_a_task_requiring_a_policy_no_composed_runtime_serves_is_refused_with_the_served_list(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases, runtime_for=runtime_for)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, dict(build_item(rid), required_policies=["egress_control", "telemetry"]), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 runtime_negotiable" in msg and "'telemetry'" in msg
    assert "['egress_control', 'fs_confinement', 'secret_isolation']" in msg
    assert not [t for t in p.listing("task") if t.data.get("kind") == "IMPLEMENTATION"]      # nothing committed
    (impl,) = _submit(p, planner, build_item(rid), adm, key="g2")          # the corrected plan is admitted
    p.tick()
    assert p.state("task", impl) == "LEASED"


def test_a_task_whose_budget_cannot_take_a_first_call_is_refused(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, build_item(rid, {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 budget_reserved" in msg and "impl-1" in msg


def test_without_a_composed_runtime_only_the_lease_itself_decides(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    (impl,) = _submit(p, planner, dict(build_item(rid), required_policies=["telemetry"]),
                      PlannerAdmission(p.eng, p.leases))
    assert p.state("task", impl) in ("PENDING", "READY")


def _per_call(task):
    """The composed per-call reservation port: what one model call of a task reserves (gateway worst case)."""
    return {"cost_usd": 0.76, "tokens": 112106}


def test_a_task_budget_that_cannot_hold_two_worst_case_calls_is_refused_with_the_reservation(store):  # noqa: F811
    """Real-model run 49612264317: the planner gave a build task USD 0.80; each call reserves USD 0.76 (48K input +
    64,000 output tokens), so the task suspended before its second call. Admission now says so in run."""
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases, call_reservation=_per_call)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, build_item(rid, {"tokens": 700000, "cost_usd": 0.8, "wall_seconds": 900}), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 budget_reserved" in msg and "'cost_usd': 0.76" in msg and "'cost_usd': 1.52" in msg
    (impl,) = _submit(p, planner, build_item(rid, {"tokens": 700000, "cost_usd": 2.0, "wall_seconds": 900}), adm,
                      key="g2")
    assert p.state("task", impl) in ("PENDING", "READY", "LEASED")


def test_cr0018_a_build_task_whose_criteria_are_all_cli_only_is_refused(store):  # noqa: F811
    """CR-0018: a criterion realised only by CLI_COMMAND interfaces has no protected test, so a build task carrying
    only such criteria would reach T12 with an empty expected set (INV-14) and could never pass verification. The
    planner is told in run to give that work to a task that also carries a criterion a protected test verifies."""
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView, new_id, thaw
    from tests.dev.test_integration_flow import DESIGNER

    p = Platform(store)
    rid, planner = to_planning(p)
    with p.store.read() as u:
        rec = current_design_record(ReadView(u), p.prj)
    content = thaw(rec.data)["content"]          # the design now realises the criterion by an install command only
    content["interfaces"] = [dict(i, kind="CLI_COMMAND") for i in content["interfaces"]]
    p.eng.put_record("design_compilation", rec.entity_id, {"project_id": p.prj, "content": content},
                     project_id=p.prj, actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=rec.version)
    adm = PlannerAdmission(p.eng, p.leases)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, build_item(rid), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "CR-0018: impl-1" in msg and f"'{rid}.AC1'" in msg and "protected test" in msg
    assert not [t for t in p.listing("task") if t.data.get("kind") == "IMPLEMENTATION"]      # nothing committed


# ------------------------------------------------------------------------------------ CR-0019 (real-model run 31)

def _graph(p, planner, items, adm, key="g1"):
    return adm.submit(planner.entity_id, planner.data["lease_token"],
                      {"objectives": ["o1"], "add_tasks": items, "remove_task_ids": []}, idempotency_key=key)


def _reasons(exc):
    return " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])


def _builds(p):
    return [t for t in p.listing("task") if t.data.get("kind") == "IMPLEMENTATION"]


def test_cr0019_two_whole_product_build_tasks_with_no_dependency_are_refused_until_one_extends_the_other(store):  # noqa: F811
    """CR-0019 (owner card 2026-12-16 07:19 UTC): before the first merge every merge tree must be the whole product
    (FR-VR-37/K04), so two independent build tasks cannot both be first. Depending on the first one is admitted."""
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases)
    second = dict(build_item(rid), client_ref="impl-2")
    with pytest.raises(Rejected) as exc:
        _graph(p, planner, [build_item(rid), second], adm)
    msg = _reasons(exc)
    assert "CR-0019" in msg and "must depend on 'impl-1'" in msg and "['impl-2']" in msg
    assert not _builds(p)                                                                    # nothing committed
    first, nxt = _graph(p, planner, [build_item(rid), dict(second, depends_on=["impl-1"])], adm, key="g2")
    assert {t.entity_id for t in _builds(p)} == {first, nxt}


def test_cr0019_run31_shape_service_and_packaging_in_separate_tasks_is_refused(store, monkeypatch):  # noqa: F811
    """Run 31 (49726783522): CAP-1 server.py and CAP-2 build.sh/install.sh were separate build tasks; the server task
    passed verification but its merge tree had no install.sh (pvs-1 FAIL), and neither task could merge alone. Here
    the requirement's mandatory criteria are AC1 (service) and AC2 (packaging); each task carries one."""
    import asmh.verify.api as V
    p = Platform(store)
    rid, planner = to_planning(p)
    real = V.requirements_view

    def two_criteria(view, pid):
        rv = real(view, pid)
        return type(rv)(**{**rv.__dict__, "mandatory_criteria": (f"{rid}.AC1", f"{rid}.AC2")})
    monkeypatch.setattr(V, "requirements_view", two_criteria)
    adm = PlannerAdmission(p.eng, p.leases)
    with pytest.raises(Rejected) as exc:
        _graph(p, planner, [build_item(rid)], adm)
    msg = _reasons(exc)
    assert "CR-0019" in msg and "every mandatory acceptance criterion" in msg and f"'{rid}.AC2'" in msg
    assert not _builds(p)


def test_cr0019_after_the_first_merged_increment_build_tasks_are_independent_again(store):  # noqa: F811
    """Once an increment has merged (a record:verified_baseline exists), main is a complete product and later build
    tasks extend it independently."""
    from asmh.core.api import new_id
    from asmh.sched.integration.controller import BASELINE_RECORD
    p = Platform(store)
    rid, planner = to_planning(p)
    p.eng.put_record(BASELINE_RECORD, new_id("art"), {"project_id": p.prj, "sequence": 1},
                     project_id=p.prj, actor={"id": "asmh-integration-controller", "kind": "service"},
                     idempotency_key=new_id("evt"))
    adm = PlannerAdmission(p.eng, p.leases)
    assert len(_graph(p, planner, [build_item(rid), dict(build_item(rid), client_ref="impl-2")], adm)) == 2


def test_cr0019_a_design_without_a_runtime_interface_is_not_whole_product_validated(store):  # noqa: F811
    """K04 binds only a runnable product: a design whose interfaces are all library APIs has no merge-time product
    validation, so the first-increment rule does not apply."""
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView, new_id, thaw
    from tests.dev.test_integration_flow import DESIGNER
    p = Platform(store)
    rid, planner = to_planning(p)
    with p.store.read() as u:
        rec = current_design_record(ReadView(u), p.prj)
    content = thaw(rec.data)["content"]
    content["interfaces"] = [dict(i, kind="LIBRARY_API") for i in content["interfaces"]]
    p.eng.put_record("design_compilation", rec.entity_id, {"project_id": p.prj, "content": content},
                     project_id=p.prj, actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=rec.version)
    adm = PlannerAdmission(p.eng, p.leases)
    assert len(_graph(p, planner, [build_item(rid), dict(build_item(rid), client_ref="impl-2")], adm)) == 2
