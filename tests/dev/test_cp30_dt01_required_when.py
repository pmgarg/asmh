"""Checkpoint 30 worker D2 (owner decision 4, 2026-12-23; FR-DT-01, FR-MR-01): the drafted fix of
candidates/integration/cp24-CR-DRAFT-DT-01.md, item 1 option A plus item 2, as the K5 overlay
asmh/core/overlays/CR-0039.k5-required-when.json (patch overlay, CR-0028 pattern; the frozen K5 files are unchanged).

1. A run's model and settings (runtime, model, policy_bundle, config_digest, context_bundle_digest) are REQUIRED once
   the run has started: in RUNNING, SUSPENDED, RESUMING and COMPLETED (the states reachable only through R04, the
   runtime's start acknowledgement). A REQUESTED (or NEGOTIATING, STARTING, REJECTED) run may lack them. The engine's
   R04 state recorder (ControlPlane) records them in the run's after-state from the run's start facts: the K1 start
   request the run was started on (record:run_context: context bundle digest, model, policy bundle) and the plane's
   configuration digest of the project (ControlPlane.config_digest). The interim PENDING_CR_REQUIRED is gone.
2. A waiver DENIED by the fixed rule (K2 W02 rule branch, rule.non_waivable) records that rule (`denial_rule`,
   enum [non_waivable]) instead of a person; a waiver denied by a human records the human approver. A DENIED record
   with neither is refused; a denial_rule beside an approver, on an approval or on another state is refused; the
   W02 guard refuses a rule-branch command that names an approver and a human-branch command that names a rule.

What the checks trust and who can write it: the frozen K5 schemas (asmh/schemas/k5, reviewed commits only) and the
overlay's runtime copy (asmh/core/overlays, reviewed commits only; its normative copy is the governance CR record),
applied by asmh.schemas.overlays.apply_schema_patch, which refuses an overlay whose frozen `from` text is not the base
schema's (a moved base fails closed). The run's start facts are written by the plane's request builder port
(record_run_context, actor asmh-request-builder) and the R04 recorder runs inside the R04 transaction.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.core.api import Command, InMemoryStateStore, SqliteStateStore, ValidationError, new_id, thaw
from asmh.core.entities import EntitySchemaViolation, check_write, k5_record, problems
from tests.dev.test_runflow import MODEL, RunPlatform, plat, started  # noqa: F401 (plat: fixture)
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
from tests.dev.k5_fixtures import k5_run
from tests.dev.test_approvals import EV, SVC, WAIVER, World, guard_fails, H, PRJ

ROOT = Path(__file__).resolve().parents[2]
FIVE = ("runtime", "model", "policy_bundle", "config_digest", "context_bundle_digest")
RUNTIME = {"name": "rt", "version": "1", "adapter_digest": "sha256:" + "a" * 64}
STARTED_FIELDS = {"runtime": RUNTIME, "model": dict(MODEL), "policy_bundle": dict(POLICY_BUNDLE),
                  "config_digest": "sha256:" + "c" * 64, "context_bundle_digest": BUNDLE_DIGEST}
ACTOR = {"id": "test", "kind": "service"}
PRJ_ID, TSK_ID = new_id("prj"), new_id("tsk")


def _run(**data):
    """A whole K5 run record as the engine checks it (the header the engine attributes on create included)."""
    return k5_run(TSK_ID, project_id=PRJ_ID, data_class="PROMPT_TRACE", created_at="2026-12-23T00:00:00Z",
                  created_by=ACTOR, **data)


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def test_a_requested_run_without_model_or_settings_is_accepted(store):
    """AT-FR-DT-01 (owner decision 4): Before it starts a run may lack every one of the five (K2 creates it in REQUESTED at the lease, before
    negotiation, routing and the start request): the engine commits it, and the K5 write check (check_write, the
    engine's check of every core-entity write) accepts it in every state before the start acknowledgement."""
    from asmh.core.transitions import TransitionEngine
    eng = TransitionEngine(store, guards={}, effects={})
    rid = new_id("run")
    eng.create("execution_run", rid, project_id=PRJ_ID, actor=ACTOR, idempotency_key=rid,
               data=k5_run(TSK_ID, project_id=PRJ_ID))
    with store.read() as u:
        p = u.projections.get("execution_run", rid)
    assert p is not None and p.state == "REQUESTED" and not set(FIVE) & set(thaw(p.data))  # AT-FR-DT-01: POSITIVE requested-run-without-model-accepted
    for state in ("NEGOTIATING", "STARTING", "REJECTED"):
        check_write("execution_run", rid, state, 2, _run())


@pytest.mark.parametrize("state", ["RUNNING", "SUSPENDED", "RESUMING", "COMPLETED"])
def test_a_started_run_without_model_or_any_setting_is_refused(state):
    """AT-FR-DT-01 (owner decision 4): In a started state each one of the five is required: the engine's write check refuses a run record lacking
    any one; with all five it is accepted (the overlay's required-when rule, nothing else)."""
    rid = new_id("run")
    for drop in FIVE:
        data = _run(**{k: v for k, v in STARTED_FIELDS.items() if k != drop})
        with pytest.raises(EntitySchemaViolation, match=f"'{drop}' is a required property"):  # AT-FR-DT-01: NEGATIVE started-run-without-model-or-setting-refused
            check_write("execution_run", rid, state, 4, data)
    check_write("execution_run", rid, state, 4, _run(**STARTED_FIELDS))


def test_the_composed_plane_records_model_and_settings_when_the_run_starts(plat):
    """AT-FR-DT-01 (owner decision 4): On the production ControlPlane with the runtime path composed (a real runtime process): the run started through
    R01/R03 and the runtime's start acknowledgement (R04) carries all five in its RUNNING after-state, each from its
    source: the routed model (provider, model id, version), the runtime negotiated, the start request's policy bundle
    and context bundle digest, and the plane's configuration digest of the project; its REQUESTED version had none
    of model, config_digest and context_bundle_digest."""
    impl, run, _ = started(plat)
    rec = thaw(plat.proj("execution_run", run).data)
    assert plat.state("execution_run", run) == "RUNNING"
    assert rec["model"] == MODEL and all(rec["model"][k] for k in ("provider", "model_id", "model_version")) \
        and rec["context_bundle_digest"] == BUNDLE_DIGEST and rec["policy_bundle"] == POLICY_BUNDLE \
        and rec["config_digest"] == plat.cp.config_digest(plat.prj) \
        and rec["runtime"]["name"]  # AT-FR-DT-01: POSITIVE started-run-records-model-and-settings-on-the-composed-plane
    hist = plat.store.entity_history("execution_run", run)
    first = thaw(hist[0].data)
    assert hist[0].state == "REQUESTED" and not {"model", "config_digest", "context_bundle_digest"} & set(first)
    assert problems("execution_run", k5_record("execution_run", run, "RUNNING", hist[-1].version, rec)) == []


def test_a_run_with_no_recorded_start_is_refused_running_on_the_composed_plane(store):
    """AT-FR-DT-01 and AT-FR-MR-01 (owner decision 4): Negative on the production ControlPlane: the integration flow's stand-in fires R01, R03 and T04 (coupled R04)
    by hand, so nothing built a start request (no record:run_context, no routed model, no runtime, no policy
    bundle). The run may not become RUNNING: R04 (with T04) is refused by the K5 check, nothing committed: the run
    stays STARTING and the task LEASED."""
    p = IF.Platform(store)
    _, impl = IF.to_implementation(p)
    p.tick()
    t = p.proj("task", impl)
    run, tok = t.data["current_run_id"], t.data["lease_token"]
    p.fire("execution_run", run, "R01", IF.RUNTIME)
    p.fire("execution_run", run, "R03", IF.RUNTIME)
    with pytest.raises(EntitySchemaViolation, match="is a required property") as exc:  # AT-FR-DT-01: NEGATIVE composed-run-without-start-facts-not-running
        p.fire("task", impl, "T04", IF.RUNTIME, token=tok)
    assert "/: 'model' is a required property" in exc.value.extensions["issues"]  # AT-FR-MR-01: NEGATIVE started-run-without-a-model-refused
    assert p.state("execution_run", run) == "STARTING" and p.state("task", impl) == "LEASED"


def test_the_overlay_derives_from_the_frozen_schemas_and_refuses_a_moved_base():
    """The overlay applies only to the frozen text it names: a base whose `required` list differs (a moved base)
    is refused (fail closed), and the frozen schema files are unchanged by the derivation."""
    from asmh.schemas import k5
    from asmh.schemas.overlays import apply_schema_patch, core_overlay_patches, k5_with_overlays
    patches = core_overlay_patches("CR-0039.k5-required-when.json")
    run_patch = next(p for p in patches if p["base_schema"] == "entities/execution-run.schema.json")
    frozen = k5().schema("entities/execution-run.schema.json")
    assert set(FIVE) <= set(frozen["required"])                                       # the frozen file is unchanged
    derived = k5_with_overlays().schema(run_patch["overlay_key"])
    assert not set(FIVE) & set(derived["required"])
    moved = json.loads(json.dumps(frozen))
    moved["required"] = [r for r in moved["required"] if r != "model"]
    with pytest.raises(ValidationError, match="stale or misapplied"):
        apply_schema_patch(moved, run_patch)


# ------------------------------------------------------------------------------------------------ item 2
def _waiver(w, **changes):
    w.binds["release"]["rel_w"] = {"evidence_ids": [EV]}
    return w.svc.request(project_id=PRJ, kind="WAIVER", scope={"action": "waive", "target": "release/rel_w"},
                         binds=w.binds["release"]["rel_w"], subject=("release", "rel_w"), requested_by=SVC,
                         waiver={**WAIVER, **changes}, expires_in_s=3600)


def _k5(w, rid):
    p = w.state("waiver", rid)
    return k5_record("waiver", rid, p.state, p.version, p.data)


def test_a_waiver_refused_by_rule_records_the_rule_not_a_person(store):
    """AT-FR-DT-01 (owner decision 4): W02 rule branch (the waiver names a non-waivable item): the DENIED K5 record carries denial_rule
    non_waivable and decided_at, and no approver; it conforms to the overlay. A DENIED waiver with neither an
    approver nor a rule is refused, nothing committed."""
    w = World(store)
    rid = _waiver(w, items=["ARC-2"])
    rec = _k5(w, rid)
    assert rec["state"] == "DENIED" and rec["denial_rule"] == "non_waivable" and "approver" not in rec \
        and rec["decided_at"]  # AT-FR-DT-01: POSITIVE rule-refused-waiver-records-the-rule
    assert problems("waiver", rec) == []
    assert w.svc.record(rid, "waiver")["denial_rule"] == "non_waivable"          # the K5 view carries it too
    bare = {k: v for k, v in rec.items() if k != "denial_rule"}       # DENIED with neither a rule nor a person
    assert problems("waiver", bare) and problems("waiver", {**bare, "approver": H("wally")}) == []  # AT-FR-DT-01: NEGATIVE denied-waiver-without-approver-or-rule-refused
    # through the engine: the rule branch's W02 without its rule records nothing (the record would name no one)
    pend = new_id("apr")
    base = {k: v for k, v in thaw(w.state("waiver", rid).data).items() if k not in ("decided_at", "denial_rule")}
    w.engine.create("waiver", pend, project_id=PRJ, actor=SVC, idempotency_key=pend, data=base)
    p = w.state("waiver", pend)
    with pytest.raises(EntitySchemaViolation):
        w.engine.transition(Command("waiver", pend, "W02", p.version, SVC, "rule-without-rule", PRJ,
                                    data_patch={"decided_at": "2026-12-23T00:00:00Z"}))
    assert w.state("waiver", pend).state == "REQUESTED"


def test_a_waiver_refused_by_a_human_records_the_human(store):
    """AT-FR-DT-01 (owner decision 4): W02 human branch: the DENIED K5 record carries the human approver and decided_at and no rule."""
    w = World(store)
    rid = _waiver(w)
    w.svc.deny(rid, H("wally"), machine="waiver")
    rec = _k5(w, rid)
    assert rec["state"] == "DENIED" and rec["approver"] == H("wally") and "denial_rule" not in rec \
        and rec["decided_at"]  # AT-FR-DT-01: POSITIVE human-refused-waiver-records-the-human
    assert problems("waiver", rec) == []


def test_a_rule_is_never_recorded_beside_a_person_on_an_approval_or_in_another_state(store):
    """The rule replaces the person only on a DENIED WAIVER: beside an approver, on an APPROVAL record or on an
    ACTIVE/REQUESTED waiver a denial_rule is refused by the overlay; a rule-branch W02 command that names an
    approver, and a human-branch W02 command that names a rule, are refused by the W02 guard (nothing committed)."""
    w = World(store)
    rid = _waiver(w, items=["ARC-2"])
    rec = _k5(w, rid)
    assert problems("waiver", {**rec, "approver": H("wally")})                       # rule AND a person
    assert problems("waiver", {**rec, "state": "REQUESTED"})                         # not decided
    human = _waiver(w)
    w.svc.deny(human, H("wally"), machine="waiver")
    assert problems("waiver", {**_k5(w, human), "denial_rule": "non_waivable"})
    appr = {k: v for k, v in rec.items() if k != "waiver"}
    assert problems("approval", {**appr, "record_type": "APPROVAL", "kind": "ASK"})   # a rule on an approval
    # the W02 guard: the rule branch never records a person, the human branch never records a rule
    forged = _waiver(w)                                                          # every item waivable
    p = w.state("waiver", forged)
    with guard_fails("rule"):
        w.engine.transition(Command("waiver", forged, "W02", p.version, H("wally"), "human-with-rule", PRJ,
                                    data_patch={"decided_at": "2026-12-23T00:00:00Z",
                                                "denial_rule": "non_waivable"},
                                    guard_inputs={"approver": "wally", "session": True}))
    # a REQUESTED waiver naming a non-waivable item (written directly: the service denies such a request at once)
    pend = new_id("apr")
    base = thaw(w.state("waiver", forged).data)
    w.engine.create("waiver", pend, project_id=PRJ, actor=SVC, idempotency_key=pend,
                    data={**base, "waiver": {**base["waiver"], "items": ["ARC-2"]}})
    p = w.state("waiver", pend)
    with guard_fails("rule"):
        w.engine.transition(Command("waiver", pend, "W02", p.version, SVC, "rule-with-person", PRJ,
                                    data_patch={"decided_at": "2026-12-23T00:00:00Z", "approver": H("wally")}))
    assert w.state("waiver", forged).state == "REQUESTED" and w.state("waiver", pend).state == "REQUESTED"
    # the same rule-branch command without a person is the rule's denial
    w.engine.transition(Command("waiver", pend, "W02", p.version, SVC, "rule-only", PRJ,
                                data_patch={"decided_at": "2026-12-23T00:00:00Z", "denial_rule": "non_waivable"}))
    assert w.state("waiver", pend).state == "DENIED" and problems("waiver", _k5(w, pend)) == []


# ------------------------------------------------------------------------------------------------ trust anchor
@pytest.fixture
def overlay_source(monkeypatch):
    """Replace what the schema loader reads as the overlay's runtime copy (asmh/core/overlays/CR-0039...) for one
    probe; the loader's and the entity check's caches are cleared before and after."""
    import asmh.schemas.overlays as O
    from asmh.core import entities as E
    real = O.read_core_overlay

    def use(fn):
        monkeypatch.setattr(O, "read_core_overlay", lambda name: fn(real(name)) if name.startswith("CR-0039") else real(name))
        O.k5_with_overlays.cache_clear()
        E.k5_properties.cache_clear()
    yield use
    monkeypatch.setattr(O, "read_core_overlay", real)
    O.k5_with_overlays.cache_clear()
    E.k5_properties.cache_clear()


def _absent(ov):
    raise FileNotFoundError("CR-0039.k5-required-when.json")


def _older(ov):
    # an older copy of the set: only the approval patch (the run patch not yet there)
    return {**ov, "patches": [p for p in ov["patches"] if p["base_schema"] != "entities/execution-run.schema.json"]}


def _stale_base(ov):
    # a copy written against another frozen base (its `from` text is not the frozen schema's)
    out = json.loads(json.dumps(ov))
    out["patches"][0]["operations"][0]["from"] = out["patches"][0]["operations"][0]["from"][:-1]
    return out


@pytest.mark.parametrize("probe,raised,text", [
    (_absent, FileNotFoundError, "CR-0039"),
    (lambda ov: {}, ValidationError, "not a K5 patch-overlay set"),
    (_older, ValidationError, "unknown K5 schema 'entities/execution-run.cr-0039.schema.json'"),
    (_stale_base, ValidationError, "stale or misapplied overlay")], ids=["absent", "empty", "older-copy", "stale-base"])
def test_trust_anchor_a_missing_empty_older_or_stale_overlay_fails_closed(overlay_source, probe, raised, text):
    """ABSENT, EMPTY, OLDER COPY (a set without the run patch) and a copy against another base: the engine's write
    check never falls back to the frozen schema or to no check: a conforming run write raises, naming why."""
    overlay_source(probe)
    with pytest.raises(raised, match=text):
        check_write("execution_run", new_id("run"), "RUNNING", 4, _run(**STARTED_FIELDS))


def test_trust_anchor_every_path_decides_a_waiver_with_the_same_overlay(store):
    """ALTERNATE PATH: the engine's write check, B's approval-record check (policy ApprovalService) and D's waiver
    record check (gates.validate_waiver_record) decide a rule-denied waiver and a DENIED waiver with no one alike."""
    from asmh.gates.api import validate_waiver_record
    from asmh.policy.approvals import _check_k5
    w = World(store)
    rec = _k5(w, _waiver(w, items=["ARC-2"]))
    bare = {k: v for k, v in rec.items() if k != "denial_rule"}
    assert problems("waiver", rec) == []
    validate_waiver_record(rec)
    _check_k5(rec)
    assert problems("waiver", bare)
    with pytest.raises(Exception):
        validate_waiver_record(bare)
    with pytest.raises(ValidationError):
        _check_k5(bare)
