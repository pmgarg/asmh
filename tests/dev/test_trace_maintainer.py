"""S1.12.1 / SR-11 / P10: the trace maintainer keeps realises (design record), verifies (signed CURRENT PASS
evidence) and implements (verified commit -> interfaces of the evidence's obligation; builder proposals) links in
step, proposed by the deriver and validated by the trace validator, so the trace report can reach COMPLETE, and goes
INCOMPLETE again as soon as evidence is revoked or a node changes."""
from __future__ import annotations

import dataclasses

import pytest

from asmh.core.api import ReadView, record_digest, thaw
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine
from asmh.thread.api import (EvidenceStore, TraceMaintainer, evidence_node_versions, project_trace_report,
                             proposal_committers, sign_revocation)
from tests.dev.test_evidence import COMMIT, CURRENT, PRJ, REQ, record, signer, verifier, producer  # noqa: F401
from tests.dev.k5_fixtures import k5_entity, k5_requirement, k5_task

AT = "2026-12-13T00:00:00.000Z"
AC1, AC2 = f"{REQ}.AC1", f"{REQ}.AC2"
SVC = {"id": "asmh-control-plane", "kind": "service"}
CTRL = "asmh-verification-controller"


class World:
    def __init__(self, store, ev_store, criteria=(AC1,), observe=True):
        self.store, self.ev = store, ev_store
        self.engine = TransitionEngine(store, guards={}, effects={})
        self.engine.create("requirement", REQ, project_id=PRJ, actor=SVC, idempotency_key="c",
                           data=k5_requirement(**{"criteria": list(criteria), "version": 2}))
        with store.transaction() as u:
            cur = u.projections.get("requirement", REQ)
            self.engine._write_entity(u, Command("requirement", REQ, "", 1, SVC, "", PRJ), "requirement", REQ,
                                      "APPROVED", k5_entity("requirement", cur.data, "APPROVED"), 1, causation_id=None, note="fixture state")
        self.design = {"interfaces": [{"id": "IF-SUBMIT", "kind": "API_OPERATION", "realises": [AC1]},
                                      {"id": "IF-LIST", "kind": "API_OPERATION", "realises": [AC2]}],
                       "test_obligations": [{"id": "TO-1", "interfaces": ["IF-SUBMIT"], "criteria": [AC1], "tier": 2}]}
        self.baselines = {COMMIT}
        self._tasks: list = []
        if observe:
            self.observe(record()["id"], "TO-1")
        self.cv = CURRENT
        # the phase 1 derivation and STRUCTURAL_ONLY fallback; phase 2 is tests/dev/test_p2_trace.py and test_p2_lane_b_composed.py
        self.m = TraceMaintainer(self.engine, phase=1, current_of=self.current_of, evidence_store_of=lambda pid: self.ev,
                                 current_versions=lambda view, pid: self.cv, design_of=lambda view, pid: self.design,
                                 clock=lambda: AT)

    def observe(self, eid, ob, *, candidate=COMMIT, by=CTRL, channel="CONTROLLER_OBSERVED", task_id=None):
        """The verification controller's committed observation on the build task (task.data.obligation_set)."""
        tid = task_id or "tsk_01J0000000000000000000000" + str(len(self._tasks) + 1)
        self._tasks.append(tid)
        data = {"project_id": PRJ, "kind": "IMPLEMENTATION",
                "obligation_set": {"by": by, "candidate": candidate, "expected": [],
                                   "observed": [{"obligation_id": ob, "evidence_id": eid, "outcome": "PASS",
                                                 "current": True, "channel": channel, "candidate": candidate}]}}
        self.engine.create("task", tid, project_id=PRJ, actor=SVC, idempotency_key=f"t{tid}", data=k5_task(**(data or {})))

    def current_of(self, view, pid):
        """Stand-in for WS-A trace_node_versions(view, pid, extra=evidence_node_versions(...))."""
        reqs = {r.entity_id: thaw(r.data) for r in view.projections("requirement") if r.data.get("project_id") == pid}
        ifaces = {i["id"]: i for i in self.design["interfaces"]}
        extra = evidence_node_versions(self.ev, self.cv)

        def cur(t, i):
            if t == "CRITERION":
                d = reqs.get(i.split(".", 1)[0])
                return str(d.get("version", 1)) if d and i in d["criteria"] else None
            if t == "INTERFACE":
                return record_digest(ifaces[i]) if i in ifaces else None
            if t == "COMMIT":
                return i if i in self.baselines else None
            return extra(t, i)
        return cur

    def report(self):
        with self.store.read() as u:
            v = ReadView(u)
            return project_trace_report(v, PRJ, self.current_of(v, PRJ), phase=1)


@pytest.fixture(params=["memory", "sqlite"])
def w(request, tmp_path, producer, verifier):  # noqa: F811
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    yield World(s, ev)
    ev.close()
    s.close()


def test_one_round_derives_validates_and_completes_the_report(w):
    assert w.report()["verdict"] == "INCOMPLETE"
    acts = w.m.step(PRJ)
    edges = sorted(a["edge"] for a in acts if a["action"] == "proposed")
    assert edges == ["implements", "realises", "verifies"]
    assert all(a["status"] == "VALIDATED" for a in acts if a["action"] == "validated")
    r = w.report()
    assert r["verdict"] == "COMPLETE", r
    assert w.m.step(PRJ) == []                                            # idempotent: nothing more to do


def test_links_are_proposed_by_the_deriver_and_validated_by_the_validator(w):
    w.m.step(PRJ)
    with w.store.read() as u:
        links = [thaw(p.data) for p in u.projections.list("record:trace_link")]
    assert links and all(lk["produced_by"]["principal"]["id"] == "asmh-trace-deriver" for lk in links)
    assert all(lk["validation"]["by"]["id"] == CTRL for lk in links)
    v = {lk["edge"]: lk for lk in links}["verifies"]
    assert v["validation"]["assurance"]["behavioural"] == "PASS" and v["evidence"][0]["method"] == "TEST_RESULT"


def test_each_missing_source_leaves_the_report_incomplete(w, tmp_path, verifier):  # noqa: F811
    w.baselines = set()                                                   # commit not in a verified baseline
    w.m.step(PRJ)
    assert w.report()["unimplemented_interfaces"] == ["IF-SUBMIT"]
    w2 = World(InMemoryStateStore(), EvidenceStore(tmp_path / "e2.sqlite", verifier, project_id=PRJ))
    w2.m.step(PRJ)                                                        # no evidence at all
    r = w2.report()
    assert r["criteria_without_behavioural_evidence"] == [AC1] and r["unimplemented_interfaces"] == ["IF-SUBMIT"]
    w3 = World(InMemoryStateStore(), w.ev)
    w3.cv = None                                                          # no current versions composed
    w3.m.step(PRJ)
    assert w3.report()["verdict"] == "INCOMPLETE"


def test_fail_or_stale_evidence_never_verifies(w, producer):  # noqa: F811
    w.ev.append_evidence(producer.produce(record(id="evd_01J00000000000000000000009",
                                                 subject={**record()["subject"], "requirement": {
                                                     "id": REQ, "version": 2, "criterion_id": AC1}},
                                                 result={"outcome": "FAIL", "details": "0/3",
                                                         "logs_digest": "sha256:" + "6" * 64, "gaps": []})))
    w.cv = dataclasses.replace(CURRENT, environment_digest="sha256:" + "9" * 64)   # PASS evidence now STALE
    w.m.step(PRJ)
    assert w.report()["criteria_without_behavioural_evidence"] == [AC1]


def test_revocation_and_node_changes_make_the_report_incomplete_again(w, signer):  # noqa: F811
    w.m.step(PRJ)
    assert w.report()["verdict"] == "COMPLETE"
    w.ev.append_revocation(sign_revocation(signer, CTRL, record()["id"], "VERIFIER_DEFECT",
                                           {"id": CTRL, "kind": "service"}))
    assert w.report()["criteria_without_behavioural_evidence"] == [AC1]
    w.design["interfaces"][0]["signature"] = {"method": "POST"}            # the interface changed
    acts = w.m.step(PRJ)
    assert {a["edge"] for a in acts if a["action"] == "proposed"} == {"realises"}   # re-derived at the new version
    r = w.report()                                     # the revoked evidence cannot verify or implement it again
    assert r["criteria_without_behavioural_evidence"] == [AC1] and r["unimplemented_interfaces"] == ["IF-SUBMIT"]


def test_other_approved_criteria_stay_uncovered(tmp_path, producer, verifier):  # noqa: F811
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    w = World(InMemoryStateStore(), ev, criteria=(AC1, AC2))
    w.m.step(PRJ)
    r = w.report()
    assert r["verdict"] == "INCOMPLETE" and r["criteria_without_behavioural_evidence"] == [AC2]
    assert r["unimplemented_interfaces"] == ["IF-LIST"]


@pytest.mark.parametrize("bad", [{"by": "builder-1"}, {"channel": "CANDIDATE_REPORTED"}, {"candidate": "b" * 40},
                                 None])
def test_implements_comes_only_from_the_controllers_observation_of_that_candidate(
        tmp_path, producer, verifier, bad):  # noqa: F811
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    assert "obligation_id" not in ev.all_evidence()[0]                   # D's records do not name the obligation
    w = World(InMemoryStateStore(), ev, observe=False)
    if bad is not None:
        w.observe(record()["id"], "TO-1", **bad)
    w.m.step(PRJ)
    r = w.report()
    assert r["unimplemented_interfaces"] == ["IF-SUBMIT"] and r["criteria_without_behavioural_evidence"] == []
    w.observe(record()["id"], "TO-1")                                     # the controller's own observation
    w.m.step(PRJ)
    assert w.report()["verdict"] == "COMPLETE"


def test_builder_implements_proposal_is_validated_structurally(w):
    from types import SimpleNamespace as NS
    run = "run_01J00000000000000000000001"
    lk = {"artifact_type": "TraceLink", "schema_version": "1.0.0-draft.3", "project_id": PRJ, "version": 1,
          "created_at": AT, "produced_by": {"principal": {"id": run, "kind": "agent_role"}, "run_id": run},
          "link_id": "art_01J00000000000000000000077", "from": {"type": "COMMIT", "id": COMMIT, "version": COMMIT},
          "to": {"type": "INTERFACE", "id": "IF-LIST", "version": record_digest(w.design["interfaces"][1])},
          "edge": "implements", "origin": "AGENT_PROPOSED",
          "artifact_version": {"source_commit": COMMIT, "artifact_digest": "sha256:" + "1" * 64},
          "evidence": [{"method": "EXPLICIT_ANNOTATION", "ref": "src/app.py:list_expenses"}],
          "validation": {"status": "PROPOSED"}}
    c = proposal_committers(w.engine, current_of=w.current_of, clock=lambda: AT)["trace_link.propose"]
    c(NS(run=NS(run_id=run, project_id=PRJ), task={"id": "tsk_01J00000000000000000000001"}, body={"link": lk},
         idempotency_key="k"))
    acts = w.m.step(PRJ)
    assert {"action": "validated", "edge": "implements", "link_id": lk["link_id"], "status": "VALIDATED"} in acts


def _ev(n, crit, **over):
    r = record(id=f"evd_01J0000000000000000000010{n}")
    return record(id=r["id"], subject={**r["subject"], "requirement": {"id": REQ, "version": 2, "criterion_id": crit}},
                  **over)


def test_one_obligation_with_a_record_per_criterion_verifies_every_criterion(tmp_path, producer, verifier):  # noqa: F811
    """Several records share one obligation, each about its own criterion (D's per-criterion emission)."""
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    recs = [_ev(1, AC1), _ev(2, AC2)]
    for r in recs:
        ev.append_evidence(producer.produce(r))
    w = World(InMemoryStateStore(), ev, criteria=(AC1, AC2), observe=False)
    w.design["test_obligations"] = [{"id": "TO-1", "interfaces": ["IF-SUBMIT", "IF-LIST"], "criteria": [AC1, AC2],
                                     "tier": 2}]
    for r in recs:
        w.observe(r["id"], "TO-1")
    w.m.step(PRJ)
    r = w.report()
    assert r["verdict"] == "COMPLETE", r
    w2 = World(InMemoryStateStore(), ev, criteria=(AC1, AC2), observe=False)
    w2.design = w.design
    w2.observe(recs[0]["id"], "TO-1")               # only one record observed: verifies still per record,
    w2.m.step(PRJ)                                  # implements from the one observation covers both interfaces
    assert w2.report()["verdict"] == "COMPLETE"


def test_a_controller_observed_tier1_record_covers_a_cli_only_criterion(tmp_path, producer, verifier):  # noqa: F811
    """CR-0018: a CLI-only criterion verified by the product-validation journey, tier 1, at the verified commit."""
    cli = _ev(3, AC2, test_suite={"tier": 1, "suite_id": "protected-ac1", "digest": record()["test_suite"]["digest"]})
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    ev.append_evidence(producer.produce(cli))
    w = World(InMemoryStateStore(), ev, criteria=(AC1, AC2))
    w.design["interfaces"][1] = {"id": "IF-LIST", "kind": "CLI_COMMAND", "realises": [AC2]}
    w.design["test_obligations"].append({"id": "TO-CLI", "interfaces": ["IF-LIST"], "criteria": [AC2], "tier": 1})
    w.observe(cli["id"], "TO-CLI")
    w.m.step(PRJ)
    assert w.report()["verdict"] == "COMPLETE"
    # bound to another commit than the one in force (e.g. a merge commit nobody verified): neither link
    other = record(id="evd_01J00000000000000000000104", subject={**cli["subject"], "source_commit": "b" * 40},
                   test_suite=cli["test_suite"])
    ev2 = EvidenceStore(tmp_path / "ev2.sqlite", verifier, project_id=PRJ)
    ev2.append_evidence(producer.produce(record()))
    ev2.append_evidence(producer.produce(other))
    w2 = World(InMemoryStateStore(), ev2, criteria=(AC1, AC2))
    w2.design = w.design
    w2.observe(other["id"], "TO-CLI", candidate="b" * 40)
    w2.m.step(PRJ)
    r2 = w2.report()
    assert r2["criteria_without_behavioural_evidence"] == [AC2] and r2["unimplemented_interfaces"] == ["IF-LIST"]


@pytest.mark.parametrize("claim", [None, "sha256:" + "c" * 64])
def test_a_record_without_the_launch_configuration_its_obligation_requires_links_nothing(
        tmp_path, producer, verifier, claim):  # noqa: F811
    """CR-0020: TO-1 is now configured (its tests may set PORT). When the controller observed the record for a test
    that required a configuration, a record binding none (a default-launch record) counts neither for the criterion
    nor for the interfaces; with no configuration named (absent = the default launch) it is TO-1's default case, which
    never counts on its own (no vacuous pass: no record from a configuration setting PORT)."""
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    w = World(InMemoryStateStore(), ev, observe=False)
    w.design["test_obligations"][0]["launch_settings"] = ["PORT"]
    w.observe(record()["id"], "TO-1")
    if claim is not None:
        with w.store.transaction() as u:                 # the controller's observation names the configuration
            t = u.projections.get("task", w._tasks[-1])
        d = thaw(t.data)
        d["obligation_set"]["observed"][0]["launch_configuration_digest"] = claim
        w2 = World(InMemoryStateStore(), ev, observe=False)
        w2.design = w.design
        w2.engine.create("task", "tsk_01J00000000000000000000099", project_id=PRJ, actor=SVC, idempotency_key="x",
                         data=k5_task(**(d or {})))
        w = w2
    w.m.step(PRJ)
    r = w.report()
    assert r["criteria_without_behavioural_evidence"] == [AC1] and r["unimplemented_interfaces"] == ["IF-SUBMIT"]


def test_a_configured_obligation_links_once_a_record_from_its_configuration_is_observed(tmp_path, producer, verifier):  # noqa: F811
    from asmh.thread.api import launch_configuration_digest
    settings = {"PORT": "8081"}
    d = launch_configuration_digest(settings)
    conf = record(id="evd_01J00000000000000000000201")
    conf["launch_configuration_digest"] = d
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))                   # the default case
    ev.append_evidence(producer.produce(conf))
    w = World(InMemoryStateStore(), ev, observe=False)
    w.design["test_obligations"][0]["launch_settings"] = ["PORT"]
    w.observe(record()["id"], "TO-1")
    w.m.step(PRJ)
    assert w.report()["verdict"] == "INCOMPLETE"                     # default case alone: no vacuous pass
    w.observe(conf["id"], "TO-1")
    with w.store.transaction() as u:
        t = thaw(u.projections.get("task", w._tasks[-1]).data)
    t["obligation_set"]["observed"][0].update(launch_configuration_digest=d, launch_settings=settings)
    w2 = World(InMemoryStateStore(), ev, observe=False)
    w2.design = w.design
    w2.observe(record()["id"], "TO-1")
    w2.engine.create("task", "tsk_01J00000000000000000000098", project_id=PRJ, actor=SVC, idempotency_key="y", data=k5_task(**(t or {})))
    w2.m.step(PRJ)
    assert w2.report()["verdict"] == "COMPLETE"


@pytest.mark.parametrize("journey", ["none", "fail", "unobserved"])
def test_a_cli_interface_without_an_observed_pass_journey_record_gets_no_implements(
        tmp_path, producer, verifier, journey):  # noqa: F811
    """CR-0018 CLI-only: IF-LIST (CLI_COMMAND) is implemented only through a PASS journey record the controller
    observed for its tier 1 obligation; no record, a FAIL record, or a record with no observation gives none."""
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    w = World(InMemoryStateStore(), ev, criteria=(AC1, AC2))
    w.design["interfaces"][1] = {"id": "IF-LIST", "kind": "CLI_COMMAND", "realises": [AC2]}
    w.design["test_obligations"].append({"id": "TO-CLI", "interfaces": ["IF-LIST"], "criteria": [AC2], "tier": 1})
    if journey != "none":
        cli = _ev(5, AC2, test_suite={"tier": 1, "suite_id": "protected-ac1", "digest": record()["test_suite"]["digest"]})
        if journey == "fail":
            cli["result"] = {"outcome": "FAIL", "details": "0/1", "logs_digest": "sha256:" + "6" * 64, "gaps": []}
        ev.append_evidence(producer.produce(cli))
        if journey == "fail":
            w.observe(cli["id"], "TO-CLI")
    w.m.step(PRJ)
    assert "IF-LIST" in w.report()["unimplemented_interfaces"]


def test_a_side_effect_obligation_links_only_through_a_controller_disk_record(tmp_path, producer, verifier):  # noqa: F811
    """CR-0022: TO-1's contract declares side effects. A record of a test without a disk expectation never links on
    its own; a record whose test had a disk expectation and whose observation's disk_observation recomputes to the
    signed digest links criterion and interface; a tampered diff links nothing."""
    from asmh.core.api import record_digest
    from asmh.thread.api import disk_observation_digest
    exp = record_digest({"scope": "working_directory", "start": "empty", "created": ["out/*"]})
    t1 = {"observes": "final_state", "source": "microvm_guest_agent", "test_digest": "sha256:" + "1" * 64,
          "start_digest": "sha256:" + "2" * 64, "end_digest": "sha256:" + "3" * 64,
          "created": [{"path": "out/a.json", "type": "file", "size": 2, "sha256": "ab" * 32}], "changed": [],
          "removed": [], "complete": True, "problems": []}
    disk = record(id="evd_01J00000000000000000000301")
    diff = {"evidence_id": disk["id"], "candidate": disk["subject"]["source_commit"], "obligation_id": "TO-1",
            "disk_expectation_digest": exp, "complete": True, "tests": [t1]}
    got = disk_observation_digest(diff)
    disk.update(disk_expectation_digest=exp, disk_observation_digest=got,
                disk_snapshots=[{k: t1[k] for k in ("test_digest", "start_digest", "end_digest")}])
    ev = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    ev.append_evidence(producer.produce(record()))
    ev.append_evidence(producer.produce(disk))

    def world(observation_diff):
        w = World(InMemoryStateStore(), ev, observe=False)
        w.design["test_obligations"][0].setdefault("contract", {}).setdefault("expected", {})["side_effects"] = \
            ["writes out/a.json"]
        w.observe(record()["id"], "TO-1")
        if observation_diff is not None:
            w.observe(disk["id"], "TO-1")
            with w.store.transaction() as u:
                t = thaw(u.projections.get("task", w._tasks[-1]).data)
            t["obligation_set"]["observed"][0].update(disk_expectation_digest=exp, disk_observation_digest=got,
                                                      disk_observation=observation_diff)
            w2 = World(InMemoryStateStore(), ev, observe=False)
            w2.design = w.design
            w2.observe(record()["id"], "TO-1")
            w2.engine.create("task", "tsk_01J00000000000000000000097", project_id=PRJ, actor=SVC,
                             idempotency_key="z", data=k5_task(**(t or {})))
            w = w2
        w.m.step(PRJ)
        return w.report()
    r = world(None)
    assert r["verdict"] == "INCOMPLETE" and r["unimplemented_interfaces"] == ["IF-SUBMIT"]
    assert world(diff)["verdict"] == "COMPLETE"
    assert world({**diff, "complete": False})["unimplemented_interfaces"] == ["IF-SUBMIT"]     # tampered/incomplete


def test_a_step_and_a_query_make_the_node_resolver_once_whatever_the_number_of_links(w):
    """Rehearsal of the protected run, 2026-12-27: making the resolver reads (and, under per-project encryption, decrypts) the project's
    requirements, design, suites and builds. Made again for each end of each link, one step over a small product's links took minutes."""
    made = []

    def counted(view, pid):
        made.append(pid)
        return w.current_of(view, pid)
    w.m.current_of = counted
    actions = w.m.step(PRJ)
    assert len([a for a in actions if a["action"] == "validated"]) > 1 and len(made) == 2       # the plan, then all its links at once
    del made[:]
    graph = w.m._graph(PRJ)
    assert len(graph.links(PRJ, statuses=("VALIDATED",))) > 1 and len(made) == 1
    # and what one view answers is still what a node is now: a requirement that moved on makes its links stale
    link = next(lk for lk in graph.links(PRJ) if lk["from"]["type"] == "INTERFACE")
    frozen = graph.as_of_now([link])
    w.design["interfaces"].clear()
    assert frozen.status(link) == "VALIDATED" and graph.status(link) == "STALE"
    assert link["link_id"] not in {x["link_id"] for x in graph.links(PRJ)}
