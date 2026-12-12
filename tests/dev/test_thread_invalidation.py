"""C18.thread invalidation hooks for the replanner (S1.2.5 integration, owned by B): T20's in-transaction effect
evidence.mark_stale and the trace impact provider over the transaction's own view."""
from __future__ import annotations

from types import SimpleNamespace

from asmh.core.transitions import ReadView
from asmh.thread.api import evidence_current_signed, mark_stale, thread_effects, trace_impact
from tests.dev.test_evidence_guard import E1, ob, store, task  # noqa: F401
from tests.dev.test_evidence import CURRENT, producer, signer, verifier  # noqa: F401
from tests.dev.test_trace_graph import COMMIT, DIGEST, PRJ, chain, g, link  # noqa: F401


class Ctx:
    def __init__(self, data, machine="task", entity_id="tsk_1"):
        self.machine, self.entity_id, self.event_id = machine, entity_id, "evt_01J00000000000000000000009"
        self.command = SimpleNamespace(transition_id="T20")
        self.patched = {}
        self.view = SimpleNamespace(projection=lambda m, i: SimpleNamespace(data=data) if data is not None else None)

    def patch(self, **kw):
        self.patched.update(kw)


def test_mark_stale_makes_the_old_evidence_unusable_for_t12(store):  # noqa: F811
    t = task([ob(E1)])
    assert evidence_current_signed(t, store, CURRENT)[0]
    ctx = Ctx(t)
    mark_stale(ctx)
    assert ctx.patched["evidence_stale"] == {"by_event": ctx.event_id, "transition": "T20", "evidence_ids": [E1]}
    after = {**t, **ctx.patched}
    assert all(o["current"] is False for o in after["obligation_set"]["observed"])
    ok, why = evidence_current_signed(after, store, CURRENT)
    assert not ok and "no current controller-observed evidence" in why
    again = Ctx(after)
    mark_stale(again)                                                    # idempotent
    assert again.patched["obligation_set"] == after["obligation_set"]


def test_mark_stale_on_a_task_without_obligations_only_notes_it():
    ctx = Ctx({"kind": "IMPLEMENTATION"})
    mark_stale(ctx)
    assert set(ctx.patched) == {"evidence_stale"}
    assert thread_effects() == {"evidence.mark_stale": mark_stale}


def test_trace_impact_reads_the_view_and_follows_old_version_links(g):  # noqa: F811
    chain(g)
    with g.store.read() as u:
        view = ReadView(u)
        hit = trace_impact(view, PRJ, {"type": "REQUIREMENT", "id": "req_1", "version": "3"})   # new version
        assert {("CRITERION", "req_1.AC1"), ("INTERFACE", "if_pay"), ("COMMIT", COMMIT), ("ARTIFACT", DIGEST),
                ("TEST", "t_pay")} <= {(n["type"], n["id"]) for n in hit}
        assert ("REQUIREMENT", "req_1") not in {(n["type"], n["id"]) for n in hit}
        assert trace_impact(view, "prj_01J00000000000000000000077", {"type": "REQUIREMENT", "id": "req_1"}) == []


def test_rejected_links_are_not_followed(g):  # noqa: F811
    lk = link("rj", ("TEST", "t_pay", "1"), "verifies", ("REQUIREMENT", "req_2", "1"))
    g.propose(lk, actor=lk["produced_by"]["principal"], idempotency_key=lk["link_id"])
    with g.store.read() as u:
        assert {"type": "TEST", "id": "t_pay"} in trace_impact(ReadView(u), PRJ, {"type": "REQUIREMENT", "id": "req_2"})
    r = g.validate(lk["link_id"], by={"id": "asmh-verification-controller", "kind": "service"},
                   at="2026-12-12T00:00:00.000Z", assurance={"semantic": "FAIL", "behavioural": "FAIL",
                                                             "release_bound": "FAIL"})
    assert r["validation"]["status"] == "REJECTED"
    with g.store.read() as u:
        assert trace_impact(ReadView(u), PRJ, {"type": "REQUIREMENT", "id": "req_2"}) == []
