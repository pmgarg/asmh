"""E07-IR03 (reviewer, 1 January 2027): the person was shown records that name the approval (`related`), and the signed digest left them out.
Nothing is shown now that the signature does not cover, and a signature holds only for facts that still stand in the store."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import Conflict, PolicyDenied, new_id, thaw
from asmh.evals.approval_review import packet_digest, verify_decision
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev import test_integration_flow as F
from tests.dev.test_e07_signed_escalation import _signed, ask, w  # noqa: F401 (fixtures)

ONE, TWO = new_id("art"), new_id("art")
WHY = "the agent asks: may the product delete files the user did not name?"


def _context(ask, why: str, rid: str = ONE) -> None:
    """A record of the plane that names the approval, as the consultation or the capability gap an escalation belongs to."""
    cur = ask.p.proj("record:question_context", rid)
    ask.p.cp.engine.put_record("question_context", rid, {"approval": ask.rid, "reason": why}, project_id=ask.p.prj, actor=F.SVC,
                               idempotency_key=f"{rid}:{why}", expected_version=cur.version if cur is not None else 0)


def _shown(ask) -> dict:
    ask.port.decide(ask.record())
    return json.loads((ask.dir / "packet.json").read_text())


def _put(ask, signed: dict) -> str:
    (ask.dir / "decision.json").write_text(json.dumps(signed))
    ask.port.decide(ask.record())
    return ask.record()["state"]


def _leaves(x, at=()):
    for k, v in (x.items() if isinstance(x, dict) else enumerate(x)):
        if isinstance(v, (dict, list)) and v:
            yield from _leaves(v, (*at, k))
        else:
            yield (*at, k)


def test_every_value_of_the_packet_is_covered_by_the_signature(ask):  # noqa: F811
    _context(ask, WHY)
    packet = _shown(ask)
    assert packet["related"][f"record:question_context/{ONE}"]["reason"] == WHY
    good, leaves = _signed(packet, ask.cred), list(_leaves(packet))
    assert verify_decision(good, packet, ask.port.trust)["verdict"] == "APPROVE"
    assert ("related", f"record:question_context/{ONE}", "reason") in leaves and {k for k, *_ in leaves} == set(packet)
    for at in leaves:
        other = copy.deepcopy(packet)
        part = other
        for k in at[:-1]:
            part = part[k]
        part[at[-1]] = "something else"
        assert packet_digest(other) != packet_digest(packet), at
        with pytest.raises(PolicyDenied):
            verify_decision(good, other, ask.port.trust)
    for k in packet:                                                # left out, not only altered
        with pytest.raises((PolicyDenied, KeyError)):
            verify_decision(good, {x: v for x, v in packet.items() if x != k}, ask.port.trust)


@pytest.mark.parametrize("verdict", ["APPROVE", "DENY"])
def test_a_signature_over_a_reason_that_changed_since_is_refused_and_the_new_reason_is_put(ask, verdict):  # noqa: F811
    _context(ask, WHY)
    signed = _signed(_shown(ask), ask.cred, verdict)
    _context(ask, "the agent asks: may the product delete every file?")          # after the packet was made and signed
    assert _put(ask, signed) == "REQUESTED" and len(ask.port.refused) == 1
    assert "has changed since" in ask.port.refused[0]["reason"] and f"related.record:question_context/{ONE}" in ask.port.refused[0]["reason"]
    now = json.loads((ask.dir / "packet.json").read_text())                      # at once, not after another round
    assert now["related"][f"record:question_context/{ONE}"]["reason"] == "the agent asks: may the product delete every file?"
    assert _put(ask, signed) == "REQUESTED"                                      # the old signature answers the new packet neither
    assert _put(ask, _signed(now, ask.cred, verdict)) == {"APPROVE": "GRANTED", "DENY": "DENIED"}[verdict], ask.port.refused


def test_a_record_that_names_the_approval_later_or_no_longer_is_a_change_too(ask):  # noqa: F811
    signed = _signed(_shown(ask), ask.cred)
    _context(ask, WHY)
    assert _put(ask, signed) == "REQUESTED"
    signed = _signed(_shown(ask), ask.cred)
    _context(ask, WHY, TWO)
    assert _put(ask, signed) == "REQUESTED" and TWO in ask.port.refused[-1]["reason"] and ONE not in ask.port.refused[-1]["reason"]
    assert _put(ask, _signed(_shown(ask), ask.cred)) == "GRANTED", ask.port.refused


def test_the_record_under_review_itself_must_still_be_the_one_that_was_shown(w, tmp_path):  # noqa: F811
    rid, who = w.ask("k"), w.answer.__closure__
    port = next(c.cell_contents for c in who if hasattr(c.cell_contents, "sign"))
    rec = lambda: {**thaw(w.p.proj("approval", rid).data), "id": rid, "state": w.p.proj("approval", rid).state}       # noqa: E731
    port.port.decide(rec())
    port.sign(rid, "APPROVE")
    wait = w.p.proj("record:persistent_wait", thaw(w.p.proj("approval", rid).data)["subject"]["id"])
    data = thaw(wait.data)
    w.p.cp.engine.put_record("persistent_wait", wait.entity_id, {**data, "escalation": {**data["escalation"], "reason": "another question"}},
                             project_id=w.p.prj, actor=F.SVC, idempotency_key="changed", expected_version=wait.version)
    port.port.decide(rec())
    assert rec()["state"] == "REQUESTED" and "has changed since" in port.port.refused[0]["reason"] and w.held()


def test_an_unchanged_store_takes_the_signature_after_many_rounds(ask):  # noqa: F811
    _context(ask, WHY)
    signed = _signed(_shown(ask), ask.cred)
    for _ in range(5):
        ask.port.decide(ask.record())
        ask.p.tick()
        ask.p.clock.advance(seconds=60)
    assert _put(ask, signed) == "GRANTED", ask.port.refused


def test_an_answer_stays_where_it_lies_while_the_facts_cannot_be_read(ask, monkeypatch):  # noqa: F811
    from asmh.evals import approval_review as AR
    signed = _signed(_shown(ask), ask.cred)

    def down(*a, **k):
        raise Conflict("the service restarts")
    with monkeypatch.context() as m:
        m.setattr(AR, "content_of", down)
        assert _put(ask, signed) == "REQUESTED"
    assert not ask.port.refused and (ask.dir / "decision.json").exists()
    ask.port.decide(ask.record())
    assert ask.record()["state"] == "GRANTED", ask.port.refused


def test_the_signing_command_shows_the_context_and_says_that_all_of_it_is_signed(ask, capsys):  # noqa: F811
    _context(ask, WHY)
    packet, said = _shown(ask), []
    signed = RR._cli().approval_review(ask.cred, packet, verdict="APPROVE", acknowledged=[], notes="",
                                       confirm=lambda s: said.append(s) or RR._confirm(s))
    err = capsys.readouterr().err
    assert WHY in err and "Your signature covers every field shown above" in err and "outside" not in err
    assert packet_digest(packet) in said[0] and signed["body"]["packet_digest"] == packet_digest(packet)
