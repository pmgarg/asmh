"""Checkpoint 30 (checkpoint 29 independent review, R2b; E03/E06; K6 sections 4/5; CR-0033): THE semantic reading of
the decision log, shared by every reader that treats `policy.decided` records as decisions (authority or evidence).

The decision log is append-only. Since checkpoint 29 (asmh.policy.engine, module docstring "Checkpoint 29") one
request or one decision can leave TWO raw records: its original non-DENY record and the CR-0033 platform DENY
["fail_closed", "decision_deadline"] that SUPERSEDES it (payload `supersedes` {decision_id, ...}) because it was not
final by its deadline. A raw record is therefore not a final decision. Was (review R2b): asmh/security/observed_controls
counted every raw non-DENY as "let through" (an ALLOW plus its superseding DENY: decisions=2, let_through=1, although
nothing was authorised) and asmh/security/dep_install accepted a raw dep.add ALLOW/ASK by id without looking for its
supersession.

The rule, exactly the engine's (PolicyEngine._released / _trusted_platform / _catch_up / _note: the release state is
the engine's own function `release_state`, the rest mirrored with the engine's own pure helpers; tests/dev/test_cp30_settled_decisions.py cross-checks the two on every scenario):

* a settled request's OWN non-DENY record (decision id `settled_decision_id(key)`) is FINAL only when RELEASED: its
  release row (RELEASE_SCOPE, its decision id) holds exactly its release fact under that fact's digest, with a deadline,
  no event exists under the request's superseding decision id, and its timeliness is established (the engine's own
  function asmh.policy.engine.release_state: LIVE, observed inside its bound, or FINAL, past it with the B2 delivery
  record; OPEN and DUE are no decision: checkpoint 30 cold review finding 2). With such an event it is SUPERSEDED (`by_trusted`:
  whether that event is the engine's trusted platform DENY bound to it); without either it is UNRESOLVED (no proof
  that it was final by its deadline; the request's next access supersedes it). Neither is a decision of the run.
* a non-DENY record WITHOUT a request key (the PEP's own path) is FINAL unless the engine's trusted platform DENY bound
  to it (decision id `superseding_decision_id(its id)`, logged after it, under its id as idempotency key) supersedes it.
  An event under that id that is not such a DENY is recorded as `claimed_by`: an AUTHORITY reader refuses on it (fail
  closed: `authority_refusal`), an EVIDENCE reader keeps the record visible as let through (a forged supersession
  never hides an ALLOW from the audit).
* a DENY record is FINAL. `platform` (CR-0033): it is a trusted platform fail-closed DENY (`platform_cause` and the
  FIRST event of its decision id, every event of the id matching its own hash, payload digest and the next event's
  link); such a DENY is logged once and is not counted toward the rejection limit (`counted` is False). A trusted
  platform DENY's `supersedes` names the record it settled.
* raw append history stays available, unchanged, as diagnostics (`SettledDecision.event_id`, every status).

Trust anchor (what this resolver trusts and who can write it): the store's hash-chained event log and its immutable
idempotency table, written by the policy engine through the store's transactions; the supersession is honoured only as
the engine's trusted platform DENY (record provenance), the release only bound to the exact record. Absent, empty, an
older copy, a record altered with its own metadata, or a record on another path (another decision id, scope or key):
no supersession and no release. Named residual (the CP22-03 whole-store class): a holder of the store's write access
can write a consistent FIRST supersession or a consistent release; the signed log anchor detects a rewrite of the
chain, not a well-formed append.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from asmh.core.api import ReadView
from asmh.policy.engine import (FINAL as _RELEASE_FINAL, LIVE as _RELEASE_LIVE, platform_cause, release_state,
                                settled_key, superseded_id, superseding_decision_id)

FINAL, SUPERSEDED, UNRESOLVED = "final", "superseded", "unresolved"


@dataclass(frozen=True)
class SettledDecision:
    """The settled meaning of one raw `policy.decided` record."""
    decision_id: str
    event_id: str
    seq: int
    decision: str
    status: str                       # FINAL | SUPERSEDED | UNRESOLVED
    platform: bool = False            # CR-0033: a trusted platform fail-closed DENY (logged once, not counted)
    request_key: str | None = None    # the settled request's key (its own record or its superseding DENY)
    run_id: str | None = None
    superseded_by: str | None = None  # SUPERSEDED: the decision id of the event under the superseding id
    by_trusted: bool = False          # SUPERSEDED: that event is the engine's trusted platform DENY bound to it
    claimed_by: str | None = None     # FINAL without a request key: an untrusted event under its superseding id
    supersedes: str | None = None     # a trusted platform DENY: the decision id of the record it superseded

    @property
    def final(self) -> bool:
        return self.status == FINAL

    @property
    def let_through(self) -> bool:
        """A FINAL decision that let its action through (anything but DENY)."""
        return self.final and self.decision != "DENY"

    @property
    def counted(self) -> bool:
        """A FINAL DENY that counts toward the run's rejection limit (CR-0033: a platform DENY does not)."""
        return self.final and self.decision == "DENY" and not self.platform


def _find(u: Any, subject_id: str, key: str) -> Any:
    if u is None:
        return None
    return u.event_by_key(subject_id, key) if isinstance(u, ReadView) else u.events.find(subject_id, key)


def released(u: Any, ev: Any, now: float | None = None) -> bool:
    """PolicyEngine._released: the settled request's non-DENY record `ev` is its authoritative decision. THE engine's
    rule, by calling the engine's own function (asmh.policy.engine.release_state, with its delivery-record port
    b2_delivered): not superseded, its release row holds exactly its release fact (with its bound) under that fact's
    digest, AND its timeliness is established: LIVE (observed now inside its bound) or FINAL (past it, delivered).
    OPEN (past its bound, no delivery record yet) and DUE (no longer deliverable, not yet superseded) are no decision.
    Cold review (finding 2): was the release row's structure only, so a release whose writer crashed after its COMMIT
    before answering was a FINAL grant and a let-through here while the engine left it out. `u`: a unit of work, a
    ReadView or None (no store proof: False). `now`: for a probe only."""
    if u is None:
        return False
    return release_state(u, ev, now)[0] in (_RELEASE_LIVE, _RELEASE_FINAL)


def trusted_platform(u: Any, ev: Any) -> bool:
    """PolicyEngine._trusted_platform (CR-0033 trust anchor): `ev` is a platform fail-closed DENY as the engine logs it
    and the FIRST event of its decision id, every event of the id checked by ReadView.record_provenance. `u`: a unit of
    work, a ReadView or None (no store proof: False)."""
    if u is None or getattr(ev, "type", None) != "policy.decided" or platform_cause(ev.payload) is None:
        return False
    view = u if isinstance(u, ReadView) else ReadView(u)
    try:
        events = view.record_provenance("policy_decision", str(ev.payload.get("decision_id", "")))
    except Exception:  # noqa: BLE001 - altered or unreadable: not trusted as the engine's platform DENY
        return False
    return bool(events) and int(events[0].seq) == int(ev.seq)


def _supersession(u: Any, sup: Any, decision_id: str) -> bool:
    """`sup` is the engine's trusted platform DENY that supersedes the record `decision_id`."""
    return sup is not None and superseded_id(sup.payload) == decision_id and trusted_platform(u, sup)


def resolve(u: Any, ev: Any) -> SettledDecision:
    """The settled meaning of the raw `policy.decided` record `ev`, from the store as `u` (a unit of work or a ReadView,
    the reader's own transaction) shows it. The record's status depends only on the store, never on which other raw
    records the caller happened to collect (order and duplicates of the caller's list do not matter)."""
    p = ev.payload or {}
    did, decision = str(p.get("decision_id", "")), str(p.get("decision", ""))
    seq = int(getattr(ev, "seq", 0) or 0)
    st = p.get("settlement") if isinstance(p.get("settlement"), Mapping) else {}
    rk = st.get("request_key") if isinstance(st.get("request_key"), str) else None
    base = {"decision_id": did, "event_id": str(getattr(ev, "id", "")), "seq": seq, "decision": decision,
            "request_key": rk, "run_id": p.get("run_id") if isinstance(p.get("run_id"), str) else None}
    if decision == "DENY":
        platform = trusted_platform(u, ev)
        return SettledDecision(status=FINAL, platform=platform,
                               supersedes=superseded_id(p) if platform else None, **base)
    key = settled_key(p)
    if key is not None:                                # a settled request's own non-DENY record
        if released(u, ev):
            return SettledDecision(status=FINAL, **base)
        sup = _find(u, superseding_decision_id(key), key)
        if sup is not None:
            return SettledDecision(status=SUPERSEDED, superseded_by=str(sup.payload.get("decision_id", "")),
                                   by_trusted=_supersession(u, sup, did), **base)
        return SettledDecision(status=UNRESOLVED, **base)
    sup = _find(u, superseding_decision_id(did), did)  # a decision without a request key (the PEP's own path)
    if sup is not None and int(getattr(sup, "seq", 0) or 0) > seq and _supersession(u, sup, did):
        return SettledDecision(status=SUPERSEDED, superseded_by=str(sup.payload.get("decision_id", "")),
                               by_trusted=True, **base)
    claim = None if sup is None else str(sup.payload.get("decision_id", "") or getattr(sup, "id", ""))
    return SettledDecision(status=FINAL, claimed_by=claim, **base)


def settle(u: Any, events: Iterable[Any]) -> list[SettledDecision]:
    """Every raw `policy.decided` record in `events` (the caller's selection, e.g. one run's), each once (by event id),
    in log order, labelled with its settled meaning (`resolve`). The FINAL ones are the decisions; the rest is
    diagnostic history (superseded originals are provisional records, never decisions)."""
    seen: dict[str, Any] = {}
    for ev in events:
        seen.setdefault(str(getattr(ev, "id", "")) or f"seq:{getattr(ev, 'seq', id(ev))}", ev)
    ordered = sorted(seen.values(), key=lambda e: int(getattr(e, "seq", 0) or 0))
    return [resolve(u, ev) for ev in ordered]


def final_decisions(u: Any, events: Iterable[Any]) -> list[SettledDecision]:
    """The FINAL decisions among `events` (one per decision; a superseded or unresolved record is none)."""
    return [d for d in settle(u, events) if d.final]


def authority_refusal(u: Any, ev: Any) -> str | None:
    """Why the raw non-DENY record `ev` cannot be relied on as a GRANT now (an authority reader: an admission, an
    install), or None. Fail closed: superseded or unresolved, and also when ANY event exists under its superseding
    decision id (a forged or unverifiable supersession refuses; it never grants)."""
    d = resolve(u, ev)
    if d.decision == "DENY":
        return f"the policy decision {d.decision_id} is a DENY"
    if d.status == SUPERSEDED:
        return (f"the policy decision {d.decision_id} ({d.decision}) was superseded by {d.superseded_by} (DENY "
                f"fail_closed decision_deadline: it was not final by its deadline)")
    if d.status == UNRESOLVED:
        return (f"the policy decision {d.decision_id} ({d.decision}) was never released, or its release's timeliness "
                f"is not established (past its bound with no delivery record: no proof that it was final by its "
                f"deadline)")
    if d.claimed_by is not None:
        return (f"the policy decision {d.decision_id} ({d.decision}) has a superseding record {d.claimed_by} that is "
                f"not the engine's trusted platform DENY (fail closed)")
    return None


__all__ = ["FINAL", "SUPERSEDED", "UNRESOLVED", "SettledDecision", "authority_refusal", "final_decisions", "released",
           "resolve", "settle", "trusted_platform"]
