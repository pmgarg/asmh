"""What the control plane shows to the verification controller's service before it asks for something (DEC28-02; CR-0093): the signed records from
which the service takes what is approved (asmh/verify/controller_approved.py). This module decides nothing and is not trusted there.

:class:`Presenter` is asked before every call that is not a mere look-up (asmh.sched.composition.SerializedStore, VerificationService): it reads
the plane's log, asks the service what it was shown, and shows what is missing: the owner's withdrawals, the newest signed requirement review whose
set replaced the older one here as well, the derived requirements in force, the owner's signatures that take tests out of the suite, the design
that has its review, and the signed yes to how each criterion is verified; an approval of these methods that ended is named as ended. A session that was opened again, also after a restart, is so shown everything again before its first use, whatever that use is.

What the service refuses is told by the calls that need it (:data:`NEEDS`); every other call goes on without it."""
from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any, Callable, ContextManager, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ReadView, Unavailable, ValidationError, record_digest, thaw
from asmh.policy.api import PROTECTED_TEST
from asmh.verify import observation

NEEDS = frozenset({"admit", "analyse_test", "verify", "publish", "publish_journey", "constraint_evidence", "gate_evidence", "source_provenance", "check_context", "approver_words", "approvals"})
log = logging.getLogger("asmh.verify.approved_records")


def signed_reviews(view: Any, project_id: str) -> list[tuple[dict, list[dict]]]:
    """(packet, the signatures under it) of every decided requirement review that a person signed, the newest decision first."""
    from asmh.req.api import QUALITY_RECORD, kept_review_signatures, review_binding, review_packet
    requirements = {p.entity_id: thaw(p.data) for p in view.projections("requirement") if p.data.get("project_id") == project_id}
    out = []
    for p in view.projections(f"record:{QUALITY_RECORD}"):
        rec = thaw(p.data)
        if rec.get("project_id") != project_id or rec.get("status") != "DECIDED":
            continue
        signed = [s for _ask, s in kept_review_signatures(view, project_id, p.entity_id, rec) if isinstance(s, Mapping) and isinstance(s.get("body"), Mapping)]
        if signed:
            out.append((review_packet(p.entity_id, rec, requirements, review_binding(rec)), signed))
    return sorted(out, key=lambda x: max(datetime.fromisoformat(str(s["body"]["reviewed_at"]).replace("Z", "+00:00")) for s in x[1]), reverse=True)


def methods_in_force(view: Any, project_id: str, now: datetime) -> set[str]:
    """The approvals of the verification methods that count now: granted, not revoked or stale since, and their time has not run out."""
    return {a.entity_id for a in view.projections("approval") if a.state == "GRANTED" and a.data.get("project_id") == project_id
            and (a.data.get("subject") or {}).get("type") == observation.SUBJECT
            and datetime.fromisoformat(str(a.data["expires_at"]).replace("Z", "+00:00")) > now}


def signed_methods(view: Any, project_id: str, now: datetime) -> tuple[dict, dict] | None:
    """(packet, signed yes) to how the criteria of the current design are verified, the newest one whose approval is in force."""
    granted = methods_in_force(view, project_id, now)
    kept = [p for p in view.projections(f"record:{observation.SIGNED}") if p.data.get("project_id") == project_id and p.entity_id in granted]
    last = max(kept, key=lambda p: (p.last_seq, p.version), default=None)
    return None if last is None else (thaw(last.data["packet"]), thaw(last.data["signed"]))


def shown_records(view: Any, project_id: str, now: datetime) -> dict[str, Any]:
    """What the log of the plane has to show: {withdrawals, review, derived, retired, design, methods, methods_in_force}."""
    from asmh.arch.api import current_design_record, manual_design_reviewed
    from asmh.req.api import spec_content, verdict_defects
    from asmh.verify.test_jobs import _compilation
    states = {p.entity_id: p for p in view.projections("requirement") if p.data.get("project_id") == project_id}
    reviews = signed_reviews(view, project_id)

    def in_force(packet: Mapping, signed: Mapping) -> bool:
        """A next version replaces the older one when it is approved here too (CR-0083), so its review is shown from then on."""
        waits = any((old := states.get(str(r.get("supersedes")))) is not None and old.state == "APPROVED" for r in packet["requirements"])
        return not waits and not verdict_defects(packet["items"], signed["body"].get("verdicts") or {})
    ops = [thaw(p.data) for p in view.projections("record:owner_operation")]
    comp = _compilation(current_design_record(view, project_id))[0] if manual_design_reviewed(view, project_id) else None
    return {"withdrawals": [r for r in reversed(reviews) if r[1][0]["body"].get("withdraw")],
            "review": next((r for r in reviews if in_force(r[0], r[1][0])), None),
            "derived": [spec_content({**thaw(p.data), "id": r}) for r, p in sorted(states.items()) if p.state == "APPROVED" and p.data.get("derived_from")
                        and not p.data.get("needs_spec_approval")],
            "retired": [d["envelope"] for d in ops if d.get("project_id") == project_id and (d.get("capability"), d.get("operation")) == (PROTECTED_TEST, "retire")],
            "design": comp, "methods": signed_methods(view, project_id, now), "methods_in_force": methods_in_force(view, project_id, now)}


class Presenter:
    def __init__(self, service: Any, read: Callable[[], ContextManager[Any]], project_id: str, *, now: Callable[[], datetime],
                 calibrations_of: Callable[[str], Any] = lambda _project: None):
        """`read`: the plane's state store, read (`store.read`); `now`: the plane's clock. `calibrations_of`: the project's time calibrations
        (asmh.verify.performance_calibration), whose signed records go with the yes to the verification methods."""
        self.service, self.read, self.project_id, self.now, self.calibrations_of, self._lock = service, read, project_id, now, calibrations_of, threading.Lock()

    def __call__(self, name: str) -> None:
        """Before the call `name`. The state store is read before the lock is taken and never under it (LOCK_ORDER)."""
        try:
            with self.read() as u:
                have = shown_records(ReadView(u), self.project_id, self.now())
            held = self.calibrations_of(self.project_id) if have["methods"] is not None else None
            have["timing"] = None if held is None else held.handed()
            with self._lock:
                self._show(have)
        except Unavailable:
            raise
        except AsmhError as e:
            if name in NEEDS:
                raise PolicyDenied(f"the verification controller does not take what is approved here: {e.detail}") from None
            log.warning("%s: the verification controller does not take what is approved: %s", self.project_id, e.detail)

    def _show(self, have: Mapping[str, Any]) -> None:
        from asmh.verify.controller_approved import decision_digest
        now = self.service.ask("approved_now")
        for packet, signed in have["withdrawals"]:
            if decision_digest(signed[0]["body"]) not in now["withdrawals"]:
                self._one(packet, signed, [])
                now = self.service.ask("approved_now")
        if have["review"] is not None:
            packet, signed = have["review"]
            if now["requirements"] != decision_digest(signed[0]["body"]) or now["derived"] != [d["id"] for d in have["derived"]]:
                self._one(packet, signed, have["derived"])
                now = self.service.ask("approved_now")
        for envelope in have["retired"]:
            if envelope["body"]["target"].get("test") not in now["retired"]:
                self.service.ask("retire_test", signed=envelope)
        if have["design"] is not None and now["requirements"] is not None and now["design"] != record_digest(have["design"]):
            self.service.ask("approve_design", compilation=have["design"])
            now = self.service.ask("approved_now")
        if now["methods_approval"] is not None and now["methods_approval"] not in have["methods_in_force"]:      # revoked, stale or run out since
            self.service.ask("end_methods", approval=now["methods_approval"])
            now = self.service.ask("approved_now")
        if have["methods"] is not None and now["design"] is not None and now["methods"] != record_digest(have["methods"][1]):
            try:
                self.service.ask("approve_methods", packet=have["methods"][0], signed=have["methods"][1], timing=have["timing"])
            except (PolicyDenied, ValidationError) as e:             # signed for what was in force before: the service gives no evidence until a new one
                log.warning("%s: the verification controller does not take the signed verification methods: %s", self.project_id, e.detail)

    def _one(self, packet: Mapping, signed: list[dict], derived: list[dict]) -> None:
        """The first signature of the decision that counts there: it may have been signed again after its key was revoked."""
        first: AsmhError | None = None
        for s in signed:
            try:
                self.service.ask("approve_requirements", packet=packet, signed=s, derived=derived)
                return
            except (PolicyDenied, ValidationError) as e:
                first = first or e
        assert first is not None
        raise first


__all__ = ["NEEDS", "Presenter", "shown_records", "signed_reviews"]
