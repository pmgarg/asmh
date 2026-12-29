"""The control plane's side of the security review that a release needs no sign-in (CR-0132 point 3, proposed; asmh/verify/sign_in_review.py).

When no approved source names a sign-in and none is silent, one person is asked, once for each release commit and each state of the sources, by a REVIEW
approval over the record of the question. Whoever wrote a part of it may not answer (FR-POL-06). Where the verification controller's service signs, the
person's own signature is handed over and the service decides; an answer that was given without one counts for nothing there."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import ReadView, record_digest, thaw
from asmh.policy.api import signed_approvals
from asmh.release.api import makers
from asmh.req.api import requirement_authors
from asmh.sched.phase2_constraints import derived
from asmh.sched.phase2_reviews import REVIEW_TTL_S, SERVICE, standing
from asmh.sched.release_tree import manifest_of, releases
from asmh.verify.api import SIGN_IN_RECORD as RECORD, SIGN_IN_SUBJECT as SUBJECT, SIGN_IN_WAITS as WAITS, SIGN_IN_DENIED as DENIED, sign_in_facts, sign_in_question

ENDED = ("ROLLED_BACK", "FAILED")
UNSIGNED = "the person's security review was given without a signature (tools/reviewer_cli.py approval-review), and only a signed one counts"


def sign_in_binds(cp: Any, view: Any, rid: str) -> dict[str, Any] | None:
    """What the answer is bound to; None once the sources, or every release of the commit, are no longer those that were asked about."""
    p = view.projection(f"record:{RECORD}", rid)
    if p is None:
        return None
    d = thaw(p.data)
    pid = str(d["project_id"])
    now = sign_in_facts(view, pid, cp._profiles(view, pid))
    if now["needed"] or record_digest({**sign_in_question(d["commit"], d["tree"], *now["sources"]), "project_id": pid}) != record_digest(d) or not any(
            r.state not in ENDED and (manifest_of(view, r.entity_id) or {}).get("source_commit") == d["commit"] for r in releases(view, pid)):
        return None
    return {"artifact_digests": [record_digest(d)]}


def sign_in_answer(cp: Any, man: Mapping[str, Any], *, signs_itself: bool) -> dict[str, Any]:
    """{"needed": why SEC-1 is open, []: nothing needs a sign-in; "threat"; "review": {packet, signed} for the service, or {}}. It asks the person when
    nothing else is open."""
    pid = str(man["project_id"])
    with cp.store.read() as u:
        view = ReadView(u)
        facts = sign_in_facts(view, pid, cp._profiles(view, pid))
        out = {"needed": facts["needed"], "threat": facts["threat"], "review": {}}
        if facts["needed"]:
            return out                                           # a source names one, or cannot say: no person's yes would lift that
        want = sign_in_question(man["source_commit"], man["source_tree"], *facts["sources"])
        rid = derived("art", RECORD, pid, record_digest(want))
        kept, held = view.projection(f"record:{RECORD}", rid), signed_approvals(view, pid)
    if kept is None:
        cp.engine.put_record(RECORD, rid, want, project_id=pid, actor=dict(SERVICE), idempotency_key=f"sign-in-review:{rid}", expected_version=0)
    with cp.store.read() as u:
        view = ReadView(u)
        binds = sign_in_binds(cp, view, rid)
        state, _who, asked = standing(cp, view, pid, (SUBJECT, rid), "reviewer")
        wrote = sorted({*makers(view, man)["authors"], *(a for d in facts["sources"][0].values() for a in requirement_authors(d))})
    if state is None and binds is not None:
        cp.approvals.request(project_id=pid, kind="REVIEW", binds=binds, subject=(SUBJECT, rid), requested_by=dict(SERVICE), authors=wrote, required_role="reviewer",
                             scope={"action": "approve.REVIEW", "target": f"{SUBJECT}/{rid}"}, expires_in_s=REVIEW_TTL_S, idempotency_key=f"sign-in-review:{rid}:{asked}")
    if state not in ("GRANTED", "DENIED"):
        return {**out, "needed": [WAITS]}
    if not signs_itself:
        found = next((k for k in held if k["packet"]["approval"]["subject"] == {"type": SUBJECT, "id": rid} and k["packet"]["approval"]["binds"] == binds
                      and (k["signed"]["body"]["verdict"] == "APPROVE") is (state == "GRANTED")), None)
        if found is None:
            return {**out, "needed": [f"{WAITS}: {UNSIGNED}"]}
        out["review"] = {"packet": found["packet"], "signed": found["signed"]}
    return {**out, "needed": [] if state == "GRANTED" else [DENIED]}


__all__ = ["sign_in_answer", "sign_in_binds"]
