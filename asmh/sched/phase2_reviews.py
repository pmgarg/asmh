"""One human review of a phase 2 controller fact through the existing approval route (C04 REVIEW; S2.2.1, S2.2.5, S2.7.2).

`review(cp, ...)` returns the decision that stands for a subject at its CURRENT binds, and asks for one when none does.
The binds come from the plane's `subject_binds` provider of the subject type (the provider B's grant checks too), so an
older grant (other content), one of another project, an expired or stale one, or one whose recorded binds digest was
altered never counts: it is asked again. Only a registered human's decision counts; a service's grant (the CR-0012
evaluation operator) does not.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import ReadView, record_digest, thaw

SERVICE = {"id": "asmh-control-plane", "kind": "service"}
REVIEW_TTL_S = 7 * 86400


def approver_of(data: Mapping[str, Any]) -> dict[str, str] | None:
    a = data.get("approver")
    if isinstance(a, Mapping) and a.get("id"):
        return {"id": str(a["id"]), "kind": str(a.get("kind") or "human")}
    return {"id": a, "kind": "human"} if isinstance(a, str) and a else None


def standing(cp: Any, view: Any, project_id: str, subject: tuple[str, str], role: str
             ) -> tuple[str | None, dict[str, str] | None, int]:
    """(GRANTED | DENIED | REQUESTED | None, the deciding human, number of asks so far): see `standing_approval`."""
    return standing_approval(cp, view, project_id, subject, role)[:3]


def standing_approval(cp: Any, view: Any, project_id: str, subject: tuple[str, str], role: str
                      ) -> tuple[str | None, dict[str, str] | None, int, str | None]:
    """(GRANTED | DENIED | REQUESTED | None, the deciding human, number of asks so far, its approval's id) for the subject's current
    binds. A grant or an ask past its `expires_at` does not stand, whether or not the sweeper has reached it."""
    from asmh.policy.api import binds_digest
    from asmh.sched.design_stage import _parse
    now = cp.clock.dt()
    provider = cp.subject_binds.get(subject[0])
    binds = provider(view, subject[1]) if provider else None
    asked, best = 0, (None, None, None)
    rank = {"DENIED": 3, "GRANTED": 2, "REQUESTED": 1}
    for a in view.projections("approval"):
        d = thaw(a.data)
        s = d.get("subject") or {}
        if (s.get("type"), s.get("id")) != subject or d.get("project_id") != project_id or d.get("kind") != "REVIEW":
            continue
        asked += 1
        if binds is None or d.get("required_role") != role or d.get("binds_digest") != binds_digest(binds) \
                or d.get("binds_digest") != binds_digest(d.get("binds") or {}):
            continue
        who = approver_of(d)
        if a.state in ("GRANTED", "DENIED") and not (
                who and who["kind"] == "human" and role in set(cp.directory.human_roles(who["id"]))):
            continue
        if a.state != "DENIED" and not (d.get("expires_at") and _parse(d["expires_at"]) > now):
            continue
        if rank.get(a.state, 0) > rank.get(best[0], 0):
            best = (a.state, who, a.entity_id)
    return best[0], best[1], asked, best[2]


def review(cp: Any, project_id: str, subject: tuple[str, str], *, role: str) -> tuple[str | None, dict[str, str] | None]:
    """The standing decision, or REQUESTED after asking for it."""
    with cp.store.read() as u:
        view = ReadView(u)
        state, who, asked = standing(cp, view, project_id, subject, role)
        provider = cp.subject_binds.get(subject[0])
        binds = provider(view, subject[1]) if provider else None
    if state is not None or binds is None:
        return state, who
    cp.approvals.request(project_id=project_id, kind="REVIEW", binds=binds, subject=subject, requested_by=SERVICE,
                         scope={"action": "approve.REVIEW", "target": f"{subject[0]}/{subject[1]}"}, required_role=role,
                         expires_in_s=REVIEW_TTL_S,
                         idempotency_key=f"phase2-review:{record_digest([list(subject), binds])}:{asked}")
    return "REQUESTED", None


__all__ = ["SERVICE", "approver_of", "review", "standing", "standing_approval"]
