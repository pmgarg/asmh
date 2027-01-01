"""The K4 operations of phase 2 owner decisions 12 and 13 (2026-12-24): the research source catalogue, the research depth, the
environment registry and the review of a regression scenario, decided by a person who is logged in to the K4 API.

The operations exist only while their overlay is in force (asmh/policy/authz.py K4_OVERLAYS, pinned bytes, as CR-0040): before
that the API has no such path (404) and a catalogue recorded this way gives no source. The signed files of
asmh.sched.research_decisions and the request route of asmh.sched.phase2_statements stay.

What it trusts: the caller the API authenticated and admitted for exactly this operation, and the plane's own directory for the
role (a role claimed by the token alone is not enough). Every rule about the content is the one of the existing code it calls.
The body never names who decides."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, quotas, thaw
from asmh.sched.phase2_product import ProductDefects
from asmh.sched.phase2_statements import Statements
from asmh.sched.research_decisions import (CATALOG, CATALOG_RECORD, SOURCES_PATH, STACK_CATALOGUE, api_operation_in_force, catalog_content,
                                           catalog_id, decision_body, state_of)
from asmh.verify.api import REVIEW_ROLES


def etag(state: Mapping[str, Any]) -> str:
    """The strong ETag of a catalogue state: its version and the digest of its record ("0": none recorded)."""
    return f'"{state["version"]}"' if state["digest"] is None else f'"{state["version"]}-{state["digest"]}"'


@quotas.one_act
class OwnerOperations:
    def __init__(self, cp: Any):
        self.cp = cp

    def _role(self, pid: str, actor: Mapping[str, str], roles: frozenset[str], what: str) -> None:
        if actor.get("kind") != "human" or not self.cp.roles_in(pid, actor.get("id")) & roles:
            raise PolicyDenied(f"{what}: {actor.get('id')} is not {' or '.join(sorted(roles))} in project {pid} by the plane's directory and the organisation's record of its owner")

    def _project_of(self, task_id: str) -> str:
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
        if t is None:
            raise NotFound(f"no task {task_id}")
        return str(t.data["project_id"])

    @property
    def _research(self) -> Any:
        if self.cp.phase2_research is None:
            raise Unavailable("no research plane is composed (fail closed)")
        return self.cp.phase2_research

    # ------------------------------------------------------------------ research sources (FR-RS-04, C09.15)
    def _catalog(self, pid: str) -> Any:
        with self.cp.store.read() as u:
            return u.projections.get(f"record:{CATALOG_RECORD}", catalog_id(pid))

    def sources(self, pid: str, actor: Mapping[str, str]) -> dict[str, Any]:
        self._role(pid, actor, frozenset({"owner"}), "research sources")
        research = self._research
        with self.cp.mutations:                              # the state and what is in force are of one moment
            now = state_of(self._catalog(pid))
            return {"project_id": pid, "replaces": now, "etag": etag(now),
                    "in_force": {k: v for k, v in research.catalog_view(pid).items() if k != STACK_CATALOGUE}}

    def set_sources(self, pid: str, content: Any, actor: Mapping[str, str], if_match: str | None) -> dict[str, Any]:
        """Replaces the whole catalogue. `if_match`: the ETag the owner read; another one in force changes nothing (412)."""
        self._role(pid, actor, frozenset({"owner"}), "research sources")
        if not if_match:
            raise ValidationError("If-Match is required: the ETag of the catalogue this decision replaces")
        self._research
        if not api_operation_in_force(SOURCES_PATH, "put"):
            raise Unavailable("the K4 operation for research sources is not in force")
        checked = catalog_content(content)
        if STACK_CATALOGUE in checked or self._research.granted(pid, STACK_CATALOGUE):
            raise PolicyDenied("the catalogue of the approved stack is decided in a signed file only, and this decision would replace the whole one it "
                               "is part of: sign the new decision (tools/reviewer_cli.py research-catalog)")
        with self.cp.mutations:
            now = state_of(self._catalog(pid))
            if if_match.strip() != etag(now):
                raise PreconditionFailed(f"the catalogue in force has the ETag {etag(now)}: read it again")
            by = {"id": str(actor["id"]), "kind": "human"}
            body = decision_body(pid, CATALOG, now, checked, identity=by["id"], at=self.cp.clock.iso())
            self.cp.engine.put_record(CATALOG_RECORD, catalog_id(pid), {"api": body}, project_id=pid, actor=by,
                                      idempotency_key=f"research-catalog-api:{now['version'] + 1}",
                                      expected_version=now["version"])
            return self.sources(pid, actor)

    # ------------------------------------------------------------------ research depth (C09.1)
    def set_depth(self, task_id: str, level: int, actor: Mapping[str, str]) -> dict[str, Any]:
        """APPLIED, or REVIEW_REQUESTED: the same call after the REVIEW is granted applies the lower depth. Here only an owner decides
        (CR-0054 item 1); C09.1 lets an architect or an expert raise the depth, but not through this operation."""
        self._role(self._project_of(task_id), actor, frozenset({"owner"}), "research depth")
        with self.cp.mutations:
            return thaw(self._research.set_depth(task_id, level, dict(actor)))

    # ------------------------------------------------------------------ environments (FR-RQ-12, SR-26)
    def environments(self, pid: str, environments: Any, actor: Mapping[str, str]) -> dict[str, Any]:
        with self.cp.mutations:
            return thaw(self.cp.phase2.trajectory.register_environments(pid, environments, actor=dict(actor)))

    # ------------------------------------------------------------------ regression scenarios (FR-VR-38)
    def scenarios(self, pid: str, actor: Mapping[str, str]) -> list[dict[str, Any]]:
        self._role(pid, actor, REVIEW_ROLES, "regression scenarios")
        said: Statements = self.cp.phase2.statements
        ids = sorted(ProductDefects(self.cp, pid).phase2.suite(pid).entries)
        return [v for i in ids if (v := said.scenario(pid, i, actor)) is not None]

    def review(self, pid: str, sid: str, body: Mapping[str, Any], actor: Mapping[str, str]) -> dict[str, Any] | None:
        """The person's decision, as ProductDefects.review records it. None: no such scenario in this project."""
        self._role(pid, actor, REVIEW_ROLES, "regression scenario review")
        with self.cp.mutations:
            defects = ProductDefects(self.cp, pid)
            if sid not in defects.phase2.suite(pid).entries:
                return None
            defects.review(sid, dict(actor), decision=body["decision"], reason=body["reason"], criterion=body.get("criterion"),
                           obligation_id=body.get("obligation_id"))
            return self.cp.phase2.statements.scenario(pid, sid, actor)

    def withdraw(self, pid: str, sid: str, body: Mapping[str, Any], actor: Mapping[str, str]) -> dict[str, Any] | None:
        """CR-0068: an admitted or rejected regression test that no longer applies ends. None: no such scenario in this project."""
        self._role(pid, actor, REVIEW_ROLES, "regression scenario withdrawal")
        with self.cp.mutations:
            defects = ProductDefects(self.cp, pid)
            if sid not in defects.phase2.suite(pid).entries:
                return None
            defects.withdraw(sid, dict(actor), reason=body["reason"])
            return self.cp.phase2.statements.scenario(pid, sid, actor)


__all__ = ["OwnerOperations", "etag"]
