"""A set of requirements as a person signs it, and a design, for tests of the verification controller's service (asmh/verify/controller_approved.py)."""
from __future__ import annotations

import copy
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, record_digest
from asmh.req import review as RV
from asmh.req import signed_review as SR
from asmh.req.records import spec_binding
from tests.dev.owner_signing import owner_key, signed_operation

EXAMPLE = Path(__file__).resolve().parents[2] / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json"
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def requirement(rid: str, criteria: Sequence[int] = (1, 2), *, version: int = 1, critical: bool = False, priority: str = "MANDATORY", thens: Sequence[str] = (),
                **over: Any) -> dict[str, Any]:
    ids = [f"{rid}.AC{n}" for n in criteria]
    return {"id": rid, "version": version, "title": "Arithmetic", "statement": "The library adds and multiplies whole numbers.", "kind": "FUNCTIONAL",
            "priority": priority, "critical": critical, "criteria": ids, "created_by": {"id": "tsk_writer", "kind": "agent_role"}, "acceptance_criteria": [
                {"id": i, "given": "two whole numbers", "when": "the caller asks for the result", "then": (list(thens) + ["the result is returned"] * 9)[n]}
                for n, i in enumerate(ids)], **over}


def packet(project: str, *requirements: Mapping[str, Any], proposals: Sequence[Mapping] = ()) -> dict[str, Any]:
    entries = RV.set_entries([("APPROVED", r) for r in requirements], spec_binding, lambda _d: [])
    record = {"project_id": project, "set": entries, "set_digest": RV.set_digest(entries, None, proposals), "items": RV.quality_items([r["id"] for r in requirements]),
              "stakeholder_map_digest": None, **({"withdrawal_proposals": list(proposals)} if proposals else {})}
    return SR.build_packet("art_review", record, {r["id"]: r for r in requirements}, RV.review_binding(record), ask="apr_ask")


def security_no(shown: Mapping[str, Any]) -> dict[str, dict]:
    """The person's own "no" for each requirement that the rule saw nothing in; silence would count as yes."""
    return {p["requirement"]: {"relevant": False, "why": "plain arithmetic, there is nothing to protect"} for p in shown.get("security") or () if not p["relevant"]}


def decision(shown: Mapping[str, Any], *, day: int = 0, key: tuple | None = None, failed: Sequence[str] = (), withdraw: Sequence[str] = (),
             security: Mapping | None = None) -> dict[str, Any]:
    entry, cred, _path = key or owner_key()
    body = SR.decision_body(shown, {i: {"verdict": "FAIL" if i in failed or i.partition(":")[0] in withdraw else "PASS", "evidence": "read"} for i in shown["items"]},
                            identity=cred.identity, role=entry["role"], key_id=cred.key_id, withdraw=withdraw,
                            security=security_no(shown) if security is None else security,
                            reviewed_at=(T0 + timedelta(days=day)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return SR.sign_decision(body, cred, lambda _shown: SR.confirmation_phrase(body))


def design(project: str, obligations: Mapping[str, Sequence[str]], requirements: Mapping[str, int], *, operation: str = "GET /add", mode: str = "API_OPERATION",
           cli: Mapping[str, Sequence[str]] = MappingProxyType({}), **over: Any) -> dict[str, Any]:
    """A compilation with one interface that realises every criterion, and the given tier 2 obligations; `cli`: those that only a product session shows."""
    c = json.loads(EXAMPLE.read_text())
    criteria = sorted({x for cs in obligations.values() for x in cs})
    c["project_id"] = project
    c["interfaces"] = [dict(c["interfaces"][0], id="IF-CALC", kind=mode, realises=criteria, signature={"operation": operation})]
    c["implementation_order"] = [{"interfaces": ["IF-CALC"], "layer": "api", "step": 1}]
    first = c["test_obligations"][0]
    c["test_obligations"] = [{**copy.deepcopy(first), "id": o, "interfaces": ["IF-CALC"], "criteria": list(cs), "tier": 2,
                              "contract": {**first["contract"], "trigger": {"kind": "CALL", "ref": operation}}} for o, cs in obligations.items()]
    if cli:
        c["interfaces"].append(dict(c["interfaces"][0], id="IF-CLI", kind="CLI_COMMAND", realises=sorted({x for cs in cli.values() for x in cs}),
                                    signature={"operation": "install"}))
        c["implementation_order"][0]["interfaces"].append("IF-CLI")
        c["test_obligations"] += [{**copy.deepcopy(first), "id": o, "interfaces": ["IF-CLI"], "criteria": list(cs), "tier": 1,
                                 "contract": {**first["contract"], "trigger": {"kind": "CLI", "ref": "install"}}} for o, cs in cli.items()]
    c["requirement_versions"] = [{"id": r, "version": v} for r, v in sorted(requirements.items())]
    return {**c, **over}


def methods(compilation: Mapping[str, Any], *requirements: Mapping[str, Any], key: tuple | None = None, verdict: str = "APPROVE", leave_out: Sequence[str] = (),
            edit: Any = None, timing: Any = None, approval: str = "apr_methods", until: str = "2999-01-01T00:00:00Z") -> dict[str, Any]:
    """{packet, signed}: a person's signed answer to how each criterion of `requirements` (all in force) is verified under this design."""
    from asmh.evals import approval_review as AR
    from asmh.verify.api import observation as OB
    from asmh.verify.capabilities import criterion_text_entry
    from asmh.verify.quality_route import measures
    texts = {c["id"]: criterion_text_entry(c, r["id"], r["version"], r, measures(r)) for r in requirements for c in r["acceptance_criteria"]}
    table = OB.table(compilation, record_digest(compilation), {r["id"]: r["version"] for r in requirements}, texts, phase=RUNTIME_PHASE, timing=timing)
    if edit:
        edit(table)
    binds = {"artifact_digests": [OB.table_digest(table)]}
    project, acks = compilation["project_id"], [c["criterion"] for c in table["criteria"]]
    asked = {"id": approval, "kind": "REVIEW", "project_id": project, "subject": {"type": OB.SUBJECT, "id": "art_design"}, "binds": binds,
             "binds_digest": record_digest(binds), "required_role": "reviewer", "required_acknowledgements": acks, "expires_at": until}
    shown = {"format": AR.PACKET_FORMAT, "project_id": project, "approval_id": approval, "binds_digest": asked["binds_digest"], "approval": asked,
             "content": {f"record:{OB.RECORD}/art_design": OB.record(project, "art_design", table)}, "related": {}}
    entry, cred, _path = key or owner_key()
    body = AR.decision_body(shown, verdict, identity=cred.identity, role=entry["role"], key_id=cred.key_id, acknowledged=acks)
    body["acknowledged_assumptions"] = [a for a in body["acknowledged_assumptions"] if a not in leave_out]
    return {"packet": shown, "signed": AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))}


def kept_yes(compilation: Mapping[str, Any], *requirements: Mapping[str, Any]) -> dict[str, Any]:
    """That yes as a session of the service keeps it once it has taken it (asmh.verify.controller_approved.Approved.methods)."""
    m = methods(compilation, *requirements)
    return {"table": m["packet"]["approval"]["binds"]["artifact_digests"][0], "criteria": m["signed"]["body"]["acknowledged_assumptions"],
            "key": m["signed"]["body"]["reviewer"]["key_id"], "decision": record_digest(m["signed"]),
            "approval": m["packet"]["approval_id"], "until": m["packet"]["approval"]["expires_at"]}


SHOWN: dict[str, list[Mapping[str, Any]]] = {}                   # project -> the requirements that :func:`show` showed last


def accept(service: Any, compilation: Mapping[str, Any], *requirements: Mapping[str, Any], key: tuple | None = None) -> dict[str, Any]:
    """Show the service a design for `requirements` (none named: those shown last), and a person's signed yes to how each criterion is verified under it."""
    got = service.ask("approve_design", compilation=compilation)
    service.ask("approve_methods", **methods(compilation, *(requirements or SHOWN[service.project]), key=key))
    return got


def show(service: Any, *requirements: Mapping[str, Any], obligations: Mapping[str, Sequence[str]] | None = None, day: int = 0, derived: Sequence[Mapping] = (),
         key: tuple | None = None, **over: Any) -> dict[str, Any]:
    """Show the service a signed review of `requirements` and, with `obligations`, a design for them: what the control plane's Presenter does."""
    shown = packet(service.project, *requirements)
    got = service.ask("approve_requirements", packet=shown, signed=decision(shown, day=day, key=key), derived=list(derived))
    SHOWN[service.project] = [*requirements, *derived]
    if obligations is not None:
        got["design"] = accept(service, design(service.project, obligations, {r["id"]: r["version"] for r in requirements}, **over), key=key)
    return got


def signed_retirement(project: str, handle: str, digest: str, *, key: tuple | None = None, operation: str = "retire") -> dict[str, Any]:
    return signed_operation({"capability": "PROTECTED_TEST", "operation": operation, "projects": [project], "decision_ref": "CR-0093", "target":
                             {"test": handle, "digest": digest, "reason": "it asks for what the environment cannot give"}, "granted_at": "2026-12-01T00:00:00Z",
                             "expires_at": "2026-12-01T12:00:00Z", "nonce": record_digest([handle, digest])[7:27]}, key=key)


def keep_shown(service: Any, *requirements: Mapping[str, Any], **kw: Any) -> None:
    """:func:`show`, and again before any use by a session that has seen nothing, as after a restart (asmh.verify.approved_records.Presenter)."""
    def before(_name: str) -> None:
        if service.ask("approved_now")["requirements"] is None:
            show(service, *requirements, **kw)
    service.before = before
    before("")


def owner_signs(monkeypatch: Any, folder: Path) -> Any:
    """The channel of the owner's requirement review for a scripted trial whose owner is there: each packet that the trial writes is answered at once
    with a PASS on every item, signed with their registered key, as tools/reviewer_cli.py does it."""
    from asmh.evals import requirement_review as RR
    from asmh.evals.conductor import Conductor
    from tests.dev.owner_signing import owner_register
    step = RR.SignedRequirementReview.step

    def answered(self: Any, project_id: str) -> list[str]:
        out = step(self, project_id)
        root, (entry, cred, _path) = self.dir / project_id, owner_key()
        for shown in [root / RR.MAP_PACKET_FILE, *sorted(root.glob(f"*/{RR.PACKET_FILE}"))]:
            is_map = shown.name == RR.MAP_PACKET_FILE
            answer, given = shown.with_name(RR.MAP_FILE if is_map else RR.DECISION_FILE), shown.with_name("answered")
            if not shown.exists() or given.exists() and given.read_bytes() == shown.read_bytes():
                continue
            packet = json.loads(shown.read_text())
            if packet.get("format") not in (SR.PACKET_FORMAT, SR.MAP_PACKET_FORMAT):
                continue                                             # another question of the trial, asmh.evals.approval_review
            if is_map:
                body = SR.map_body(packet, identity=cred.identity, role=entry["role"], key_id=cred.key_id)
                signed = SR.sign_map(body, cred, lambda _shown, body=body: SR.confirmation_phrase(body))
            else:
                body = SR.decision_body(packet, {i: {"verdict": "PASS", "evidence": "read"} for i in packet["items"]}, identity=cred.identity, role=entry["role"],
                                        key_id=cred.key_id, security=security_no(packet))
                signed = SR.sign_decision(body, cred, lambda _shown, body=body: SR.confirmation_phrase(body))
            answer.write_text(json.dumps(signed))
            os.utime(answer, (1, 1))                                 # it has lain there long enough to be whole
            given.write_bytes(shown.read_bytes())
        return out
    monkeypatch.setattr(RR.SignedRequirementReview, "step", answered)
    round_ = Conductor.round

    def later(self: Any, *a: Any, **kw: Any) -> Any:                     # as in a real run, time passes and the maintenance jobs fall due
        clock = getattr(getattr(self.cp.store, "_clock", None), "__self__", None)
        clock.advance(seconds=31)
        return round_(self, *a, **kw)
    monkeypatch.setattr(Conductor, "round", later)
    return RR.RequirementReviewChannel(folder, owner_register())
