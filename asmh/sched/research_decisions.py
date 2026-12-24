"""The person's channel for the research settings of a project (S2.3.1; FR-RS-01, FR-RS-04; LLD C09.1 override, C09.15
curated catalogue): which web sources research may use, and the depth of one research task.

The frozen K4 API has no operation for either (CR draft: k4-research-operations). Until it has, the owner decides with a
signed file in the plane's decision directory (`ControlPlane.requirement_review_dir`), as for the requirement review:

* the `research_decisions` maintenance job writes `<dir>/<project>/research/packet.json`: the catalogue in force and the
  selected depth of each open research task, each with the version and digest a decision about it must name;
* the owner signs with `tools/reviewer_cli.py research-catalog` or `research-depth` (OWNER_APPROVER key) and places the
  file beside the packet; the job checks and applies it once, or moves it aside with the reason.

What is trusted: the reviewer register composed into the plane (`ControlPlane.reviewer_trust`: ACTIVE key, role, signature
over the exact body) and the trusted directory (the signer is a human owner). The files and the packet are untrusted. A
decision names the version AND digest of what it replaces, so a used, older or copied file never applies again; it
names its project. An agent has no path here: no proposal kind, no mount and no B2 endpoint reaches the directory.

The catalogue in force is read at every use (`owner_catalog`) and its stored signature verified again, so an altered
record, or one whose key was revoked, leaves the project with NO source (default deny), never with an older catalogue.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, NotFound, PolicyDenied, ValidationError, record_digest, thaw
from asmh.research import api as R
from asmh.security.api import canonical_host, is_metadata_host

CATALOG, DEPTH = "CATALOG", "DEPTH"
CATALOG_RECORD = "research_catalog"
FORMAT = "asmh-research-decision/1"
OWNER_APPROVER = "OWNER_APPROVER"
PACKET, REFUSED = "packet.json", "refused.txt"
ACTOR = {"id": "asmh-research-controller", "kind": "service"}
BODY_KEYS = {"project_id", "decision", "replaces", "content", "decided_by", "decided_at"}
ENTRY_KEYS = {"quality", "domains", "current_version", "version_pattern"}


def catalog_id(project_id: str) -> str:
    return R.derived_id("art", f"{CATALOG_RECORD}:{project_id}")


def _host(h: Any) -> str:
    c = canonical_host(h) if isinstance(h, str) else ""
    if not c or c != h or is_metadata_host(c) or "." not in c or R.url_host(f"https://{c}/") != c:
        raise ValidationError(f"{h!r} is not a plain public DNS name in lower case")
    return c


def catalog_content(content: Any) -> dict[str, Any]:
    """The checked content of a catalogue decision: {catalog: {organisation: {quality, domains, current_version?,
    version_pattern?}}, extra_allow: [host]}. An empty catalogue is valid: it closes the web for the project."""
    if not isinstance(content, Mapping) or set(content) - {"catalog", "extra_allow"} \
            or not isinstance(content.get("catalog"), Mapping) or not isinstance(content.get("extra_allow", []), (list, tuple)):
        raise ValidationError("a research catalogue is {catalog: {organisation: entry}, extra_allow: [host]}")
    out: dict[str, Any] = {}
    for org, e in content["catalog"].items():
        if not isinstance(org, str) or not org.strip() or not isinstance(e, Mapping) or set(e) - ENTRY_KEYS:
            raise ValidationError(f"catalogue entry {org!r}: allowed fields are {sorted(ENTRY_KEYS)}")
        if e.get("quality") not in R.ELIGIBLE_QUALITY or not isinstance(e.get("domains"), (list, tuple)) or not e["domains"]:
            raise ValidationError(f"catalogue entry {org!r} needs a quality of {sorted(R.ELIGIBLE_QUALITY)} and its domains")
        pat, cur = e.get("version_pattern", "/{v}/"), e.get("current_version")
        if not isinstance(pat, str) or pat.count("{v}") != 1 or pat.replace("{v}", "").count("{") or "}" in pat.replace("{v}", ""):
            raise ValidationError(f"catalogue entry {org!r}: version_pattern holds {{v}} exactly once")
        if cur is not None and not isinstance(cur, str):
            raise ValidationError(f"catalogue entry {org!r}: current_version is text")
        out[org] = {"quality": e["quality"], "domains": [_host(d) for d in e["domains"]], "version_pattern": pat,
                    **({"current_version": cur} if cur is not None else {})}
    return {"catalog": out, "extra_allow": sorted({_host(h) for h in content.get("extra_allow", [])})}


def decision_body(project_id: str, decision: str, replaces: Mapping[str, Any], content: Mapping[str, Any], *, identity: str,
                  at: str) -> dict[str, Any]:
    return {"project_id": project_id, "decision": decision, "replaces": dict(replaces), "content": thaw(dict(content)),
            "decided_by": identity, "decided_at": at}


def verify_decision(signed: Any, trust: Any, human_roles: Callable[[str], Any], *, project_id: str) -> dict[str, Any]:
    """The body of an owner's signed research decision of this project; raises when anything about it does not hold."""
    if trust is None:
        raise PolicyDenied("no reviewer register is composed: a signed research decision cannot be verified")
    if not isinstance(signed, Mapping) or set(signed) != {"format", "body", "signer", "signature"} \
            or signed["format"] != FORMAT or not isinstance(signed["body"], Mapping) \
            or set(signed["body"]) != BODY_KEYS or not isinstance(signed["signer"], Mapping):
        raise ValidationError(f"not a signed research decision ({FORMAT})")
    body, who = thaw(signed["body"]), str(signed["signer"].get("identity"))
    trust.verify(who, OWNER_APPROVER, str(signed["signer"].get("key_id")), body, signed["signature"], "research decision")
    if body["decided_by"] != who or "owner" not in (human_roles(who) or ()):
        raise PolicyDenied(f"research decision: {who!r} is not an owner of the trusted directory (C09.1, C09.15)")
    if body["project_id"] != project_id:
        raise PolicyDenied("research decision: it was signed for another project")
    if body["decision"] not in (CATALOG, DEPTH) or not isinstance(body["replaces"], Mapping) \
            or not isinstance(body["content"], Mapping):
        raise ValidationError("research decision: unknown decision or missing content")
    return body


def state_of(p: Any) -> dict[str, Any]:
    """What a decision names as the state it was taken on: version and digest of the record (version 0: none)."""
    return {"version": 0, "digest": None} if p is None else {"version": p.version, "digest": record_digest(thaw(p.data))}


def owner_catalog(cp: Any, project_id: str) -> tuple[bool, dict[str, Any] | None]:
    """(the owner has decided a catalogue, its content). (True, None): a decision is recorded but does not verify now
    (altered, revoked key, other project): no source is allowed. (False, None): never decided, deployment policy rules."""
    with cp.store.read() as u:
        p = u.projections.get(f"record:{CATALOG_RECORD}", catalog_id(project_id))
    if p is None:
        return False, None
    try:
        body = verify_decision(thaw(p.data.get("signed")), cp.reviewer_trust, cp.directory.human_roles, project_id=project_id)
        content = catalog_content(body["content"])
        # the signed decision is the one that made THIS version: an older signed file put back in the record is refused
        if body["decision"] != CATALOG or body["replaces"].get("version") != p.version - 1:
            return True, None
    except AsmhError:
        return True, None
    return True, content


class ResearchDecisions:
    def __init__(self, cp: Any, root: Any, *, log: Callable[[str], None] = lambda s: None):
        self.cp, self.root, self.log = cp, Path(root), log

    def directory(self, project_id: str) -> Path:
        return self.root / project_id / "research"

    # ------------------------------------------------------------------ what the owner reads
    def packet(self, project_id: str) -> dict[str, Any]:
        from asmh.sched.phase2_research import DEPTH as DEPTH_RECORD
        with self.cp.store.read() as u:
            cat = u.projections.get(f"record:{CATALOG_RECORD}", catalog_id(project_id))
            depths = sorted((p for p in u.projections.list(f"record:{DEPTH_RECORD}")
                             if p.data.get("project_id") == project_id), key=lambda p: p.entity_id)
            tasks = {p.entity_id: u.projections.get("task", str(p.data.get("task_id"))) for p in depths}
        return {"format": "asmh-research-packet/1", "project_id": project_id,
                "catalog": {"replaces": state_of(cat), "in_force": self.cp.phase2_research.catalog_view(project_id)},
                "depths": [{"task_id": p.data["task_id"], "objective": tasks[p.entity_id].data.get("objective"),
                            "level": p.data["level"], "rule": p.data["rule"], "replaces": state_of(p)}
                           for p in depths if tasks[p.entity_id] is not None and tasks[p.entity_id].state in
                           ("PENDING", "BLOCKED", "READY")]}

    # ------------------------------------------------------------------ applying one signed decision
    def apply(self, project_id: str, signed: Any) -> str:
        """APPLIED, or REVIEW_REQUESTED: a depth below the rule result waits for a GRANTED REVIEW (LLD C09.1)."""
        body = verify_decision(signed, self.cp.reviewer_trust, self.cp.directory.human_roles, project_id=project_id)
        if body["decision"] == CATALOG:
            catalog_content(body["content"])
            rid = catalog_id(project_id)
            with self.cp.store.read() as u:
                prior = u.projections.get(f"record:{CATALOG_RECORD}", rid)
            self._current(prior, body)
            v = 0 if prior is None else prior.version
            self.cp.engine.put_record(CATALOG_RECORD, rid, {"signed": thaw(dict(signed))}, project_id=project_id, actor=ACTOR,
                                      idempotency_key=f"research-catalog:{record_digest(thaw(dict(signed)))}",
                                      expected_version=v)
            return "APPLIED"
        from asmh.sched.phase2_research import DEPTH as DEPTH_RECORD, depth_id
        task_id, level = body["content"].get("task_id"), body["content"].get("level")
        if set(body["content"]) != {"task_id", "level"} or not isinstance(task_id, str) or type(level) is not int:
            raise ValidationError("a depth decision is {task_id, level}")
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{DEPTH_RECORD}", depth_id(task_id))
        if p is None or p.data.get("project_id") != project_id:
            raise NotFound(f"no selected research depth for task {task_id} in this project")
        self._current(p, body)
        return self.cp.phase2_research.set_depth(task_id, level, {"id": body["decided_by"], "kind": "human"})["status"]

    @staticmethod
    def _current(p: Any, body: Mapping[str, Any]) -> None:
        now = state_of(p)
        if dict(body["replaces"]) != now:
            raise PolicyDenied(f"research decision: it replaces version {body['replaces'].get('version')} and version "
                               f"{now['version']} is in force: read the packet again (a used decision never applies twice)")

    # ------------------------------------------------------------------ the maintenance job
    def step(self, project_id: str) -> list[str]:
        from asmh.evals.review_files import move_aside, refuse_aside, write_json_atomic
        d, out = self.directory(project_id), []
        for f in sorted(d.glob("*.json")) if d.is_dir() else ():
            if f.name == PACKET or f.is_symlink() or not f.is_file():
                continue
            raw = f.read_bytes()
            try:
                status = self.apply(project_id, json.loads(raw.decode("utf-8")))
            except (AsmhError, ValueError) as e:
                refuse_aside(f, raw, f"research decision {f.name} refused: {e}", d / REFUSED)
                self.log(f"RESEARCH DECISION REFUSED: {f.name}: {e}")
                out.append(f"refused {f.name}: {e}"[:500])
                continue
            if status == "APPLIED":
                move_aside(f, raw, "ingested")
                out.append(f"applied {f.name}")
            # REVIEW_REQUESTED: the file stays and is applied by the round after the reviewer's grant
        packet = self.packet(project_id)
        pf = d / PACKET
        try:
            old = json.loads(pf.read_text("utf-8"))
        except (OSError, ValueError):
            old = None
        if old != json.loads(json.dumps(packet)):
            d.mkdir(parents=True, exist_ok=True)
            write_json_atomic(pf, packet)
            out.append(f"research packet written {pf}")
        return out


__all__ = ["CATALOG", "CATALOG_RECORD", "DEPTH", "FORMAT", "ResearchDecisions", "catalog_content", "catalog_id",
           "decision_body", "owner_catalog", "verify_decision"]
