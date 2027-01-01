"""The person's channel for the research settings of a project (S2.3.1; FR-RS-01, FR-RS-04; LLD C09.1 override, C09.15
curated catalogue): which web sources research may use, the depth of one research task, and the QA decision on a claim check.

The frozen K4 API has no operation for the first two. The owner decides with a signed file in the plane's decision directory
(`ControlPlane.requirement_review_dir`), as for the requirement review, or, while the overlay of owner decision 12 is in force, with
the K4 operations of asmh.sched.phase2_owner_ops. The third has one (verification-jobs/{id}:human-decision); the file serves a plane that runs without its API, as a trial runner does:

* the `research_decisions` maintenance job writes `<dir>/<project>/research/packet.json`: the catalogue in force and the
  selected depth of each open research task, and each claim check that waits for a person with its claims, quotes and
  verdicts; each with the version and digest a decision about it must name;
* the owner signs with `tools/reviewer_cli.py research-catalog`, `research-depth` or `claim-check` (OWNER_APPROVER key) and places the
  file beside the packet; the job checks and applies it once, or moves it aside with the reason.

What is trusted: the reviewer register composed into the plane (`ControlPlane.reviewer_trust`: ACTIVE key, role, signature
over the exact body) and the trusted directory (the signer is a human owner). The files and the packet are untrusted. A
decision names the version AND digest of what it replaces, so a used, older or copied file never applies again; it
names its project. An agent has no path here: no proposal kind, no mount and no B2 endpoint reaches the directory.

The catalogue in force is read at every use (`owner_catalog`) and its stored signature verified again, so an altered
record, or one whose key was revoked, leaves the project with NO source (default deny), never with an older catalogue.

A catalogue decided through the K4 operation has no signature: `verify_api_catalog` checks at every use that the record is the
last write in the hash-chained event log, committed as the logged-in person it names, who is still an owner. Who can write it: code
of the plane only (no agent, file or proposal reaches `put_record`).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, NotFound, PolicyDenied, ReadView, ValidationError, quotas, record_digest, thaw
from asmh.knowledge.api import snapshot as stack_snapshot
from asmh.policy.api import enforced_openapi
from asmh.research import api as R
from asmh.security.api import canonical_host, is_metadata_host

CATALOG, DEPTH, CLAIM_CHECK = "CATALOG", "DEPTH", "CLAIM_CHECK"
CATALOG_RECORD = "research_catalog"
FORMAT = "asmh-research-decision/1"
OWNER_APPROVER = "OWNER_APPROVER"
PACKET, REFUSED = "packet.json", "refused.txt"
ACTOR = {"id": "asmh-research-controller", "kind": "service"}
SOURCES_PATH = "/v1/projects/{projectId}/research/sources"
BODY_KEYS = {"project_id", "decision", "replaces", "content", "decided_by", "decided_at"}
STACK_CATALOGUE = "stack_catalogue"            # S3.2.2, from phase 3, in the signed file only
OPTIONAL_KEYS = ("approved_stack", "experiment_budget", "requirement_tags", STACK_CATALOGUE)
TAGS = ("MAJOR", "NOVEL_ALGORITHM")
ENTRY_KEYS = {"quality", "domains", "current_version", "version_pattern"}


MAX_AGE, MAX_SKEW = timedelta(days=14), timedelta(hours=1)     # of an unused signed decision; a signer's clock ahead of this machine's

def catalog_id(project_id: str) -> str:
    return R.derived_id("art", f"{CATALOG_RECORD}:{project_id}")


def _host(h: Any) -> str:
    c = canonical_host(h) if isinstance(h, str) else ""
    if not c or c != h or is_metadata_host(c) or "." not in c or R.url_host(f"https://{c}/") != c:
        raise ValidationError(f"{h!r} is not a plain public DNS name in lower case")
    return c


def _checked(hosts: Iterable[Any], problem: Callable[[str], str | None], left_out: list[str] | None) -> list[str]:
    out = []
    for h in hosts:
        host = _host(h)
        if (why := problem(host)) is None:
            out.append(host)
        elif left_out is None:
            raise ValidationError(f"{h!r}: {why}")
        else:
            left_out.append(f"{host}: {why}")
    return out


def catalog_content(content: Any, *, left_out: list[str] | None = None) -> dict[str, Any]:
    """The checked content of a catalogue decision: {catalog: {organisation: {quality, domains, current_version?,
    version_pattern?}}, extra_allow: [host], approved_stack?: [name], experiment_budget?: {tokens, cost_usd, wall_seconds},
    requirement_tags?: {requirement id: [MAJOR | NOVEL_ALGORITHM]}}. An empty catalogue is valid: it closes the web for the project. approved_stack: technologies the project has already
    approved (C09.1 rule 1); experiment_budget: the grant of one experiment (G03; without it no experiment is leased);
    requirement_tags: what only a person can say of a requirement, for the depth selector (C09.1): it needs a new algorithm (level
    3), or the decision research prepares for it is a major one (level 2). No agent's field is read for either.
    stack_catalogue?: the organisation's catalogue of its approved stack (S3.2.2, FR-KN-02), an asmh-catalogue/1 document.
    `left_out`: for a decision already in force, read again after the list of shared hosts grew: such a host is left out and named
    here, and the rest of the decision stands. Without it (signing and applying) the whole decision is refused."""
    if not isinstance(content, Mapping) or set(content) - {"catalog", "extra_allow", *OPTIONAL_KEYS} \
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
        domains = _checked(e["domains"], R.shared_domain, left_out)
        if domains:
            out[org] = {"quality": e["quality"], "domains": domains, "version_pattern": pat,
                        **({"current_version": cur} if cur is not None else {})}
    checked: dict[str, Any] = {"catalog": out, "extra_allow": sorted(set(_checked(content.get("extra_allow", []), R.shared_provider, left_out)))}
    if "approved_stack" in content:
        stack = content["approved_stack"]
        if not isinstance(stack, (list, tuple)) or any(not isinstance(n, str) or not n.strip() for n in stack):
            raise ValidationError("approved_stack is a list of technology names")
        checked["approved_stack"] = sorted({n.strip() for n in stack})
    if "experiment_budget" in content:
        b = content["experiment_budget"]
        if not isinstance(b, Mapping) or set(b) != {"tokens", "cost_usd", "wall_seconds"} \
                or any(type(b[k]) is not int or b[k] <= 0 for k in ("tokens", "wall_seconds")) \
                or type(b["cost_usd"]) not in (int, float) or not 0 < b["cost_usd"] < float("inf"):
            raise ValidationError("experiment_budget is {tokens, cost_usd, wall_seconds}, each more than 0")
        checked["experiment_budget"] = dict(b)
    if "requirement_tags" in content:
        tags = content["requirement_tags"]
        if not isinstance(tags, Mapping) or any(not isinstance(r, str) or not isinstance(t, (list, tuple)) or not t
                                                or any(x not in TAGS for x in t) for r, t in tags.items()):
            raise ValidationError(f"requirement_tags is {{requirement id: [{' or '.join(TAGS)}]}}")
        checked["requirement_tags"] = {r: sorted(set(t)) for r, t in sorted(tags.items())}
    if STACK_CATALOGUE in content:
        stack_snapshot(content[STACK_CATALOGUE])
        checked[STACK_CATALOGUE] = thaw(content[STACK_CATALOGUE])
    return checked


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
    if body["decision"] not in (CATALOG, DEPTH, CLAIM_CHECK) or not isinstance(body["replaces"], Mapping) \
            or not isinstance(body["content"], Mapping):
        raise ValidationError("research decision: unknown decision or missing content")
    return body


def _now() -> datetime:
    """The machine's own time, not the plane's clock: the signer's machine wrote a real time, and an evaluation trial runs its
    plane on a clock of its own (starting anywhere, moved forward by the drive)."""
    return datetime.now(timezone.utc)


def _fresh(decided_at: Any, now: datetime) -> None:
    """An unused decision lapses: a file signed long ago and never placed is not what the owner wants today. One that was applied in
    time stays in force until the owner replaces it. The signature covers the time; the clock is the signer's own machine's."""
    try:
        at = datetime.fromisoformat(str(decided_at).replace("Z", "+00:00"))
        at = at if at.tzinfo is not None else at.replace(tzinfo=timezone.utc)
    except ValueError:
        raise ValidationError(f"research decision: {decided_at!r} is not the time it was taken") from None
    if now - at > MAX_AGE:
        raise PolicyDenied(f"research decision: it was signed on {decided_at}, more than {MAX_AGE.days} days ago: sign it again")
    if at - now > MAX_SKEW:
        raise PolicyDenied(f"research decision: it is dated {decided_at}, in the future")


def state_of(p: Any) -> dict[str, Any]:
    """What a decision names as the state it was taken on: version and digest of the record (version 0: none)."""
    return {"version": 0, "digest": None} if p is None else {"version": p.version, "digest": record_digest(thaw(p.data))}


def api_operation_in_force(path: str, method: str) -> bool:
    """The enforced K4 document (frozen contract and approved overlays) has this operation."""
    return method in (enforced_openapi()["paths"].get(path) or {})


def verify_api_catalog(view: Any, p: Any, human_roles: Callable[[str], Any], *, project_id: str) -> dict[str, Any]:
    """The body of a catalogue decision taken through the K4 operation; raises when anything about it does not hold."""
    if not api_operation_in_force(SOURCES_PATH, "put"):
        raise PolicyDenied("research catalogue: the K4 operation that recorded it is not in force")
    body = thaw(p.data.get("api"))
    if set(p.data) != {"api", "project_id"} or not isinstance(body, Mapping) or set(body) != BODY_KEYS:
        raise ValidationError("not a research catalogue decided through the K4 API")
    events = view.record_provenance(f"record:{CATALOG_RECORD}", p.entity_id)
    last = events[-1].envelope if events else {}
    after = thaw(events[-1].payload).get("projection") if events else None
    if not isinstance(after, Mapping) or after.get("version") != p.version or after.get("data") != thaw(p.data) \
            or last.get("project_id") != project_id or body["project_id"] != project_id:
        raise PolicyDenied("research catalogue: the record is not its last committed write for this project")
    if thaw(last.get("actor")) != {"id": body["decided_by"], "kind": "human"} \
            or "owner" not in (human_roles(body["decided_by"]) or ()):
        raise PolicyDenied("research catalogue: it was not committed as an owner of the trusted directory")
    if not isinstance(body["replaces"], Mapping) or not isinstance(body["content"], Mapping):
        raise ValidationError("research catalogue: missing content")
    return dict(body)


def owner_catalog(cp: Any, project_id: str, view: Any = None, left_out: list[str] | None = None) -> tuple[bool, dict[str, Any] | None]:
    """(the owner has decided a catalogue, its content). (True, None): a decision is recorded but does not verify now
    (altered, revoked key, other project): no source is allowed. (False, None): never decided, deployment policy rules.
    `view`: read inside the caller's transaction. `left_out`: filled with the hosts of the decision that may not be used any more."""
    if view is None:
        with cp.store.read() as u:
            return owner_catalog(cp, project_id, ReadView(u), left_out)
    p = view.projection(f"record:{CATALOG_RECORD}", catalog_id(project_id))
    if p is None:
        return False, None
    try:
        if "api" in p.data:
            body = verify_api_catalog(view, p, cp.directory.human_roles, project_id=project_id)
        else:
            body = verify_decision(thaw(p.data.get("signed")), cp.reviewer_trust, cp.directory.human_roles, project_id=project_id)
        content = catalog_content(body["content"], left_out=[] if left_out is None else left_out)
        # the signed decision is the one that made THIS version: an older signed file put back in the record is refused
        if body["decision"] != CATALOG or body["replaces"].get("version") != p.version - 1:
            return True, None
    except AsmhError:
        return True, None
    return True, content


def requirement_tags(cp: Any, project_id: str, view: Any) -> dict[str, tuple[str, ...]]:
    """{APPROVED requirement: the tags of the owner's decision in force}. A tag stays with the requirement when another
    version replaces the one it was given to. A decision that does not verify tags nothing (and closes every source)."""
    tags = (owner_catalog(cp, project_id, view)[1] or {}).get("requirement_tags") or {}
    if not tags:
        return {}
    reqs = {p.entity_id: p for p in view.projections("requirement") if p.data.get("project_id") == project_id}
    out: dict[str, tuple[str, ...]] = {}
    for rid, p in reqs.items():
        if p.state != "APPROVED":
            continue
        got, seen, cur = set(), set(), rid
        while cur in reqs and cur not in seen:
            seen.add(cur)
            got |= set(tags.get(cur) or ())
            s = reqs[cur].data.get("supersedes")
            cur = s.get("id") if isinstance(s, Mapping) else s
        if got:
            out[rid] = tuple(sorted(got))
    return out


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
            checks = [(p, u.projections.get("record:claim_ledger", str(p.data.get("ledger_id"))))
                      for p in u.projections.list(f"record:{R.CLAIM_CHECK}")
                      if p.data.get("project_id") == project_id and p.data.get("status") == "AWAITING_HUMAN"]
            reqs = [{"id": p.entity_id, "title": p.data.get("title")} for p in sorted(u.projections.list("requirement"), key=lambda p: p.entity_id)
                    if p.data.get("project_id") == project_id and p.state in ("SUBMITTED", "APPROVED")]
        left_out: list[str] = []
        owner_catalog(self.cp, project_id, None, left_out)
        proposed = self.cp.phase2_research.proposed_sources(project_id)
        return {"format": "asmh-research-packet/1", "project_id": project_id,
                "catalog": {"replaces": state_of(cat), "in_force": self.cp.phase2_research.catalog_view(project_id),
                            **({"proposed": proposed} if proposed is not None else {}),
                            **({"left_out": left_out} if left_out else {})},
                "requirements": reqs,                                # what requirement_tags of a catalogue decision may name
                "depths": [{"task_id": p.data["task_id"], "objective": tasks[p.entity_id].data.get("objective"),
                            "level": p.data["level"], "rule": p.data["rule"], "replaces": state_of(p)}
                           for p in depths if tasks[p.entity_id] is not None and tasks[p.entity_id].state in
                           ("PENDING", "BLOCKED", "READY")],
                "claim_checks": [{**self._check_row(p, led), "experiments": self.cp.phase2_research.experiments_of(
                    project_id, str(p.data.get("task_id")))} for p, led in sorted(checks, key=lambda x: x[0].entity_id)]}

    @staticmethod
    def _check_row(p: Any, led: Any) -> dict[str, Any]:
        """What the person judges: each claim, its quoted passages with their source, and the independent checker's verdicts."""
        d, ledger = thaw(p.data), thaw(led.data["ledger"]) if led is not None else {}
        urls = {s["source_id"]: (s.get("identity") or {}).get("url") for s in ledger.get("sources") or ()}
        return {"check_id": p.entity_id, "job_id": (d.get("checker") or {}).get("job_id"), "replaces": state_of(p),
                "claims": [{"id": c["id"], "statement": c.get("statement"), "passages": [
                    {"side": side, "url": urls.get(x.get("source_id")), "quote": x.get("quote")}
                    for side in ("SUPPORTING", "CONTRADICTING") for x in c.get(side.lower()) or ()]}
                    for c in ledger.get("claims") or ()],
                "verdicts": d.get("verdicts"), "relevance": d.get("relevance"), "report_statements": d.get("report_statements")}

    # ------------------------------------------------------------------ applying one signed decision
    @quotas.one_act
    def apply(self, project_id: str, signed: Any) -> str:
        """APPLIED, or REVIEW_REQUESTED: a depth below the rule result waits for a GRANTED REVIEW (LLD C09.1)."""
        body = verify_decision(signed, self.cp.reviewer_trust, self.cp.directory.human_roles, project_id=project_id)
        self.cp.require_of_organisation(project_id, body["decided_by"], "research decision")
        with self.cp.acting(project_id, body["decided_by"]):
            if "owner" not in self.cp.directory.human_roles(body["decided_by"]):
                raise PolicyDenied(f"research decision: {body['decided_by']} is not the owner that the organisation of project {project_id} recorded")
            return self._decide(project_id, signed, body)

    def _decide(self, project_id: str, signed: Any, body: Mapping[str, Any]) -> str:
        # a depth whose REVIEW was asked for was used in time: its file waits here for the reviewer, however long they take
        if not (body["decision"] == DEPTH and self.cp.phase2_research.depth_review_asked(
                str(body["content"].get("task_id")), body["content"].get("level"))):
            _fresh(body["decided_at"], _now())
        if body["decision"] == CATALOG:
            content = catalog_content(body["content"])
            if STACK_CATALOGUE in content and self.cp.engine.enabled_phase < 3:
                raise PolicyDenied("the catalogue of the approved stack is phase 3 work and this plane does not enable it (S3.2.2)")
            tagged = content.get("requirement_tags") or {}
            rid = catalog_id(project_id)
            with self.cp.store.read() as u:
                prior = u.projections.get(f"record:{CATALOG_RECORD}", rid)
                known = {p.entity_id for p in u.projections.list("requirement") if p.data.get("project_id") == project_id}
            if missing := sorted(set(tagged) - known):              # a misspelt id would tag nothing, and nobody would know
                raise ValidationError(f"requirement_tags: this project has no requirement {', '.join(missing)}: the packet lists them")
            self._current(prior, body)
            v = 0 if prior is None else prior.version
            self.cp.engine.put_record(CATALOG_RECORD, rid, {"signed": thaw(dict(signed))}, project_id=project_id, actor=ACTOR,
                                      idempotency_key=f"research-catalog:{record_digest(thaw(dict(signed)))}",
                                      expected_version=v)
            return "APPLIED"
        if body["decision"] == CLAIM_CHECK:
            return self._claim_check(project_id, body)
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

    def _claim_check(self, project_id: str, body: Mapping[str, Any]) -> str:
        """The only way a claim check is decided (CR-0067): the controller re-checks the verdicts it applies."""
        c = body["content"]
        if set(c) != {"check_id", "job_id", "verdict", "rationale"} or c["verdict"] not in ("PASS", "FAIL") \
                or not all(isinstance(c[k], str) and c[k].strip() for k in ("check_id", "job_id", "rationale")):
            raise ValidationError("a claim check decision is {check_id, job_id, verdict PASS or FAIL, rationale}")
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{R.CLAIM_CHECK}", c["check_id"])
        if p is None or p.data.get("project_id") != project_id or (p.data.get("checker") or {}).get("job_id") != c["job_id"]:
            raise NotFound(f"no claim check {c['check_id']} of job {c['job_id']} in this project")
        self._current(p, body)
        self.cp.verification_decision(c["job_id"], c["verdict"], c["rationale"], {"id": body["decided_by"], "kind": "human"})
        return "APPLIED"

    @staticmethod
    def _current(p: Any, body: Mapping[str, Any]) -> None:
        now = state_of(p)
        if dict(body["replaces"]) != now:
            raise PolicyDenied(f"research decision: it replaces version {body['replaces'].get('version')} and version "
                               f"{now['version']} is in force: read the packet again (a used decision never applies twice)")

    # ------------------------------------------------------------------ the maintenance job
    def step(self, project_id: str) -> list[str]:
        from asmh.evals.api import holds, move_aside, placed, refuse_aside, settling, write_json_atomic
        d, out = self.directory(project_id), []
        for f in sorted(d.glob("*.json")) if d.is_dir() else ():
            if f.name == PACKET or f.is_symlink() or (got := placed(f, self.log)) is None:
                continue
            raw = got[0]
            try:
                try:
                    signed = json.loads(raw.decode("utf-8"))
                except (ValueError, RecursionError):
                    if settling(f, *got):                        # still being copied
                        continue
                    raise ValidationError("it is not complete JSON") from None
                status = self.apply(project_id, signed)
            except AsmhError as e:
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
        if not holds(pf, packet):
            d.mkdir(parents=True, exist_ok=True)
            write_json_atomic(pf, packet)
            out.append(f"research packet written {pf}")
        return out


__all__ = ["CATALOG", "CATALOG_RECORD", "CLAIM_CHECK", "DEPTH", "FORMAT", "OPTIONAL_KEYS", "ResearchDecisions", "SOURCES_PATH", "TAGS", "api_operation_in_force", "catalog_content", "catalog_id", "requirement_tags",
           "decision_body", "owner_catalog", "state_of", "verify_api_catalog", "verify_decision"]
