"""Trace maintenance for the composed loop (S1.12.1; LLD C18.1/C18.4/C18.5; SR-11; G13).

The P10 trace report needs, per APPROVED criterion: a VALIDATED `realises` (INTERFACE -> CRITERION), a VALIDATED
`implements` into each such interface, and a VALIDATED `verifies` with behavioural PASS. `TraceMaintainer.step(pid)`
keeps those links in step with the project's records, one conductor round at a time, and returns what it did:

* realises: derived from the CURRENT design record (`interfaces[].realises`), origin COMPILER_DERIVED. The design
  record is the reviewed artifact (P07 needs its REVIEW grant), so the mapping is the reviewed one.
* verifies: one link per signed, CURRENT, PASS evidence record about a criterion
  (`subject.requirement.criterion_id`), EVIDENCE -> CRITERION, origin STRUCTURAL_ANALYSIS; behavioural PASS is the
  evidence's verified outcome (TEST_RESULT evidence ref).
* implements: derived from the same evidence and the obligation the verification controller observed it for
  (task.data.obligation_set, by the controller, same candidate commit): the verified commit (COMMIT, present only
  when a verified baseline names it) implements each interface of that obligation in the current design record.
  Builder-proposed implements links (trace_link.propose) are validated structurally when both endpoints are current.

Identities: links are proposed by the trace deriver service and validated by the trace validator
(`asmh-verification-controller`, the only service TraceGraph.validate accepts), never by the same identity. Every
write goes through TraceGraph (K5 checked, edge rules, hash-chained put_record); link ids are derived from the link's
endpoints and versions, so a repeated round changes nothing and a new version gets a new link (old ones go STALE).
Nothing here sets a criterion as covered: the report decides, in the guard's own transaction.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import RUNTIME_PHASE, ReadView, record_digest, thaw
from asmh.thread.evidence import (CurrentVersions, disk_coverage_problem, evidence_status, launch_coverage_problem,
                                  obligation_disk_problem, obligation_launch_problem)
from asmh.thread.proposals import derived_id
from asmh.thread.trace import RECORD, VALIDATOR_ID, TraceGraph
from asmh.thread.trace_report import approved_criteria

DERIVER = {"id": "asmh-trace-deriver", "kind": "service"}
VALIDATOR = {"id": VALIDATOR_ID, "kind": "service"}
SCHEMA_VERSION = "1.0.0-draft.3"

CurrentOf = Callable[[Any, str], Callable[[str, str], "str | None"]]


def evidence_node_versions(store: Any, cur: CurrentVersions | None,
                           revoked: Iterable[str] | None = None) -> Callable[[str, str], "str | None"]:
    """`extra` resolver for EVIDENCE nodes (A's trace_node_versions(view, pid, extra=...)): an evidence record is a
    current node only while it is this store's, signed, CURRENT (not revoked, every bound version in force) and PASS;
    its version is the record digest. Anything else, or no store / no current versions: None (fail closed)."""
    rev = set(revoked) if revoked is not None else (store.revoked_ids() if store is not None else set())

    def current(node_type: str, node_id: str) -> str | None:
        if node_type != "EVIDENCE" or store is None or cur is None:
            return None
        try:
            rec = store.get(node_id)
        except Exception:  # noqa: BLE001 - unknown, other project or tampered: not a current node (fail closed)
            return None
        if evidence_status(rec, cur, rev) != "CURRENT" or rec["result"]["outcome"] != "PASS":
            return None
        return record_digest(rec)
    return current


def _link(pid: str, edge: str, f: tuple[str, str, str], t: tuple[str, str, str], *, origin: str, at: str,
          commit: str, digest: str, evidence: list[dict]) -> dict[str, Any]:
    key = f"trace:{pid}:{edge}:{f[0]}:{f[1]}@{f[2]}->{t[0]}:{t[1]}@{t[2]}"
    return {"artifact_type": "TraceLink", "schema_version": SCHEMA_VERSION, "project_id": pid, "version": 1,
            "created_at": at, "produced_by": {"principal": dict(DERIVER)}, "link_id": derived_id("art", key),
            "from": {"type": f[0], "id": f[1], "version": f[2]}, "to": {"type": t[0], "id": t[1], "version": t[2]},
            "edge": edge, "origin": origin, "artifact_version": {"source_commit": commit, "artifact_digest": digest},
            "evidence": evidence, "validation": {"status": "PROPOSED"}}


def observed_obligations(view: Any, pid: str) -> dict[tuple[str, str], str]:
    """(evidence id, candidate commit) -> obligation id, from the obligation sets the verification controller wrote on
    the project's tasks (task.data.obligation_set, by == the controller; only CONTROLLER_OBSERVED entries). Evidence
    records do not name their obligation; the controller's committed observation does."""
    return {k: o["obligation_id"] for k, o in observed_observations(view, pid).items()}


def observed_observations(view: Any, pid: str) -> dict[tuple[str, str], dict]:
    """(evidence id, candidate commit) -> the controller's observation entry (as `observed_obligations`)."""
    out: dict[tuple[str, str], dict] = {}
    for t in view.projections("task"):
        d = thaw(t.data)
        os_ = d.get("obligation_set")
        if d.get("project_id") != pid or not isinstance(os_, Mapping) or os_.get("by") != VALIDATOR_ID:
            continue
        for o in os_.get("observed") or []:
            if (isinstance(o, Mapping) and o.get("channel") == "CONTROLLER_OBSERVED"
                    and all(isinstance(o.get(k), str) for k in ("evidence_id", "obligation_id", "candidate"))):
                out[(o["evidence_id"], o["candidate"])] = dict(o)
    return out


def approval_binds_version(approval: Mapping[str, Any], requirement_id: str, version: str) -> bool:
    """A SPEC approval binds exactly this requirement version: its recorded binds name the requirement at `version`
    (K5 approval binds: requirement_versions [{id, version}]); a grant of another version approves nothing here."""
    binds = approval.get("binds") if isinstance(approval.get("binds"), Mapping) else {}
    for b in binds.get("requirement_versions") or []:
        if isinstance(b, Mapping) and b.get("id") == requirement_id and str(b.get("version")) == str(version):
            return True
    return False


class TraceMaintainer:
    """`current_of(view, pid)` -> current(type, id): the SAME resolver the P10 guard uses (A's trace_node_versions
    with extra=evidence_node_versions(...)). `evidence_store_of(pid)` -> EvidenceStore | None.
    `current_versions(view, pid)` -> CurrentVersions in force for the project (None: no evidence counts).
    `design_of(view, pid)` -> the current design record's content (dict) or None."""

    def __init__(self, engine: Any, *, current_of: CurrentOf, evidence_store_of: Callable[[str], Any],
                 current_versions: Callable[[Any, str], "CurrentVersions | None"],
                 design_of: Callable[[Any, str], "Mapping[str, Any] | None"], clock: Callable[[], str],
                 phase: int = RUNTIME_PHASE):
        self.engine, self.current_of, self.store_of = engine, current_of, evidence_store_of
        self.current_versions, self.design_of, self.clock, self.phase = current_versions, design_of, clock, phase

    def _graph(self, pid: str) -> TraceGraph:
        return TraceGraph.of_project(self.engine, self.current_of, pid, phase=self.phase)

    def plan(self, pid: str) -> tuple[list[tuple[dict, dict]], list[str]]:
        """(links to propose/validate with their validation assurance, builder links to validate), read from one
        transaction view."""
        store = self.store_of(pid)
        evidence = list(store.all_evidence()) if store is not None else []
        at = self.clock()
        want: list[tuple[dict, dict]] = []
        builder: list[str] = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            cur = self.current_of(view, pid)
            cv = self.current_versions(view, pid)
            criteria = set(approved_criteria(view, pid))
            design = self.design_of(view, pid) or {}
            ifaces = {i.get("id"): i for i in design.get("interfaces") or [] if isinstance(i, dict)}
            obls = {o.get("id"): o for o in design.get("test_obligations") or [] if isinstance(o, dict)}
            design_digest = record_digest(design) if design else None
            crit_v = {c: cur("CRITERION", c) for c in criteria}
            # realises: from the reviewed design record, at the verified commit in force
            if design_digest and cv is not None and cv.source_commit:
                for iid, i in sorted(ifaces.items()):
                    iv = cur("INTERFACE", iid)
                    for c in sorted(set(i.get("realises") or [])):
                        if iv and crit_v.get(c):
                            want.append((_link(pid, "realises", ("INTERFACE", iid, iv), ("CRITERION", c, crit_v[c]),
                                               origin="COMPILER_DERIVED", at=at, commit=cv.source_commit,
                                               digest=design_digest,
                                               evidence=[{"method": "PROVENANCE_RECORD",
                                                          "ref": f"design:{design_digest}"}]), {}))
            # checkpoint 24 round 2 (FR-DT-02, LLD C18.3 "requirement -> child (derives)", C18.5 "approval authorises"):
            # the backward query from a delivered commit reaches the requirement VERSION only through a derives link
            # (requirement -> its criterion, read from the APPROVED requirement record that names the criterion) and
            # counts it approved only through an approves link (a GRANTED SPEC approval of exactly that requirement
            # version, read from B's approval record; the APPROVAL node is current only while GRANTED). Before, the
            # composed loop had neither, so no backward query from a commit reached any requirement.
            if cv is not None and cv.source_commit:
                for c in sorted(criteria):
                    rid = c.split(".", 1)[0]
                    rv = cur("REQUIREMENT", rid)
                    if rv and crit_v.get(c):
                        rdig = record_digest({"requirement": rid, "version": rv})
                        want.append((_link(pid, "derives", ("REQUIREMENT", rid, rv), ("CRITERION", c, crit_v[c]),
                                           origin="STRUCTURAL_ANALYSIS", at=at, commit=cv.source_commit,
                                           digest=rdig, evidence=[{"method": "PROVENANCE_RECORD",
                                                                   "ref": f"requirement:{rid}@{rv}"}]), {}))
                for a in view.projections("approval"):
                    ad = thaw(a.data)
                    subj = ad.get("subject") if isinstance(ad.get("subject"), Mapping) else {}
                    if (ad.get("project_id") != pid or a.state != "GRANTED" or ad.get("kind") != "SPEC"
                            or subj.get("type") != "requirement" or not isinstance(subj.get("id"), str)):
                        continue
                    av, rv = cur("APPROVAL", a.entity_id), cur("REQUIREMENT", subj["id"])
                    if av and rv and approval_binds_version(ad, subj["id"], rv):
                        want.append((_link(pid, "approves", ("APPROVAL", a.entity_id, av),
                                           ("REQUIREMENT", subj["id"], rv), origin="STRUCTURAL_ANALYSIS", at=at,
                                           commit=cv.source_commit, digest=str(ad.get("binds_digest")),
                                           evidence=[{"method": "PROVENANCE_RECORD",
                                                      "ref": f"approval:{a.entity_id}@{av}"}]), {}))
            observed = observed_observations(view, pid)
            live = [r for r in evidence if cur("EVIDENCE", r["id"])]
            # CR-0020: per (obligation, candidate), the records that pass the launch rule, for the coverage check
            pairs: dict[tuple[Any, str], list] = {}
            for r in live:
                o = observed.get((r["id"], r["subject"]["source_commit"]))
                ob_ = obls.get((o or {}).get("obligation_id"))
                if o is not None and not obligation_launch_problem(r, ob_, o) and not obligation_disk_problem(r, o):
                    pairs.setdefault((o["obligation_id"], r["subject"]["source_commit"]), []).append((r, o))
            # verifies + implements: from signed, CURRENT, PASS evidence
            for rec in evidence:
                ev_v = cur("EVIDENCE", rec["id"])
                if not ev_v:
                    continue
                subj = rec["subject"]
                crit = (subj.get("requirement") or {}).get("criterion_id")
                commit, digest = subj["source_commit"], subj["artifact_digests"][0]
                ref = [{"method": "TEST_RESULT", "ref": rec["id"]}]
                observation = observed.get((rec["id"], commit))
                ob = obls.get((observation or {}).get("obligation_id"))
                # CR-0020: a record counts only under the launch configuration its observed obligation requires
                # (no observation: the default launch only)
                # CR-0022: and agrees with the controller's disk check; a side-effect obligation needs a disk record
                key = ((observation or {}).get("obligation_id"), commit)
                if obligation_launch_problem(rec, ob, observation) or obligation_disk_problem(rec, observation) or (
                        observation is not None and (launch_coverage_problem(ob, pairs.get(key, []))
                                                     or disk_coverage_problem(ob, pairs.get(key, [])))):
                    continue
                if crit in criteria and crit_v.get(crit):
                    want.append((_link(pid, "verifies", ("EVIDENCE", rec["id"], ev_v),
                                       ("CRITERION", crit, crit_v[crit]), origin="STRUCTURAL_ANALYSIS", at=at,
                                       commit=commit, digest=digest, evidence=ref), {"behavioural": "PASS"}))
                cv_commit = cur("COMMIT", commit)
                if ob is not None and cv_commit:
                    for iid in sorted(set(ob.get("interfaces") or [])):
                        iv = cur("INTERFACE", iid)
                        if iv:
                            want.append((_link(pid, "implements", ("COMMIT", commit, cv_commit), ("INTERFACE", iid, iv),
                                               origin="STRUCTURAL_ANALYSIS", at=at, commit=commit, digest=digest,
                                               evidence=ref), {}))
            # checkpoint 24 round 2 (FR-DT-02, "a backward query from every delivered digest"): the commit delivered on
            # the protected branch is the merge commit of a reconciled merge, not the candidate the signed evidence
            # binds. The integration controller's verified-baseline record (the record the COMMIT node itself is
            # current through) states that the merge commit's tree is the merge tree integration verification ran
            # on, built from `verified_commit`; the merge commit therefore implements what the verified candidate
            # implements. Before, no link left the delivered commit, so its backward query reached nothing.
            impl = {}
            for lk, _ in want:
                if lk["edge"] == "implements":
                    impl.setdefault(lk["from"]["id"], []).append(lk)
            for b in view.projections("record:verified_baseline"):
                bd = thaw(b.data)
                merged, verified = bd.get("commit"), bd.get("verified_commit")
                if (bd.get("project_id") != pid or not isinstance(merged, str) or merged == verified
                        or not cur("COMMIT", merged)):
                    continue
                for lk in impl.get(verified, []):
                    t = lk["to"]
                    want.append((_link(pid, "implements", ("COMMIT", merged, cur("COMMIT", merged)),
                                       (t["type"], t["id"], t["version"]), origin="STRUCTURAL_ANALYSIS", at=at,
                                       commit=merged, digest=record_digest(bd),
                                       evidence=[{"method": "PROVENANCE_RECORD",
                                                  "ref": f"verified_baseline:{b.entity_id}@{b.version}"}]), {}))
            for p in view.projections(f"record:{RECORD}"):
                d = thaw(p.data)
                if (d.get("project_id") == pid and d["edge"] == "implements" and d["origin"] == "AGENT_PROPOSED"
                        and d["validation"]["status"] == "PROPOSED"
                        and all(cur(n["type"], n["id"]) == str(n["version"]) for n in (d["from"], d["to"]))):
                    builder.append(d["link_id"])
        uniq = {lk["link_id"]: (lk, a) for lk, a in want}
        return list(uniq.values()), builder

    def step(self, pid: str) -> list[dict[str, Any]]:
        """One round: propose missing links, validate PROPOSED ones. Returns the actions taken."""
        links, builder = self.plan(pid)
        with self.engine.store.read() as u:
            asked = [thaw(p.data) for p in (u.projections.get(f"record:{RECORD}", lid) for lid in builder) if p is not None]
        graph, at, actions = self._graph(pid).as_of_now([*(lk for lk, _ in links), *asked]), self.clock(), []
        for lk, assurance in links:
            with self.engine.store.read() as u:
                prior = u.projections.get(f"record:{RECORD}", lk["link_id"])
            if prior is None:
                graph.propose(lk, actor=DERIVER, idempotency_key=f"derive:{lk['link_id']}")
                actions.append({"action": "proposed", "edge": lk["edge"], "link_id": lk["link_id"]})
            elif thaw(prior.data)["validation"]["status"] != "PROPOSED":
                continue
            out = graph.validate(lk["link_id"], by=VALIDATOR, at=at, assurance=assurance)
            actions.append({"action": "validated", "edge": lk["edge"], "link_id": lk["link_id"],
                            "status": out["validation"]["status"]})
        for lid in builder:
            out = graph.validate(lid, by=VALIDATOR, at=at, assurance={})
            actions.append({"action": "validated", "edge": "implements", "link_id": lid,
                            "status": out["validation"]["status"]})
        return actions


__all__ = ["DERIVER", "TraceMaintainer", "evidence_node_versions", "observed_obligations"]
