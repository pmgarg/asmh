"""Library compatibility of a merge tree on the running control plane (S2.7.4; K06, LLD C10.17 "domain analyzers"; C13.13).

A LIBRARY product with a C or C++ ``LIBRARY_API`` in its current design is also checked against what its consumers already have.
After the merge-tree product session, :class:`LibraryCompat` installs the target revision and the exact merge tree in the
controller's toolchain sandbox, runs the ABI_API analyzer and binds its verdict with ``compat_analysis`` (asmh.arch) to the two
consumer-visible contract digests; ``interface_change`` then decides: contract parts, the analyzer's verdict, the breaking-change
policy and the version rule. The result is one ``record:library_compat`` per merge tree and target revision:

* ``PASS``: compatible, or a breaking change under a strictly higher interface version;
* ``BREAKING``: refused (policy FORBIDDEN, or no higher version): the merge is refused and the task goes back to planning;
* ``UNKNOWN``: waits for an architect: a human REVIEW approval bound to this record is requested; denied, the merge is refused;
* ``NO_EARLIER_LIBRARY``: a greenfield project whose target revision has no installable library yet: there is no consumer.

The OLD contract and declared API are those recorded for the target revision's own tree, i.e. of the merge that produced it. Without
such a record (the first analysed merge) the contract in force stands for both sides and the declared API of the old side is not
known, so the source side is unchecked and the verdict is never better than UNKNOWN.

An analyzer verdict counts only after the tool qualified on the seeded suite (``record:analyzer_qualification``, for exactly this
tool version, analyzer image and suite; run here once, from the harness's own sources). Not qualified: no analysis, UNKNOWN.

Trusted: records only as the verification controller committed them for this project (``committed_writes``: an altered, older or
foreign copy is refused); the merge check reads the record of exactly this tree, target head, design contracts and manifest, so a
record of any other one authorises nothing. Active only from phase 2 (:func:`attach`)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import workdirs
from asmh.arch.api import (analyzer_required, compat_analysis, contract_digest, current_design_record, interface_change,
                           tool_covers)
from asmh.core.api import ReadView, Unavailable, new_id, record_digest, thaw
from asmh.sched.phase2_product import product_phase
from asmh.sched.design_stage import _parse, compilation_of
from asmh.verify.api import (ABI_CLASS, ABI_TOOL, PHASE2_PRODUCT, VERIFICATION_CONTROLLER, AbiAnalyzer, ExecutorUnavailable, Reason, RemoteAbi,
                             abi_suite_digest, analyze_library_change, committed_writes, freeze, native_adapter,
                             run_abi_qualification, tool_identity)

RECORD, QUALIFICATION, SUBJECT = "library_compat", "analyzer_qualification", "library_compat"
REVIEW_EXPIRES_S = 7 * 86400
LIVE = ("REQUESTED", "GRANTED", "DENIED")
PROTECTED_KEYS = ("journeys", "checks")                 # QA material never enters this record


def attach(cp: Any, pv: Any, host: Any) -> None:
    """Give the plane's ProductValidation its compatibility check (nothing before phase 2)."""
    if product_phase(cp) >= PHASE2_PRODUCT:
        pv.compat = LibraryCompat(cp.engine, cp.approvals, cp.clock.iso, pv, host)


def subject_binds(cp: Any) -> dict:
    return {SUBJECT: compat_binds} if product_phase(cp) >= PHASE2_PRODUCT else {}


def compat_binds(view: Any, record_id: str) -> dict | None:
    """Binds provider of approval subject ``library_compat``: the analysis exactly as recorded; None for an unknown record."""
    p = view.projection(f"record:{RECORD}", record_id)
    return None if p is None else {"artifact_digests": [_body_digest(thaw(p.data))]}


def _body_digest(d: Mapping) -> str:
    return record_digest({k: v for k, v in d.items() if k != "project_id"})


class LocalAbi:
    """The analyzer where this process runs candidates itself; asmh.verify.api.RemoteAbi is the same in the verification controller's service."""

    def __init__(self, analyzer: Any):
        self.analyzer = analyzer

    def identity(self) -> str:
        return tool_identity(self.analyzer)

    def qualify(self, at: str) -> dict:
        return run_abi_qualification(self.analyzer, at)

    def change(self, repo: Any, old: str, new: str, old_manifest: Mapping, new_manifest: Mapping, *, interface_id: str, at: str) -> dict:
        with workdirs.held("compat") as d:
            return analyze_library_change(freeze(repo, old, Path(d) / "old"), freeze(repo, new, Path(d) / "new"), old_manifest, new_manifest,
                                          interface_id=interface_id, old_digest="", new_digest="", at=at, analyzer=self.analyzer)


class LibraryCompat:
    def __init__(self, engine: Any, approvals: Any, clock: Callable[[], str], pv: Any, host: Any,
                 analyzer: Callable[[], Any] | None = None):
        self.engine, self.approvals, self.clock, self.pv, self.host = engine, approvals, clock, pv, host
        self.analyzer = analyzer or (lambda: AbiAnalyzer(engine=getattr(pv, "runs_on", None)))      # as the product itself runs

    # ------------------------------------------------------------------ committed facts
    def _view(self, fn):
        with self.engine.store.read() as u:
            return fn(ReadView(u))

    def _records(self, project_id: str, rtype: str) -> list[tuple[str, dict]]:
        def read(v):
            rows = [(p.entity_id, committed_writes(v, rtype, p.entity_id, project_id)[-1])
                    for p in v.projections(f"record:{rtype}") if p.data.get("project_id") == project_id]
            return sorted(rows, key=lambda r: (r[1]["order"], r[0]))
        return self._view(read)

    def interfaces(self, project_id: str) -> list[dict]:
        """The LIBRARY_API interfaces of the current design whose changes need the ABI_API analyzer. Without a current, valid
        design nobody knows whether there is one: Unavailable, never an empty list."""
        comp, why = self._view(lambda v: compilation_of(current_design_record(v, project_id)))
        if comp is None:
            raise Unavailable(f"library compatibility cannot be decided: {why}")
        return [i for i in thaw(comp.get("interfaces") or ()) if i.get("kind") == "LIBRARY_API"
                and analyzer_required("LIBRARY_API", i.get("binding")) == ABI_CLASS and tool_covers(ABI_TOOL, i.get("binding"))]

    def _manifest(self, project_id: str) -> dict | None:
        ma = self.pv.registry(project_id).active(self.pv.requirements(project_id).digest)
        return None if ma is None else thaw(ma.manifest)

    def _key(self, project_id: str, tree: str, target: str, ifaces: list[dict], manifest: Mapping | None) -> str:
        return record_digest({"tree": tree, "target": target, "suite": abi_suite_digest(),
                              "contracts": {i["id"]: contract_digest(i) for i in ifaces},
                              "manifest": record_digest({k: v for k, v in (manifest or {}).items() if k not in PROTECTED_KEYS})})

    def record(self, project_id: str, tree: str, target: str | None = None) -> tuple[str, dict] | None:
        """The latest analysis of exactly ``tree`` under the design contracts, manifest and seeded suite in force now (on
        ``target`` when given; the integration controller itself refuses a tree whose target revision moved)."""
        ifaces, manifest = self.interfaces(project_id), self._manifest(project_id)
        for rid, d in reversed(self._records(project_id, RECORD)):
            if d["tree"] == tree and target in (None, d["target_revision"]) \
                    and d["key"] == self._key(project_id, tree, d["target_revision"], ifaces, manifest):
                return rid, d
        return None

    # ------------------------------------------------------------------ qualification
    def qualification(self, project_id: str, analyzer: Any) -> dict:
        want = (analyzer.identity(), abi_suite_digest())
        for _rid, q in reversed(self._records(project_id, QUALIFICATION)):
            if (q["result"]["tool_version"], q["result"]["suite"]) == want:
                return q["result"]
        res = analyzer.qualify(self.clock())
        self._put(project_id, QUALIFICATION, {"result": res}, f"abi-qual:{want[0]}:{want[1]}")
        return res

    def _put(self, project_id: str, rtype: str, body: Mapping, key: str) -> tuple[str, dict]:
        rid, order = new_id("art"), len(self._records(project_id, rtype)) + 1
        self.engine.put_record(rtype, rid, {**body, "order": order, "at": self.clock()}, project_id=project_id,
                               actor=dict(VERIFICATION_CONTROLLER), idempotency_key=f"{key}:{project_id}")
        return self._records(project_id, rtype)[-1]

    # ------------------------------------------------------------------ one analysis
    def analyse(self, project_id: str, *, tree: str, target_revision: str, candidate: str) -> dict | None:
        """The record of the merge tree (made once), or None when the product has no C or C++ library interface."""
        ifaces = self.interfaces(project_id)
        if not ifaces:
            return None
        have = self.record(project_id, tree, target_revision)
        if have is None:
            manifest = self._manifest(project_id)
            try:
                body = self._run(project_id, tree, target_revision, candidate, ifaces, manifest)
            except ExecutorUnavailable as e:
                raise Unavailable(f"library compatibility analysis: {e}") from None
            key = self._key(project_id, tree, target_revision, ifaces, manifest)
            have = self._put(project_id, RECORD, {**body, "key": key, "tree": tree, "target_revision": target_revision},
                             f"library-compat:{key}")
        rid, rec = have
        if rec["outcome"] == "UNKNOWN":
            self._ask(project_id, rid, rec)
        return rec

    def _run(self, project_id: str, tree: str, target: str, candidate: str, ifaces: list[dict], manifest: Mapping | None) -> dict:
        target_tree = self.host.tree_of(target)
        base = next((d for _r, d in reversed(self._records(project_id, RECORD)) if d["tree"] == target_tree), None)
        public = {k: v for k, v in (manifest or {}).items() if k not in PROTECTED_KEYS}
        out = {"interfaces": {i["id"]: i for i in ifaces}, "manifest": public, "baseline": None if base is None else base["key"],
               "analyses": [], "verdicts": {}, "qualification": None}
        if manifest is None or native_adapter(manifest) != "TEST_HOST":
            return {**out, "outcome": "UNKNOWN", "reasons": ["the active manifest does not run this library (no TEST_HOST adapter)"]}
        remote = getattr(self.pv, "remote", None)
        an = LocalAbi(self.analyzer()) if remote is None else RemoteAbi(remote.service)
        q = self.qualification(project_id, an)
        out["qualification"] = q["digest"]
        old_manifest = thaw(base["manifest"]) if base is not None else {**public, "interfaces": {}}
        old_ifaces = base["interfaces"] if base is not None else out["interfaces"]
        first = ifaces[0]
        mc = self.host.commit_tree(tree, [target, candidate], f"library compatibility of {candidate[:12]}\n")
        r = an.change(self.host.repo, target, mc, old_manifest, public, interface_id=first["id"], at=self.clock())
        report = r["report"]
        if base is None and report["old"]["artifact"] is None and self._greenfield(project_id):
            return {**out, "outcome": "NO_EARLIER_LIBRARY", "report": report,
                    "reasons": ["the target revision installs no library yet: there is no consumer to stay compatible with"]}
        analyses: dict = {}
        if q.get("qualified") is True and r["tool_version"] == q["tool_version"]:
            for i in ifaces:
                k, a = compat_analysis(i["id"], contract_digest(old_ifaces.get(i["id"], i)), contract_digest(i),
                                       r["analyzer_class"], r["tool"], r["tool_version"], r["verdict"], r["report_ref"], r["at"])
                analyses.setdefault(k, []).append(a)
                out["analyses"].append({"interface": k[0], "old_digest": k[1], "new_digest": k[2], **a})
        reasons, worst = [], "PASS"
        gone = sorted(set(old_ifaces) - set(out["interfaces"]))
        if gone:
            worst = "BREAKING"
            reasons.append(f"library interfaces {gone} of the target revision are not in the current design")
        for i in ifaces:
            v, err = interface_change(old_ifaces.get(i["id"], i), i, analyses)
            out["verdicts"][i["id"]] = v
            if err:
                worst = "BREAKING"
                reasons.append(err)
            elif "UNKNOWN" in v and worst == "PASS":
                worst = "UNKNOWN"
        reasons += report["reasons"]
        if not analyses:
            reasons.append(f"K06: the analyzer is not qualified (mismatches {q.get('mismatches')}): its verdict is not used")
        return {**out, "outcome": worst, "reasons": reasons, "report": report}

    def _greenfield(self, project_id: str) -> bool:
        p = self._view(lambda v: v.projection("project", project_id))
        return p is not None and p.data.get("kind") == "GREENFIELD"

    # ------------------------------------------------------------------ the architect's review of an UNKNOWN
    def _approvals(self, project_id: str, rid: str) -> list:
        return [a for a in self._view(lambda v: list(v.projections("approval"))) if a.data.get("project_id") == project_id
                and thaw(a.data.get("subject") or {}) == {"type": SUBJECT, "id": rid}]

    def _live(self, a: Any) -> bool:
        """The ask or decision still stands: a refusal does not lapse, an ask and a grant end at their `expires_at`."""
        end = a.data.get("expires_at")
        return a.state == "DENIED" or (a.state in LIVE and bool(end) and _parse(end) > _parse(self.clock()))

    def _ask(self, project_id: str, rid: str, rec: Mapping) -> None:
        asked = self._approvals(project_id, rid)
        if any(self._live(a) for a in asked):
            return
        self.approvals.request(project_id=project_id, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"{SUBJECT}/{rid}"},
                               binds={"artifact_digests": [_body_digest(rec)]}, subject=(SUBJECT, rid),
                               requested_by=dict(VERIFICATION_CONTROLLER), required_role="reviewer",
                               expires_in_s=REVIEW_EXPIRES_S, idempotency_key=f"library-compat-review:{rid}:{len(asked)}")

    def pending(self, project_id: str, tree: str) -> list[str]:
        """REQUESTED architect reviews of the merge tree: the worker waits for the human instead of refusing."""
        return sorted(a.entity_id for rid, d in self._records(project_id, RECORD) if d["tree"] == tree and d["outcome"] == "UNKNOWN"
                      for a in self._approvals(project_id, rid) if a.state == "REQUESTED" and self._live(a))

    # ------------------------------------------------------------------ the merge check
    def merge_check(self, project_id: str, tree: str) -> tuple[bool, Any]:
        try:
            if not self.interfaces(project_id):
                return True, ""
        except Unavailable as e:
            return False, Reason("PV_NOT_PASS", f"K06: {e}")
        have = self.record(project_id, tree)
        if have is None:
            return False, Reason("PV_NO_SESSION", f"K06: no current library compatibility analysis of merge tree {tree}")
        rid, rec = have
        if rec["outcome"] in ("PASS", "NO_EARLIER_LIBRARY"):
            return True, ""
        if rec["outcome"] == "UNKNOWN":
            now = {"artifact_digests": [_body_digest(rec)]}
            for a in self._approvals(project_id, rid):
                if a.state == "GRANTED" and thaw(a.data.get("binds")) == now and self._live(a):
                    return True, ""
                if a.state == "DENIED":
                    return False, Reason("PV_SESSION_FAILED", f"K06: the architect refused the change ({rec['reasons'][:3]})")
            return False, Reason("PV_NOT_PASS", f"K06: compatibility UNKNOWN, awaiting an architect ({rec['reasons'][:3]})")
        return False, Reason("PV_SESSION_FAILED", f"K06: library change is BREAKING: {rec['reasons'][:3]}")


__all__ = ["LibraryCompat", "QUALIFICATION", "RECORD", "SUBJECT", "attach", "compat_binds", "subject_binds"]
