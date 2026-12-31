"""Gate evidence of a release (C14, FR-GT-01, FR-GT-02, FR-RL-02): what the verification controller can say about the ten gates of exactly this
commit, tree and release file, signed as GATE_ITEM records, and the inputs the project's one gate service evaluates them with.

One rule for every item: `judge` derives the answer from committed, authenticated records NOW, a record binds the digest of that answer and of
the facts it rests on as its suite, and the versions in force carry the digest derived now. So a record counts only while the same answer still
follows from the same facts; whatever changed makes it STALE, and nobody has to remember which change matters. An item without an answer yet
gets no record (its gate is PENDING) and `open_items` says what it waits for. Nothing here comes from the release's command or its entity.

Items: REQ-1 the approved requirements; REQ-2, ARC-1, ARC-2, ARC-3, QLT-1 the controller's evidence of the merge that made this tree; FUN-1,
RGR-1, SEC-2 the release-scope verification of this commit; FUN-2 a person's semantic review of this commit (no judge is calibrated yet); APV-1,
APV-2, APV-3 the product sessions of this file. SUP-1, SUP-2, DAT-1, OPS-1, OPS-2 and SEC-1 are asmh.release's; without them their gates wait."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from asmh.core.api import AsmhError, PolicyDenied, PreconditionFailed, ReadView, ValidationError, bytes_digest, new_id, record_digest, thaw, workdirs
from asmh.gates.api import NOT_APPLICABLE, ApplicabilityContext, GateInputs
from asmh.release.api import CONTROLLER, PRODUCTION, STAGING, Unsigned, signer
from asmh.sched.release_tree import BASELINE, manifest_of
from asmh.sched.sign_in_reviews import sign_in_answer
from asmh.verify.api import ReleaseUnderTest, freeze, gate_checks, judged_verdict, release_run, semantic_check, trace_facts

RULES = "release-gates/1"
SUITE = "release-gate:"
VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}
CARRIED = (("REQUIREMENTS", "REQ-2"), ("ARCHITECTURE", "ARC-1"), ("ARCHITECTURE", "ARC-2"), ("ARCHITECTURE", "ARC-3"), ("QUALITY", "QLT-1"))
VERIFIED = (("FUNCTIONALITY", "FUN-1"), ("REGRESSION", "RGR-1"), ("SECURITY", "SEC-2"), ("REQUIREMENTS", "REQ-3"), ("FUNCTIONALITY", "FUN-3"))
MEASURED = (("ARCHITECTURE", "ARC-1"), ("ARCHITECTURE", "ARC-3"), ("QUALITY", "QLT-1"))
RELEASE_CANDIDATE = "RELEASE_CANDIDATE"
RISKY = ("HIGH", "CRITICAL")
SERVICE_ITEMS = frozenset(i for _g, i in (*CARRIED, *VERIFIED)) | {"REQ-1", "FUN-2", "APV-1", "APV-2", "APV-3", "OPS-3"}      # those of the row RELEASE_PRODUCT
AGAIN_S = 600
WORSE = {"PASS": 0, "UNVERIFIABLE": 1, "FAIL": 2}


@dataclass(frozen=True)
class Answer:
    outcome: str | None                         # PASS | FAIL | None: nothing decides it yet
    why: str
    facts: Mapping[str, Any] = field(default_factory=dict)

    def digest(self, gate: str, item: str) -> str:
        return record_digest({"rules": RULES, "gate": gate, "item": item, "outcome": self.outcome, "facts": dict(self.facts)})


def _approved(view: Any, pid: str) -> dict[str, int]:
    """{requirement: version} approved now. An answer names everything it rests on that can change: whoever signed it is then asked again at once."""
    return {p.entity_id: int(p.data.get("version", 1)) for p in view.projections("requirement") if p.data.get("project_id") == pid and p.state == "APPROVED"}


def tree_digest(tree: str) -> str:
    from asmh.sched.phase2_gates import tree_digest as of
    return of(tree)


class ReleaseGates:
    """`file(digest)`: the bytes of a release file; `more(view, manifest)`: ({suite id: digest}, {suite id: environment digest}) in force of the
    release path's own evidence; `targets(project id)`: the running environments a release of the project goes to; `envelope(ref)`: a signed
    record of the build, by which the verification controller's service knows a release file."""

    def __init__(self, cp: Any, *, file: Callable[[str], bytes], more: Callable[[Any, Mapping[str, Any]], tuple[Mapping[str, str], Mapping[str, str]]],
                 targets: Callable[[str], Iterable[str]], envelope: Callable[[str], Mapping[str, Any]] | None = None):
        self.cp, self.file, self.more, self.targets, self.envelope = cp, file, more, targets, envelope
        self._look: ContextVar[dict[str, GateInputs] | None] = ContextVar("release_gates_look", default=None)

    @contextmanager
    def one_look(self) -> Iterator[None]:
        """Within it the ten gates of a release are asked with the inputs read once (they are the same for each gate; the evidence is read for
        every gate). Only around one evaluation of the gates: never held over a step that changes something."""
        token = self._look.set({})
        try:
            yield
        finally:
            self._look.reset(token)

    # ------------------------------------------------------------------------------------------------ what is read
    def _ports(self, project_id: str) -> Mapping[str, Any]:
        ports = None if self.cp.phase2 is None else self.cp.phase2.gates.composed.get(project_id)
        if ports is None or ports.get("publisher") is None:
            raise PreconditionFailed(f"project {project_id} has no verification plane composed: nothing can be signed about its releases")
        return ports

    @staticmethod
    def _manifest(view: Any, release_id: str) -> dict[str, Any]:
        man = manifest_of(view, release_id)
        if man is None:
            raise PreconditionFailed(f"release {release_id} has no manifest")
        return man

    def _baseline(self, view: Any, man: Mapping[str, Any]) -> dict[str, Any]:
        rows = [thaw(p.data) for p in view.projections(BASELINE) if (p.data.get("project_id"), p.data.get("commit"), p.data.get("tree"))
                == (man["project_id"], man["source_commit"], man["source_tree"]) and int(p.data.get("sequence", 0)) >= 1]
        if not rows:
            raise PreconditionFailed("the release was not built from a verified merge")
        return max(rows, key=lambda r: r["sequence"])

    # ------------------------------------------------------------------------------------------------ the answers
    def judge(self, view: Any, release_id: str) -> dict[tuple[str, str], Answer]:
        man = self._manifest(view, release_id)
        pid = str(man["project_id"])
        parts: tuple[Callable[[], dict[tuple[str, str], Answer]], ...] = (
            lambda: {("REQUIREMENTS", "REQ-1"): self._requirements(view, release_id, man)}, lambda: self._merged(view, pid, man),
            lambda: self._verified(view, pid, man), lambda: {("FUNCTIONALITY", "FUN-2"): self._reviewed(view, pid, man)},
            lambda: self._product(view, pid, man), lambda: {("OPERATIONS", "OPS-3"): self._monitored(view, pid, release_id)})
        names = ((("REQUIREMENTS", "REQ-1"),), CARRIED, tuple(VERIFIED),
                 (("FUNCTIONALITY", "FUN-2"),), (("FUNCTIONALITY", "APV-1"), ("FUNCTIONALITY", "APV-2"), ("OPERATIONS", "APV-3")), (("OPERATIONS", "OPS-3"),))
        out: dict[tuple[str, str], Answer] = {}
        for part, items in zip(parts, names):
            try:
                out |= part()
            except AsmhError as e:                              # what cannot be read is no answer, and says so
                out |= dict.fromkeys(items, Answer(None, f"cannot be read: {e.detail}"[:600]))
        return out

    def _monitored(self, view: Any, pid: str, release_id: str) -> Answer:
        if self.cp.operations is None:
            return Answer(None, "no operations component is composed: nobody watches the product")
        got = Answer(*self.cp.operations.monitoring_answer(view, pid, release_id))
        declared = self.cp.operations.resilience.in_force(view, pid) if self.cp.verification_service is not None else None
        # the service signs which declaration it was shown: another one is another question
        return got if declared is None else replace(got, facts={**got.facts, "declaration": declared["digest"]})

    def _operations(self, view: Any, pid: str, a: Answer | None) -> dict[str, Any]:
        """What the service is told for OPS-3: the declaration in force, and the dependencies of which an alert is what shows their failure."""
        declared = self.cp.operations.resilience.in_force(view, pid) if a is not None and self.cp.operations is not None else None
        return {} if declared is None else {"declaration": declared["text"], "alerted": sorted(n for n, by in (a.facts.get("seen_by") or {}).items() if by == "alert")}

    def _requirements(self, view: Any, release_id: str, man: Mapping[str, Any]) -> Answer:
        bad = self.cp.release_machine.requirement_problems(view, release_id)
        rows = [view.projection("requirement", r["id"]) for r in man["requirement_versions"]]
        bad += [f"requirement {p.entity_id} is stale" for p in rows if p is not None and p.data.get("stale")]
        return Answer("FAIL" if bad else "PASS", "; ".join(bad) or f"{len(rows)} requirements in scope are approved in the released version",
                      {"requirements": [dict(r) for r in man["requirement_versions"]], "problems": bad, "approved": _approved(view, str(man["project_id"]))})

    def _merged(self, view: Any, pid: str, man: Mapping[str, Any]) -> dict[tuple[str, str], Answer]:
        """The items a merge decides are about a tree, a rule set, an environment and a policy bundle. The merge that made this tree has them for
        exactly this tree; whether they still count is asked with the versions in force now."""
        ports, base = self._ports(pid), self._baseline(view, man)
        store, env = ports["publisher"].store, ports["environment"].current_digest()
        suites, bundle, revoked = self.cp.phase2.gates.suites(view, pid, str(base["merge_request"])), ports["publisher"].bundle_in_force(), store.revoked_ids()
        out: dict[tuple[str, str], Answer] = {}
        for gate, item in CARRIED:
            mine = [r for r in store.by_subject({"scope": "GATE_ITEM", "subject": {"gate_item": {"gate": gate, "item": item}}})
                    if r["subject"]["source_commit"] == base["verified_commit"] and r["subject"]["artifact_digests"] == [tree_digest(base["tree"])]]
            now = [r for r in mine if r["id"] not in revoked and r["environment_digest"] == env and r["policy_bundle"] == bundle
                   and suites.get(r["test_suite"]["suite_id"]) == r["test_suite"]["digest"]]
            if not now:
                out[gate, item] = Answer(None, f"no {item} evidence in force about the merge of {base['tree'][:12]}" + (
                    f" ({len(mine)} record(s) of other rules, requirements or environments)" if mine else ""))
                continue
            worst = max(now, key=lambda r: (WORSE.get(r["result"]["outcome"], 1), r["id"]))
            if item == "ARC-2" and worst["result"]["outcome"] == "UNVERIFIABLE" and (
                    seen := self._observed_interfaces(view, pid, man, trace_facts.unmatched_of(worst["result"].get("details", "")))) is not None:
                out[gate, item] = seen
                continue
            said = worst["result"]["outcome"]
            out[gate, item] = Answer(said if said in ("PASS", "FAIL") else None, f"{item} of the merge that made this tree: {said}: "
                                     f"{worst['result'].get('details', '')}"[:900], {"evidence": sorted(r["id"] for r in now), "tree": base["tree"]})
        return out

    def _observed_interfaces(self, view: Any, pid: str, man: Mapping[str, Any], unmatched: Sequence[str] | None) -> Answer | None:
        """ARC-2 where the code shows no signature to compare (an HTTP operation, a command): the trace found no contradiction and nothing
        unimplemented (it would say FAIL), and what the controller itself observed at the interface decides, at exactly this commit (CR-0111,
        `gate_checks.observed_interfaces`). The answer names every interface that was decided that way."""
        rec = release_run(view, pid, man["source_commit"])
        reader = (self.cp.currency_ports.get(pid) or (None, None))[1]
        comp = self.cp._compilation(pid)
        if not unmatched or rec is None or rec["outcome"] != "PASS" or comp is None or reader is None or set(reader(view, pid, commit=man["source_commit"])) != {"PASS"}:
            return None
        about, lacking = gate_checks.observed_interfaces(comp, {k.split("#", 1)[0] for k in rec["evidence"]}, unmatched)
        if lacking:
            return Answer(None, f"no comparable signature in the code, and its tests do not decide it: {'; '.join(lacking)}"[:900])
        return Answer("PASS", f"decided by their tests, each passed at this commit: {', '.join(sorted(about))}; every other interface by its signature",
                      {"interfaces": about, "record": rec["id"], "evidence": dict(rec["evidence"])})

    def _verified(self, view: Any, pid: str, man: Mapping[str, Any]) -> dict[tuple[str, str], Answer]:
        """VERIFIED: from the verification of the whole product at exactly this commit (release scope, full suite)."""
        reader = (self.cp.currency_ports.get(pid) or (None, None))[1]
        if reader is None:
            raise PreconditionFailed("no reader of the system evidence is composed for the project")
        rec = release_run(view, pid, man["source_commit"])
        items = VERIFIED
        if rec is None:
            return dict.fromkeys(items, Answer(None, "no verification of the whole product at this commit"))
        states = reader(view, pid, commit=man["source_commit"])
        facts = {"record": rec["id"], "evidence": dict(rec["evidence"]), "approved": _approved(view, pid)}
        if rec["outcome"] == "PASS" and set(states) != {"PASS"}:
            return dict.fromkeys(items, Answer(None, f"the verification {rec['id']} is not current any more: {sorted(set(states) - {'PASS'})}"))
        if rec["outcome"] != "PASS":
            said = Answer("FAIL" if rec["outcome"] == "FAIL" else None, f"the verification of this commit is {rec['outcome']}: {rec['problems'][:3]}"[:900], facts)
            return dict.fromkeys(items, said)
        reg = rec.get("regression") or {}
        bad = sorted(t for t, o in (reg.get("outcomes") or {}).items() if o != "PASS")
        whole = reg.get("release") is True and reg.get("scope") == "FULL_SUITE" and reg.get("build") == "PASS" and set(reg.get("suite") or ()) == set(
            reg.get("tests") or ())
        rgr = Answer(None, "the run was not the full regression suite", facts) if not whole else Answer(
            "FAIL" if bad else "PASS", f"full suite of {len(reg['suite'])} test files" + (f"; not passed: {bad[:10]}" if bad else ""), facts)
        return {items[0]: Answer("PASS", f"{len(rec['evidence'])} signed obligations of {len(rec['criteria'])} criteria", facts), items[1]: rgr,
                items[2]: self._adversarial(view, pid, man, rec, facts), **self._preferred(view, pid, rec, facts)}

    @staticmethod
    def _preferred(view: Any, pid: str, rec: Mapping[str, Any], facts: Mapping[str, Any]) -> dict[tuple[str, str], Answer]:
        """REQ-3, FUN-3: every approved PREFERRED requirement is verified at this commit like a mandatory one; without any, nothing is left out."""
        rows = {p.entity_id: sorted(p.data.get("criteria") or ()) for p in view.projections("requirement") if p.data.get("project_id") == pid
                and p.state == "APPROVED" and str(p.data.get("priority")).strip().upper() == "PREFERRED"}
        seen = set(rec["criteria"]) - set(rec.get("criteria_without_evidence") or ())
        open_ = sorted(r for r, crits in rows.items() if not crits or not set(crits) <= seen)
        said = Answer("FAIL" if open_ else "PASS", f"PREFERRED requirements without evidence at this commit: {open_}" if open_ else
                      f"{len(rows)} approved PREFERRED requirements, each criterion verified at this commit", {**facts, "preferred": rows})
        return dict.fromkeys(VERIFIED[3:], said)

    def _adversarial(self, view: Any, pid: str, man: Mapping[str, Any], rec: Mapping[str, Any], facts: Mapping[str, Any]) -> Answer:
        """A PASS of the run says that every level it selected passed; what is asked here is whether level 3 was among them where it must be, and
        whether its counts reach the mandatory mutation threshold (CR-0132)."""
        project = view.projection("project", pid)
        overall = str((project.data.get("risk_class") if project is not None else None) or "HIGH")
        risky = []
        for p in view.projections("record:merge_request"):
            if p.data.get("intent") in set(man["merges"]):
                t = view.projection("task", p.data["task"])
                if t is None or str(t.data.get("risk_class") or overall) in RISKY:
                    risky.append(str(p.data["task"]))
        sel = rec.get("level_selection") or {}
        outcome, why = gate_checks.adversarial(sel, risky)
        return Answer(outcome if outcome in ("PASS", "FAIL") else None, why, {**facts, "risky": sorted(risky), "levels": sel.get("levels"), "level3": sel.get("level3")})

    def adversarial(self, man: Mapping[str, Any]) -> dict[str, Any] | None:
        """What stands for SEC-2 of this release now, for QLT-2, which refers to it (CR-0132 point 4), and which interfaces need a sign-in by what was
        approved or by a person's security review, for which it asks, for SEC-1 (point 3); None while nobody verified the whole
        product at its commit. asmh.release ReleaseGateEvidence asks."""
        pid = str(man["project_id"])
        with self.cp.store.read() as u:
            view = ReadView(u)
            rec = release_run(view, pid, man["source_commit"])
            if rec is None or (self.cp.currency_ports.get(pid) or (None, None))[1] is None:
                return None
            a = self._verified(view, pid, man)["SECURITY", "SEC-2"]
        entry = sign_in_answer(self.cp, man, signs_itself=self.cp.phase2.gates.gate_signer(pid) is None)
        risky = sorted(a.facts.get("risky") or ())
        return {"outcome": a.outcome or "UNVERIFIABLE", "said": a.why, "risky": risky, "signed_in": entry["needed"], "threat": entry["threat"], "review": entry["review"],
                "of": {"record": rec["id"], "levels": a.facts.get("level3"), "signed_in": record_digest(entry)}}

    def _reviewed(self, view: Any, pid: str, man: Mapping[str, Any]) -> Answer:
        check = semantic_check(view, pid, man["source_commit"])
        if not check["criteria"]:
            return Answer(None, "no approved criterion is in scope")
        got = self._reviewer().verdict_of(view, pid, check, man["source_commit"], man["source_tree"])
        if got is None:
            return Answer(None, "a person has not reviewed this commit against the requirements yet")
        outcome, why = judged_verdict(check["oracle"], got)
        return Answer(outcome if outcome in ("PASS", "FAIL") else None, f"semantic review {got['review']}: {why or outcome}"[:900],
                      {"review": got["review"], "approval": got["approval"], "criteria": check["criteria"]})

    def _reviewer(self) -> Any:
        from asmh.verify.api import HumanJudgedReview
        return HumanJudgedReview(self.cp.engine, self.cp.approvals, human_roles=self.cp.directory.human_roles)

    def _product(self, _view: Any, pid: str, man: Mapping[str, Any]) -> dict[tuple[str, str], Answer]:
        pv = self._pv(pid)
        got = pv.service(pid).apv_items(man["artifacts"][0]["digest"], pv.requirements(pid), pv.environment(pid))
        out = {}
        for gate, item in (("FUNCTIONALITY", "APV-1"), ("FUNCTIONALITY", "APV-2"), ("OPERATIONS", "APV-3")):
            row = got[item]
            decided = row["outcome"] in ("PASS", "FAIL") and (item != "APV-2" or got["APV-1"]["session"] is not None)
            out[gate, item] = Answer(row["outcome"] if decided else None, f"{item}: {row['reason'] or row['outcome']}"[:900] if decided or item != "APV-2"
                                     else "no product session of this file yet",
                                     {**{k: row[k] for k in ("session", "tickets") if k in row}, **({"session": got["APV-1"]["session"]} if item == "APV-2" else {})})
        return out

    def _pv(self, pid: str) -> Any:
        pv = self.cp.products.get(pid)
        if pv is None:
            raise PreconditionFailed("no product validation is composed for the project")
        return pv

    # ------------------------------------------------------------------------------------------------ versions and inputs
    def current(self, view: Any, release_id: str) -> Any:
        """The versions in force about this release (asmh.thread CurrentVersions), for the gates, the staging checks and the deployment verifier."""
        from asmh.thread.api import CurrentVersions
        man = self._manifest(view, release_id)
        pid = str(man["project_id"])
        ports = self._ports(pid)
        suites, environments = self.more(view, man)
        mine = {SUITE + item: a.digest(gate, item) for (gate, item), a in self.judge(view, release_id).items()}
        return CurrentVersions(requirements={r["id"]: r["version"] for r in man["requirement_versions"]}, source_commit=man["source_commit"],
                               artifact_digests=frozenset({*(a["digest"] for a in man["artifacts"]), man["source_digest"], tree_digest(man["source_tree"])}),
                               suites={**suites, **mine}, environment_digest=ports["environment"].current_digest(),
                               policy_bundle_digest=ports["publisher"].bundle_in_force()["digest"], suite_environments=dict(environments))

    def inputs(self, project_id: str, release_id: str) -> GateInputs:
        look = self._look.get()
        if look is None:
            return self._inputs(project_id, release_id)
        if release_id not in look:
            look[release_id] = self._inputs(project_id, release_id)
        return look[release_id]

    def _inputs(self, project_id: str, release_id: str) -> GateInputs:
        with self.cp.store.read() as u:
            view = ReadView(u)
            rel, man = view.projection("release", release_id), self._manifest(view, release_id)
            if rel is None or man["project_id"] != project_id:
                raise PreconditionFailed(f"{release_id} is not a release of the project")
            project = view.projection("project", project_id)
            targets = frozenset(self.targets(project_id))
            if not targets:
                raise PreconditionFailed("nowhere to deploy to is composed for the project, so nobody can say which gates apply")
            # what a release does not say about its data counts as a change of it (the DATA gate then applies)
            kinds = {"CODE"} | ({"DEPENDENCY"} if man.get("dependencies") else set()) | (set() if man.get("changes_data") is False else {"SCHEMA", "DATA"})
            context = ApplicabilityContext(str(project.data.get("risk_class") or "HIGH"), frozenset(kinds), deploy_targets=targets)
            return GateInputs(rel.state, context, self.current(view, release_id), required_artifacts=tuple(a["digest"] for a in man["artifacts"]))

    # ------------------------------------------------------------------------------------------------ the work of a turn
    def evaluate(self, release_id: str) -> list[str]:
        """Has what is missing made (a product session, a person's question), signs every answer there is, and records the ten gates with the
        release. Returns the gates that are not PASS, WAIVED or not applicable."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            man, rel = self._manifest(view, release_id), view.projection("release", release_id)
        pid = str(man["project_id"])
        self.measure(man)
        self.validate(release_id, RELEASE_CANDIDATE)
        self.ask_review(man)
        self.sign(release_id)
        svc = self.cp.phase2.gates._service(pid)
        rows, bad = [], []
        with self.one_look():
            looked = [svc.record(release_id, gate)[0] for gate in sorted(svc.catalogue.gates)]
        for ev in looked:
            rows.append(ev.as_record())
            if ev.state not in ("PASS", "WAIVED", NOT_APPLICABLE):
                bad.append(f"{ev.gate} is {ev.state}")
        said = [{k: v for k, v in r.items() if k != "evaluated_at"} for r in rows]
        with self.cp.store.read() as u:
            rel = ReadView(u).projection("release", release_id)
        if said != [{k: v for k, v in thaw(r).items() if k != "evaluated_at"} for r in rel.data.get("gates") or ()]:
            self.cp.engine.record_data("release", release_id, {"gates": rows}, expected_version=rel.version, project_id=pid, actor=CONTROLLER,
                                       note="gates evaluated")
        return bad

    def open_items(self, release_id: str) -> dict[str, str]:
        """{item: what it waits for or why it failed}."""
        with self.cp.store.read() as u:
            return {item: a.why for (_g, item), a in self.judge(ReadView(u), release_id).items() if a.outcome != "PASS"}

    def sign(self, release_id: str) -> list[str]:
        """One signed record per answered item, unless the newest one says exactly this under the versions in force and may still decide."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            man, answers = self._manifest(view, release_id), self.judge(view, release_id)
            gone = view.projection("record:gate_status", release_id)
            spent = {e for g in (thaw(gone.data).get("gates") if gone is not None else {}).values() for e in g.get("spent_evidence") or ()}
        ports = self._ports(str(man["project_id"]))
        pub, env = ports["publisher"], ports["environment"].current_digest()
        if not env:
            return []                                           # no verification environment pinned: nothing is signed
        bundle, revoked, out = pub.bundle_in_force(), pub.store.revoked_ids(), []
        by_service = pub.producer is None and getattr(pub, "publish_gate", None) is not None
        asked: dict[str, str] = {}
        about = sorted({tree_digest(man["source_tree"]), *(a["digest"] for a in man["artifacts"])})
        for (gate, item), a in answers.items():
            if a.outcome is None:
                continue
            subject = {"source_commit": man["source_commit"], "artifact_digests": about, "gate_item": {"gate": gate, "item": item}}
            suite = {"tier": 2, "suite_id": SUITE + item, "digest": a.digest(gate, item)}
            held = max((r for r in pub.store.by_subject({"scope": "GATE_ITEM", "subject": subject}) if r["subject"] == subject),
                       key=lambda r: (r["created_at"], r["id"]), default=None)
            if held is not None and held["id"] not in revoked | spent and (held["test_suite"], held["environment_digest"], held["policy_bundle"]) == (
                    suite, env, bundle) and not (by_service and held["result"]["outcome"] == "UNVERIFIABLE" and self._again(held)):
                continue
            if by_service:
                if item in SERVICE_ITEMS:
                    asked[item] = suite["digest"]
                continue
            out.append(pub.store.append_evidence(signer(pub.producer).produce({
                "id": new_id("evd"), "version": 1, "project_id": man["project_id"], "data_class": "EVIDENCE_AUDIT", "created_at": pub.clock(),
                "created_by": dict(VERIFIER), "scope": "GATE_ITEM", "subject": subject, "test_suite": suite, "environment_digest": env,
                "policy_bundle": bundle, "verifier": {"kind": "service", "identity": VERIFIER["id"], "version": pub.verifier_version},
                "execution_profile": "static", "level": 1,
                "result": {"outcome": a.outcome, "details": a.why[:2000], "logs_digest": bytes_digest(a.why.encode()), "gaps": []},
                "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}})))
        return out if not asked else self._asked(man, answers, asked)

    def _again(self, held: Mapping[str, Any]) -> bool:
        """An answer of the service that it could not give is asked for again after a pause: what it lacked may be there now."""
        return (self.cp.clock.dt() - datetime.fromisoformat(held["created_at"])).total_seconds() >= AGAIN_S

    def _asked(self, man: Mapping[str, Any], answers: Mapping[tuple[str, str], Answer], asked: Mapping[str, str]) -> list[str]:
        """Has the verification controller's service find and sign these items itself (asmh/verify/controller_release_gates.py). This plane says only which
        of its own answers it asks about, so that it finds the signed one again; a result it cannot say."""
        pid, commit = str(man["project_id"]), man["source_commit"]
        store, by_item = self._ports(pid)["publisher"].store, {item: a for (_g, item), a in answers.items()}
        with self.cp.store.read() as u:
            view = ReadView(u)
            rec = release_run(view, pid, commit)
            operations = self._operations(view, pid, by_item.get("OPS-3") if "OPS-3" in asked else None)
            review = self._reviewer().verdict_of(view, pid, semantic_check(view, pid, commit), commit, man["source_tree"])
        try:
            return self.cp.phase2.gates.gate_signer(pid)(gate="RELEASE_PRODUCT", commit=commit, other=commit, tree=man["source_tree"], task="", about={
                "manifest": thaw(man), "asked": dict(asked), "review": review or {}, "operations": operations,
                "evidence": [store.envelope(i) for i in sorted(set((rec or {}).get("evidence", {}).values()))],
                "defects": list(by_item["APV-2"].facts.get("tickets") or ()), "risky": list(by_item["SEC-2"].facts.get("risky") or ())})["evidence"]
        except (PolicyDenied, ValidationError) as e:
            raise Unsigned(f"the verification service signed nothing about this release: {e.detail}"[:900]) from None

    def measure(self, man: Mapping[str, Any]) -> None:
        """MEASURED: a tree can merge before its rules were measured (a merge waits for them only where a target is set), and rules change later:
        what is not in force about the merged tree is measured on it again, by the same rules."""
        pid = str(man["project_id"])
        with self.cp.store.read() as u:
            view = ReadView(u)
            base, gates = self._baseline(view, man), self.cp.phase2.gates
            have = {h["item"] for h in gates.held(pid, base["verified_commit"], base["tree"], gates.suites(view, pid, str(base["merge_request"])))}
        mr = self.cp._integration[pid].project_requests().get(str(base["merge_request"]))
        if {item for _g, item in MEASURED} <= have or mr is None or mr.integration is None or mr.integration.record.get("tree") != base["tree"]:
            return
        host = self._ports(pid)["host"]
        with workdirs.held("release-rules") as at:
            gates.check(pid, mr, self.cp.phase2.files(host, base["tree"]), host.export_tree(base["tree"], Path(at) / "tree"))

    def ask_review(self, man: Mapping[str, Any]) -> None:
        """FUN-2: one question to a person about this commit; asked once, and again only when the earlier question lapsed."""
        pid = str(man["project_id"])
        with self.cp.store.read() as u:
            view = ReadView(u)
            check, reviewer = semantic_check(view, pid, man["source_commit"]), self._reviewer()
            if not check["criteria"] or reviewer.verdict_of(view, pid, check, man["source_commit"], man["source_tree"]) is not None:
                return
        with workdirs.held("release-review") as at:
            reviewer.bind(pid, freeze(self._ports(pid)["host"].repo, man["source_commit"], Path(at) / "src"))(check, [])

    def validate(self, release_id: str, stage: str) -> None:
        """The product session of a stage on the release file itself (FR-VR-37), unless a current one is there."""
        with self.cp.store.read() as u:
            man = self._manifest(ReadView(u), release_id)
        pid, digest = str(man["project_id"]), man["artifacts"][0]["digest"]
        pv, repo = self._pv(pid), self._ports(pid)["host"].repo
        svc, req, env = pv.service(pid, repo), pv.requirements(pid), pv.environment(pid)
        s = svc.current(digest, stage, req, env)
        if s is not None and not svc.judged_review_decided(s):
            return
        from asmh.release.api import opened
        with workdirs.held("release-product") as at:
            data = self.file(digest)
            file = opened(data, digest, Path(at) / "file")
            about = {} if svc.remote is None or self.envelope is None else {"file": data, "provenance": self.envelope(man["artifacts"][0]["provenance_ref"])}
            svc.validate(freeze(repo, man["source_commit"], Path(at) / "src"), stage, req, environment=env,
                         release=ReleaseUnderTest(digest, file.artifact, **about))


__all__ = ["Answer", "CARRIED", "PRODUCTION", "RELEASE_CANDIDATE", "ReleaseGates", "STAGING", "SUITE"]
