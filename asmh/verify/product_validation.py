"""Product validation sessions, defect tickets and the APV gate items (S1.18.3, S1.18.4; FR-VR-32 to FR-VR-39; LLD C13.23/C13.24).

:class:`ProductValidationService` is the verification controller's ``validate_product(subject, stage)``:

* refuses without a CURRENT runtime manifest (APV-16); refuses STAGING without a CONFIRMED staging deployment of exactly the release file
  it is asked about, and installs that file in a sandbox of its own (its journeys write, so they do not run on the deployed product, whose
  door the level 5 checks ask); refuses PRODUCTION_HEALTH, which is a health reading (asmh/release/health.py) and no session;
* runs the exact subject in a fresh product sandbox: lifecycle, journeys, checks and exploration sharing one expected-state model
  (:func:`asmh.verify.journeys.validate`); at RELEASE_CANDIDATE also the development build (PACKAGING_DIFFERENCE), at
  MERGE_CANDIDATE also the candidate alone against the merge tree (REGRESSION_AFTER_INTEGRATION);
* replays every OPEN mandatory defect it can (K09) and records a regression check of every earlier ticket; a defect not re-checked
  leaves the session UNVERIFIABLE, never PASS;
* records a K5 ``product-validation-session`` bound to artifact, environment, configuration, manifest, requirements and session,
  and the evidence bundle (trajectory with API responses, page snapshots and store reads, logs, comparisons, observed sandbox
  separation) in the :class:`ProductEvidenceStore`; each defect becomes a K5 ``defect-ticket`` with a stable project-level
  identity (class, place, criteria), a regression test id and a root-cause route.

A ticket closes only on a LATER PASS session of the same stage on the SAME subject in which it did not recur, with a decision by a
human with the QA, reviewer or owner role and a reason; a fixed build is a different subject. APV-1, APV-2 (FUNCTIONALITY) and
APV-3 (OPERATIONS) are derived from current sessions and open tickets, never from gate snapshots; the six assurance kinds are
reported separately.
"""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, canonical_json, holes, new_id, quotas, refusal, thaw
from asmh.schemas import k5
from asmh.verify import journeys as J
from asmh.verify.attempts import ETYPE as ATTEMPT, finish_attempt, start_attempt
from asmh.verify.environments import record_environment
from asmh.verify.integration import Reason
from asmh.verify.jcs_values import encode
from asmh.verify import oracles as OR
from asmh.verify.native_explorer import deterministic, native_inputs, with_design
from asmh.verify.phase2_product import native_runner, session_verdict
from asmh.verify.manifest import RequirementsView, RuntimeManifestRegistry, require_active
from asmh.verify.product_runtime import BROWSER_IMAGE, ProductSandbox, ServiceSpec, compare_sessions, file_digest, sandbox_isolated
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_timing import undecided
from asmh.verify.service import CONTROLLER, ExecutorUnavailable, FrozenCandidate

SESSION_RECORD = "product_validation_session"
TICKET_RECORD = "defect_ticket"
STAGES = ("INCREMENT", "MERGE_CANDIDATE", "RELEASE_CANDIDATE", "STAGING", "PRODUCTION_HEALTH")
CLOSE_ROLES = frozenset({"qa", "reviewer", "owner"})
ASSURANCE_KINDS = ("CODE_VERIFICATION", "AUTOMATED_TEST_EXECUTION", "INTERACTIVE_EXPLORATORY_VERIFICATION",
                   "COMPLETE_PRODUCT_VALIDATION", "STAKEHOLDER_ACCEPTANCE", "OPERATIONAL_VERIFICATION")


LIVE: set[str] = set()              # the product attempts this process is running (never aborted by its own recovery)


def digest(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(encode(obj))).hexdigest()


def defect_key(d: Mapping) -> str:
    """K09: stable project-level identity of a defect (class, place, criteria), not bound to the first artifact."""
    return digest({"class": d["class"], "where": str(d.get("where") or "").replace(" (invalid input)", ""),
                   "criteria": sorted(d.get("criteria", []))})


@dataclass
class Ticket:
    id: str
    record: dict
    status: str = "OPEN"              # OPEN | CLOSED
    order: int = 0
    rid: str | None = None            # persisted record id (record:defect_ticket) and its version
    version: int = 0


def _recurrence(r: Mapping) -> str:
    """The regression state of a replaced obligation's ticket: only the replaced obligation itself, passing on this build beside its
    replacement, shows that the defect did not recur."""
    if "FAIL" in (r["replacement"], r["original"]):
        return "RECURRED"
    return "NOT_RECURRED" if r["replacement"] == r["original"] == "PASS" else "NOT_CHECKED"


@dataclass
class Session:
    id: str
    record: dict
    order: int
    manifest_digest: str
    environment: str
    # run 39: the human judged-review approvals still REQUESTED when this session ended; once any of them is decided the
    # session no longer stands for the source review (asmh.verify.judged_review), so the merge tree is validated again
    judged_pending: tuple = ()
    attempt_id: str | None = None     # CP33-IR01: the verification attempt this session is
    executed: bool = True             # that attempt is EXECUTED; a session it never finished for is not current

    @property
    def verdict(self) -> str:
        return self.record["verdict"]


@dataclass(frozen=True)
class ReleaseUnderTest:
    """The release file a session of the stages RELEASE_CANDIDATE and STAGING is about (FR-VR-37: "exactly these artifacts"). The caller
    unpacked it only after its bytes had the digest."""
    digest: str
    artifact: Path                    # the build result inside it
    file: bytes = b""                 # for the verification controller's service, which opens it itself: its bytes
    provenance: Mapping[str, Any] | None = None      # and the build service's signed provenance


@dataclass
class ReleasedSandbox(ProductSandbox):
    """Installs the build result of a release file; nothing is built again, so what is validated is what is deployed."""
    prebuilt: Path | None = None

    def _build(self, _a) -> dict:
        if not self.packaged:
            return super()._build(_a)
        dist = self._work / "artifact"
        dist.mkdir()
        self.artifact_path = dist / self.prebuilt.name
        holes.copy_for_all(self.prebuilt, self.artifact_path)
        self.artifact = file_digest(self.artifact_path)
        return {"status": "PASS", "artifact": self.artifact, "prebuilt": True}


def run_product(snapshot: FrozenCandidate, manifest: Mapping, packaged: bool, replay: bool, *, engine: Any = None, judge: Callable | None = None,
                services: Mapping[str, ServiceSpec] = MappingProxyType({}), image: str | None = None, browser_image: str | None = None,
                dependencies: Callable | None = None, phase2: Any = None, names: Iterable[str] | None = None,
                release: ReleaseUnderTest | None = None) -> tuple:
    """(observations, verdict, separation, artifact, log) of one fresh product sandbox. ``phase2``: the session's exploratory job and
    regression replays (asmh.verify.phase2_product.Phase2Session), which also brings the runtimes of native products; None: phase 1.
    ``names``: the words of the approved criteria. ``release``: a packaged run installs its build result instead of building one."""
    if release is not None and native_runner(manifest) is not None:
        raise ValidationError("a release of a native product cannot be validated yet: its runtime builds the product itself")
    extend = None if phase2 is None or replay else phase2.extend
    timing = (lambda *_: undecided()) if phase2 is None else phase2.timing        # CR-0022: time counts only with a calibration
    if phase2 is not None and (native := native_runner(manifest, judge=judge, extend=extend, engine=engine, names=names, timing=timing)) is not None:
        obs, v, *rest = native(snapshot, manifest, packaged)
        return obs, v if extend is None else session_verdict(obs, v), *rest
    kw: dict[str, Any] = {k: v for k, v in (("image", image), ("dependencies", dependencies), ("engine", engine)) if v is not None}
    sandbox = ProductSandbox if release is None else ReleasedSandbox
    kw.update({} if release is None else {"prebuilt": release.artifact})
    with sandbox(snapshot, manifest, services, packaged=packaged, browser_image=browser_image, **kw) as sb:
        if replay:
            obs, sep = J.replay(manifest, sb.act, names, timing(snapshot, manifest)), sb.separation()
            if sandbox_isolated(sep, sb.session):
                obs = {**obs, "journeys": [], "checks": []}           # ran elsewhere than it should: nothing was replayed
            return obs, {}, sep, sb.artifact, list(sb.log)
        obs = J.validate(manifest, sb.act, judge, names=names, timing=timing(snapshot, manifest))
        if extend is not None:
            extend(obs, sb.act, manifest)
        v = J.derive_product_verdict(obs, manifest)
        v = v if extend is None else session_verdict(obs, v)
        sep = sb.separation()
        problems = sandbox_isolated(sep, sb.session) + screenshot_problems(sb.log, browser=bool(browser_image))
        if problems:
            v = {**v, "verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"],
                 "reasons": v["reasons"] + [f"product sandbox separation or runtime evidence NOT_RUN: {p}" for p in problems]}
        return obs, v, sep, sb.artifact, list(sb.log)


@dataclass
class ProductValidationService:
    project_id: str
    clock: Callable[[], str]
    registry: RuntimeManifestRegistry
    store: ProductEvidenceStore
    services: Mapping[str, ServiceSpec]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    image: str | None = None
    browser_image: str | None = BROWSER_IMAGE   # S1.18.3: pages are captured in a real browser; None only for API-only products
    judge: Callable | None = None
    runner: Callable | None = None          # (snapshot, manifest, packaged) -> (obs, verdict, separation, artifact, log); default: sandbox
    runs_on: object | None = None           # asmh.verify.product_vm engine of the sessions; None: this machine's Docker engine
    dependencies: Callable | None = None    # B's DependencyController.install: the product's admitted dependencies (section 9)
    sessions: list[Session] = field(default_factory=list)
    tickets: dict[str, Ticket] = field(default_factory=dict)
    _seq: int = 0
    # A TransitionEngine: sessions and tickets are persisted as record:product_validation_session / record:defect_ticket
    # by the verification controller and reloaded on construction, so a restarted conductor reads the same currency
    engine: object | None = None
    # phase 2 (asmh.verify.phase2_product.Phase2Product): exploratory job, regression replay and native runtimes; None: phase 1
    phase2: Any = None
    _design: tuple | None = None            # the approved interfaces of the validation that runs now
    # the verification controller's service, which then runs every session (asmh.verify.controller_client.RemoteProduct), and the repository
    # that holds the commits it is handed
    remote: Any = None
    repo: Any = None
    # digest of a release file -> its DEPLOY_STAGING intent is CONFIRMED (asmh.release.api.deployed_to_staging); None: no STAGING validation
    deployed: Callable[[str], bool] | None = None
    _release: ReleaseUnderTest | None = None    # the release file of the validation that runs now

    def __post_init__(self):
        if self.engine is None:
            return
        with self.engine.store.read() as u:
            ss = [(p.entity_id, thaw(p.data)) for p in u.projections.list(f"record:{SESSION_RECORD}")
                  if p.data.get("project_id") == self.project_id]
            done = {p.entity_id for p in u.projections.list(ATTEMPT) if p.data.get("status") == "EXECUTED"}
            ts = [(p.entity_id, p.version, thaw(p.data)) for p in u.projections.list(f"record:{TICKET_RECORD}")
                  if p.data.get("project_id") == self.project_id]
        self.sessions = [Session(d["record"]["session"], d["record"], d["order"], d["manifest_digest"], d["environment"],
                                 tuple(d.get("judged_pending") or ()), d.get("attempt_id"), d.get("attempt_id") in done)
                         for _rid, d in sorted(ss, key=lambda x: x[1]["order"])]
        self._seq = max((s.order for s in self.sessions), default=0)
        self.tickets = {d["ticket_id"]: Ticket(d["ticket_id"], d["record"], d["status"], d["order"], rid, v)
                        for rid, v, d in sorted(ts, key=lambda x: x[2]["order"])}

    def _save_session(self, s: Session, tickets: list[Ticket]) -> None:
        """The session and the tickets it opened or changed, in one transaction (P2B-07): a session never names a ticket that was
        lost with the process, because a current session is not run again."""
        if self.engine is None:
            return
        rids = [t.rid or new_id("art") for t in tickets]

        def put_tickets(ctx) -> None:
            for t, rid in zip(tickets, rids):
                ctx.put_entity(f"record:{TICKET_RECORD}", rid, "RECORDED", {**self._ticket_data(t), "project_id": self.project_id}, t.version)
        self.engine.put_record(SESSION_RECORD, new_id("art"),
                               {"record": s.record, "order": s.order, "manifest_digest": s.manifest_digest,
                                "environment": s.environment, "judged_pending": list(s.judged_pending),
                                "attempt_id": s.attempt_id},
                               project_id=self.project_id, actor=dict(CONTROLLER),
                               idempotency_key=f"pvs:{self.project_id}:{s.order}", then=put_tickets)
        for t, rid in zip(tickets, rids):
            t.rid, t.version = rid, t.version + 1

    @staticmethod
    def _ticket_data(t: Ticket) -> dict:
        return {"ticket_id": t.id, "record": t.record, "status": t.status, "order": t.order}

    def _save_ticket(self, t: Ticket) -> None:
        if self.engine is None:
            return
        rid = t.rid or new_id("art")
        p = self.engine.put_record(TICKET_RECORD, rid, self._ticket_data(t),
                                   project_id=self.project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"dt:{t.id}:{t.version}", expected_version=t.version)
        t.rid, t.version = rid, p.version

    def _judged_pending(self) -> tuple:
        live = getattr(self.judge, "live_requests", None)
        return tuple(sorted(live(self.project_id))) if callable(live) else ()

    def judged_review_decided(self, s: Session) -> bool:
        """Run 39: a session that is not PASS while a human judged review of the source was still REQUESTED stands only
        until that review is decided (GRANTED, DENIED or no longer live): True then, and the caller validates again, so
        the human's verdict is read. False for a PASS session, one that awaited no review, or without such a judge."""
        if s.verdict == "PASS" or not s.judged_pending:
            return False
        live = getattr(self.judge, "live_requests", None)
        return callable(live) and bool(set(s.judged_pending) - set(live(self.project_id)))

    # ------------------------------------------------------------------ one sandboxed run
    def _run(self, snapshot: FrozenCandidate, ma: Any, packaged: bool, replay: Mapping | None = None):
        """``replay``: run these obligations in place of those of the registered manifest ``ma``."""
        manifest = ma.manifest if replay is None else replay
        plan = None if self.phase2 is None else self.phase2.timing_plan(self.project_id, manifest) if replay is not None else self._plan(manifest)
        if self.runner is not None:
            if not plan:
                return self.runner(snapshot, manifest, packaged)
            obs, v, *rest = self.runner(snapshot, manifest, packaged, extend=self.phase2.session(self.project_id, plan).extend)
            return obs, session_verdict(obs, v), *rest
        about = {} if self._release is None else {"release": self._release}
        judge = self.judge.bind(self.project_id, snapshot) if hasattr(self.judge, "bind") else self.judge
        if self.remote is not None:
            if self.repo is None or self.services or self.image is not None:
                raise ValidationError("the verification controller's service runs a product from its repository, without dependency services and "
                                      "under its own image (fail closed)")
            return self.remote.run(self.repo, snapshot.commit, {**ma.record, "manifest": manifest}, ma.signed, packaged=packaged,
                                   replay=replay is not None, judge=judge, browser=bool(self.browser_image), phase2=plan,
                                   dependencies=self.dependencies, **about)
        return run_product(snapshot, manifest, packaged, replay is not None, services=self.services, image=self.image,
                           browser_image=self.browser_image, dependencies=self.dependencies, engine=self.runs_on, judge=judge,
                           phase2=None if plan is None else self.phase2.session(self.project_id, plan), names=self._names(), **about)

    def _plan(self, manifest: Mapping) -> dict:
        """What phase 2 adds to the session that starts now (asmh.verify.phase2_product.Phase2Session)."""
        void = self._void(manifest)
        try:
            return {**self.phase2.plan(self.project_id, [t.record["regression_test"] for t in self.tickets.values() if t.status == "OPEN"
                                                         and t.record["regression_test"] not in void]), "design": self._design, **self.phase2.timing_plan(self.project_id, manifest)}
        except ValidationError as e:
            return {"refused": str(e)[:500]}

    def _void(self, manifest: Mapping) -> frozenset[str]:
        """Regression tests of open NONDETERMINISTIC tickets whose command or function the design in force does not call
        deterministic, unless a person admitted the test: nothing says any more that they describe a defect."""
        at = {t.record["regression_test"]: t.record.get("where") for t in self.tickets.values()
              if t.status == "OPEN" and t.record["class"] == "NONDETERMINISTIC"}
        if not at or self.phase2 is None:
            return frozenset()
        fixed, suite = deterministic(native_inputs(with_design(manifest, self._design))), self.phase2.suite(self.project_id).entries
        return frozenset(r for r, w in at.items() if w not in fixed and not (r in suite and suite[r].status == "ADMITTED"))

    def _names(self) -> list[str] | None:
        """The words of the project's approved criteria and requirements, from committed records; None without them (development)."""
        if self.engine is None:
            return None
        from asmh.core.api import ReadView
        from asmh.verify.product_loop import criteria_texts
        with self.engine.store.read() as u:
            return sorted(OR.words_of(thaw(criteria_texts(ReadView(u), self.project_id))))

    def _refuse_stage(self, stage: str, release: ReleaseUnderTest | None = None) -> None:
        if stage not in STAGES:
            raise ValidationError(f"unknown validation stage {stage!r}")
        if release is not None and (stage not in ("RELEASE_CANDIDATE", "STAGING") or self.runner is not None):
            raise ValidationError("a release file is validated in the stages RELEASE_CANDIDATE and STAGING, in the product sandbox")
        if stage == "STAGING" and self.deployed is not None:
            if release is None or self.deployed(release.digest) is not True:
                raise PolicyDenied("FR-VR-37: STAGING validation needs a CONFIRMED staging deployment of exactly this release file")
        elif stage in ("STAGING", "PRODUCTION_HEALTH"):
            kind = "DEPLOY_STAGING" if stage == "STAGING" else "DEPLOY_CANARY"
            why = refusal("side_effect_intent", "PENDING", {"kind": kind}, None)
            raise PolicyDenied(f"FR-VR-37: {stage} validation needs a CONFIRMED deployment of exactly these artifacts; "
                               f"{why or 'deployment evidence is not wired in this phase'}")

    # ------------------------------------------------------------------ validate_product(subject, stage)
    def validate(self, snapshot: FrozenCandidate, stage: str, req: RequirementsView, *, environment: Mapping,
                 subject: str | None = None, candidate_alone: FrozenCandidate | None = None, release: ReleaseUnderTest | None = None) -> Session:
        """``release``: the subject is this release file and its build result is what is installed; ``snapshot`` is its source."""
        self._refuse_stage(stage, release)
        self._release, subject = release, subject if release is None else release.digest
        ma = require_active(self.registry, req.digest)
        self._design = req.approved_interfaces
        subject = subject or snapshot.commit
        if self.engine is None:
            return self._validate(snapshot, stage, ma, environment, subject, candidate_alone, None)
        # CP33-IR01: a session builds, installs and runs candidate code, so it is a verification attempt like any other: committed
        # before anything runs, under the registered identity (isolation class included) of the environment it runs in
        env = dict(environment)
        aid = start_attempt(self.engine, self.project_id, subject={"kind": "product_session", "id": subject}, run_id=None,
                            candidate=snapshot.commit, clock=self.clock)
        LIVE.add(aid)
        try:
            record_environment(self.engine, self.project_id, env)
            s = self._validate(snapshot, stage, ma, environment, subject, candidate_alone, aid)
        except BaseException as e:
            finish_attempt(self.engine, self.project_id, aid, "ABORTED", clock=self.clock, reason=f"{type(e).__name__}: {e}",
                           executor=env)
            raise
        finally:
            LIVE.discard(aid)
        finish_attempt(self.engine, self.project_id, aid, "EXECUTED", clock=self.clock, executor=env, evidence_ids={},
                       outcome=s.verdict, product_session={"id": s.id, "evidence_digest": s.record["evidence_digest"],
                                                           "verdict": s.verdict})
        return s

    def _validate(self, snapshot: FrozenCandidate, stage: str, ma: Any, environment: Mapping, subject: str,
                  candidate_alone: FrozenCandidate | None, attempt_id: str | None) -> Session:
        m = ma.manifest
        obs, v, sep, artifact, log = self._run(snapshot, ma, packaged=stage in ("RELEASE_CANDIDATE", "STAGING"))
        # the sandbox says where it really ran; an attempt registered as something else is no evidence (CP33-IR01)
        ran, registered = sep.get("isolation"), environment.get("isolation")
        if ran is not None and registered is not None and ran != registered:
            raise ExecutorUnavailable(f"the product sandbox ran as {ran}, not as the registered {registered}")
        defects = [d for d in J.defects_from(obs) if not d.get("no_defect")]        # CR-0077: a person decided on it
        extra, comps = {}, set()
        if stage in ("RELEASE_CANDIDATE", "STAGING"):
            _, dv, _, dart, _ = self._run(snapshot, ma, packaged=False)
            extra["development_build"] = {"artifact": dart, **dv}
            defects += compare_sessions(dv, v, "PACKAGING")
            comps.add("packaging")
        if stage == "MERGE_CANDIDATE":
            if candidate_alone is None:
                raise ValidationError("MERGE_CANDIDATE validation compares the merge tree with the candidate alone")
            _, bv, _, _, _ = self._run(candidate_alone, ma, packaged=False)
            extra["candidate_alone"] = bv
            defects += compare_sessions(bv, v, "INTEGRATION")
            comps.add("integration")
        verdict = v["verdict"] if v["verdict"] != "PASS" or not any(d.get("mandatory", True) for d in defects) else "FAIL"
        earlier = [dict(copy.deepcopy(t.record), id=t.id) for t in sorted(self.tickets.values(), key=lambda t: t.order)]
        regs = J.regressions(obs, earlier, comps)
        if self.phase2 is not None:
            regs = self.phase2.regressions(regs, obs)
        replaced = self._replaced_obligations(obs, earlier, ma)
        if verdict == "PASS":
            log = log + self._replay_originals(snapshot, ma, stage, [replaced[t["regression_test"]] for t in earlier if t["regression_test"] in replaced
                                                                    and self.tickets[t["id"]].status == "OPEN"])
            if replaced:
                extra["replaced_obligations"] = {rt: {k: v for k, v in r.items() if k != "old"} for rt, r in replaced.items()}
        regs.update({rt: _recurrence(r) for rt, r in replaced.items()})
        # CR-0068: a test a person withdrew is asked of no build any more; nor one of a rule the design does not state
        gone = self._withdrawn() | self._void(m)
        replayable = lambda c: c not in ("PACKAGING_DIFFERENCE", "REGRESSION_AFTER_INTEGRATION") or \
            (c == "PACKAGING_DIFFERENCE" and "packaging" in comps) or (c == "REGRESSION_AFTER_INTEGRATION" and "integration" in comps)  # noqa: E731
        not_replayed = sorted(t["regression_test"] for t in earlier if self.tickets[t["id"]].status == "OPEN" and t.get("mandatory", True)
                              and t["regression_test"] not in gone and subject not in t.get("affected", [t["subject"]]) and replayable(t.get("class"))
                              and regs.get(t["regression_test"]) == "NOT_CHECKED"
                              and (replaced.get(t["regression_test"]) or {}).get("replacement") != "PASS")
        reasons = list(v["reasons"])
        rest = verdict == "PASS" or (v.get("only_replays_missing") is True and not any(d.get("mandatory", True) for d in defects))
        if verdict == "PASS" and not_replayed and obs["phases"].get("START") == "PASS":
            verdict = "UNVERIFIABLE"
            reasons.append(f"regression replay: NOT_RUN for {not_replayed[:5]}"
                           + ("" if self.phase2 is None else self.phase2.withdrawal_hint(self.project_id, not_replayed)))
        if verdict == "UNVERIFIABLE" and rest:      # CR-0068: everything else of this build passed, only a regression test could not run
            extra["without_regression_replay"] = {"verdict": "PASS"}
        self._seq += 1
        sid = f"pvs-{self._seq}"
        # what the product answered may hold numbers and text that canonical JSON refuses (a time in nanoseconds, NaN)
        defects, extra = encode(defects), encode(extra)
        tickets = self._tickets(sid, subject, stage, defects)
        if verdict == "PASS":
            for t in earlier:
                tk = self.tickets[t["id"]]
                if tk.status == "OPEN" and regs.get(t["regression_test"]) == "NOT_RECURRED" and subject not in tk.record.get("affected", []):
                    fx = tk.record.setdefault("verified_fixed_in", [])
                    if subject not in fx:
                        fx.append(subject)
                rep = replaced.get(t["regression_test"])
                if rep is None or tk.status != "OPEN":
                    continue
                if rep["original"] != "PASS":
                    # the replacement passes and the replaced obligation does not: whether that is a wrong obligation or the defect is
                    # still there is a person's decision (closable_tickets), and until then the ticket is about this build too
                    if subject not in tk.record["affected"]:
                        tk.record["affected"].append(subject)
                elif rep["shown"] and stage == tk.record["stage"] and subject in tk.record.get("verified_fixed_in", []):
                    tk.status = "CLOSED"
                    tk.record.update(closed_by=sid, closed_by_human=dict(rep["decided_by"]),
                                     close_reason=f"OBLIGATION_REPLACED by {', '.join(rep['by'])}: {rep['reason']}")
        ex = obs.get("exploration") or {}
        evidence = encode({"session": sid, "subject": subject, "artifact": artifact, "observations": log, "logs": obs.get("logs", []),
                    "journeys": obs.get("journeys"), "checks": obs.get("checks"), "exploration": ex, "comparisons": extra,
                    "separation": sep, **({"replays": obs.get("replays") or {}} if self.phase2 is not None else {})})
        ev_digest = digest(evidence)
        rec = {"artifact_type": "ProductValidationSession", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
               "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(CONTROLLER)}, "session": sid, "stage": stage,
               "runtime": "PRODUCT_SANDBOX", "coding_agent_access": False,
               "sandbox": {"fresh": True, "network": "DENY_EXCEPT_DECLARED", "install_script": m["install"]["script"]},
               "binding": {"artifact": subject, "environment": digest(dict(environment)), "configuration": digest(m.get("environment")),
                           "manifest": {"artifact_id": ma.id, "digest": ma.digest, "version": ma.version},
                           "requirements_digest": ma.record["requirements_digest"], "session": sid},
               "phases": obs["phases"],
               "journeys": [{k: j[k] for k in ("id", "criteria", "verdict", "reason")} for j in obs["journeys"]],
               "checks": [{k: c[k] for k in ("id", "criteria", "oracle", "verdict", "reason", "white_box", "source", "weight", "failure_class")
                           if k in c} for c in obs.get("checks") or []],
               "state_model": bool(obs.get("state_model")),
               "execution_score": OR.execution_score(obs.get("checks")),
               "failure_classes": sorted({c["failure_class"] for c in obs.get("checks") or [] if c.get("failure_class")}
                                         | ({"BUILD_ERROR"} if obs["phases"].get("BUILD") == "FAIL" else set())),
               "exploration": {"completed": bool(ex.get("completed")), "incomplete": bool(ex.get("incomplete", not ex)),
                               "budget": int(ex.get("budget") or 0), "actions": len(ex.get("trajectory") or []),
                               "trajectory_digest": digest(ex.get("trajectory"))},
               "evidence_digest": ev_digest, "verdict": verdict, "reasons": reasons, "defect_tickets": tickets,
               "comparisons": extra, "regressions": regs, "claims": OR.criteria_partition(obs, m)}
        k5().validate("artifacts/product-validation-session.schema.json", rec)
        self.store.put(CONTROLLER, "evidence", ev_digest, evidence, purpose=f"evidence bundle of {sid}")
        self.store.put(CONTROLLER, "session", sid, rec, purpose=f"record {sid}")
        s = Session(sid, rec, self._seq, ma.digest, digest(dict(environment)), self._judged_pending(), attempt_id)
        changed = {*tickets, *(t["id"] for t in earlier if self.tickets[t["id"]].record != {k: v for k, v in t.items() if k != "id"})}
        self._save_session(s, [self.tickets[tid] for tid in sorted(changed)])
        self.sessions.append(s)
        if self.phase2 is not None:          # FR-VR-38: each defect has its executable scenario from the session that found it
            self.phase2.propose(self.project_id, [self.tickets[t].record for t in tickets])
        return s

    def _withdrawn(self) -> frozenset[str]:
        return frozenset() if self.phase2 is None else frozenset(self.phase2.withdrawn(self.project_id))

    def _replaced_obligations(self, obs: Mapping, earlier: Iterable[Mapping], ma: Any) -> dict[str, dict]:
        """VER-04 (FR-VR-36, K08, K09; owner decision 13): {regression test: what is known} of each ticket whose journey or check
        QA replaced since the ticket last occurred (the ACTIVE manifest lists the replacement with its human QA or owner decision and
        reason, covers every criterion the old one showed, and no longer has that definition). `replacement`: how the listed
        replacements did in this session; `original`: how the replaced obligation itself does on this build (:meth:`_replay_originals`).
        `shown`: the replacement has seen this defect itself (:meth:`_has_seen`).
        The ticket closes by the replacement decision only where both PASS on a build the defect was not seen on, in a session of the
        ticket's stage, and the replacement is `shown`: a passing replacement alone shows neither that the defect is gone nor that it
        would be found again. Every other one waits for a person (closable_tickets), and until then both are run on every build."""
        obligations = lambda m: {o.get("id"): (k, o) for k in ("journeys", "checks") for o in m.get(k) or []}  # noqa: E731
        decision = ma.manifest.get("replacement_decision") or {}
        listed = {r.get("obligation"): r for r in ma.manifest.get("replacements") or [] if isinstance(r, Mapping)}
        now, versions = obligations(ma.manifest), {v.version: v for v in self.registry.versions()}
        ran = {x.get("id"): x.get("verdict") for k in ("journeys", "checks") for x in obs.get(k) or []}
        bound = {s.id: s.record["binding"]["manifest"]["version"] for s in self.sessions}
        out = {}
        for t in earlier:
            where = t.get("where")
            if t.get("class") not in ("JOURNEY_FAILED", "CHECK_FAILED") or where not in (decision.get("replaced") or ()):
                continue
            seen = versions.get(max((bound.get(o.get("session"), 0) for o in t.get("occurrences") or ()), default=0))
            kind, old = (obligations(seen.manifest).get(where) if seen is not None else None) or (None, None)
            if old is None or seen.version >= ma.version or digest(old) == digest(now.get(where, (None, None))[1]):
                continue
            by = list((listed.get(where) or {}).get("by") or ())
            got = {ran.get(b) for b in by} or {None}
            out[t["regression_test"]] = {
                "obligation": where, "of_manifest": seen.version, "by": by, "manifest": ma.version, "decided_by": dict(decision["by"]),
                "reason": str((listed.get(where) or {}).get("reason") or decision["reason"]), "old": (kind, old),
                "replacement": "FAIL" if "FAIL" in got else "PASS" if got == {"PASS"} else "NOT_RUN", "original": "NOT_RUN",
                "shown": self._has_seen(t, [now[b] for b in by if b in now], versions)}
        return out

    def _has_seen(self, t: Mapping, by: list[tuple[str, Mapping]], versions: Mapping) -> bool:
        """Equivalent coverage, demonstrated (V-UA-05, owner decision 13): one of the replacements, defined as it is now, FAILED on a build this
        ticket's defect was seen on, and none of the sessions saw the replacement pass where the replaced obligation failed."""
        want, seen = {digest(o) for _, o in by}, False
        for s in self.sessions:
            did = replacement_of(s, t["regression_test"])
            if did.get("replacement") == "PASS" and did.get("original") == "FAIL":
                return False
            m = versions.get(s.record["binding"]["manifest"]["version"])
            if m is None or s.record["binding"]["artifact"] not in t.get("affected", [t["subject"]]):
                continue
            failed = {x["id"] for k in ("journeys", "checks") for x in s.record.get(k) or [] if x.get("verdict") == "FAIL"}
            seen = seen or any(o.get("id") in failed and digest(o) in want for k in ("journeys", "checks") for o in m.manifest.get(k) or [])
        return seen

    def _replay_originals(self, snapshot: FrozenCandidate, ma: Any, stage: str, replaced: Iterable[dict]) -> list:
        """Run each replaced obligation of an OPEN ticket as it was, on this session's build in a sandbox of its own, and note how it did (`original`).
        Returns the log of what ran, for the session's evidence. Equal definitions of several tickets run once."""
        due: dict[str, tuple[str, Mapping, list[dict]]] = {}
        for r in replaced:
            if r["replacement"] == "PASS":
                kind, old = r["old"]
                due.setdefault(digest(old), (kind, old, []))[2].append(r)
        log: list = []
        while due:
            now = {}                                     # one run holds an obligation id once; another version of it takes the next run
            for d, (kind, old, rows) in list(due.items()):
                if old["id"] not in now:
                    now[old["id"]] = (kind, old, rows)
                    del due[d]
            manifest = {**ma.manifest, **{k: [dict(old) for kind, old, _ in now.values() if kind == k] for k in ("journeys", "checks")}}
            obs, _, _, _, ran = self._run(snapshot, ma, packaged=stage in ("RELEASE_CANDIDATE", "STAGING"), replay=manifest)
            log += ran
            did = {x.get("id"): x.get("verdict") for k in ("journeys", "checks") for x in obs.get(k) or []}
            for oid, (_, _, rows) in now.items():
                for r in rows:
                    r["original"] = did[oid] if did.get(oid) in ("PASS", "FAIL") else "NOT_RUN"
        return log

    def _tickets(self, sid: str, subject: str, stage: str, defects: list[dict]) -> list[str]:
        out, gone = [], self._withdrawn()
        for n, d in enumerate(defects, 1):
            key = defect_key(d)
            # a defect that comes back after its test was withdrawn is a new one: it gets a ticket and a regression test again
            same = next((t for t in self.tickets.values() if t.status == "OPEN" and t.record.get("defect_key") == key
                         and t.record["regression_test"] not in gone), None)
            if same is not None:
                if subject not in same.record["affected"]:
                    same.record["affected"].append(subject)
                same.record["occurrences"].append({"session": sid, "subject": subject, "stage": stage, "reproduction": d.get("reproduction")})
                out.append(same.id)
                continue
            tid = f"dt-{sid}-{n}"
            rec = {"artifact_type": "DefectTicket", "schema_version": "1.0.0-draft.3", "project_id": self.project_id, "version": 1,
                   "created_at": self.clock(), "produced_by": {"principal": dict(CONTROLLER)}, "session": sid, "subject": subject,
                   "stage": stage, "class": d["class"], "where": d.get("where"), "reproduction": d.get("reproduction"),
                   "criteria": list(d.get("criteria", [])), "regression_test": f"RT-{sid}-{n}",
                   "route": d.get("route") or J.route_defect(d["class"]), "mandatory": d.get("mandatory", True), "defect_key": key,
                   "affected": [subject], "verified_fixed_in": [],
                   "occurrences": [{"session": sid, "subject": subject, "stage": stage}]}
            k5().validate("artifacts/defect-ticket.schema.json", rec)
            self.tickets[tid] = Ticket(tid, rec, "OPEN", len(self.tickets) + 1)
            out.append(tid)
        return out

    # ------------------------------------------------------------------ currency, tickets and closing
    def current(self, subject: str, stage: str, req: RequirementsView, environment: Mapping) -> Session | None:
        """The latest session of this exact subject and stage, only while its manifest, requirements and environment are current."""
        ma = self.registry.active(req.digest)
        if ma is None:
            return None
        s = next((x for x in reversed(self.sessions) if x.record["stage"] == stage and x.record["binding"]["artifact"] == subject), None)
        if s and s.executed and s.manifest_digest == ma.digest and s.record["binding"]["requirements_digest"] == req.digest \
                and s.environment == digest(dict(environment)):
            return s
        return None

    def open_mandatory_defects(self, subject: str | None = None) -> list[str]:
        return [t.id for t in self.tickets.values() if t.status == "OPEN" and t.record.get("mandatory", True)
                and (subject is None or subject in t.record.get("affected", [t.record["subject"]]))]

    def validation_ok(self, subject: str, stage: str, req: RequirementsView, environment: Mapping) -> bool:
        s = self.current(subject, stage, req, environment)
        return bool(s and s.verdict == "PASS" and not self.open_mandatory_defects(subject))

    def open_defect_obligations(self) -> set[str]:
        """The journeys and checks an OPEN mandatory defect ticket is about."""
        return {t.record["where"] for t in self.tickets.values() if t.status == "OPEN" and t.record.get("mandatory", True)
                and t.record.get("class") in ("JOURNEY_FAILED", "CHECK_FAILED") and isinstance(t.record.get("where"), str)}

    def _not_recurred(self, t: Ticket) -> list[Session]:
        """The later PASS sessions of the ticket's stage that a person can close it on: of its subject, where the defect did not recur;
        of any build, where QA's replacement of the obligation passed (whatever the replaced one did there is in the session's record)."""
        r = t.record
        born = max(s.order for s in self.sessions if s.id in {r["session"], *(o.get("session") for o in r.get("occurrences") or ())})
        later = [s for s in self.sessions if s.record["stage"] == r["stage"] and s.verdict == "PASS" and s.order > born]
        rt = r["regression_test"]
        return [s for s in later if replacement_of(s, rt).get("replacement") == "PASS" or s.record["binding"]["artifact"] == r["subject"]
                and (s.record.get("regressions") or {}).get(rt) == "NOT_RECURRED"]

    def closable_tickets(self) -> list[tuple[Ticket, Session]]:
        """The OPEN mandatory tickets only a person's decision still keeps open, each with the PASS session that decision is about
        (FR-VR-38: the same artifact passed after its manifest was corrected, or a build passed QA's replacement of the obligation and
        the replaced one failed there, or nothing shows that the replacement finds this defect; nothing else ever closes such a ticket)."""
        return [(t, later[-1]) for t in self.tickets.values() if t.status == "OPEN" and t.record.get("mandatory", True)
                for later in [self._not_recurred(t)] if later]

    @quotas.one_act
    def close_ticket(self, ticket_id: str, principal: Mapping, reason: str) -> Ticket:
        t = self.tickets.get(ticket_id)
        if t is None or t.status != "OPEN":
            raise ValidationError("not an OPEN defect ticket")
        r = t.record
        later = self._not_recurred(t)
        if not later:
            raise ValidationError("FR-VR-38: a defect ticket closes only on a later PASS session of the same stage in which the defect did not "
                                  "recur on the same subject or QA's replacement of its obligation passed")
        roles = set(self.human_roles(str(principal.get("id")))) if isinstance(principal, Mapping) and principal.get("kind") == "human" else set()
        if not CLOSE_ROLES & roles or not str(reason or "").strip():
            raise PolicyDenied("FR-VR-38: closing a defect ticket on the same artifact needs a QA, reviewer or owner decision with a "
                               "reason; a fixed build is a new subject")
        before = dict(r)
        t.status = "CLOSED"
        r.update(closed_by=later[-1].id, closed_by_human={"kind": "human", "id": str(principal["id"])}, close_reason=str(reason))
        try:
            self._save_ticket(t)
        except BaseException:                                                # what was not recorded did not happen
            t.status = "OPEN"
            r.clear()
            r.update(before)
            raise
        return t

    # ------------------------------------------------------------------ gate items and guards (FR-VR-37)
    def apv_items(self, subject: str, req: RequirementsView, environment: Mapping) -> dict:
        """Outcome of APV-1, APV-2 (FUNCTIONALITY) and APV-3 (OPERATIONS) for the release subject, re-derived now."""
        rc = self.current(subject, "RELEASE_CANDIDATE", req, environment)
        st = self.current(subject, "STAGING", req, environment)
        open_ = self.open_mandatory_defects(subject)
        def item(s, label):
            if s is None:
                return {"outcome": "UNVERIFIABLE", "session": None, "reason": f"no CURRENT {label} session of this subject"}
            return {"outcome": "PASS" if s.verdict == "PASS" else ("FAIL" if s.verdict == "FAIL" else "UNVERIFIABLE"),
                    "session": s.id, "reason": "; ".join(s.record["reasons"][:3])}
        explo = "NOT_RUN" if rc is None else ("FAIL" if any(r.startswith("exploration finding") for r in rc.record["reasons"])
                                              else "UNVERIFIABLE" if any(r.startswith("exploration") for r in rc.record["reasons"])
                                              else "PASS")
        return {"exploration": explo, "APV-1": item(rc, "RELEASE_CANDIDATE"),
                "APV-2": {"outcome": "FAIL" if open_ else "PASS", "tickets": open_, "reason": f"{len(open_)} OPEN mandatory defect(s)"},
                "APV-3": item(st, "STAGING")}

    def product_evidence_current(self, subject: str, req: RequirementsView, environment: Mapping) -> tuple[bool, list[str]]:
        """RV14-APV-a: CURRENT PASS RELEASE_CANDIDATE and STAGING sessions, the latest session of every stage run on the subject
        PASS, and no OPEN mandatory defect ticket."""
        why = []
        for stage in ("RELEASE_CANDIDATE", "STAGING"):
            s = self.current(subject, stage, req, environment)
            if s is None or s.verdict != "PASS":
                why.append(f"{stage}: {'no current session' if s is None else s.verdict}")
        for stage in STAGES:
            last = next((x for x in reversed(self.sessions) if x.record["stage"] == stage and x.record["binding"]["artifact"] == subject), None)
            if last is not None and last.verdict != "PASS":
                why.append(f"latest {stage} session {last.id} is {last.verdict}")
        if self.open_mandatory_defects(subject):
            why.append(f"OPEN mandatory defects {self.open_mandatory_defects(subject)}")
        return not why, why

    def merge_check(self, req: RequirementsView, environment: Mapping) -> Callable[[str, str], tuple]:
        """The integration controller's ``product_validation`` merge check (RV12-APV-d): once a manifest exists, a CURRENT PASS
        MERGE_CANDIDATE session of the exact merge tree with no OPEN mandatory ticket on it; returns (ok, reason, session ref)."""
        def check(task_id: str, tree: str) -> tuple:
            # N4-03: coded reasons (PV_SESSION_FAILED is inherent to the candidate; the others wait)
            if self.registry.latest_active() is None:
                return False, Reason("PV_NO_MANIFEST", "no runtime manifest (K04: a runnable increment cannot merge "
                                                       "without one)"), None
            s = self.current(tree, "MERGE_CANDIDATE", req, environment)
            if s is None:
                return False, Reason("PV_NO_SESSION", f"no CURRENT MERGE_CANDIDATE product validation of tree {tree}"), None
            if s.verdict != "PASS" or self.open_mandatory_defects(tree):
                return False, Reason("PV_SESSION_FAILED" if s.verdict == "FAIL" else "PV_NOT_PASS",
                                     f"merge-tree session {s.id} is {s.verdict}; open defects "
                                     f"{self.open_mandatory_defects(tree)}"), None
            return True, "", {"session": s.id, "evidence_digest": s.record["evidence_digest"]}
        return check


def product_guards(service_of: Callable[[str], ProductValidationService], inputs: Callable[[Any, str], tuple[str, RequirementsView, Mapping]]
                   ) -> dict[str, Callable[[Any], tuple[bool, str]]]:
    """The guards product_validation_pass(stage) (L07) and product_evidence_current (L08 to L11, L14) of the release machine. `service_of`: the
    project's service, its sessions read from the committed records; `inputs(view, release id)`: (digest of the release file, requirements in
    force, product environment now). Whatever cannot be read is no pass."""
    def guard(ask: Callable[[Any, ProductValidationService, str, RequirementsView, Mapping], tuple[bool, str]]) -> Callable[[Any], tuple[bool, str]]:
        def check(ctx: Any) -> tuple[bool, str]:
            try:
                return ask(ctx, service_of(ctx.entity.data["project_id"]), *inputs(ctx.view, ctx.entity.entity_id))
            except Exception as e:  # noqa: BLE001 - fail closed
                return False, f"product validation cannot be read ({type(e).__name__}: {e})"[:400]
        return check

    def passed(ctx: Any, service: ProductValidationService, subject: str, req: RequirementsView, env: Mapping) -> tuple[bool, str]:
        return service.validation_ok(subject, ctx.arg, req, env), f"no CURRENT PASS {ctx.arg} session of {subject}, or an OPEN mandatory defect ticket"

    def current(_ctx: Any, service: ProductValidationService, subject: str, req: RequirementsView, env: Mapping) -> tuple[bool, str]:
        ok, why = service.product_evidence_current(subject, req, env)
        return ok, "; ".join(why)
    return {"product_validation_pass": guard(passed), "product_evidence_current": guard(current)}


def replacement_of(s: Session, regression_test: str) -> Mapping:
    """What the session recorded about the replaced obligation of this ticket ({}: nothing)."""
    return ((s.record.get("comparisons") or {}).get("replaced_obligations") or {}).get(regression_test) or {}


def screenshot_problems(log: Iterable[Mapping], *, browser: bool) -> list[str]:
    """FR-VR-35: every page the session observed has a screenshot from the browser adapter whose digest matches its bytes. A
    session that rendered pages without one cannot PASS (the bundle would lack the runtime evidence the requirement names)."""
    pages = [e for e in log if (e.get("action") or {}).get("op") == "page" and (e.get("observation") or {}).get("status") == "PASS"]
    if not pages:
        return []
    if not browser:
        return [f"{len(pages)} page observation(s) without a browser adapter (no screenshots)"]
    bad = sorted({str((e.get("action") or {}).get("page")) for e in pages
                  if not (e.get("browser") or {}).get("png") or (e.get("browser") or {}).get("error")})
    why = sorted({str(e["browser"]["error"])[:200] for e in pages if (e.get("browser") or {}).get("error")})
    return [f"no screenshot for page(s) {bad[:5]}" + (f": {'; '.join(why[:3])}" if why else "")] if bad else []


def assurance_report(*, code_verification: str | None, automated_tests: str | None, product: Mapping[str, dict],
                     stakeholder_acceptance: str | None, operational: str | None) -> dict:
    """S1.18.4: the six assurance kinds side by side in the release evidence, never merged into one verdict. Interactive
    exploratory verification and complete product validation both come from the product sessions but are reported apart."""
    apv1 = (product or {}).get("APV-1") or {}
    return {"CODE_VERIFICATION": code_verification or "NOT_RUN", "AUTOMATED_TEST_EXECUTION": automated_tests or "NOT_RUN",
            "INTERACTIVE_EXPLORATORY_VERIFICATION": (product or {}).get("exploration", "NOT_RUN"),
            "COMPLETE_PRODUCT_VALIDATION": apv1.get("outcome", "NOT_RUN"),
            "STAKEHOLDER_ACCEPTANCE": stakeholder_acceptance or "NOT_RUN", "OPERATIONAL_VERIFICATION": operational or "NOT_RUN"}
