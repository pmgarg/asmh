"""The verification controller as a process of its own operating system user (HLD section 8, "Process and identity": the only identity that
can read the tier 2 stores; security architecture section 4, Z3; owner decision I of 2026-12-27).

  python -m asmh.verify.controller_service [--deployment /etc/asmh/zones.json]

What is here and nowhere else: the protected tests of every project, the sandboxes that run them, and the one session in which the signer
signs as asmh-verification-controller. The control plane (the runner's user) opens a session for its project (asmh/security/zones.py) and
asks over it (asmh/verify/controller_client.py):

* **store**: the calls of :data:`STORE`. None of them returns a test's body; a call that would is refused, whoever asks.
* **verify**: a candidate commit that is handed over as a git pack and frozen here. The answer is the run without the free text of protected
  results (their digests stay; the text lies in this service's sealed log) and the number under which this service keeps it.
* **product**, **publish_journey**: whole-product sessions and their evidence (asmh/verify/controller_product.py).
* **acceptance**, **qa_answer**: the task of the independent suite and the outline of the signed manifest (asmh/verify/controller_acceptance.py).
* **holdings**, **end_scope**: what is kept of a project, and its end after the retention period (asmh/verify/controller_retention.py).
* **deletion_records** and its three writers: what was deleted, revoked or held, for a restoration (asmh/verify/controller_records.py).
* **project_key**, **revoke_evidence**: what only the owner's signed operation orders, verified here (asmh/verify/controller_orders.py).
* **calibrate**, **scientific_replay**, **replay_decision**: a judge's calibration report and a paper's clean replay, computed here from signed
  files and this service's own runs (asmh/verify/controller_science.py).
* **constraint_evidence**: the accepted constraints of a merge tree, evaluated and signed here (asmh/verify/controller_constraints.py).
* **source_provenance**, **latest_source**: the signed statement of a settled merge, and which one was signed last (asmh/verify/controller_source.py; CR-0131)
* **release_standing**: which of its records about a release file are the newest that nobody revoked, for one deployment (asmh/verify/controller_standing.py; CR-0137)
* **gate_evidence**: the architecture, quality and trace items of a tree, evaluated and signed here (asmh/verify/controller_gates.py).
* **publish**: evidence only for such a number, once, against the store's own suite and requirement versions. No call signs a record or
  a result that the caller sends.

What it establishes itself (external review of 2026-12-28; asmh/verify/controller_reviews.py, asmh/verify/controller_approved.py): the scope of the
evaluation, from the owner's signed protocol, without which the evaluation operator decides nothing and no evidence is signed; the requirements in
force, their criteria and what was withdrawn or superseded, from the signed requirement review; the design, by the rule that the protocol approves; a
person's review of a protected test, a person's PASS on the source and the end of a protected test whose criterion stands, from their own signature.
From these follows what a run must show (DEC28-02): every obligation of its scope, every approved criterion of it and every usable test of its own
store. A run that left one out gets no evidence; recording that it did is not enough.

What it takes from the control plane, as the architecture has it (HLD Z1: the control plane says what is verified): the build plan and how the build
is cut into tasks, who wrote a test, and the plane's time. All of it is in the service's ledger, by digest, and the plan itself in the sealed log. A
lying control plane can so have the wrong commit verified; it cannot have a result that no run here gave, nor less than what was approved pass for it, and the command that
starts the product must begin with a file of the candidate (:func:`start_command_problem`). What this does not stop (V-XCC-02): when the candidate itself has a script that runs its arguments, such as
the usual ``docker-entrypoint.sh`` with ``exec "$@"``, a lying control plane can hand it another program. The command is in the sealed log."""
from __future__ import annotations

import argparse
import hmac
import inspect
import json
import logging
import os
import pwd
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Collection, Iterator, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, bytes_digest, line_log, record_digest, workdirs
from asmh.security import api as S
from asmh.thread.api import EvidenceProducer
from asmh.verify import controller_acceptance as acceptance
from asmh.verify import controller_approved as approvals
from asmh.verify import controller_constraints as constraints
from asmh.verify import controller_contexts as contexts
from asmh.verify import controller_gates as gates
from asmh.verify import controller_orders as orders
from asmh.verify import controller_phase2 as phase2
from asmh.verify import controller_product as product
from asmh.verify import controller_records as records
from asmh.verify import controller_retention as retention
from asmh.verify import controller_release_staging as staging
from asmh.verify import controller_reviews as reviews
from asmh.verify import controller_science as science
from asmh.verify import controller_source as source
from asmh.verify import controller_standing as standing
from asmh.verify import wire
from asmh.verify.attempts import attempt_regression, attempt_tests, level_selection
from asmh.verify.build_jobs import stated_contracts
from asmh.verify.controller_bodies import BODY_CALLS
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from asmh.verify.failure_route import DISPUTE_AFTER
from asmh.verify.own_coverage import attempt_coverage
from asmh.verify.product_vm import PlaneEngine
from asmh.verify.protected_persist import access_entries, persistent_protected_store
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR
from asmh.verify.service import ExecutorUnavailable, VerificationRun, VerificationStopped, VerifierService
from asmh.verify.source_records import evidence_row
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID, VERIFIER_ID, EvidencePublisher
from asmh.verify.trace_facts import approved_inputs

CLIENT = "asmh-control-plane"
WORK = frozenset({"EVIDENCE", source.SOURCE, "STORE", "PRODUCT", "QA", science.CALIBRATION, "REPLAY"})      # lines of the ledger that no repeated question makes again
PURE = frozenset({"status", "usable_for_pass", "suite_digest", "suite_grew_from", "handle_of", "reference", "current_requirement_version",
                  "review_binding_problems", "semantic_review", "qualification_evidence", "vacuity_verified"})
STORE = PURE | {"admit", "record_review", "analyse_test", "dispute", "usable_tests",
                "disputes", "obligation_readiness", "obligation_status", "criterion_status", "review_facts", "review_binds_now", "awaiting_review",
                "inventory", "manifest", "record_qualification_evidence"}
# further calls and jobs, each a function of its own module (which imports nothing from here): name -> fn(session, **arguments) for a call that
# answers at once, name -> fn(session, job, **arguments) for long work that may ask the control plane (`job.ask`) and must heed `job.stop`
CALLS: dict[str, Callable[..., Any]] = {"product_environment": product.environment, "commit": product.commit, "publish_journey": product.publish_journey,
                                    "acceptance": acceptance.suite, "qa_answer": acceptance.answer, **BODY_CALLS, **retention.CALLS, **approvals.CALLS,
                                    **orders.CALLS, **records.CALLS, **phase2.CALLS, **science.CALLS, **staging.CALLS, **standing.CALLS, **source.CALLS}
JOBS: dict[str, Callable[..., Any]] = {"product": product.run, **phase2.JOBS, **constraints.JOBS, **gates.JOBS, **science.JOBS, **source.JOBS}
JOBS_AT_ONCE, POLL_S, ANSWER_S = 4, 1.0, 600.0
KEPT_RUNS = 512
REOPEN_S = 30.0                                                      # how long the signer may take to answer after a new start
BEGUN = "BEGUN"
_LOG = logging.getLogger("asmh.verify.controller")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class _Signing:
    """This service's own session with the signer, opened again when the signer was started again."""

    def __init__(self, open_: Callable[[], Any], project: str, used: Callable[[str], None]):
        self._open, self.project, self._used, self._lock = open_, project, used, threading.RLock()
        self._take()

    def _take(self) -> None:
        session = self._open()
        try:
            self._used(session.answer["session"])                    # known here before it signs anything
            c, a = session.answer["clients"][VERIFIER_ID], session.answer
            self._client = S.RemoteSigner(tuple(a["address"]), credential=S.Credential(a["ca_pem"], c["cert"], c["key"]),
                                          server_name=a["server_name"], identity=VERIFIER_ID, project_id=self.project)
        except BaseException:
            session.close()
            raise
        self.session = session

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        client, session = self._client, self.session
        try:
            return client.sign(identity, payload, payload_type)
        except (Unavailable, OSError):                               # asked again once: a signature whose answer was lost harms nothing
            self.renewed(session)
            return self._client.sign(identity, payload, payload_type)

    def renewed(self, stale: Any) -> None:
        with self._lock:
            if self.session is stale:
                try:
                    stale.status()
                except (AsmhError, OSError):
                    stale.close()
                    until = time.monotonic() + REOPEN_S
                    while self.session is stale:
                        try:
                            self._take()
                        except Unavailable:                          # it is still starting
                            if time.monotonic() > until:
                                raise
                            time.sleep(0.5)

    def signed(self) -> dict[str, dict[str, int]]:
        try:
            return self.session.status()["signed"]
        except Unavailable:
            self.renewed(self.session)
            return self.session.status()["signed"]

    def close(self) -> None:
        self.session.close()


class _Job:
    """One long piece of work of a session. It may ask the control plane one question at a time (:meth:`ask`)."""

    def __init__(self, work: Callable[["_Job"], Any]):
        self.stop, self._cond, self._work = threading.Event(), threading.Condition(), work
        self._end: dict[str, Any] | None = None
        self._question: dict[str, Any] | None = None
        self._answers: dict[int, Any] = {}
        self._asked = 0
        self.took: list[dict[str, str]] = []                         # the files the control plane handed over for it, by digest

    def run(self) -> None:
        try:
            end = {"state": "done", "value": self._work(self)}
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
            end = {"state": "error", "error": "ExecutorUnavailable", "detail": f"{type(e).__name__}: {e}"[:600]}
        except VerificationStopped as e:
            end = {"state": "error", "error": "VerificationStopped", "detail": e.detail}
        except AsmhError as e:
            end = {"state": "error", **S.call_refusal(e)}
        except Exception as e:  # noqa: BLE001 - this job only; the log of the service says what it was
            _LOG.error("a verification job failed", exc_info=True)
            end = {"state": "error", "error": "Unavailable", "detail": f"the verification service failed on this job ({type(e).__name__}); its log says why"}
        with self._cond:
            self._end = end
            self._cond.notify_all()

    def ask(self, kind: str, **what: Any) -> Any:
        with self._cond:
            self._asked += 1
            n = self._asked
            self._question = {"state": "ask", "number": n, "kind": kind, **what}
            self._cond.notify_all()
            if not self._cond.wait_for(lambda: n in self._answers or self.stop.is_set(), ANSWER_S) or n not in self._answers:
                raise VerificationStopped(f"the control plane gave no answer to the question {kind}")
            self._question = None
            return self._answers.pop(n)

    def poll(self, stop: bool, answer: Mapping[str, Any] | None) -> dict[str, Any]:
        with self._cond:
            if answer is not None and self._question is not None and answer["number"] == self._question["number"]:
                self._answers[answer["number"]], self._question = answer["value"], None
            if stop:
                self.stop.set()
            self._cond.notify_all()
            self._cond.wait_for(lambda: self._end is not None or self._question is not None, POLL_S)
            return self._end or self._question or {"state": "running"}


class _AskedReview:
    """Level 4 (S1.9.6): the verdict is a person's and lies in the control plane, which is asked for it; a PASS counts with their signature."""

    def __init__(self, session: "ControllerSession", job: _Job):
        self.session, self.job = session, job

    def bind(self, project_id: str, candidate: Any) -> Callable[[Mapping, list], Any]:
        return lambda check, _observations: reviews.person_verdict(self.session, check, candidate, self.job.ask(
            "semantic_review", project=project_id, candidate=candidate, check=check))


class ControllerSession:
    """One control plane's session for one project."""

    def __init__(self, service: "ControllerService", number: str, project: str, harness_version: str, protocol: Any = None):
        """`protocol`: the reservation and the owner's signed protocol review that this session evaluates under (controller_reviews.scope_of)."""
        self.service, self.id, self.project, self.harness_version = service, number, project, harness_version
        self.protocol, self.ended = protocol, ""                     # why the signed scope counts no more (reviews.scope_now)
        reviews.scope_of(service, protocol, project)                 # refused here, with its reason
        self.dir = workdirs.make("vsession", service.state / "work")
        self.approved: approvals.Approved | None = None              # what the control plane showed signed (asmh/verify/controller_approved.py)
        self.scope_lock = threading.RLock()                          # around a change of it and of the tests that follow it
        self._lock = threading.Lock()
        self._jobs: dict[str, _Job] = {}
        self._runs: dict[str, dict[str, Any]] = {}
        self._attempts: set[str] = set()
        self._vacuity: dict[str, Any] = {}
        self._slots = threading.BoundedSemaphore(JOBS_AT_ONCE)
        self.lock, self.commands = threading.Lock(), None             # asmh/verify/controller_phase2.py: what runs a repository's own commands
        self.signing: Any = None
        try:
            orders.prepare(service, project)
            retention.prepare(service, project)
            self.reload()
            reviews.enter(self)
            self.signing = _Signing(lambda: service.open_signer(project), project, self._signs_in)
        except BaseException:
            self.close()
            raise

    @property
    def scope(self) -> dict[str, Any] | None:
        """The owner's signed scope of this session while it counts: a key or a reservation that was revoked since ends it at the next use."""
        return reviews.scope_now(self)

    def reload(self, *, reinstated: bool = False) -> None:
        if self.project in self.service.withheld and not reinstated:
            self.store = None                                            # no call reaches it (`call`)
            return
        self.service.begin(self.project)
        self.store = persistent_protected_store(self.service.stores, self.project, now_iso, seal_key=self.service.seal_key, cipher=self.service.cipher,
                                                operator_allowed=lambda _p: self.scope is not None, owner_retires=True)

    @contextmanager
    def idle(self, wait: float = 0.5) -> Iterator[None]:                 # a job that has just answered ends now
        """No job of this session runs, and none begins."""
        got = 0
        try:
            while got < JOBS_AT_ONCE:
                if not self._slots.acquire(timeout=wait):
                    raise Unavailable("a verification of this project runs: ask again when it has ended")
                got += 1
            yield
        finally:
            for _ in range(got):
                self._slots.release()

    def halt(self) -> None:
        for job in list(self._jobs.values()):
            job.stop.set()

    def _signs_in(self, signer_session: str) -> None:
        self.service.ledger(self.project, {"kind": "SESSION", "session": self.id, "signer_session": signer_session})

    # -------------------------------------------------------------------------------------------------- the calls
    def call(self, name: str, body: bytes) -> bytes:
        fn = {"store": self._store, "candidate": self._candidate, "start": self._start, "poll": self._poll, "identity": self.service.executor_identity,
              "publish": self._publish, "record_vacuity": self._record_vacuity}.get(name)
        if fn is None and name in CALLS:
            fn = partial(CALLS[name], self)
        if fn is None:
            raise NotFound(f"no call {name}")
        if self.project in self.service.withheld and name not in orders.WHILE_WITHHELD:
            orders.refuse(self.service.withheld[self.project])
        return wire.encode(fn(body) if fn == self._candidate else fn(**_fit(fn, wire.decode(body))))

    def _store(self, *, method: str, args: Sequence[Any] = (), kwargs: Mapping[str, Any] | None = None) -> Any:
        if method not in STORE:
            raise PolicyDenied(f"the protected store does not answer {str(method)[:60]} outside the verification controller (tier 2)")
        kwargs = _named(kwargs or {})
        if method not in PURE and (not args or dict(args[0]) not in (CONTROLLER, EVAL_OPERATOR)):
            raise PolicyDenied("the control plane asks the protected store as the controller or the evaluation operator only")
        if method == "record_qualification_evidence":
            kwargs["evidence_problems"] = self._not_signed_here
        shown, said = {}, bytes_digest(wire.encode([list(args), {k: v for k, v in kwargs.items() if not callable(v)}]))
        if method == "record_review":
            shown = {"review": reviews.require_review(self, *_review_of(*args[1:], **kwargs))}
        elif method == "dispute":
            self._failed_often(*args[1:], **kwargs)
        elif method in ("admit", "analyse_test"):
            kwargs = {**kwargs, **(fn := getattr(self, f"_{method}_with"))(*args[1:], **_fit(fn, kwargs, *args[1:]))}
        out = getattr(self.store, method)(*args, **kwargs)
        if method in ("admit", "record_review", "dispute", "analyse_test"):              # what an analysis was given is the caller's word
            self.service.ledger(self.project, {"kind": "ANALYSIS" if method == "analyse_test" else "STORE", "session": self.id, "method": method, **shown,
                                               "uses": access_entries(self.service.stores, self.project),
                                               "args": said})
        return out

    def _admit_with(self, test: Mapping, body: bytes, *, purpose: str = "", authored_by: Mapping | None = None) -> dict[str, Any]:
        """What a new test is held against (DEC28-02): the approved requirement and design, never the caller's word for them."""
        what = approvals.verifiable(self)
        obligation, ref = what.obligation(test.get("obligation_id")), dict(test.get("requirement") or {})
        if what.versions.get(str(ref.get("id"))) != ref.get("version"):
            raise PolicyDenied(f"protected test refused: {str(ref)[:120]} is no approved requirement at its version in force")
        return {"obligation": obligation, "approved_criteria": what.criteria, "configuration": what.design.get("configuration") or None,
                "critical": what.requirements[ref["id"]].get("critical") is not False}

    def _analyse_test_with(self, handle: str, *, purpose: str = "", timing: Mapping | None = None) -> dict[str, Any]:
        """The approved design and texts that a test is analysed against, and what its criterion says. `timing`: the signed time calibrations that
        the control plane holds; they count under this service's own register only (asmh/verify/controller_phase2.py)."""
        from asmh.req.api import criterion_facets
        from asmh.verify.capabilities import judged_apart
        what, facts = approvals.approved(self, design=True), self.store.review_facts(CONTROLLER, handle, purpose="TEST_REVIEW analysis (CR-0024)")
        text = what.texts.get(str(facts["criterion"]))
        if text is None:
            raise PolicyDenied(f"the criterion {facts['criterion']} of protected test {handle} is not approved")
        obligation, port = what.obligation(facts["obligation_id"]), None if timing is None else phase2.timed(self, timing)[0].port
        # a time limit the controller judges itself is no value and no refusal case the test must show
        said = criterion_facets(judged_apart(obligation, what.design, what.texts, approvals.PHASE, port)[1][str(facts["criterion"])])
        return {"obligation": obligation, "compilation": what.design, "criteria_texts": what.texts, "phase": approvals.PHASE, "timing": port,
                "values": list(said.get("then_values") or ()), "polarity": next((x for x in ("REFUSAL", "ERROR") if x in (said.get("polarity") or ())), None)}

    def _failed_often(self, obligation_id: str, *, criteria: Sequence[str] | None = None, **_: Any) -> None:
        """A dispute takes tests out of the suite. The caller's reason is not enough: under each criterion a test of the obligation failed here,
        by its assertions, on as many distinct candidates as the failure route needs (failure_route.DISPUTE_AFTER)."""
        failed: dict[str, set[str]] = {}
        for e in self.service.entries(self.project):
            for ob, crit, outcome, why in (e.get("tests") or {}).values() if e["kind"] == "RUN" else ():
                if ob == obligation_id and outcome == "FAIL" and why == "TEST_FAILED":
                    failed.setdefault(crit, set()).add(e["candidate"])
        aside = {t["criterion"] for t in self.store.usable_tests(CONTROLLER, obligation_id, purpose="verification.dispute")}
        few = sorted(c for c in (aside if criteria is None else aside & set(criteria)) if len(failed.get(c, ())) < DISPUTE_AFTER)
        if few:
            raise PolicyDenied(f"the tests of {obligation_id} for {few} did not fail here on {DISPUTE_AFTER} distinct candidates: they stay in the suite")

    def _not_signed_here(self, ids: Sequence[str], candidate: str) -> list[str]:
        known = {e["evidence"]: e["candidate"] for e in self.service.entries(self.project) if e["kind"] == "EVIDENCE"}
        return [f"{i}: this service signed no such evidence for candidate {candidate[:12]}" for i in ids if known.get(i) != candidate]

    def _candidate(self, pack: bytes) -> str:
        """A pack of commits, kept as a repository of this service: bare, with git's own settings and no reference."""
        repo = Path(tempfile.mkdtemp(prefix="candidate-", dir=self.dir))
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}
        try:
            for argv, data in ((["init", "-q", "--bare", "."], None), (["index-pack", "--stdin"], pack)):
                r = subprocess.run(["git", *argv], cwd=repo, env=env, input=data, capture_output=True, timeout=600)
                if r.returncode:
                    raise ValidationError(f"the candidate's pack is refused: {r.stderr.decode(errors='replace')[:300]}")
        except BaseException:                                        # a refused pack fills nothing until the session ends
            workdirs.remove_tree(repo)
            raise
        return repo.name

    def repository(self, name: str) -> Path:
        return self.dir / Path(name).name

    def _start(self, *, kind: str, args: Mapping[str, Any]) -> str:
        work = {"verify": self._verify, "vacuity": self._run_vacuity}.get(kind) or (partial(JOBS[kind], self) if kind in JOBS else None)
        if work is None:
            raise NotFound(f"no job {kind}")
        given = _fit(work, args, None)
        if not self._slots.acquire(blocking=False):
            raise Unavailable(f"the verification service runs {JOBS_AT_ONCE} jobs of this session already")
        job, number = _Job(lambda j: work(j, **given)), "job_" + secrets.token_hex(12)

        def run() -> None:
            try:
                job.run()
            finally:
                self._slots.release()
        self._jobs[number] = job
        threading.Thread(target=run, name="asmh-verification-job", daemon=True).start()
        return number

    def _poll(self, *, job: str, stop: bool = False, answer: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if job not in self._jobs:
            raise NotFound("no such job in this session")
        got = self._jobs[job].poll(stop is True, answer)
        if got["state"] in ("done", "error"):
            self._jobs.pop(job, None)
        return got

    # -------------------------------------------------------------------------------------------------- verification
    def verification_identity(self, phase: int = 1, native: Any = None) -> dict[str, Any]:
        """``native``: the plan's C++ build, whose toolchain image is then a part of the environment."""
        return environment_identity(phase2.environment(self, phase, native), self.service.lockfile,
                                    lambda: {**verification_config(self.harness_version), **phase2.recorders(phase)}, executor_errors=True)

    def _verify(self, job: _Job, *, repository: str | None, commit: str, plan: Any, builder: Mapping, candidate_run: str | None, verifying_run: str,
                impact_report: Mapping | None, test_components: Mapping[str, str] | None, release_scope: bool, refused: str | None,
                deployed: Mapping, tasks: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
        """`tasks`: the build tasks in force, by which the obligations are divided (asmh.verify.controller_approved.mandatory)."""
        if plan.project_id not in (None, self.project):
            raise PolicyDenied("the plan is of another project than this session")
        plan = self._with_approved(plan, tasks)
        repo = self.dir / "none" if repository is None else self.repository(repository)
        if repository is None and not refused:
            raise ValidationError("a verification names the candidate's repository or why it is refused")
        if repository is not None and plan.service_command and (why := start_command_problem(plan.service_command, _files(repo, commit))):
            raise PolicyDenied(f"the plan's start command {list(plan.service_command)!r:.300} is refused: {why}")
        verifier = VerifierService(self.service.executor, self.store, self._sub("verify"), semantic_review=_AskedReview(self, job),
                                   identity_of=partial(self.verification_identity, phase2.phase_of(deployed), plan.native), **phase2.verifier(self, job, deployed))
        approved, parents = self._inputs(), None if repository is None else _parents(repo, commit)
        suite, before = self.store.suite_digest(), self.store.suite_parts(CONTROLLER, purpose="the mandatory tests of a run")
        run = verifier.verify(repo=repo, commit=commit, plan=plan, builder=builder, candidate_run=candidate_run, verifying_run=verifying_run,
                              impact_report=impact_report, test_components=test_components, stop=job.stop.is_set,
                              release_scope=release_scope is True, refused=refused if repository is None else None)
        if job.stop.is_set():
            raise VerificationStopped("verification stopped by the controller")
        number, shown = "vrun_" + secrets.token_hex(12), without_test_text(run)
        plan_digest = bytes_digest(wire.encode(plan))
        after = self.store.suite_parts(CONTROLLER, purpose="the mandatory tests of a run")
        executed, omitted = executed_tests(run, before, after, f"run {number}, plan {plan_digest}")
        versions = {}
        for r in run.results:
            if is_test(r):
                q = self.store.record_of(CONTROLLER, r.check, purpose="the requirement of an executed test")["requirement"]
                versions[q["id"]] = self.store.current_requirement_version(q["id"], q["version"])
        tree = None if repository is None else constraints.git(repo, "rev-parse", f"{commit}^{{tree}}").stdout.decode().strip()
        self.service.details.append(self.project, {"run": number, "candidate": commit, "plan": json.loads(wire.encode(plan)), "tree": tree, "task": plan.task_id,
                                                   "merge_request": plan.merge_request, "parents": parents, "approved": approved, "verifying_run": verifying_run,
                                                   "environment": record_digest(dict(run.executor)),
                                                   "outcome": run.outcome, "observed": attempt_tests(run), "coverage": attempt_coverage(run) or {},
                                                   "regression": attempt_regression(run), "levels": level_selection(run), "whole": plan.task_kind == approvals.SYSTEM, "results": [
            {"level": r.level, "check": r.check, "outcome": r.outcome, "detail": r.detail} for r in run.results if r.detail and r.level in (2, 3)]})
        self.service.ledger(self.project, {"kind": "RUN", "session": self.id, "run": number, "candidate": commit, "outcome": run.outcome, "suite": suite,
                                           "plan": plan_digest, "verifying_run": verifying_run, "phase": deployed["phase"], "omitted": omitted,
                                           **({"took": job.took} if job.took else {}), "tests": {
            r.check: [r.obligation_id, r.criterion, r.outcome, r.failure_class] for r in run.results if r.level == 2 and r.obligation_id}})
        with self._lock:
            while len(self._runs) >= KEPT_RUNS:
                self._runs.pop(next(iter(self._runs)))
            self._runs[number] = {"run": shown, "suite": suite, "published": False, "executed": executed, "omitted": omitted, "versions": versions,
                                  "plan": plan, "tasks": tasks, "candidate_run": candidate_run,
                                  "usable": {h for tests in after.values() for h, t in tests.items() if t["state"] == "USABLE"} &
                                  {h for tests in before.values() for h, t in tests.items() if t["state"] == "USABLE"}}
        return {"number": number, "run": shown}

    def _inputs(self) -> str | None:
        """What is approved as a run begins (P2-IR03); None: nothing, and no measurement of the run counts."""
        try:
            what = approvals.approved(self, design=True)
        except PolicyDenied:
            return None
        return approved_inputs(what.requirements, what.design)

    def _with_approved(self, plan: Any, tasks: Mapping[str, Mapping[str, Any]] | None) -> Any:
        """The plan with the approved design's settings and criteria in place of the caller's, and with the checks for security (level 3) wherever the
        signed answers of the requirement review ask for them: the caller may only ask for more. Without an approved design it stays as it is: no
        evidence comes of the run (:meth:`_left_out`). With one, refused while no person's yes to the verification methods is in force."""
        try:
            what = approvals.approved(self, design=True)
        except PolicyDenied:
            return plan
        approvals.may_run(self)                                      # asked again when the run's evidence is signed (:meth:`_left_out`)
        known = {o["id"] for o in what.design["test_obligations"]}
        if why := approvals.security_reason(what, plan, tasks):
            plan = replace(plan, security_relevant=True, security_reason=why) if plan.security_relevant is not True else plan
        return replace(plan, configuration=tuple(dict(c) for c in what.design.get("configuration") or ()), obligation_contracts=stated_contracts(what.design),
                       obligation_criteria=tuple((o, approvals.served(what, o)) for o, _ in plan.obligation_criteria if o in known))

    def with_every_criterion(self, plan: Any) -> Any:
        """The plan of the C++ profile's checks (asmh/verify/controller_phase2.py), which run the tests of every approved criterion that a test shows,
        whatever the caller names; without an approved design, those that it names."""
        try:
            what = approvals.approved(self, design=True)
        except PolicyDenied:
            return plan
        return replace(self._with_approved(plan, None), criteria=tuple(sorted({*plan.criteria, *approvals.served_all(what)})))

    def _left_out(self, kept: Mapping[str, Any], requirement_versions: Mapping[str, int]) -> tuple[list[str], str]:
        """(why this run gives no evidence by what is approved now, the obligations that are left to later tasks)."""
        try:
            what, must = approvals.verifiable(self), approvals.mandatory(self, kept["plan"], kept["tasks"])
        except PolicyDenied as e:
            return [e.detail], ""
        named = {**kept["versions"], **requirement_versions}
        out = [] if kept["plan"].task_kind == approvals.SYSTEM else contexts.unchecked(self, kept["candidate_run"], kept["plan"].task_id)
        out += [f"requirement {r} is not approved at version {v}" for r, v in sorted(named.items()) if what.versions.get(r) != v]
        ran: dict[str, dict[str, str]] = {}
        level2 = [r for r in kept["run"].results if is_test(r)]
        for r in level2:
            ran.setdefault(r.obligation_id, {})[r.check] = r.criterion
        if any(r.outcome == "PASS" for r in level2):                 # a run in which nothing passed says only that the candidate fails
            parts = {o: {h: t for h, t in tests.items() if t["state"] != "USABLE" or h in kept["usable"]} for o, tests in
                     self.store.suite_parts(CONTROLLER, purpose="the mandatory tests of a run").items()}
            out += approvals.omissions(must, ran, parts, what.criteria)
        return out, "; ".join(f"{o} is left to {', '.join(ts)}" for o, ts in sorted(must.left.items()))

    def _sub(self, name: str) -> Path:
        d = self.dir / name
        d.mkdir(mode=0o700, exist_ok=True)
        return d

    def _run_vacuity(self, job: _Job, *, principal: Mapping, handle: str, port: int, timeout_s: int, launch_env: Mapping[str, str] | None,
                     pythonpath: Sequence[str]) -> dict[str, Any]:
        if dict(principal) != CONTROLLER:
            raise PolicyDenied("only the controller has a protected test checked for vacuity")
        ran = self.store.vacuity_job(CONTROLLER, handle)
        result = ran.run(self.service.executor, port=port, timeout_s=timeout_s, launch_env=launch_env, pythonpath=pythonpath)
        number = "vac_" + secrets.token_hex(12)
        self._vacuity[number] = ran
        return {"number": number, "result": result}

    def _record_vacuity(self, *, number: str) -> dict[str, Any]:
        ran = self._vacuity.pop(number, None)
        if ran is None:
            raise PolicyDenied("this service ran no such vacuity check, or it was already recorded")
        return self.store.record_vacuity(CONTROLLER, ran)

    # -------------------------------------------------------------------------------------------------- evidence
    def _publish(self, *, number: str, requirement_versions: Mapping[str, int], suite: Mapping[str, str], attempt_id: str,
                 policy_bundle: Mapping[str, str], created_at: str) -> list[tuple[str, dict]]:
        with self._lock:
            kept = self._runs.get(number)
            if kept is None:                                             # V-P1A-03: no verdict on the candidate, whose run a restart can have lost
                raise NotFound("this service has no such run in this session")
            if kept["published"]:
                raise PolicyDenied("evidence is signed once, for a run of this session: this one has its evidence already")
            problems = reviews.scope_problems(self, policy_bundle)
            if kept["omitted"]:
                problems.append(f"the run left mandatory tests out: {kept['omitted'][:10]}")
            left_out, later = self._left_out(kept, requirement_versions)
            problems += left_out
            problems += self._suite_problems(suite, kept["suite"], requirement_versions, [r.check for r in kept["run"].results if r.level == 2])
            if not isinstance(attempt_id, str) or not attempt_id:
                problems.append("evidence belongs to a verification attempt")
            elif attempt_id in self._attempts or \
                    any(e["kind"] == "EVIDENCE" and e["attempt"] == attempt_id for e in self.service.entries(self.project)):
                problems.append("this attempt has evidence of another run")
            if problems:
                raise PolicyDenied("no evidence for this run: " + "; ".join(problems), issues=problems)
            kept["published"] = True
            self._attempts.add(attempt_id)                               # V-YAA-05: the ledger's line comes only after the lock
        run: VerificationRun = kept["run"]
        publisher = EvidencePublisher(EvidenceProducer(self.signing), None, self.project, lambda: created_at, dict(policy_bundle), self.harness_version)
        out = list(publisher.signed(run, requirement_versions={**kept["versions"], **requirement_versions}, suite=suite, attempt_id=attempt_id,
                                    executed={o: f"{text}; {later}" if later else text for o, text in kept["executed"].items()}))
        for key, envelope in out:
            self.signed_evidence(run=number, attempt=attempt_id, key=key, candidate=run.candidate.commit, envelope=envelope, bundle=policy_bundle,
                                 created_at=created_at)
        if kept["plan"].task_kind != approvals.SYSTEM and out:
            self.service.ledger(self.project, {"kind": "PUBLISHED", "session": self.id, "run": number, "task": kept["plan"].task_id,
                                               "criteria": sorted(kept["tasks"][kept["plan"].task_id].get("acceptance_criteria_refs") or ())})
        return out

    def signed_evidence(self, *, run: str, attempt: str, key: str, candidate: str, envelope: Mapping[str, Any], bundle: Mapping[str, str],
                        created_at: str) -> None:
        self.service.ledger(self.project, {"kind": "EVIDENCE", "session": self.id, "run": run, "attempt": attempt, "key": key, "candidate": candidate,
                                           "bundle": dict(bundle), "created_at": created_at, "evidence": _evidence_of(envelope)["id"],
                                           "envelope": record_digest(envelope), "says": evidence_row(_evidence_of(envelope))})

    def _suite_problems(self, suite: Mapping[str, str], at_run: str, versions: Mapping[str, int], ran: Sequence[str]) -> list[str]:
        out = []
        if suite.get("suite_id") == PRODUCT_SUITE_ID:
            out.append("a run of the protected tests is no product validation")
        out += [f"{what} is not a part of the suite in force that is unchanged since" for what, digest in
                (("the named suite", str(suite.get("digest"))), ("the suite of the run", at_run)) if not self.store.suite_grew_from(digest)]
        return out + self.store.requirement_version_problems(versions, ran)

    # -------------------------------------------------------------------------------------------------- the session
    def status(self) -> dict[str, Any]:
        """The evidence signed for this project by session, what the signer signed for it in no session of this service, and `work`: how many
        lines of the ledger say something that cannot be made again."""
        by: dict[str, int] = {}
        signer, work = set(), 0
        for e in self.service.entries(self.project):
            work += e["kind"] in WORK
            if e["kind"] == "EVIDENCE":
                by[e["session"]] = by.get(e["session"], 0) + 1
            elif e["kind"] == "SESSION":
                signer.add(e["signer_session"])
        signed = self.signing.signed()
        mine = {s: n for s, n in signed.items() if any(who.startswith(f"{VERIFIER_ID}@") for who in n)}
        return {"evidence": by, "work": work, "signatures": sum(sum(n.values()) for n in mine.values()),
                "not_by_this_service": sum(sum(n.values()) for s, n in mine.items() if s not in signer)}

    def close(self) -> None:
        self.halt()
        if self.signing is not None:
            self.signing.close()
        workdirs.release(self.dir)


def _fit(fn: Callable[..., Any], doc: Any, *first: Any) -> dict[str, Any]:
    """The arguments of a call, refused when it takes no such argument or lacks one: an answer, not an outage that is asked again."""
    given = _named(doc)
    try:
        inspect.signature(fn).bind(*first, **given)
    except TypeError as e:
        raise ValidationError(f"the verification service has no such call: {e}") from None
    return given


def _review_of(handle: str, approval: Mapping[str, Any], *, purpose: str = "", signed: Any = None) -> tuple[str, Mapping[str, Any], Any]:
    return handle, approval, signed


def is_test(r: Any) -> bool:
    """A protected test ran for this result. One named "<obligation>#<criterion>" says that the obligation has none for the criterion."""
    return r.level == 2 and bool(r.obligation_id) and "#" not in r.check


def _parents(repo: Path, commit: str) -> list[str]:
    """The parents that the commit itself names; they need not be in the repository."""
    text = constraints.git(repo, "cat-file", "commit", commit).stdout.decode("utf-8", "replace").partition("\n\n")[0]
    return [line[7:] for line in text.split("\n") if line.startswith("parent ")]


def executed_tests(run: VerificationRun, before: Mapping[str, Mapping[str, Mapping]], after: Mapping[str, Mapping[str, Mapping]],
                   what: str) -> tuple[dict[str, str], list[str]]:
    """({obligation: what its records say about the tests behind them}, the mandatory tests that did not run). `before`, `after`: the store's
    own parts (suite_parts) around the run; mandatory is every test of a reported obligation that was usable all the time."""
    ran: dict[str, dict[str, Any]] = {}
    for r in run.results:
        if is_test(r):
            ran.setdefault(r.obligation_id, {})[r.check] = r
    usable = {ob: {h for h, t in tests.items() if t["state"] == "USABLE" and before.get(ob, {}).get(h, {}).get("state") == "USABLE"}
              for ob, tests in after.items()}
    omitted = sorted(h for ob in ran for h in usable.get(ob, set()) - set(ran[ob]))
    left = sorted(ob for ob, hs in usable.items() if hs and ob not in ran)
    total, levels, out = sum(map(len, usable.values())), sorted({r.level for r in run.results}), {}
    for ob, tests in ran.items():
        kinds = [after.get(ob, {}).get(h, {}).get("review", "NONE") for h in tests]
        aside = [t["state"] for h, t in after.get(ob, {}).items() if h not in tests]
        out[ob] = (f"{len(tests)} tests ran for {ob}, all that decide it, set {record_digest(sorted([h, r.test_digest] for h, r in tests.items()))}, reviews "
                   + ", ".join(f"{k} {kinds.count(k)}" for k in sorted(set(kinds)))
                   + (", set aside " + ", ".join(f"{k} {aside.count(k)}" for k in sorted(set(aside))) if aside else "")
                   + f"; {sum(map(len, ran.values()))} of the {total} usable tests of the suite ran"
                   + (f", none of the obligations {', '.join(left[:8])}{f' and {len(left) - 8} more' if len(left) > 8 else ''}" if left else "")
                   + f"; levels {levels}; {what}")
    return out, omitted


def _named(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, Mapping) or not all(isinstance(k, str) for k in doc):
        raise ValidationError("a call names its arguments")
    return dict(doc)


def _evidence_of(envelope: Mapping[str, Any]) -> dict[str, Any]:
    import base64
    return json.loads(base64.b64decode(envelope["payload"]))["predicate"]


# The interpreters a command may start, and what may stand between one and the candidate's own file: (switches alone, switches with a value).
# None of these switches brings a program. No other program is taken: many run their arguments (V-WBB-02: flock, find, nice, xargs, awk).
_NONE: tuple[str, str] = (r"(?!)", r"(?!)")
_SHELL = (r"-[eux]+", r"-[eux]*o")
_SWITCHES = {"python": (r"-[bBdEIOPqsSuv]+|-[WX].+", r"-[WX]"), "sh": _SHELL, "bash": _SHELL, "dash": _SHELL, "java": (r"-jar|-ea|-Xm[sx]\d+[kKmMgG]?", r"(?!)"),
             "node": (r"--(enable-source-maps|no-warnings|no-deprecation|trace-warnings|max-old-space-size=\d+)", r"(?!)"), "ruby": _NONE, "perl": _NONE, "php": _NONE}
# the variables by which the loader, one of these interpreters or npm takes in code or options: never set by a start command
_LOADS = re.compile(r"LD_.*|GCONV_PATH|GLIBC_TUNABLES|PATH|BASH_ENV|BASH_FUNC_.*|SHELLOPTS|BASHOPTS|PS4|IFS|(?i:npm_config_.*)"
                    r"|PYTHON(PATH|SAFEPATH|HOME|STARTUP|USERBASE|PLATLIBDIR|PYCACHEPREFIX|EXECUTABLE|BREAKPOINT|INSPECT)"
                    r"|NODE_(OPTIONS|PATH|REPL_EXTERNAL_MODULE)|(JAVA_TOOL|_JAVA|JDK_JAVA)_OPTIONS|CLASSPATH"
                    r"|PERL(5?LIB|5OPT|5DB)|RUBY(OPT|LIB)|GEM_(HOME|PATH)|PHPRC|PHP_INI_SCAN_DIR")
FORMS = ("accepted are a file of the candidate, named with a slash (./start.sh); python, sh, bash, dash, node, ruby, perl, php or `java -jar` with a file of the candidate next, "
         "and for python a folder with __main__.py or -m and a module of the candidate; `npm start` or `npm run NAME` with the candidate's package.json; `env NAME=value` before any of them")


def _files(repo: Path, commit: str) -> frozenset[str]:
    r = subprocess.run(["git", "ls-tree", "-r", "-z", "--name-only", str(commit), "--"], cwd=repo, capture_output=True, timeout=120,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    return frozenset(os.fsdecode(n) for n in r.stdout.split(b"\0") if n) if r.returncode == 0 else frozenset()


def start_command_problem(argv: Sequence[str], files: Collection[str]) -> str:
    """V-YAA-01 (HLD section 8, FR-VR-01): why this command would not start the candidate's own program, or "". A black-box test asks
    whatever the plan starts, so the first thing that the command gives its interpreter must be a file of the candidate's tree; what comes
    after it is that program's. The plan's word is not enough: a command can carry a whole program of its own (``python -c``)."""
    why = _start_problem([str(a) for a in argv], files)
    return f"{why}; {FORMS}" if why else ""


def _start_problem(argv: list[str], files: Collection[str]) -> str:
    def own(name: str) -> bool:
        return PurePosixPath(name.removeprefix("/ws/")).as_posix() in files
    if not argv:
        return "it is empty"
    if "/" in argv[0] and own(argv[0]):                             # a first word without a slash is looked up in PATH, never in the candidate (V-SBX-02)
        return ""
    if not re.fullmatch(r"(/usr/(local/)?bin/|/bin/)?[A-Za-z][A-Za-z0-9.+_-]*", argv[0]):
        return f"{argv[0]:.80} is neither a file of the candidate nor an installed program"
    program, rest = argv[0].rsplit("/", 1)[-1], argv[1:]
    if program == "env":
        while rest and (name := re.match(r"([A-Za-z_][A-Za-z0-9_]*)=", rest[0])):
            if _LOADS.fullmatch(name[1]):
                return f"{name[1]:.80} can bring another program"
            rest = rest[1:]
        return _start_problem(rest, files) if rest and not rest[0].startswith("-") else "env takes NAME=value and a command only"
    if program == "npm":                                             # the candidate's package.json says what runs
        # not `run env`: npm's own, it starts whatever follows (V-TAA-02)
        run = re.fullmatch(r"start|run (?!env$)[A-Za-z0-9:._][A-Za-z0-9:._-]*", " ".join(rest[:rest.index("--")] if "--" in rest else rest))
        return "" if run and own("package.json") else "npm starts what the candidate's package.json names, with arguments after -- only"
    python = re.fullmatch(r"python[0-9.]*", program) is not None
    if not python and program not in _SWITCHES:
        return f"{program:.80} is not an interpreter that starts the file it is given"
    alone, valued = _SWITCHES["python" if python else program]
    words, elsewhere = iter(rest), False
    for a in words:
        if python and a == "-m":
            if elsewhere:                                           # with -I or -P the module is looked up among the installed ones only
                return "-m after -I or -P starts an installed module"
            at = (module := next(words, "")).replace(".", "/")
            return "" if own(f"{at}.py") or own(f"{at}/__main__.py") else f"the module {module:.80} is not in the candidate"
        if own(a) or python and own(f"{a}/__main__.py"):
            return ""
        if re.fullmatch(valued, a):
            next(words, "")
        elif not re.fullmatch(alone, a):
            return f"{a:.80} comes before any file of the candidate"
        elsewhere = elsewhere or python and re.fullmatch(r"-[A-Za-z]*[IP][A-Za-z]*", a) is not None and a[1] not in "WX"
    return "it names no file of the candidate"


def without_test_text(run: VerificationRun) -> VerificationRun:
    """The run as it leaves this service: what a protected test printed or asserted is named by its digest only."""
    return replace(run, results=tuple(replace(r, detail=f"withheld, {bytes_digest(r.detail.encode())}") if r.level in (2, 3) and r.detail else r
                                      for r in run.results))


class _Look:
    """A session without a project: where candidates would run, what the task of an acceptance suite is, and, for projects that no session has
    open, the retention and the owner's order about their keys."""

    def __init__(self, service: "ControllerService"):
        self.service = service

    def call(self, name: str, body: bytes) -> bytes:
        fn = {"identity": lambda: self.service.executor_identity(), "acceptance": partial(acceptance.suite, self),
              "project_key": partial(orders.project_key, self), **{n: partial(f, self) for n, f in {**retention.CALLS, **records.CALLS}.items()}}.get(name)
        if fn is None:
            raise PolicyDenied("a session without a project asks for the executor's identity, an acceptance suite's task, the retention, the deletion records or "
                               "an owner's order about a project's keys only")
        return wire.encode(fn(**_named(wire.decode(body))))

    def status(self) -> dict[str, Any]:
        return {}

    def close(self) -> None:
        """Nothing is held."""


class ControllerService:
    """`entry`: the deployment's "controller"; `uid`: the control plane's user; `open_signer(project)`: a session with the signer as the
    controller; `executor`: where candidates and protected tests run, never the caller's."""
    enabled_phase: int = RUNTIME_PHASE                                 # of the code that is installed here; only a contract test sets another

    def __init__(self, entry: Mapping[str, Any], *, uid: int, open_signer: Callable[[str], Any], executor: Any, lockfile: Path = DEFAULT_LOCKFILE,
                 key_register: Path | str | None = None, host: str = "127.0.0.1", serve: bool = True, now: Callable[[], Mapping[str, Any]] | None = None):
        """`now`: the deployment file as it is now, so that a key or a reservation which the owner revokes counts no more at once; None: `entry` as it was.
        `serve` False: only what lies in `entry["state"]` is opened, nobody is answered (asmh/verify/controller_backup.py).
        `key_register`: the signer's published keys, by which a release file is known (asmh/verify/controller_release.py)."""
        self.key_register = None if key_register is None else Path(key_register)
        self.state = S.own_state(entry["state"])
        for d in ("stores", "kms", "ca", "work", "ledger", "log", "acceptance", "qa"):
            (self.state / d).mkdir(mode=0o700, exist_ok=True)
        workdirs.sweep(self.state / "work")                          # of a service that was killed
        self.stores, self.open_signer, self.executor, self.lockfile = self.state / "stores", open_signer, executor, Path(lockfile)
        self.qa_signers = Path(entry["qa_signers"]) if entry.get("qa_signers") else None       # none: a development fixture's manifest needs no QA
        self.product_engine = PlaneEngine(executor, lambda: product.IMAGES)
        problem = retention.periods_problem(entry)
        if problem:
            raise ValidationError(problem)
        self.retention_days: dict[str, int] = dict(entry.get("retention_days", {}))
        self.clock, self.clock_check = time.time, S.clock_problem
        master = retention.master_key(entry)
        self._keys_are_there(own_key=master is None)
        self.seal_key = self._key("seal.key") if master is None else hmac.digest(master, b"asmh protected store seal", "sha256")
        self.kms = S.Kms(self.state / "kms" / "kms.sqlite", master=master, clock=lambda: self.clock())
        self.kms.clock_check = lambda: self.clock_check()           # V-ZB-03: asked before a test is written too
        self.records = records.of(entry, clock=lambda: self.clock(), clock_check=lambda: self.clock_check())
        self.records.begin()
        self.kms.before_destroy = lambda record: self.records.add({"kind": records.ENDED, "record": record, "by": records.SERVICE},
                                                                  unless=lambda f: f["ended"].get(record) == records.SERVICE)
        self.cipher = S.ProjectCipher(self.kms)
        # each log its own cipher: what an ended scope held is listed for each of them
        self.details = S.SealedLog(self.state / "log", S.ProjectCipher(self.kms), name="verification")
        self.qa = S.SealedLog(self.state / "qa", S.ProjectCipher(self.kms), name="manifests")
        self.acceptance = self.state / "acceptance"                  # what the owner gave (asmh/verify/controller_acceptance.py)
        self._lock, self._ledger_lock = threading.Lock(), threading.Lock()
        self._now = now or (lambda: {"controller": entry})
        self.register = S.RegisterNow(lambda: self._now()["controller"].get("register_socket"), lambda: self.clock())      # CR-0170
        import asmh.evals.api                                        # noqa: F401  (what reads their signatures: loaded here, so that _code names it)
        self.commit = str(entry.get("commit") or "")                 # what the setup installed: the only candidate a scope may name
        self.withheld: dict[str, str] = {}                           # project -> REVOKED or SHREDDED, by the ledger
        self.orders, self.contexts = threading.Lock(), threading.Lock()
        self._held: dict[str, str] = {}
        self._live: dict[str, ControllerSession | _Look] = {}
        if not serve:
            return
        ca = S.SignerCa(self.state / "ca", clients=[CLIENT])
        self.calls = S.CallServer(ca, self._call, host=host, name="verification-controller")
        self.ca, self._code = ca, S.code_facts()
        self.desk = S.SessionDesk(entry["socket"], uids=(uid,), open_=self._open)

    def _keys_are_there(self, *, own_key: bool) -> None:
        """A key is made at the first start only (V-ZF-01): beside content of earlier sessions a missing one is a loss, and a new one would
        open nothing of that content and forget which keys were destroyed."""
        used = [d for d in ("stores", "log", "qa", "ledger") if any((self.state / d).iterdir())]
        for name in ("kms/kms.sqlite", *(["seal.key"] if own_key else [])):
            p = self.state / name
            if used and not (p.is_file() and p.stat().st_size):
                raise Unavailable(f"OWNER: the verification controller's keys {p} are gone or empty, but its directories {', '.join(used)} hold what "
                                  "was sealed with them: put the file back from a backup (tools/setup_zones.md says what to do without one)")

    def _key(self, name: str) -> bytes:
        p = self.state / name
        if not p.is_file():
            fd, half = tempfile.mkstemp(dir=self.state)              # 0600
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
                f.flush()
                os.fsync(f.fileno())
            os.replace(half, p)                                      # never half a key
        key = p.read_bytes()
        if len(key) != 32:
            raise Unavailable(f"OWNER: {p} is not a key of 32 bytes: put it back from a backup (tools/setup_zones.md)")
        return key

    @property
    def owners(self) -> tuple[dict[str, Any], ...]:
        """Whose signed operation counts: copied at the owner's setup into root's file, a key revoked there since then as revoked."""
        return tuple(S.register_now(self._now(), "controller"))

    @property
    def reviewers(self) -> tuple[dict[str, Any], ...]:
        """Whose signed review counts: the owners and the independent verifiers."""
        return tuple(S.register_now(self._now(), "controller", "reviewers")) or self.owners

    def reviewers_now(self) -> list[dict[str, Any]]:
        """CR-0170: the same people as the protected governance branch names them at this moment, a key that was revoked here as revoked. Asked for
        every use, and refused while it cannot be read (asmh/security/register_source.py)."""
        gone = self.revoked_keys()
        return [{**e, "status": "REVOKED"} if e.get("key_id") in gone else e for e in self.register.entries()]

    @property
    def staging(self) -> dict[str, Any]:
        """CR-0137: {project: {"socket", "uid"}}, the way to the staging environment of each project; root's file names it."""
        return dict(self._now()["controller"].get("staging") or {})

    def revoked_keys(self) -> frozenset[str]:
        return frozenset(S.revocations(self._now())["keys"])

    def revoked_reservation(self, reservation: str) -> bool:
        return reservation in S.revocations(self._now())["reservations"]

    def executor_identity(self) -> dict[str, Any]:
        try:
            return dict(self.executor.identity())
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
            raise Unavailable(f"the executor of the verification service: {type(e).__name__}: {e}"[:600]) from None

    # -------------------------------------------------------------------------------------------------- the ledger: ids and digests only
    def _ledger_file(self, project: str) -> Path:
        return self.state / "ledger" / f"{project}.jsonl"

    def ledger(self, project: str, entry: Mapping[str, Any]) -> None:
        if entry["kind"] == orders.KEY:                              # an order of the owner, verified: there before anything follows from it
            self.records.add({"kind": records.ORDER, **{k: entry[k] for k in ("status", "authorization", "granted_at")}, "project": project},
                             unless=lambda f: f["orders"].get(project) == entry["status"])
        with self._ledger_lock:
            try:
                line_log.CountedLines(self._ledger_file(project)).append(json.dumps({"at": now_iso(), **entry}, sort_keys=True).encode())
            except line_log.LostLines as e:
                raise self._lost(project, e) from None

    @staticmethod
    def _lost(project: str, e: line_log.LostLines) -> Unavailable:
        return Unavailable(f"OWNER: the ledger of {project} is not whole: {e.detail}. Put it back with its count from a backup (tools/setup_zones.md "
                           "says what to do without one)")

    def begin(self, project: str) -> None:
        """The project's first line, before anything of it is stored: from here on a missing ledger is a loss."""
        lines = self.entries(project)
        if not lines:
            self.ledger(project, {"kind": BEGUN})
        for kind, log, what in (("RUN", self.details, "log of the runs"), ("QA", self.qa, "log of the QA manifests")):
            said = sum(e.get("kind") == kind for e in lines)
            if not self._shredded(lines) and log.length(project) < said:      # each of its lines is on the disk before the ledger's
                raise Unavailable(f"OWNER: the {what} of {project} in {self.state} has fewer lines than the {said} that the ledger names: put it "
                                  "back from a backup (tools/setup_zones.md says what to do without one)")
        said = max((int(e.get("uses", 1)) for e in lines if e.get("kind") == "STORE"), default=0)        # 1: from before they were counted
        if said and not self._shredded(lines):                       # V-XBB-02: an empty file in its place opened as a new store without a test
            try:
                have, why = access_entries(self.stores, project), "are not whole"
            except PolicyDenied as e:
                have, why = -1, e.detail
            if have < said:
                raise Unavailable(f"OWNER: the protected tests of {project} in {self.stores} {why}: {max(have, 0)} of the {said} uses that the ledger "
                                  "names are there. Put them back from a backup (tools/setup_zones.md says what to do without one)")

    @staticmethod
    def _shredded(lines: Sequence[Mapping[str, Any]]) -> bool:
        return any(e.get("kind") == orders.KEY and e.get("status") == "SHREDDED" for e in lines)

    def _is_whole(self, project: str, lines: Sequence[Mapping[str, Any]]) -> None:
        """What the ledger says and what lies here belong together. A file that is gone is not a project's beginning: its stored outcomes, orders
        and ended periods would be forgotten."""
        if self._shredded(lines):
            return                                                   # its files are deleted on purpose
        there = {"STORE": any(self.stores.glob(f"{project}.*")), "RUN": self.details.path(project).exists(), "QA": self.qa.path(project).exists()}
        gone = [what for kind, what in (("STORE", "protected tests"), ("RUN", "log of its runs"), ("QA", "QA manifests"))
                if not there[kind] and any(e.get("kind") == kind for e in lines)]
        if not lines and any(there.values()):
            gone = ["ledger"]
        if gone:
            raise Unavailable(f"OWNER: the {' and the '.join(gone)} of {project} in {self.state} are gone, though other files there say that they were "
                              "written: put them back from a backup (tools/setup_zones.md says what to do without one)")

    def entries(self, project: str) -> list[dict[str, Any]]:
        lines = self._lines(project)
        self._is_whole(project, lines)
        return lines

    def _lines(self, project: str) -> list[dict[str, Any]]:
        try:
            with self._ledger_lock:                                  # line and count belong together
                raw = line_log.CountedLines(self._ledger_file(project)).read()
        except line_log.LostLines as e:
            raise self._lost(project, e) from None
        except OSError as e:
            raise Unavailable(f"the ledger of {project} is there but cannot be read ({type(e).__name__})") from None
        try:
            return [dict(json.loads(line)) for line in raw]
        except (ValueError, TypeError) as e:
            raise Unavailable(f"the ledger of {project} cannot be read ({type(e).__name__})") from None

    # -------------------------------------------------------------------------------------------------- sessions
    def _call(self, fingerprint: str, name: str, body: bytes) -> bytes:
        session = self._live.get(fingerprint)
        if session is None:
            raise PolicyDenied("this certificate belongs to no open session of the verification controller")
        return session.call(name, body)

    def _hold(self, project: str, by: str) -> None:
        with self._lock:
            if project in self._held:
                raise PolicyDenied(f"another session has {project} verified now")
            self._held[project] = by

    def held(self, project: str) -> bool:
        with self._lock:
            return project in self._held

    def sessions(self, project: str) -> list[ControllerSession]:
        return [s for s in list(self._live.values()) if isinstance(s, ControllerSession) and s.project == project]

    def _release(self, project: str | None) -> None:
        with self._lock:
            self._held.pop(project, None)

    @contextmanager
    def holding(self, project: str, by: str) -> Iterator[None]:
        """No session opens for the project meanwhile."""
        self._hold(project, by)
        try:
            yield
        finally:
            self._release(project)

    def _open(self, request: dict, _pid: int, _uid: int) -> tuple[dict, Any, Any]:
        project, version = request.get("project"), request.get("harness_version")
        protocol = request.pop("protocol", None)
        if set(request) != {"project", "harness_version"} or project is None and protocol is not None or not (project is None or isinstance(project, str) and S.PROJECT_ID.fullmatch(project)) or \
                not isinstance(version, str) or not 0 < len(version) <= 60:
            raise ValidationError("a session names its project, the harness version and the protocol it evaluates under")
        lost = S.lost_limits()                                       # of this user's own engine, where the candidates run
        if lost:
            raise Unavailable("OWNER: " + "; ".join(lost))
        number = os.urandom(12).hex()
        if project is not None:
            self._hold(project, number)
        session, mark = None, None

        def end() -> None:
            self._live.pop(mark, None)
            try:
                if session is not None:
                    session.close()
            except OSError:                                          # what stays behind is a sealed store's working copy at most, and no next session's
                _LOG.warning("a session of %s left its working directory behind", project, exc_info=True)
            finally:
                self._release(project)
        try:
            session = _Look(self) if project is None else ControllerSession(self, number, project, version, protocol)
            self.calls.renew()
            client, mark = self.ca.credential(f"session-{number}", identity=CLIENT, projects=[] if project is None else [project])
            self._live[mark] = session
            return {**self.calls.where(), "client": client, "code": self._code, "session": number, "qa_signers": self.qa_signers is not None,
                    "reservation": getattr(session, "scope", None) and session.scope["reservation"],
                    **session.status()}, session.status, end
        except BaseException:
            end()
            raise

    def close(self) -> None:
        self.desk.close()
        self.calls.close()


def _ended_rehearsals(stop: threading.Event, every_s: float = 60) -> None:
    """CR-0137: what a killed service left of a rehearsal is removed when the next one starts, not when the next release comes."""
    from asmh.release.api import killed_ones
    while not stop.is_set():
        try:
            killed_ones()
            return
        except AsmhError as e:
            logging.getLogger("asmh.verify").warning("the data of an ended rehearsal may still be here: %s", e)
        stop.wait(every_s)


def main(argv: Sequence[str] | None = None) -> int:
    from asmh.verify.microvm import verification_executor
    ap = argparse.ArgumentParser(description="ASMH verification controller: protected tests, their sandboxes and the evidence's signature")
    ap.add_argument("--deployment", type=Path, default=S.DEPLOYMENT)
    a = ap.parse_args(argv)
    doc = S.deployment(a.deployment)
    mine = doc["controller"]
    if pwd.getpwnam(mine["user"]).pw_uid != os.geteuid():
        raise PolicyDenied(f"the verification controller runs as {mine['user']} only")
    if not mine.get("seal_key_file"):
        raise PolicyDenied("OWNER: the deployment names no controller.seal_key_file, the key on the custody volume (tools/setup_zones.md)")
    executor = verification_executor(artefacts=mine.get("artefacts"), rootfs=mine.get("rootfs"), require_microvm=mine.get("artefacts") is not None)
    service = ControllerService(mine, uid=doc["runner_uid"], executor=executor, now=lambda: S.deployment(a.deployment), key_register=doc["signer"]["register"],
                                open_signer=lambda project: S.ServiceSession("signer", {"project": project, "lifecycle": []}, doc=doc))
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    threading.Thread(target=_ended_rehearsals, args=(stop,), name="asmh-ended-rehearsals", daemon=True).start()
    print(json.dumps({"ready": type(service).__name__, "pid": os.getpid()}), flush=True)
    stop.wait()
    service.close()
    return 0


__all__ = ["CLIENT", "ControllerService", "STORE", "main", "without_test_text"]

if __name__ == "__main__":
    sys.exit(main())
