"""Protected test store (tier 2) with access logging and critical-test review (LLD C13.3, C13.14; K3 section 8;
SR-15; FR-VR-02, FR-VR-04, FR-VR-06, FR-VR-12; S1.9.2).

The store lives in Z3 (one per project). It holds admitted protected tests (K5 `protected-test` records plus their
bodies, content-addressed) and derives the `protected-suite-manifest`. Every operation names a principal and a purpose
and is logged, allowed or refused (FR-VR-04); the log is append-only and hash-chained so a removed or edited entry is
detected.

Tier visibility matrix (K3 section 8):

| Principal | admit | read a test body | read the manifest | get one criterion's subset |
|---|---|---|---|---|
| verification controller (service) | yes (only path for writes) | yes | yes | yes, for an in-process run |
| approved human reviewer (role in `reviewer_roles`) | no | yes | yes | no |
| any agent role (builder, planner, semantic judge, test author, ...) | no | no | no | no |
| any other service | no | no | no | no |

Admission is SR-15: complete executable contract (preconditions, trigger, expected, assertions, cleanup; tolerance for
WITHIN_TOLERANCE), the author never saw candidate code (authoring from a TEST_AUTHORING job), the criterion belongs to
an APPROVED requirement version and to the obligation, the polarity matches the obligation, and the body digest
matches the stored body. Status is derived (agents may set only PROPOSED). For critical requirements a GRANTED,
current TEST_REVIEW approval is needed before the test counts toward a PASS (FR-VR-06). A new requirement version
makes that requirement's tests STALE until re-reviewed.
"""
from __future__ import annotations

import copy
import hashlib
import secrets
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import (Conflict, NotFound, PolicyDenied, ValidationError, bytes_digest, canonical_json,
                           record_digest, thaw)
from asmh.schemas import k5
from asmh.verify import disk as DISK
from asmh.verify import launch as LAUNCH

EVAL_OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}     # CR-0012 evaluation operator
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
DEFAULT_REVIEWER_ROLES = frozenset({"owner", "reviewer", "qa"})


def sr15_problems(test: Mapping, obligation: Mapping | None, approved_criteria: Iterable[str] | None) -> list[str]:
    e = []
    c = test.get("contract") or {}
    for k in ("trigger", "expected", "assertions", "cleanup", "preconditions"):
        if k not in c:
            e.append(f"SR-15: contract lacks {k}")
    if not c.get("assertions"):
        e.append("SR-15: no assertions")
    if any(a.get("operator") == "WITHIN_TOLERANCE" and not a.get("tolerance") for a in c.get("assertions", [])):
        e.append("SR-15: WITHIN_TOLERANCE without tolerance")
    if (test.get("authoring") or {}).get("saw_candidate") is not False:
        e.append("SR-15: author saw candidate code")
    if obligation is not None:
        if test.get("criterion") not in obligation.get("criteria", []):
            e.append("SR-15: test criterion not in its obligation")
        if (obligation.get("contract") or {}).get("polarity") == "NEGATIVE" and c.get("polarity") != "NEGATIVE":
            e.append("SR-15: obligation requires a negative scenario")
    if approved_criteria is not None and test.get("criterion") not in set(approved_criteria):
        e.append("SR-15: criterion not in an APPROVED requirement version")
    return e


def vacuity_binding(record: Mapping, body: bytes) -> str:
    """What a vacuity run is of (cold review 4 N4-07): the stored test record as a whole (mode, launch settings, disk
    expectation, obligation) and its body. A result recorded for a test whose binding changed is refused."""
    return record_digest({"record": thaw(record), "body": bytes_digest(body)})


def _executor_ref(executor) -> dict:
    """Which executor ran the null candidates: its own identity (image id, isolation) where it has one; an executor that
    cannot report it is recorded as such (the null runs themselves then report UNAVAILABLE)."""
    from asmh.verify.service import ExecutorUnavailable
    ident = getattr(executor, "identity", None)
    ref: dict = {"class": f"{type(executor).__module__}.{type(executor).__qualname__}"}
    if callable(ident):
        try:
            ref["identity"] = thaw(ident())
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
            ref["identity_unavailable"] = type(e).__name__
    return ref


class VacuityRun:
    """One null-candidate vacuity run of a stored test (ProtectedTestStore.vacuity_job): ``run`` executes it through the
    controller's executor with no store call open; the store records it (``record_vacuity``). Only the controller holds
    it; it exposes results only. N4-07: the job carries the binding of the test it was made for
    (``vacuity_binding``: record and body) and the store's single-use ticket; ``run`` keeps the port, the launch
    settings and the executor that ran it with the result, and ``result`` is read-only. ``record_vacuity`` refuses a
    job the store did not issue, a job used twice, and a test whose record or body changed since the job; the store
    writes the result's binding itself."""

    __slots__ = ("handle", "_record", "_body", "_binding", "_ticket", "_ran", "_capacities")

    def __init__(self, handle: str, record: Mapping, body: bytes, ticket: str, capacities: Iterable[Mapping] = ()) -> None:
        self._capacities = tuple(capacities)              # the bounds of the criterion, from the recorded analysis of this body
        self.handle, self._record, self._body, self._ticket, self._ran = handle, record, body, ticket, None
        self._binding = vacuity_binding(record, body)

    @property
    def binding(self) -> str:
        return self._binding

    @property
    def result(self) -> dict | None:
        return None if self._ran is None else copy.deepcopy(self._ran["result"])

    def run(self, executor, *, port: int = 8080, timeout_s: int = 60, launch_env: Mapping[str, str] | None = None,
            pythonpath: Iterable[str] = (".",)) -> dict:
        from asmh.verify.test_analysis import null_candidate_runs
        res = dict(null_candidate_runs(executor, self._record, self._body, port=port, timeout_s=timeout_s,
                                       launch_env=launch_env, pythonpath=pythonpath, capacities=self._capacities),
                   body_digest=bytes_digest(self._body))
        self._ran = {"result": res, "ran_with": {"port": int(port), "launch_env": dict(launch_env or {}),
                                                 "pythonpath": list(pythonpath), "timeout_s": int(timeout_s),
                                                 "executor": _executor_ref(executor)}}
        return copy.deepcopy(res)

    def __repr__(self) -> str:
        return f"VacuityRun({self.handle!r}, ran={self._ran is not None})"


@dataclass
class _Entry:
    record: dict
    body: bytes
    handle: str
    critical: bool = False
    reviewed_by: str | None = None          # TEST_REVIEW approval id
    stale: bool = False
    authored_by: dict | None = None         # the authoring job as the committer saw it (task, assurance type, profile)
    disputed: dict | None = None            # run 35: the controller's dispute (failed on distinct candidates): unusable
    # CR-0024: {"semantic_review": "HUMAN" | "AUTOMATED_RULE" (of the bound TEST_REVIEW), "analysis": {...},
    # "vacuity": {...}} (the controller's deterministic checks; results only)
    notes: dict = field(default_factory=dict)


def _analysis(e: _Entry) -> Mapping:
    """The recorded analysis of the body as it is now, or {}."""
    a = e.notes.get("analysis") or {}
    return a if a.get("body_digest") == bytes_digest(e.body) else {}


def _capacities(e: _Entry) -> list[dict]:
    return copy.deepcopy(list(_analysis(e).get("capacities") or ()))


@dataclass(frozen=True)
class AccessRecord:
    seq: int
    principal: str
    action: str
    purpose: str
    suite_digest: str
    target: str
    allowed: bool
    at: str
    prev: str
    hash: str


def _launch_bound(record: Mapping) -> str | None:
    """CR-0020: the launch configuration digest a TEST_REVIEW binds with the body (None: default launch, nothing more)."""
    settings = LAUNCH.launch_settings(record)
    return LAUNCH.launch_configuration_digest(settings) if settings else None


# S2.8.3 (FR-VR-38): the body language of a product regression scenario (asmh.verify.regression_scenarios). It is protected and
# reviewed like any other critical test, but it is executed by product validation (every session replays it), never by the
# verifier's pytest driver: it is not a file of a level 2 / 3 run, never makes an obligation ready (P07) and its review is
# bound by the regression suite's own step.
SCENARIO_LANGUAGE = "asmh-regression-scenario+json"


def is_scenario(record: Mapping) -> bool:
    return (record.get("body") or {}).get("language") == SCENARIO_LANGUAGE


def _disk_bound(record: Mapping) -> str | None:
    """CR-0022: the disk expectation digest a TEST_REVIEW binds with the body (None: the test has no disk expectation)."""
    return DISK.disk_expectation_digest(record) if record.get("disk") is not None else None


def _bound_digests(record: Mapping, body: bytes) -> list[str]:
    """Every artifact digest a TEST_REVIEW of this test binds: body, then launch (CR-0020) and disk (CR-0022) digests."""
    return [bytes_digest(body)] + [d for d in (_launch_bound(record), _disk_bound(record)) if d]


def _bound_fields(record: Mapping) -> dict:
    """The launch / disk fields a review request and its facts carry (none for a default launch without disk)."""
    launch, disk = _launch_bound(record), _disk_bound(record)
    return {**({"launch": {"settings": LAUNCH.launch_settings(record)}, "launch_configuration_digest": launch}
               if launch else {}),
            **({"disk": DISK.disk_expectation(record), "disk_expectation_digest": disk} if disk else {})}


@dataclass
class ProtectedTestStore:
    project_id: str
    clock: object                                   # callable -> RFC 3339 string
    # trusted role records (B's role store), never roles claimed in the request
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    reviewer_roles: frozenset[str] = DEFAULT_REVIEWER_ROLES
    _tests: dict[str, _Entry] = field(default_factory=dict)
    _log: list[AccessRecord] = field(default_factory=list)
    _req_versions: dict[str, int] = field(default_factory=dict)   # requirement id -> version in force (requirement_changed)
    _refs: dict[str, str] = field(default_factory=dict)          # K5 reference (art_<ULID>) -> handle (proposal acks)
    # N4-07: issued vacuity jobs, ticket -> (handle, binding); single use, in memory only (a restart drops them: the job
    # is refused and runs again)
    _vacuity_tickets: dict[str, tuple[str, str]] = field(default_factory=dict, repr=False, compare=False)
    # CR-0012 amendment 2 (owner, 2026-12-13): the evaluation operator may decide TEST_REVIEW as reviewer ONLY in an
    # evaluation project whose protocol binds the current rule. Default: never (production unchanged, fail closed).
    operator_allowed: Callable[[str], bool] = lambda _project_id: False
    # DEC28-02: where the verification controller's service keeps the store, a test that decided its obligation leaves the suite by a signed
    # requirement change or the owner's own signature only (`owner_retired`). Until then its obligation is not ready, whatever replaced it.
    owner_retires: bool = False

    # ------------------------------------------------------------------ access control and logging
    def _who(self, principal: Mapping) -> str:
        return f"{principal.get('kind')}:{principal.get('id')}"

    def _record(self, principal, action, purpose, target, allowed):
        prev = self._log[-1].hash if self._log else "sha256:" + "0" * 64
        body = {"seq": len(self._log) + 1, "principal": self._who(principal), "action": action, "purpose": purpose,
                "suite_digest": self.suite_digest(), "target": target, "allowed": allowed, "at": self.clock()}
        h = "sha256:" + hashlib.sha256((prev + canonical_json(body).decode()).encode()).hexdigest()
        self._log.append(AccessRecord(prev=prev, hash=h, **body))

    def _role(self, principal: Mapping) -> str:
        """-> 'controller' | 'reviewer' | 'none'. Human roles come from trusted records, not from the request."""
        if dict(principal) == CONTROLLER:
            return "controller"
        if dict(principal) == EVAL_OPERATOR and self.operator_allowed(self.project_id) is True:
            return "operator"
        if principal.get("kind") == "human" and set(self.human_roles(str(principal.get("id")))) & self.reviewer_roles:
            return "reviewer"
        return "none"

    def _gate(self, principal, action, purpose, target, allowed_roles):
        if not purpose or not str(purpose).strip():
            self._record(principal, action, "(none)", target, False)
            raise ValidationError("every protected store access needs a purpose (FR-VR-04)")
        role = self._role(principal)
        ok = role in allowed_roles
        self._record(principal, action, purpose, target, ok)
        if not ok:
            raise PolicyDenied(f"{self._who(principal)} may not {action} the protected test store (tier 2)")

    def access_log(self) -> tuple[AccessRecord, ...]:
        return tuple(self._log)

    def verify_log(self) -> list[str]:
        p, prev = [], "sha256:" + "0" * 64
        for i, r in enumerate(self._log, 1):
            body = {"seq": r.seq, "principal": r.principal, "action": r.action, "purpose": r.purpose,
                    "suite_digest": r.suite_digest, "target": r.target, "allowed": r.allowed, "at": r.at}
            h = "sha256:" + hashlib.sha256((prev + canonical_json(body).decode()).encode()).hexdigest()
            if r.seq != i or r.prev != prev or r.hash != h:
                p.append(f"access log entry {i} altered or out of order")
            prev = r.hash
        return p

    # ------------------------------------------------------------------ writes (controller only)
    def admit(self, principal: Mapping, test: Mapping, body: bytes, *, obligation: Mapping,
              approved_criteria: Iterable[str], critical: bool, purpose: str = "protected_test.submit",
              authored_by: Mapping | None = None, configuration: Iterable[Mapping] | None = None) -> str:
        """Admit a PROPOSED test. Non-critical tests become ACCEPTED; a critical one stays PROPOSED until a GRANTED
        TEST_REVIEW is recorded (reference kernel commit_protected_test_submit). Returns the opaque handle."""
        self._gate(principal, "admit", purpose, test.get("obligation_id", "?"), {"controller"})
        if test.get("status") not in ("PROPOSED", None):
            raise ValidationError("agents may set only status PROPOSED (SR-15 derived field)")
        rec = dict(test, status="PROPOSED")
        problems = sr15_problems(rec, obligation, approved_criteria)
        if problems:
            raise PolicyDenied("protected test refused", issues=problems)
        LAUNCH.validate_protected_test(rec)
        if not is_scenario(rec):           # a scenario runs in the product sandbox, not under the test launcher
            problems += self._launch_and_disk_problems(rec, obligation, configuration)
        if rec["criterion"].split(".")[0] != rec["requirement"]["id"]:
            problems.append("criterion belongs to another requirement than the test names")
        if rec.get("obligation_id") != obligation.get("id"):
            problems.append("SR-15: unknown obligation for this test")
        if rec["body"]["content_digest"] != bytes_digest(body):
            problems.append("body digest does not match the submitted body")
        if problems:
            raise PolicyDenied("protected test refused", issues=problems)
        handle = "t_" + record_digest({"p": self.project_id, "r": rec})[7:19]
        if handle in self._tests:
            raise Conflict(f"protected test {handle} already admitted (append-only)")
        rec["status"] = "PROPOSED" if critical else "ACCEPTED"
        self._tests[handle] = _Entry(rec, bytes(body), handle, critical=critical,
                                     authored_by=dict(authored_by) if authored_by is not None else None)
        return handle

    def _launch_and_disk_problems(self, rec: Mapping, obligation: Mapping, configuration) -> list[str]:
        problems: list[str] = []
        # CR-0020: the launch settings the test asks for, against the APPROVED design's declared startup settings and
        # its obligation's launch_settings (no declaration list supplied: only the default launch is admissible)
        problems += LAUNCH.launch_problems(rec, obligation, configuration)
        if LAUNCH.launch_settings(rec) and configuration is None:
            problems.append("no approved design configuration supplied: a test with launch settings is refused (CR-0020)")
        # CR-0022: the disk expectation is admissible, and a test of an obligation with expected side effects carries one
        problems += DISK.disk_expectation_problems(rec)
        if DISK.side_effects(obligation) and rec.get("disk") is None:
            problems.append(f"obligation {obligation.get('id')} expects side effects: its BLACK_BOX test must declare "
                            "the disk expectation the controller observes (CR-0022)")
        dmine = _disk_bound(rec)
        dother = sorted({str(_disk_bound(e.record)) for h, e in self._tests.items()
                         if e.record.get("obligation_id") == rec.get("obligation_id") and self.usable_for_pass(h)
                         and not is_scenario(e.record)}
                        - {str(dmine)})
        if dother:
            problems.append(f"the usable tests of obligation {rec.get('obligation_id')} declare another disk expectation "
                            f"({dother[0]}); every test of an obligation observes the same (CR-0022)")
        mine = LAUNCH.launch_configuration_digest(LAUNCH.launch_settings(rec))
        other = sorted({LAUNCH.launch_configuration_digest(LAUNCH.launch_settings(e.record))
                        for h, e in self._tests.items() if e.record.get("obligation_id") == rec.get("obligation_id")
                        and self.usable_for_pass(h) and not is_scenario(e.record)} - {mine})
        if other:
            problems.append(f"the usable tests of obligation {rec.get('obligation_id')} launch with configuration "
                            f"{other[0]}; every test of an obligation launches the same way (CR-0020)")
        return problems

    def record_review(self, principal: Mapping, handle: str, approval: Mapping, *, purpose: str = "TEST_REVIEW", signed: Any = None):
        """Bind a GRANTED TEST_REVIEW approval to a critical test (FR-VR-06). The store checks the approval's binding
        itself (as every other GRANTED reader does, S1.17.11 STR-08): the approval must bind the test's exact body
        digest and its requirement at the version in force now, with an intact binds_digest (asmh.gates
        binding_problems); a review of another body, of a superseded requirement version, or with no binding at all
        is refused. A STALE test (new requirement version) therefore needs a review bound to the new version.
        ``signed``: the person's own signature, which the verification controller's service demands before it calls this (asmh.verify.
        controller_reviews); a store beside the approvals reads who decided from the approval itself."""
        self._gate(principal, "record_review", purpose, handle, {"controller"})
        e = self._entry(handle)
        if not e.critical:
            raise ValidationError("TEST_REVIEW applies to tests of critical requirements only")
        if approval.get("kind") != "TEST_REVIEW" or approval.get("state") != "GRANTED":
            raise PolicyDenied("a critical test needs a GRANTED TEST_REVIEW approval")
        approver = dict(approval.get("approver") or {})
        if approver.get("kind") != "human" and not (approver == EVAL_OPERATOR
                                                    and self.operator_allowed(self.project_id) is True):
            raise PolicyDenied("TEST_REVIEW must be decided by a human (the evaluation operator only in an evaluation "
                               "project whose protocol binds the rule, CR-0012 amendment 2)")
        if approval.get("subject") not in (None, handle):
            raise PolicyDenied("TEST_REVIEW approval is bound to another test")
        if "retired" in e.notes:
            raise PolicyDenied("the test's requirement or the design it was written for was replaced: it is retired and is never "
                               "reviewed again (its replacement test is reviewed instead)")
        problems = self.review_binding_problems(handle, approval)
        if problems:
            raise PolicyDenied("TEST_REVIEW approval is not bound to this test as it is now: " + "; ".join(problems))
        e.reviewed_by = approval["id"]
        e.stale = False
        e.record["status"] = "ACCEPTED"
        # CR-0024 C1/C2: a review the evaluation operator decided by rule is never a human semantic review
        e.notes["semantic_review"] = "HUMAN" if approver.get("kind") == "human" else "AUTOMATED_RULE"

    def semantic_review(self, handle: str) -> str | None:
        """CR-0024: HUMAN or AUTOMATED_RULE for the TEST_REVIEW bound to this test now (None: not reviewed)."""
        e = self._entry(handle)
        return e.notes.get("semantic_review") if e.reviewed_by is not None else None

    def analyse_test(self, principal: Mapping, handle: str, *, obligation: Mapping, compilation: Mapping | None,
                     criteria_texts: Mapping, values: Iterable[str] | None = None, polarity: str | None = None, phase: int = 1, timing: Any = None,
                     purpose: str = "TEST_REVIEW analysis (CR-0024)") -> dict:
        """CR-0024 deterministic checks of the stored test (asmh/verify/test_analysis.py), recorded with it and returned
        as results only (no body). Controller only; logged."""
        from asmh.verify.test_analysis import analyse
        self._gate(principal, "analyse_test", purpose, handle, {"controller"})
        e = self._entry(handle)
        if obligation.get("id") != e.record.get("obligation_id"):
            raise ValidationError(f"obligation {obligation.get('id')} is not the test's ({e.record.get('obligation_id')})")
        a = dict(analyse(e.record, e.body, obligation, compilation, criteria_texts=criteria_texts, values=values,
                         polarity=polarity, phase=phase, timing=timing),
                 body_digest=bytes_digest(e.body))
        e.notes["analysis"] = a
        return copy.deepcopy(a)

    def vacuity_check(self, principal: Mapping, handle: str, executor, *, port: int = 8080, timeout_s: int = 60,
                      launch_env: Mapping[str, str] | None = None, pythonpath: Iterable[str] = (".",),
                      purpose: str = "TEST_REVIEW vacuity run (CR-0024)") -> dict:
        """CR-0024 condition 4 / CP19-02: run the stored test against the controller's null candidates through the
        controller's executor (test_analysis.null_candidate_runs: BLACK_BOX null servers with the test's launch settings
        and disk expectation applied, IN_PROCESS null modules); recorded with the test, results only. Controller.
        test_analysis.vacuity_verdict decides whether the recorded result verifies vacuity."""
        from asmh.verify.test_analysis import null_candidate_runs
        self._gate(principal, "vacuity_check", purpose, handle, {"controller"})
        e = self._entry(handle)
        v = dict(null_candidate_runs(executor, e.record, e.body, port=port, timeout_s=timeout_s,
                                     launch_env=launch_env, pythonpath=pythonpath, capacities=_capacities(e)),
                 body_digest=bytes_digest(e.body))
        e.notes["vacuity"] = v
        return copy.deepcopy(v)

    def vacuity_job(self, principal: Mapping, handle: str,
                    purpose: str = "TEST_REVIEW vacuity run (CR-0024)") -> "VacuityRun":
        """``vacuity_check`` in three steps, so the store is not held while the null candidates run in sandboxes
        (CP19-01 pi-runtime drill: a run's protected_test.submit waited on the store for the whole vacuity run of
        another test and its delivery timed out). This step is the access (controller only, logged as
        ``vacuity_check``): it returns the run of the stored test as it is now; ``VacuityRun.run(executor, ...)``
        then runs it OUTSIDE any store call, and ``record_vacuity`` records the result with the test, refused unless
        the test still has the body that ran. Results only, as ``vacuity_check``."""
        self._gate(principal, "vacuity_check", purpose, handle, {"controller"})
        e = self._entry(handle)
        job = VacuityRun(handle, copy.deepcopy(e.record), bytes(e.body), secrets.token_hex(16), _capacities(e))
        self._vacuity_tickets[job._ticket] = (handle, job.binding)
        return job

    def record_vacuity(self, principal: Mapping, run: "VacuityRun",
                       purpose: str = "TEST_REVIEW vacuity result (CR-0024)") -> dict:
        """Record the result of a ``vacuity_job`` run (see there). Controller only; logged."""
        self._gate(principal, "record_vacuity", purpose, getattr(run, "handle", "?"), {"controller"})
        if not isinstance(run, VacuityRun) or run._ran is None:
            raise ValidationError("record_vacuity takes a VacuityRun that has run")
        issued = self._vacuity_tickets.pop(run._ticket, None)
        if issued != (run.handle, run.binding):
            raise Conflict(f"protected test {run.handle}: this vacuity job was not issued by this store or was already "
                           "recorded (not recorded)")
        e = self._entry(run.handle)
        if vacuity_binding(e.record, e.body) != run.binding:
            raise Conflict(f"protected test {run.handle}: the test's record or body changed since the vacuity job; the "
                           "result is of another test (not recorded, run it again)")
        result = run._ran["result"]
        if result.get("body_digest") != bytes_digest(e.body):
            raise Conflict(f"protected test {run.handle}: the vacuity result is of another body (not recorded)")
        ran_with = copy.deepcopy(run._ran["ran_with"])
        bound = dict(copy.deepcopy(result), binding={"test": run.binding, **ran_with,
                                                     "executor_digest": record_digest(ran_with["executor"]),
                                                     "result_digest": record_digest(result)})
        e.notes["vacuity"] = bound
        return copy.deepcopy(bound)

    def current_requirement_version(self, requirement_id: str, default: int) -> int:
        return self._req_versions.get(requirement_id, default)

    def requirement_version_problems(self, versions: Mapping[str, int], handles: Iterable[str] | None = None) -> list[str]:
        """Why evidence may not name these requirement versions (V-YAA-02: the caller's number was compared with itself). A test shows a
        requirement at the version it was admitted for, or reviewed again for. ``handles``: the tests that ran; None: every test in force."""
        out = {f"requirement {r} is at version {now}, not {v}" for r, v in versions.items() if (now := self.current_requirement_version(r, v)) != v}
        for h in self._tests if handles is None else handles:
            e = self._tests.get(h)
            if e is None or handles is None and e.stale:
                continue
            r = e.record["requirement"]
            of = r["version"] if e.stale else self.current_requirement_version(r["id"], r["version"])
            if versions.get(r["id"], of) != of:
                out.add(f"the protected tests of requirement {r['id']} are of its version {of}, not {versions[r['id']]}")
        return sorted(out)

    def review_binding_problems(self, handle: str, approval: Mapping) -> list[str]:
        """Empty when `approval` binds exactly this test now (body digest + requirement at its current version)."""
        from asmh.gates.api import CurrentVersions, binding_problems
        e = self._entry(handle)
        req = e.record["requirement"]
        cur_v = self.current_requirement_version(req["id"], req["version"])
        body = bytes_digest(e.body)
        launch = _launch_bound(e.record)
        b = approval.get("binds")
        if not isinstance(b, Mapping):
            return ["approval has no binds"]
        p = []
        if body not in (b.get("artifact_digests") or []):
            p.append(f"test body {body} is not bound")
        if launch is not None and launch not in (b.get("artifact_digests") or []):
            p.append(f"the test's launch configuration {launch} is not bound (CR-0020: reviewed with the body)")
        disk = _disk_bound(e.record)
        if disk is not None and disk not in (b.get("artifact_digests") or []):
            p.append(f"the test's disk expectation {disk} is not bound (CR-0022: reviewed with the body)")
        if {"id": req["id"], "version": cur_v} not in [dict(r) for r in (b.get("requirement_versions") or [])
                                                        if isinstance(r, Mapping)]:
            p.append(f"requirement {req['id']}@{cur_v} is not bound")
        try:
            p += binding_problems(approval, CurrentVersions(requirements={req["id"]: cur_v},
                                                           artifact_digests=frozenset(_bound_digests(e.record, e.body))))
        except (KeyError, TypeError, ValueError) as x:       # malformed binds: refused, never admitted
            p.append(f"malformed binds ({type(x).__name__})")
        return p

    def requirement_changed(self, principal: Mapping, requirement_id: str, new_version: int) -> list[str]:
        """A new requirement version makes its tests STALE until re-reviewed (C13.3)."""
        self._gate(principal, "mark_stale", "requirement.new_version", requirement_id, {"controller"})
        self._req_versions[requirement_id] = new_version
        out = []
        for h, e in self._tests.items():
            r = e.record["requirement"]
            if r["id"] == requirement_id and r["version"] != new_version:
                e.stale, e.reviewed_by = True, None
                e.notes.pop("semantic_review", None)
                if e.critical:
                    e.record["status"] = "PROPOSED"
                out.append(h)
        return sorted(out)

    def requirement_superseded(self, principal: Mapping, requirement_id: str) -> list[str]:
        """FR-SM-07 (exit candidate): ``requirement_id`` was superseded by a new version (C's new_version is a NEW
        requirement entity; the old one takes Q04) or withdrawn (Q05). Its tests are STALE for good (retired): never
        usable again and never re-reviewed, since a review would bind a requirement that is no longer in force. The
        obligation they decided then reads MISSING, so the controller's authoring orders (keyed by the current
        requirement versions) order a replacement test, admitted and, if critical, human-reviewed like any new test.
        Retired tests stay in the store (inventory, context leak scans). Controller only; logged; idempotent: returns
        the handles this call retired. A regression scenario (FR-VR-38) stays: it repeats a defect of the product, nobody orders
        a replacement for it, and a person ends one that no longer applies (CR-0068)."""
        self._gate(principal, "mark_stale", "requirement.superseded", requirement_id, {"controller"})
        out = []
        for h, e in sorted(self._tests.items()):
            if e.record["requirement"]["id"] == requirement_id and "retired" not in e.notes and not is_scenario(e.record):
                e.stale, e.reviewed_by = True, None
                e.notes.pop("semantic_review", None)
                e.notes["retired"] = {"requirement": requirement_id, "reason": "REQUIREMENT_SUPERSEDED"}
                out.append(h)
        return out

    def design_replaced(self, principal: Mapping, obligations: Iterable[Mapping], configuration: Iterable[Mapping] | None) -> list[str]:
        """FR-07-5: the design in force has these test obligations and startup settings. A test of one of them that launches the
        candidate in a way this design does not allow (a setting it dropped or narrowed, another set of settings) can neither be
        run nor be bound to its review: it is retired like a test of a superseded requirement, and its obligation reads MISSING.
        With ``owner_retires`` one that decided its obligation is set aside (disputed) instead, until the owner signs.
        Controller only; logged; idempotent: returns the handles this call retired."""
        now, declared = {o["id"]: o for o in obligations}, list(configuration or ())
        self._gate(principal, "mark_stale", "design.replaced", ",".join(sorted(now)) or "*", {"controller"})
        out = []
        for h, e in sorted(self._tests.items()):
            ob = now.get(e.record.get("obligation_id"))
            why = LAUNCH.launch_problems(e.record, ob, declared) if ob is not None and "retired" not in e.notes else []
            if why and self.owner_retires and (e.disputed is not None or self.usable_for_pass(h)):
                if e.disputed is None:
                    e.disputed = {"reason": "DESIGN_REPLACED", "problems": why, "at": self.clock()}
                    out.append(h)
            elif why:
                e.stale, e.reviewed_by = True, None
                e.notes.pop("semantic_review", None)
                e.notes["retired"] = {"obligation": ob["id"], "reason": "DESIGN_REPLACED", "problems": why}
                out.append(h)
        return out

    def owner_retired(self, principal: Mapping, handle: str, person: str) -> None:
        """The owner signed that this test leaves the suite (the caller has checked the signature). Controller only; logged; idempotent."""
        self._gate(principal, "retire", "PROTECTED_TEST retire", handle, {"controller"})
        e = self._entry(handle)
        if "retired" not in e.notes:
            e.stale, e.reviewed_by = True, None
            e.notes.pop("semantic_review", None)
            e.notes["retired"] = {"reason": "OWNER", "person": person}

    def _waits_for_owner(self, e: _Entry) -> bool:
        return self.owner_retires and e.disputed is not None and "retired" not in e.notes

    def dispute(self, principal: Mapping, obligation_id: str, *, reason: Mapping,
                criteria: Iterable[str] | None = None) -> list[str]:
        """Run 35: the controller disputes the tests of ``obligation_id`` that decide it now (usable for a pass): a test
        that FAILED on distinct candidates of one build task whose builders could not make it pass may be unsatisfiable
        in the verification environment. A disputed test is no longer usable (P07, level 2 and 3 never run it) and the
        obligation reads MISSING, so the controller's authoring orders rework it and the new test needs its own
        review. Nothing passes: the obligation stays mandatory and its build task waits for a usable test. ``criteria``
        (E2E-04: an obligation has a test per criterion): only the tests filed under these. Returns the disputed handles
        (empty: nothing usable to dispute)."""
        only = None if criteria is None else set(criteria)
        self._gate(principal, "dispute", "verification.dispute", obligation_id, {"controller"})
        out = []
        for h, e in sorted(self._tests.items()):
            if e.record.get("obligation_id") == obligation_id and self.usable_for_pass(h) and not is_scenario(e.record) \
                    and (only is None or e.record["criterion"] in only):
                e.disputed = {**{str(k): v for k, v in dict(reason).items()}, "at": self.clock()}
                out.append(h)
        return out

    def usable_tests(self, principal: Mapping, obligation_id: str, *, purpose: str) -> list[dict]:
        """The tests that decide ``obligation_id`` now (usable for a pass), no bodies: handle, criterion, body digest, sorted.
        Controller only (the failure route binds a failure to the exact tests that failed)."""
        self._gate(principal, "usable_tests", purpose, obligation_id, {"controller"})
        return [{"handle": h, "criterion": e.record["criterion"], "body_digest": bytes_digest(e.body)}
                for h, e in sorted(self._tests.items())
                if e.record.get("obligation_id") == obligation_id and self.usable_for_pass(h)
                and not is_scenario(e.record)]

    def suite_parts(self, principal: Mapping, *, purpose: str) -> dict[str, dict[str, dict]]:
        """{obligation: {handle: {criterion, body_digest, state, review}}} of every test of the store, no bodies. `state` USABLE: it decides the
        obligation now; else why not (PROPOSED, STALE, RETIRED, DISPUTED), or SCENARIO: a product session runs it, never level 2. `review`: HUMAN, AUTOMATED_RULE, or NONE for a test that was admitted
        as one of a requirement that is not critical. Controller only; logged."""
        self._gate(principal, "suite_parts", purpose, "*", {"controller"})
        out: dict[str, dict[str, dict]] = {}
        for h, e in sorted(self._tests.items()):
            state = "SCENARIO" if is_scenario(e.record) else "USABLE" if self.usable_for_pass(h) else "RETIRED" if "retired" in e.notes else self.status(h)
            out.setdefault(str(e.record.get("obligation_id")), {})[h] = {
                "criterion": e.record["criterion"], "body_digest": bytes_digest(e.body), "state": state,
                "review": (self.semantic_review(h) or "NOT_REVIEWED") if e.critical else "NONE"}
        return out

    def disputes(self, principal: Mapping, *, purpose: str) -> list[dict]:
        """Disputed tests (no bodies): handle, obligation, body digest, requirement, the dispute. Controller only."""
        self._gate(principal, "disputes", purpose, "*", {"controller"})
        return [{"handle": h, "obligation_id": e.record.get("obligation_id"), "body_digest": bytes_digest(e.body),
                 "requirement": dict(e.record["requirement"]), "dispute": dict(e.disputed)}
                for h, e in sorted(self._tests.items()) if e.disputed is not None and (e.notes.get("retired") or {}).get("reason") != "OWNER"]

    # ------------------------------------------------------------------ reads
    def _entry(self, handle: str) -> _Entry:
        if handle not in self._tests:
            raise NotFound(f"no protected test {handle}")
        return self._tests[handle]

    def read_body(self, principal: Mapping, handle: str, *, purpose: str) -> bytes:
        self._gate(principal, "read_body", purpose, handle, {"controller", "reviewer"})
        return self._entry(handle).body

    def record_of(self, principal: Mapping, handle: str, *, purpose: str) -> dict:
        """The admitted K5 record of a test (contract, obligation, criterion); controller and reviewers only."""
        self._gate(principal, "read_record", purpose, handle, {"controller", "reviewer"})
        return dict(self._entry(handle).record)

    def criterion_subset(self, principal: Mapping, criterion: str, *, purpose: str) -> dict[str, bytes]:
        """The test files of ONE criterion, copied for one in-process run (C13.1, ISO-2); the exposure is logged.
        Only tests ``usable_for_pass`` (FR-VR-06, cp22 Fverify-03): a run decides with them, so a test that is STALE,
        disputed, or critical and not (or no longer) reviewed (PROPOSED: awaiting review, or DENIED) is never run at
        level 2 or 3, on the merge tree or in system verification. In a development run the CR-0012 operator's
        rule-based TEST_REVIEW makes a critical test usable here and is recorded AUTOMATED_RULE (``semantic_review``),
        which qualification and acceptance refuse (CR-0024 C1/C2)."""
        self._gate(principal, "criterion_subset", purpose, criterion, {"controller"})
        return {h: e.body for h, e in sorted(self._tests.items()) if e.record["criterion"] == criterion
                and e.record["mode"] == "IN_PROCESS" and self.usable_for_pass(h) and not is_scenario(e.record)}

    def blackbox_subset(self, principal: Mapping, criterion: str, *, purpose: str) -> dict[str, bytes]:
        """The BLACK_BOX test files of ONE criterion, for the controller's test driver only (candidate_blackbox: the
        candidate never receives them, it is reached over its test interface); the access is logged. Usable tests only,
        as ``criterion_subset``."""
        self._gate(principal, "blackbox_subset", purpose, criterion, {"controller"})
        return {h: e.body for h, e in sorted(self._tests.items()) if e.record["criterion"] == criterion
                and e.record["mode"] == "BLACK_BOX" and self.usable_for_pass(h)        # as criterion_subset (FR-VR-06)
                and not is_scenario(e.record)}

    def status(self, handle: str) -> str:
        e = self._entry(handle)
        return "DISPUTED" if e.disputed is not None else "STALE" if e.stale else e.record["status"]

    def usable_for_pass(self, handle: str) -> bool:
        """Counts toward protected_suite_ready (P07) only when current, ACCEPTED and, if critical, reviewed."""
        e = self._entry(handle)
        return not e.stale and e.disputed is None and e.record["status"] == "ACCEPTED" \
            and (not e.critical or e.reviewed_by is not None)

    def obligation_readiness(self, principal: Mapping, *, purpose: str,
                             obligation_ids: Iterable[str] | None = None) -> dict[str, bool]:
        """P07 protected_suite_ready (SR-15) read for the control plane, no bodies: {obligation_id: True when at least one
        admitted test of that obligation is usable_for_pass (current, ACCEPTED and, if critical, reviewed)}. With
        `obligation_ids` (the tier-2 test obligations of the current design compilation) every named obligation is in
        the answer and one without any admitted test is False. Controller only; logged like every other access."""
        wanted = None if obligation_ids is None else sorted(set(obligation_ids))
        self._gate(principal, "obligation_readiness", purpose, ",".join(wanted) if wanted else "*", {"controller"})
        out: dict[str, bool] = {o: False for o in (wanted or [])}
        for h, e in self._tests.items():
            oid = e.record.get("obligation_id")
            if (wanted is not None and oid not in out) or is_scenario(e.record):
                continue
            out[oid] = out.get(oid, False) or self.usable_for_pass(h)
        for e in self._tests.values():
            if e.record.get("obligation_id") in out and self._waits_for_owner(e):
                out[e.record["obligation_id"]] = False
        return dict(sorted(out.items()))

    def obligation_status(self, principal: Mapping, *, purpose: str, obligation_ids: Iterable[str]) -> dict[str, str]:
        """Per named obligation, for the controller's authoring orders (no bodies): READY (a usable test, as P07 counts it),
        AWAITING_TEST_REVIEW (a critical requirement's test is admitted, current or re-proposed after a requirement change,
        and only lacks its human TEST_REVIEW), AWAITING_RETIREMENT (ready but for a test that was set aside, which only the
        owner takes out of the suite: ``owner_retires``), or MISSING (nothing usable and nothing awaiting review: a test must be
        authored). Controller only; logged like every other access."""
        wanted = sorted(set(obligation_ids))
        self._gate(principal, "obligation_status", purpose, ",".join(wanted) if wanted else "*", {"controller"})
        out = {o: "MISSING" for o in wanted}
        for h, e in self._tests.items():
            oid = e.record.get("obligation_id")
            if oid not in out or out[oid] == "READY" or is_scenario(e.record):
                continue
            if self.usable_for_pass(h):
                out[oid] = "READY"
            elif e.critical and e.record["status"] == "PROPOSED" and e.reviewed_by is None and e.disputed is None \
                    and "retired" not in e.notes:
                out[oid] = "AWAITING_TEST_REVIEW"
        for e in self._tests.values():
            if out.get(e.record.get("obligation_id")) == "READY" and self._waits_for_owner(e):
                out[e.record["obligation_id"]] = "AWAITING_RETIREMENT"
        return out

    def criterion_status(self, principal: Mapping, *, purpose: str, obligation_ids: Iterable[str]) -> dict[str, dict[str, str]]:
        """E2E-04, DEC28B-01: per named obligation, per criterion that a test OF THIS OBLIGATION is filed under (no bodies): READY (a
        usable test of it) or AWAITING_TEST_REVIEW, as ``obligation_status`` says it of an obligation; a criterion no test of the
        obligation exercises is not in its answer. Controller only; logged like every other access."""
        wanted = set(obligation_ids)
        self._gate(principal, "criterion_status", purpose, ",".join(sorted(wanted)) or "*", {"controller"})
        out: dict[str, dict[str, str]] = {o: {} for o in wanted}
        for h, e in self._tests.items():
            if (of := out.get(e.record.get("obligation_id"))) is not None:
                if self.usable_for_pass(h):
                    of[e.record["criterion"]] = "READY"
                elif e.critical and e.record["status"] == "PROPOSED" and e.reviewed_by is None and e.disputed is None \
                        and "retired" not in e.notes:
                    of.setdefault(e.record["criterion"], "AWAITING_TEST_REVIEW")
        return out

    def review_facts(self, principal: Mapping, handle: str, *, purpose: str) -> dict:
        """Read-only facts a TEST_REVIEW decision needs, without the body: obligation, criterion, requirement at the version
        in force, body digest, critical, status, stale, the binds a review must carry now, and the authoring job as the
        committer recorded it (``saw_candidate`` False when its profile mounts no candidate, product or workspace store).
        Controller, and the evaluation operator where ``operator_allowed`` says so. Logged."""
        self._gate(principal, "review_facts", purpose, handle, {"controller", "operator"})
        e = self._entry(handle)
        r = e.record["requirement"]
        cur = {"id": r["id"], "version": self.current_requirement_version(r["id"], r["version"])}
        return {"handle": handle, "obligation_id": e.record.get("obligation_id"), "criterion": e.record.get("criterion"),
                # A's operator rule v6 passes it to vacuity_verdict (IN_PROCESS may be INAPPLICABLE, BLACK_BOX never)
                "mode": e.record["mode"],
                "requirement": cur, "body_digest": bytes_digest(e.body), "critical": e.critical,
                "status": "STALE" if e.stale else e.record["status"], "reviewed": e.reviewed_by is not None,
                # CR-0020/CR-0022: the review binds the test's launch configuration and disk expectation too (same as
                # review_binds_now)
                "binds": {"artifact_digests": _bound_digests(e.record, e.body), "requirement_versions": [cur]},
                **_bound_fields(e.record),
                # CR-0024: who reviewed it semantically, and the controller's deterministic results for this body
                "semantic_review": e.notes.get("semantic_review") if e.reviewed_by is not None else None,
                **{k: copy.deepcopy(e.notes[k]) for k in ("analysis", "vacuity")
                   if k in e.notes and e.notes[k].get("body_digest") == bytes_digest(e.body)},
                "authored_by": dict(e.authored_by) if e.authored_by is not None else None}

    def reference(self, handle: str) -> str:
        """The K5 id (``art_<ULID>``) under which the proposal pipeline acknowledges this admitted test: derived from the
        project and the handle (no body, nothing guessable about it), stable, and mapped back by :meth:`handle_of`."""
        self._entry(handle)
        d = int(record_digest({"protected_test": handle, "project": self.project_id})[7:], 16)
        alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        ref = "art_0" + "".join(alphabet[(d >> (5 * i)) & 31] for i in range(25))
        self._refs[ref] = handle
        return ref

    def handle_of(self, ref: str) -> str:
        if ref not in self._refs:
            raise NotFound(f"no admitted protected test {ref}")
        return self._refs[ref]

    def review_binds_now(self, principal: Mapping, handle: str, *, purpose: str) -> dict | None:
        """What a TEST_REVIEW of this critical test binds as it is now (body digest + requirement at the version in force),
        for B's binds_digest_current; None for an unknown or non-critical test (B then fails closed). Controller only."""
        self._gate(principal, "review_binds", purpose, handle, {"controller"})
        e = self._tests.get(handle)
        if e is None or not e.critical:
            return None
        r = e.record["requirement"]
        return {"artifact_digests": _bound_digests(e.record, e.body),
                "requirement_versions": [{"id": r["id"], "version": self.current_requirement_version(r["id"], r["version"])}]}

    def record_qualification_evidence(self, principal: Mapping, handle: str, evidence_ids: Iterable[str], *,
                                      candidate: str, evidence_problems: Callable[[list[str], str], list[str]],
                                      purpose: str = "TEST_REVIEW qualification packet (CR-0024 C8)"
                                      ) -> list[str]:
        """CR-0024 condition 8 / CP19-05: the candidate evidence a later HUMAN qualification review of this critical
        test binds (the review packet's signed evidence ids, with the candidate they are for). Sorted, de-duplicated
        ids; refused when empty. Refused too unless (CP19-02) the test's vacuity is verified now
        (test_analysis.vacuity_verdict) and ``evidence_problems(ids, candidate)`` - the caller's check against B's
        evidence store that every id is a current, unrevoked, verified record of THIS test's obligation for THIS
        candidate - returns no problem: a packet is never built on unverified vacuity or foreign evidence. Recorded
        with the test (replacing an earlier set: the packet in force is the latest, and the binds change with it);
        controller only, logged, persisted with the test's notes."""
        from asmh.verify.test_analysis import vacuity_verdict
        self._gate(principal, "record_qualification_evidence", purpose, handle, {"controller"})
        e = self._entry(handle)
        if not e.critical:
            raise ValidationError("qualification review applies to tests of critical requirements only")
        if isinstance(evidence_ids, (str, bytes)):
            raise ValidationError("evidence_ids must be a collection of evidence ids, not one string")
        ids = sorted({str(i) for i in evidence_ids or ()})
        if not ids or any(not i.strip() for i in ids):
            raise ValidationError("a qualification review needs at least one candidate evidence id")
        if not isinstance(candidate, str) or not candidate.strip():
            raise ValidationError("the candidate the evidence is for is required")
        ok, why = vacuity_verdict(e.record, e.notes.get("vacuity"), e.body, analysis=_analysis(e))
        if not ok:
            raise PolicyDenied(f"no qualification packet for a test whose vacuity is not verified (CP19-02): {why}")
        if not callable(evidence_problems):
            raise PolicyDenied("no evidence check wired: the packet's evidence cannot be verified (fail closed)")
        bad = list(evidence_problems(list(ids), candidate) or [])
        if bad:
            raise PolicyDenied("the packet's evidence is not current evidence of this test for this candidate: "
                               + "; ".join(map(str, bad))[:600])
        e.notes["qualification"] = {"evidence_ids": ids, "candidate": candidate, "body_digest": bytes_digest(e.body),
                                    "obligation_id": e.record.get("obligation_id")}
        return list(ids)

    def qualification_evidence(self, handle: str) -> list[str] | None:
        """CR-0024 C8: the evidence ids recorded for this test's qualification review, or None (nothing recorded)."""
        q = self._entry(handle).notes.get("qualification")
        return list(q["evidence_ids"]) if q else None

    def vacuity_verified(self, handle: str) -> tuple[bool, str]:
        """CP19-02: test_analysis.vacuity_verdict over this test's recorded vacuity result (NOT_RUN when none)."""
        from asmh.verify.test_analysis import vacuity_verdict
        e = self._entry(handle)
        return vacuity_verdict(e.record, e.notes.get("vacuity"), e.body, analysis=_analysis(e))

    def awaiting_review(self, principal: Mapping, *, purpose: str) -> list[dict]:
        """Critical tests that lack only their human TEST_REVIEW, with what a review must bind now (no bodies): handle,
        obligation, body digest and the requirement at the version in force. Controller only; logged."""
        self._gate(principal, "awaiting_review", purpose, "*", {"controller"})
        out = []
        for h, e in sorted(self._tests.items()):
            if e.critical and e.record["status"] == "PROPOSED" and e.reviewed_by is None and "retired" not in e.notes and not is_scenario(e.record):
                r = e.record["requirement"]
                out.append({"handle": h, "obligation_id": e.record.get("obligation_id"), "criterion": e.record["criterion"],
                            "mode": e.record.get("mode"),
                            "body_digest": bytes_digest(e.body),
                            "requirement": {"id": r["id"], "version": self.current_requirement_version(r["id"], r["version"])},
                            **_bound_fields(e.record)})
        return out

    def suite_digest(self) -> str:
        return record_digest(sorted((h, bytes_digest(e.body)) for h, e in self._tests.items()))

    def suite_grew_from(self, digest: str) -> bool:
        """Whether the suite in force has every test of the suite with this digest, unchanged, and only later ones beside them. The store
        is append-only and keeps its tests in the order of their admission, so an earlier suite is the first n of them."""
        rows: list = []
        for h, e in self._tests.items():
            rows.append((h, bytes_digest(e.body)))
            if record_digest(sorted(rows)) == digest:
                return True
        return False

    def inventory(self, principal: Mapping, *, purpose: str) -> list[dict]:
        """Every protected test the store holds, current AND stale, with its body digest (checkpoint 15: the
        protected-input inventory and C's context leak scan cover superseded tests too). Unlike ``manifest`` (the
        current suite, K5 ProtectedSuiteManifest) this is a read for scans and inventories, never a suite."""
        self._gate(principal, "inventory", purpose, self.project_id, {"controller", "reviewer"})
        return [{"handle": h, "criterion": e.record["criterion"], "mode": e.record["mode"],
                 "interface": e.record["interface"], "requirement": dict(e.record["requirement"]),
                 "obligation_id": e.record["obligation_id"], "file_digest": bytes_digest(e.body),
                 "status": "STALE" if e.stale else e.record["status"], "stale": e.stale,
                 "critical_reviewed": e.reviewed_by is not None,
                 "semantic_review": e.notes.get("semantic_review") if e.reviewed_by is not None else None}
                for h, e in sorted(self._tests.items())]

    def manifest(self, principal: Mapping, *, suite_id: str, version: int, created_at: str, purpose: str) -> dict:
        self._gate(principal, "manifest", purpose, suite_id, {"controller", "reviewer"})
        live = {h: e for h, e in sorted(self._tests.items()) if not e.stale}
        if not live:
            raise NotFound("no current protected tests")
        reqs = sorted({(e.record["requirement"]["id"], e.record["requirement"]["version"]) for e in live.values()})
        m = {"artifact_type": "ProtectedSuiteManifest", "schema_version": "1.0.0-draft.3",
             "project_id": self.project_id, "version": version, "created_at": created_at,
             "produced_by": {"principal": dict(CONTROLLER)}, "suite_id": suite_id, "digest": self.suite_digest(),
             "requirement_versions": [{"id": i, "version": v} for i, v in reqs],
             "tests": [{"handle": h, "criterion": e.record["criterion"], "mode": e.record["mode"],
                        "interface": e.record["interface"], "file_digest": bytes_digest(e.body),
                        "critical_reviewed": e.reviewed_by is not None} for h, e in live.items()]}
        k5().validate("artifacts/protected-suite-manifest.schema.json", m)
        return m
