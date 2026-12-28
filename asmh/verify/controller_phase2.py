"""What phase 2 adds to the verification controller's service (asmh/verify/controller_service.py): everything that runs a candidate or a
repository's own command there, and nothing of it in the control plane's account.

* :func:`verifier`: the parts of a phase 2 verification: the C++ toolchain, the signed time calibrations, the observers, the installer;
* :func:`profile_checks` (job): the mandatory checks of the C++ profile on a release candidate;
* :func:`repository_commands` (job) and :func:`repository_toolchain`: the commands an indexed repository declares, and what would run them;
* :func:`library_change`, :func:`abi_qualification` (jobs) and :func:`abi_identity`: the ABI analyzer on two revisions of a library.

A product session's own part of phase 2 is in asmh/verify/controller_product.py.

What the control plane says and the service cannot check: the deployed phase, that a package or a source archive is admitted, and that it handed
over every calibration it holds. A package's wheels are the ones the candidate's commit lists by sha256; a source archive's git tree is in the
result (asmh.verify.native_verify), so a reader can hold it against the admission. The files' digest and the calibration are in the ledger; the
phase shows in the environment that the evidence names. A calibration counts only with a QA person's signature under this service's own register, on
this machine and with the harness in force; the first one a candidate is measured under stays its only one. An allowance to leave a test of the
library's own suite out counts only with the signature of somebody in this service's own reviewer register (:func:`signers`), and so does a
decision that a finding of the exploration is no defect (:func:`decisions`)."""
from __future__ import annotations

import io
import shutil
import tarfile
import threading
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, bytes_digest, workdirs
from asmh.security import api as S
from asmh.verify.abi_analyzer import AbiAnalyzer, analyze_library_change
from asmh.verify.abi_qualification import run_qualification as run_abi_qualification, tool_identity
from asmh.verify.behaviour import OBSERVER_DIGEST
from asmh.verify.controller_reviews import trust as reviewer_trust
from asmh.verify.cxx_profile import profile_checks as run_profile_checks
from asmh.verify.discovery_toolchains import discovery_toolchains
from asmh.verify.http_timing import HttpTimingCalibrations, executor_digest
from asmh.verify.native_coverage import SCRIPT_DIGEST as NATIVE_COLLECTOR_DIGEST
from asmh.verify.native_verify import NATIVE_PHASE, NativeToolchain, VerifierEnvironment
from asmh.verify.own_coverage import COLLECTOR_DIGEST
from asmh.verify.performance_calibration import PerformanceCalibrations
from asmh.verify.qa_signers import QaSignerRegister
from asmh.verify import product_timing as PT
from asmh.verify.phase2_product import deciders
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.regression_scenarios import DECIDABLE_FINDINGS, OWNERS_FINDINGS, seen
from asmh.verify.repository_commands import ExecutorCommandRunner
from asmh.verify.service import ExecutorUnavailable, freeze

_MEASURED = threading.Lock()


def recorders(phase: int) -> dict[str, str]:
    """What the verification configuration of ``phase`` holds beside that of phase 1 (S2.7.5, S2.5.1): evidence binds it."""
    return {} if phase < NATIVE_PHASE else {"driver_observer": OBSERVER_DIGEST, "execution_recorder": COLLECTOR_DIGEST,
                                            "native_execution_recorder": NATIVE_COLLECTOR_DIGEST}


# ------------------------------------------------------------------------------------------------------ files from the control plane
def handed(job: Any, kind: str) -> Callable[..., None]:
    """``install`` or ``source_archive`` as the verifier calls it: ``(admission_id, target, subject=, ...)``. The control plane's controller
    re-establishes the admission and answers with the files, which are written here. For ``install`` these are wheels: only those the candidate's
    commit lists by sha256 are unpacked (V-XDD-02: before, whatever tree the trial handed over was imported beside the product)."""
    def place(admission_id: str, target: Path, *, declared: Sequence[tuple[str, str, str]] | None = None, **about: Any) -> None:
        if kind == "install":
            if declared is None:
                raise ValidationError("an install names what the candidate's commit lists")
            about = {**about, "declared": [list(e) for e in declared]}
        got = job.ask(kind, admission_id=admission_id, **about)
        if not isinstance(got, Mapping) or not isinstance(got.get("files"), bytes):
            if isinstance(got, Mapping) and got.get("error") == "ExecutorUnavailable":
                raise ExecutorUnavailable(str(got.get("detail"))[:600])      # its source or its machine failed: waited out, no result
            raise S.call_raised(got) if isinstance(got, Mapping) else ValidationError(f"the control plane has no {kind} for this verification")
        if kind == "install":
            with workdirs.held("wheels") as d:
                _unpacked(got["files"], Path(d), admission_id)
                try:
                    S.place_wheels(Path(d), declared, Path(target))
                except S.InstallRefused:
                    shutil.rmtree(target, ignore_errors=True)
                    raise
                except ValidationError as e:   # the plane found the entries admitted, so other files are its fault and say nothing of the product
                    shutil.rmtree(target, ignore_errors=True)
                    raise ExecutorUnavailable(f"the control plane handed over other files than the candidate lists for {admission_id}: "
                                              f"{e.detail}"[:600]) from None
        else:
            _unpacked(got["files"], Path(target), admission_id)
        job.took.append({"kind": kind, "admission": admission_id, "files": bytes_digest(got["files"])})
    return place


def _unpacked(files: bytes, target: Path, admission_id: str) -> None:
    target.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(fileobj=io.BytesIO(files), mode="r:") as t:
            t.extractall(target, filter="data")
    except (tarfile.TarError, EOFError, ValueError) as e:
        raise ValidationError(f"the files of {admission_id} are refused: {type(e).__name__}: {e}"[:400]) from None


# ------------------------------------------------------------------------------------------------------ calibrations
class _Handed:
    """Calibrations whose signed records came with the job. ``engine``: those records. The use a signer needs is the project's, as it says."""
    session: Any = None
    use: str | None = None

    def _use(self) -> str | None:
        return self.use

    def _rows(self) -> list[dict]:
        return sorted(({"envelope": e} for e in self.engine), key=lambda r: r["envelope"]["body"]["calibrated_at"])

    def _bind(self, candidate: str, workload: str, digest: str) -> bool:
        service, project = self.session.service, self.session.project
        with _MEASURED:
            for e in service.entries(project):
                if e["kind"] == "MEASURED" and (e["candidate"], e["workload"]) == (candidate, workload):
                    return e["calibration"] == digest
            service.ledger(project, {"kind": "MEASURED", "session": self.session.id, "candidate": candidate, "workload": workload, "calibration": digest,
                                     "use": next((e["body"]["use"] for e in self.engine if e.get("body_digest") == digest), None)})
        return True


class _HandedPerformance(_Handed, PerformanceCalibrations):
    pass


class _HandedHttp(_Handed, HttpTimingCalibrations):
    pass


class _HandedProductCalls(_Handed, PT.ProductCalls):
    pass


class _HandedProductAnswers(_Handed, PT.ProductAnswers):
    pass


def _envelopes(rows: Any) -> list[Mapping]:
    ok = isinstance(rows, (list, tuple)) and all(
        isinstance(e, Mapping) and isinstance(b := e.get("body"), Mapping) and all(isinstance(b.get(k), str) for k in ("calibrated_at", "workload"))
        for e in rows)
    if not ok:
        raise ValidationError("a time calibration is handed over as its signed record")
    return list(rows)


def _calibrations(session: Any, of: type, rows: Any, use: str | None, image_of: Callable[[], str]) -> Any:
    def register() -> QaSignerRegister | None:
        path = session.service.qa_signers
        try:
            return None if path is None else QaSignerRegister.load(path)
        except (OSError, ValueError, AsmhError) as e:
            raise Unavailable(f"the QA signer register of the verification service cannot be read ({type(e).__name__})") from None
    made = of(_envelopes(rows), session.project, register, image_of)
    made.session, made.use = session, use
    return made


# ------------------------------------------------------------------------------------------------------ the verifier's parts
def native_identity(session: Any) -> dict[str, Any]:
    try:
        return NativeToolchain(runs_on=session.service.product_engine).identity()
    except (ExecutorUnavailable, OSError) as e:
        raise Unavailable(f"the C++ toolchain of the verification service: {e}"[:600]) from None


def environment(session: Any, phase: int, native: Any) -> Any:
    """What verifies: the executor, with the C++ toolchain when the plan has a ``native`` build, as the control plane composes it."""
    tool = NativeToolchain(runs_on=session.service.product_engine) if phase >= NATIVE_PHASE else None
    return VerifierEnvironment(session.service.executor, tool, session.project,
                               lambda _project: {"native": native})


def phase_of(deployed: Mapping) -> int:
    phase = deployed.get("phase")
    if not isinstance(phase, int) or isinstance(phase, bool) or phase < 1:
        raise ValidationError("a verification names the phase that is deployed")
    return phase


def timed(session: Any, handed_over: Mapping) -> tuple[Any, Any]:
    """(calls of a library, answers of a web service): the calibrations of asmh.verify.performance_calibration.PerformanceCalibrations.handed,
    None where none are composed."""
    use, own, http = handed_over.get("use"), handed_over.get("calibrations"), handed_over.get("http_calibrations")
    answers = None if http is None else _calibrations(session, _HandedHttp, http, use, lambda: executor_digest(session.service.executor))
    calls = None if own is None else _calibrations(session, _HandedPerformance, own, use, lambda: NativeToolchain().identity()["native_image_id"])
    if calls is not None:
        calls.http = answers
    return calls, answers


def session_digests(session: Any) -> dict[str, str]:
    """asmh.verify.product_timing.session_digests of this service."""
    return PT.session_digests(session.service.product_engine)


def product_timings(session: Any, plan: Mapping) -> PT.ProductTimings | None:
    """The time calibrations of a product session (CR-0105): the signed records that came with its plan, by this service's own register, machine and
    sandbox; None where none came."""
    rows = plan.get("timing")
    if rows is None:
        return None
    of = lambda cls, key, kind: _calibrations(session, cls, rows.get(key) or [], rows.get("use"),  # noqa: E731
                                              lambda: session_digests(session)[kind])
    return PT.ProductTimings(of(_HandedProductCalls, "calibrations", "calls"), of(_HandedProductAnswers, "http_calibrations", "answers"))


def signers(session: Any) -> Any:
    """Whose signature on an allowance to leave a test out (CR-0080) or on a decision that a finding is no defect (CR-0077) counts: this service's own
    copy of the reviewer register, from root's deployment file (asmh.verify.controller_reviews); None where it names nobody."""
    return reviewer_trust(session.service) if session.service.reviewers else None


def decisions(session: Any, plan: Mapping, requirements_digest: str | None) -> Mapping:
    """``plan`` with the decisions that a finding is no defect which count here (CR-0077): signed by somebody in this service's own register, in the role
    the finding asks for, for the observations that were signed and for the requirements of ``requirements_digest``: those the QA person signed the
    manifest of this session for (asmh.verify.controller_product.signed_use), and for the design of :func:`approved_design`, by its digest. The others
    are named and count for nothing."""
    claimed, trust = dict(plan.get("no_defects") or {}), signers(session)
    design, no_design = approved_design(session, plan, trust)
    plan = {**{k: v for k, v in plan.items() if k != "design_review"}, **({"approved_design": design} if design else {})}
    if not claimed:
        return plan
    from asmh.evals.api import OWNER_APPROVER, no_defect_decision
    shown, refused = {}, {}
    for sid in deciders(claimed):
        try:
            if trust is None:
                raise PolicyDenied("this service has no reviewer register")
            said, role = no_defect_decision((plan.get("decisions") or {}).get(sid), trust, project_id=session.project, scenario=sid)
            for o in said["covers"]:
                if o["class"] not in DECIDABLE_FINDINGS or o["class"] in OWNERS_FINDINGS and role != OWNER_APPROVER:
                    raise PolicyDenied(f"a {role} key does not decide on {o['class']}")
            if not requirements_digest or said["for_versions"].get("requirements_digest") != requirements_digest:
                raise PolicyDenied("it was decided for other requirements than the manifest of this session is signed for")
            if design is None:
                raise PolicyDenied(f"the design in force cannot be verified: {no_design}")
            if said["for_versions"].get("design_digest") != design["digest"]:
                raise PolicyDenied("it was decided for another design than the one that a person approved last")
            for o in said["covers"]:
                shown.setdefault(seen(o["class"], o["where"], o["steps"]), []).append(sid)
        except (AsmhError, KeyError, TypeError, ValueError, AttributeError) as e:
            if isinstance(e, Unavailable):
                raise
            refused[sid] = f"{type(e).__name__}: {e}"[:300]
    counts = {o: [sid for sid in sids if sid in shown.get(o, ())] for o, sids in claimed.items()}
    return {**plan, "no_defects": {o: sids for o, sids in counts.items() if sids}, **({"not_counted": refused} if refused else {})}


def approved_design(session: Any, plan: Mapping, trust: Any) -> tuple[dict | None, str]:
    """({id, digest, reviewed_at, obligations}, "") of the design in force, or (None, why): the one in the approval that a person signed, under this
    service's own register, its digest computed from the design they were shown. Every session that was given one is in this service's ledger, so a
    design whose approval is older than that of another one it was ever shown is not in force, whatever the control plane says (CR-0077)."""
    from asmh.evals.api import design_decision
    if trust is None:
        return None, "this service has no reviewer register"
    try:
        got = design_decision(plan.get("design_review"), trust, project_id=session.project)
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError) as e:
        if isinstance(e, Unavailable):
            raise
        return None, f"{type(e).__name__}: {e}"[:300]
    newer = next((d for e in session.service.entries(session.project) if e["kind"] == "PRODUCT" and (d := e.get("design"))
                  and d["digest"] != got["digest"] and d["reviewed_at"] >= got["reviewed_at"]), None)
    return (None, f"a person approved design {newer['digest']} later than the one that was handed over") if newer else (got, "")


def signed_mandatory(session: Any) -> dict[str, dict]:
    """The approved mandatory requirements in force, from the signed reviews this service has checked itself; what the plan of a job says of them
    counts for nothing (CR-0080 clause 2). It refuses while no signed review is registered."""
    from asmh.verify.allowed_skips import said
    from asmh.verify.controller_approved import approved
    got = approved(session)
    return {r: said(got.requirements[r]) for r in sorted(got.mandatory)}


def toolchain(session: Any, job: Any, deployed: Mapping) -> NativeToolchain | None:
    """The C++ toolchain sandbox with the calibrations of one job; None before the phase that has it."""
    if phase_of(deployed) < NATIVE_PHASE:
        return None
    return NativeToolchain(place_archive=handed(job, "source_archive"), runs_on=session.service.product_engine, calibrations=timed(session, deployed)[0],
                           skip_trust=lambda: signers(session), mandatory=lambda _planned: signed_mandatory(session),
                           protected_tests=lambda: session.store.inventory(CONTROLLER, purpose="the tests a signed skip is bound to (CR-0080)"))


def verifier(session: Any, job: Any, deployed: Mapping) -> dict[str, Any]:
    """The keywords of asmh.verify.service.VerifierService that the deployed phase and the project's controllers decide."""
    return {"phase": phase_of(deployed), "native": toolchain(session, job, deployed), "http_timing": timed(session, deployed)[1],
            "dependencies": handed(job, "install") if deployed.get("installs") is True else None}


# ------------------------------------------------------------------------------------------------------ jobs
class _Verifier:
    """What asmh.verify.cxx_profile.profile_checks reads of a verifier."""

    def __init__(self, native: Any, store: Any, workdir: Path):
        self.native, self.store, self.workdir = native, store, workdir


def _done(session: Any, job: Any, kind: str, **facts: Any) -> None:
    session.service.ledger(session.project, {"kind": kind, "session": session.id, **facts, **({"took": job.took} if job.took else {})})


def profile_checks(session: Any, job: Any, *, repository: str, commit: str, plan: Any, accepted: str | None, deployed: Mapping) -> dict[str, dict]:
    if plan.project_id not in (None, session.project):
        raise PolicyDenied("the plan is of another project than this session")
    plan = session.with_every_criterion(plan)
    with workdirs.held("profile", session._sub("verify")) as d:
        native = toolchain(session, job, deployed)
        out = run_profile_checks(_Verifier(None if native is None else native.stoppable(job.stop.is_set), session.store, d),
                                 session.repository(repository), commit, plan, accepted)
    _done(session, job, "PROFILE", candidate=commit, accepted=accepted, outcomes={c: r["outcome"] for c, r in out.items()})
    return out


def _runner(session: Any) -> ExecutorCommandRunner:
    """One for the session: it reads the images' content ids once and uses them to its end."""
    with session.lock:
        if session.commands is None:
            session.commands = ExecutorCommandRunner(session.service.executor, discovery_toolchains(session.service.executor, session._sub("repository")))
        return session.commands


def repository_toolchain(session: Any, *, kind: str) -> dict[str, Any]:
    """{toolchain, content_id} of commands of one ``kind`` (asmh.verify.repository_commands.toolchain_of)."""
    runner = _runner(session)
    return {"toolchain": runner.toolchain_named(kind), "content_id": runner.content_id(kind)}


def repository_commands(session: Any, job: Any, *, repository: str, commit: str, argvs: Sequence[Sequence[str]], timeout_s: int) -> list:
    """The outcomes of a repository's own commands, run on the files of ``commit`` in one sandbox."""
    with workdirs.held("commands", session._sub("repository")) as d:
        tree = freeze(session.repository(repository), commit, d / "tree")
        out = _runner(session).run_all(argvs, cwd=str(tree.root), commit=commit, timeout_s=timeout_s)
    _done(session, job, "COMMANDS", candidate=commit, exits=[r.exit_code for r in out])
    return out


def abi_identity(session: Any) -> str:
    try:
        return tool_identity(AbiAnalyzer(engine=session.service.product_engine))
    except (ExecutorUnavailable, OSError) as e:
        raise Unavailable(f"the ABI analyzer of the verification service: {e}"[:600]) from None


def abi_qualification(session: Any, job: Any, *, at: str) -> dict[str, Any]:
    return run_abi_qualification(AbiAnalyzer(engine=session.service.product_engine), at)


def library_change(session: Any, job: Any, *, repository: str, old: str, new: str, old_manifest: Mapping, new_manifest: Mapping, interface_id: str,
                   at: str) -> dict[str, Any]:
    """The analyzer's record of the change from commit ``old`` to commit ``new``."""
    repo = session.repository(repository)
    with workdirs.held("compat", session._sub("product")) as d:
        out = analyze_library_change(freeze(repo, old, d / "old"), freeze(repo, new, d / "new"), old_manifest, new_manifest, interface_id=interface_id,
                                     old_digest="", new_digest="", at=at, analyzer=AbiAnalyzer(engine=session.service.product_engine))
    _done(session, job, "LIBRARY_CHANGE", old=old, new=new, verdict=out["verdict"])
    return out


CALLS: dict[str, Callable[..., Any]] = {"native_identity": native_identity, "repository_toolchain": repository_toolchain, "abi_identity": abi_identity,
                                          "session_digests": session_digests}
JOBS: dict[str, Callable[..., Any]] = {"profile_checks": profile_checks, "repository_commands": repository_commands, "library_change": library_change,
                                       "abi_qualification": abi_qualification}
__all__ = ["CALLS", "JOBS", "handed", "native_identity", "phase_of", "product_timings", "recorders", "session_digests", "toolchain", "verifier"]
