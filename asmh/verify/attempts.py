"""Verification attempts: one immutable, append-only history entry per execution of the verifier (review CP16-01;
NFR-SE-01, FR-VR-16, FR-EV-17, S1.9.7, S1.15.2).

The task projection's ``verification_job`` is the CURRENT job only; a retry, a repair, a stop, a late-refused result or
a crash replaced it. Every verification execution therefore also gets its own record, written by the verification
controller in the hash-chained event log as ``record:verification_attempt`` (id: a fresh ``art_`` ULID per attempt):

* version 1, STARTED {subject {kind, id}, run_id, candidate, started_at}: committed BEFORE the verifier is called;
* version 2, exactly one terminal state, never changed afterwards (put with expected_version=1):
  - EXECUTED  {executor, environment_digest, isolation, evidence_ids, outcome, finished_at}: the verifier ran and its
    evidence was published;
  - ABORTED   {reason, finished_at, + executor/environment_digest/isolation/evidence_ids when known}: the verifier was
    called (it may have launched sandboxes) but no result was recorded (exception, stop, late refusal), or a STARTED
    attempt was found on controller restart;
  - NOT_EXECUTED {reason, finished_at}: only when the verifier provably was never called (failure between STARTED and
    the call).

Subjects: a task's verification (``task``), a system verification request (``system_request``) and, CR-0030, a merge
request's integration verification of the exact merge tree (``merge_request``, asmh.verify.integration
verify_merge_tree; its candidate is the prospective merge commit). CP33-IR01, whole-product validation:

* ``product_session`` (id: the validated subject, a tree or commit): one product validation session, which builds, installs and
  runs the candidate (asmh.verify.product_validation). Its executor is the product-validation environment identity, isolation
  class included. It signs no evidence itself: EXECUTED names the session it recorded, ``product_session`` {id, evidence_digest,
  verdict}, which a reader checks against the controller's session record;
* ``product_evidence`` (id: the session): the publication of the signed CLI-only criterion records of a PASSed session for one
  candidate, under that session's executor identity (asmh.verify.product_loop).

``attempts_of(engine, project_id)`` reads the EVENT LOG (not projections): every attempt ever started in the project,
each with every version as committed, its actor, and ``problems`` (anything that is not exactly the lifecycle above
written by the controller, an EXECUTED entry whose environment digest is not the digest of its executor identity or
whose isolation is not the identity's, missing evidence). A reader qualifies nothing from an attempt with problems.
``job_attempt_problems`` checks that a task's current verification_job names an attempt of that task, run and candidate.

Evidence bound to its attempt (review CP18-07): the signed evidence an attempt publishes has the id
``evidence_id_for(attempt_id, obligation_id)``: ``evd_`` + a ULID whose time part is the attempt ULID's and whose 80-bit
random part is the first 80 bits of SHA-256(``asmh-verification-evidence/1`` | attempt id | obligation id). The id is in
the signed record (with ``obligation_id``), so evidence of one attempt never verifies as another attempt's even when
candidate, obligation and environment are identical, and an attempt publishes at most one record per obligation (the
evidence store refuses a second record with the same id). ``evidence_attempt_problems(record, attempt)`` is the
reader's check; an EXECUTED attempt whose evidence_ids are not derived this way has problems. An attempt's candidate is
always a full commit SHA (a missing or abbreviated source commit is refused at start and flagged on read).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, ValidationError, new_id, record_digest, thaw

RECORD = "verification_attempt"
ETYPE = f"record:{RECORD}"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
TERMINAL = ("EXECUTED", "ABORTED", "NOT_EXECUTED")
RESTART_REASON = "STARTED attempt found on controller recovery: a launch cannot be ruled out"
COMMIT = re.compile(r"^[0-9a-f]{40}\Z")
_ATTEMPT_ID = re.compile(r"^art_([0-9A-HJKMNP-TV-Z]{26})\Z")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
EVIDENCE_ID_DOMAIN = b"asmh-verification-evidence/1"


SUBJECT_KINDS = ("task", "system_request", "merge_request", "product_session", "product_evidence")


def evidence_id_for(attempt_id: str, obligation_id: str) -> str:
    """The id of the signed evidence record attempt ``attempt_id`` publishes for ``obligation_id`` (CP18-07)."""
    m = _ATTEMPT_ID.match(attempt_id or "")
    if not m or not isinstance(obligation_id, str) or not obligation_id:
        raise ValidationError("evidence ids derive from an art_ attempt id and an obligation id")
    h = hashlib.sha256(EVIDENCE_ID_DOMAIN + b"\0" + attempt_id.encode() + b"\0" + obligation_id.encode()).digest()
    n = int.from_bytes(h[:10], "big")                       # 80 bits -> 16 Crockford characters
    rand = "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(16)))
    return f"evd_{m.group(1)[:10]}{rand}"


def evidence_attempt_problems(record: Mapping[str, Any], attempt: Mapping[str, Any]) -> list[str]:
    """Why the (verified) evidence ``record`` is not evidence of ``attempt`` (an ``attempts_of`` entry): [] = it is.
    The record must carry this attempt's derived id for its obligation, the attempt's candidate as source commit, the
    attempt's environment digest, and be listed by the attempt under that obligation."""
    out = list(attempt.get("problems") or [])
    d = attempt.get("data") or {}
    ob = record.get("obligation_id")
    if not isinstance(ob, str) or not ob:
        return out + ["the evidence names no obligation"]
    # run 32: an obligation's evidence is one record per criterion it covers; the record of the criterion its test is
    # filed under has the obligation's own key, each other criterion's record the key "<obligation>#<criterion>"
    crit = ((record.get("subject") or {}).get("requirement") or {}).get("criterion_id")
    try:
        keys = {k: evidence_id_for(str(attempt.get("id")), k) for k in (ob, *((f"{ob}#{crit}",) if crit else ()))}
    except ValidationError as e:
        return out + [str(e)]
    key = next((k for k, v in keys.items() if v == record.get("id")), ob)
    if record.get("id") != keys[key]:
        out.append(f"evidence {record.get('id')} is not attempt {attempt.get('id')}'s evidence for {ob}")
    src = (record.get("subject") or {}).get("source_commit")
    if not isinstance(src, str) or not COMMIT.match(src) or src != d.get("candidate"):
        out.append(f"evidence source commit {src!r} is not the attempt's candidate {d.get('candidate')!r}")
    if record.get("environment_digest") != d.get("environment_digest"):
        out.append("evidence environment digest is not the attempt's executor identity")
    if (d.get("evidence_ids") or {}).get(key) != record.get("id"):
        out.append(f"attempt {attempt.get('id')} does not list this evidence for {ob}")
    return out


def start_attempt(engine: Any, project_id: str, *, subject: Mapping[str, str], run_id: str | None, candidate: str,
                  clock: Callable[[], str], approved_inputs: str | None = None) -> str:
    # CR-0030: a merge request's integration verification of the exact merge tree is an attempt too (its per-test
    # identities and signed evidence are the verified integration baseline's history, asmh.verify.regression)
    if set(subject) != {"kind", "id"} or subject["kind"] not in SUBJECT_KINDS:
        raise ValidationError(f"attempt subject is {{kind: {'|'.join(SUBJECT_KINDS)}, id}}")
    if not isinstance(candidate, str) or not COMMIT.match(candidate):
        raise ValidationError(f"a verification attempt needs the candidate's full source commit, not {candidate!r}")
    aid = new_id("art")
    engine.put_record(RECORD, aid, {"status": "STARTED", "subject": dict(subject), "run_id": run_id,
                                    "candidate": candidate, "started_at": clock(),
                                    **({} if approved_inputs is None else {"approved_inputs": approved_inputs})},
                      project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"attempt:{aid}:started")
    return aid


def finish_attempt(engine: Any, project_id: str, attempt_id: str, status: str, *, clock: Callable[[], str],
                   reason: str | None = None, executor: Mapping | None = None, evidence_ids: Any = None,
                   outcome: str | None = None, tests: Mapping[str, Any] | None = None,
                   regression: Mapping[str, Any] | None = None, mutation: Mapping[str, Any] | None = None,
                   coverage: Mapping[str, Any] | None = None, product_session: Mapping[str, str] | None = None,
                   levels: Mapping[str, Any] | None = None) -> dict:
    """The one terminal version of a STARTED attempt (Conflict if it already has one). ``tests`` (CP20-04,
    :func:`attempt_tests`): per obligation, the protected tests the run executed for it (handle, body digest, outcome).
    ``regression`` (checkpoint 24, FR-VR-07, :func:`attempt_regression`): the run's regression selection and the level 1
    outcome of every selected candidate test. ``coverage`` (S2.5.1, asmh.verify.own_coverage): which functions each of
    the candidate's own tests executed, a structural fact the candidate's process reported. ``levels`` (VER-06,
    :func:`level_selection`). ``product_session``: the session a ``product_session`` attempt recorded."""
    if status not in TERMINAL:
        raise ValidationError(f"terminal attempt status is one of {TERMINAL}")
    if status == "EXECUTED" and (executor is None or outcome is None or evidence_ids is None):
        raise ValidationError("an EXECUTED attempt names its executor identity, evidence and outcome")
    if status != "EXECUTED" and not reason:
        raise ValidationError(f"a {status} attempt names its reason")
    with engine.store.read() as u:
        p = u.projections.get(ETYPE, attempt_id)
    if p is None or p.data.get("project_id") != project_id:
        raise ValidationError(f"no verification attempt {attempt_id} in project {project_id}")
    if p.version != 1 or p.data.get("status") != "STARTED":
        raise Conflict(f"verification attempt {attempt_id} is already {p.data.get('status')}: attempts are immutable")
    data = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
    data.update(status=status, finished_at=clock())
    if reason:
        data["reason"] = str(reason)[:500]
    if executor is not None:
        ident = thaw(dict(executor))
        data.update(executor=ident, environment_digest=record_digest(ident),
                    isolation=str(ident.get("isolation") or "UNDECLARED"))
    if evidence_ids is not None:
        data["evidence_ids"] = {str(k): str(v) for k, v in dict(evidence_ids).items()}
    if outcome is not None:
        data["outcome"] = outcome
    if tests is not None:
        data["tests"] = {str(k): [dict(t) for t in v] for k, v in sorted(dict(tests).items())}
    if regression is not None:
        data["regression"] = thaw(dict(regression))
    if mutation is not None:
        data["mutation"] = thaw(dict(mutation))
    if coverage is not None:
        data["coverage"] = {str(k): [str(x) for x in v] for k, v in sorted(dict(coverage).items())}
    if levels is not None:
        data["level_selection"] = thaw(dict(levels))
    if product_session is not None:
        data["product_session"] = {k: str(product_session[k]) for k in ("id", "evidence_digest", "verdict")}
    engine.put_record(RECORD, attempt_id, data, project_id=project_id, actor=dict(CONTROLLER),
                      idempotency_key=f"attempt:{attempt_id}:{status}", expected_version=1)
    return data


def attempt_mutation(run: Any) -> dict[str, Any] | None:
    """Owner decision 8 of 2026-12-24: the scope and counts of the run's level 3 on an existing repository; None when the run
    records none (no level 3 result, or a repository ASMH created)."""
    return next((thaw(dict(m)) for r in getattr(run, "results", None) or () if r.level == 3
                 and (m := (getattr(r, "facts", None) or {}).get("mutation"))), None)


def level_selection(run: Any) -> dict[str, Any]:
    """VER-06: the levels the run selected and whether the security trigger asked for level 3, with the reason either way; and the
    counts of its level 3, from which SEC-2 of a release computes the score again (CR-0132)."""
    from asmh.verify.mutation import level3_shown
    levels = sorted(int(x) for x in getattr(run, "levels", ()) or ())
    return {"levels": levels, "security_relevant": getattr(run, "security_relevant", None), "reason": getattr(run, "security_reason", None),
            **({"level3": level3_shown(getattr(run, "results", None) or ())} if 3 in levels else {})}


def attempt_regression(run: Any) -> dict[str, Any] | None:
    """Checkpoint 24 (FR-VR-07): what the attempt's regression run was: {scope (SELECTED | EXPANDED | FULL_SUITE), reason,
    release (a release-scope run), suite (every candidate test file it selected from), tests (the selected ones), build
    (the clean rebuild's outcome), outcomes {selected test: level 1 outcome, NOT_RUN when the build failed}}. None: the
    run carries no selection (it is never inferred)."""
    reg = getattr(run, "regression", None)
    if reg is None:
        return None
    results = tuple(getattr(run, "results", None) or ())
    l1 = {r.check: r.outcome for r in results if r.level == 1 and r.check != "build"}
    build = next((r.outcome for r in results if r.level == 1 and r.check == "build"), "NOT_RUN")
    return {"scope": reg.scope, "reason": reg.reason, "release": bool(getattr(reg, "release", False)),
            "suite": sorted(getattr(reg, "suite", ()) or ()), "tests": sorted(reg.tests), "build": build,
            "outcomes": {t: l1.get(t, "NOT_RUN") for t in sorted(reg.tests)}}


def regression_problems(attempt: Mapping[str, Any], *, release: bool | None = None) -> list[str]:
    """Checkpoint 24 (FR-VR-07): why an ``attempts_of`` entry does not show its affected-set (or full-suite) run: []
    = it does. Trusts only the controller-written, hash-chained attempt (``attempts_of`` problems count); the selection
    must be recorded (ABSENT), be one of the three scopes, select within the candidate's own test files, run FULL_SUITE
    when no impact analysis narrowed it and always in a release-scope run (``release`` True requires a release-scope
    run, False a task-scope one), and carry an executed level 1 outcome for every selected test unless the clean
    rebuild failed (a selection that ran nothing is not a run)."""
    out = list(attempt.get("problems") or [])
    d = attempt.get("data") or {}
    if d.get("status") != "EXECUTED":
        return out + [f"attempt {attempt.get('id')} is {d.get('status')}, not EXECUTED"]
    reg = d.get("regression")
    if not isinstance(reg, Mapping):
        return out + [f"attempt {attempt.get('id')} records no regression selection"]
    scope, suite, tests = reg.get("scope"), list(reg.get("suite") or ()), list(reg.get("tests") or ())
    if scope not in ("SELECTED", "EXPANDED", "FULL_SUITE"):
        out.append(f"unknown regression scope {scope!r}")
    if not set(tests) <= set(suite):
        out.append(f"selected tests outside the candidate's suite: {sorted(set(tests) - set(suite))[:5]}")
    if scope == "FULL_SUITE" and sorted(tests) != sorted(suite):
        out.append("a FULL_SUITE selection that is not the candidate's whole suite")
    if release is not None and bool(reg.get("release")) != release:
        out.append(f"the run is {'not ' if release else ''}a release-scope run")
    if reg.get("release") and scope != "FULL_SUITE":
        out.append(f"a release-scope run selected {scope}, not the full suite")
    outs = dict(reg.get("outcomes") or {})
    if sorted(outs) != sorted(tests):
        out.append("the recorded outcomes are not exactly the selected tests")
    if reg.get("build") == "PASS":
        not_run = sorted(t for t in tests if outs.get(t) not in ("PASS", "FAIL", "ERROR", "UNVERIFIABLE"))
        if not_run:
            out.append(f"selected tests without a level 1 run: {not_run[:5]}")
    return out


def attempt_tests(run: Any) -> dict[str, list[dict]]:
    """CP20-04: {obligation id: [{handle, test_digest, outcome}]} of the level 2 protected-test results of ``run`` (the
    exact test bodies the verifier executed for each obligation; a result without a body digest is not listed). From
    phase 2 a row also holds what the controller observed of the obligation's stated behaviour (S2.7.5, ``behaviour``)."""
    out: dict[str, list[dict]] = {}
    for r in getattr(run, "results", None) or ():
        if r.level == 2 and r.obligation_id and getattr(r, "test_digest", None):
            out.setdefault(r.obligation_id, []).append({"handle": r.check, "test_digest": r.test_digest,
                                                        "outcome": r.outcome,
                                                        **({"behaviour": thaw(dict(b))} if (b := getattr(
                                                            r, "behaviour", None)) else {})})
    return {k: sorted(v, key=lambda t: (t["handle"], t["test_digest"])) for k, v in sorted(out.items())}


def evidence_tests(engine: Any, project_id: str, record: Mapping[str, Any]) -> dict:
    """CP20-04 (EXIT's replay authority): the exact protected tests behind one (verified) signed evidence record.

    The chain: signed evidence id = evidence_id_for(attempt, obligation) and its source commit, environment and
    obligation match the attempt (``evidence_attempt_problems``); the attempt (controller-written, hash-chained event
    log) lists under ``tests`` the handle and body digest of every protected test that ran for that obligation. Returns
    {attempt_id, obligation_id, tests [{handle, test_digest, outcome}], suite {suite_id, digest} (the signed record's),
    problems}. Any problem (no attempt lists the evidence, a broken chain, an attempt recorded before CP20-04 without
    ``tests``, no test for the obligation) means the binding is UNCONFIRMED; it is never inferred from the obligation."""
    eid, ob = record.get("id"), record.get("obligation_id")
    out = {"attempt_id": None, "obligation_id": ob, "tests": [], "suite": dict(record.get("test_suite") or {}),
           "problems": []}
    mine = [a for a in attempts_of(engine, project_id)
            if eid in ((a.get("data") or {}).get("evidence_ids") or {}).values()]
    if len(mine) != 1:
        out["problems"].append(f"evidence {eid} is listed by {len(mine)} verification attempts (exactly one needed)")
        return out
    a = mine[0]
    out["attempt_id"] = a["id"]
    out["problems"] += evidence_attempt_problems(record, a)
    tests = (a.get("data") or {}).get("tests")
    if not isinstance(tests, Mapping):
        out["problems"].append(f"attempt {a['id']} records no executed tests (recorded before CP20-04): unconfirmed")
        return out
    out["tests"] = [dict(t) for t in tests.get(ob) or ()]
    if not out["tests"]:
        out["problems"].append(f"attempt {a['id']} ran no protected test for obligation {ob}")
    return out


def executor_of(run: Any) -> dict | None:
    """The executor identity a (possibly partial) verification run names, if any."""
    ex = getattr(run, "executor", None)
    return dict(ex) if isinstance(ex, Mapping) else None


def _problems(versions: list[dict], attempt_id: str = "") -> list[str]:
    out = []
    cand = versions[0]["data"].get("candidate")
    if not isinstance(cand, str) or not COMMIT.match(cand):
        out.append(f"candidate {cand!r} is not a full source commit")
    if [v["version"] for v in versions] not in ([1], [1, 2]):
        out.append(f"versions {[v['version'] for v in versions]}: an attempt is STARTED then exactly one terminal state")
    for v in versions:
        if v["actor"] != CONTROLLER:
            out.append(f"version {v['version']} written by {v['actor']}, not the verification controller")
    first = versions[0]["data"]
    if first.get("status") != "STARTED":
        out.append(f"first version is {first.get('status')}, not STARTED")
    if len(versions) >= 2:
        last = versions[-1]["data"]
        st = last.get("status")
        if st not in TERMINAL:
            out.append(f"terminal version is {st}")
        for k in ("subject", "run_id", "candidate", "started_at"):
            if last.get(k) != first.get(k):
                out.append(f"terminal version changed {k}")
        ex = last.get("executor")
        if st == "EXECUTED":
            if not isinstance(ex, dict) or not isinstance(last.get("evidence_ids"), dict) or not last.get("outcome"):
                out.append("EXECUTED without executor identity, evidence or outcome")
            else:
                for ob, evd in sorted(last["evidence_ids"].items()):
                    try:
                        ok = evd == evidence_id_for(attempt_id, ob)
                    except ValidationError:
                        ok = False
                    if not ok:
                        out.append(f"evidence {evd} for {ob} is not bound to this attempt (CP18-07)")
            if (first.get("subject") or {}).get("kind") == "product_session" and \
                    set(last.get("product_session") or ()) != {"id", "evidence_digest", "verdict"}:
                out.append("EXECUTED product session attempt that names no recorded session")
        if ex is not None:
            if not isinstance(ex, dict) or last.get("environment_digest") != record_digest(ex):
                out.append("environment_digest is not the digest of the recorded executor identity")
            elif last.get("isolation") != str(ex.get("isolation") or "UNDECLARED"):
                out.append("isolation differs from the recorded executor identity")
    return out


def attempts_of(engine: Any, project_id: str) -> list[dict]:
    """Every verification attempt of the project from the event log: [{id, status, data (latest), versions [{version,
    actor, data, event_id}], problems}], in order of the first event."""
    seen: dict[str, list[dict]] = {}
    for ev in engine.store.iter_events():
        env = ev.envelope
        if env["subject"]["type"] != ETYPE or env["project_id"] != project_id:
            continue
        proj = (ev.payload or {}).get("projection") or {}          # cp23 B1: the opened payload
        data = {k: v for k, v in thaw(proj.get("data") or {}).items() if k != "project_id"}
        seen.setdefault(env["subject"]["id"], []).append({"version": env["subject"]["version"],
                                                          "actor": thaw(env.get("actor")), "data": data,
                                                          "event_id": env["id"]})
    out = []
    for aid, versions in seen.items():
        last = versions[-1]["data"]
        out.append({"id": aid, "status": last.get("status"), "data": last, "versions": versions,
                    "problems": _problems(versions, aid)})
    return out


def job_attempt_problems(engine: Any, project_id: str, task_id: str) -> list[str]:
    """The task's current verification_job names an attempt of THIS task, run and candidate."""
    with engine.store.read() as u:
        t = u.projections.get("task", task_id)
    if t is None:
        return [f"no task {task_id}"]
    job = thaw(t.data.get("verification_job")) or {}
    aid = job.get("attempt_id")
    if not aid:
        return ["the verification job names no attempt"]
    hit = [a for a in attempts_of(engine, project_id) if a["id"] == aid]
    if not hit:
        return [f"attempt {aid} does not exist in project {project_id}"]
    a = hit[0]
    out = list(a["problems"])
    d = a["data"]
    if d.get("subject") != {"kind": "task", "id": task_id}:
        out.append(f"attempt {aid} belongs to {d.get('subject')}, not task {task_id}")
    if d.get("run_id") != job.get("run_id") or d.get("candidate") != job.get("candidate"):
        out.append(f"attempt {aid} is for run {d.get('run_id')} / {d.get('candidate')}, not the job's")
    return out


def recover_attempts(engine: Any, project_id: str, *, kind: str, live: set[str] = frozenset(),
                     clock: Callable[[], str]) -> list[str]:
    """ABORT every STARTED attempt of the project that is not running in this controller (``live``): after a crash
    the launch cannot be ruled out, so it is never NOT_EXECUTED. Only attempts of subject ``kind`` (task |
    system_request: each controller recovers its own). Returns the attempt ids aborted."""
    done = []
    for a in attempts_of(engine, project_id):
        if a["status"] == "STARTED" and a["id"] not in live and len(a["versions"]) == 1 \
                and (a["data"].get("subject") or {}).get("kind") == kind:
            try:
                finish_attempt(engine, project_id, a["id"], "ABORTED", clock=clock, reason=RESTART_REASON)
                done.append(a["id"])
            except Conflict:
                pass                    # finished concurrently
    return done


__all__ = ["RECORD", "RESTART_REASON", "TERMINAL", "attempt_mutation", "attempt_regression", "level_selection", "attempt_tests", "attempts_of",
           "regression_problems", "evidence_tests", "finish_attempt",
           "job_attempt_problems", "recover_attempts", "start_attempt"]
