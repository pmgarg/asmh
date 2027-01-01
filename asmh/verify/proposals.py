"""Owner committers for agent proposals that land in D's stores (LLD C02.9 pipeline, composed by A's ProposalPipeline).

A's pipeline has already checked the K5 envelope and body, the run, lease and fencing token, the proposal kind for the
role/task kind/assurance type, and K6 ``proposal.commit``. Each committer here is ``callable(ctx) -> {"entity", "id",
"version"}``, where ctx carries ``.proposal``, ``.run`` (C's RunView), ``.task`` (proposing task data + "id", "state"),
``.body`` and ``.idempotency_key``. Any AsmhError raised becomes the REJECTED acknowledgement.

* ``protected_test.submit`` (SR-15, Z3 staging): the test goes into the project's ProtectedTestStore through the
  controller's ``admit`` (SR-15 against the obligation of the CURRENT design compilation and the approved criteria; the
  body bytes are fetched by their content digest from the run's output and must match). A test of a critical
  requirement stays PROPOSED and a TEST_REVIEW approval is requested (reference kernel commit_protected_test_submit).
  The proposing task must be a VERIFICATION_JOB of assurance type TEST_AUTHORING and must not be the builder.
* ``merge.request``: a merge-request record AWAITING_VERIFICATION through the project's IntegrationController, the
  requester being the proposing agent role (never a controller).
* ``rubric_score.submit``: the score of a judge session is recomputed by the project's RubricScorer against the job
  the proposing VERIFICATION_JOB belongs to (only when the composition supplies ``scorer_of`` and ``judge_job_of``).

Every port fails closed: a missing store, obligation, body or job rejects the proposal.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, Unavailable, ValidationError, bytes_digest, thaw
from asmh.verify.capabilities import NATIVE_PHASE, route_problem_for_test
from asmh.verify.testhost_tests import is_testhost, parse as parse_testhost
from asmh.verify.jobs import TEST_AUTHOR_FORBIDDEN, profile_for
from asmh.verify.protected_store import CONTROLLER as STORE_CONTROLLER

TEST_AUTHORING = "TEST_AUTHORING"


def _task(ctx) -> dict:
    t = thaw(getattr(ctx, "task", None)) or {}
    if not isinstance(t, dict) or not t.get("id") or not t.get("project_id"):
        raise ValidationError("proposal without its proposing task")
    return t


def _body(ctx) -> dict:
    b = thaw(getattr(ctx, "body", None))
    if not isinstance(b, dict):
        raise ValidationError("proposal body missing")
    return b


BLACKBOX_TARGET_VARS = ("ASMH_TARGET", "ASMH_TARGET_HOST", "ASMH_TARGET_PORT")


def blackbox_target_problem(body: bytes) -> str | None:
    """Run 25: a BLACK_BOX test runs in the controller's driver sandbox, never next to the product; the product is
    reachable only at the address the driver's environment names. A test that never reads it (a hard-coded localhost,
    host or port) can only ever fail, whatever the product does, so it is refused at submission while its author can
    still fix it."""
    text = body.decode("utf-8", "replace")
    if any(v in text for v in BLACKBOX_TARGET_VARS):
        return None
    return ("BLACK_BOX test refused: it never reads the product's address. A black-box test runs in a separate driver "
            "sandbox, not on the product's host, so localhost/127.0.0.1 and any fixed host or port never reach the "
            "product. Read the base URL from os.environ['ASMH_TARGET'] (e.g. http://candidate:8080), or the host and "
            "port from os.environ['ASMH_TARGET_HOST'] and os.environ['ASMH_TARGET_PORT'], then write the corrected "
            "test to outputs/<name> and submit again.")


def mode_problem(mode: Any, obligation: Mapping) -> str | None:
    """Run 26: a test whose mode can never produce evidence that satisfies its obligation is refused at submission.
    A tier 2 obligation needs CONTROLLER-observed evidence; an IN_PROCESS test runs inside the candidate's process and
    its result is CANDIDATE_REPORTED, so only a BLACK_BOX test (the controller's driver calling the running product over
    its network interface) can satisfy it."""
    if obligation.get("tier") == 2 and mode != "BLACK_BOX":
        return (f"{mode} test refused: obligation {obligation.get('id')} needs controller-observed evidence, and an "
                f"{mode} test runs inside the product's own process, so its result can never satisfy it. Write it as a "
                "BLACK_BOX test (mode BLACK_BOX): it runs in the controller's driver sandbox and calls the running product "
                "at os.environ['ASMH_TARGET'] over its network interface. A behaviour that cannot be observed through "
                "the product's network interface (for example files a build or install script writes) cannot be covered "
                "by a protected test: do not submit one for it; report that in the run's result instead.")
    return None


def proposal_committers(*, protected_store_of: Callable[[str], Any] | None = None,
                        obligation_of: Callable[[str, str], Mapping | None] | None = None,
                        approved_criteria_of: Callable[[str], Iterable[str]] | None = None,
                        critical_of: Callable[[str, Mapping], bool] | None = None,
                        test_body_of: Callable[[Any, str], bytes] | None = None,
                        request_test_review: Callable[[str, str, Mapping, Mapping], str] | None = None,
                        integration_of: Callable[[str], Any] | None = None,
                        scorer_of: Callable[[str], Any] | None = None,
                        judge_job_of: Callable[[Mapping], tuple] | None = None,
                        configuration_of: Callable[[str], Iterable[Mapping] | None] | None = None,
                        compilation_of: Callable[[str], Mapping | None] | None = None,
                        criteria_texts_of: Callable[[str], Mapping] | None = None, phase: int = 1,
                        calibrations_of: Callable[[str], Any] | None = None,
                        methods_problem_of: Callable[[str], str | None] | None = None) -> dict[str, Callable]:
    """{proposal kind: committer} for the kinds whose ports are all supplied (a kind with a missing port is left out,
    so A's pipeline rejects it as having no committer). ``criteria_texts_of(project_id)``: the approved criteria's
    given/when/then (asmh.verify.api.criteria_texts over committed state), which the capability check at submit routes
    with (cold review 4 N4-04); with ``compilation_of`` composed and no texts port, every submit is refused (fail
    closed). ``phase``: the control plane's deployed phase (from 2 on a library obligation is tested by the controller's
    test host: a body that is data, asmh.verify.testhost_tests). ``calibrations_of(project_id)``: the performance calibrations of the
    project's verification plane; without them a PERFORMANCE oracle is refused (CR-0022)."""
    out: dict[str, Callable] = {}

    if all((protected_store_of, obligation_of, approved_criteria_of, critical_of, test_body_of, request_test_review)):
        def protected_test_submit(ctx) -> dict:
            t, b = _task(ctx), _body(ctx)
            if t.get("kind") != "VERIFICATION_JOB" or t.get("assurance_type") != TEST_AUTHORING:
                raise PolicyDenied("protected tests are submitted only by TEST_AUTHORING verification jobs (SR-15)")
            pid, test = t["project_id"], dict(b["test"])
            if test.get("project_id") != pid:
                raise ValidationError("protected test of another project")
            store = protected_store_of(pid)
            if store is None:
                raise NotFound(f"no protected test store for project {pid} (fail closed)")
            ob = obligation_of(pid, str(test.get("obligation_id")))
            if ob is None:
                raise PolicyDenied(f"SR-15: unknown obligation {test.get('obligation_id')} in the current design "
                                   "compilation: the design was replaced after this job was ordered, so this job is "
                                   "superseded (the controller cancels it and orders jobs for the current obligations). "
                                   "Do not resubmit; end the run.")
            order = t.get("test_order") or {}
            if order.get("criteria") and test.get("criterion") not in order["criteria"]:
                # E2E-04, V-PB-02: filed under another criterion it leaves the ordered one without a test
                raise PolicyDenied(f"this job was ordered for {', '.join(map(str, order['criteria']))}, and the test is filed under "
                                   f"{test.get('criterion')}: set test.criterion to the ordered criterion, write the test for it, and "
                                   "submit again")
            digest = test["body"]["content_digest"]
            content = test_body_of(ctx, digest)
            if not isinstance(content, (bytes, bytearray)) or bytes_digest(bytes(content)) != digest:
                raise PolicyDenied("the run's output has no test body with the submitted content digest "
                                   f"{digest}. Write the test file's exact bytes to outputs/<name> in the run, set "
                                   "test.body.content_digest to {{output:<name>}} (the runtime replaces it with the "
                                   "digest of that output), and submit again; a digest computed by hand or of other "
                                   "bytes never matches.")
            why = mode_problem(test.get("mode"), ob)
            if why:
                raise PolicyDenied(why)
            # capability register: a test for an obligation no route verifies (or one the product journey verifies)
            # is refused when written, with the missing capability named (A's capability-gap review)
            comp = compilation_of(pid) if compilation_of is not None else None
            if compilation_of is not None and comp is None:
                # CP21-02: the obligation was found but no current design is there to route it against (replaced or
                # withdrawn between the two reads): never admitted unrouted
                raise Unavailable(f"no current design compilation for project {pid} to route obligation "
                                  f"{ob.get('id')} against (fail closed); submit again")
            if comp is not None:
                if criteria_texts_of is None:
                    raise Unavailable("the capability check at submit has no approved criteria texts (criteria_texts_of "
                                      "port not composed): nothing is admitted without it (fail closed)")
                texts = criteria_texts_of(pid)
                if not isinstance(texts, Mapping):
                    raise Unavailable(f"no approved criteria texts for project {pid} (fail closed)")
                # CP21-02: the obligation as the design routed here states it (a design replaced between the reads may
                # have changed or dropped it): both must be routable
                cur = next((o for o in comp.get("test_obligations") or ()
                            if isinstance(o, Mapping) and o.get("id") == ob.get("id")), None)
                if cur is None:
                    raise PolicyDenied(f"SR-15: obligation {ob.get('id')} is not in the current design compilation: "
                                       "this job is superseded (the controller orders jobs for the current "
                                       "obligations). Do not resubmit; end the run.")
                cal = calibrations_of(pid) if calibrations_of is not None else None
                timing = cal.port if cal is not None else None
                why = route_problem_for_test(test, ob, comp, criteria_texts=texts, phase=phase, timing=timing) or (
                    route_problem_for_test(test, cur, comp, criteria_texts=texts, phase=phase, timing=timing) if thaw(cur) != thaw(ob) else None)
                if why:
                    raise PolicyDenied(why)
                if methods_problem_of is not None and (why := methods_problem_of(pid)):
                    raise PolicyDenied(f"no test is taken before a person has signed how each criterion is verified: {why}")
            if is_testhost(test):
                # the route check needs the design: without that port nothing says the test host may verify this obligation
                if comp is None or phase < NATIVE_PHASE:
                    raise PolicyDenied("a test host test is admitted only from phase 2, for a library obligation of the "
                                       "current design")
                cal = calibrations_of(pid) if calibrations_of is not None else None
                bad = parse_testhost(bytes(content), *([cal.problem] if cal is not None else []))[1]
                if bad:
                    raise PolicyDenied("test host test refused: " + "; ".join(bad)[:1500])
                for o in ((ob, cur) if cal is not None else ()):       # routed on a calibration: the test measures that call
                    late = cal.test_problem(o, texts, bytes(content)) if (o.get("contract") or {}).get("timing") else None
                    if late:
                        raise PolicyDenied(f"test host test refused: {late}")
            elif test.get("mode") == "BLACK_BOX":
                missing = blackbox_target_problem(bytes(content))
                if missing:
                    raise PolicyDenied(missing)
            critical = bool(critical_of(pid, test["requirement"]))
            prof = profile_for(TEST_AUTHORING)
            seen = sorted({m["store"] for m in prof.get("mounts") or []} & set(TEST_AUTHOR_FORBIDDEN))
            authored = {"task_id": t.get("id"), "assurance_type": t.get("assurance_type"), "profile": prof["id"],
                        "mounts": sorted(m["store"] for m in prof.get("mounts") or []), "saw_candidate": bool(seen)}
            # CR-0020: the current approved design's declared startup settings (no port: only default-launch tests)
            conf = configuration_of(pid) if configuration_of is not None else \
                (comp.get("configuration") or [] if comp is not None else None)
            handle = store.admit(STORE_CONTROLLER, test, bytes(content), obligation=ob,
                                 approved_criteria=list(approved_criteria_of(pid)), critical=critical, authored_by=authored,
                                 configuration=None if conf is None else [dict(c) for c in conf])
            if critical:
                request_test_review(pid, handle, test, t)
            return {"entity": "protected_test", "id": store.reference(handle), "version": 1}   # K5 id (proposal-ack)
        out["protected_test.submit"] = protected_test_submit

    if integration_of is not None:
        def merge_request(ctx) -> dict:
            t, b = _task(ctx), _body(ctx)
            ctl = integration_of(t["project_id"])
            if ctl is None:
                raise NotFound(f"no integration controller for project {t['project_id']} (fail closed)")
            role = t.get("role")
            if not role:
                raise ValidationError("proposing task has no role")
            mr = ctl.request(t["id"], b, requester={"id": role, "kind": "agent_role"})
            rec = ctl.requests[mr]
            return {"entity": "record:merge_request", "id": mr, "version": rec.version}
        out["merge.request"] = merge_request

    if scorer_of is not None and judge_job_of is not None:
        def rubric_score_submit(ctx) -> dict:
            t, b = _task(ctx), _body(ctx)
            if t.get("kind") != "VERIFICATION_JOB":
                raise PolicyDenied("rubric scores come only from verification jobs")
            scorer = scorer_of(t["project_id"])
            found = judge_job_of(t)
            if scorer is None or not found:
                raise NotFound("no rubric scorer or judge job for this verification job (fail closed)")
            job, rubric, family, judge = found
            rec = scorer.submit(job, rubric, b["score"], rubric_family=family, judge=judge)
            return {"entity": "record:rubric_score", "id": rec.id, "version": 1}
        out["rubric_score.submit"] = rubric_score_submit

    return out


__all__ = ["mode_problem", "BLACKBOX_TARGET_VARS", "blackbox_target_problem", "proposal_committers"]
