"""Whole-product sessions in the verification controller's service (asmh/verify/controller_service.py; FR-VR-32 to 39, CR-0018): the service
builds, installs, starts and exercises the product in sandboxes of its own, and signs a CLI-only criterion only for what its own runs showed.

* :func:`run` (job "product"): one sandboxed run of a candidate under a runtime manifest. Where the deployment names a QA signer register, only a
  manifest that an ACTIVE key of that register signed for this project is run. A check that a person judges is asked of the control plane; a
  PASS counts only with that person's signature over this candidate and checklist (asmh/verify/controller_reviews.py).
  The control plane may hold an outline of the manifest only (asmh/verify/acceptance_suite.py); what shows a withheld request or answer is
  then in the service's sealed log and goes out by digest. A packaged run of a ``release`` installs that release file, after
  asmh/verify/controller_release.py established that it is the signed build of this commit; it is built from the commit otherwise.
* :func:`publish_journey`: the signed record of one criterion. Everything it states about a run is read from the service's ledger: the newest run
  of the candidate's own tree and of the merge tree, both PASS in the environment named, with every mandatory journey of the criterion passed;
  only in a session whose execution scope an owner signed, under the policy bundle of that scope.
* :func:`environment` and :func:`commit`: what the sandboxes are now, and what a commit holds.

Which approved mandatory criteria are about uniqueness and the names those criteria use, the service reads from the approved requirements
that it authenticated itself (asmh/verify/controller_approved.py, DEC28-19).

From the same records come the criterion that an obligation covers, the version of its requirement and the set of requirements that the manifest must
be signed for; a manifest that a later signed one replaced gives no evidence (DEC28-02)."""
from __future__ import annotations

import json
import secrets
from typing import Any, Mapping

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, bytes_digest, record_digest, thaw, workdirs
from asmh.thread.api import EvidenceProducer
from asmh.verify import wire
from asmh.verify.abi_analyzer import ABI_IMAGE
from asmh.verify.acceptance_suite import without_answers, withheld_ids
from asmh.verify.cli_runtime import CXX_IMAGE
from asmh.verify.controller_acceptance import full
from asmh.verify.controller_phase2 import decisions, handed, product_timings
from asmh.verify.controller_release import released
from asmh.verify.controller_reviews import person_verdict, scope_problems, time_of as _time
from asmh.verify.manifest import digest as record_of, runs_cli_then_file
from asmh.verify.native_verify import NATIVE_IMAGE
from asmh.verify.obligations import cli_only_criteria
from asmh.verify.oracles import words_of
from asmh.verify.phase2_product import Phase2Session, deciders, session_identity
from asmh.verify.product_loop import docker_image_id, product_environment
from asmh.verify.product_runtime import BROWSER_IMAGE
from asmh.verify.product_timing import none_in_force, timed_checks
from asmh.verify.product_validation import digest, run_product
from asmh.verify.qa_signers import PROJECT_FORMAT, QaSignerRegister, template_digest, verify_attestation
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable, VerificationStopped, freeze
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID, EvidencePublisher

IMAGES = (RUNNER_IMAGE, BROWSER_IMAGE, CXX_IMAGE, NATIVE_IMAGE, ABI_IMAGE)
MANIFEST = "MANIFEST"


# ------------------------------------------------------------------------------------------------------ what the sandboxes are
def environment(session: Any, *, browser: bool) -> dict[str, Any]:
    """The product-validation environment of this service, as asmh.verify.product_loop.ProductValidation.environment states it."""
    try:
        sandbox = thaw(dict(session.service.product_engine.identity()))
    except (ExecutorUnavailable, OSError) as e:
        raise Unavailable(f"the product sandbox of the verification service: {type(e).__name__}: {e}"[:600]) from None
    return product_environment(sandbox, None, docker_image_id(RUNNER_IMAGE), BROWSER_IMAGE if browser else None,
                               docker_image_id(BROWSER_IMAGE) if browser else None, {})


def commit(session: Any, *, repository: str, commit: str) -> dict[str, str]:
    """The tree and digest of a commit whose pack this session was given."""
    with workdirs.held("commit", session._sub("product")) as d:
        fc = freeze(session.repository(repository), commit, d / "tree")
        facts = {"commit": fc.commit, "tree": fc.tree, "digest": fc.digest}
    session.service.ledger(session.project, {"kind": "COMMIT", "session": session.id, **facts})
    return facts


# ------------------------------------------------------------------------------------------------------ the QA person's signature
def signed_use(session: Any, record: Mapping, signed: Mapping | None) -> str | None:
    """For what use a registered QA key signed exactly this manifest for this project: None where the deployment has no register (development)."""
    path = session.service.qa_signers
    if path is None:
        return None
    try:
        register, gone = QaSignerRegister.load(path), session.service.revoked_keys()
        register = QaSignerRegister([{**e, "status": "REVOKED"} if e["key_id"] in gone else e for e in register.entries])
    except (OSError, ValueError, AsmhError) as e:
        raise Unavailable(f"the QA signer register of the verification service cannot be read ({type(e).__name__})") from None
    problems = verify_attestation(signed or {}, register, fmt=PROJECT_FORMAT)
    if not problems:
        body, manifest = signed["body"], {k: v for k, v in record["manifest"].items() if k != "replacement_decision"}
        problems = [f"it was signed for another {what}" for what, ok in (
            ("project", body.get("project_id") == session.project == record.get("project_id")),
            ("set of requirements", body.get("requirements_digest") == record.get("requirements_digest")),
            ("manifest", body.get("manifest_digest") == template_digest(manifest))) if not ok]
    if problems:
        raise PolicyDenied("the verification service runs no product under this manifest: " + "; ".join(problems), issues=problems)
    mine, lines = record_digest(signed["body"]), [e for e in session.service.entries(session.project) if e["kind"] == MANIFEST]
    if any(_time(e["attested_at"]) > _time(signed["body"]["attested_at"]) for e in lines):
        raise PolicyDenied("the verification service runs no product under this manifest: QA signed a later one, which replaced it")
    if not any(e["signed"] == mine for e in lines):
        session.service.ledger(session.project, {"kind": MANIFEST, "session": session.id, "signed": mine, "attested_at": signed["body"]["attested_at"]})
    return str(signed["body"]["use"])


# ------------------------------------------------------------------------------------------------------ one run
def _names(session: Any) -> list[str] | None:
    """The words of the approved criteria; None: the service was shown none. They decide only between FAIL and UNVERIFIABLE
    (asmh.verify.oracles.known_names), never for a PASS."""
    from asmh.verify.controller_approved import approved
    try:
        return sorted(words_of(approved(session).texts))
    except AsmhError:
        return None


def run(session: Any, job: Any, *, repository: str, commit: str, record: Mapping, signed: Mapping | None, packaged: bool, replay: bool, browser: bool,
        judged: bool, phase2: Mapping | None = None, installs: bool = False, release: Mapping | None = None) -> tuple:
    """(observations, verdict, separation, artifact, log) of the product built from ``commit``. A ``replay`` of replaced obligations is of no
    manifest that anybody signed, and no evidence ever comes of it. ``phase2``: what the session explores and which regression scenarios it replays
    (asmh.verify.phase2_product.Phase2Product.plan); the bodies of the admitted ones are compared with this service's own store."""
    from asmh.verify.controller_approved import may_run
    if not isinstance(record.get("manifest"), Mapping) or record.get("project_id") != session.project:
        raise ValidationError("a product is run under a registered manifest of this session's project")
    if release is not None and not packaged:
        raise ValidationError("a release file is what a packaged session installs, and no other")
    given = record["manifest"]
    record, hidden = {**record, "manifest": full(session, record["manifest"])}, withheld_ids(record["manifest"])
    use = None if replay else signed_use(session, record, signed)
    may_run(session)                                                 # an approval of the verification methods that ended
    timings = product_timings(session, phase2 or {})
    if phase2 is not None and timed_checks(record["manifest"]):      # which records are in force this service finds itself: the plan's word counts for nothing
        phase2 = {**phase2, "timings": none_in_force(record["manifest"]) if timings is None else timings.in_force(record["manifest"])}
    env = digest({**environment(session, browser=browser), **({"phase2": session_identity(record["manifest"], phase2)} if phase2 else {})})
    names = _names(session)
    if phase2:                                       # the environment names the decisions that were handed over, the ledger those that counted
        phase2 = decisions(session, phase2, record.get("requirements_digest"))
    with workdirs.held("product", session._sub("product")) as d:
        candidate = freeze(session.repository(repository), commit, d / "tree")
        file, about = (None, {}) if release is None else released(session, candidate, given, release, d)
        judge = (lambda check, observations: person_verdict(session, check, candidate, job.ask(
            "judged", check=check, observations=observations))) if judged else None
        got = run_product(candidate, record["manifest"], packaged, replay, engine=session.service.product_engine, judge=judge,
                          browser_image=BROWSER_IMAGE if browser else None, dependencies=handed(job, "install") if installs else None,
                          phase2=None if phase2 is None else Phase2Session(session.project, phase2, session.store, timings), names=names, release=file)
    if job.stop.is_set():
        raise VerificationStopped("product validation stopped by the controller")
    obs, verdict = got[0], got[1]
    number = "prun_" + secrets.token_hex(12)
    if hidden:
        session.service.details.append(session.project, {"run": number, "candidate": candidate.commit, "product": json.loads(wire.encode(got))})
    session.service.ledger(session.project, {
        "kind": "PRODUCT", "session": session.id, "run": number, "candidate": candidate.commit, "tree": candidate.tree,
        "manifest": record_of(record["manifest"]), "qa": use, "environment": env, "verdict": verdict.get("verdict"), "counts": not (packaged or replay),
        "names": None if names is None else record_digest(sorted(names)),
        "journeys": {str(j.get("id")): j.get("verdict") for j in obs.get("journeys") or []}, "result": bytes_digest(wire.encode(got)),
        **about,
        **({"design": design} if (design := (phase2 or {}).get("approved_design")) else {}),
        **({"no_defects": said} if (said := deciders((phase2 or {}).get("no_defects"))) else {}),
        **({"decisions_not_counted": gone} if (gone := (phase2 or {}).get("not_counted")) else {}),
        **({"took": job.took} if job.took else {})})
    return without_answers(got, record["manifest"], hidden)


# ------------------------------------------------------------------------------------------------------ evidence
def _newest(entries: list[dict], tree: str, manifest: str) -> dict | None:
    return next((e for e in reversed(entries) if e["kind"] == "PRODUCT" and e["counts"] and e["tree"] == tree and e["manifest"] == manifest), None)


def _not_approved(session: Any, record: Mapping, requirement: Mapping, crit: str, obligation_id: str, use: str | None) -> list[str]:
    """What the caller says of the criterion and the approved requirements and design do not."""
    from asmh.verify.controller_approved import PHASE, verifiable
    try:
        what = verifiable(session)
        obligation = what.obligation(obligation_id)
    except PolicyDenied as e:
        return [e.detail]
    out = []
    if crit not in what.criteria or crit not in (what.requirements.get(str(requirement.get("id"))) or {}).get("criteria", ()):
        out.append(f"criterion {crit} is none of the approved requirement {requirement.get('id')}")
    if what.versions.get(str(requirement.get("id"))) != requirement.get("version"):
        out.append(f"requirement {requirement.get('id')} is not approved at version {requirement.get('version')}")
    if crit not in (obligation.get("criteria") or ()) or crit not in cli_only_criteria(what.design.get("interfaces"), phase=PHASE):
        out.append(f"{obligation_id} of the approved design is no obligation that only a product session shows for {crit}")
    if use is not None and record.get("requirements_digest") != what.digest:
        out.append("the manifest was signed for another set of requirements than the approved one")
    return out


def publish_journey(session: Any, *, record: Mapping, signed: Mapping | None, requirement: Mapping, candidate: str, candidate_digest: str, merged: str,
                    suite: Mapping[str, str], environment_digest: str, obligation_id: str, attempt_id: str, policy_bundle: Mapping[str, str],
                    created_at: str) -> dict:
    """The signed PASS record of one CLI-only criterion for ``candidate`` (its verified commit), validated in the merge tree ``merged``."""
    entries, crit, manifest = session.service.entries(session.project), str(requirement.get("criterion_id")), full(session, record["manifest"])
    facts = next((e for e in reversed(entries) if e["kind"] == "COMMIT" and e["commit"] == candidate), None)
    if facts is None:
        raise NotFound(f"this service was not shown the commit {str(candidate)[:12]}")
    use, key = signed_use(session, {**record, "manifest": manifest}, signed), f"{obligation_id}#{crit}"
    journeys = sorted(str(j.get("id")) for j in manifest.get("journeys") or [] if j.get("mandatory", True) and crit in (j.get("criteria") or ())
                      and runs_cli_then_file(j, manifest))
    problems = scope_problems(session, policy_bundle)
    problems += [] if journeys else [f"no mandatory journey of the manifest runs a command and then checks its file for {crit}"]
    if dict(suite) != {"suite_id": PRODUCT_SUITE_ID, "digest": record_of(record)}:
        problems.append("the named suite is not this manifest")
    if facts["digest"] != candidate_digest:
        problems.append("the candidate's digest is another one")
    problems += _not_approved(session, record, requirement, crit, obligation_id, use)
    problems += session.store.requirement_version_problems({requirement["id"]: requirement.get("version")})
    runs = []
    for what, tree in (("merge tree", merged), ("candidate alone", facts["tree"])):
        ran = _newest(entries, str(tree), record_of(manifest))
        if ran is None or ran["verdict"] != "PASS" or any(ran["journeys"].get(j) != "PASS" for j in journeys):
            problems.append(f"this service ran no passing product session of the {what} {str(tree)[:12]} under this manifest")
        elif ran.get("no_defects") and obligation_id not in ran["design"]["obligations"]:
            problems.append(f"the {what} passed with a decision about design {ran['design']['digest']}, which has no obligation {obligation_id}")
        elif ran["environment"] != environment_digest:
            problems.append(f"the {what} was validated in another environment")
        else:
            runs.append(ran)
    if not isinstance(attempt_id, str) or not attempt_id or any(
            e["kind"] == "EVIDENCE" and e["attempt"] == attempt_id and (e["key"] == key or e["run"] not in {r["run"] for r in runs}) for e in entries):
        problems.append("evidence belongs to a verification attempt of its own")
    if problems:
        raise PolicyDenied("no evidence for this criterion: " + "; ".join(problems), issues=problems)
    text = (f"product validation by the verification controller: journeys {journeys} PASS on the merge tree {merged} ({runs[0]['run']}) and on the "
            f"candidate alone {candidate} ({runs[1]['run']}); " + ("manifest without a QA signature, development only" if use is None else
                                                                   f"manifest signed by QA for {use} use") + " (CR-0018)")
    publisher = EvidencePublisher(EvidenceProducer(session.signing), None, session.project, lambda: created_at, dict(policy_bundle), session.harness_version)
    envelope = publisher.signed_journey(
        requirement=requirement, candidate=candidate, candidate_digest=candidate_digest, suite=suite, environment_digest=environment_digest,
        obligation_id=obligation_id, logs_digest=record_digest([r["result"] for r in runs]), details=text, attempt_id=attempt_id)
    session.signed_evidence(run=runs[1]["run"], attempt=attempt_id, key=key, candidate=candidate, envelope=envelope, bundle=policy_bundle,
                            created_at=created_at)
    return envelope


__all__ = ["IMAGES", "commit", "environment", "publish_journey", "run", "signed_use"]
