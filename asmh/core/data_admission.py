"""Phase data-admission profile and the owner-signed data-admission statement (CR-0025; CR-0029; NFR-PR-06).

CR-0025 (owner decision 2026-12-20): "Maintain the synthetic/public-data-only restriction throughout Phase 1. Do not
claim protection against arbitrary unclassified production data." CR-0029 (owner decision 2026-12-21 11:07:43 UTC,
CP26-02 option A + R3-a): "You sign a data statement per project with your owner key; the phase profile moves to a
governance file. Stores also refuse customer data in phase 1."

PHASE PROFILE (governance/phase-profile.json, owner-protected). The profile of each runtime phase is the owner's
governance file, read from THIS code's repository root (`PHASE_PROFILE_PATH`; no plane field, environment variable or
caller argument names another file) and accepted only when its sha256 equals the digest the code pins
(`PHASE_PROFILE_DIGEST`): the file is writable only through the owner (governance/, CODEOWNERS), the pin only through
a reviewed code change, so neither alone changes what a phase admits. It is checked when a plane starts
(ControlPlane.__post_init__ records `phase_profile_problem()`) and again at every admission and every use; a file that
is absent, empty, unreadable or of another digest (an altered or an older copy) is a PROFILE PROBLEM: every data
admission and every use of an admission is refused, and the classes fall back to the code floor below.

* `admitted_provenance`: what a project owner's signed statement may attest (phase 1: SYNTHETIC_FIXTURE, data made for
  the harness's own tests and trials; PUBLIC, data published under a licence that allows this use).
* `admitted_classes`: the K5 data classes the phase's stores accept and its model gateway may carry. Every other K5
  class except SECRET (refused everywhere, stored only in the vault) is REFUSED in the phase on every route and by every
  store, whatever the data protection status (`refused_classes`). The code floor `_FLOOR_REFUSED` (CUSTOMER_DATA) is
  refused in phases 1 and 2 whatever the file says, and in a phase without a profile.

DATA-ADMISSION STATEMENT. A project's data are admitted to the runtime phase only by a statement the OWNER signs with
their own OWNER_APPROVER SSH-ED25519 key (tools/reviewer_cli.py data-admission / sign-offline, on the owner's own
machine): project id, the digest of the project's committed request_ref, its repository, the provenance, the dataset
description, the phase and the digest of the phase profile in force. `verify_statement` checks it with the plane's
reviewer register alone (asmh.evals.reviewers.ReviewerTrust over governance/reviewers/register.json: ACTIVE entry of
this identity, role and key id; a revoked or unregistered key, another role, an HMAC key, an altered body or a body for
another project, request, repository, phase or profile is refused). The control plane stores the signed statement in
the write-once `record:data_admission` and re-verifies it at every use (ControlPlane.data_admission).

`data_refusal` is the engine's write-time part of the same rule (asmh.core.enablement.refusal calls it for every
write): no task records a refused class, no record carries a refused `data_class`, and an admission record is written
once, with an admitted provenance and a signed statement, by a human principal. This module holds no key.
"""
from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from asmh.core.frozen import thaw
from asmh.core.interfaces.digests import record_digest
from asmh.core.interfaces.errors import PolicyDenied, ValidationError
from asmh.core.screen import marked, quoted
from asmh.core.statemachines import MACHINES

SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
PUBLIC = "PUBLIC"
ADMISSION_RECORD = "data_admission"            # record:data_admission, id = admission_id

# ------------------------------------------------------------------------------------------- the phase profile
PHASE_PROFILE_FORMAT = "asmh-phase-profile/1"
PHASE_PROFILE_PATH = Path(__file__).resolve().parents[2] / "governance" / "phase-profile.json"
# CR-0029, CR-0048 (phase 2 entry): the sha256 of governance/phase-profile.json as the owner approved it. Changed only
# together with that file (an owner-reviewed governance change) by a reviewed code change.
PHASE_PROFILE_DIGEST = "sha256:51c64c12e20d3ad42bdcae3800c75d82d1dd405e84abbd9e2383557d158f73a7"
PROFILE_MAX_BYTES = 65536
# K5 data classes (asmh/schemas/k5 common dataClass); SECRET is refused everywhere by its own rule (vault only)
K5_DATA_CLASSES = frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "SECRET",
                             "CUSTOMER_DATA", "EVIDENCE_AUDIT"})
_FLOOR_REFUSED = frozenset({"CUSTOMER_DATA"})  # code floor: refused whatever the profile file says


@dataclass(frozen=True)
class DataProfile:
    phase: int
    admitted_provenance: frozenset[str]
    refused_classes: frozenset[str]
    admitted_classes: frozenset[str] = frozenset()
    problem: str | None = None                 # why no admission is possible (profile absent, altered, ...)


def _read_profile() -> tuple[dict | None, str | None]:
    """(the verified profile document, None) or (None, why it is not usable)."""
    path = PHASE_PROFILE_PATH
    try:
        with open(path, "rb") as f:
            raw = f.read(PROFILE_MAX_BYTES + 1)
    except OSError as e:
        return None, f"the phase profile {path} is not readable ({type(e).__name__}): no data is admitted"
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if digest != PHASE_PROFILE_DIGEST:
        return None, (f"the phase profile {path} is not the owner-approved one (sha256 {digest}, pinned "
                      f"{PHASE_PROFILE_DIGEST}; CR-0029): no data is admitted")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, f"the phase profile {path} is not JSON: no data is admitted"
    if not isinstance(doc, dict) or doc.get("format") != PHASE_PROFILE_FORMAT or not isinstance(doc.get("phases"),
                                                                                               dict):
        return None, f"the phase profile {path} is not a {PHASE_PROFILE_FORMAT} document: no data is admitted"
    return doc, None


def phase_profile_problem() -> str | None:
    """Why the governance phase profile cannot be used (absent, empty, altered, older copy, malformed), or None."""
    return _read_profile()[1]


def phase_profile_digest() -> str:
    """The pinned digest of the profile in force (what a statement binds)."""
    return PHASE_PROFILE_DIGEST


def data_profile(phase: int) -> DataProfile:
    """The VERIFIED profile of `phase` from governance/phase-profile.json, read now. A profile problem, a phase without
    a profile or a malformed phase entry admits nothing and refuses the code floor (`problem` says why)."""
    ph = phase if isinstance(phase, int) and not isinstance(phase, bool) else -1
    doc, why = _read_profile()
    entry = doc["phases"].get(str(ph)) if doc is not None else None
    if why is None and not isinstance(entry, dict):
        why = f"the phase profile names no profile for runtime phase {ph}: no data is admitted"
    if why is None:
        prov, cls = entry.get("admitted_provenance"), entry.get("admitted_classes")
        if not (isinstance(prov, list) and all(isinstance(x, str) for x in prov)
                and isinstance(cls, list) and all(isinstance(x, str) and x in K5_DATA_CLASSES for x in cls)):
            why = f"the phase profile entry of phase {ph} is malformed: no data is admitted"
    if why is not None:
        return DataProfile(ph, frozenset(), _FLOOR_REFUSED, frozenset(), why)
    admitted = frozenset(entry["admitted_classes"]) - {"SECRET"}
    refused = (K5_DATA_CLASSES - admitted - {"SECRET"}) | (_FLOOR_REFUSED if ph <= 2 else frozenset())
    return DataProfile(ph, frozenset(entry["admitted_provenance"]), frozenset(refused), admitted - refused, None)


def class_refusal(classes: Any, phase: int) -> str | None:
    """Why data of `classes` may not be used or stored in `phase` on any route, or None. Non-iterable or string input
    counts as its own (unreadable) class set and is left to the callers' K5 checks.

    Checkpoint 28 CP27-01 (fail closed, CR-0029): the phase profile is checked FIRST: while it is absent, empty,
    altered, an older copy or unparseable (DataProfile.problem) EVERY named class is refused, on every route and by
    every store (pre-fix only the code floor was, so an ordinary class such as SOURCE_CODE was stored and forwarded
    with no usable profile). With the verified profile every named K5 class other than SECRET must be in its
    ADMITTED set, and the code floor is refused whatever the file says. SECRET (vault only) and names that are not K5
    classes are not named here: the stores and the router refuse them with their own distinct validation."""
    if isinstance(classes, (str, bytes)) or classes is None:
        items: tuple = (classes,) if isinstance(classes, str) else ()
    else:
        try:
            items = tuple(classes)
        except TypeError:
            items = ()
    named = {c for c in items if isinstance(c, str)}
    if not named:
        return None
    prof = data_profile(phase)
    if prof.problem:
        return (f"data classified {', '.join(sorted(named))} cannot be used or stored in runtime phase {phase}: no "
                f"class is admitted while the governance phase profile is unusable (CR-0029, fail closed): "
                f"{prof.problem}")
    valid = named & (K5_DATA_CLASSES - {"SECRET"})
    hit = sorted((valid - prof.admitted_classes) | (named & prof.refused_classes) | (named & _FLOOR_REFUSED))
    if not hit:
        return None
    return (f"data classified {', '.join(hit)} is not admitted in runtime phase {phase} (CR-0025; CR-0029 phase "
            f"profile) and is refused on every route and by every store, whatever the data protection status: phase "
            f"{phase} admits only {' or '.join(sorted(prof.admitted_provenance)) or 'no'} data")


def store_class_refusal(tag: Any, phase: int, what: str = "write") -> None:
    """R3-a: a store write of data class `tag` in `phase`, refused (PolicyDenied) when the phase does not admit it,
    whatever the store's protection: every class while the phase profile is unusable (CP27-01), otherwise every K5
    class outside the profile's admitted set and the code floor. Tag validity (an unknown tag, SECRET) stays the
    store's own, distinct check, which every store runs before this one."""
    why = class_refusal(tag, phase) if isinstance(tag, str) else None
    if why:
        raise PolicyDenied(f"{what} refused: {why}")


def provenance_refusal(provenance: Any, phase: int) -> str | None:
    """Why data of `provenance` may not be admitted in `phase`, or None (exact names only: never normalised)."""
    prof = data_profile(phase)
    if prof.problem:
        return prof.problem
    if isinstance(provenance, str) and provenance in prof.admitted_provenance:
        return None
    return (f"data provenance {provenance!r} is not admitted in runtime phase {phase} (admitted: "
            f"{', '.join(sorted(prof.admitted_provenance)) or 'none'}; CR-0025: synthetic or public data only)")


# ------------------------------------------------------------------------------- the signed admission statement
PACKET_FORMAT = "asmh-data-admission-packet/1"
STATEMENT_FORMAT = "asmh-data-admission/1"
OWNER_APPROVER = "OWNER_APPROVER"
SIGNER_ROLES = (OWNER_APPROVER,)               # only the owner attests what data a project holds
SSH_ED25519 = "SSH-ED25519"                    # the plane verifies with the public register alone (holds no key)
STATEMENT_FIELDS = ("project_id", "request_ref_digest", "repository", "provenance", "dataset", "phase",
                    "phase_profile_digest")
_TEXT_MAX = 2000


def admission_id(view: Any, project: Any) -> str:
    """The id of the `record:data_admission` that covers the project's present request. The first request: the project's id. A later request that
    a person accepted (K2 P15: the project names the `record:change_request`): that record's id, so each accepted request needs the owner's own signed
    statement, and each statement is written once. Anything else leads to the first statement, which another request does not fit."""
    cid = project.data.get("change_request")
    c = view.projection("record:change_request", cid) if isinstance(cid, str) else None
    mine = c is not None and c.data.get("project_id") == project.entity_id and thaw(c.data.get("request_ref")) == thaw(project.data.get("request_ref"))
    return cid if mine else project.entity_id


def request_ref_digest(request_ref: Any) -> str:
    """The digest a statement binds for the project's committed K5 request_ref (null when none was accepted)."""
    return record_digest(thaw(request_ref))


def _dataset_problem(dataset: Any) -> str | None:
    if not isinstance(dataset, Mapping) or not dataset:
        return "the dataset must be described (a non-empty mapping with a 'description')"
    if not all(isinstance(k, str) and k and isinstance(v, str) and v.strip() and len(v) <= _TEXT_MAX
               for k, v in dataset.items()):
        return "every dataset field is non-empty text"
    if not str(dataset.get("description") or "").strip():
        return "the dataset needs a 'description' (what the synthetic fixture or public source is)"
    return None


def statement_of(*, project_id: str, request_ref: Any, repository: Any, provenance: str, dataset: Mapping[str, Any],
                 phase: int) -> dict:
    """The unsigned statement for a committed project (its id, request_ref, repository) and the owner's provenance and
    dataset description. Refused (ValidationError / PolicyDenied) when malformed or outside the phase profile."""
    if not isinstance(project_id, str) or not project_id:
        raise ValidationError("a data-admission statement names its project")
    why = provenance_refusal(provenance, phase)
    if why:
        raise PolicyDenied(f"project {project_id}: {why}")
    why = _dataset_problem(dataset)
    if why:
        raise PolicyDenied(f"project {project_id}: {why} (nothing is admitted without a dataset description)")
    if repository is not None and not isinstance(repository, str):
        raise ValidationError(f"project {project_id}: its repository is not text")
    return {"project_id": project_id, "request_ref_digest": request_ref_digest(request_ref),
            "repository": repository, "provenance": provenance, "dataset": dict(thaw(dataset)), "phase": phase,
            "phase_profile_digest": phase_profile_digest()}


def build_packet(statement: Mapping[str, Any]) -> dict:
    """What the owner is shown and signs: the statement and its digest (asmh-data-admission-packet/1)."""
    st = thaw(dict(statement))
    return {"format": PACKET_FORMAT, "statement": st, "statement_digest": record_digest(st)}


def check_packet(packet: Any) -> dict:
    """The statement of a well-formed packet whose digest matches (ValidationError otherwise). Needs no key, no plane
    state and no register: the owner's machine runs it before signing."""
    if not isinstance(packet, Mapping) or packet.get("format") != PACKET_FORMAT:
        raise ValidationError(f"not a {PACKET_FORMAT} packet")
    st = thaw(dict(packet.get("statement") or {}))
    if sorted(st) != sorted(STATEMENT_FIELDS):
        raise ValidationError(f"the statement must hold exactly {list(STATEMENT_FIELDS)}")
    if record_digest(st) != packet.get("statement_digest"):
        raise ValidationError("the packet's statement digest does not match its statement (changed in transit)")
    why = _dataset_problem(st.get("dataset"))
    if why or not isinstance(st.get("project_id"), str) or not st["project_id"] \
            or not isinstance(st.get("phase"), int) or isinstance(st.get("phase"), bool) \
            or st.get("provenance") not in (SYNTHETIC_FIXTURE, PUBLIC) \
            or not (st.get("repository") is None or isinstance(st.get("repository"), str)) \
            or not str(st.get("request_ref_digest") or "").startswith("sha256:") \
            or not str(st.get("phase_profile_digest") or "").startswith("sha256:"):
        raise ValidationError(f"malformed data-admission statement ({why or 'project, phase, provenance or digests'})")
    return st


def statement_summary(statement: Mapping[str, Any]) -> str:
    st = dict(statement)
    lines = [f"Data admission of project {st['project_id']} (runtime phase {st['phase']})",
             f"  provenance: {st['provenance']}",
             f"  repository: {st['repository']}",
             f"  request_ref digest: {st['request_ref_digest']}",
             f"  phase profile digest: {st['phase_profile_digest']}"]
    lines += [f"  dataset {k}: {v}" for k, v in sorted(st["dataset"].items())]
    return "\n".join(lines)


def confirmation_phrase(statement: Mapping[str, Any]) -> str:
    return f"admit {statement['project_id']} {statement['provenance']} {record_digest(thaw(dict(statement)))[7:19]}"


def _ts(now: datetime | None) -> str:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign_statement(packet: Mapping[str, Any], credential: Any, confirm: Callable[[str], str], *,
                   now: datetime | None = None) -> dict:
    """The owner's signature over the packet's statement, after they type the confirmation phrase (`confirm` returns
    what they typed). `credential`: any object with identity, role, key_id, algorithm and sign(body) (the owner's
    OWNER_APPROVER SSH-ED25519 key, asmh.evals.reviewers.LoadedCredential). Nothing is signed otherwise."""
    st = check_packet(packet)
    if getattr(credential, "role", None) not in SIGNER_ROLES:
        raise PolicyDenied(f"{getattr(credential, 'identity', '?')} holds {getattr(credential, 'role', None)}: a data "
                           f"admission is signed with the owner's {'/'.join(SIGNER_ROLES)} key only")
    if getattr(credential, "algorithm", None) != SSH_ED25519:
        raise PolicyDenied("a data admission is signed with an SSH-ED25519 key: the plane verifies it with the public "
                           "register alone (an HMAC key would have to be on the plane)")
    phrase = confirmation_phrase(st)
    typed = confirm(f"{statement_summary(marked(st))}\nSigner {credential.identity} ({credential.role}, {credential.key_id})\n"
                    f"Type exactly: {quoted(phrase)}\n")
    if (typed or "").strip() != phrase:
        raise PolicyDenied("confirmation phrase not typed: nothing signed")
    body = {"format": STATEMENT_FORMAT, **st,
            "attested_by": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id},
            "attested_at": _ts(now), "confirmation": phrase}
    return {"body": body, "signature": credential.sign(body)}


def verify_statement(signed: Any, trust: Any, *, expect: Mapping[str, Any] | None = None) -> dict:
    """The verified statement body of `signed` or PolicyDenied. `trust`: the reviewer register (ReviewerTrust: its
    `register.find` and `verify`). `expect`: the statement fields the verifier derived itself (project id, request_ref
    digest, repository, phase, phase profile digest); every one must be equal."""
    if trust is None or not callable(getattr(trust, "verify", None)) \
            or not callable(getattr(getattr(trust, "register", None), "find", None)):
        raise PolicyDenied("no reviewer register composed: a data-admission statement cannot be verified (fail closed)")
    if not isinstance(signed, Mapping) or not isinstance(signed.get("body"), Mapping):
        raise PolicyDenied("an admission needs the owner's signed data-admission statement (none given)")
    sig = signed.get("signature")
    if not isinstance(sig, str) or not sig:
        raise PolicyDenied("the data-admission statement is not signed")
    body = thaw(dict(signed["body"]))
    if body.get("format") != STATEMENT_FORMAT:
        raise PolicyDenied(f"not a {STATEMENT_FORMAT} statement")
    who = body.get("attested_by") if isinstance(body.get("attested_by"), Mapping) else {}
    ident, role, kid = who.get("identity"), who.get("role"), who.get("key_id")
    if role not in SIGNER_ROLES:
        raise PolicyDenied(f"a data admission is attested by the owner's {'/'.join(SIGNER_ROLES)} key only (not "
                           f"{role!r})")
    entry = trust.register.find(ident, role, kid) if isinstance(ident, str) and isinstance(kid, str) else None
    if entry is None:
        raise PolicyDenied(f"signer {ident!r} with key {kid!r} is not registered as {role}")
    if entry.get("algorithm") != SSH_ED25519:
        raise PolicyDenied(f"key {kid} is {entry.get('algorithm')}: a data admission is verified with an SSH-ED25519 "
                           f"public key from the register only")
    trust.verify(str(ident), str(role), str(kid), body, sig, "data-admission statement")   # ACTIVE, signature
    if sorted(body) != sorted((*STATEMENT_FIELDS, "format", "attested_by", "attested_at", "confirmation")):
        raise PolicyDenied("the signed data-admission statement holds other fields than a statement")
    st = {k: body.get(k) for k in STATEMENT_FIELDS}
    try:
        check_packet(build_packet(st))
    except ValidationError as e:
        raise PolicyDenied(f"the signed data-admission statement is malformed: {e}") from None
    if body.get("confirmation") != confirmation_phrase(st):
        raise PolicyDenied("the signed statement carries no owner confirmation of exactly this statement")
    off = sorted(k for k, v in (expect or {}).items() if st.get(k) != v)
    if off:
        raise PolicyDenied(f"the signed data-admission statement is for another {', '.join(off)} "
                           f"(statement {[st.get(k) for k in off]}, here {[dict(expect)[k] for k in off]})")
    why = provenance_refusal(st["provenance"], st["phase"])
    if why:
        raise PolicyDenied(why)
    return body


# ------------------------------------------------------------------------------------- the engine's write rule
# Checkpoint 28 cold review D1 (fail-safe direction): the K2 transitions that stop or clean up work (no runtime starts,
# resumes or receives data through them): task suspension, failure, expiry, return of an unstarted lease, cancellation,
# invalidation; the run's coupled rejection, suspension, cancellation, failure and expiry. While the phase profile is
# unusable such a transition may still create the audit record of the stop (its escalation approval, class
# EVIDENCE_AUDIT) in its own transaction: refusing it would leave a run that can be neither suspended nor failed.
STOP_TRANSITIONS = frozenset({"T05", "T07", "T08", "T09", "T10", "T13", "T15", "T18", "T19", "T20", "T21",
                              "R02", "R05", "R09", "R11", "R13", "R14", "R15", "R16"})
STOP_AUDIT_CLASSES = frozenset({"EVIDENCE_AUDIT"})
# The K2 outbox effects that start a runtime, a sandbox, a run or a verification job, i.e. move data into an execution
# environment: refused at dispatch while the phase profile is unusable (asmh.core.outbox, whatever their subject). Every
# other effect (cancel, destroy, revoke, release, escalate, ...) is cleanup and is performed.
ADMITTING_EFFECTS = frozenset({"runtime.negotiate", "runtime.start", "runtime.resume", "sandbox.create",
                               "run.create_or_resume", "run.create_restart", "verification.enqueue"})
_STOP_SCOPE: ContextVar[str | None] = ContextVar("asmh_data_stop_scope", default=None)


@contextmanager
def stop_scope(transition_id: str) -> Iterator[None]:
    """The data rule's stop scope for the duration of one STOP_TRANSITIONS transition (this thread/context only)."""
    if transition_id not in STOP_TRANSITIONS:
        raise ValueError(f"{transition_id} is not a stop transition")
    token = _STOP_SCOPE.set(transition_id)
    try:
        yield
    finally:
        _STOP_SCOPE.reset(token)


# The K2 transitions that lease, start or resume a runtime (T03 lease, T04 run started, the run's negotiate/start/resume
# path): refused while the phase profile is unusable (asmh.core.transitions, for the primary and every coupled one).
START_TRANSITIONS = frozenset({"T03", "T04", "R01", "R03", "R04", "R06", "R07"})


def start_refusal(transition_id: str) -> str | None:
    """Why the K2 transition `transition_id` may not be applied now (cold review D1): a START_TRANSITIONS transition
    while the phase profile is unusable; else None."""
    if transition_id in START_TRANSITIONS:
        why = phase_profile_problem()
        if why is not None:
            return (f"{transition_id} leases, starts or resumes a runtime: refused while {why} (CR-0029, fail closed; "
                    f"stop and cleanup transitions still commit)")
    return None


def effect_refusal(effect: str) -> str | None:
    """Why the outbox effect `effect` (its name, arguments stripped) may not be performed now (cold review D1): an
    ADMITTING_EFFECTS effect while the phase profile is unusable; else None."""
    if effect in ADMITTING_EFFECTS:
        why = phase_profile_problem()
        if why is not None:
            return f"{effect} moves data into an execution environment: refused while {why} (CR-0029, fail closed)"
    return None


# Checkpoint 29 (review R1, the D1 boundary; cold review P2-2): which existing records may be REWRITTEN without adding a
# class while the phase profile is unusable. Every other record that names a class (a product record: an ADR, a design
# or elicitation record, a memory entry, evidence, ...) is rewritten only inside a stop transition's scope
# (stop_scope): new product content is not written into a phase without a usable profile, whatever class it keeps.
# * LIFECYCLE_ENTITIES, DERIVED from the K2 contract (asmh.core.statemachines.MACHINES: every machine of
#   state-machines.yaml, so a machine is never left out by a hand list): a K2 transition of the entity's own machine
#   rewrites the entity's record (its state change; `transition_scope`, set by the transition function around that
#   write only). Cold review P2-2: the hand list (task, execution_run, approval, project) refused the fail-safe
#   transitions of the waiver (W03 expiry, W04 revocation, W05 stale), release (L04, L12, L16) and requirement (Q04
#   superseded, Q05 withdrawn) machines while the profile was unusable. Start transitions stay refused (start_refusal).
# * BOOKKEEPING_ENTITIES: the K2 entities whose same-state updates OUTSIDE a transition are the control plane's
#   bookkeeping of a run's stop and cleanup (a lease renewal or revocation, a run checkpoint, an approval's resolution
#   record, a project's hold). A requirement's or waiver's content is not rewritten outside its transitions.
#
# Checkpoint 30 (CP26-02 / CR-0029, checkpoint 29 re-review "K2 rewrite scope judgment"): both are FIELD and ENTITY
# bound. Pre-fix every same-class write of a task, run, approval or project was "bookkeeping" (a task's objective or any
# other content was rewritten), and `transition_scope(machine)` admitted any record of the machine's type with any
# content (reviewer probe: "Data rewrite task True", "requirement inside any transition: True"); a rewrite that dropped
# the record's class was not checked at all. Now, while the profile is unusable:
# * a transition scope names the EXACT entity (type and id) the K2 engine is writing and the FIELDS its machinery wrote
#   for this transition (the command's data patch, T07's suspension fields, the escalation generation, the state
#   recorder's answer; an in-transaction effect's own patch), all derived by asmh.core.transitions from what the code
#   actually wrote, never a caller's list; any other entity or field is refused;
# * outside transitions only the stop / lifecycle bookkeeping FIELDS below change (BOOKKEEPING_FIELDS: the writes of
#   the lease manager and reaper, the cancellation controller, the rejection limit, the run-failure route, the
#   verification stop, the scheduler's retry backoff, dependants blocked by a failure, the run checkpoint and result
#   reference, an approval's recovered attribution, a project's hold). A content field (objective, completion check,
#   requirement links, repository, model, binds, ...) or a class removed is refused.
BOOKKEEPING_FIELDS: Mapping[str, frozenset[str]] = {
    # asmh.sched.leases (grant/release/expiry effects, renew), asmh.sched.cancellation, asmh.api.server :cancel,
    # asmh.sched.rejection_limit, asmh.sched.leases reaper, asmh.verify.run_failures (last_failure*),
    # asmh.verify.flow.stop (verification_stop), asmh.sched.scheduler._recover (retry_backoff),
    # asmh.sched.task_effects dependants (blocked_by)
    "task": frozenset({"lease_token", "lease_id", "lease_expires", "lease_expiries",
                       "cancel_requested", "cancel_reason", "cancel_deadline", "cancel_run_id", "cancel_forced",
                       "last_failure", "last_failure_class", "verification_stop", "retry_backoff", "blocked_by"}),
    # asmh.core.checkpoints (the run's checkpoint link), asmh.adapters.runflow._record_result (result_ref, before
    # R12/R13 so a failing run can still end)
    "execution_run": frozenset({"checkpoint_seq", "adapter_resume_token", "result_ref"}),
    # asmh.policy.approvals.recover_attribution (CP21-01: the committed decision's attribution, recovered)
    "approval": frozenset({"approver", "decided_at", "acknowledged_assumptions", "decision_binding"}),
    # asmh.sched.project hold_fields (ProjectLifecycle hold / release, the wait bound's hold)
    "project": frozenset({"on_hold", "hold_reason", "hold_detail"}),
}
LIFECYCLE_ENTITIES = frozenset(MACHINES)
BOOKKEEPING_ENTITIES = frozenset(BOOKKEEPING_FIELDS)
_TRANSITION_SCOPE: ContextVar[tuple[str, str | None, frozenset[str]] | None] = \
    ContextVar("asmh_data_transition_scope", default=None)
_ABSENT = object()


@contextmanager
def transition_scope(machine: str, entity_id: str | None = None, fields: Any = ()) -> Iterator[None]:
    """The data rule's scope of ONE K2 transition's own write of the entity `entity_id` of `machine`, changing only
    `fields` (this thread/context only; set by asmh.core.transitions around exactly that write). Without an entity id
    the scope admits no rewrite (fail closed)."""
    if machine not in LIFECYCLE_ENTITIES:
        raise ValueError(f"{machine} is not a K2 machine")
    token = _TRANSITION_SCOPE.set((machine, entity_id if isinstance(entity_id, str) else None,
                                   frozenset(f for f in (fields or ()) if isinstance(f, str))))
    try:
        yield
    finally:
        _TRANSITION_SCOPE.reset(token)


def changed_fields(previous: Any, data: Any) -> frozenset[str] | None:
    """The top-level fields whose value differs between `previous` and `data` (added, removed or changed); None when
    either is not a mapping (unknown: nothing may be assumed unchanged)."""
    if not isinstance(previous, Mapping) or not isinstance(data, Mapping):
        return None
    before, after = thaw(previous), thaw(data)            # a frozen projection and its thawed rewrite compare equal
    return frozenset(str(k) for k in set(before) | set(after)
                     if before.get(k, _ABSENT) != after.get(k, _ABSENT))


def rewrite_allowed(entity_type: Any, entity_id: Any = None, previous: Any = None, data: Any = None) -> bool:
    """True when the existing record `entity_id` of `entity_type` may be rewritten from `previous` to `data` without
    adding a class while the phase profile is unusable: inside a stop transition's scope (any entity); the K2
    transition's own write of exactly this entity changing only the fields its machinery wrote (transition_scope); a
    bookkeeping update of a BOOKKEEPING_ENTITIES record changing only its BOOKKEEPING_FIELDS. Unknown before/after
    data, another entity or another field: False."""
    if _STOP_SCOPE.get() is not None:
        return True
    changed = changed_fields(previous, data)
    if changed is None:
        return False
    scope = _TRANSITION_SCOPE.get()
    if scope is not None and entity_type in LIFECYCLE_ENTITIES and scope[0] == entity_type \
            and scope[1] is not None and scope[1] == entity_id and changed <= scope[2]:
        return True
    return entity_type in BOOKKEEPING_ENTITIES and changed <= BOOKKEEPING_FIELDS[entity_type]


def stop_audit_allowed(added: Any) -> bool:
    """True when the classes a write `added` are only the stop's own audit class and a stop transition is running."""
    return _STOP_SCOPE.get() is not None and bool(added) and set(added) <= STOP_AUDIT_CLASSES


def _named_classes(entity_type: str, data: Any) -> tuple[set[str], set[str]]:
    """(the classes a task record lists in `data_classes`, the record's own `data_class`) as named in `data`."""
    listed: set[str] = set()
    own: set[str] = set()
    if not isinstance(data, Mapping):
        return listed, own
    if entity_type == "task" and "data_classes" in data:
        v = data.get("data_classes")
        if isinstance(v, str):
            items: tuple = (v,)
        elif isinstance(v, (bytes, Mapping)) or v is None:
            items = ()
        else:
            try:
                items = tuple(v)
            except TypeError:
                items = ()
        listed = {c for c in items if isinstance(c, str)}
    if isinstance(data.get("data_class"), str):
        own = {data["data_class"]}
    return listed, own


def data_refusal(entity_type: str, data: Mapping[str, Any], previous_state: str | None, phase: int,
                 actor: Mapping[str, Any] | None = None, previous: Mapping[str, Any] | None = None,
                 entity_id: str | None = None) -> str | None:
    """The engine's write-time part of the phase data rule (every write, through asmh.core.enablement.refusal).

    `previous`: the record's data as committed before this write (None: the write creates it). `entity_id`: the
    record written (a K2 transition's scope admits exactly its own entity).

    Checkpoint 28 cold review D1 (fail-safe direction of CP27-01): while the governance phase profile is unusable a
    write that ADMITS data into the state store is refused: one that creates a record naming a class, or adds a class
    the record did not name before (a task's `data_classes`, a record's `data_class`). A write that rewrites an
    existing record without adding a class (a suspension T07, a failure T10, a lease renewal, revocation or expiry, a
    cancellation, a checkpoint of the run's existing record) still commits when it is a K2 lifecycle record
    (LIFECYCLE_ENTITIES) or runs inside a stop transition (checkpoint 29 R1: a product record is not rewritten):
    it moves no new data class into the phase, and refusing it would leave a run that cannot be stopped (pre-fix: every write of a record naming any
    class was refused, so a RUNNING task could be neither suspended nor failed). What a profile problem must still
    stop is refused on its own routes: content stores (store_class_refusal), the model gateway
    (RoutedGateway._phase_floor), a runtime start or resume (ControlPlane.run_data_admission at the adapter manager's
    admission port) and every tool call of the run (its permission decision, ControlPlane.run_permissions). With the
    verified profile every named class is checked as before, on every write."""
    listed, own = _named_classes(entity_type, data)
    before_listed, before_own = _named_classes(entity_type, previous) if previous is not None else (set(), set())
    # checkpoint 30: the classes the record named BEFORE count too, so a rewrite that drops its class is checked
    problem = phase_profile_problem() if (listed or own or before_listed or before_own) else None
    if problem is not None:
        added = sorted((listed - before_listed) | (own - before_own)) if previous is not None \
            else sorted(listed | own)
        if added and not stop_audit_allowed(added):
            what = "task" if entity_type == "task" and (listed - before_listed) else f"{entity_type} write"
            return (f"{what} refused: data classified {', '.join(added)} cannot be admitted in runtime phase {phase}: "
                    f"no class is admitted while the governance phase profile is unusable (CR-0029, fail closed; a "
                    f"write that adds no class to an existing record still commits): {problem}")
        if not added and not rewrite_allowed(entity_type, entity_id, previous, data):   # checkpoint 29 R1 / 30
            changed = changed_fields(previous, data)
            named = ', '.join(sorted(listed | own | before_listed | before_own))
            return (f"{entity_type} write refused: an existing record classified {named} is not rewritten in "
                    f"runtime phase {phase} while the governance phase profile is unusable (CR-0029, fail closed; "
                    f"fields {', '.join(sorted(changed)) if changed is not None else 'unknown'}): only a K2 "
                    f"transition's own write of its entity with the fields its machinery wrote, the stop or cleanup "
                    f"bookkeeping fields of a {', '.join(sorted(BOOKKEEPING_ENTITIES))} record and a stop "
                    f"transition's own writes commit: {problem}")
    else:
        if entity_type == "task" and "data_classes" in data:
            why = class_refusal(data.get("data_classes"), phase)
            if why:
                return why
        if own:
            why = class_refusal(data["data_class"], phase)  # R3-a: the state store, whatever its protection
            if why:
                return f"{entity_type} write refused: {why}"
    if entity_type == f"record:{ADMISSION_RECORD}":
        if previous_state is not None:
            return "a data admission is written once (record:data_admission): it is never rewritten"
        why = provenance_refusal(data.get("provenance"), phase)
        if why:
            return why
        st = data.get("statement")
        if not isinstance(st, Mapping) or not isinstance(st.get("body"), Mapping) \
                or not isinstance(st.get("signature"), str) or not st.get("signature"):
            return ("a project's data admission carries the owner's signed data-admission statement (CR-0029): an "
                    "unsigned record is refused")
        if actor is not None and (not isinstance(actor, Mapping) or actor.get("kind") != "human"):
            return "a project's data admission is attested by a human owner only"
    return None
