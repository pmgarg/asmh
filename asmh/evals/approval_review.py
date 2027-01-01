"""The person's decision of every approval the evaluation operator leaves open, in an unattended trial.

The CR-0012 operator decides a closed list of approvals by a frozen rule. From phase 2 a run also asks a PERSON for the
design's requirement mapping, the architecture selection, the tests of the compiler's tier 1 obligations, library
compatibility reviews, constraint and trajectory reviews, escalations. An evaluation run has no person inside the process,
so this module carries each of those decisions in and out, in the pattern of :mod:`asmh.evals.source_review`:

* :class:`RunnerApprovalReviewer` is a conductor human port around another one (``op``). What ``op`` decides, it decides.
  What ``op`` leaves open, or decides and the guards refuse, is written as ``<review dir>/<approval id>/packet.json`` (the
  approval, what it binds, and the content under review as the controller's store holds it) and stays open until a signed ``decision.json`` lies beside it.
  The run ends AWAITING_HUMAN when nobody answers; a resumed run writes the same packet and reads the decision then.
* The person signs on their OWN machine (``tools/reviewer_cli.py approval-review``) after typing the phrase shown.
  Nothing here holds or makes a key.
* Every field of the packet is covered by the signature, `related` (the consultation or wait that names the approval) too, and
  the answer holds for the facts shown: did one of them change in the store since, it is refused and a new packet is written (E07-IR03).
* What is trusted: the owner-registered register of the protected governance ref (who may sign, in which role: an ACTIVE
  key), and this process's own packet, rebuilt from the store on every ask, never read back from the review directory. The
  directory is writable by whoever has the runner account, so nothing in it is believed: a decision counts only with a
  valid signature over exactly this approval, this binds digest and this packet. An altered packet (with or without a
  recomputed digest), an older decision, one for another approval or project, or an unregistered key is refused, moved
  aside with its reason, and the approval stays open.
* The decision is applied through B's approval service by the signer, with the signed item recorded in the same write;
  B's guards (role, separation of duties, current binds, expiry) judge it as any other. An approval that asks for
  acknowledged assumptions needs them named in the signed body.
* Some questions of the controller take a statement and no APPROVE or DENY (:data:`STATEMENTS`: what a regression scenario protects, the
  project's environments, the owner's word on an escalation they denied). The plane lists them (Statements.questions); each goes the same
  way, as a packet with its own verdicts and fields, and is applied by the call its API operation makes (CORE2-12).
* An approval whose role no registered key has (:func:`nobody_signs`) is named at once, with who is needed: no file can answer it.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.arch.api import DESIGN_RECORD, design_record_digest
from asmh.core.api import AsmhError, PolicyDenied, PreconditionFailed, ValidationError, documents, key_counts, record_digest, screen, thaw
from asmh.evals.feedback import FEEDBACK
from asmh.evals.open_requests import needless, put_otherwise
from asmh.evals.review_files import move_aside, placed, refuse_aside, settling, write_json_atomic
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, OWNER_APPROVER, SECURITY_APPROVER, LoadedCredential, ReviewerTrust
from asmh.evals.source_review import RunnerSourceReviewer, SourceReviewPort
from asmh.policy.api import binds_digest
from asmh.security.api import VIEW_RECORD
from asmh.verify.api import observation

PACKET_FORMAT, DECISION_FORMAT = "asmh-approval-review-packet/1", "asmh-approval-review/1"
PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "packet.json", "decision.json", "refused.txt"
METHODS = observation.SUBJECT
METHODS_SIGNERS = (INDEPENDENT_VERIFIER, OWNER_APPROVER)
VERDICTS = ("APPROVE", "DENY")
BODY_AT = "body_at"                      # on the runner's computer; the person reads it with asmh.verify.controller_reading
SIGNERS = {"reviewer": (INDEPENDENT_VERIFIER, OWNER_APPROVER), "owner": (OWNER_APPROVER,), "security_approver": (SECURITY_APPROVER,),
           "qa": (INDEPENDENT_VERIFIER, OWNER_APPROVER)}
# required role -> key roles. CR-0079: the security approver's key answers an ASK, never a change of the policy
SHOWN = ("id", "kind", "project_id", "subject", "scope", "binds", "binds_digest", "required_role", "created_by", "authors",
         "expires_at", "required_acknowledgements")
ELSEWHERE = {("REVIEW", "judged_review"), ("REVIEW", "requirement_review")}      # carried by their own signed channels
# the verification controller's service sees the signature itself (asmh/verify/controller_constraints.py, controller_gates.py); an artifact: a design's
SHOWN_ELSEWHERE = {"constraint": "constraint", "constraint_check": "constraint_check_request", "sign_in_review": "sign_in_review_request", "design_mapping": "design_compilation", "artifact": "design_compilation"}
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
# question kind -> verdict -> the fields the person states with it
STATEMENTS = {"REGRESSION_SCENARIO": {"ACCEPT": ("reason", "criterion", "obligation_id"), "REJECT": ("reason",), "SPEC_GAP": ("reason",),
                                      "NOT_A_DEFECT": ("reason", "basis")},
              "ENVIRONMENT_REGISTRY": {"STATE": ("environments",)}, "DENIED_ESCALATION": {"REOPEN": ("reason",)},
              "REPORTED_VULNERABILITY_TEST": {"STATE": ("obligation_id", "reason")}}
# every kind of a person's work that is no open approval -> how it is answered in the signing round: the item of tools/owner_round.py; or
# ENDS: only a change of the project itself answers it (the requirement change path), never a decision about a packet;
# API: no item of the round, the owner states it through K4 or the CLI (SW3-11), or signs an operation of its own (CR-0083);
# LATER: nobody's work, the run goes on when it can be read again. A kind that is not here is named at once: nobody waits for it in silence.
NEED_ROUTES = {
    "STAKEHOLDER_MAP": "stakeholder-map", "RESEARCH_SOURCES": "research-catalog", "CLAIM_CHECK": "claim-check", "QA_MANIFEST": "qa-manifest",
    "QA_REPLACEMENT": "qa-replacement", "OWNER_QUESTION": "owner-question", "DEFECT_TICKET": "defect-ticket", "UNCERTAIN_CHARGE": "unclear-charge",
    "TASK_BUDGET": "task-budget", "PROTECTED_TEST": "protected-test", "STAGE_WORK_REFUSED": "approval-review",          # with the ESCALATION of its task, which it explains
    "OWNER_DENIED_ESCALATION": "approval-review",                                   # as DENIED_ESCALATION, a question of Statements.questions
    "VERIFIER_CAPABILITY_GAP_OWNER_CHANGE": "ENDS", "VERIFIER_CAPABILITY_GAP_UNDECIDED": "ENDS", "RESEARCH_SOURCE_DENIED": "ENDS",
    "REQUIREMENT_REVIEW_REVOKED": "ENDS", "OWNER_DENIED_STOP": "ENDS", "OWNER_DENIED_QUESTION": "ENDS",      # the last two: the owner's no was the answer
    "REFUSED_CONSTRAINT": "ENDS",                                                   # SW3-05: no agent writes requirements any more
    "INTENT_MISMATCH": "API", "OWNER_CHANGE_REFUSED": "API", "OWNER_CHANGE_REVIEW_LAPSED": "API",
    "PROJECT_ON_HOLD": "API",                                                       # V-ZAE-05: whoever holds it releases it (K4 release-hold)
    "QA_SIGNER_REGISTER": "LATER", "NEED_UNREADABLE": "LATER"}
SCOPE_CHANGES = frozenset(k for k, way in NEED_ROUTES.items() if way == "ENDS")
STATED_BY_API = frozenset(k for k, way in NEED_ROUTES.items() if way == "API")
EFFECTS = {("ESCALATION", "task"): "APPROVE lets the stopped task go on, as you: a failed one is reopened with a new attempt "
           "budget, a suspended one is resumed; DENY leaves it stopped",
           ("ESCALATION", "persistent_wait"): "when the reason says what GRANT and DENY do, APPROVE is GRANT; else "
           "APPROVE releases what waits for one more bounded round and DENY keeps it held",
           ("REVIEW", "design_mapping"): "APPROVE confirms that the interfaces of this design realise the criteria they name; DENY opens a "
           "design task that gets your reason, and what was built is revised with the design",
           ("REVIEW", "sign_in_review"): "APPROVE says that no interface of this release needs a sign-in, a permission or any other proof of who is asking; DENY, also when "
           "you cannot tell, keeps the release open until the product or its sources change",
           ("REGRESSION_SCENARIO", "regression_scenario"): "ACCEPT makes the check that found this defect a protected test of the criterion and "
           "obligation you name; REJECT asks for no test (say why); SPEC_GAP says that no requirement covers it; NOT_A_DEFECT says that the product is right (for a "
           "crash, a server error or lost data only the owner): the finding stays on record and stops no build of this design version",
           ("ENVIRONMENT_REGISTRY", "environment_registry"): "STATE records the project's environments; with no production environment: "
           '[{"name": "production", "kind": "PRODUCTION", "production": "NONE"}]',
           ("REPORTED_VULNERABILITY_TEST", "reported_vulnerability_test"): "STATE says, as you in the role qa, that the protected tests of the obligation you name "
           "show that this reported vulnerability is gone; the item then closes when they pass on the release that serves",
           ("DENIED_ESCALATION", "denied_escalation"): "you denied this escalation, so the run stays held; REOPEN lets it try again from the "
           "start. Leave it unsigned to keep it held",
           ("REVIEW", METHODS): "APPROVE confirms, criterion by criterion, that the check named for it can show what the criterion means, without "
           "anything that this check cannot do. Not sure about one is DENY: nothing is built, and the design (or the requirement) is revised with "
           "your words. An APPROVE gives the verifier no ability that it does not have"}
BUDGET_STOPS = ("BUDGET_EXHAUSTED", "budget.exhausted")
BOUND = ("project_id", "approval_id", "binds_digest")


def _effect(approval: Mapping[str, Any], content: Mapping[str, Any]) -> str:
    """What APPROVE and DENY of this approval do, said for the case at hand."""
    kind, stype = approval.get("kind"), (approval.get("subject") or {}).get("type")
    task = content.get(f"task/{(approval.get('subject') or {}).get('id')}") or {}
    if (kind, stype) == ("ESCALATION", "task") and task.get("suspension_reason") in BUDGET_STOPS:
        return ("this task stopped because its budget is spent. APPROVE alone does not let it go on: its budget has to be raised first "
                "(an owner operation); DENY leaves it stopped")
    if kind == "RISK_ACCEPTANCE" and f"architecture_decision/{(approval.get('subject') or {}).get('id')}" in {k.removeprefix("record:") for k in content}:
        return ("APPROVE accepts what `unresolved_limitations` of this architecture decision leaves open, so that the decision counts; DENY refuses "
                "the decision, and the design work decides the question again with your reason")
    return EFFECTS.get((kind, stype), "")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def packet_digest(packet: Mapping[str, Any]) -> str:
    """Over every field of the packet: the person decides on what is shown, so nothing is shown that the signature leaves out (E07-IR03)."""
    return record_digest(dict(packet))


def _facts(packet: Mapping[str, Any]) -> dict[str, Any]:
    """{name: value} of what a packet shows, one line for every record in it."""
    return {name: v for k, part in packet.items() for name, v in (
        ((f"{k}.{i}", x) for i, x in part.items()) if isinstance(part, Mapping) else ((k, part),))}


def confirmation_phrase(body: Mapping[str, Any]) -> str:
    return f"{body['verdict']} " + record_digest(dict(body)).split(":", 1)[1][:16]


def signer_roles(packet: Mapping[str, Any]) -> tuple[str, ...]:
    a = packet.get("approval") or {}
    if a.get("required_role") == "security_approver" and a.get("kind") != "ASK":
        return ()
    return SIGNERS.get(str(a.get("required_role")), ())


def verdicts_of(packet: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """What the person can answer to this packet, and the fields each answer states."""
    return STATEMENTS.get(str((packet.get("approval") or {}).get("kind")), dict.fromkeys(VERDICTS, ()))


def nobody_signs(packet: Mapping[str, Any]) -> str:
    """Who is needed when no key role may sign this approval ('' = somebody can). Said at once: waiting for a file would never end."""
    held = packet.get("registered_roles")                       # the key roles somebody holds in the run's reviewer register
    if any(held is None or r in held for r in signer_roles(packet)):
        return ""
    a = packet.get("approval") or {}
    return (f"nobody can sign {a.get('kind')} {packet.get('approval_id')} here: it asks for the role {a.get('required_role')}, and no key of the "
            f"reviewer register acts in it. Needed: a person with that role and an ACTIVE key {list(signer_roles(packet)) or 'for it'} that has not expired in the "
            "register" + (", whose entry and the owner's name two different persons" if a.get("required_role") == "security_approver" else "") + " (CR-0079)")


def _problem(packet: Mapping[str, Any], body: Mapping[str, Any]) -> str | None:
    can = verdicts_of(packet)
    if body.get("verdict") not in can:
        return f"one verdict of {'/'.join(can)} is needed"
    need, said = can[body["verdict"]], body.get("statement") or {}
    if not isinstance(said, Mapping) or set(said) != set(need) or not all(said.values()):
        return f"{body['verdict']} states exactly {list(need)}"
    if "criterion" in need and {k: said[k] for k in ("criterion", "obligation_id")} not in list((packet.get("content") or {}).get("bindings") or ()):
        return "the criterion and obligation are none of the packet's bindings"
    if "obligation_id" in need and "criterion" not in need and {"obligation_id": said["obligation_id"]} not in list((packet.get("content") or {}).get("bindings") or ()):
        return "the obligation is none of the packet's bindings"
    if "basis" in need:
        n = (packet.get("content") or {}).get("no_defect") or {}
        if not n.get("possible"):
            return f"this cannot be called no defect: {n.get('why_not')}"
        if said["basis"] not in [b["ref"] for b in n["bases"]]:
            return "the basis is no criterion or interface the packet names"
    if body["verdict"] == "APPROVE":
        if not packet.get("content"):
            return "the packet shows no content of what is under review: it can only be denied"
        need = set((packet.get("approval") or {}).get("required_acknowledgements") or ())
        missing = sorted(need - set(body.get("acknowledged_assumptions") or ()))
        if missing:
            return f"approving needs these assumptions acknowledged: {missing}"
    return None


def methods_of(packet: Mapping[str, Any]) -> dict | None:
    """The table of a question how each criterion is verified (None: another question), checked against what the approval binds and asks."""
    a = packet.get("approval") or {}
    subj = a.get("subject") or {}
    if subj.get("type") != METHODS:
        return None
    t = ((packet.get("content") or {}).get(f"record:{observation.RECORD}/{subj.get('id')}") or {}).get("table")
    if not isinstance(t, Mapping) or (a.get("binds") or {}).get("artifact_digests") != [observation.table_digest(t)] \
            or sorted(a.get("required_acknowledgements") or ()) != sorted(observation.acknowledgements(t)):
        raise ValidationError("the packet does not hold the table that its approval binds: nothing to sign; the run has to ask again")
    return dict(t)


def decision_body(packet: Mapping[str, Any], verdict: str, *, identity: str, role: str, key_id: str, notes: str = "",
                  acknowledged: Any = (), reviewed_at: str | None = None, statement: Mapping[str, Any] | None = None) -> dict:
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not an approval review packet")
    methods_of(packet)
    if role not in signer_roles(packet):
        raise PolicyDenied(f"this approval is signed with a key in one of {list(signer_roles(packet))}, not {role}")
    body = {"format": DECISION_FORMAT, "packet_digest": packet_digest(packet), **{k: packet[k] for k in BOUND},
            "verdict": str(verdict), "acknowledged_assumptions": sorted({str(x) for x in acknowledged}),
            "notes": str(notes)[:2000], "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "reviewed_at": reviewed_at or _now(), **({"statement": thaw(dict(statement))} if statement else {})}
    if why := _problem(packet, body):
        raise ValidationError(why)
    return body


def sign_decision(body: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str]) -> dict:
    """Signed after the person typed the exact phrase shown with the decision."""
    r = body.get("reviewer") or {}
    if body.get("format") != DECISION_FORMAT or \
            (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise PolicyDenied("not an approval decision of this credential")
    phrase = confirmation_phrase(body)
    shown = screen.marked(body)                                              # what is signed stays as it is
    typed = confirm(f"Decision of approval {shown['approval_id']} (project {shown['project_id']})\n  verdict {shown['verdict']}\n"
                    + (f"  you state {json.dumps(shown['statement'], sort_keys=True)}\n" if shown.get("statement") else "") +
                    f"  binds {shown['binds_digest']}\n  packet {shown['packet_digest']}\n"
                    f"Signer {credential.identity} ({credential.role}, {credential.key_id})\n\nType exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the reviewer did not confirm this exact decision; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def verify_decision(decision: Any, packet: Mapping[str, Any], trust: ReviewerTrust) -> dict:
    """The body of a decision validly signed, by an ACTIVE key in a role this approval takes, for exactly this packet."""
    if not isinstance(decision, Mapping) or not isinstance(decision.get("body"), Mapping):
        raise ValidationError("not a signed approval decision")
    body = dict(decision["body"])
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not an approval decision")
    if body.get("packet_digest") != packet_digest(packet) or any(body.get(k) != packet.get(k) for k in BOUND):
        raise PolicyDenied("the decision answers another packet, approval or content")
    if why := _problem(packet, body):
        raise ValidationError(why)
    if (decision.get("confirmation") or {}).get("phrase") != confirmation_phrase(body):
        raise PolicyDenied("the decision has no confirmation for its exact content")
    r = body.get("reviewer") or {}
    if r.get("role") not in signer_roles(packet):
        raise PolicyDenied(f"this approval is signed with a key in one of {list(signer_roles(packet))}")
    trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, decision.get("signature"),
                 "approval review")
    if r["role"] == SECURITY_APPROVER and (why := trust.register.security_approver_problem(str(r["identity"]))):
        raise PolicyDenied(why)
    return body


def no_defect_decision(proof: Any, trust: ReviewerTrust, *, project_id: str, scenario: str) -> tuple[dict, str]:
    """(what the person was shown of the finding: its observations and the versions the decision holds for, the role of the key) of a signed decision
    that one finding is no defect (CR-0077), checked from its packet and signature alone. Raises when it is none for this project and finding."""
    if not isinstance(proof, Mapping) or not isinstance(proof.get("packet"), Mapping):
        raise ValidationError("there is no signed decision with its packet")
    packet = thaw(dict(proof["packet"]))
    body = verify_decision(proof.get("decision"), packet, trust)
    asked = re.sub(r"-again-[0-9]+\Z", "", str(body["approval_id"]))        # asked again after its binding left: the same finding (V-P2-02)
    if (body["verdict"], packet["approval"].get("kind"), body["project_id"], asked, packet["content"].get("id")) != (
            "NOT_A_DEFECT", "REGRESSION_SCENARIO", project_id, scenario, scenario):
        raise PolicyDenied("the signed decision is about something else")
    return dict(packet["content"]["no_defect"]), str(body["reviewer"]["role"])


def design_decision(proof: Any, trust: ReviewerTrust, *, project_id: str) -> dict:
    """{id, digest, reviewed_at, obligations} of the design that a person approved with their signature (CR-0077), checked from the packet and
    signature alone: the digest is computed from the design they were shown. Raises when it is no such approval of this project."""
    if not isinstance(proof, Mapping) or not isinstance(proof.get("packet"), Mapping):
        raise ValidationError("there is no signed review of the design in force")
    packet = thaw(dict(proof["packet"]))
    body = verify_decision(proof.get("decision"), packet, trust)
    shown = designs_shown(packet)
    if (body["verdict"], packet["approval"].get("kind"), body["project_id"], len(shown)) != ("APPROVE", "REVIEW", project_id, 1):
        raise PolicyDenied("the signed review approves no design of this project")
    (rid, data), = shown.items()
    digest = design_record_digest(data)
    if data.get("project_id") != project_id or packet["binds_digest"] != binds_digest({"artifact_digests": [digest]}):
        raise PolicyDenied("the signed review is of another content than the design in its packet")
    return {"id": rid, "digest": digest, "reviewed_at": str(body["reviewed_at"]),
            "obligations": sorted(str(o["id"]) for o in (data.get("content") or {}).get("test_obligations") or ())}


def designs_shown(packet: Mapping[str, Any]) -> dict[str, Mapping]:
    """{id: design record} of the design a REVIEW packet is about."""
    a = packet.get("approval") or {}
    rid = str((a.get("subject") or {}).get("id"))
    data = (packet.get("content") or {}).get(f"{DESIGN_RECORD}/{rid}")
    return {rid: data} if a.get("kind") == "REVIEW" and isinstance(data, Mapping) else {}


def _body_for_the_person(store: Any, handle: str, purpose: str, asked: Iterable[str]) -> dict[str, str]:
    """The body of the test, or where it lies when the bodies are the verification controller's (owner decision I): its service writes it
    where root alone reads it, and the packet, which this account keeps, binds it by ``body_digest``. `asked`: the other tests that wait for
    a person's review now, whose files stay."""
    write = getattr(store, "review_bodies", None)
    return {"body": store.read_body(CONTROLLER, handle, purpose=purpose).decode("utf-8", "replace")} if write is None \
        else {BODY_AT: write(handles=sorted({handle, *asked}))[handle]}


def content_of(store: Any, protected_store_of: Callable[[str], Any] | None, approval: Mapping[str, Any],
               asked: Iterable[str] = ()) -> tuple[dict, dict]:
    """(what is under review, as committed: every record of the subject's id and a protected test's body with the controller's
    analysis of it; what else names this approval: the consultation or wait an escalation belongs to)."""
    subj, pid = dict(approval.get("subject") or {}), approval.get("project_id")
    out: dict = {}
    related: dict = {}
    with store.read() as u:
        for p in u.projections.list():
            if p.entity_type in ("approval", f"record:{FEEDBACK}"):        # C17.9: feedback decides nothing, so no reviewer is shown it either
                continue
            data = thaw(p.data)
            named = p.entity_id == subj.get("id") or (           # a dependency view: the approval names its digest
                p.entity_type == VIEW_RECORD and record_digest(data.get("view") or {}) == subj.get("id"))
            if named and data.get("project_id") in (None, pid):
                if subj.get("type") == METHODS and p.entity_type != f"record:{observation.RECORD}":
                    continue                                 # the table names the design by its digest; the person judges the table
                out[f"{p.entity_type}/{p.entity_id}"] = data
            elif p.entity_type == f"record:{observation.SIGNED}":    # an answer to it that was kept (`_keep`) is no fact that the person judges
                continue
            elif data.get("project_id") == pid and str(approval["id"]) in json.dumps(data, default=str):
                related[f"{p.entity_type}/{p.entity_id}"] = data
    if subj.get("type") == "protected_test" and protected_store_of is not None:
        s, purpose = protected_store_of(pid), "a person's review of the approval (approval_review)"
        if s is not None:
            facts = s.review_facts(CONTROLLER, subj["id"], purpose=purpose)
            out[f"protected_test/{subj['id']}"] = {
                **{k: facts.get(k) for k in ("obligation_id", "criterion", "mode", "requirement", "body_digest", "analysis",
                                             "vacuity", "authored_by")},
                **_body_for_the_person(s, subj["id"], purpose, asked)}
            with store.read() as u:
                q = u.projections.get("requirement", str((facts.get("requirement") or {}).get("id")))
            for c in (thaw(q.data).get("acceptance_criteria") or ()) if q is not None else ():
                if c.get("id") == facts.get("criterion"):
                    out[f"criterion/{c['id']}"] = dict(c)
    return out, related


class ApprovalReviewPort(SourceReviewPort):
    """The runner's human ports of a trial: the person's source review, then every approval the operator leaves open.
    An OWNER_APPROVER key acts as owner and reviewer, an INDEPENDENT_VERIFIER key as reviewer, a SECURITY_APPROVER key as security approver
    (the trusted register)."""

    decides_approvals = True

    def __init__(self, review_dir: Any, trust: ReviewerTrust, *, log: Callable[[str], None] = print):
        super().__init__(review_dir, trust, log=log)
        for e in trust.register.entries:
            if e["role"] == OWNER_APPROVER and key_counts(e):
                self.principals[str(e["identity"])] = {"kind": "human", "roles": ["owner", "reviewer"]}
        for e in trust.register.entries:                        # CR-0079: a person who may also hold an INDEPENDENT_VERIFIER key, never the owner's
            if e["role"] == SECURITY_APPROVER and (why := trust.register.security_approver_problem(str(e["identity"]))):
                log(f"no answer as security approver: {why}")
            elif e["role"] == SECURITY_APPROVER:
                have = self.principals.setdefault(str(e["identity"]), {"kind": "human", "roles": []})
                have["roles"] = sorted({*have["roles"], "security_approver"})

    def __call__(self, p: Any, op: Any) -> RunnerSourceReviewer:
        inner = RunnerApprovalReviewer(p, op, self.review_dir / "approvals", self.trust, log=self.log)
        port = RunnerSourceReviewer(p, inner, self.review_dir, self.trust, log=self.log)
        port.approvals, port.settle, port.unanswerable = inner, inner.settle, inner.unanswerable
        return port


class RunnerApprovalReviewer:
    """See the module text. `p`: the platform (store, control plane); `op`: the port asked first."""

    reask_open = True

    def __init__(self, p: Any, op: Any, review_dir: Any, trust: ReviewerTrust, *, log: Callable[[str], None] = print):
        self.p, self.op, self.dir, self.trust, self.log = p, op, Path(review_dir), trust, log
        self.decided: list[dict] = []
        self.refused: list[dict] = []
        self._packets: dict[str, dict] = {}
        self._left: set[tuple[str, str]] = set()
        self._bodies: dict[str, Any] = {}                       # project -> the tests whose bodies its service was last asked for

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__dict__["op"], name)

    def _statements(self) -> Any:
        return getattr(getattr(self.p.cp, "phase2", None), "statements", None)

    def waiting(self) -> list[dict]:
        """The packets still open, each with what the person runs."""
        with self.p.store.read() as u:
            live = {a.entity_id for a in u.projections.list("approval") if a.state == "REQUESTED"}
        st = self._statements()
        live |= {q["id"] for pid in {k["project_id"] for k in self._packets.values()} for q in (st.questions(pid) if st is not None else ())}
        return [{"approval": i, "kind": k["approval"].get("kind"), "subject": k["approval"].get("subject"),
                 "required_role": k["approval"].get("required_role"), "signer_roles": [] if nobody_signs(k) else list(signer_roles(k)),
                 "packet": str(self.dir / i / PACKET_FILE), "sign": nobody_signs(k) or self._command(self.dir / i)}
                for i, k in sorted(self._packets.items()) if i in live]

    def unanswerable(self, item: Mapping[str, Any]) -> str:
        """Who or what is needed for one of the conductor's pending items that no signed file can answer ('' = one can): the conductor
        does not wait for these."""
        if item.get("kind") in SCOPE_CHANGES:
            return f"{item['kind']}: {item.get('action')}. No signature answers this: the project's requirements or its review have to change"
        if item.get("kind") in STATED_BY_API or "approval" not in item and item.get("kind") not in NEED_ROUTES:
            return f"{item['kind']}: {item.get('action')}. The signing round has no item for this; the run is resumed after it"
        if item.get("kind") == "STAGE_WORK_REFUSED":           # it only tells what the task's escalation is about: answered with that one
            with self.p.store.read() as u:
                asked = any(a.state == "REQUESTED" and a.data.get("kind") == "ESCALATION" and thaw(a.data.get("subject")) == {
                    "type": "task", "id": item.get("task")} for a in u.projections.list("approval"))
            return "" if asked else f"{item['kind']}: {item.get('refused')}. The owner's no to its escalation stands: the requirement behind it has to change"
        return next((w["sign"] for w in self.waiting() if w["approval"] == item.get("approval") and not w["signer_roles"]), "")

    @staticmethod
    def _command(d: Path) -> str:
        return (f"copy {d / PACKET_FILE} to your own machine; there: python tools/reviewer_cli.py approval-review --packet "
                f"{PACKET_FILE} --credential-file <your key> --out {DECISION_FILE}; copy only {DECISION_FILE} back to {d}")

    def decide(self, a: Mapping[str, Any]):
        a, key = thaw(a), (str(a["id"]), str(a.get("binds_digest")))
        if key not in self._left:           # asked once per content: the operator logs and decides each ask once
            d = self.op.decide(a)
            self._left.add(key)             # also when it answers: asked again with this content still open, the guards
            if d is not None:               # refused its answer, so the approval is the person's
                return d
        if (a.get("kind"), (a.get("subject") or {}).get("type")) in ELSEWHERE:
            return None
        if self._not_a_packet(a):
            return None
        st = self._statements()
        if st is not None and st.answers(a):
            return None                                         # its answer is a statement: `settle` puts the question
        self._take(a, self._packet(a), self._apply)
        return None                                             # applied there, with the signed item, not by the conductor

    def _not_a_packet(self, a: Mapping[str, Any]) -> bool:
        pid = str(a.get("project_id"))
        return put_otherwise(self.p.cp, pid, a) or a["id"] in needless(self.p.cp, pid)

    def _withdraw_packets(self, project_id: str) -> None:
        """V-SEE-03: a packet nobody has answered, whose approval or question is not open any more (decided elsewhere, run out, the
        subject changed) or is put as a question now, is taken away: the owner's round offers every packet it finds."""
        with self.p.store.read() as u:
            live = {a.entity_id: {**thaw(a.data), "id": a.entity_id} for a in u.projections.list("approval") if a.state == "REQUESTED"}
        live = {i for i, a in live.items() if not self._not_a_packet(a)}
        st = self._statements()
        live |= {q["id"] for q in (st.questions(project_id) if st is not None else ())}
        for f in sorted(self.dir.glob(f"*/{PACKET_FILE}")) if self.dir.is_dir() else ():
            if f.parent.name in live or (f.parent / DECISION_FILE).exists() or any(f.parent.glob(f"{DECISION_FILE}.applied-*")):
                continue
            try:
                of = documents.read(f, "approval packet").get("project_id")
            except ValidationError as e:                        # this process's own copy: it is written again when its approval is asked for
                self.log(f"{e}: taken away")
                of = project_id
            if of == project_id:
                f.unlink()
                self._packets.pop(f.parent.name, None)

    def _asked_tests(self, project_id: str) -> list[str]:
        """The protected tests whose own review waits for a person now, as a packet here or as the owner's operation (CR-0093)."""
        reviews = getattr(self.p.cp, "test_reviews", None)
        return sorted({str(w["subject"]["id"]) for w in self.waiting() if (w["subject"] or {}).get("type") == "protected_test"
                       and self._packets[w["approval"]]["project_id"] == project_id} | set(reviews.unread(project_id) if reviews is not None else ()))

    def _bodies_of_the_asked(self, project_id: str) -> None:
        """Of the tests that lie unsealed in the verification controller's service those stay that are still asked about: written again after
        the owner took back a revocation, gone once answered."""
        asked = self._asked_tests(project_id)
        if not asked and self._bodies.get(project_id) == []:
            return
        try:
            store = (getattr(self.p.cp, "protected_store_of", None) or (lambda _p: None))(project_id)
            write = getattr(store, "review_bodies", None)
            if write is not None:
                write(handles=asked)
            self._bodies[project_id] = asked
        except AsmhError as e:                                  # revoked, or no service now: asked again at the next look, told once
            if self._bodies.get(project_id) != (why := f"{type(e).__name__}: {e}"):
                self.log(f"the protected tests that wait for a person's review cannot be read now: {why}")
            self._bodies[project_id] = why

    def _take(self, a: Mapping[str, Any], packet: Mapping[str, Any], apply: Callable[[Mapping, Mapping, Mapping], None],
              content: Mapping[str, Any] | None = None) -> bool:
        """Read the signed answer to `packet`, if there is one, and apply it. True: applied now."""
        f = self.dir / a["id"] / DECISION_FILE
        got = placed(f, self.log)
        if got is None:
            return False
        raw, mtime = got
        try:
            signed = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            if not settling(f, raw, mtime):
                self._refuse(a["id"], f, raw, "ValidationError: the decision file is not complete JSON")
            return False
        try:
            now = self._shown(a, content)
        except AsmhError as exc:                                # the store or its service cannot be read now: the answer stays where it lies
            self.log(f"approval {a['id']}: its decision is read when the facts can be ({type(exc).__name__}: {exc})")
            return False
        try:
            body = verify_decision(signed, packet, self.trust)
            self._as_shown(a, packet, now)
            of = a.get("subject") or {}
            if f"record:{SHOWN_ELSEWHERE.get(of.get('type'))}/{of.get('id')}" in (packet.get("content") or {}):
                self.p.cp.approvals.keep_signed(packet, signed)
            if body["verdict"] == "APPROVE" and methods_of(packet) is not None:
                self._keep(a, packet, signed)
            apply(a, body, {"packet": dict(packet), "decision": signed})
        except (AsmhError, KeyError, TypeError) as exc:
            with self.p.store.read() as u:
                cur = u.projections.get("approval", a["id"])
            if cur is not None and cur.state in ("GRANTED", "DENIED"):
                return False                                    # decided meanwhile: nothing to refuse, nothing twice
            self._refuse(a["id"], f, raw, f"{type(exc).__name__}: {exc}")
            self._packet(a, content)
            return False
        self.decided.append({"approval": a["id"], "kind": a.get("kind"), "verdict": body["verdict"],
                             "reviewer": body["reviewer"]["identity"]})
        move_aside(f, raw, "applied")
        self.log(f"approval {a['id']}: {body['verdict']} by {body['reviewer']['identity']}")
        return True

    def _questions(self, project_id: str) -> list[str]:
        """The questions a statement answers: their packets, and the signed answers that lie beside them."""
        st, out = self._statements(), []
        for q in st.questions(project_id) if st is not None else ():
            content = json.loads(json.dumps(q["content"], default=str))
            a = {"id": q["id"], "kind": q["kind"], "project_id": project_id, "subject": {"type": q["kind"].lower(), "id": q["id"]},
                 "required_role": q["role"], "binds_digest": record_digest({"kind": q["kind"], "id": q["id"], "content": content})}

            def apply(_a: Mapping, body: Mapping, proof: Mapping, q: Mapping = q) -> None:
                said = dict(body["statement"])
                if "reason" in said:                            # the plane's record of the answer names the signed file it came from
                    said["reason"] = f"{said['reason']} (signed decision {record_digest(dict(body))})"
                if q["kind"] == "REGRESSION_SCENARIO":
                    said["decision"] = body["verdict"]
                st.answer(project_id, q, said, {"kind": "human", "id": str(body["reviewer"]["identity"])}, signed=record_digest(dict(body)), proof=proof)
            if self._take(a, self._packet(a, content), apply, content):
                out.append(f"{q['kind']} {q['id']} answered: {self.decided[-1]['verdict']} by {self.decided[-1]['reviewer']}")
        return out

    def _keep(self, a: Mapping[str, Any], packet: Mapping[str, Any], signed: Mapping[str, Any]) -> None:
        """The signed yes itself, for the verification service, which takes nobody's word for it (asmh.verify.controller_approved.approve_methods)."""
        with self.p.store.read() as u:
            had = u.projections.get(f"record:{observation.SIGNED}", a["id"])
        body = {"project_id": packet["project_id"], "packet": dict(packet), "signed": dict(signed)}
        if had is None or thaw(had.data) != body:
            self.p.cp.engine.put_record("signed_verification_methods", a["id"], body, project_id=packet["project_id"], actor={"kind": "service", "id": "approval-review"},
                                        idempotency_key=f"signed-methods:{a['id']}:{record_digest(body)}", expected_version=0 if had is None else had.version)

    def _apply(self, a: Mapping[str, Any], body: Mapping[str, Any], proof: Mapping[str, Any]) -> None:
        who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
        item = {"decision": record_digest(dict(body)), "item": a["id"], "verdict": body["verdict"], "signer": who["id"],
                "format": DECISION_FORMAT, "packet": body["packet_digest"]}
        if body["verdict"] == "APPROVE":
            if (st := self._statements()) is not None and designs_shown(proof["packet"]):
                st.design_reviewed(str(a["project_id"]), proof)          # before the grant: no design is in force without what the service checks
            self.p.cp.approvals.grant(a["id"], who, str(a["binds_digest"]), decision=item,
                                      acknowledged_assumptions=body["acknowledged_assumptions"])
        else:
            self.p.cp.approvals.deny(a["id"], who, decision=item, notes=str(body.get("notes") or ""))    # CORE2-06: for the work that answers the no

    def settle(self, project_id: str) -> list[str]:
        """The owner's signed APPROVE of a FAILED_TERMINAL task's ESCALATION reopens the task (K2 T17, a human act no
        controller fires; the packet says so). Read from the committed approval, so a process lost between the grant and
        the reopen loses nothing; T17's own guard refuses a grant of an earlier failure.

        The project hold of a persistent wait ends by itself with the owner's answer (WaitBounds.release_holds)."""
        from asmh.core.api import Command
        with self.p.store.read() as u:
            tasks = {t.entity_id: t for t in u.projections.list("task")
                     if t.data.get("project_id") == project_id and t.state == "FAILED_TERMINAL"}
            asks = [a for a in u.projections.list("approval") if a.state == "GRANTED" and a.data.get("kind") == "ESCALATION"
                    and (a.data.get("decision_binding") or {}).get("format") == DECISION_FORMAT]
        out = self._questions(project_id)
        self._withdraw_packets(project_id)
        self._bodies_of_the_asked(project_id)
        for a in asks:
            subj, who = thaw(a.data.get("subject") or {}), thaw(a.data["approver"])
            t = tasks.get(subj.get("id")) if subj.get("type") == "task" else None
            if t is None:
                continue
            try:
                self.p.cp.engine.transition(Command("task", t.entity_id, "T17", t.version, who, f"approval-reopen:{a.entity_id}",
                                                    project_id))
                out.append(f"reopened {t.entity_id} by {who['id']} ({a.entity_id})")
            except PreconditionFailed:
                pass                                            # the grant answers an earlier failure of the task
        return out

    def _refuse(self, rid: str, f: Path, raw: bytes, msg: str) -> None:
        self.refused.append({"approval": rid, "reason": msg})
        refuse_aside(f, raw, msg, f.parent / REFUSAL_FILE)
        self.log(f"approval {rid}: decision REFUSED ({msg}); it stays open")

    def _as_shown(self, a: Mapping[str, Any], packet: Mapping[str, Any], now: Mapping[str, Any]) -> None:
        """E07-IR03: the answer holds for the facts the person was shown. Did the store change since (a reason, a count, what an approval of
        this kind would do), the signature is refused and the approval is put again with the facts of now."""
        if packet_digest(now) != packet_digest(packet):
            self._packets.pop(a["id"], None)                    # written again with the facts of now, by `_take` if it is still open
            changed = sorted(k for k in {*_facts(now), *_facts(packet)} if _facts(now).get(k) != _facts(packet).get(k))
            raise PolicyDenied(f"what was shown has changed since the packet was made ({', '.join(changed)}): read the new packet and sign that one")

    def _packet(self, a: Mapping[str, Any], content: Mapping[str, Any] | None = None) -> dict:
        """The packet of an approval, or of a question with the `content` the plane gave with it."""
        known = self._packets.get(a["id"])
        if known is not None and known["binds_digest"] == a.get("binds_digest"):
            return known
        return self._write(a, self._shown(a, content))

    def _shown(self, a: Mapping[str, Any], content: Mapping[str, Any] | None = None) -> dict:
        """The packet as the store has it now."""
        research = getattr(self.p.cp, "phase2_research", None)
        content, related = (dict(content), {}) if content is not None else content_of(
            self.p.store, getattr(self.p.cp, "protected_store_of", None), a, self._asked_tests(str(a.get("project_id"))))
        more, effect = research.review_content(str(a.get("project_id")), a) if research is not None else ({}, "")
        content.update(json.loads(json.dumps(more, default=str)))
        packet = {"format": PACKET_FORMAT, "effect": effect or _effect(a, content),
                  "project_id": str(a.get("project_id")), "approval_id": a["id"],
                  "binds_digest": str(a.get("binds_digest")), "approval": {k: a.get(k) for k in SHOWN},
                  "content": content, "related": related,
                  "registered_roles": sorted({e["role"] for e in self.trust.register.entries if key_counts(e) and (
                      e["role"] != SECURITY_APPROVER or not self.trust.register.security_approver_problem(str(e["identity"])))})}
        return json.loads(json.dumps(packet, default=str))

    def _write(self, a: Mapping[str, Any], packet: dict) -> dict:
        d = self.dir / a["id"]
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json_atomic(d / PACKET_FILE, packet)
        (d / PACKET_FILE).chmod(0o600)                          # it may hold a protected test body
        self._packets[a["id"]] = packet
        self.log(f"APPROVAL NEEDED: {a.get('kind')} {(a.get('subject') or {}).get('type')} {a['id']} (packet "
                 f"{packet_digest(packet)}); {nobody_signs(packet) or self._command(d)}")
        return packet


__all__ = ["ApprovalReviewPort", "BODY_AT", "DECISION_FORMAT", "METHODS_SIGNERS", "PACKET_FORMAT", "RunnerApprovalReviewer", "confirmation_phrase", "no_defect_decision",
           "content_of", "decision_body", "methods_of", "design_decision", "designs_shown", "nobody_signs", "packet_digest", "sign_decision", "signer_roles", "verdicts_of", "verify_decision"]
