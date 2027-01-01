"""The person's decision of every approval the evaluation operator leaves open, in an unattended trial.

E07 (31 Dec 2026): the paid run asked the owner eleven questions (ESCALATION) that nobody could answer while it ran. This carries each open
approval out as a packet and the owner's signed answer back in, in the pattern of :mod:`asmh.evals.source_review`; packet, signature and
folder are those of phase 2's module of the same name, so one signing round serves both (tools/owner_round.py there):

* :class:`RunnerApprovalReviewer` is a conductor human port around another one (``op``). What ``op`` decides, it decides. What ``op`` leaves
  open, or decides and the guards refuse, is written as ``<review dir>/<approval id>/packet.json`` (the approval, what it binds, and the
  content under review as the controller's store holds it) and stays open until a signed ``decision.json`` lies beside it.
* The person signs on their OWN machine (``tools/reviewer_cli.py approval-review``) after typing the phrase shown. Nothing here holds or
  makes a key.
* Every field of the packet is covered by the signature, `related` (the consultation or wait that names the approval) too, and
  the answer holds for the facts shown: did one of them change in the store since, it is refused and a new packet is written (E07-IR03).
* What is trusted: the owner-registered register of the protected governance ref (an ACTIVE key), and this process's own packet, rebuilt from
  the store on every ask, never read back from the review directory, which is writable by whoever has the runner account. A decision counts
  only with a valid signature over exactly this approval, this binds digest and this packet; every other one is refused, moved aside with its
  reason, and the approval stays open.
* The decision is applied through B's approval service by the signer, with the signed item recorded in the same write; B's guards (role,
  separation of duties, current binds, expiry) judge it as any other. What a yes sets going (a failed task reopened by K2 T17, a hold lifted,
  a design or requirements task) the plane does itself, from the committed answer.
* An approval whose role no registered key has (:func:`nobody_signs`) is named at once, with who is needed: no file can answer it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, documents, key_counts, record_digest, screen, thaw
from asmh.evals.open_requests import needless, put_otherwise
from asmh.evals.review_files import move_aside, placed, refuse_aside, settling, write_json_atomic
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, OWNER_APPROVER, SECURITY_APPROVER, LoadedCredential, ReviewerTrust
from asmh.evals.source_review import RunnerSourceReviewer, SourceReviewPort
from asmh.verify.api import observation

PACKET_FORMAT, DECISION_FORMAT = "asmh-approval-review-packet/1", "asmh-approval-review/1"
PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "packet.json", "decision.json", "refused.txt"
METHODS = observation.SUBJECT
METHODS_SIGNERS = (INDEPENDENT_VERIFIER, OWNER_APPROVER)
VERDICTS = ("APPROVE", "DENY")
SIGNERS = {"reviewer": (INDEPENDENT_VERIFIER, OWNER_APPROVER), "owner": (OWNER_APPROVER,), "security_approver": (SECURITY_APPROVER,)}
# required role -> key roles. CR-0079: the security approver's key answers an ASK, never a change of the policy
SHOWN = ("id", "kind", "project_id", "subject", "scope", "binds", "binds_digest", "required_role", "created_by", "authors",
         "expires_at", "required_acknowledgements")
ELSEWHERE = {("REVIEW", "judged_review"), ("REVIEW", "requirement_review")}      # carried by their own signed channels
EFFECTS = {("ESCALATION", "task"): "APPROVE lets the stopped task go on, as you: a failed one is reopened with a new attempt "
           "budget, a suspended one is resumed; DENY leaves it stopped",
           ("ESCALATION", "persistent_wait"): "when the reason says what GRANT and DENY do, APPROVE is GRANT; else "
           "APPROVE releases what waits for one more bounded round and DENY keeps it held",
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
    if body.get("verdict") not in VERDICTS:
        return f"one verdict of {'/'.join(VERDICTS)} is needed"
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
                  acknowledged: Any = (), reviewed_at: str | None = None) -> dict:
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not an approval review packet")
    methods_of(packet)
    if role not in signer_roles(packet):
        raise PolicyDenied(f"this approval is signed with a key in one of {list(signer_roles(packet))}, not {role}")
    body = {"format": DECISION_FORMAT, "packet_digest": packet_digest(packet), **{k: packet[k] for k in BOUND},
            "verdict": str(verdict), "acknowledged_assumptions": sorted({str(x) for x in acknowledged}),
            "notes": str(notes)[:2000], "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "reviewed_at": reviewed_at or _now()}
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


def content_of(store: Any, approval: Mapping[str, Any]) -> tuple[dict, dict]:
    """(what is under review, as committed: every record of the subject's id; what else names this approval: the consultation or wait an
    escalation belongs to). A protected test's body is not in it: its review has a way of its own (CR-0093)."""
    subj, pid = dict(approval.get("subject") or {}), approval.get("project_id")
    out: dict = {}
    related: dict = {}
    with store.read() as u:
        for p in u.projections.list():
            if p.entity_type == "approval":
                continue
            data = thaw(p.data)
            if p.entity_id == subj.get("id") and data.get("project_id") in (None, pid):
                if subj.get("type") == METHODS and p.entity_type != f"record:{observation.RECORD}":
                    continue                                 # the table names the design by its digest; the person judges the table
                out[f"{p.entity_type}/{p.entity_id}"] = data
            elif p.entity_type == f"record:{observation.SIGNED}":    # an answer to it that was kept (`_keep`) is no fact that the person judges
                continue
            elif data.get("project_id") == pid and str(approval["id"]) in json.dumps(data, default=str):
                related[f"{p.entity_type}/{p.entity_id}"] = data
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

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__dict__["op"], name)

    def waiting(self) -> list[dict]:
        """The packets still open, each with what the person runs."""
        with self.p.store.read() as u:
            live = {a.entity_id for a in u.projections.list("approval") if a.state == "REQUESTED"}
        return [{"approval": i, "kind": k["approval"].get("kind"), "subject": k["approval"].get("subject"),
                 "required_role": k["approval"].get("required_role"), "signer_roles": [] if nobody_signs(k) else list(signer_roles(k)),
                 "packet": str(self.dir / i / PACKET_FILE), "sign": nobody_signs(k) or self._command(self.dir / i)}
                for i, k in sorted(self._packets.items()) if i in live]

    def unanswerable(self, item: Mapping[str, Any]) -> str:
        """Who is needed for one of the conductor's pending items that no signed file can answer ('' = one can, or it has a way of its own): the
        conductor does not wait for these."""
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
        self._take(a, self._packet(a))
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

    def _take(self, a: Mapping[str, Any], packet: Mapping[str, Any]) -> bool:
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
            now = self._shown(a)
        except AsmhError as exc:                                # the store or its service cannot be read now: the answer stays where it lies
            self.log(f"approval {a['id']}: its decision is read when the facts can be ({type(exc).__name__}: {exc})")
            return False
        try:
            body = verify_decision(signed, packet, self.trust)
            self._as_shown(a, packet, now)
            if body["verdict"] == "APPROVE" and methods_of(packet) is not None:
                self._keep(a, packet, signed)
            self._apply(a, body)
        except (AsmhError, KeyError, TypeError) as exc:
            with self.p.store.read() as u:
                cur = u.projections.get("approval", a["id"])
            if cur is not None and cur.state in ("GRANTED", "DENIED"):
                return False                                    # decided meanwhile: nothing to refuse, nothing twice
            self._refuse(a["id"], f, raw, f"{type(exc).__name__}: {exc}")
            self._packet(a)
            return False
        self.decided.append({"approval": a["id"], "kind": a.get("kind"), "verdict": body["verdict"],
                             "reviewer": body["reviewer"]["identity"]})
        move_aside(f, raw, "applied")
        self.log(f"approval {a['id']}: {body['verdict']} by {body['reviewer']['identity']}")
        return True

    def _keep(self, a: Mapping[str, Any], packet: Mapping[str, Any], signed: Mapping[str, Any]) -> None:
        """The signed yes itself, for the verification service, which takes nobody's word for it (asmh.verify.controller_approved.approve_methods)."""
        with self.p.store.read() as u:
            had = u.projections.get(f"record:{observation.SIGNED}", a["id"])
        body = {"project_id": packet["project_id"], "packet": dict(packet), "signed": dict(signed)}
        if had is None or thaw(had.data) != body:
            self.p.cp.engine.put_record("signed_verification_methods", a["id"], body, project_id=packet["project_id"], actor={"kind": "service", "id": "approval-review"},
                                        idempotency_key=f"signed-methods:{a['id']}:{record_digest(body)}", expected_version=0 if had is None else had.version)

    def _apply(self, a: Mapping[str, Any], body: Mapping[str, Any]) -> None:
        who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
        item = {"decision": record_digest(dict(body)), "item": a["id"], "verdict": body["verdict"], "signer": who["id"],
                "format": DECISION_FORMAT, "packet": body["packet_digest"]}
        if body["verdict"] == "APPROVE":
            self.p.cp.approvals.grant(a["id"], who, str(a["binds_digest"]), decision=item,
                                      acknowledged_assumptions=body["acknowledged_assumptions"])
        else:
            self.p.cp.approvals.deny(a["id"], who, decision=item, notes=str(body.get("notes") or ""))    # CORE2-06: for the work that answers the no

    def settle(self, project_id: str) -> list[str]:
        """Once a round, before the approvals are asked: packets of what is not open any more go."""
        self._withdraw_packets(project_id)
        return []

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

    def _packet(self, a: Mapping[str, Any]) -> dict:
        known = self._packets.get(a["id"])
        if known is not None and known["binds_digest"] == a.get("binds_digest"):
            return known
        return self._write(a, self._shown(a))

    def _shown(self, a: Mapping[str, Any]) -> dict:
        """The packet as the store has it now."""
        content, related = content_of(self.p.store, a)
        packet = {"format": PACKET_FORMAT, "effect": _effect(a, content),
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
        (d / PACKET_FILE).chmod(0o600)
        self._packets[a["id"]] = packet
        self.log(f"APPROVAL NEEDED: {a.get('kind')} {(a.get('subject') or {}).get('type')} {a['id']} (packet "
                 f"{packet_digest(packet)}); {nobody_signs(packet) or self._command(d)}")
        return packet


__all__ = ["ApprovalReviewPort", "DECISION_FORMAT", "PACKET_FORMAT", "RunnerApprovalReviewer", "confirmation_phrase", "content_of", "decision_body", "methods_of",
           "nobody_signs", "packet_digest", "sign_decision", "signer_roles", "verify_decision"]
