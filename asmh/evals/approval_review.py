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
* `related` in the packet is context outside the signature: records that name the approval and keep changing.
* What is trusted: the owner-registered register of the protected governance ref (who may sign, in which role: an ACTIVE
  key), and this process's own packet, rebuilt from the store on every ask, never read back from the review directory. The
  directory is writable by whoever has the runner account, so nothing in it is believed: a decision counts only with a
  valid signature over exactly this approval, this binds digest and this packet. An altered packet (with or without a
  recomputed digest), an older decision, one for another approval or project, or an unregistered key is refused, moved
  aside with its reason, and the approval stays open.
* The decision is applied through B's approval service by the signer, with the signed item recorded in the same write;
  B's guards (role, separation of duties, current binds, expiry) judge it as any other. An approval that asks for
  acknowledged assumptions needs them named in the signed body.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Conflict, PolicyDenied, PreconditionFailed, ValidationError, record_digest, thaw
from asmh.evals.review_files import DECISION_SETTLE_S, move_aside, refuse_aside, write_json_atomic
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, OWNER_APPROVER, LoadedCredential, ReviewerTrust
from asmh.evals.source_review import RunnerSourceReviewer, SourceReviewPort
from asmh.security.api import VIEW_RECORD

PACKET_FORMAT, DECISION_FORMAT = "asmh-approval-review-packet/1", "asmh-approval-review/1"
PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "packet.json", "decision.json", "refused.txt"
VERDICTS = ("APPROVE", "DENY")
SIGNERS = {"reviewer": (INDEPENDENT_VERIFIER, OWNER_APPROVER), "owner": (OWNER_APPROVER,)}     # required role -> key roles
SHOWN = ("id", "kind", "project_id", "subject", "scope", "binds", "binds_digest", "required_role", "created_by", "authors",
         "expires_at", "required_acknowledgements")
ELSEWHERE = {("REVIEW", "judged_review"), ("REVIEW", "requirement_review")}      # carried by their own signed channels
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
EFFECTS = {("ESCALATION", "task"): "APPROVE reopens the failed task with a new attempt budget, as you; DENY leaves it failed",
           ("ESCALATION", "persistent_wait"): "APPROVE releases what waits for one more bounded round; DENY keeps it held"}
BOUND = ("project_id", "approval_id", "binds_digest")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def packet_digest(packet: Mapping[str, Any]) -> str:
    """Everything of the packet but `related` (context that keeps changing while the person reads)."""
    return record_digest({k: v for k, v in dict(packet).items() if k != "related"})


def confirmation_phrase(body: Mapping[str, Any]) -> str:
    return f"{body['verdict']} " + record_digest(dict(body)).split(":", 1)[1][:16]


def signer_roles(packet: Mapping[str, Any]) -> tuple[str, ...]:
    return SIGNERS.get(str((packet.get("approval") or {}).get("required_role")), ())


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


def decision_body(packet: Mapping[str, Any], verdict: str, *, identity: str, role: str, key_id: str, notes: str = "",
                  acknowledged: Any = (), reviewed_at: str | None = None) -> dict:
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not an approval review packet")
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
    typed = confirm(f"Decision of approval {body['approval_id']} (project {body['project_id']})\n  verdict {body['verdict']}\n"
                    f"  binds {body['binds_digest']}\n  packet {body['packet_digest']}\n"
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
    return body


def content_of(store: Any, protected_store_of: Callable[[str], Any] | None, approval: Mapping[str, Any]) -> tuple[dict, dict]:
    """(what is under review, as committed: every record of the subject's id and a protected test's body with the controller's
    analysis of it; what else names this approval: the consultation or wait an escalation belongs to)."""
    subj, pid = dict(approval.get("subject") or {}), approval.get("project_id")
    out: dict = {}
    related: dict = {}
    with store.read() as u:
        for p in u.projections.list():
            if p.entity_type == "approval":
                continue
            data = thaw(p.data)
            named = p.entity_id == subj.get("id") or (           # a dependency view: the approval names its digest
                p.entity_type == VIEW_RECORD and record_digest(data.get("view") or {}) == subj.get("id"))
            if named and data.get("project_id") in (None, pid):
                out[f"{p.entity_type}/{p.entity_id}"] = data
            elif data.get("project_id") == pid and str(approval["id"]) in json.dumps(data, default=str):
                related[f"{p.entity_type}/{p.entity_id}"] = data
    if subj.get("type") == "protected_test" and protected_store_of is not None:
        s, purpose = protected_store_of(pid), "a person's review of the approval (approval_review)"
        if s is not None:
            facts = s.review_facts(CONTROLLER, subj["id"], purpose=purpose)
            out[f"protected_test/{subj['id']}"] = {
                **{k: facts.get(k) for k in ("obligation_id", "criterion", "mode", "requirement", "body_digest", "analysis",
                                             "vacuity", "authored_by")},
                "body": s.read_body(CONTROLLER, subj["id"], purpose=purpose).decode("utf-8", "replace")}
            with store.read() as u:
                q = u.projections.get("requirement", str((facts.get("requirement") or {}).get("id")))
            for c in (thaw(q.data).get("acceptance_criteria") or ()) if q is not None else ():
                if c.get("id") == facts.get("criterion"):
                    out[f"criterion/{c['id']}"] = dict(c)
    return out, related


class ApprovalReviewPort(SourceReviewPort):
    """The runner's human ports of a trial: the person's source review, then every approval the operator leaves open.
    An OWNER_APPROVER key acts as owner and reviewer, an INDEPENDENT_VERIFIER key as reviewer (the trusted register)."""

    decides_approvals = True

    def __init__(self, review_dir: Any, trust: ReviewerTrust, *, log: Callable[[str], None] = print):
        super().__init__(review_dir, trust, log=log)
        for e in trust.register.entries:
            if e["role"] == OWNER_APPROVER and e["status"] == "ACTIVE":
                self.principals[str(e["identity"])] = {"kind": "human", "roles": ["owner", "reviewer"]}

    def __call__(self, p: Any, op: Any) -> RunnerSourceReviewer:
        inner = RunnerApprovalReviewer(p, op, self.review_dir / "approvals", self.trust, log=self.log)
        port = RunnerSourceReviewer(p, inner, self.review_dir, self.trust, log=self.log)
        port.approvals, port.settle = inner, inner.settle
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
        """The packets of approvals still open, each with what the person runs."""
        with self.p.store.read() as u:
            live = {a.entity_id for a in u.projections.list("approval") if a.state == "REQUESTED"}
        return [{"approval": i, "kind": k["approval"].get("kind"), "subject": k["approval"].get("subject"),
                 "required_role": k["approval"].get("required_role"), "signer_roles": list(signer_roles(k)),
                 "packet": str(self.dir / i / PACKET_FILE), "sign": self._command(self.dir / i)}
                for i, k in sorted(self._packets.items()) if i in live]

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
        if (a.get("kind"), (a.get("subject") or {}).get("type")) in ELSEWHERE or a.get("required_role") not in SIGNERS:
            return None
        packet = self._packet(a)
        f = self.dir / a["id"] / DECISION_FILE
        try:
            raw, mtime = f.read_bytes(), f.stat().st_mtime
        except (FileNotFoundError, IsADirectoryError):
            return None
        try:
            signed = json.loads(raw.decode("utf-8"))
        except ValueError:
            if time.time() - mtime >= DECISION_SETTLE_S:
                self._refuse(a["id"], f, raw, "ValidationError: the decision file is not complete JSON")
            return None
        try:
            body = verify_decision(signed, packet, self.trust)
            self._apply(a, body)
        except (AsmhError, KeyError, TypeError) as exc:
            with self.p.store.read() as u:
                now = u.projections.get("approval", a["id"])
            if now is not None and now.state in ("GRANTED", "DENIED"):
                return None                                     # decided meanwhile: nothing to refuse, nothing twice
            self._refuse(a["id"], f, raw, f"{type(exc).__name__}: {exc}")
            return None
        self.decided.append({"approval": a["id"], "kind": a.get("kind"), "verdict": body["verdict"],
                             "reviewer": body["reviewer"]["identity"]})
        move_aside(f, raw, "applied")
        self.log(f"approval {a['id']}: {body['verdict']} by {body['reviewer']['identity']}")
        return None                                             # applied here, with the signed item, not by the conductor

    def _apply(self, a: Mapping[str, Any], body: Mapping[str, Any]) -> None:
        who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
        item = {"decision": record_digest(dict(body)), "item": a["id"], "verdict": body["verdict"], "signer": who["id"],
                "format": DECISION_FORMAT, "packet": body["packet_digest"]}
        if body["verdict"] == "APPROVE":
            self.p.cp.approvals.grant(a["id"], who, str(a["binds_digest"]), decision=item,
                                      acknowledged_assumptions=body["acknowledged_assumptions"])
        else:
            self.p.cp.approvals.deny(a["id"], who, decision=item)

    def settle(self, project_id: str) -> list[str]:
        """The owner's signed APPROVE of a FAILED_TERMINAL task's ESCALATION reopens the task (K2 T17, a human act no
        controller fires; the packet says so). Read from the committed approval, so a process lost between the grant and
        the reopen loses nothing; T17's own guard refuses a grant of an earlier failure.

        The signed APPROVE of a persistent wait's ESCALATION also lifts the project hold that wait set, once the owner
        decided every wait that holds the project: a wait is released by the grant AND the lifted hold (asmh.sched.waits),
        and in an attended trial nobody calls the hold API. A hold somebody else set, or a DENY, is left as it is."""
        from asmh.core.api import Command
        with self.p.store.read() as u:
            tasks = {t.entity_id: t for t in u.projections.list("task")
                     if t.data.get("project_id") == project_id and t.state == "FAILED_TERMINAL"}
            asks = [a for a in u.projections.list("approval") if a.state == "GRANTED" and a.data.get("kind") == "ESCALATION"
                    and (a.data.get("decision_binding") or {}).get("format") == DECISION_FORMAT]
        out = self._lift_hold(project_id, {a.entity_id: str((a.data.get("approver") or {}).get("id")) for a in asks})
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

    def _lift_hold(self, project_id: str, signed: Mapping[str, str]) -> list[str]:
        waits = getattr(self.p.cp, "waits", None)
        got = waits.decided_hold(project_id) if waits is not None else None
        by = [i for i in (got[1] if got else []) if i in signed]        # granted with a signed decision, by whom
        if not by:
            return []
        try:
            self.p.cp.lifecycle.release_hold(project_id, actor=dict(waits.actor), expected_version=got[0])
        except Conflict:
            return []                                           # the project moved on: judged again next round
        return [f"project hold lifted by {signed[i]} ({i})" for i in by]

    def _refuse(self, rid: str, f: Path, raw: bytes, msg: str) -> None:
        self.refused.append({"approval": rid, "reason": msg})
        refuse_aside(f, raw, msg, f.parent / REFUSAL_FILE)
        self.log(f"approval {rid}: decision REFUSED ({msg}); it stays open")

    def _packet(self, a: Mapping[str, Any]) -> dict:
        known = self._packets.get(a["id"])
        if known is not None and known["binds_digest"] == a.get("binds_digest"):
            return known
        d = self.dir / a["id"]
        content, related = content_of(self.p.store, getattr(self.p.cp, "protected_store_of", None), a)
        research = getattr(self.p.cp, "phase2_research", None)
        more, effect = research.review_content(str(a.get("project_id")), a) if research is not None else ({}, "")
        content.update(json.loads(json.dumps(more, default=str)))
        packet = {"format": PACKET_FORMAT, "effect": effect or EFFECTS.get((a.get("kind"), (a.get("subject") or {}).get("type")), ""),
                  "project_id": str(a.get("project_id")), "approval_id": a["id"],
                  "binds_digest": str(a.get("binds_digest")), "approval": {k: a.get(k) for k in SHOWN},
                  "content": content, "related": related}
        packet = json.loads(json.dumps(packet, default=str))
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json_atomic(d / PACKET_FILE, packet)
        (d / PACKET_FILE).chmod(0o600)                          # it may hold a protected test body
        self._packets[a["id"]] = packet
        self.log(f"APPROVAL NEEDED: {a.get('kind')} {(a.get('subject') or {}).get('type')} {a['id']} (packet "
                 f"{packet_digest(packet)}); {self._command(d)}")
        return packet


__all__ = ["ApprovalReviewPort", "DECISION_FORMAT", "PACKET_FORMAT", "RunnerApprovalReviewer", "confirmation_phrase",
           "content_of", "decision_body", "packet_digest", "sign_decision", "signer_roles", "verify_decision"]
