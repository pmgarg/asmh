"""The owner's channel for single operations on a running plane (review finding SW4-02).

Some operations are the owner's alone and are asked for by nobody: revoking signed evidence whose verifier turned out to
be wrong (FR-VR-11). The owner signs one on their own machine (``tools/reviewer_cli.py owner-operation``) with the
OWNER_APPROVER key that signs their other records (``asmh.policy.waiver_authority``: an ``asmh-owner-operation/1`` record by an
ACTIVE key of governance/reviewers/register.json, at most 24 h long, for exactly one project, operation and target, with a
nonce) and puts the file in
``<directory>/<project>/``. The project's ``owner_operations`` maintenance job applies it:

* verified against that register at every use, then applied once: its nonce and digest are recorded in the
  hash-chained log (``record:owner_operation``) and a second file with either is refused;
* applied: moved aside as ``applied``; refused: moved aside with the reason in ``<name>.reason.txt`` and
  ``refused.txt``; an operation that fails for another reason (a store or signer that does not answer) stays and is
  tried again at the next round. Every handler is safe to repeat after a crash.

EVIDENCE_REVOCATION / ``revoke``, target ``{evidence_id, reason}``: the verification controller signs the K3 revocation
record in the owner's name (``revoked_by``; its service verifies the owner's file itself), it is appended to the project's evidence store, whose listeners move every
gate that rests on the record to STALE, and the capability register is derived again at once (FR-TG-08).

USAGE_RESOLUTION / ``accept``, target ``{usage_record, digest, reason}`` (CR-0074): one model call whose cost no complete usage
proves stays booked at its maximum and no longer stops the plane's next paid run (asmh.api.usage.paid_accounting_problems, whose
refusal names the record and digest to sign). The usage record itself is never changed, and every report keeps naming it.

CONSULTATION / ``answer``, target ``{consultation, digest, choice}`` (review finding RUN-05, FR-RQ-06): the owner's answer to a
question an agent asked (one of its options). It grants the question's ASK and records the choice; a task suspended for the
question then resumes, and its next run reads the answer. ``<directory>/<project>/questions.json`` lists the questions still open, with what an
answer names; the owner's signing round (tools/owner_round.py) shows them from there.

DEFECT_TICKET / ``close``, target ``{ticket, session, reason}`` (review finding VER-04, FR-VR-38): a defect ticket whose own tree
passes in a later product session (its manifest was corrected) is closed by the owner's decision about exactly that session.
``questions.json`` lists these tickets too (``tickets``), and the signing round asks for them.
WAIT_ESCALATION / ``reopen``, target ``{wait, escalation, reason}`` (review finding E2E-09): a wait whose escalation the owner
DENIED counts from zero again. REQUIREMENT_REVIEW_CONTROL / ``reopen``, target ``{review, approval, reason}`` (SW4-03): the
requirement review whose grant the owner revoked is asked again; only a new signed decision answers the new ask.
INCREMENT_EXCLUSION / ``exclude``, target ``{task, candidate, reason}`` (E2E-09): a verified build whose merge is refused for good
is left out of the product. Each names the one decision or candidate it is about, so a file signed for an earlier one never
acts on a later one; the plane's own methods check the signer again (a human owner of its directory).

TASK_BUDGET / ``raise``, target ``{task, digest, reason}`` and the new ``cost_usd``, ``tokens`` or ``wall_seconds`` (CR-0082): a task
its own budget stopped goes on with a higher one, within what the project's budget has left (asmh.sched.budget_raise).
``questions.json`` lists such tasks too (``budgets``).

REQUIREMENT_CHANGE / ``propose``, target ``{requirement, version, change, reason}`` (CR-0083): the next version of an approved
requirement is created and submitted; an owner who is another person reviews and approves it like every other requirement, and only
then does it replace the old one (asmh.req.owner_change). ``withdraw``, target ``{requirement, reason}``, drops one not approved yet.
``questions.json`` lists the changes that go no further without it (``changes``).

QA_REPLACEMENT / ``approve``, target ``{signed, reason}`` (CR-0091, FR-POL-06): a QA manifest that changes or drops an earlier obligation
is registered only when another person than its author approved that. The register states who holds the owner's key (``person``).
``questions.json`` lists what waits (``replacements``).

PROTECTED_TEST / ``accept``, target ``{test, digest, reason}`` (CR-0093, FR-VR-06): the owner's yes to one protected test, or to the questions
that are open about it. The verification controller's service takes a person's answer about a test in this signed form only.
``retire``, the same target: the test leaves the suite. Needed only for a test that was set aside without a signed change of its
requirement (it failed on several candidates, or a new design cannot start it); its criterion gets no evidence until then.
``questions.json`` lists what waits, with the command (``tests``).

RISK_ASSESSMENT / ``record``, target ``{assessment, reason}`` (CR-0089, FR-POL-13): the project's risks were assessed: ``assessment`` is
the JSON of asmh.policy.risk.RiskRegister.assess (scope, requirements, outcome, owner, review_date, risks). ``accept``, target
``{risk, digest, reason}``: the risk's owner accepts what is left of one risk. ``questions.json`` says what is missing (``risks``); the
SECURITY gate fails until it is there, and nothing else waits for it.

RESEARCH_ROUTE / ``expert`` or ``automated``, target ``{research_task, reason}`` (S5.3.6, FR-SM-14): a level 2 or 3 research goes to an
expert although the automated route is there, or back to it. The task ids are in the research packet
(``<decision dir>/<project>/research/packet.json``, ``depths``).

DATASET / ``declare``, target ``{dataset, reason}`` (S4.5.3, FR-OP-08): what one data set of the product holds and derives from, or that
statement anew. ``dataset`` is the JSON of asmh.release.api.DatasetBook.declare: name, table (null: a derived set), made_by, derived_from,
fields, source_commit. It waits while the project has no release path.

PROJECT_TRUST / ``record``, target ``{signed, reason}`` (FR-RL-04, trust policy `per_project_values`): the owner's statement of who builds the
project's releases, from which repository and by which workflow, or its next version. ``signed`` is the JSON of ``{record, signed_by,
signature}`` as asmh.release.trust keeps it: the statement carries the owner's signature itself, because every deployment verifies it
again, long after this file has expired. It is the signer's own, and it waits while the project has no release path.

RELEASE_APPROVAL / ``approve``, target ``{approval, release, environment, file, intent, binds, policy, reason}`` (CR-0137; FR-RL-06): the owner's yes to exactly
one deployment. It grants the request that waits, and the deployer verifies the signature itself. ``withdraw``, target ``{approval, reason}``. ``questions.json`` lists what
waits (``releases``; asmh.sched.release_permits).

SOURCE_HISTORY / ``begin``, target ``{history, trust, reason}`` (CR-0130): the build service has no history of the project, because it never built for it or
because the history was lost; the owner says under which trust record it begins. The build service names the number, and verifies the signature itself.

NVERSION / ``approve``, target ``{candidates, reason}`` (FR-TG-11, LLD C03.8): the critical parts of this project may be built in up to so
many versions (2 to 5), at as many times the cost. ``withdraw``, target ``{reason}``. `nversion_approved` reads it, and verifies the
signature again each time.

PROJECT_END / ``ask``, target ``{reason}`` (S6.1.5, FR-OP-05): the owner wants a project in operation to end. The file ends nothing: the
plane then asks, in so many words and with the legal holds listed, and only the yes to that question (an approval like every other) ends it.

CALIBRATION_LABELS / ``answer``, target ``{family, examples, answers, reason}`` (S4.3.1, FR-VR-18, LLD C13.9): one person's answers to the
labelling sheet of a rubric family, signed with their own key: whoever signed is the labeller, and nothing in the file can name another.
``answers`` is the JSON file the sheet saves, ``examples`` the digest (asmh.core.api.record_digest) of the example file, which lies in
``<directory>/<project>/labelling/<family>.json``. When a second person has answered too, the examples on which they differ are asked once more
(``questions.json``, ``labels``); then the agreed ones are registered as two item sets, one under each name. Labels never come from a model.

LABELLER_INDEPENDENCE / ``attest``, target ``{family, examples, labeller, written_by, chosen_by, reason}`` (CR-0170): the owner's statement that
this labeller neither wrote nor chose the examples of that file. ``written_by`` and ``chosen_by`` name everybody who did, separated by commas; a labeller
among them, under any name the register gives them, is refused. Answers wait in the inbox until it is there, and no calibration counts without it.

REPLAY_DECISION / ``decide``, target ``{replay, digest, decision, tolerances_approved, scores, reason}`` (S5.2.4, FR-VR-20, LLD C13.11): the
decision of a person with the role expert on one clean replay of a paper's results. ``questions.json`` (``replays``) lists what waits, with the
digest to sign and the file that holds the record. ``decision`` is ACCEPT, ACCEPT_WITH_LIMITATIONS or REJECT; ``scores`` a JSON object with a
number from 0 to 1 for each leaf that an expert scores, ``{}`` when there is none. The verdict follows from it and is not in the file. A yes also
creates the approval record of LLD A10: a GRANTED REVIEW by this person, bound to the digest of the replay as it is stored, with the digest of the signed
file. A reproduction counts with both, the record and the file, and the record approves nothing else.

Of two files about one research, one data set, one project's trust statement or its versions, the one signed later holds, also when the earlier one
arrives after it.

PROJECT_KEY_CONTROL (``revoke``, ``reinstate``, ``shred``; target ``{reason}``) and LEGAL_HOLD (``place``, ``release``;
target ``{plane, scope, reason}``) are operations of the whole plane (review finding SEC-04): their files go into the
OPERATIONS project's directory, and the control plane's own methods verify, bind and record them (a project whose key is
revoked or shredded could not record its own operation). ``<operations project>/status.txt`` there shows the owner what
to bind: the plane, and per project the key status, its record (``prior``) and the holds. A file whose operation is
already in the log (a crash before it was moved aside) counts as applied and changes nothing.

What it trusts: the reviewer register it was composed with (a copy of the protected governance ref's, never the
project's), the hash-chained log for single use, and the plane's evidence store and producer. The files are untrusted.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, listing, new_id, quotas, record_digest, thaw
from asmh.policy.api import REPLAY_ROLE, REPLAY_SUBJECT, binds_digest

RECORD = "owner_operation"
CONTROLLER = {"id": "asmh-control-plane", "kind": "service"}
REFUSAL_FILE = "refused.txt"
STATUS_FILE = "status.txt"
QUESTIONS_FILE = "questions.json"            # not an operation: read by the signing round
log = logging.getLogger("asmh.owner_operations")
REPLAY_APPROVAL_S = 365 * 86400               # of the approval of a replay; its expert's key or role ends it earlier
CANDIDATES = ("2", "3", "4", "5")            # K5 nversion-selection
_FAMILY = re.compile(r"[a-z][a-z0-9_]{0,63}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _claims(envelope: Any) -> dict[str, Any]:
    """The operation the envelope names, not yet verified: only used to build the request it is then checked against."""
    try:
        from asmh.policy.api import operation_claims
        p = operation_claims(envelope)
        claim = {"capability": p["capability"], "operation": p["operation"], "target": dict(p["target"]),
                 "projects": list(p["projects"])}
        if not all(isinstance(x, str) for x in (claim["capability"], claim["operation"], *claim["target"], *claim["projects"])):
            raise TypeError("a name is not text")
        return claim
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        raise ValidationError(f"not an owner operation file ({type(e).__name__})") from None


class OwnerOperations:
    def __init__(self, cp: Any, directory: Any, *, trust_of: Callable[[], Any],
                 clock: Callable[[], datetime] | None = None):
        """`trust_of()`: the owner's reviewer register (ReviewerTrust), read again at every use. `clock`: the time the hours of
        an authorization are held against, default the plane's. A trial's plane keeps its own time and the owner signs in
        real time, so a trial passes the machine's clock."""
        self.now = clock or (lambda: self.cp.clock.dt())
        self.cp, self.dir, self.trust_of = cp, Path(directory), trust_of
        self.handlers: dict[tuple[str, str], Callable[[str, dict, dict], dict]] = {
            ("EVIDENCE_REVOCATION", "revoke"): self._revoke_evidence,
            ("USAGE_RESOLUTION", "accept"): self._accept_usage,
            ("CONSULTATION", "answer"): self._answer_question,
            ("DEFECT_TICKET", "close"): self._close_ticket,
            ("WAIT_ESCALATION", "reopen"): self._reopen_wait,
            ("REQUIREMENT_REVIEW_CONTROL", "reopen"): self._reopen_review,
            ("INCREMENT_EXCLUSION", "exclude"): self._exclude,
            ("TASK_BUDGET", "raise"): self._raise_budget,
            ("REQUIREMENT_CHANGE", "propose"): self._change_requirement,
            ("REQUIREMENT_CHANGE", "withdraw"): self._withdraw_change,
            ("QA_REPLACEMENT", "approve"): self._approve_replacement,
            ("PROTECTED_TEST", "accept"): self._accept_test,
            ("PROTECTED_TEST", "retire"): self._retire_test,
            ("RISK_ASSESSMENT", "record"): self._assess_risks,
            ("RISK_ASSESSMENT", "accept"): self._accept_risk,
            ("RESEARCH_ROUTE", "expert"): lambda pid, target, grant: self._route(pid, target, grant, withdraw=False),
            ("RESEARCH_ROUTE", "automated"): lambda pid, target, grant: self._route(pid, target, grant, withdraw=True),
            ("DATASET", "declare"): self._declare_dataset,
            ("PROJECT_TRUST", "record"): self._record_trust,
            ("RELEASE_APPROVAL", "approve"): lambda pid, target, grant: self._permits(pid).approve(target, self._owner(pid, grant)),
            ("RELEASE_APPROVAL", "withdraw"): lambda pid, target, grant: self._permits(pid).withdraw(target, self._owner(pid, grant)),
            ("SOURCE_HISTORY", "begin"): self._begin_history,
            ("NVERSION", "approve"): self._approve_versions,
            ("NVERSION", "withdraw"): self._withdraw_versions,
            ("PROJECT_END", "ask"): self._ask_end,
            ("CALIBRATION_LABELS", "answer"): self._answer_labels,
            ("LABELLER_INDEPENDENCE", "attest"): self._attest_labeller,
            ("REPLAY_DECISION", "decide"): self._decide_replay}

    # ------------------------------------------------------------------------------------------------ the files
    def step(self, project_id: str) -> list[str]:
        """Apply every operation file of the project. Returns one line per file handled."""
        out: list[str] = []
        d = self.dir / project_id
        dp = getattr(self.cp, "data_protection", None)
        plane = dp is not None and project_id == dp.project
        if plane:
            self._show_status(d)
        for f in listing.entries(d, "*.json"):
            if f.name != QUESTIONS_FILE:
                out.append(self._file(project_id, d, f)[1])
        if plane and out:
            self._show_status(d)
        self._show_questions(project_id, d)
        return out

    def _file(self, project_id: str, d: Path, f: Path) -> tuple[bool, str]:
        """Handle one operation file of the directory `d`: whether it still lies there, and the line that says what became of it."""
        from asmh.evals.api import move_aside, refuse_aside
        if f.is_symlink() or not f.is_file():
            return True, f"{f.name}: ignored: not a file"
        try:
            raw = f.read_bytes()
        except OSError as e:                                    # one file never stops the owner's other files
            return True, f"{f.name}: waits: it cannot be read ({type(e).__name__}): make it readable for the account of the plane"
        if not _whole(raw):
            return True, f"{f.name}: waits: not JSON, or only a part of it: is it still being copied? Put the whole file there, or take it away"
        try:
            rid = self.apply(project_id, _parse(raw))
        except (PolicyDenied, ValidationError, NotFound) as e:
            if self._owners_hold(raw):
                return True, f"{f.name}: waits: you signed this legal hold, but it cannot be applied: {e}. Sign it again, or take the file away"[:500]
            refuse_aside(f, raw, f"{f.name} refused: {e}", d / REFUSAL_FILE)
            return False, f"{f.name}: refused: {e}"[:500]
        except Unavailable as e:
            log.warning("owner operation %s waits: %s", f.name, e)
            return True, f"{f.name}: waits: {e}"[:500]
        except Exception as e:  # noqa: BLE001 - V-SB-02: one file never stops the owner's other files; it stays and is said
            log.exception("owner operation %s failed", f.name)
            return True, f"{f.name}: waits: {type(e).__name__}: {e}"[:500]
        move_aside(f, raw, "applied")
        return False, f"{f.name}: applied ({rid})"

    def holds(self) -> bool:
        """Whether something in the inbox may be a legal hold or a release (`take_holds` says what); writes nothing."""
        files, unread = self._hold_files()
        return bool(files or unread)

    def take_holds(self) -> list[str]:
        """V-UB-02: apply every legal hold that lies in the inbox, whichever project's directory it was put into (the signed record
        names the plane and the project), before content is destroyed. Returns one line per file that may be a hold and is still
        there unapplied: nothing may be destroyed until it is gone."""
        dp = self.cp.data_protection
        files, out = self._hold_files()
        for f in files:
            left, said = self._file(dp.project, f.parent, f)
            if left:
                out.append(f"{f.parent.name}/{said}")
        return out

    def _hold_files(self) -> tuple[list[Path], list[str]]:
        """The files of the inbox that are, or may be, a legal hold or a release, and what of the inbox cannot be read."""
        found: list[Path] = []
        files: list[Path] = []
        out: list[str] = []
        try:
            boxes = listing.entries(self.dir, "prj_*")
        except OSError as e:
            return [], [f"{self.dir.name}: waits: the inbox cannot be read, so nobody knows what lies there: {e}"]
        for d in boxes:                                     # V-XE-02: what cannot be read is not empty
            try:
                files += listing.entries(d, "*.json")
            except NotADirectoryError:
                continue
            except OSError as e:
                out.append(f"{d.name}: waits: this directory cannot be read, so nobody knows whether a hold lies there: {e}")
        for f in files:
            if f.name == QUESTIONS_FILE:
                continue
            try:
                hold = not _whole(raw := f.read_bytes()) or _claims(_parse(raw))["capability"] == "LEGAL_HOLD"        # V-WB-04: a part of a file may be a hold
            except ValidationError:
                hold = False                                # no operation at all: the owner's round refuses it with the reason
            except OSError:
                hold = True                                 # cannot be read, so nobody knows
            if hold:
                found.append(f)
        return found, out

    def _owners_hold(self, raw: bytes) -> bool:
        """Whether a refused file is a legal hold on this plane that the owner did sign and that was never applied: its hours are over
        (the machine was off) or not begun (the clocks differ), it names a record that is not there, or the owners could not be read. It
        stays in the inbox: put aside, the content it is for would be destroyed next."""
        from asmh.policy.api import envelope_digest, operation_claims, owner_operation_authorizer
        try:
            envelope = _parse(raw)
            claim, trust = _claims(envelope), self.trust_of()
            if (claim["capability"], claim["operation"]) != ("LEGAL_HOLD", "place") or trust is None or len(claim["projects"]) != 1 \
                    or claim["target"].get("plane") != self.cp.data_protection.project:
                return False
            if any(r.get("authorization") == envelope_digest(envelope) for r in self.cp._security_rows("legal_hold", "legal hold")):
                return False                                # applied before; only its file was left (a crash), or it is a copy
            begins = datetime.fromisoformat(str(operation_claims(envelope)["granted_at"]).replace("Z", "+00:00"))
            grant = owner_operation_authorizer(trust, clock=lambda: begins)(
                envelope, {k: claim[k] for k in ("capability", "operation", "target")} | {"project": claim["projects"][0]})
            if self.cp._of_this_log(claim["projects"][0]):      # V-VD-01: a stranger's hold holds nothing back
                self._owner(claim["projects"][0], grant)
        except (AsmhError, KeyError, TypeError, ValueError):
            return False
        return True

    def _show_questions(self, project_id: str, d: Path) -> None:
        """What waits for an owner operation, for the owner's signing round: the agents' open questions, and the defect tickets a
        passing session left open (VER-04), and the changes of requirements that wait for an owner's withdrawal (V-WAA-01). Nothing waits and no file: nothing to write."""
        from asmh.evals.api import write_text_atomic
        from asmh.req.api import pending_owner_changes
        port = getattr(self.cp, "requirements", None)
        rows = port.open_questions(project_id) if port is not None else []
        pv = (getattr(self.cp, "products", None) or {}).get(project_id)
        tickets = [{k: n[k] for k in ("ticket", "session", "class", "where", "replacement") if k in n} for n in pv.human_needs(project_id)] if pv is not None else []
        raises, reviews = getattr(self.cp, "budget_raises", None), getattr(self.cp, "test_reviews", None)
        asks = {"tickets": tickets, "tests": reviews.needs(project_id) if reviews is not None else [], "replacements": pv.waiting_replacements(project_id) if pv is not None else [], "budgets": raises.needs(project_id) if raises is not None else [],
                "charges": [{k: v for k, v in n.items() if k not in ("kind", "action")} for n in self.cp.charge_needs(project_id)],
                "risks": self.cp.risk_register(project_id).needs(), "changes": pending_owner_changes(port, project_id) if port is not None else [],
                "labels": self._label_needs(project_id), "replays": self._replay_needs(project_id, d)}
        late = getattr(self.cp, "late", None)
        released = (getattr(self.cp, "release_paths", None) or {}).get(project_id)
        asks["releases"] = released.permits.needs() if getattr(released, "signed_only", False) else []
        asks = {k: v for k, v in {**asks, **(late.questions(project_id) if late is not None else {})}.items() if v}
        doc = {"project": project_id, "questions": rows, **asks}
        f, text = d / QUESTIONS_FILE, json.dumps(doc, indent=1, sort_keys=True) + "\n"
        if (rows or asks) and not f.is_file() or f.is_file() and f.read_bytes() != text.encode("utf-8"):
            d.mkdir(parents=True, exist_ok=True)
            write_text_atomic(f, text)

    def _show_status(self, d: Path) -> None:
        """The owner's view of the plane (module doc). A plane whose records are refused shows why instead."""
        from asmh.evals.api import write_text_atomic
        try:
            text = json.dumps(self.cp.data_protection_status(), indent=1, sort_keys=True) + "\n"
        except PolicyDenied as e:
            text = f"no status: {e}\n"
        f = d / STATUS_FILE
        if not f.is_file() or f.read_text(encoding="utf-8") != text:
            d.mkdir(parents=True, exist_ok=True)
            write_text_atomic(f, text)

    # ------------------------------------------------------------------------------------------------ one operation
    @quotas.one_act
    def apply(self, project_id: str, envelope: Mapping[str, Any]) -> str:
        """Verify and apply one owner operation on `project_id`. Returns the id of its record in the log."""
        from asmh.policy.api import PLANE_OPERATIONS, owner_operation_authorizer
        claim = _claims(envelope)
        if claim["operation"] in PLANE_OPERATIONS.get(claim["capability"], ()):
            return self._plane_operation(project_id, claim, envelope)
        late = getattr(self.cp, "late", None)                                  # phase 3: KNOWLEDGE, VALIDATION
        handler = self.handlers.get((claim["capability"], claim["operation"])) or (
            late.owner_operation(claim["capability"], claim["operation"]) if late is not None else None)
        if handler is None:
            raise ValidationError(f"no owner operation {claim['capability']} {claim['operation']}")
        trust = self.trust_of()
        if trust is None:
            raise Unavailable("the register of the owner's keys cannot be read")
        grant = owner_operation_authorizer(trust, clock=self.now)(
            envelope, {k: claim[k] for k in ("capability", "operation", "target")} | {"project": project_id})
        self.cp.require_of_organisation(project_id, grant["decided_by"], "owner operation")
        with self.cp.acting(project_id, grant["decided_by"]):
            return self._carry_out(project_id, claim, envelope, grant, handler)

    def _carry_out(self, project_id: str, claim: dict, envelope: Mapping[str, Any], grant: dict, handler: Any) -> str:
        self._signer(claim["capability"])(project_id, grant)   # P0B-01: for every operation, not only where a handler asks
        with self.cp.store.read() as u:
            for p in u.projections.list(f"record:{RECORD}"):
                if p.data.get("nonce") == grant["nonce"] or p.data.get("authorization") == grant["authorization"]:
                    raise PolicyDenied(f"this owner authorization (or its nonce) was already used ({p.entity_id}): "
                                       f"single use")
        result = handler(project_id, claim["target"], {**grant, "envelope": envelope})
        rid = new_id("art")
        self.cp.engine.put_record(
            RECORD, rid, {"project_id": project_id, "capability": claim["capability"], "operation": claim["operation"],
                          "target": claim["target"], "at": self.cp.clock.iso(), "result": result,
                          "by": {"kind": "human", "id": grant["decided_by"], "keyid": grant["keyid"],
                                 "decision_ref": grant["decision_ref"]},
                          "nonce": grant["nonce"], "authorization": grant["authorization"],
                          "envelope": thaw(dict(envelope))},
            project_id=project_id, actor=CONTROLLER, idempotency_key=rid, then=self.cp.done(project_id, grant["authorization"]))
        return rid

    def _plane_operation(self, project_id: str, claim: dict, envelope: Mapping[str, Any]) -> str:
        """The control plane's own method verifies the envelope (its composed owner verifier), binds and records it."""
        from asmh.policy.api import envelope_digest
        cp = self.cp
        dp = getattr(cp, "data_protection", None)
        if dp is None or project_id != dp.project:
            raise PolicyDenied(f"{claim['capability']} is an operation of the plane: its file goes into the directory of "
                               f"the operations project{f' {dp.project}' if dp else ' (no data protection is composed)'}")
        if claim["operation"] == "shred":            # V-UB-02: a hold the owner signed before it is applied first
            waiting = self.take_holds()
            if waiting:
                raise Unavailable("a signed legal hold waits in the inbox: " + "; ".join(waiting))
        digest = envelope_digest(envelope)
        for rtype in ("project_key_status", "legal_hold"):
            for r in cp._security_rows(rtype, "owner operation"):
                if r.get("authorization") == digest:
                    if r.get("status") in ("REVOKED", "SHRED_PENDING"):          # recorded, and the rest did not end
                        cp.finish_key_status(r["subject_project"])
                    return r["_id"]
        if len(claim["projects"]) != 1:
            raise ValidationError("an operation of the plane names exactly one project")
        subject, target = claim["projects"][0], claim["target"]
        reason = target.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError(f"{claim['capability']} {claim['operation']} states its reason in the target")
        if claim["capability"] == "LEGAL_HOLD":
            method = cp.place_legal_hold if claim["operation"] == "place" else cp.release_legal_hold
            return method(subject, str(target.get("scope")), reason=reason, authorization=envelope)
        method = {"revoke": cp.revoke_project_key, "reinstate": cp.reinstate_project_key,
                  "shred": cp.shred_project}[claim["operation"]]
        out = method(subject, reason=reason, authorization=envelope)
        return out["record"] if isinstance(out, Mapping) else out

    def _answer_question(self, project_id: str, target: dict, grant: dict) -> dict:
        rec = self.cp.requirements.answer_question(project_id, target, {"id": grant["decided_by"], "kind": "human"})
        return {"consultation": rec["id"], "task": rec["task"], "answer": rec["answer"]}

    def _close_ticket(self, project_id: str, target: dict, grant: dict) -> dict:
        pv = self.cp.products.get(project_id)
        if pv is None:
            raise Unavailable("the project's product validation is not composed on this plane")
        return pv.close_ticket(project_id, target, {"id": grant["decided_by"], "kind": "human"})

    def _approve_replacement(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "signed", "reason")
        pv, trust = self.cp.products.get(project_id), self.trust_of()
        if pv is None or trust is None:
            raise Unavailable("the project's product validation or the register of the owner's keys cannot be read")
        entry = trust.register.find(grant["decided_by"], "OWNER_APPROVER", grant["keyid"])
        return pv.approve_replacement(project_id, target, entry or {})

    def _accept_test(self, project_id: str, target: dict, grant: dict) -> dict:
        return self.cp.test_reviews.apply(project_id, target, self._owner(project_id, grant))

    def _permits(self, project_id: str) -> Any:
        path = self.cp.release_paths.get(project_id)
        if path is None:
            raise Unavailable("the project has no release path yet")
        return path.permits

    @staticmethod
    def _begin_history(_project_id: str, target: dict, _grant: dict) -> dict:
        _exactly(target, "history", "trust", "reason")
        return {"history": target["history"]}                   # nothing changes here: the build service reads the signature

    def _retire_test(self, project_id: str, target: dict, grant: dict) -> dict:
        return self.cp.test_reviews.retire(project_id, target)

    def _raise_budget(self, project_id: str, target: dict, grant: dict) -> dict:
        return self.cp.budget_raises.apply(project_id, target, {"id": grant["decided_by"], "kind": "human"})

    def _change_requirement(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.req.api import propose_owner_change
        _exactly(target, "requirement", "version", "change", "reason")
        owner = self._owner(project_id, grant)
        others = {p: self.other_person(p, owner["id"]) for p in self.cp.directory.principals
                  if p != owner["id"] and "owner" in self.cp.roles_in(project_id, p)}
        if all(others.values()):
            raise ValidationError("you would be the author of the new version, and its review and its approval need another person with the "
                                  "owner role: " + ("; ".join(f"{p}: {why}" for p, why in sorted(others.items()))
                                                    or "none is in this plane's directory"))
        return propose_owner_change(self.cp.requirements, project_id, target, owner, authorization=grant["authorization"])

    def other_person(self, who: str, author: str) -> str | None:
        """Why ``who`` is not shown to be another person than ``author``, by the owner's register as it is now; None if they are two
        (CR-0083, V-ZA-02: asked at the proposal, at the review and at the approval). An author whose keys ended is still who they were."""
        from asmh.core.api import key_counts, named_in
        from asmh.verify.api import persons_problem
        wrote, checks = self.entries_of(author), [e for e in self.entries_of(who) if key_counts(e)]
        if not checks and not named_in(who, [author]):
            return f"{who} has no key in use in the register"
        return persons_problem(author, wrote, who, checks)

    def entries_of(self, who: str) -> list[Mapping]:
        """Every entry of the identity in the owner's register as it is now."""
        from asmh.core.api import named_in
        trust = self.trust_of()
        if trust is None:
            raise Unavailable("the register of the owner's keys cannot be read")
        return [e for e in trust.register.entries if named_in(who, [e["identity"]])]

    def _withdraw_change(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.req.api import withdraw_owner_change
        _exactly(target, "requirement", "reason")
        return withdraw_owner_change(self.cp.requirements, project_id, target, self._owner(project_id, grant))

    def _assess_risks(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "assessment", "reason")
        try:
            a = json.loads(target["assessment"], parse_constant=_no_constant)
            names = {"scope", "requirements", "outcome", "owner", "review_date", "risks"}
            if not isinstance(a, dict) or set(a) != names or not isinstance(a["risks"], list) or not all(isinstance(r, dict) for r in a["risks"]):
                raise ValueError(f"it names exactly {', '.join(sorted(names))}")
            done = self.cp.risk_register(project_id).assess(actor=self._owner(project_id, grant), **a)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
            raise ValidationError(f"not a risk assessment: {e}") from None
        return {k: done[k] for k in ("outcome", "owner", "risks", "requirements")}

    def _accept_risk(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "risk", "digest", "reason")
        done = self.cp.risk_register(project_id).accept_signed(self.cp.approvals, target["risk"], digest=target["digest"],
                                                               owner=self._owner(project_id, grant), reason=target["reason"])
        return {"risk": target["risk"], "approval": done["acceptance"]["approval_ref"]}

    def _route(self, project_id: str, target: dict, grant: dict, *, withdraw: bool) -> dict:
        _exactly(target, "research_task", "reason")
        research, task, owner = self.cp.research, target["research_task"], self._owner(project_id, grant)
        if research is None:
            raise PolicyDenied("this plane does no research: there is no route to choose")
        self._not_overtaken(project_id, "RESEARCH_ROUTE", "research_task", task, grant)
        now = record_digest(research.control(project_id, task))             # after a crash before its record the same choice is made again
        research.choose_expert_route(project_id=project_id, task_id=task, principal=owner, why=target["reason"], withdraw=withdraw,
                                     idempotency_key=f"{grant['authorization']}:{now}")
        return {"research_task": task, "route": "automated" if withdraw else "expert", "signed_at": grant["granted_at"]}

    def _declare_dataset(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "dataset", "reason")
        names = {"name", "table", "made_by", "derived_from", "fields", "source_commit"}
        try:
            d = json.loads(target["dataset"], parse_constant=_no_constant, object_pairs_hook=_no_name_twice)
        except (ValueError, RecursionError) as e:
            raise ValidationError(f"not a statement of a data set: {e}") from None
        if not isinstance(d, dict) or set(d) != names or not isinstance(d["derived_from"], list) \
                or not all(isinstance(v, str) for v in (d["name"], d["made_by"], d["source_commit"], *d["derived_from"])):
            raise ValidationError(f"not a statement of a data set: it names exactly {', '.join(sorted(names))}")
        if not _COMMIT.fullmatch(d["source_commit"]):
            raise ValidationError("source_commit is the full id of the commit the statement was made about")
        self._not_overtaken(project_id, "DATASET", "dataset", d["name"], grant)
        book = getattr(self.cp.release_paths.get(project_id), "datasets", None)
        if book is None:
            raise Unavailable("the project has no release path on this plane yet: nothing keeps its data sets")
        return {"dataset": d["name"], "record": book.declare(project_id, actor=self._owner(project_id, grant), **d), "signed_at": grant["granted_at"]}

    def _record_trust(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.release.api import verified_trust
        _exactly(target, "signed", "reason")
        try:
            signed = json.loads(target["signed"], parse_constant=_no_constant, object_pairs_hook=_no_name_twice)
        except (ValueError, RecursionError) as e:
            raise ValidationError(f"not a signed trust statement: {e}") from None
        if not isinstance(signed, dict) or set(signed) != {"record", "signed_by", "signature"} or not isinstance(signed["signed_by"], dict) \
                or set(signed["signed_by"]) != {"identity", "key_id"}:
            raise ValidationError("not a signed trust statement: it names exactly record, signed_by (identity, key_id) and signature")
        owner = self._owner(project_id, grant)
        if signed["signed_by"]["identity"] != owner["id"]:
            raise PolicyDenied("the trust statement is signed by another person than this file")
        self._not_overtaken(project_id, "PROJECT_TRUST", "trust_of", project_id, grant)
        path = self.cp.release_paths.get(project_id)
        if path is None:
            raise Unavailable("the project has no release path on this plane yet: no trust policy to hold the statement against")
        with self.cp.store.read() as u:
            now = u.projections.get("record:project_trust", project_id)
        held = 0 if now is None else now.version
        again = now is not None and {k: thaw(now.data).get(k) for k in signed} == signed   # a crash before this operation's own record
        verified_trust(signed, project_id, held if again else held + 1, owner=self.trust_of(), policy=path.verifier.policy)
        if not again:
            self.cp.engine.put_record("project_trust", project_id, signed, project_id=project_id, actor=owner, expected_version=held,
                                      idempotency_key=f"project-trust:{grant['authorization']}")
        return {"trust_of": project_id, "version": signed["record"]["version"], "signed_at": grant["granted_at"]}

    def _approve_versions(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "candidates", "reason")
        if target["candidates"] not in CANDIDATES:
            raise ValidationError(f"candidates is one of {', '.join(CANDIDATES)}")
        if self.cp.engine.enabled_phase < 5:
            raise PolicyDenied("several versions of a critical part are phase 5 work and this plane does not enable it (FR-TG-11)")
        self._not_overtaken(project_id, "NVERSION", "versions_of", project_id, grant)
        return {"versions_of": project_id, "candidates": int(target["candidates"]), "signed_at": grant["granted_at"]}

    def _withdraw_versions(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "reason")
        self._not_overtaken(project_id, "NVERSION", "versions_of", project_id, grant)
        return {"versions_of": project_id, "candidates": 0, "signed_at": grant["granted_at"]}

    def nversion_approved(self, project_id: str, candidates: int = 2) -> bool:
        """K5 `activation.approved_by_policy`: whether the owner's newest decision allows this project so many versions of a critical part.
        The record only says which file it was: the file is verified again, by the register and the owners as they are now."""
        from asmh.policy.api import operation_claims, owner_operation_authorizer
        with self.cp.store.read() as u:
            files = [thaw(p.data["envelope"]) for p in u.projections.list(f"record:{RECORD}")
                     if p.data.get("project_id") == project_id and p.data.get("capability") == "NVERSION"]
        if not files:
            return False
        try:
            signed = {i: datetime.fromisoformat(str(operation_claims(f)["granted_at"]).replace("Z", "+00:00")) for i, f in enumerate(files)}
            last = max(signed, key=lambda i: (signed[i], _claims(files[i])["operation"] == "withdraw"))
            claim, trust = _claims(files[last]), self.trust_of()
            if claim["operation"] != "approve" or trust is None:
                return False
            grant = owner_operation_authorizer(trust, clock=lambda: signed[last])(
                files[last], {k: claim[k] for k in ("capability", "operation", "target")} | {"project": project_id})
            self._owner(project_id, grant)
            return type(candidates) is int and 2 <= candidates <= int(claim["target"]["candidates"])
        except (AsmhError, KeyError, TypeError, ValueError):
            return False

    def _ask_end(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.core.api import PreconditionFailed, ReadView
        from asmh.sched.composition import project_binds
        _exactly(target, "reason")
        if self.cp.engine.enabled_phase < 6:
            raise PolicyDenied("the retirement of a project is phase 6 work and this plane does not enable it (FR-OP-05)")
        plane = getattr(self.cp.late, "retirement", None)
        if plane is None:
            raise Unavailable("the retirement of projects is not composed on this plane")
        with self.cp.store.read() as u:
            binds = project_binds(ReadView(u), project_id)
        try:
            return {"asked": plane.ask(project_id, target["reason"], binds)}
        except PreconditionFailed as e:
            raise PolicyDenied(f"this project cannot be ended now: {e.detail}") from None

    # ---- the labels of a judge's calibration (S4.3.1)
    def _signer(self, capability: str) -> Callable[[str, dict], dict[str, str]]:
        """Who may sign: an owner of the project; the answers to a labelling sheet, a person with a labeller's role; about a replay, an expert."""
        return {"CALIBRATION_LABELS": self._labeller, "REPLAY_DECISION": self._expert}.get(capability, self._owner)

    def _labeller(self, project_id: str, grant: dict) -> dict[str, str]:
        from asmh.verify.api import LABELLER_ROLES
        if not LABELLER_ROLES & self.cp.roles_in(project_id, grant["decided_by"]):
            raise PolicyDenied(f"labels: {grant['decided_by']} is no person of this plane's directory with the role {', '.join(sorted(LABELLER_ROLES))}")
        return {"id": grant["decided_by"], "kind": "human"}

    def _answer_labels(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.verify.api import CALIBRATED_JUDGE_FROM_PHASE, register_labels, rounds, sheet_answers
        _exactly(target, "family", "examples", "answers", "reason")
        if self.cp.engine.enabled_phase < CALIBRATED_JUDGE_FROM_PHASE:
            raise PolicyDenied(f"judges are calibrated from phase {CALIBRATED_JUDGE_FROM_PHASE} on, and this plane does not enable it (S4.3.1)")
        me, examples = self._labeller(project_id, grant)["id"], self._label_examples(project_id, target)
        said = {k: target[k] for k in ("family", "examples")}
        given = self._labels_given(project_id, target["examples"])
        if any(p.data["result"].get("item_sets") for p, _ in given):
            raise PolicyDenied("the labels of these examples are registered: what is decided once is not answered again")
        stands = rounds(examples, [*((who, sheet_answers(target["family"], p.data["target"]["answers"])) for p, who in given),
                                   (me, sheet_answers(target["family"], target["answers"]))], accepted=len(given))
        two = sorted(stands["answers"])
        if open_ := [who for who in two if who not in self._attested(project_id, target["examples"])]:
            raise Unavailable(f"the owner has not attested that {' and '.join(open_)} neither wrote nor chose these examples (LABELLER_INDEPENDENCE attest)")
        if len(two) == 1:
            return {**said, "waits": "a second person answers the same examples"}
        if why := self.other_person(me, *(x for x in two if x != me)):
            raise PolicyDenied(f"two different people label the examples: {why}")
        if stands["missing"] or stands["again"]:
            return {**said, "missing": stands["missing"], "again": stands["again"]}
        return {**said, "kappa": stands["kappa"], "left_out": stands["left_out"], "item_sets": register_labels(
            self.cp.judge_registry(project_id), examples, [({"id": who, "kind": "human"}, stands["answers"][who]) for who in two])}

    def _attest_labeller(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.verify.api import CALIBRATED_JUDGE_FROM_PHASE, independence_problem
        if self.cp.engine.enabled_phase < CALIBRATED_JUDGE_FROM_PHASE:
            raise PolicyDenied(f"judges are calibrated from phase {CALIBRATED_JUDGE_FROM_PHASE} on, and this plane does not enable it (S4.3.1)")
        if why := independence_problem(target, self.trust_of().register.entries):
            raise PolicyDenied(why)
        self._label_examples(project_id, target)
        return {k: target[k] for k in ("family", "examples", "labeller")}

    def _attested(self, project_id: str, examples: str) -> dict[str, Any]:
        """{labeller: the owner's signed file} of the statements about these examples that stand, by the register and the owners as they are now."""
        from asmh.verify.api import independence_problem
        rows = [p for p in self._recorded() if p.data.get("capability") == "LABELLER_INDEPENDENCE" and p.data["target"].get("examples") == examples]
        stand = self._standing(project_id, "LABELLER_INDEPENDENCE", rows)
        entries = self.trust_of().register.entries if stand else ()
        return {p.data["target"]["labeller"]: p.data["envelope"] for p, _ in stand if independence_problem(thaw(p.data["target"]), entries) is None}

    def _label_file(self, project_id: str, target: dict) -> dict[str, Any]:
        """The example file of the family, if it is the one the labeller signed for."""
        if not _FAMILY.fullmatch(target["family"]):
            raise ValidationError("family is the name of a rubric family")
        f = self.dir / project_id / "labelling" / f"{target['family']}.json"
        if f.is_symlink() or not f.is_file():
            raise Unavailable(f"the examples are not there yet: put their file at {f}")
        data = _parse(f.read_bytes())
        if record_digest(data) != target["examples"]:
            raise ValidationError(f"{f.name} is not the example file these answers were signed for")
        return data

    def _label_examples(self, project_id: str, target: dict) -> dict[str, dict]:
        """{digest: example} of the file the labeller saw."""
        from asmh.verify.api import load_examples
        family, _question, examples = load_examples(self._label_file(project_id, target))
        if family != target["family"]:
            raise ValidationError(f"the file {target['family']}.json holds examples of {family}")
        return examples

    def _standing(self, project_id: str, capability: str, rows: Iterable[Any]) -> list[tuple[Any, str]]:
        """(record, person) of those signed operations in `rows`, oldest first, that count now: each file is verified again as of the time it was signed, by the
        register and the roles as they are now, so a key that was revoked since counts for nothing that it signed. The verification controller's own process says
        the same of each, from the governance branch at this moment (CR-0170 point 6); while it cannot, that is an outage, and nothing rests on the file."""
        from asmh.policy.api import operation_claims, owner_operation_authorizer
        out, trust = [], self.trust_of()
        if trust is None:
            raise Unavailable("the register of the keys cannot be read")
        for p in sorted((p for p in rows if p.data.get("project_id") == project_id and p.data.get("capability") == capability), key=lambda p: p.last_seq):
            env = thaw(p.data["envelope"])
            claim, at = _claims(env), datetime.fromisoformat(str(operation_claims(env)["granted_at"]).replace("Z", "+00:00"))
            try:
                grant = owner_operation_authorizer(trust, clock=lambda at=at: at)(
                    env, {k: claim[k] for k in ("capability", "operation", "target")} | {"project": project_id})
                out.append((p, self._signer(capability)(project_id, grant)["id"]))
            except PolicyDenied:
                continue
        service = self.cp.service_of(project_id) if out else None
        if service is None:
            return out                                           # this plane is its own verification controller; it read its register just now
        now = service.ask("decisions_stand", files=[{"capability": capability, "operation": _claims(env)["operation"], "envelope": env}
                                                   for env in (thaw(p.data["envelope"]) for p, _ in out)])
        return [(p, who) for (p, who), said in zip(out, now, strict=True) if said == who]

    def _recorded(self) -> list[Any]:
        with self.cp.store.read() as u:
            return list(u.projections.list(f"record:{RECORD}"))

    def _labels_given(self, project_id: str, examples: str) -> list[tuple[Any, str]]:
        """(record, person) of the answers to these examples that stand."""
        return self._standing(project_id, "CALIBRATION_LABELS", (
            p for p in self._recorded() if p.data.get("capability") == "CALIBRATION_LABELS" and p.data["target"].get("examples") == examples))

    def labels_problem(self, project_id: str, sets: Sequence[Any]) -> str | None:
        """Why these item sets (asmh.verify.judges.JudgeRecord) do not rest on two people's signed answers as the register is now; None: they do. Every
        label of both sets is what each of the two said last."""
        from asmh.verify.api import SHEET_LABELS, sheet_answers
        ids, people = {s.id for s in sets}, {str(s.record["labelled_by"]["id"]) for s in sets}
        done = [p for p in self._recorded() if p.data.get("project_id") == project_id and p.data.get("capability") == "CALIBRATION_LABELS"
                and ids and ids <= set(p.data["result"].get("item_sets") or ())]
        if not done:
            return "no signed answers stand behind them"
        try:
            given = self._labels_given(project_id, done[-1].data["target"]["examples"])
            attested = self._attested(project_id, done[-1].data["target"]["examples"])
        except Unavailable as e:
            return e.detail
        said: dict[str, dict[str, str]] = {who: {} for who in people}
        for p, who in given:
            if who in said:
                said[who].update(sheet_answers(p.data["target"]["family"], p.data["target"]["answers"]))
        if len(people) != 2:
            return f"{len(people)} people stand behind them, not two"
        for who, answers in sorted(said.items()):
            if any(SHEET_LABELS.get(answers.get(i["content_digest"], "")) != i["label"] for s in sets for i in s.record["items"]):
                return f"the signed answers of {who} do not count any more"
            if who not in attested:
                return f"no statement of the owner stands any more that {who} neither wrote nor chose the examples"
        return None

    def _label_needs(self, project_id: str) -> list[dict[str, Any]]:
        """The labelling rounds that are not over: who has answered, and which examples both answer once more. No answer is told."""
        last: dict[str, Any] = {}
        with self.cp.store.read() as u:
            for p in sorted(u.projections.list(f"record:{RECORD}"), key=lambda p: p.last_seq):
                if p.data.get("project_id") == project_id and p.data.get("capability") == "CALIBRATION_LABELS":
                    last.setdefault(p.data["target"]["examples"], []).append(p.data)
        return [{**{k: thaw(rows[-1]["result"])[k] for k in ("family", "examples", "waits", "missing", "again") if k in rows[-1]["result"]},
                 "answered_by": sorted({r["by"]["id"] for r in rows})} for rows in last.values() if not any(r["result"].get("item_sets") for r in rows)]

    def calibrate(self, project_id: str, family: str, judge: Mapping[str, Any], ask: Callable[[Mapping[str, Any]], str], *,
                  thresholds: Mapping[str, float] | None = None) -> str:
        """Hold a judge against the labels that two people signed last for this family; the id of the report. `ask(content)`: the judge's answer to one
        example, PASS or FAIL. Each costs money, so whoever calls this has the owner's yes to the run. With the verification controller's own process
        the report is computed and signed there, from the signed files."""
        from asmh.verify.api import remote_calibration, run_calibration
        with self.cp.store.read() as u:
            done = [p.data for p in sorted(u.projections.list(f"record:{RECORD}"), key=lambda p: p.last_seq) if p.data.get("project_id") == project_id
                    and p.data.get("capability") == "CALIBRATION_LABELS" and p.data["target"].get("family") == family and p.data["result"].get("item_sets")]
        if not done:
            raise PolicyDenied(f"no two people have labelled the examples of {family} yet")
        target, sets, registry = thaw(done[-1]["target"]), list(done[-1]["result"]["item_sets"]), self.cp.judge_registry(project_id)
        examples, service = self._label_examples(project_id, target), self.cp.service_of(project_id)
        about = {"family": family, "judge": judge, "item_sets": sets, "ask": ask}
        if service is None:
            return run_calibration(registry, **about, content_of=lambda d: examples[d]["content"], thresholds=thresholds)
        given, attested = self._labels_given(project_id, target["examples"]), self._attested(project_id, target["examples"])
        return remote_calibration(service, registry, **about, examples=self._label_file(project_id, target), thresholds=dict(thresholds or {}),
                                  files=[p.data["envelope"] for p, _ in given], attestations=[attested[who] for who in sorted({w for _, w in given} & set(attested))],
                                  policy_bundle=self.cp.policy_bundle_in_force())

    # ---- an expert's decision on a replay (S5.2.4)
    def _expert(self, project_id: str, grant: dict) -> dict[str, str]:
        if "expert" not in self.cp.roles_in(project_id, grant["decided_by"]):
            raise PolicyDenied(f"a replay is decided by an expert, and {grant['decided_by']} is no person of this plane's directory with the role expert")
        return {"id": grant["decided_by"], "kind": "human"}

    def _papers(self) -> Any:
        research = getattr(self.cp, "phase2_research", None)
        return None if research is None else research.paper

    def _decide_replay(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.verify.api import decision_of
        said, papers = decision_of(target), self._papers()
        if papers is None:
            raise PolicyDenied("paper-to-code is phase 5 work, and this plane does not enable it (S5.2.4)")
        replays, who = papers.stage.replays(project_id), self._expert(project_id, grant)
        waiting = {w["replay_id"]: w["digest"] for w in papers.stage.open_decisions(project_id) if w["what"] == "SCIENTIFIC_REPLAY"}
        try:
            d = replays.get(project_id, said["replay_id"])
        except NotFound as e:
            raise ValidationError(e.detail) from None
        if d["status"] == "FINAL" and (d["record"].get("expert_review") or {}) == {"reviewer": who, "comments": said["comments"], **{
                k: said[k] for k in ("decision", "tolerances_approved")}}:
            return self._approve_replay(project_id, d, who, said, grant)                        # a crash after the decision: only the records are owed
        if waiting.get(said["replay_id"]) != said["expected_digest"]:
            raise PolicyDenied("this replay does not wait for a decision on the record that was signed: questions.json lists what waits (replays)")
        for other in papers.reviewers(project_id, d["contract_id"]):
            if why := self.other_person(who["id"], other):
                raise PolicyDenied(f"whoever reviewed the code of this reproduction does not decide on its replay ({other} did): {why}")
        with self.cp.sent(project_id, "decision on a replay", {**grant, "at": self.cp.clock.ts()}, until=self.cp.clock.ts() + self.cp.ORDER_OVER_S):
            d = replays.review(project_id=project_id, principal=who, signed=grant["envelope"], **said)
        return self._approve_replay(project_id, d, who, said, grant)

    def _approve_replay(self, project_id: str, d: Mapping[str, Any], who: dict[str, str], said: Mapping[str, Any], grant: dict) -> dict:
        """CR-0170 point 5 (LLD A10): the expert's yes as the GRANTED REVIEW of the replay as it is stored now. Who grants, and on what, is read from the
        file that was verified. A no needs no approval. Safe to repeat; an approval that was taken back is not granted again."""
        rid, out = said["replay_id"], {"replay": said["replay_id"], "verdict": d["record"]["verdict"]}
        if said["decision"] == "REJECT":
            return out
        digest, state = record_digest(thaw(d["record"])), None
        with self.cp.store.read() as u:
            for p in u.projections.list("approval"):
                if p.data.get("project_id") == project_id and thaw(p.data.get("subject")) == {"type": REPLAY_SUBJECT, "id": rid} and thaw(p.data["binds"])["artifact_digests"] == [digest]:
                    state, out["approval"] = p.state, p.entity_id
        if state not in (None, "REQUESTED", "GRANTED"):
            raise PolicyDenied(f"the approval {out['approval']} of this replay is {state}: a new version of the product is replayed and decided on")
        if state is None:
            out["approval"] = self.cp.approvals.request(
                project_id=project_id, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"{REPLAY_SUBJECT}/{rid}"}, binds={"artifact_digests": [digest]},
                subject=(REPLAY_SUBJECT, rid), requested_by=CONTROLLER, required_role=REPLAY_ROLE, expires_in_s=REPLAY_APPROVAL_S)
        if state != "GRANTED":
            self.cp.approvals.grant(out["approval"], who, self.cp.approvals.record(out["approval"])["binds_digest"], decision={
                "decision": grant["authorization"], "item": f"{rid} {said['expected_digest']}", "verdict": "APPROVE", "signer": who["id"]})
        return out

    def _replay_approved(self, view: Any, project_id: str, replay_id: str, record: Mapping[str, Any], who: str, files: Iterable[Any]) -> bool:
        """Whether a GRANTED REVIEW of this person on exactly this stored record is in force, made from one of these signed files."""
        signed, digest = {p.data["authorization"] for p in files}, record_digest(thaw(record))
        return any(p.state == "GRANTED" and p.data["project_id"] == project_id and p.data["kind"] == "REVIEW" and p.data["required_role"] == REPLAY_ROLE and p.data["approver"]["id"] == who
                   and thaw(p.data["subject"]) == {"type": REPLAY_SUBJECT, "id": replay_id} and thaw(p.data["binds"])["artifact_digests"] == [digest]
                   and p.data["binds_digest"] == binds_digest(thaw(p.data["binds"])) and p.data["decision_binding"]["decision"] in signed
                   and datetime.fromisoformat(p.data["expires_at"].replace("Z", "+00:00")) > self.cp.clock.dt() for p in view.projections("approval"))

    def decision_problem(self, view: Any, project_id: str, replay_id: str, record: Mapping[str, Any]) -> str | None:
        """Why the decision in this record of a replay does not count now: the expert's file is read again, by the register and the roles as they are now, and a
        yes also needs its approval record (CR-0170 point 5): the file alone does not replace it.
        None: it counts. "": no file is on record yet, which a plane that stopped in between still owes."""
        from asmh.verify.api import decision_of
        files = [p for p in view.projections(f"record:{RECORD}") if p.data.get("project_id") == project_id and p.data.get("capability") == "REPLAY_DECISION"
                 and p.data["target"].get("replay") == replay_id]
        if not files:
            return ""
        try:
            stands = self._standing(project_id, "REPLAY_DECISION", files)
        except Unavailable as e:
            return e.detail
        for p, who in stands:
            said, review = decision_of(thaw(p.data["target"])), record.get("expert_review") or {}
            if (review.get("reviewer") or {}).get("id") == who and all(review.get(k) == said[k] for k in ("decision", "tolerances_approved")):
                if said["decision"] == "REJECT" or self._replay_approved(view, project_id, replay_id, record, who, [f for f, w in stands if w == who]):
                    return None
                return "the expert's yes has no approval record in force: no GRANTED REVIEW on the replay as it is stored"
        return "no signed decision of an expert stands behind it any more"

    def _replay_needs(self, project_id: str, d: Path) -> list[dict[str, Any]]:
        """The replays that an expert decides on. The record they read lies beside the questions, in `replays`."""
        from asmh.evals.api import write_text_atomic
        papers, out = self._papers(), []
        for w in papers.stage.open_decisions(project_id) if papers is not None else ():
            if w["what"] == "SCIENTIFIC_REPLAY":
                f, text = d / "replays" / f"{w['replay_id']}.json", json.dumps({k: w[k] for k in ("record", "remarks")}, indent=1, sort_keys=True) + "\n"
                if not f.is_file() or f.read_bytes() != text.encode("utf-8"):
                    f.parent.mkdir(parents=True, exist_ok=True)
                    write_text_atomic(f, text)
                out.append({"replay": w["replay_id"], "digest": w["digest"], "commit": w["commit"], "verdict": w["record"]["verdict"], "read": f"replays/{f.name}",
                            "scores": sorted(x["id"] for x in w["record"]["rubric"] if x["scoring_rule"] == "EXPERT")})
        return out

    def _not_overtaken(self, project_id: str, capability: str, name: str, subject: str, grant: dict) -> None:
        """A file about something is refused once one that was signed later was applied to it."""
        with self.cp.store.read() as u:
            later = [p.entity_id for p in u.projections.list(f"record:{RECORD}") if p.data.get("project_id") == project_id
                     and p.data.get("capability") == capability and p.data["result"].get(name) == subject
                     and p.data["result"]["signed_at"] > grant["granted_at"]]
        if later:
            raise PolicyDenied(f"a decision about {subject} that was signed later is in force ({later[-1]}): sign a new one")

    def _owner(self, project_id: str, grant: dict) -> dict[str, str]:
        self.cp.require_project_owner(project_id, grant["decided_by"], "owner operation")
        return {"id": grant["decided_by"], "kind": "human"}

    def _reopen_wait(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "wait", "escalation", "reason")
        cp, key, denied = self.cp, target["wait"], target["escalation"]
        rec = cp.waits.record(project_id, key) or {}
        if (rec.get("reopened") or {}).get("denied") == denied:       # a crash after the re-opening: only the record is owed
            return {"wait": key, "generation": rec.get("generation")}
        if denied not in [d["escalation"] for d in cp.waits.denied(project_id) if d["key"] == key]:
            raise ValidationError(f"wait {key!r} of {project_id} is not held by your denial of escalation {denied}")
        out = cp.reopen_wait(project_id, key, actor={"id": grant["decided_by"], "kind": "human"})
        return {"wait": key, "generation": out["generation"]}

    def _reopen_review(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "review", "approval", "reason")
        review, ask = self.cp.requirements.reopen_quality_review(
            project_id, by={"id": grant["decided_by"], "kind": "human"}, revoked=(target["review"], target["approval"]))
        return {"review": review, "asked": ask}

    def _exclude(self, project_id: str, target: dict, grant: dict) -> dict:
        _exactly(target, "task", "candidate", "reason")
        return {"exclusion": self.cp.exclude_from_increment(
            project_id, target["task"], candidate=target["candidate"], reason=target["reason"],
            actor={"id": grant["decided_by"], "kind": "human"})}

    def _accept_usage(self, project_id: str, target: dict, grant: dict) -> dict:
        from asmh.api.api import resolution_problem
        from asmh.core.api import ReadView
        with self.cp.store.read() as u:
            why = resolution_problem(ReadView(u), project_id, target)
        if why:
            raise ValidationError(why)
        return {"usage_record": target["usage_record"], "booked": "at its maximum"}

    def _revoke_evidence(self, project_id: str, target: dict, grant: dict) -> dict:
        cp = self.cp
        store = cp.evidence_store_of(project_id) if cp.evidence_store_of else None
        producer, service = cp.evidence_producers.get(project_id), cp.verification_service
        if service is not None and service.project != project_id:
            service = None
        if store is None or service is None and producer is None:
            raise Unavailable(f"no evidence store or producer is composed for {project_id}")
        if set(target) != {"evidence_id", "reason"}:
            raise ValidationError("an evidence revocation names exactly its evidence_id and reason")
        eid = str(target["evidence_id"])
        store.get(eid)                                           # this project's and verified, else NotFound
        done = eid in store.revoked_ids()                        # a crash after the append: only the record is owed
        if not done:
            def there() -> Any:
                with cp.sent(project_id, "revocation of evidence", {**grant, "at": cp.clock.ts()}, until=cp.clock.ts() + cp.ORDER_OVER_S):
                    return service.revoke_evidence(grant["envelope"], target)
            store.append_revocation(there() if service is not None else
                                    producer.revoke(eid, str(target["reason"]),
                                                    {"id": grant["decided_by"], "kind": "human"},
                                                    created_at=cp.clock.iso()))
        else:       # V-IB-01: the store tells its listeners only of a new row: a crash in between left a gate recorded PASS
            store.notify_revoked(eid)
        cp.evidence_revoked(project_id, eid)
        return {"revoked": eid, "already_revoked": done}


def _exactly(target: Mapping[str, Any], *names: str) -> None:
    if set(target) != set(names) or not all(isinstance(v, str) and v.strip() for v in target.values()):
        raise ValidationError(f"this operation names exactly {', '.join(names)}")


def _no_name_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(out := dict(pairs)) != len(pairs):
        raise ValueError("a name stands in it twice")
    return out


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def _whole(raw: bytes) -> bool:
    """Whether the bytes are a whole JSON text. A file that is still being copied is none."""
    try:
        json.loads(raw)
    except ValueError:
        return False
    except RecursionError:                                       # refused with its reason
        return True
    return True


def _parse(raw: bytes) -> Mapping[str, Any]:
    try:
        env = json.loads(raw, parse_constant=_no_constant)
        json.dumps(env, ensure_ascii=False).encode("utf-8")          # a lone surrogate has no digest
    except (ValueError, RecursionError):
        raise ValidationError("not JSON") from None
    if not isinstance(env, dict):
        raise ValidationError("not a signed envelope")
    return env


__all__ = ["OwnerOperations", "RECORD"]
