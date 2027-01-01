"""The person's channel for the REQUIREMENT_REVIEW and the stakeholder map on a runner or a K4 deployment (C06.7,
FR-RQ-13, FR-IN-03; checkpoint 23 fix wave Fruntime-01), in the pattern of the source review and the qualification
test review:

* ``step(project_id)`` (a conductor worker, or a maintenance job of a K4 deployment):
  - writes ``<review_dir>/<project>/stakeholder-map-packet.json`` while the project has no stakeholder map and a
    proposed map is staged (``propose_map``); ingests ``stakeholder-map.json``, the owner's confirmation signed with
    their OWN OWNER_APPROVER key (``tools/reviewer_cli.py stakeholder-map``), through C's
    ``record_signed_stakeholder_map`` (register-verified; recorder = signer; label HUMAN);
  - writes ``<review_dir>/<project>/<review id>/packet.json`` for the open REQUIREMENT_REVIEW of the current set
    (C's ``quality_review_packet``); ingests ``decision.json``, the reviewer's decision signed with their own
    INDEPENDENT_VERIFIER or OWNER_APPROVER key (``tools/reviewer_cli.py requirement-review``), through C's
    ``record_signed_quality_review`` (register-verified; reviewer = signer; label HUMAN), then C settles the REVIEW
    approval through B as that reviewer (granted on PASS; on DEFECTS denied, with the defective requirements' SPEC
    approvals, so they go back for revision). CP23-04: the decision is committed with its settlement row before the
    file is consumed, and every step settles each recorded-but-unsettled decision from C's store
    (``reconcile_quality_reviews``: re-verified, applied idempotently, SETTLED only once every effect is applied), so
    a crash or error between the record and its effects is completed, never left as a DECIDED review with an open
    ask.
* A refused file (bad signature, revoked key, another review or ask, a signer without the ask's role, malformed) is
  moved aside with the reason; nothing is recorded. A recorded decision file is consumed once (moved aside as
  ``ingested``): it answers exactly the ask named in its packet, never a later one (checkpoint 23 pass 2 P2-RV-03). A
  missing file leaves the review open (the trial waits for the person: AWAITING_HUMAN).
* Checkpoint 27 / CP26-01: every signed decision is applied at most once. C commits the decision with its
  acknowledgement (``record:owner_decision_ack``, keyed by the signed digest, create-only) in one transaction and
  refuses an acknowledged decision (DecisionAlreadyApplied): a second delivery is moved aside as ``duplicate``, never
  applied again. The job keeps the channel directory's ack store (asmh.evals.decision_acks): created with the packet,
  a CLAIM before applying, the OUTCOME after, completed from the state store after an interrupted round; the offline
  importer (asmh.evals.owner_decision) reads it to tell a consumed decision from one never applied.
* Without a recorded map, the map packet is proposed from the project's discovery report (P2-RV-01) for the owner to
  review and sign. On a K4 deployment this step is the ``signed_requirement_review`` maintenance job
  (ControlPlane.requirement_review_dir).

What it trusts: only the reviewer register composed into C (``ControlPlane.reviewer_trust``) and committed state; the
files are untrusted input checked by C before anything is written.
"""
from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any, Callable

from asmh.core.api import AsmhError, ReadView, ValidationError, documents, key_counts, project_owners, same_json, thaw
from asmh.evals.review_files import move_aside, placed, refuse_aside, write_json_atomic, write_text_atomic

PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "packet.json", "decision.json", "refused.txt"
MAP_PACKET_FILE, MAP_FILE = "stakeholder-map-packet.json", "stakeholder-map.json"


class SignedRequirementReview:
    def __init__(self, cp: Any, review_dir: Any, *, log: Callable[[str], None] = print):
        self.cp, self.dir, self.log = cp, Path(review_dir), log
        self._proposed: dict[str, list] = {}

    def propose_map(self, project_id: str, smap: list) -> Path:
        """Stage the stakeholder map the owner is asked to confirm (e.g. from the discovery report); written as the
        packet the owner signs. Nothing is recorded until the signed confirmation verifies."""
        from asmh.req.api import stakeholder_map_packet
        self._proposed[project_id] = thaw(list(smap))
        f = self.dir / project_id / MAP_PACKET_FILE
        write_json_atomic(f, stakeholder_map_packet(project_id, smap))
        self._acks_ready(f.parent)
        return f

    # --- checkpoint 27 / CP26-01: the consumer's acknowledgement (asmh.evals.decision_acks)
    def _acks_ready(self, d: Path) -> bool:
        """The channel directory's ack store exists (created before any decision can arrive there: with the packet the
        decision answers), and every claim an interrupted round left without an outcome is completed from the state
        store (APPLIED when its acknowledgement committed). False (logged) when the store is not usable."""
        from asmh.evals import decision_acks as DA
        try:
            DA.ensure_store(d)
            for digest, name in DA.pending_claims(d):
                if self.cp.requirements.decision_ack(digest) is not None:
                    DA.record_outcome(d, digest, name, DA.APPLIED, "completed from the state store")
        except OSError as e:
            self.log(f"OWNER DECISION ACK STORE NOT USABLE in {d}: {e}: no decision is applied there")
            return False
        return True

    def _ingest(self, f: Path, got: tuple[Any, bytes], apply: Callable[[Any], Any] | None, refusal_file: Path,
                what: str, noted: str | None = None) -> tuple[str | None, str | None]:
        """One signed decision file, consumed at most once and applied at most once (checkpoint 27 / CP26-01):
        (1) a decision whose signed digest is already acknowledged in the state store is a DUPLICATE: never applied
        again, moved aside as ``duplicate``; (2) otherwise it is CLAIMED durably in the directory's ack store BEFORE it
        is applied; (3) it is applied by ``apply`` (C commits the decision and its acknowledgement in ONE transaction,
        create-only per signed digest); (4) the outcome (APPLIED / DUPLICATE / REFUSED) is written to the ack store,
        then the file is moved aside. The publisher (asmh.evals.owner_decision) reads the ack store to tell a consumed
        decision from one that was never applied. ``apply`` None: only a duplicate is consumed (the file is otherwise
        left as it is). Returns (APPLIED | DUPLICATE | REFUSED, or None when nothing was done; what to report)."""
        from asmh.evals import decision_acks as DA
        from asmh.req.api import DecisionAlreadyApplied
        signed, raw = got
        digest = DA.digest_of(signed)
        if digest is None or not self._acks_ready(f.parent):
            return None, None
        try:
            st = os.lstat(f)
        except FileNotFoundError:
            return None, None
        inode = [st.st_dev, st.st_ino]
        dup = f"{what} refused as a duplicate: signed decision {digest} was applied before; not applied again"
        if self.cp.requirements.decision_ack(digest) is not None:
            mine = DA.claim_of(f.parent, digest)
            if mine is not None and mine.get("inode") == inode:
                # this very file was applied (its acknowledgement committed) and the round was interrupted before
                # its consumption: completed now, never applied again
                DA.record_outcome(f.parent, digest, f.name, DA.APPLIED, "completed after an interrupted round")
                return DA.APPLIED, None
            if apply is None:
                DA.record_outcome(f.parent, digest, f.name, DA.DUPLICATE, "acknowledged before: not applied again")
                move_aside(f, raw, "duplicate")
                return DA.DUPLICATE, dup
        if apply is None:
            return None, None
        try:
            DA.claim(f.parent, digest, f.name, inode)
        except OSError as e:
            self.log(f"OWNER DECISION ACK STORE NOT USABLE in {f.parent}: {e}: {what} not applied")
            return None, None
        try:
            apply(signed)                 # C verifies, then refuses a decision it acknowledged before (duplicate)
        except DecisionAlreadyApplied as exc:
            DA.record_outcome(f.parent, digest, f.name, DA.DUPLICATE, str(exc))
            move_aside(f, raw, "duplicate")
            return DA.DUPLICATE, dup
        except AsmhError as exc:
            DA.record_outcome(f.parent, digest, f.name, DA.REFUSED, str(exc))
            refuse_aside(f, raw, f"{what} refused: {exc}", refusal_file)
            return DA.REFUSED, f"{noted or what} refused: {exc}"[:500]
        DA.record_outcome(f.parent, digest, f.name, DA.APPLIED)
        return DA.APPLIED, None

    def _read(self, f: Path) -> tuple[Any, bytes] | None:
        got = placed(f, self.log)
        if got is None:
            return None
        raw, _ = got
        try:
            return json.loads(raw.decode("utf-8")), raw
        except (ValueError, UnicodeDecodeError):
            return {"malformed": True}, raw

    def step(self, project_id: str) -> list[str]:
        out: list[str] = []
        with self.cp.store.read() as u:
            m = u.projections.get("record:stakeholder_map", project_id)
            prj = u.projections.get("project", project_id)
            owners = project_owners(ReadView(u), project_id)
            signed_map = m is not None and (m.data.get("authentication") or {}).get("path") == "SIGNED_REVIEWER_KEY"
        mf = self.dir / project_id / MAP_FILE
        if mf.parent.is_dir():
            self._acks_ready(mf.parent)         # CP26-01: the store exists; interrupted claims are completed
        if m is None and not (self.dir / project_id / MAP_PACKET_FILE).exists() and prj is not None:
            # checkpoint 23 pass 2 P2-RV-01: production stages the map the owner is asked to confirm, proposed from the
            # project's discovery report (the owner reviews, edits if needed, and signs it); before, nothing called
            # propose_map, so nobody was ever asked and the review never opened
            from asmh.req.api import proposed_stakeholder_map
            report = thaw(prj.data.get("discovery_report"))
            if isinstance(report, dict) and prj.state in ("DISCOVERY", "REQUIREMENTS"):
                f = self.propose_map(project_id, proposed_stakeholder_map(report, owner=min(owners, default=prj.data.get("owner"))))
                self.log(f"STAKEHOLDER MAP NEEDED: {f} (tools/reviewer_cli.py stakeholder-map --packet {f})")
                out.append(f"stakeholder map packet written {f}")
        out += self._signed_again(project_id)
        if mf.exists():
            # absent, or only a DEVELOPMENT stand-in's: the owner's map wins; once a signed map is recorded only a
            # duplicate of an applied decision is consumed (CP26-01), anything else is left as it was
            got = self._read(mf)
            if got is not None:
                done, note = self._ingest(
                    mf, got, None if signed_map else (lambda signed: self.cp.requirements.record_signed_stakeholder_map(
                        project_id, signed, idempotency_key=f"signed-map:{project_id}")),
                    mf.with_name(REFUSAL_FILE), "stakeholder map", "stakeholder map file")
                if done == "APPLIED":
                    out.append(f"stakeholder map of {project_id} confirmed (signed, HUMAN)")
                    move_aside(mf, got[1], "ingested")       # used once
                elif note is not None:
                    out.append(note)
        try:
            packet = self.cp.requirements.quality_review_packet(project_id)
        except AsmhError:
            # no review due (no map, no submitted set; or a DEFECTS settlement part-way, a member back in DRAFT)
            return out + self._settle(project_id)
        d = self.dir / project_id / packet["review_id"]
        if d.is_dir():
            self._acks_ready(d)
        pf = d / PACKET_FILE
        old = self._read(pf) if pf.exists() else None
        if old is None or not same_json(old[0], json.loads(json.dumps(packet))):
            # P2-RV-03: the packet names the ask now open; a re-ask (expiry, the owner's re-open) gets a new packet
            write_json_atomic(pf, packet)
            self._acks_ready(d)
            if packet.get("ask"):
                self.log(f"REQUIREMENT REVIEW NEEDED: {pf} (tools/reviewer_cli.py requirement-review --packet {pf})")
            out.append(f"requirement review packet written {pf}")
        df = d / DECISION_FILE
        got = self._read(df) if df.exists() else None
        if got is not None:
            # nothing recorded on a refusal: the file is refused (moved aside with the reason); a duplicate of an
            # applied decision is moved aside as such and never applied again (CP26-01)
            done, note = self._ingest(
                df, got, lambda signed: self.cp.requirements.record_signed_quality_review(
                    project_id, signed, idempotency_key=f"requirement-review-signed:{packet['review_id']}:"
                                                        f"{packet.get('ask')}"),
                d / REFUSAL_FILE, "requirement review decision")
            if done != "APPLIED":
                if note is not None:
                    out.append(note)
                return out + self._settle(project_id, d)
            # P2-RV-02/03: recorded; the file is consumed ONCE (moved to `ingested`), never left to answer a later
            # ask, and never reported as refused. CP23-04: the decision and its settlement row are committed in C's
            # store first, so the file is no longer needed to settle it: a crash after this move is completed from the
            # store by the next round (here, or the requirement_review job)
            move_aside(df, got[1], "ingested")
        return out + self._settle(project_id, d)

    def _signed_again(self, project_id: str) -> list[str]:
        """FR-04-8: a recorded map or review signed again with another key (``reviewer_cli.py sign-again``), placed where the first signature
        was. Any other file is left to the steps that follow."""
        out, root = [], self.dir / project_id
        for f in [root / MAP_FILE, *sorted(root.glob(f"*/{DECISION_FILE}"))]:
            got = self._read(f) if f.exists() else None
            if got is None or self.cp.requirements.signed_again_for(project_id, got[0]) is None:
                continue
            done, note = self._ingest(f, got, lambda signed: self.cp.requirements.record_signed_again(project_id, signed),
                                      f.with_name(REFUSAL_FILE), "signature given again")
            if done == "APPLIED":
                move_aside(f, got[1], "ingested")
                note = f"{f.name} of {project_id}: signed again, the decision is unchanged"
            if note is not None:
                out.append(note)
        return out

    def _settle(self, project_id: str, d: Path | None = None) -> list[str]:
        """CP23-04: settle every recorded-but-unsettled decision of the project from C's store (re-verified there).
        A decision VOIDed because its signature no longer verifies (a revoked key) while its ask is still open is no
        answer any more: its ingested file is set aside as ``voided`` so ``owner_steps`` asks the reviewer to sign the
        same ask again (with an ACTIVE key)."""
        out = self.cp.requirements.reconcile_quality_reviews(project_id)
        for note in out:
            if "not settled" in note and d is not None:
                write_text_atomic(d / "settle.txt", note + "\n")
        for ask in self.cp.requirements.resign_asks(project_id):
            for f in sorted((self.dir / project_id).glob(f"*/{DECISION_FILE}.ingested-*")):
                try:
                    raw = f.read_bytes()
                    body = json.loads(raw.decode("utf-8")).get("body") or {}
                except (OSError, ValueError, UnicodeDecodeError, AttributeError):
                    continue
                if isinstance(body, dict) and body.get("ask") == ask:
                    dest = f.with_name(f.name.replace(f"{DECISION_FILE}.ingested-", f"{DECISION_FILE}.voided-", 1))
                    try:
                        os.rename(f, dest)            # no longer an answer: owner_steps lists the ask again
                    except OSError:
                        continue
        return [x[:500] for x in out]


OWNER_ROLE = "owner"                 # the trusted directory's role that confirms a map and decides the REVIEW (C06.7)
REVIEWER_CLI = "tools/reviewer_cli.py"
CREDENTIAL_ENV = "ASMH_REVIEWER_CREDENTIAL_FILE"     # tools/reviewer_cli.py reads it too: the owner's own credential
CREDENTIAL_PLACEHOLDER = f'"${CREDENTIAL_ENV}"'     # shell-safe: the owner exports the path of their credential


def register_owners(trust: Any) -> dict[str, dict[str, Any]]:
    """The owners a plane's directory gets from the owner's reviewer register: whose OWNER_APPROVER key counts now. No
    register gives no owner."""
    from asmh.evals.reviewers import OWNER_APPROVER
    register = getattr(trust, "register", None)
    return {str(e["identity"]): {"kind": "human", "roles": [OWNER_ROLE]} for e in getattr(register, "entries", ())
            if e["role"] == OWNER_APPROVER and key_counts(e)}


class RequirementReviewChannel:
    """What a runner's development trial composes for the owner's requirement review (checkpoint 23 TB-2), in the
    pattern of the source review (:class:`asmh.evals.source_review.SourceReviewPort`):

    * ``review_dir``: where the plane's ``signed_requirement_review`` maintenance job
      (``ControlPlane.requirement_review_dir``) writes the packets and reads the owner's signed files (on the runner,
      under the trial's state directory, outside every sandbox root);
    * ``trust``: the reviewer register every signature is verified against (``ControlPlane.reviewer_trust``): the copy
      fetched from the PROTECTED governance ref, never the run's own files or the dispatched checkout;
    * ``principals``: each identity with an ACTIVE owner-registered OWNER_APPROVER key, as a human with the ``owner``
      role, for the plane's identity directory (C requires the signer of a map or review to be an owner of the trusted
      directory). Derived from the same protected register, never from a file the run or an agent can write.

    Nothing here holds or makes a key, and nothing decides on anyone's behalf: until the owner's signed files verify,
    the project waits at REQUIREMENTS (the conductor reports AWAITING_HUMAN, the trial is kept resumable)."""

    def __init__(self, review_dir: Any, trust: Any):
        if trust is None or getattr(trust, "register", None) is None:
            raise ValueError("a requirement review channel needs the owner's reviewer register (fail closed)")
        self.review_dir, self.trust = Path(review_dir), trust
        self.principals = register_owners(trust)

    def owner_steps(self, project_id: str | None) -> list[dict]:
        return owner_steps(self.review_dir, project_id)

    def owner_escalations(self, project_id: str | None) -> list[dict]:
        return owner_escalations(self.review_dir, project_id)


LEDGER_DIR = "owner-decisions-used"            # CP23-05/CP24-03: <review dir>/<this>: one delivery journal per request id
REQUEST_SUFFIX, SIGNED_SUFFIX = ".owner-request.json", ".owner-decision.json"
RUNNER_PLACEHOLDER = '"$RUNNER_NAME"'          # the runner's own name (GitHub sets it in every job)
REGISTER_PLACEHOLDER = '"$ASMH_REVIEWER_REGISTER"'   # the PROTECTED governance ref's register copy on the runner
DIGEST_PLACEHOLDER = '"$REQUEST_DIGEST"'       # the request_digest export-request printed on the runner


def _offline_steps(cli: str, kind: str, packet: Path, out: Path, ledger: Path, credential: str) -> dict:
    """Checkpoint 24 / CP23-05: the three commands of one owner decision. ``export`` and ``import`` run ON THE RUNNER
    and take no key; ``sign_offline`` runs on the owner's own machine, on the transferred request file only (names
    relative to the owner's working folder, never a runner path), with the owner's key."""
    q = shlex.quote
    req = packet.with_name(out.stem + REQUEST_SUFFIX)
    signed = out.stem + SIGNED_SUFFIX
    return {"export": f"python {cli} export-request --kind {kind} --packet {q(str(packet))} --runner "
                      f"{RUNNER_PLACEHOLDER} --out {q(str(req))}",
            "transfer_out": str(req),
            "sign_offline": f"python {cli} sign-offline --request {q(req.name)} --expect-digest {DIGEST_PLACEHOLDER} "
                            f"--credential-file {credential} --out {q(signed)}",
            "transfer_back": str(packet.with_name(signed)),
            "import": f"python {cli} import-decision --request {q(str(req))} --decision "
                      f"{q(str(packet.with_name(signed)))} --runner {RUNNER_PLACEHOLDER} --register "
                      f"{REGISTER_PLACEHOLDER} --ledger {q(str(ledger))} --out {q(str(out))}"}


def owner_steps(review_dir: Any, project_id: str | None, *, cli: str = REVIEWER_CLI,
                credential: str = CREDENTIAL_PLACEHOLDER) -> list[dict]:
    """What the owner must sign now, read from the packets the plane wrote: one entry per packet that has no signed
    answer next to it yet, with the exact commands (the file names are the ones the maintenance job reads).
    Checkpoint 24 / CP23-05: the owner's key never comes to the runner. Each entry gives ``export`` (on the runner:
    an exact digest-bound request), ``sign_offline`` (on the owner's own machine, on the transferred request only) and
    ``import`` (on the runner: register, scope, expiry and single-use checks, then the decision file below). The
    packets name the files only; the decision is always checked by C against committed state and the register."""
    if not project_id:
        return []
    root = Path(review_dir) / str(project_id)
    ledger = Path(review_dir) / LEDGER_DIR
    out: list[dict] = []
    mp = root / MAP_PACKET_FILE
    if mp.is_file() and not (root / MAP_FILE).exists() and not any(root.glob(f"{MAP_FILE}.ingested-*")):
        # (a map recorded from a signed file is never asked again: the job proposes a map only while none exists)
        out.append({"step": "stakeholder-map", "packet": str(mp), "out": str(root / MAP_FILE),
                    **_offline_steps(cli, "stakeholder-map", mp, root / MAP_FILE, ledger, credential)})
    for pf in sorted(root.glob(f"*/{PACKET_FILE}")) if root.is_dir() else ():
        got = None
        try:
            got = documents.read(pf, "the requirement review packet")
        except ValidationError as e:
            out.append({"step": "requirement-review", "packet": str(pf), "problem": f"{e}: the next round of the trial writes it again"})
            continue
        if not got.get("ask") or (pf.parent / DECISION_FILE).exists():
            continue
        if got["ask"] in _answered_asks(pf.parent):
            continue                         # this ask was answered (its decision consumed once); a re-ask is new
        out.append({"step": "requirement-review", "review_id": got.get("review_id"), "ask": got.get("ask"),
                    "packet": str(pf), "out": str(pf.parent / DECISION_FILE),
                    **_offline_steps(cli, "requirement-review", pf, pf.parent / DECISION_FILE, ledger, credential)})
    return out


def owner_escalations(review_dir: Any, project_id: str | None) -> list[dict]:
    """Checkpoint 27 / CP26-01: the owner-decision deliveries of this project that were ESCALATED (an ambiguous
    delivery is never repeated by itself: the owner checks it by hand), each with what is known and what to do next.
    Read from the delivery ledger ``<review dir>/owner-decisions-used``."""
    if not project_id:
        return []
    from asmh.evals.owner_decision import delivery_escalations
    return delivery_escalations(Path(review_dir) / LEDGER_DIR, Path(review_dir) / str(project_id))


def _answered_asks(d: Path) -> set:
    """The asks named by the decisions the job recorded and moved aside as ``ingested`` (a refused file is moved
    aside as ``refused`` and answers nothing)."""
    out = set()
    for f in d.glob(f"{DECISION_FILE}.ingested-*"):
        try:
            body = json.loads(f.read_text(encoding="utf-8")).get("body") or {}
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(body, dict) and body.get("ask"):
            out.add(body["ask"])
    return out


__all__ = ["LEDGER_DIR", "DECISION_FILE", "MAP_FILE", "MAP_PACKET_FILE", "PACKET_FILE", "RequirementReviewChannel",
           "SignedRequirementReview", "owner_escalations", "owner_steps"]
