"""The person's source review in an unattended real-model trial (CR-0017 part 2, owner card 2026-12-16).

CR-0017 makes every specification prohibition a critical item of a JUDGED review of the source that, until phase 4
has a qualified judge, a PERSON decides through D's :class:`asmh.verify.api.HumanJudgedReview`. An evaluation run on
the self-hosted runner has no person inside the process, so this module carries the person's decision in and out:

* :class:`RunnerSourceReviewer` is the conductor's human port. For an open judged-review REVIEW it writes a review
  packet (the record's checklist, commit, tree and digests, plus the exact source as ``source.tar``) to a directory on
  the runner, and leaves the approval open until a signed decision file appears next to it. Every other approval goes
  to the evaluation operator unchanged.
* The person reads the source and signs the decision with their OWN registered key on their own account
  (``tools/reviewer_cli.py source-review``): a verdict for exactly every checklist item, the packet digest, after
  typing the confirmation phrase. Nothing here holds or makes a key, and nothing decides on anyone's behalf.
* The reviewer verifies the file against the reviewer register (ACTIVE key of the named identity in a signer role),
  the packet it answers (same record, snapshot and checklist digests) and the record's current state, and only then
  calls ``HumanJudgedReview.decide`` with that person as the principal. The reviewer role comes from the register (a
  trusted owner-registered record), never from the file. A forged, altered, stale or incomplete file is refused and
  the review stays open (the run ends AWAITING_HUMAN when nobody answers in time).
* Cold review CP21 P2-9 (equivalent-defect search): every file of the review is written atomically and durably (the
  packet, its source archive and the refusal: a crash mid-write keeps the old file), and a refused decision is moved
  aside under a durable unique name (UTC time and the digest of its bytes, never a per-process counter) with its
  reason beside it, so a restarted process never overwrites an earlier refused file (asmh.evals.review_files, shared
  with the qualification test review). A decision file that is not complete JSON is refused only once it has stayed
  unchanged for DECISION_SETTLE_S; a decision is applied once (a decided review is never decided again, whichever
  process asks).
* Checkpoint 22 cold review C1-10: a review whose verdict record committed but whose approval expired, went STALE or
  was revoked before the decision was finished is superseded by D (``HumanJudgedReview.reopen_undecidable``: OPEN
  again, the earlier verdict kept under ``superseded``) and asked afresh. The new packet names the round
  (``reopened``: how many decisions were superseded), so the earlier signed decision answers another packet and is
  refused, never applied to the new request; the person signs a fresh decision.
"""
from __future__ import annotations

import hashlib
import json
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Container, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, key_counts, record_digest, screen, shown_path, tar_tree_id, thaw, tree_archive
from asmh.evals.review_files import DECISION_SETTLE_S, settling, install_file, placed, refuse_aside, temp_name, write_json_atomic
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, OWNER_APPROVER, LoadedCredential, ReviewerTrust

PACKET_FORMAT = "asmh-source-review-packet/1"
DECISION_FORMAT = "asmh-source-review/1"
SIGNER_ROLES = (INDEPENDENT_VERIFIER, OWNER_APPROVER)   # the owner's own registered keys (no new key ceremony)
VERDICTS = ("PASS", "FAIL", "UNVERIFIABLE")             # = asmh.verify.judged_review.VERDICTS
REVIEWER_ROLE = "reviewer"                              # = asmh.verify.judged_review.REVIEW_ROLE
SUBJECT = "judged_review"
PACKET_FILE, SOURCE_FILE, DECISION_FILE, REFUSAL_FILE = "packet.json", "source.tar", "decision.json", "refused.txt"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def product_questions(tickets: Iterable[Mapping[str, Any]], subjects: Container[Any]) -> list[str]:
    """FR-06-3: what the product validation of this very candidate (its commit or tree) could not decide and asks a person (a page that shows a record more than once:
    asmh.verify.journeys). They are remarks: they fail nothing and need no verdict of their own."""
    out: list[str] = []
    for t in tickets:
        r = t.get("record") or {}
        for o in [r, *(r.get("occurrences") or ())] if t.get("status") == "OPEN" and not r.get("mandatory", True) else ():
            if o.get("subject") in subjects and isinstance(o.get("reproduction"), (list, tuple)):
                out += [str(x["question"]) for x in o["reproduction"] if isinstance(x, Mapping) and x.get("question")]
    return sorted(set(out))


def make_packet(project_id: str, record_id: str, record: Mapping[str, Any], approval_id: str,
                source_digest: str, questions: Iterable[str] = ()) -> dict:
    """What the person reviews: one judged review record (its checklist and the snapshot it is bound to) and the
    sha256 of the exported source archive. C1-10: a record whose earlier decision was superseded names the round
    (``reopened``), so a decision signed for an earlier round never verifies against this packet. ``questions``
    (:func:`product_questions`): what the person is told beside the checklist."""
    packet = {"format": PACKET_FORMAT, "project_id": str(project_id), "record_id": str(record_id),
              "check": record.get("check"), "family": record.get("family"),
              "commit": record.get("commit"), "tree": record.get("tree"),
              "snapshot_digest": record["snapshot_digest"], "checklist_digest": record["checklist_digest"],
              "checklist": [dict(i) for i in record.get("checklist") or ()],
              "criteria": list(record.get("criteria") or ()), "source_archive_sha256": str(source_digest)}
    reopened = _reopened(record)
    if reopened:
        packet["reopened"] = reopened
    if questions := list(questions):
        packet["questions"] = questions
    return packet


def _reopened(record: Mapping[str, Any]) -> int:
    """How many decisions of the judged review record were superseded (C1-10)."""
    return len(record.get("superseded") or ())


def packet_digest(packet: Mapping[str, Any]) -> str:
    return record_digest(dict(packet))


def _write_export(tmp: Path, data: bytes) -> None:
    """The exported archive to its new temporary name (made durable and installed by install_file)."""
    with open(tmp, "xb") as fh:
        fh.write(data)


def verify_source_archive(packet: Mapping[str, Any], data: bytes) -> list[str]:
    """Checkpoint 22 FEVALS-01: the paths of the packet's ``source.tar`` (``data``) once it is shown to be the packet's
    archive (its sha256) AND the exact tree the packet names (the git tree id recomputed from the archive alone:
    every tracked file, byte for byte, nothing left out or rewritten). Anything else is refused before the person is
    shown any source."""
    want = str(packet.get("source_archive_sha256") or "")
    if hashlib.sha256(data).hexdigest() != want:
        raise ValidationError("source.tar is not the archive this packet names (sha256 differs); nothing shown")
    tree = packet.get("tree")
    if not isinstance(tree, str) or not tree:
        raise ValidationError("the packet names no tree: its source cannot be checked; nothing shown")
    got, paths = tar_tree_id(data, tree)
    if got != tree:
        raise ValidationError(f"source.tar holds tree {got}, not the packet's tree {tree}: files are missing or "
                              "changed; nothing shown")
    return [shown_path(p) for p in paths]                    # V-RD-04


def _items_problem(packet: Mapping[str, Any], items: Mapping[str, Any]) -> str | None:
    names = [i["item"] for i in packet.get("checklist") or ()]
    got = {str(k): v for k, v in dict(items or {}).items()}
    if not names:
        return "the packet has no checklist"
    if set(got) != set(names) or any(v not in VERDICTS for v in got.values()):
        return f"a verdict ({'/'.join(VERDICTS)}) for exactly every checklist item {names} is needed"
    return None


def decision_body(packet: Mapping[str, Any], items: Mapping[str, str], *, identity: str, role: str, key_id: str,
                  notes: str = "", reviewed_at: str | None = None) -> dict:
    """The unsigned decision: bound to the packet digest and its record, snapshot and checklist."""
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not a source review packet")
    why = _items_problem(packet, items)
    if why:
        raise ValidationError(why)
    if role not in SIGNER_ROLES:
        raise PolicyDenied(f"a source review is signed with an owner key in one of {list(SIGNER_ROLES)}, not {role}")
    return {"format": DECISION_FORMAT, "packet_digest": packet_digest(packet), "project_id": packet["project_id"],
            "record_id": packet["record_id"], "snapshot_digest": packet["snapshot_digest"],
            "checklist_digest": packet["checklist_digest"], "items": {str(k): str(v) for k, v in items.items()},
            "notes": str(notes)[:2000], "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "reviewed_at": reviewed_at or _now()}


def confirmation_phrase(body: Mapping[str, Any]) -> str:
    return "REVIEWED " + record_digest(dict(body)).split(":", 1)[1][:16]


def sign_decision(body: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str]) -> dict:
    """Sign after the person types the exact confirmation phrase shown with the verdicts."""
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not a source review decision")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise PolicyDenied("the decision names another signer, role or key: not authorised for this credential")
    if credential.role not in SIGNER_ROLES:
        raise PolicyDenied(f"a {credential.role} credential cannot sign a source review")
    phrase = confirmation_phrase(body)
    shown = screen.marked(body)                                              # what is signed stays as it is
    lines = [f"Source review of record {shown['record_id']} (project {shown['project_id']})",
             f"Snapshot {shown['snapshot_digest']}", f"Checklist {shown['checklist_digest']}", "Verdicts:"]
    lines += [f"  {v:13} {k}" for k, v in sorted(shown["items"].items())]
    lines += [f"Signer {credential.identity} ({credential.role}, {credential.key_id})", "",
              f"Type exactly: {phrase}"]
    typed = confirm("\n".join(lines) + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the reviewer did not confirm this exact decision; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def verify_decision(decision: Mapping[str, Any], packet: Mapping[str, Any], trust: ReviewerTrust) -> dict:
    """The decision's body when it is a valid signature, by an ACTIVE owner key in a signer role, over a complete
    verdict set for exactly this packet. Raises PolicyDenied/ValidationError otherwise."""
    if not isinstance(decision, Mapping) or not isinstance(decision.get("body"), Mapping):
        raise ValidationError("not a signed source review decision")
    body = dict(decision["body"])
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not a source review decision")
    if body.get("packet_digest") != packet_digest(packet) or any(
            body.get(k) != packet.get(k) for k in ("project_id", "record_id", "snapshot_digest", "checklist_digest")):
        raise PolicyDenied("the decision answers another packet, record, source snapshot or checklist")
    conf = decision.get("confirmation") or {}
    if conf.get("phrase") != confirmation_phrase(body):
        raise PolicyDenied("the decision has no confirmation for its exact content")
    why = _items_problem(packet, body.get("items") or {})
    if why:
        raise ValidationError(why)
    r = body.get("reviewer") or {}
    if r.get("role") not in SIGNER_ROLES:
        raise PolicyDenied(f"a source review is signed with an owner key in one of {list(SIGNER_ROLES)}")
    trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, decision.get("signature"),
                 "source review")
    return body


def reviewer_principals(trust: ReviewerTrust) -> dict[str, dict]:
    """The people who may decide a source review, for the plane's identity directory: every identity with an ACTIVE
    owner-registered key in a signer role, as a human with the reviewer role (B's approver checks read the directory)."""
    return {str(e["identity"]): {"kind": "human", "roles": [REVIEWER_ROLE]} for e in trust.register.entries
            if e["role"] in SIGNER_ROLES and key_counts(e)}


class SourceReviewPort:
    """What a trial composes: the reviewer principals for its directory and fn(p, op) -> RunnerSourceReviewer."""

    def __init__(self, review_dir: Path, trust: ReviewerTrust, *, log: Callable[[str], None] = print):
        self.review_dir, self.trust, self.log = Path(review_dir), trust, log
        self.principals = reviewer_principals(trust)

    def __call__(self, p: Any, op: Any) -> "RunnerSourceReviewer":
        return RunnerSourceReviewer(p, op, self.review_dir, self.trust, log=self.log)


class RunnerSourceReviewer:
    """The conductor's human port for a real-model trial on the runner (see the module text). `op`: every approval
    that is not a judged review of the source. `review_dir`: where packets are written and decisions are read.
    `trust`: the reviewer register (owner-registered public keys). `repo`: the product repository (bare) that holds
    the reviewed commit. `log`: one line per packet, refusal and decision (the job log tells the person)."""

    reask_open = True       # the conductor asks again every round: a decision signed mid-run is taken (CP19-01)

    def __init__(self, p: Any, op: Any, review_dir: Path, trust: ReviewerTrust, *, repo: Path | None = None,
                 log: Callable[[str], None] = print):
        self.p, self.op, self.dir, self.trust, self.log = p, op, Path(review_dir), trust, log
        self.repo = Path(repo) if repo is not None else Path(p.product_repo)
        self.decided: list[dict] = []
        self.refused: list[dict] = []
        self._packets: dict[str, dict] = {}     # record id -> the packet this process wrote (never read back from disk)

    def roles(self, identity: str) -> tuple[str, ...]:
        """The reviewer role of a person with an ACTIVE owner key in the register (trusted record, never the file)."""
        return (REVIEWER_ROLE,) if any(self.trust.active(identity, r) for r in SIGNER_ROLES) else ()

    def waiting(self) -> list[str]:
        """Packets written and not yet decided (the person's open work)."""
        done = {d["record"] for d in self.decided}
        return sorted(r for r in self._packets if r not in done)

    def _record(self, rid: str) -> dict | None:
        with self.p.store.read() as u:
            rec = u.projections.get(f"record:{SUBJECT}", rid)
        return None if rec is None else dict(rec.data)

    def decide(self, a: Mapping[str, Any]):
        subj = a.get("subject") or {}
        if a.get("kind") != "REVIEW" or subj.get("type") != SUBJECT:
            return self.op.decide(a)
        rid, pid = str(subj.get("id")), str(a.get("project_id"))
        rec = self._record(rid)
        if rec is None:
            return None
        if rec.get("status") == "DECIDED" and not self._unfinished(rec):
            # C1-10: a verdict whose approval lapsed before it was decided is superseded and asked afresh (D); a
            # decided review is never decided again, whichever process asks
            if not self._judged().reopen_undecidable(pid, rid):
                return None
            rec = self._record(rid)
            if rec is None or rec.get("status") == "DECIDED":
                return None
        d = self.dir / rid
        packet = self._packet(d, pid, rid, rec, str(a.get("id") or ""))
        f = d / DECISION_FILE
        got = placed(f, self.log)
        if got is None:
            return None                     # left open: the conductor waits for the person (AWAITING_HUMAN)
        raw, mtime = got
        try:
            signed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            # the CLI renames a complete file into place; a file written in place by another tool may be read
            # half-written, so it is refused as malformed only once it has stayed unchanged for a while
            if settling(f, raw, mtime):
                return None
            self._refuse(rid, f, raw, "ValidationError: the decision file is not a complete JSON decision "
                                      f"(malformed, unchanged for {DECISION_SETTLE_S:g}s)")
            return None
        try:
            body = verify_decision(signed, packet, self.trust)
            who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
            self._judged().decide(pid, rid, who, body["items"], notes=body.get("notes", ""), signed={"packet": packet, "decision": signed})
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            now = self._record(rid)
            if now is not None and now.get("status") == "DECIDED":
                return None                 # another process decided it meanwhile: nothing to refuse, nothing twice
            self._refuse(rid, f, raw, f"{type(exc).__name__}: {exc}")
            return None
        self.decided.append({"record": rid, "reviewer": who["id"], "items": dict(body["items"])})
        self.log(f"source review {rid}: decided by {who['id']} {dict(body['items'])}")
        return None                         # decided by the person's review itself, not by the conductor

    def _judged(self):
        from asmh.verify.api import HumanJudgedReview
        return HumanJudgedReview(self.p.eng, self.p.cp.approvals, human_roles=self.roles)

    def _unfinished(self, rec: Mapping[str, Any]) -> bool:
        """Checkpoint 22 CP21-01 (equivalent defect): a review whose verdict record committed but whose approval is
        still REQUESTED (the deciding process was lost between the two writes). The person's signed decision is read
        and verified again and D finishes it only for that same person and verdicts (HumanJudgedReview.decide)."""
        apr = rec.get("approval")
        if not apr:
            return False
        with self.p.store.read() as u:
            a = u.projections.get("approval", str(apr))
        return a is not None and a.state == "REQUESTED"

    def _refuse(self, rid: str, f: Path, raw: bytes, msg: str) -> None:
        """Refused: the decision file is moved aside (durable unique name, its reason beside it) and the refusal the
        person reads is written atomically (asmh.evals.review_files.refuse_aside); the review stays open."""
        self.refused.append({"record": rid, "reason": msg})
        dest = refuse_aside(f, raw, msg, f.parent / REFUSAL_FILE)
        self.log(f"source review {rid}: decision REFUSED ({msg}); the review stays open"
                 + (f" (moved to {dest.name})" if dest is not None else ""))

    def _questions(self, pid: str, rec: Mapping[str, Any]) -> list[str]:
        store = getattr(self.p, "store", None)
        if store is None:
            return []
        with store.read() as u:
            return product_questions([thaw(x.data) for x in u.projections.list("record:defect_ticket") if x.data.get("project_id") == pid],
                                     (rec.get("commit"), rec.get("tree")))

    def _packet(self, d: Path, pid: str, rid: str, rec: Mapping[str, Any], approval: str) -> dict:
        pf = d / PACKET_FILE
        known = self._packets.get(rid)
        if known is not None and known["snapshot_digest"] == rec["snapshot_digest"] \
                and known["checklist_digest"] == rec["checklist_digest"] \
                and known.get("reopened", 0) == _reopened(rec):
            return known
        d.mkdir(parents=True, exist_ok=True)
        tar, tmp = d / SOURCE_FILE, temp_name(d / SOURCE_FILE)
        # cold review 4 N4-02: the export (up to 120 s) runs in the conductor's human turn; it reads only the product
        # repository and writes only this review's folder, so it runs without the plane's mutation lock
        # (PlaneLock.released), and the live runs' heartbeats, proposals and results are answered meanwhile. The
        # packet binds the record as read before (its snapshot and checklist digests); the decision is applied by
        # HumanJudgedReview, which re-checks the review as it is then
        # Checkpoint 22 FEVALS-01: the exact tree of the commit (asmh.core.api.tree_archive: ls-tree and the blobs,
        # each hashed to its id), never `git archive`, which obeys the candidate's own .gitattributes (export-ignore
        # hides files, export-subst and eol rewrite them); the commit's tree must be the record's tree
        lock = getattr(getattr(self.p, "cp", None), "mutations", None)
        try:
            with lock.released() if lock is not None else nullcontext():
                data, tree, _paths = tree_archive(self.repo, f"{rec['commit']}^{{commit}}")
            if rec.get("tree") is not None and tree != rec.get("tree"):
                raise ValidationError(f"commit {rec.get('commit')} has tree {tree}, not the record's tree "
                                      f"{rec.get('tree')}: no packet")
            _write_export(tmp, data)
            digest = hashlib.sha256(data).hexdigest()
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        install_file(tmp, tar)              # the complete archive replaces the old one durably, or nothing changes
        packet = make_packet(pid, rid, rec, approval, digest, self._questions(pid, rec))
        write_json_atomic(pf, packet)
        self._packets[rid] = packet
        # checkpoint 24 / CP23-05: the reviewer's key never comes to this runner: the folder goes to their own machine
        self.log(f"SOURCE REVIEW NEEDED: {d} (packet {packet_digest(packet)}); copy {pf.name} and source.tar to your "
                 f"own signing machine (never put your key on this runner), there review source.tar and sign with "
                 f"tools/reviewer_cli.py source-review --packet {pf.name} --credential-file <your key> --out "
                 f"{DECISION_FILE}, then copy only {DECISION_FILE} back to {d} (during the run, or after it: "
                 "tools/reviewer_cli.py source-review-verify checks the signed file)")
        return packet


__all__ = ["DECISION_FORMAT", "PACKET_FORMAT", "RunnerSourceReviewer", "SIGNER_ROLES", "SourceReviewPort",
           "confirmation_phrase", "decision_body", "make_packet", "packet_digest", "reviewer_principals",
           "sign_decision", "verify_decision", "verify_source_archive"]
