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
    approvals, so they go back for revision).
* A refused file (bad signature, revoked key, another review or ask, a signer without the ask's role, malformed) is
  moved aside with the reason; nothing is recorded. A recorded decision file is consumed once (moved aside as
  ``ingested``): it answers exactly the ask named in its packet, never a later one (checkpoint 23 pass 2 P2-RV-03). A
  missing file leaves the review open (the trial waits for the person: AWAITING_HUMAN).
* Without a recorded map, the map packet is proposed from the project's discovery report (P2-RV-01) for the owner to
  review and sign. On a K4 deployment this step is the ``signed_requirement_review`` maintenance job
  (ControlPlane.requirement_review_dir).

What it trusts: only the reviewer register composed into C (``ControlPlane.reviewer_trust``) and committed state; the
files are untrusted input checked by C before anything is written.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, thaw
from asmh.evals.review_files import move_aside, refuse_aside, write_json_atomic, write_text_atomic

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
        return f

    def _read(self, f: Path) -> tuple[Any, bytes] | None:
        try:
            raw = f.read_bytes()
        except OSError:
            return None
        try:
            return json.loads(raw.decode("utf-8")), raw
        except (ValueError, UnicodeDecodeError):
            return {"malformed": True}, raw

    def step(self, project_id: str) -> list[str]:
        out: list[str] = []
        with self.cp.store.read() as u:
            m = u.projections.get("record:stakeholder_map", project_id)
            prj = u.projections.get("project", project_id)
            signed_map = m is not None and (m.data.get("authentication") or {}).get("path") == "SIGNED_REVIEWER_KEY"
        mf = self.dir / project_id / MAP_FILE
        if m is None and not (self.dir / project_id / MAP_PACKET_FILE).exists() and prj is not None:
            # checkpoint 23 pass 2 P2-RV-01: production stages the map the owner is asked to confirm, proposed from the
            # project's discovery report (the owner reviews, edits if needed, and signs it); before, nothing called
            # propose_map, so nobody was ever asked and the review never opened
            from asmh.req.api import proposed_stakeholder_map
            report = thaw(prj.data.get("discovery_report"))
            if isinstance(report, dict) and prj.state in ("DISCOVERY", "REQUIREMENTS"):
                f = self.propose_map(project_id, proposed_stakeholder_map(report, owner=prj.data.get("owner")))
                self.log(f"STAKEHOLDER MAP NEEDED: {f} (tools/reviewer_cli.py stakeholder-map --packet {f})")
                out.append(f"stakeholder map packet written {f}")
        if not signed_map and mf.exists():          # absent, or only a DEVELOPMENT stand-in's: the owner's map wins
            got = self._read(mf)
            if got is not None:
                signed, raw = got
                try:
                    self.cp.requirements.record_signed_stakeholder_map(project_id, signed,
                                                                       idempotency_key=f"signed-map:{project_id}")
                    out.append(f"stakeholder map of {project_id} confirmed (signed, HUMAN)")
                    move_aside(mf, raw, "ingested")       # used once
                except AsmhError as exc:
                    refuse_aside(mf, raw, f"stakeholder map refused: {exc}", mf.with_name(REFUSAL_FILE))
                    out.append(f"stakeholder map file refused: {exc}"[:500])
        try:
            packet = self.cp.requirements.quality_review_packet(project_id)
        except AsmhError:
            return out                                   # no review due (no map, no submitted set)
        d = self.dir / project_id / packet["review_id"]
        pf = d / PACKET_FILE
        old = self._read(pf) if pf.exists() else None
        if old is None or old[0] != json.loads(json.dumps(packet)):
            # P2-RV-03: the packet names the ask now open; a re-ask (expiry, the owner's re-open) gets a new packet
            write_json_atomic(pf, packet)
            if packet.get("ask"):
                self.log(f"REQUIREMENT REVIEW NEEDED: {pf} (tools/reviewer_cli.py requirement-review --packet {pf})")
            out.append(f"requirement review packet written {pf}")
        df = d / DECISION_FILE
        got = self._read(df) if df.exists() else None
        if got is None:
            return out
        signed, raw = got
        try:
            rid, apr = self.cp.requirements.record_signed_quality_review(
                project_id, signed, idempotency_key=f"requirement-review-signed:{packet['review_id']}:"
                                                    f"{packet.get('ask')}")
        except AsmhError as exc:
            # nothing was recorded: the file is refused (moved aside with the reason)
            refuse_aside(df, raw, f"requirement review decision refused: {exc}", d / REFUSAL_FILE)
            out.append(f"requirement review decision refused: {exc}"[:500])
            return out
        # P2-RV-02/03: recorded (or the same decision re-recorded); the file is consumed ONCE (moved to `ingested`),
        # never left to answer a later ask, and never reported as refused
        move_aside(df, raw, "ingested")
        with self.cp.store.read() as u:
            a = u.projections.get("approval", apr)
        if a is not None and a.state == "REQUESTED":
            try:
                out += self.cp.requirements.settle_quality_review(rid, apr, a.data["binds_digest"], grant=True)
            except AsmhError as exc:
                note = f"requirement review {rid} recorded; its REVIEW approval {apr} was not settled: {exc}"
                write_text_atomic(d / "settle.txt", note + "\n")
                out.append(note[:500])
        return out


__all__ = ["DECISION_FILE", "MAP_FILE", "MAP_PACKET_FILE", "PACKET_FILE", "SignedRequirementReview"]
