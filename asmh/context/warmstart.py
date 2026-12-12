"""Artifact warm-start from the verified baseline (S1.17.8; FR-CX-05; LLD C12.5; P01 HoH §4.3).

Every increment starts from the verified baseline the control plane holds (code commit, configuration digest, build
artifacts, evidence and capability register), never from a conversation. `start_increment` refuses a baseline whose
evidence does not verify against B's evidence store (signed, current, PASS, same project and commit), checks the
baseline commit out in a fresh workspace, and always returns an EMPTY conversation: conversation continuation is a separate,
optimisable context strategy that stays off until the evaluation runner has measured it (phase 7, C17); it cannot be
switched on through this function.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from asmh.core.interfaces import PreconditionFailed, ValidationError, is_digest, record_digest
from asmh.context.bundle import CandidateItem


@dataclass(frozen=True)
class VerifiedBaseline:
    project_id: str
    commit: str                                   # 40-hex workspace commit of the verified increment
    config_digest: str
    build_artifacts: Mapping[str, str]            # ref -> digest
    evidence: tuple[str, ...]                     # ids of the signed evidence records that make it verified
    capability_register_digest: str

    def digest(self) -> str:
        return record_digest({"project_id": self.project_id, "commit": self.commit, "config": self.config_digest,
                              "build": dict(sorted(self.build_artifacts.items())), "evidence": sorted(self.evidence),
                              "capability_register": self.capability_register_digest})


@dataclass(frozen=True)
class IncrementStart:
    baseline_digest: str
    workspace_commit: str
    workspace: str
    context_items: tuple[CandidateItem, ...]
    evidence: tuple[str, ...]
    conversation: tuple = field(default=())        # always empty (FR-CX-05)
    continuation: str = "NONE"


def _check_shape(b: VerifiedBaseline) -> None:
    if len(b.commit) != 40 or any(c not in "0123456789abcdef" for c in b.commit):
        raise ValidationError("baseline commit must be a full 40-hex commit id")
    for d in (b.config_digest, b.capability_register_digest, *b.build_artifacts.values()):
        if not is_digest(d):
            raise ValidationError(f"not a sha256 digest: {d!r}")
    if not b.evidence:
        raise PreconditionFailed("baseline has no evidence: it is not verified")


def verify_baseline_evidence(b: VerifiedBaseline, *, evidence_store: Any, current: Any) -> list[str]:
    """Each named record is read from B's append-only evidence store, which re-verifies its DSSE signature against
    the trust policy on every read (a tampered or unsigned row is not served). It must belong to this project,
    bind exactly the baseline commit, be CURRENT against the versions in force (K3 s4: not STALE, not REVOKED) and
    PASS. Returns the problems; empty = verified. `current` is asmh.thread CurrentVersions."""
    from asmh.thread.api import evidence_status   # control-plane only: the runtime image imports this package
    problems: list[str] = []
    revoked = evidence_store.revoked_ids()
    for eid in b.evidence:
        try:
            rec = evidence_store.get(eid)
        except Exception as e:                    # NotFound, EvidenceRejected, ...: fail closed
            problems.append(f"{eid}: {type(e).__name__}: {e}")
            continue
        if rec["project_id"] != b.project_id:
            problems.append(f"{eid}: evidence of another project")
        if rec["subject"]["source_commit"] != b.commit:
            problems.append(f"{eid}: evidence for commit {rec['subject']['source_commit']}, not the baseline")
        status = evidence_status(rec, current, revoked)
        if status != "CURRENT":
            problems.append(f"{eid}: evidence is {status}")
        if rec["result"]["outcome"] != "PASS":
            problems.append(f"{eid}: outcome {rec['result']['outcome']}")
    return problems


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise PreconditionFailed(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def checkout_baseline(repo: str | os.PathLike, commit: str, workspace: str | os.PathLike) -> str:
    """A fresh detached worktree of `repo` at exactly `commit`; refuses a workspace that already exists and checks
    that HEAD is the commit and the tree is clean afterwards."""
    repo, ws = Path(repo), Path(workspace)
    if ws.exists():
        raise PreconditionFailed(f"workspace {ws} already exists: an increment starts in a fresh workspace")
    if _git(repo, "cat-file", "-t", commit) != "commit":
        raise PreconditionFailed(f"{commit} is not a commit in {repo}")
    _git(repo, "worktree", "add", "--detach", str(ws), commit)
    head = _git(ws, "rev-parse", "HEAD")
    if head != commit or _git(ws, "status", "--porcelain"):
        raise PreconditionFailed(f"workspace is not a clean checkout of {commit} (HEAD {head})")
    return head


def start_increment(baseline: VerifiedBaseline, *, evidence_store: Any, current: Any,
                    repo: str | os.PathLike, workspace: str | os.PathLike) -> IncrementStart:
    """Warm-start: verify the baseline's signed evidence (refused if any record is missing, tampered, of another
    project or commit, STALE, REVOKED or not PASS), then check the baseline commit out in a fresh workspace. The
    conversation is always empty."""
    _check_shape(baseline)
    problems = verify_baseline_evidence(baseline, evidence_store=evidence_store, current=current)
    if problems:
        raise PreconditionFailed("baseline evidence does not verify", failed=problems)
    head = checkout_baseline(repo, baseline.commit, workspace)
    summary = ("Verified baseline " + baseline.digest() + "\n" + f"commit {baseline.commit}\n"
               f"config {baseline.config_digest}\ncapability register {baseline.capability_register_digest}\n"
               + "".join(f"build {r} {d}\n" for r, d in sorted(baseline.build_artifacts.items()))
               + "".join(f"evidence {e} CURRENT PASS\n" for e in sorted(baseline.evidence)))
    item = CandidateItem("EVIDENCE_SUMMARY", f"baseline/{baseline.digest()}", summary, "EVIDENCE_AUDIT", pinned=False)
    return IncrementStart(baseline.digest(), head, str(Path(workspace)), (item,), tuple(sorted(baseline.evidence)))
