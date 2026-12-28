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
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable, Mapping
from typing import Any

from asmh.core.interfaces import PreconditionFailed, ValidationError, is_digest, record_digest
from asmh.context.bundle import CandidateItem


INTAKE_BASIS = "OWNER_ACCEPTED_INTAKE"


@dataclass(frozen=True)
class VerifiedBaseline:
    """The baseline an increment starts from. `commit` is what is checked out: normally the protected branch's MERGE
    commit (D's record:verified_baseline). The signed gate evidence binds the candidate the verifier ran on,
    `verified_commit`; the integration controller verified that the merge produced `tree`. So when the two differ,
    the evidence is checked against `verified_commit` and the checkout must have exactly `tree` (a merge commit
    without its verified tree is refused). When `verified_commit` is absent, the evidence must bind `commit`."""
    project_id: str
    commit: str                                   # 40-hex commit checked out for the increment
    config_digest: str
    build_artifacts: Mapping[str, str]            # ref -> digest
    evidence: tuple[str, ...]                     # ids of the signed evidence records that make it verified
    capability_register_digest: str
    verified_commit: str | None = None            # the candidate the signed evidence binds (defaults to commit)
    tree: str | None = None                       # the integration-verified tree of `commit`
    sequence: int | None = None                   # the record's sequence (0 = baseline 0, CR-0010)
    basis: Mapping[str, Any] | None = None        # {"kind": "OWNER_ACCEPTED_INTAKE", "approval_id"} for baseline 0
    begins: str | None = None                     # CR-0151: the commit the product started from, where the repository is older than the product

    @property
    def owner_intake(self) -> bool:
        """CR-0010 baseline 0: the owner-accepted intake commit, made current by the DISCOVERY approval."""
        return isinstance(self.basis, Mapping) and self.basis.get("kind") == INTAKE_BASIS

    @property
    def evidence_commit(self) -> str:
        return self.verified_commit or self.commit

    def digest(self) -> str:
        d = {"project_id": self.project_id, "commit": self.commit, "config": self.config_digest,
             "build": dict(sorted(self.build_artifacts.items())), "evidence": sorted(self.evidence),
             "capability_register": self.capability_register_digest}
        if self.verified_commit is not None or self.tree is not None:
            d.update(verified_commit=self.verified_commit, tree=self.tree)
        if self.sequence is not None or self.basis is not None:
            d.update(sequence=self.sequence, basis=None if self.basis is None else dict(self.basis))
        return record_digest(d)


@dataclass(frozen=True)
class IncrementStart:
    baseline_digest: str
    workspace_commit: str
    workspace: str
    context_items: tuple[CandidateItem, ...]
    evidence: tuple[str, ...]
    conversation: tuple = field(default=())        # always empty (FR-CX-05)
    continuation: str = "NONE"


def _hex40(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 40 and all(c in "0123456789abcdef" for c in v)


def _check_shape(b: VerifiedBaseline) -> None:
    if not _hex40(b.commit):
        raise ValidationError("baseline commit must be a full 40-hex commit id")
    if b.verified_commit is not None and not _hex40(b.verified_commit):
        raise ValidationError("verified_commit must be a full 40-hex commit id")
    if b.tree is not None and not _hex40(b.tree):
        raise ValidationError("tree must be a full 40-hex tree id")
    if b.verified_commit not in (None, b.commit) and b.tree is None:
        raise PreconditionFailed("a merge-commit baseline needs the integration-verified tree (fail closed)")
    for d in (b.config_digest, b.capability_register_digest, *b.build_artifacts.values()):
        if not is_digest(d):
            raise ValidationError(f"not a sha256 digest: {d!r}")
    if b.sequence is not None and (type(b.sequence) is not int or b.sequence < 0):
        raise ValidationError("sequence must be a non-negative integer")
    if b.basis is not None and not b.owner_intake:
        raise PreconditionFailed(f"unknown baseline basis {dict(b.basis) if isinstance(b.basis, Mapping) else b.basis!r}"
                                 " (fail closed)")
    if b.owner_intake:                            # CR-0010: baseline 0 only, never mixed with evidence
        aid = b.basis.get("approval_id")
        if b.sequence != 0:
            raise PreconditionFailed("an owner-accepted intake basis is only valid for baseline 0 (sequence 0)")
        if b.evidence:
            raise PreconditionFailed("an owner-accepted intake baseline carries no evidence (CR-0010)")
        if not isinstance(aid, str) or not aid:
            raise ValidationError("an owner-accepted intake basis names its DISCOVERY approval_id")
        if b.verified_commit not in (None, b.commit):
            raise PreconditionFailed("an owner-accepted intake baseline is the intake commit itself, not a merge")
        return
    if not b.evidence:
        raise PreconditionFailed("baseline has no evidence: it is not verified")


def baseline_currency(b: VerifiedBaseline, current: Any, superseded: Mapping[str, int] | None = None) -> Any:
    """Checkpoint 28 (CP26-05, CR-0030): the verification currency a baseline's evidence is judged against: the
    versions in force NOW (`current`: requirement, suite, environment and policy versions, asmh.thread CurrentVersions)
    with the baseline's OWN subject: the candidate its merge verified (`evidence_commit`) and the build artifacts the
    integration controller recorded with it. Never the subject of the task that is about to start from it (a fresh task
    has no candidate, a later one another: its currency would make every record of a verified baseline STALE).

    Checkpoint 31 (E05, the owner's change on a delivered project): `superseded` {requirement id: version}, the
    project's requirement versions an APPROVED successor has SUPERSEDED (K2 Q04, read from committed state by the
    caller). A baseline was verified against such a version; the change's increment, the only way its successor is
    ever verified, starts from that baseline (before: every record of it read STALE and no build of the change could
    start). A version not in force for any other reason (withdrawn, or moved on under the same id) stays STALE, and an
    id in force keeps its current version."""
    import dataclasses
    reqs = {**{str(k): int(v) for k, v in dict(superseded or {}).items()}, **dict(current.requirements)}
    return dataclasses.replace(current, source_commit=b.evidence_commit,
                               artifact_digests=frozenset(b.build_artifacts.values()), requirements=reqs)


def recorded_suites(b: VerifiedBaseline, evidence_store: Any) -> dict[str, list[str]]:
    """Suite id -> the suite digests the baseline's evidence was recorded with. A record that cannot be read is left out here and refused
    by :func:`verify_baseline_evidence`."""
    out: dict[str, set[str]] = {}
    for eid in b.evidence:
        try:
            ts = evidence_store.get(eid)["test_suite"]
        except Exception:  # noqa: BLE001 - reported, and refused, by the verification that follows
            continue
        out.setdefault(ts["suite_id"], set()).add(ts["digest"])
    return {k: sorted(v) for k, v in out.items()}


def verify_baseline_evidence(b: VerifiedBaseline, *, evidence_store: Any, current: Any) -> list[str]:
    """Each named record is read from B's append-only evidence store, which re-verifies its DSSE signature against
    the trust policy on every read (a tampered or unsigned row is not served). It must belong to this project,
    bind exactly the baseline commit, be CURRENT against the versions in force (K3 s4: not STALE, not REVOKED) and
    PASS. Returns the problems; empty = verified. `current` is asmh.thread CurrentVersions."""
    from asmh.thread.api import evidence_status, stale_reasons   # control-plane only: the runtime image imports it
    if not b.evidence:                            # nothing signed: never "verified" by evidence (CR-0010 is separate)
        return ["baseline has no signed evidence"]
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
        if rec["subject"]["source_commit"] != b.evidence_commit:
            problems.append(f"{eid}: evidence for commit {rec['subject']['source_commit']}, not the verified "
                            f"candidate {b.evidence_commit}")
        status = evidence_status(rec, current, revoked)
        if status == "STALE":
            problems.append(f"{eid}: evidence is STALE ({', '.join(stale_reasons(rec, current))})")
        elif status != "CURRENT":
            problems.append(f"{eid}: evidence is {status}")
        if rec["result"]["outcome"] != "PASS":
            problems.append(f"{eid}: outcome {rec['result']['outcome']}")
    return problems


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", env=env)
    if r.returncode != 0:
        raise PreconditionFailed(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def checkout_baseline(repo: str | os.PathLike, commit: str, workspace: str | os.PathLike, *,
                      tree: str | None = None, begins: str | None = None) -> str:
    """A fresh, self-contained git checkout of `repo` at exactly `commit` (its own object store holding only the
    commit's history, no remote, no link back to `repo`): the workspace is mounted into an untrusted sandbox on its
    own, so it must not depend on, or expose, the project repository's git directory (a linked worktree would do
    both). Refuses a workspace that already exists and checks that HEAD is the commit, the tree is clean and (when
    given) HEAD's tree is exactly `tree`. With `begins` (CR-0151) the history of the checkout begins at that commit, and nothing of what was before
    it is in the workspace: an earlier product that was taken away is no source for this one. Any failure after the directory was created removes it again."""
    repo, ws = Path(repo), Path(workspace)
    if ws.exists():
        raise PreconditionFailed(f"workspace {ws} already exists: an increment starts in a fresh workspace")
    if _git(repo, "cat-file", "-t", commit) != "commit":
        raise PreconditionFailed(f"{commit} is not a commit in {repo}")
    ws.mkdir(parents=True)
    try:
        _git(ws, "init", "-q")
        _git(ws, "fetch", "-q", "--no-tags", "--no-write-fetch-head", str(repo.resolve()), commit)
        _git(ws, "checkout", "-q", "--detach", commit)
        head = _git(ws, "rev-parse", "HEAD")
        if head != commit or _git(ws, "status", "--porcelain"):
            raise PreconditionFailed(f"workspace is not a clean checkout of {commit} (HEAD {head})")
        if begins is not None:
            _git(ws, "merge-base", "--is-ancestor", begins, commit)          # raises when it is not
            (ws / ".git" / "shallow").write_text(f"{begins}\n")
            _git(ws, "reflog", "expire", "--expire=now", "--all")
            _git(ws, "repack", "-a", "-d", "-q")
            _git(ws, "prune", "--expire=now")
        if tree is not None:
            got = _git(ws, "rev-parse", "HEAD^{tree}")
            if got != tree:
                raise PreconditionFailed(f"checkout of {commit} has tree {got}, not the integration-verified {tree}")
    except BaseException:
        shutil.rmtree(ws, ignore_errors=True)
        raise
    return head


def start_increment(baseline: VerifiedBaseline, *, evidence_store: Any, current: Any,
                    repo: str | os.PathLike, workspace: str | os.PathLike,
                    approval_current: Callable[[str, str], bool] | None = None) -> IncrementStart:
    """Warm-start: verify the baseline's signed evidence (refused if any record is missing, tampered, of another
    project or of another commit than the verified candidate, STALE, REVOKED or not PASS), then check the baseline
    commit out in a fresh workspace (with the integration-verified tree when given). The conversation is always
    empty.

    CR-0010 baseline 0 (sequence 0, basis OWNER_ACCEPTED_INTAKE, no evidence): instead of signed evidence,
    `approval_current(approval_id, commit)` must hold, i.e. the owner's DISCOVERY approval is GRANTED, current and
    binds exactly the intake commit. No port, or the port says no: refused. Every other baseline needs signed,
    current PASS evidence; an intake basis is never accepted together with evidence or at another sequence."""
    _check_shape(baseline)
    if baseline.owner_intake:
        aid = baseline.basis["approval_id"]
        if approval_current is None:
            raise PreconditionFailed("baseline 0 is owner-accepted intake but no approval_current port is composed")
        if approval_current(aid, baseline.commit) is not True:
            raise PreconditionFailed(f"DISCOVERY approval {aid} is not current for intake commit {baseline.commit}")
    else:
        problems = verify_baseline_evidence(baseline, evidence_store=evidence_store, current=current)
        if problems:
            raise PreconditionFailed("baseline evidence does not verify: " + "; ".join(problems)[:600], failed=problems)
    head = checkout_baseline(repo, baseline.commit, workspace, tree=baseline.tree, begins=baseline.begins)
    summary = ("Verified baseline " + baseline.digest() + "\n" + f"commit {baseline.commit}\n"
               + (f"verified candidate {baseline.verified_commit}\ntree {baseline.tree}\n"
                  if baseline.verified_commit or baseline.tree else "")
               + f"config {baseline.config_digest}\ncapability register {baseline.capability_register_digest}\n"
               + "".join(f"build {r} {d}\n" for r, d in sorted(baseline.build_artifacts.items()))
               + "".join(f"evidence {e} CURRENT PASS\n" for e in sorted(baseline.evidence))
               + (f"baseline 0: owner-accepted intake, DISCOVERY approval {baseline.basis['approval_id']} CURRENT\n"
                  if baseline.owner_intake else ""))
    item = CandidateItem("EVIDENCE_SUMMARY", f"baseline/{baseline.digest()}", summary, "EVIDENCE_AUDIT", pinned=False)
    return IncrementStart(baseline.digest(), head, str(Path(workspace)), (item,), tuple(sorted(baseline.evidence)))
