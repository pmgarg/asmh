"""The owner's signed decisions on a running control plane, composed in one step (FR-RS-02, FR-RS-04; S2.3.1; C06.7).

The research sources, a research depth, a claim check, a requirement review and the stakeholder map are decided by files the
owner signs with tools/reviewer_cli.py. A plane reads them only when it holds two things: the reviewer register that says whose
key counts, and the directory where the packets are written and the signed files are put. Without them it refuses everything the
owner would have decided, so a phase 2 plane that starts without them says so (`owner_channel_problems`, logged by start()).

Trusted: the register file, so nobody but the control plane's own account may be able to write it. Not trusted: the files in the
directory (every one is verified against the register). The directory is still kept from other accounts, because the packets
in it are what the owner reads before signing. The register is read once: a revoked key stops counting at the next start."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Iterable

from asmh.core.api import PolicyDenied, ValidationError, is_under_any, key_counts, prepare_state_dir
from asmh.sched.research_decisions import SOURCES_PATH, api_operation_in_force

REGISTER = "governance/reviewers/register.json"


def owner_channel(register: Any, directory: Any, *, sandbox_roots: Iterable[Any] = (), register_owners: Iterable[int] = ()) -> dict[str, Any]:
    """The two ControlPlane arguments of the owner's signed files: ControlPlane(..., **owner_channel(register, directory)).
    `register`: the owner's reviewer register (REGISTER of the protected governance checkout); `directory`: created for this
    account alone; `register_owners`: further accounts (uids) that may hold the register, for a governance checkout this account
    can only read. Raises when either path is missing, reachable by a sandbox or replaceable by another account."""
    from asmh.evals.api import OWNER_APPROVER, ReviewerRegister, ReviewerTrust
    reg, d, roots = Path(os.fspath(register)).absolute(), Path(os.fspath(directory)).absolute(), tuple(sandbox_roots)
    if reg.is_symlink() or d.is_symlink():
        raise PolicyDenied("the reviewer register and the decision directory are named by their own path, not by a link")
    if not reg.is_file():
        raise ValidationError(f"no reviewer register at {reg}: without it no signed decision can be verified")
    if d.exists() and (not d.is_dir() or d.stat().st_uid != os.getuid()):
        raise PolicyDenied(f"{d} is not a directory of this account")
    for p in (reg, d):
        if roots and is_under_any(p, roots):
            raise PolicyDenied(f"{p} is inside (or contains) a sandbox or workspace root")
    only_written_by(reg, {0, os.getuid(), *register_owners}, "the register decides whose signature counts")
    only_written_by(d.parent, {0, os.getuid()}, "the owner reads the packets in it before signing")
    trust = ReviewerTrust(ReviewerRegister.load(reg))
    if not _owner_keys(trust, OWNER_APPROVER):
        raise ValidationError(f"{reg} has no active {OWNER_APPROVER} key: nobody could sign a decision")
    return {"reviewer_trust": trust, "requirement_review_dir": prepare_state_dir(d)}


def only_written_by(path: Path, owners: set[int], why: str) -> None:
    """`path` and every directory above it belong to `owners` and no other account may write there: whoever can write one of
    them can replace what lies below. A directory with the sticky bit (/tmp) lets nobody replace another account's entry."""
    path = path.resolve()
    for p in (path, *path.parents):
        if not p.exists():
            continue
        st = p.stat()
        open_to_all = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not (p.is_dir() and st.st_mode & stat.S_ISVTX)
        if st.st_uid not in owners or open_to_all:
            raise PolicyDenied(f"{p} can be written by another account (owner uid {st.st_uid}, mode {st.st_mode & 0o7777:o}): {why}. "
                               "Remove group and world write (chmod g-w,o-w), or place it elsewhere")


def _owner_keys(trust: Any, role: str) -> list[Any]:
    return [e for e in trust.register.entries if e["role"] == role and key_counts(e)]


def owner_channel_problems(cp: Any) -> list[str]:
    """What the owner cannot decide on this plane as it is composed (phase 2 and later; empty: nothing)."""
    if cp.deployed_phase < 2:
        return []
    from asmh.evals.api import OWNER_APPROVER
    missing = [what for what, there in (
        ("a reviewer register (reviewer_trust)", cp.reviewer_trust is not None),
        ("a decision directory (requirement_review_dir)", cp.requirement_review_dir is not None)) if not there]
    if not missing and not _owner_keys(cp.reviewer_trust, OWNER_APPROVER):
        missing = [f"an active {OWNER_APPROVER} key in the reviewer register"]
    if not missing:
        return []
    sources = "" if api_operation_in_force(SOURCES_PATH, "put") else "the research sources, "
    return [f"phase 2 runs without {' and '.join(missing)}: the owner cannot decide {sources}a research depth or a claim check, so "
            "research stays closed or waits. Compose asmh.sched.api.owner_channel(register, directory) into the ControlPlane"]


__all__ = ["REGISTER", "only_written_by", "owner_channel", "owner_channel_problems"]
