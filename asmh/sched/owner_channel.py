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

from asmh.core.api import PolicyDenied, ValidationError, is_under_any, prepare_state_dir
from asmh.sched.research_decisions import SOURCES_PATH, api_operation_in_force

REGISTER = "governance/reviewers/register.json"


def owner_channel(register: Any, directory: Any, *, sandbox_roots: Iterable[Any] = ()) -> dict[str, Any]:
    """The two ControlPlane arguments of the owner's signed files: ControlPlane(..., **owner_channel(register, directory)).
    `register`: the owner's reviewer register (REGISTER of the protected governance checkout); `directory`: created for this
    account alone. Raises when either is missing, reachable by a sandbox or writable by another account."""
    from asmh.evals.api import OWNER_APPROVER, ReviewerRegister, ReviewerTrust
    reg, d, roots = Path(os.fspath(register)), Path(os.fspath(directory)), tuple(sandbox_roots)
    if reg.is_symlink() or d.is_symlink():
        raise PolicyDenied("the reviewer register and the decision directory are named by their own path, not by a link")
    if not reg.is_file():
        raise ValidationError(f"no reviewer register at {reg}: without it no signed decision can be verified")
    for p in (reg, d):
        if roots and is_under_any(p, roots):
            raise PolicyDenied(f"{p} is inside (or contains) a sandbox or workspace root")
    for p in (reg, reg.resolve().parent):
        st = p.stat()
        if st.st_uid not in (os.getuid(), 0) or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PolicyDenied(f"{p} can be written by another account: the register decides whose signature counts")
    for p in reg.resolve().parent.parents:
        mode = p.stat().st_mode
        if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
            raise PolicyDenied(f"{p} can be written by another account: the register below it could be replaced")
    trust = ReviewerTrust(ReviewerRegister.load(reg))
    if not _owner_keys(trust, OWNER_APPROVER):
        raise ValidationError(f"{reg} has no active {OWNER_APPROVER} key: nobody could sign a decision")
    if d.exists() and (not d.is_dir() or d.stat().st_uid != os.getuid()):
        raise PolicyDenied(f"{d} is not a directory of this account")
    return {"reviewer_trust": trust, "requirement_review_dir": prepare_state_dir(d)}


def _owner_keys(trust: Any, role: str) -> list[Any]:
    return [e for e in trust.register.entries if e["role"] == role and e["status"] == "ACTIVE"]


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


__all__ = ["REGISTER", "owner_channel", "owner_channel_problems"]
