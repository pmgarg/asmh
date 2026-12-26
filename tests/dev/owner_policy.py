"""The policy that the E05 $0 run and the paid trial put in force (CP32 final closure decisions, "Policy activation";
FR-POL-03, FR-POL-04): the base bundle of this checkout with the signatures of its two registered human signers (author,
then a different security approver; tools/policy_sign.md), verified against the policy signers' register of the
PROTECTED governance ref, never against the dispatched checkout's copy and never against the synthetic development
keys of tests/dev/policy_fixtures.py. Every other development test keeps the synthetic keys.

Fail closed: no signature file, a signature that does not verify against the register (for example, one made with
development keys), or no register on the governance ref refuses the run before anything is composed.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
GOVERNANCE_REF = "governance/phase1-controls"
REGISTER_PATH = "governance/policies/policy-signers.json"


class OwnerPolicyRefused(RuntimeError):
    pass


def protected_register(root: Path = ROOT, path: str = REGISTER_PATH) -> bytes:
    """The policy signers' register (or the owner's file at `path`) as on the protected governance ref (fetched read-only, like the paid workflow's
    ledger and reviewer register): the checkout's own copy is whatever branch was dispatched and is never read."""
    ref = f"refs/remotes/origin/{GOVERNANCE_REF}"
    fetch = subprocess.run(["git", "-C", str(root), "fetch", "--no-tags", "--depth=1", "origin",
                            f"+refs/heads/{GOVERNANCE_REF}:{ref}"], capture_output=True, text=True)
    if fetch.returncode != 0:
        raise OwnerPolicyRefused(f"the protected governance ref could not be fetched: {fetch.stderr.strip()[-300:]}")
    show = subprocess.run(["git", "-C", str(root), "show", f"{ref}:{path}"], capture_output=True)
    if show.returncode != 0 or not show.stdout.strip():
        raise OwnerPolicyRefused(f"no owner's register at {GOVERNANCE_REF}:{path}")
    return show.stdout


def owner_signed_policy(*, bundle: Path | None = None, register: bytes | None = None,
                        root: Path = ROOT) -> tuple[Any, Path, dict[str, str]]:
    """(trust, bundle, activation) for a composed plane's policy_bundle=(trust, bundle). `activation` names what is in
    force (bundle name, version, digest, author, security approver, decision reference, register source); it holds
    no secret. `bundle` and `register` exist for the refusal tests; a run passes neither."""
    import json

    from asmh.policy.api import BASE_BUNDLE, PolicyTrust
    from asmh.policy.bundle import bundle_digest, bundle_meta, check_bundle_signature, read_bundle_files

    path = Path(bundle or BASE_BUNDLE)
    if not (path / "signatures" / "bundle.dsse.json").is_file():
        raise OwnerPolicyRefused(f"the policy bundle {path} carries no owner signatures (tools/policy_sign.md): "
                                 "a protected or paid run does not start on an unsigned policy")
    raw = protected_register(root) if register is None else register
    try:
        trust = PolicyTrust.from_records(json.loads(raw).get("signers", []))
        author, reviewer, ref = check_bundle_signature(path, trust)
    except Exception as e:  # noqa: BLE001 - any refusal of the signature refuses the run (fail closed)
        raise OwnerPolicyRefused(f"the policy bundle {path} is not signed by the registered signers: {e}") from None
    files = read_bundle_files(path)
    meta = bundle_meta(files)
    activation = {"name": str(meta.get("name")), "version": str(meta.get("version")), "digest": bundle_digest(files),
                  "author": author, "security_approver": reviewer, "decision_ref": ref,
                  "register": f"{GOVERNANCE_REF}:{REGISTER_PATH}" if register is None else "given"}
    return trust, path, activation
