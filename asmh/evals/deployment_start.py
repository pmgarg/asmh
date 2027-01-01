"""The start of a control plane on a deployment (FR-POL-04, FR-RL-01; review 4, finding D-5): the one path that puts the owner's signed policy
bundle in force and reads the deployment's files, so that nobody composes these pieces by hand.

:func:`start_control_plane` reads the deployment's file ``$ASMH_CONTROL_PLANE_CONFIG`` (:data:`FORMAT`, outside the checkout; an example is
``tools/control_plane_deployment.example.json``) and, in this order,

1. takes the policy signers' register and the owner's reviewer register from the file's paths, and builds the plane with a policy engine
   whose registry is empty, and with the owner's channel (asmh.sched.api.owner_channel);
2. runs the plane's recovery (``ControlPlane.start``), so that a store that was cut or changed is refused before anything is written to it;
3. gives the registry its durable rollback state (``ControlPlane.policy_registry``) and loads the bundle: the one shipped with the package,
   or the file's ``policy_bundle``;
4. reads the dependency configuration. It is optional: what is missing is in ``Deployment.problems`` and in the log, and then no package
   reaches a project (asmh.evals.deployment_dependencies).

:meth:`Deployment.verification_plane_of` is QualifiedTrialRunner's ``verification_plane_of`` on this plane with that configuration.

Fail closed: a file, register, signature or rollback state that is missing or wrong refuses the start (PolicyDenied, every reason named).

Trust: the runner service's file and the two registers, which nobody but this account or root may be able to write (or an account the file names in ``register_owners``), and which are not the
dispatched checkout's own copies. NOT trusted: the bundle's bytes (two registered people signed them) and an older signed bundle (the event
log holds the highest serial that was in force; its chain is checked by step 2 against the log anchor the caller composes)."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied
from asmh.evals.deployment import ProtectedQaSigners, production_verification_plane_of
from asmh.evals.deployment_dependencies import DEPENDENCY_ENV, dependency_config
from asmh.policy.api import BASE_BUNDLE, BundleRefused, PolicyBundleRegistry, PolicyEngine, PolicyTrust

PLANE_ENV = "ASMH_CONTROL_PLANE_CONFIG"
FORMAT = "asmh-control-plane-deployment/1"
PATHS: Mapping[str, str] = {
    "policy_signers": "the policy signers' register (governance/policies/policy-signers.json of the protected governance checkout)",
    "reviewer_register": "the reviewer register (governance/reviewers/register.json of the protected governance checkout)",
    "decision_directory": "the directory for the owner's packets and signed files",
}
_KEYS = {"format", "operations_project", "policy_bundle", "register_owners", *PATHS}
log = logging.getLogger("asmh.deployment")


@dataclass
class Deployment:
    """A started control plane. ``problems``: what the owner or the operator has not provided; each closes its own path only."""
    cp: Any
    registry: PolicyBundleRegistry
    checkout: Path | str | None
    dependency_config: str | os.PathLike | None
    problems: list[str] = field(default_factory=list)

    def qualified_problems(self) -> list[str]:
        """What a qualified trial still misses on this plane now: the event log's anchor, data protection, the model inventory. They
        are ports or later steps of the caller (``log_anchor``, ``compose_data_protection``, the model gateway), and without them a
        qualified trial refuses the plane (asmh.evals.production). Without the anchor a cut event log is not noticed, so the policy
        bundle's rollback protection holds only against a changed log, not against an older copy of the whole store."""
        return [*self.cp.recovery_problems(), *self.cp.data_protection_problems(), *self.cp.model_inventory_problems()]

    def verification_plane_of(self, *, qa_signers: ProtectedQaSigners, **ports: Any) -> Callable[[str], Any]:
        if qa_signers.checkout != self.checkout:
            raise PolicyDenied("the QA signers' register is checked against another checkout than this deployment's")
        return production_verification_plane_of(self.cp, qa_signers=qa_signers, dependency_config=self.dependency_config or "", **ports)


def _config(path: Any, checkout: Path | str | None) -> dict[str, Any]:
    def inside(p: Path) -> bool:
        return checkout is not None and p.resolve().is_relative_to(Path(checkout).resolve())
    if not path or not str(path).strip():
        raise PolicyDenied(f"OWNER: no control plane deployment file (${PLANE_ENV}, format {FORMAT}: operations_project, {', '.join(PATHS)})")
    p = Path(path).expanduser()
    if inside(p):
        raise PolicyDenied(f"${PLANE_ENV} names a file inside the dispatched checkout ({p}): the deployment's file lives outside it")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyDenied(f"the control plane deployment file {p} is not readable JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not set(doc) <= _KEYS:
        raise PolicyDenied(f"the control plane deployment file {p} is not {FORMAT} with only the keys {sorted(_KEYS)}")
    out = []
    if not isinstance(doc.get("operations_project"), str) or not doc["operations_project"].startswith("prj_"):
        out.append("OWNER: operations_project (the project id under which the control plane keeps its own records)")
    for k, what in PATHS.items():
        v = doc.get(k)
        if not isinstance(v, str) or not os.path.isabs(v):
            out.append(f"OWNER: {k}: {what} (an absolute path)")
        elif inside(Path(v)):
            out.append(f"{k} ({v}) lies inside the dispatched checkout: its own copy is never the trust anchor")
    if "policy_bundle" in doc and (not isinstance(doc["policy_bundle"], str) or not os.path.isabs(doc["policy_bundle"])):
        out.append("policy_bundle: an absolute path (leave it out for the bundle of this package)")
    owners = doc.get("register_owners", [])
    if not isinstance(owners, list) or not all(type(u) is int and u >= 0 for u in owners):
        out.append("register_owners: a list of user ids (further accounts that may hold the two registers)")
    if out:
        raise PolicyDenied("the control plane does not start: " + "; ".join(out), issues=out)
    return doc


def _policy_trust(path: str, owners: list[int]) -> PolicyTrust:
    from asmh.sched.api import only_written_by
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise PolicyDenied(f"the policy signers' register {p} is not a file")
    only_written_by(p, {0, os.getuid(), *owners}, "the register decides whose signature puts a policy in force")
    try:
        return PolicyTrust.from_file(p)
    except (AsmhError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise PolicyDenied(f"the policy signers' register {p} is not valid: {e}") from None


def start_control_plane(store: Any, directory: Any, clock: Any, *, checkout: Path | str | None, config_path: str | os.PathLike | None = None,
                        dependencies: str | os.PathLike | None = None, relaunch: Callable[[], list[str]] | None = None,
                        **ports: Any) -> Deployment:
    """Start a control plane over ``store`` (module doc). ``config_path`` and ``dependencies``: the two files, default
    $ASMH_CONTROL_PLANE_CONFIG and $ASMH_DEPENDENCY_CONFIG. ``ports``: the other fields of ControlPlane (log_anchor, protected_root,
    sandbox_roots, ...); what this start composes itself cannot be passed."""
    from asmh.sched.api import control_plane, owner_channel
    taken = sorted({"policy_engine", "reviewer_trust", "requirement_review_dir"} & set(ports))
    if taken:
        raise PolicyDenied(f"{', '.join(taken)}: the start composes these from the deployment's file")
    doc = _config(config_path if config_path is not None else os.environ.get(PLANE_ENV), checkout)
    trust = _policy_trust(doc["policy_signers"], doc.get("register_owners", []))
    channel = owner_channel(doc["reviewer_register"], doc["decision_directory"], sandbox_roots=ports.get("sandbox_roots", ()),
                            register_owners=doc.get("register_owners", []))
    cp = control_plane(store, directory, clock, policy_engine=PolicyEngine(PolicyBundleRegistry(trust), store), **channel, **ports)
    cp.start(relaunch=relaunch)
    registry = cp.policy_registry(trust, project_id=doc["operations_project"])
    try:
        registry.load(Path(doc.get("policy_bundle") or BASE_BUNDLE))
    except BundleRefused as e:
        registry.close()
        raise PolicyDenied(f"the control plane does not start: its policy bundle is refused: {e}") from e
    problems = cp.policy_bundle_problems()
    if problems:
        registry.close()
        raise PolicyDenied("the control plane does not start: " + "; ".join(problems), issues=problems)
    path = dependencies if dependencies is not None else os.environ.get(DEPENDENCY_ENV)
    out = Deployment(cp, registry, checkout, path, [*cp.startup_problems, *(dependency_config(path, checkout=checkout)[1] if cp.deployed_phase >= 2 else [])])
    for why in out.problems:
        log.warning("control plane start: %s", why)
    return out


def main() -> int:
    """``python -m asmh.evals.deployment_start``: the owner's check of the two files, for USD 0. The same start on an empty store in memory:
    it says what a real start would refuse. Exit status 1 when it does not start."""
    from asmh.core.api import InMemoryStateStore
    from asmh.policy.api import Directory
    from asmh.sched.api import wall_clock
    try:
        d = start_control_plane(InMemoryStateStore(), Directory({}), wall_clock(), checkout=Path(__file__).resolve().parents[2])
    except AsmhError as e:
        print(f"REFUSED: {e}")
        return 1
    print(f"the control plane starts; policy bundle in force: {d.registry.active()[0].version}")
    for why in d.problems:
        print(f"missing: {why}")
    for why in d.qualified_problems():
        print(f"a qualified trial also needs, composed by the runner: {why}")
    d.registry.close()
    return 0


__all__ = ["Deployment", "FORMAT", "PLANE_ENV", "main", "start_control_plane"]

if __name__ == "__main__":
    raise SystemExit(main())
