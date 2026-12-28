"""The guards of the release machine that the release path itself answers (K2 section 9; guard-predicates.yaml)."""
from __future__ import annotations

from typing import Any, Callable

from asmh.release._refuse import not_built
from asmh.release.deploy_verifier import DeploymentVerifier


def release_guards(*, verifier: DeploymentVerifier, evidence_of: Callable[[str], Any], current_of: Callable[[Any, str], Any],
                   clock: Callable[[], Any]) -> dict[str, Callable[[Any], tuple[bool, str]]]:
    """build_provenance_present (L01), deploy_verify(STAGING | PRODUCTION) (L03, L05, L10), staging_evidence_current (L07),
    health_ok (L11, L14). Each reads the view of the transaction and signed evidence, never the command.
    `evidence_of(project id)`: the signed evidence store; `current_of(view, release id)`: the versions in force
    (asmh.thread.api.CurrentVersions) for that release's commit and artifacts."""
    def refuse(name: str) -> Callable[[Any], tuple[bool, str]]:
        def guard(ctx: Any) -> tuple[bool, str]:
            not_built("S4.2.1", f"guard {name}")
        return guard
    return {n: refuse(n) for n in ("build_provenance_present", "deploy_verify", "staging_evidence_current", "health_ok")}
