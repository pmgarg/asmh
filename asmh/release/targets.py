"""S4.2.1: the deployment targets behind the DEPLOY_*, ROLLBACK and PUBLISH intents (K2 section 9; external-operations.yaml)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from asmh.release._refuse import not_built
from asmh.release.deploy_verifier import DeploymentVerifier


@dataclass(frozen=True)
class Revision:
    key: str                                   # the id of the intent that made it (NATIVE idempotency)
    release_id: str
    digests: tuple[str, ...]
    percent: int


class DeployTarget(Protocol):
    """One place with a staging and a production environment. `apply` with a key it has already done changes nothing."""

    def apply(self, environment: str, revision: Revision) -> Mapping[str, Any]: ...
    def restore(self, environment: str, key: str, release_id: str | None) -> Mapping[str, Any]: ...
    def running(self, environment: str) -> tuple[Revision, ...]: ...
    def ask(self, environment: str, key: str, request: Mapping[str, Any]) -> Mapping[str, Any]: ...


def release_adapters(engine: Any, target: DeployTarget, verifier: DeploymentVerifier) -> dict[str, Any]:
    """{intent kind: TargetAdapter} for the executor and the reconciler: DEPLOY_STAGING, DEPLOY_CANARY, DEPLOY_FULL, ROLLBACK, PUBLISH."""
    not_built("S4.2.1", "deployment targets")
