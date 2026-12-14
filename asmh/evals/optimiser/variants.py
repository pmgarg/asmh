"""Harness variants registry (S8.2.1; LLD C17.8 last bullet and draft.6 P23 card; FR-EV-16).

PHASE 8 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase8/build-plan.md.

A registry of versioned capability bundles (for example long-horizon, brownfield debugging, research, performance)
sharing the same mandatory middleware (SR-22 middleware manifest). A validated change is merged into the default,
archived, or routed to a variant for a task class. A variant is routable only when validated under the current policy
and mandatory-middleware digests (port asmh_ref semantic.variant_eligible; case K-P23-variant-stale); otherwise STALE
and re-tested before use. No separate platform per variant.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.middleware_manifest_schema import MiddlewareManifest

PHASE = 8
STORIES = ("S8.2.1",)
RECORDS = ("artifacts/middleware-manifest.schema.json",)
OPERATIONS = ("register_variant", "variant_eligible", "route_variant")


def register_variant(name: str, *, bundle: Mapping[str, Any], middleware: MiddlewareManifest) -> Mapping[str, Any]:
    """Register a versioned capability bundle that shares the mandatory middleware."""
    refuse(__name__, "register_variant", "S8.2.1", PHASE)


def variant_eligible(variant: Mapping[str, Any], *, policy_digest: str, middleware_digest: str) -> bool:
    """True only when the variant was validated under the current policy and middleware digests."""
    refuse(__name__, "variant_eligible", "S8.2.1", PHASE)


def route_variant(task_class: str, *, registry: Mapping[str, Any]) -> str:
    """Return the variant for a task class from evidence, or the default."""
    refuse(__name__, "route_variant", "S8.2.1", PHASE)
