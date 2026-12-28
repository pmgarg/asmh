"""STAND-IN, named as one: version 4 of the trust policy (CR-0131, PROPOSED), taken as if the register of approved policies held it.
In force is version 3, under which nobody signs source provenance. Nothing that rests on this counts for an acceptance before the owner's yes."""
from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

from asmh.core.api import record_digest

# here and not in data/proposed: a reader finds the other policies of the checkout two folders above the trust policy
FILE = Path(__file__).resolve().parent / "CR-0131.asmh-trust-policy-v4.json"
V4: dict[str, Any] = json.loads(FILE.read_text(encoding="utf-8"))
ENTRY = {"policy_id": V4["policy_id"], "digest": record_digest(V4)}
READERS = ("asmh.verify.controller_source", "asmh.verify.controller_release", "asmh.verify.controller_release_gates", "asmh.release.deploy_service",
           "tests.dev.protected_composition", "tests.dev.zone_services")


def in_force(monkeypatch: Any) -> dict[str, Any]:
    """In this process only: a signer that is a process of its own keeps version 3."""
    for module in ("asmh.security.signer", "asmh.security.source_track"):
        monkeypatch.setattr(importlib.import_module(module), "active_trust_policy", lambda: dict(ENTRY))
    for module in READERS:
        monkeypatch.setattr(importlib.import_module(module), "TRUST_FILE", FILE)
    return V4
