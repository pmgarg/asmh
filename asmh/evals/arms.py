"""The engineering mechanism a registered arm actually runs on (checkpoint 18 review CP18-03; LLD C17.3, FR-EV-01).

A preregistered arm configuration is a claim; what runs is the mechanism the deployment composed. Each arm is run by
one composed mechanism of one kind:

    STANDALONE (A), SPEC_DRIVEN (B), BEST_OF_N (C), REFINEMENT (D), MINIMAL_HOH (E): the protocol's comparison arms;
    ASMH: F and every registered F-minus ablation (F with its registered configuration difference applied).

The configuration identity of an arm is DERIVED from that composed mechanism (`ArmMechanism.identity`): its kind, the
implementation that runs (module and class of the composed object, and the digest of its source file) and the
settings the mechanism applies. The preregistered `config_digest` must be the digest of exactly that identity, so a
caller cannot relabel an execution: running the full ASMH plane under a comparison arm's id (or the reverse) changes
the observed kind, and swapping a configuration digest no longer matches what was composed. An ablation is refused
unless the composed mechanism actually applies every key its registered difference names (a difference the
mechanism ignores is not an ablation). This completes the existing C17 path (asmh.evals.production); it is not
another evaluation framework.
"""
from __future__ import annotations

import hashlib
import inspect
from dataclasses import dataclass, field
from typing import Any, Mapping

from asmh.core.api import record_digest, thaw

COMPARISON_KINDS = ("STANDALONE", "SPEC_DRIVEN", "BEST_OF_N", "REFINEMENT", "MINIMAL_HOH")
ASMH = "ASMH"
KINDS = COMPARISON_KINDS + (ASMH,)


def arm_kind(p: Mapping[str, Any], arm: str) -> str | None:
    """The mechanism kind the protocol registers for `arm`: its arms[] kind, ASMH for the candidate and for every
    registered ablation (F-minus is F with one registered difference). None: no such arm."""
    for a in p.get("arms") or ():
        if a.get("id") == arm:
            return ASMH if a.get("kind") == ASMH else a.get("kind")
    if any(ab.get("id") == arm for s in p.get("slices") or () for ab in s.get("ablations") or ()):
        return ASMH
    return None


def ablation_difference(p: Mapping[str, Any], arm: str) -> dict:
    for s in p.get("slices") or ():
        for ab in s.get("ablations") or ():
            if ab.get("id") == arm:
                return dict(thaw(ab.get("configuration_difference") or {}))
    return {}


def _source_digest(cls: type) -> str:
    try:
        path = inspect.getsourcefile(cls)
        data = open(path, "rb").read() if path else b""
    except (OSError, TypeError):
        data = b""
    return "sha256:" + hashlib.sha256(data).hexdigest() if data else "UNKNOWN"


@dataclass(frozen=True)
class ArmMechanism:
    """One composed engineering mechanism. `composed` is the object that runs the arm (the ControlPlane for ASMH);
    `settings` the settings it was composed with; `applies` the setting keys it actually acts on."""
    kind: str
    composed: Any
    settings: Mapping[str, Any] = field(default_factory=dict)
    applies: frozenset = frozenset()

    def identity(self) -> dict:
        cls = type(self.composed)
        return {**thaw(self.settings), "mechanism": self.kind,
                "implementation": f"{cls.__module__}.{cls.__qualname__}", "source_digest": _source_digest(cls)}

    def config_digest(self) -> str:
        return record_digest(self.identity())


def mechanism_problems(p: Mapping[str, Any], arm: str, m: ArmMechanism | None,
                       preregistered: Mapping[str, Any] | None) -> list[str]:
    """Why `m` is not the mechanism arm `arm` was preregistered to run on (empty = it is)."""
    want = arm_kind(p, arm)
    if m is None:
        return [f"no composed mechanism for arm {arm} (CP18-03)"]
    out = []
    if want is None:
        out.append(f"arm {arm} is not an arm of the protocol (CP18-03)")
    elif m.kind != want:
        out.append(f"arm {arm} is a {want} arm but the composed mechanism is {m.kind}: an execution cannot be "
                   f"relabelled as another arm (CP18-03)")
    diff = ablation_difference(p, arm)
    ignored = sorted(set(diff) - set(m.applies))
    if ignored:
        out.append(f"arm {arm}: the composed mechanism does not apply the registered difference {ignored}: it is no "
                   f"ablation (CP18-03)")
    if any(thaw(m.settings).get(k) != v for k, v in diff.items()):
        out.append(f"arm {arm}: the composed mechanism's settings do not carry the registered difference (CP18-03)")
    conf = preregistered or {}
    if conf.get("config_digest") != m.config_digest() or thaw(conf.get("settings")) != m.identity():
        out.append(f"arm {arm}: the preregistered configuration {conf.get('config_digest')} is not the identity of "
                   f"the composed mechanism {m.config_digest()} (CP18-03)")
    return out


__all__ = ["ASMH", "COMPARISON_KINDS", "KINDS", "ArmMechanism", "ablation_difference", "arm_kind",
           "mechanism_problems"]
