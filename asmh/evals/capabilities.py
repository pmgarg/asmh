"""Optimisable-capability registry (FR-EV-10, A-GOV-2; S0.2.2).

The registry is read from asmh/core/contracts/optimisable-capabilities.yaml through the core configuration model: each
capability names the configuration keys the optimiser (C17.3) may switch or tune; no mandatory-control key (x-asmh-mc)
may appear. FR-EV-10 lists capabilities the frozen YAML does not carry yet (extra profile checks, retries and repair
strategies, optional middleware, scheduling): they come from the approved CR-0002 overlay
(design/overlays/CR-0002.optimisable-capabilities.yaml). `missing_fr_ev_10()` must be empty.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from asmh.core.api import ConfigModel, PolicyDenied, ValidationError, config_model, validate_config

# FR-EV-10 capability list -> registry capability ids that realise it.
FR_EV_10 = {
    "model and runtime choice": "model_and_runtime_choice",
    "routing": "routing_escalation",
    "context strategy": "context_strategy",
    "research depth": "research_depth_thresholds",
    "parallelism": "parallelism",
    "prompts": "prompts_and_skills",
    "tools": "tool_set",
    "skills": "prompts_and_skills",
    "middleware": "middleware_optional",                 # CR-0002 overlay
    "extra profile checks": "profile_extras",            # CR-0002 overlay
    "retries and repair strategies": "retries_and_repair",  # CR-0002 overlay
    "scheduling": "scheduling",                          # CR-0002 overlay
}


@dataclass(frozen=True)
class Capability:
    id: str
    keys: tuple[str, ...]


class CapabilityRegistry:
    def __init__(self, model: ConfigModel | None = None):
        self._m = model or config_model()
        self.capabilities = {cid: Capability(cid, keys) for cid, keys in self._m.optimisable.items()}
        for cap in self.capabilities.values():       # invariant re-checked here, not only in the config model
            bad = [k for k in cap.keys if k in self._m.mandatory or self._m.keys[k].mc]
            if bad:
                raise ValidationError(f"capability {cap.id} names mandatory-control keys {bad}")

    def ids(self) -> list[str]:
        return sorted(self.capabilities)

    def owner_of(self, key: str) -> str | None:
        return next((c.id for c in self.capabilities.values() if key in c.keys), None)

    def missing_fr_ev_10(self) -> list[str]:
        return sorted(name for name, cid in FR_EV_10.items() if cid is None or cid not in self.capabilities)

    def tune(self, cfg: Mapping[str, Any], capability: str, values: Mapping[str, Any]) -> dict:
        """Switch or tune one capability: set values of its own keys only. Any other key, in particular a
        mandatory-control key, is refused (PolicyDenied). Returns the new validated configuration."""
        cap = self.capabilities.get(capability)
        if cap is None:
            raise ValidationError(f"unknown capability {capability}")
        outside = sorted(set(values) - set(cap.keys))
        if outside:
            mc = [k for k in outside if k in self._m.mandatory]
            raise PolicyDenied(f"capability {capability} may not change {outside}",
                               issues=[f"{k} is a mandatory control" if k in mc else f"{k} belongs to "
                                       f"{self.owner_of(k) or 'no capability'}" for k in outside])
        out = dict(cfg)
        out.update(values)
        validate_config(out, self._m)
        return out
