"""AI governance profile and model inventory with router enforcement (S1.17.3; FR-POL-12).

* `GovernanceProfile`: acceptable-use policy per risk class, oversight policy, AI incident handling, AI impact
  assessment, AI risk register reference and model-change requalification rule, each with a NAMED HUMAN owner. A
  profile missing any element or owner is refused (validate_profile).
* `ModelInventory`: one versioned record per (provider, model id) through the core TransitionEngine
  (`put_record("ai_model", ...)`): limitations, owner, permitted risk classes, and its qualification (QUALIFIED for
  an exact model version, with evidence such as the conformance probe and the human who qualified it).
* Enforcement (`require`): the router refuses an uninventoried model, a model not QUALIFIED, a risk class the entry
  does not permit, and a model whose observed version differs from the qualified one: that observation marks the
  entry REQUALIFICATION_REQUIRED (an event), and it stays refused until a human requalifies it with new evidence.
  `RoutedGateway(inventory=...)` calls it before forwarding any request.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, thaw

RECORD = "ai_model"
PROFILE_ELEMENTS = ("acceptable_use", "model_inventory", "ai_risk_register", "oversight_policy",
                    "model_change_requalification", "ai_incident_handling", "ai_impact_assessment")
RISK_CLASSES = ("LOW", "MEDIUM", "HIGH")


def validate_profile(profile: Mapping[str, Any]) -> None:
    missing = [e for e in PROFILE_ELEMENTS if not isinstance(profile.get(e), Mapping)]
    if missing:
        raise ValidationError(f"AI governance profile lacks {missing}")
    for e in PROFILE_ELEMENTS:
        owner = profile[e].get("owner")
        if not isinstance(owner, Mapping) or owner.get("kind") != "human" or not owner.get("id"):
            raise ValidationError(f"AI governance element {e} needs a named human owner")
    use = profile["acceptable_use"].get("per_risk_class")
    if not isinstance(use, Mapping) or set(use) != set(RISK_CLASSES):
        raise ValidationError(f"acceptable-use policy must cover every risk class {RISK_CLASSES}")


def _record_id(provider: str, model_id: str) -> str:
    """Deterministic record key: art_ + 26 Crockford chars derived from (provider, model)."""
    import hashlib
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    h = int.from_bytes(hashlib.sha256(f"{provider}\0{model_id}".encode()).digest()[:17], "big")
    chars = "".join(alphabet[(h >> (5 * i)) & 31] for i in range(26))
    return "art_0" + chars[1:]


class ModelInventory:
    def __init__(self, engine: Any, profile: Mapping[str, Any], *, project_id: str, suppliers: Any = None):
        """suppliers: the project's supplier register (S1.17.5); when given, the provider must be a QUALIFIED
        MODEL supplier before qualification and before every use."""
        validate_profile(profile)
        self.engine, self.profile, self.project_id = engine, thaw(profile), project_id
        self.suppliers = suppliers

    def _get(self, provider: str, model_id: str):
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{RECORD}", _record_id(provider, model_id))

    def entry(self, provider: str, model_id: str) -> dict[str, Any] | None:
        p = self._get(provider, model_id)
        return None if p is None else thaw(p.data)

    def _put(self, data: Mapping[str, Any], actor: Mapping[str, str], key: str) -> dict[str, Any]:
        p = self._get(data["provider"], data["model_id"])
        self.engine.put_record(RECORD, _record_id(data["provider"], data["model_id"]), data,
                               project_id=self.project_id, actor=actor, idempotency_key=key,
                               expected_version=0 if p is None else p.version)
        return dict(data)

    def inventory(self, *, provider: str, model_id: str, limitations: Iterable[str], risk_classes: Iterable[str],
                  owner: Mapping[str, str], actor: Mapping[str, str]) -> dict[str, Any]:
        if actor.get("kind") != "human" or owner.get("kind") != "human":
            raise PolicyDenied("models are inventoried by a human, with a named human owner")
        rc = sorted(set(risk_classes))
        if not rc or set(rc) - set(RISK_CLASSES):
            raise ValidationError(f"risk classes must be from {RISK_CLASSES}")
        lim = [str(x) for x in limitations]
        if not lim:
            raise ValidationError("an inventory entry records the model's known limitations")
        if self.entry(provider, model_id) is not None:
            raise PolicyDenied("already inventoried: change it through requalification")
        return self._put({"provider": provider, "model_id": model_id, "limitations": lim, "risk_classes": rc,
                          "owner": dict(owner), "qualification": {"status": "NOT_QUALIFIED"}}, actor,
                         f"inventory:{provider}:{model_id}")

    def qualify(self, *, provider: str, model_id: str, model_version: str, evidence: Iterable[str],
                actor: Mapping[str, str], at: str) -> dict[str, Any]:
        e = self.entry(provider, model_id)
        if e is None:
            raise NotFound(f"{provider}/{model_id} is not inventoried")
        if actor.get("kind") != "human":
            raise PolicyDenied("model (re)qualification is a human decision")
        if self.suppliers is not None:
            self.suppliers.require("MODEL", provider)
        ev = sorted(set(evidence))
        if not ev or not model_version:
            raise ValidationError("qualification names the exact model version and its evidence")
        e["qualification"] = {"status": "QUALIFIED", "model_version": model_version, "evidence": ev,
                              "by": dict(actor), "at": at}
        return self._put(e, actor, f"qualify:{provider}:{model_id}:{model_version}:{at}")

    def require(self, *, provider: str, model_id: str, observed_version: str | None, risk_class: str) -> None:
        e = self.entry(provider, model_id)
        if e is None:
            raise PolicyDenied(f"model {provider}/{model_id} is not in the AI model inventory (FR-POL-12)")
        if self.suppliers is not None:
            self.suppliers.require("MODEL", provider)
        q = e["qualification"]
        if q.get("status") == "QUALIFIED" and observed_version is not None and observed_version != q["model_version"]:
            e["qualification"] = {**q, "status": "REQUALIFICATION_REQUIRED", "observed_version": observed_version}
            self._put(e, {"id": "asmh-router", "kind": "service"},
                      f"change:{provider}:{model_id}:{observed_version}")
            raise PolicyDenied(f"model {model_id} changed ({q['model_version']} -> {observed_version}): "
                               "requalification required before use")
        if q.get("status") != "QUALIFIED":
            raise PolicyDenied(f"model {model_id} is {q.get('status')}: not usable until qualified")
        if observed_version is None:
            raise PolicyDenied(f"model {model_id}: the provider's model version could not be observed")
        if risk_class not in e["risk_classes"]:
            raise PolicyDenied(f"model {model_id} is not permitted for risk class {risk_class}")

    def unusable(self, *, provider: str, model_id: str, model_version: str, risk_class: str) -> str | None:
        """FR-MR-05: why a route may not choose the model now (None: it may). It only reads; every call still passes `require`."""
        e = self.entry(provider, model_id)
        if e is None:
            return "not in the AI model inventory"
        if self.suppliers is not None:
            try:
                self.suppliers.require("MODEL", provider)
            except PolicyDenied as x:
                return str(x)
        q = e["qualification"]
        if q.get("status") != "QUALIFIED" or q.get("model_version") != model_version:
            return f"{q.get('status')} as version {q.get('model_version')}"
        return None if risk_class in e["risk_classes"] else f"not permitted for risk class {risk_class}"


def request_model(body: bytes) -> str | None:
    try:
        m = json.loads(body).get("model")
    except (ValueError, AttributeError):
        return None
    return m if isinstance(m, str) and re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", m) else None
