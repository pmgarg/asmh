"""Floors for the non-boolean mandatory configuration keys (CR-0004, approved with the review 03 amendments).

CR-0003 says how a profile may *change* a mandatory key (tighten only). CR-0004 says where the *starting point* may
be: every floor is a bound from the approved overlay (asmh/core/contracts/CR-0004.config-floors.yaml) or a set derived
at load time from a frozen baseline contract, never a list typed into code:

* signer identities: trust-zones.yaml `services.signer.accepts_identities` (ISO-3);
* data classes: K5 common.schema.json `dataClass` (all eight present, SECRET routed to no provider);
* approval kinds: every kind a state-machine guard requires (`approval_current(X)`, `approval.request(X)`,
  `requires.approvals`), validated against the approval kinds of the approval machine;
* non-waivable gate items: gates.yaml items with `waivable: false`;
* trust and dependency policies: resolved in the approved-policy register and verified against their digest.

Unknown floor rules or derivations fail closed (load error).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping

import yaml

from asmh.core.frozen import thaw
from asmh.core.interfaces import ValidationError, record_digest

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _read(name: str) -> str:
    return resources.files("asmh.core").joinpath("contracts", name).read_text(encoding="utf-8")


# ------------------------------------------------------------------ derivations from frozen contracts
def _signer_identities() -> frozenset[str]:
    tz = yaml.safe_load(_read("trust-zones.yaml"))
    return frozenset(tz["services"]["signer"]["accepts_identities"])


def _data_classes() -> frozenset[str]:
    return frozenset(json.loads(_read("common.schema.json"))["$defs"]["dataClass"]["enum"])


def _state_machines() -> dict:
    return yaml.safe_load(_read("state-machines.yaml"))


def _approval_kinds() -> frozenset[str]:
    desc = _state_machines()["approval"]["description"]
    m = re.search(r"Approval kinds: ([A-Z_, ]+)\.", desc)
    if not m:
        raise ValidationError("CR-0004: approval kinds not found in the approval state machine")
    return frozenset(k.strip() for k in m.group(1).split(","))


def _approval_guards() -> frozenset[str]:
    text = _read("state-machines.yaml")
    kinds = set(re.findall(r"approval_current\((\w+)\)", text)) | set(re.findall(r"approval\.request\((\w+)\)", text))
    for machine in _state_machines().values():
        for t in (machine.get("transitions") or []) if isinstance(machine, dict) else []:
            kinds |= set((t.get("requires") or {}).get("approvals") or [])
    unknown = kinds - _approval_kinds()
    if unknown:
        raise ValidationError(f"CR-0004: guards name unknown approval kinds {sorted(unknown)}")
    return frozenset(kinds)


def _gates() -> list[dict]:
    return yaml.safe_load(_read("gates.yaml"))["gates"]


def _gate_items() -> frozenset[str]:
    return frozenset(i["id"] for g in _gates() for i in g["items"])


def _non_waivable() -> frozenset[str]:
    return frozenset(i["id"] for g in _gates() for i in g["items"] if i.get("waivable") is False)


DERIVATIONS: dict[str, Callable[[], frozenset[str]]] = {
    "trust_zone_signer_identities": _signer_identities, "k5_data_classes": _data_classes,
    "state_machine_approval_guards": _approval_guards, "approval_kinds": _approval_kinds,
    "gates_non_waivable": _non_waivable, "gate_item_ids": _gate_items,
}


# ------------------------------------------------------------------ approved policies
POLICY_STATUSES = ("ACTIVE", "SUPERSEDED")


def check_policy_register(policies) -> list[str]:
    """Register invariants: every entry has a status, at most one ACTIVE version per key, and every SUPERSEDED
    entry names the version that superseded it, which must itself be registered for the same key."""
    out, active = [], {}
    for p in policies:
        if p.get("status") not in POLICY_STATUSES:
            out.append(f"{p.get('policy_id')}: status must be one of {POLICY_STATUSES}")
        elif p["status"] == "ACTIVE":
            if p.get("key") in active:
                out.append(f"{p.get('key')}: two ACTIVE policies ({active[p['key']]}, {p.get('policy_id')})")
            active[p.get("key")] = p.get("policy_id")
        elif not any(q.get("key") == p.get("key") and q.get("policy_id") == p.get("superseded_by") for q in policies):
            out.append(f"{p.get('policy_id')}: SUPERSEDED without a registered superseded_by for the same key")
    return out


def approved_policies() -> tuple[Mapping[str, Any], ...]:
    """The owner-approved policy register (asmh/core/contracts/approved-policies.json); refuses a malformed one."""
    pol = tuple(json.loads(_read("approved-policies.json"))["policies"])
    problems = check_policy_register(pol)
    if problems:
        raise ValidationError("approved-policy register is malformed: " + "; ".join(problems))
    return pol


# ------------------------------------------------------------------ floor model
@dataclass(frozen=True)
class Floors:
    rules: Mapping[str, Mapping[str, Any]]
    derived: Mapping[str, frozenset[str]]

    def issues(self, cfg: Mapping[str, Any], policies: tuple[Mapping[str, Any], ...] | None = None) -> list[str]:
        """Floor violations of the keys present in `cfg` (completeness is checked by validate_config)."""
        pol = approved_policies() if policies is None else policies
        out: list[str] = []
        for key, rule in self.rules.items():
            if key in cfg:
                out += [f"/{key}: {m}" for m in _check(key, rule, cfg[key], self.derived, pol)]
        return out


def _canonical_host(h: Any) -> str | None:
    if not isinstance(h, str) or not h:
        return None
    try:
        c = h.encode("idna").decode("ascii").lower() if not h.isascii() else h.lower()
    except UnicodeError:
        return None
    labels = c.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(lb) for lb in labels) or labels[-1].isdigit():
        return None
    return c


METADATA_NAMES = frozenset({"metadata.google.internal", "metadata.goog", "instance-data.ec2.internal"})


def _check(key: str, rule: Mapping[str, Any], v: Any, derived: Mapping[str, frozenset[str]],
           policies: tuple[Mapping[str, Any], ...]) -> list[str]:
    r = rule["rule"]
    v = thaw(v)
    if r == "int_range":
        ok = isinstance(v, int) and not isinstance(v, bool) and rule["min"] <= v <= rule["max"]
        return [] if ok else [f"must be an integer in {rule['min']}..{rule['max']} (CR-0004)"]
    if r == "canonical_hosts":
        if not isinstance(v, list):
            return ["must be a list of host names"]
        bad = [h for h in v if _canonical_host(h) != h]
        meta = [h for h in v if h in METADATA_NAMES]
        return ([f"entries are not exact canonical host names (no wildcard, IP literal, port, upper case or "
                 f"trailing dot): {bad}"] if bad else []) + ([f"cloud metadata hosts are in the deny floor: {meta}"]
                                                                if meta else [])
    if r == "subset_of_derived":
        allowed = derived[rule["derive"]]
        if not isinstance(v, list) or (rule.get("nonempty") and not v):
            return ["must be a non-empty list"]
        extra = sorted(set(v) - allowed)
        return [f"identities not trusted by the baseline contract: {extra}"] if extra else []
    if r == "data_class_routing":
        classes = derived[rule["derive"]]
        if not isinstance(v, Mapping):
            return ["must map every data class to a provider list"]
        out = []
        if set(v) != classes:
            out.append(f"must list exactly the K5 data classes (missing {sorted(classes - set(v))}, "
                       f"unknown {sorted(set(v) - classes)}); use an explicit empty list where no provider is permitted")
        for c in rule.get("empty_classes", []):
            if v.get(c):
                out.append(f"{c} may not be routed to any provider")
        if any("*" in (p or []) for p in v.values() if isinstance(p, list)):
            out.append("wildcard provider refused")
        return out
    if r == "superset_of_listed":
        missing = sorted(set(rule["ids"]) - set(v if isinstance(v, list) else []))
        return [f"deny floor entries missing: {missing}"] if missing else []
    if r == "superset_of_derived":
        need = derived[rule["derive"]]
        vals = set(v if isinstance(v, list) else [])
        out = []
        if need - vals:
            out.append(f"must contain at least {sorted(need - vals)} (derived from the frozen contracts)")
        if rule.get("valid") and vals - derived[rule["valid"]]:
            out.append(f"unknown entries {sorted(vals - derived[rule['valid']])}")
        return out
    if r == "approved_policy":
        if not isinstance(v, Mapping) or set(v) != {"policy_id", "digest", "document"}:
            return ["must be {policy_id, digest, document} resolved from the approved-policy register"]
        if not isinstance(v["digest"], str) or not DIGEST.fullmatch(v["digest"]):
            return ["digest must be sha256:<64 hex>"]
        if record_digest(v["document"]) != v["digest"]:
            return ["policy document does not match its digest (tampered)"]
        hit = [p for p in policies
               if p.get("key") == key and p.get("policy_id") == v["policy_id"] and p.get("digest") == v["digest"]]
        if not hit:
            return [f"policy {v['policy_id']} {v['digest'][:19]}... is not in the approved-policy register"]
        if hit[0].get("status") != "ACTIVE":
            return [f"policy {v['policy_id']} is {hit[0].get('status') or 'without status'} in the approved-policy "
                    "register; only the ACTIVE version is accepted (no downgrade)"]
        return []
    raise ValidationError(f"CR-0004: unknown floor rule {r} for {key}")


@lru_cache(maxsize=1)
def floors() -> Floors:
    doc = yaml.safe_load(_read("CR-0004.config-floors.yaml"))
    if doc.get("cr") != "CR-0004":
        raise ValidationError("CR-0004 overlay missing or wrong")
    derived = {}
    for rule in doc["floors"].values():
        for field in ("derive", "valid"):
            name = rule.get(field)
            if name is not None:
                if name not in DERIVATIONS:
                    raise ValidationError(f"CR-0004: unknown derivation {name}")
                derived[name] = DERIVATIONS[name]()
    return Floors(doc["floors"], derived)
