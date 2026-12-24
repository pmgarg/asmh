"""C10.9 domain profiles (FR-AC-07; S2.4.4): interface kinds, layer order, test levels and verification methods per
domain, so non-web products compile with the unchanged core. A profile may ADD checks; it never removes a core gate or
control (`removes_core_control` is const false in K5).

The table is LLD C10.9 verbatim. TELECOM_PROTOCOL (protocol message interfaces) and SCIENTIFIC_COMPUTING (numeric
routine interfaces) are the two non-web profiles of AT-FR-AC-07; the others are defined from the same table.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from asmh.core.api import ValidationError

INTERFACE_KINDS = ("UI_VIEW", "API_OPERATION", "DATA_ENTITY", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "STATE_MACHINE",
                   "NUMERIC_ROUTINE", "CLI_COMMAND", "LIBRARY_API", "HARDWARE_INTERFACE", "DATA_PIPELINE_STAGE",
                   "CONFIG_SCHEMA", "JOB")
TEST_LEVELS = ("UNIT", "INTEGRATION", "END_TO_END", "CONTRACT", "PROPERTY", "NUMERICAL", "PROTOCOL_CONFORMANCE",
               "HIL_SIMULATION")
USER_FACING = ("UI_VIEW", "CLI_COMMAND")
# C10.6: the level of an obligation on a single interface, by kind (invariants over inputs -> PROPERTY, numeric output
# against reference values -> NUMERICAL, protocol message sequences -> PROTOCOL_CONFORMANCE, hardware -> HIL)
SINGLE_LEVEL = {"NUMERIC_ROUTINE": "NUMERICAL", "PROTOCOL_MESSAGE": "PROTOCOL_CONFORMANCE", "STATE_MACHINE": "PROPERTY",
                "HARDWARE_INTERFACE": "HIL_SIMULATION", "CONFIG_SCHEMA": "PROPERTY"}


@dataclass(frozen=True)
class Profile:
    domain: str
    interface_kinds: tuple[str, ...]
    layer_order: tuple[tuple[str, ...], ...]
    test_levels: tuple[str, ...]
    verification_methods: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    extra_checks: tuple[str, ...] = ()

    def layer_of(self, kind: str) -> int:
        """Index of the layer holding `kind` (lower = built first); kinds outside the order come last."""
        for n, layer in enumerate(self.layer_order):
            if kind in layer:
                return n
        return len(self.layer_order)

    def layer_name(self, kind: str) -> str:
        n = self.layer_of(kind)
        return "+".join(self.layer_order[n]) if n < len(self.layer_order) else "UNLAYERED"

    def level_for(self, kinds: list[str]) -> str:
        """C10.6 test level of an obligation over interfaces of `kinds`, restricted to the profile's levels."""
        ks = list(dict.fromkeys(kinds))
        if len(ks) == 1 and len(kinds) == 1:
            lvl = SINGLE_LEVEL.get(ks[0], "UNIT")
        elif any(k in USER_FACING for k in ks) and any(k not in USER_FACING for k in ks):
            lvl = "END_TO_END"
        elif "PROTOCOL_MESSAGE" in ks and "STATE_MACHINE" in ks:
            lvl = "PROTOCOL_CONFORMANCE"
        else:
            lvl = "INTEGRATION"
        if lvl not in self.test_levels:
            lvl = "INTEGRATION" if len(kinds) > 1 and "INTEGRATION" in self.test_levels else self.test_levels[0]
        return lvl

    def record(self, *, project_id: str, version: int = 1, produced_by: Mapping[str, Any] | None = None,
               now: datetime | None = None) -> dict[str, Any]:
        """The K5 profile-definition (kind DOMAIN) of this profile."""
        n = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        return {"artifact_type": "ProfileDefinition", "schema_version": "1.0.0-draft.3", "project_id": project_id,
                "version": version, "created_at": n.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n.microsecond // 1000:03d}Z",
                "produced_by": dict(produced_by or {"principal": {"id": "asmh-design-controller", "kind": "service"}}),
                "profile_id": f"domain:{self.domain}", "kind": "DOMAIN", "domain": self.domain,
                "interface_kinds": list(self.interface_kinds), "layer_order": [list(x) for x in self.layer_order],
                "test_levels": list(self.test_levels),
                "verification_methods": [{"interface_kind": k, "methods": list(v)}
                                         for k, v in sorted(self.verification_methods.items())],
                "extra_checks": list(self.extra_checks), "gate_additions": [], "removes_core_control": False}


_BASE_LEVELS = ("UNIT", "INTEGRATION", "END_TO_END", "CONTRACT", "PROPERTY")
PROFILES: dict[str, Profile] = {p.domain: p for p in [
    Profile("WEB_SAAS", ("UI_VIEW", "API_OPERATION", "DATA_ENTITY", "JOB", "EVENT_MESSAGE"),
            (("DATA_ENTITY",), ("API_OPERATION", "JOB", "EVENT_MESSAGE"), ("UI_VIEW",)), _BASE_LEVELS,
            {"UI_VIEW": ("browser end-to-end", "accessibility scan"), "API_OPERATION": ("contract test",)},
            ("browser E2E", "accessibility scan")),
    Profile("BACKEND_SERVICE", ("API_OPERATION", "EVENT_MESSAGE", "DATA_ENTITY", "JOB", "CONFIG_SCHEMA"),
            (("DATA_ENTITY", "CONFIG_SCHEMA"), ("EVENT_MESSAGE",), ("API_OPERATION", "JOB")), _BASE_LEVELS,
            {"API_OPERATION": ("contract test", "load test against NFR")}, ("contract tests", "load test against NFR")),
    Profile("CLI_OR_LIBRARY", ("CLI_COMMAND", "LIBRARY_API", "CONFIG_SCHEMA"),
            (("CONFIG_SCHEMA", "LIBRARY_API"), ("CLI_COMMAND",)), _BASE_LEVELS,
            {"LIBRARY_API": ("API compatibility check (semver diff)",), "CLI_COMMAND": ("golden output tests",)},
            ("API compatibility check (semver diff)", "golden output tests")),
    Profile("DATA_PIPELINE", ("DATA_PIPELINE_STAGE", "DATA_ENTITY", "JOB"),
            (("DATA_ENTITY",), ("DATA_PIPELINE_STAGE",), ("JOB",)), _BASE_LEVELS,
            {"DATA_PIPELINE_STAGE": ("schema evolution check", "row-count reconciliation", "data-quality assertions")},
            ("schema evolution checks", "row-count reconciliation", "data-quality assertions")),
    Profile("EMBEDDED_REALTIME", ("HARDWARE_INTERFACE", "STATE_MACHINE", "NUMERIC_ROUTINE", "CONFIG_SCHEMA"),
            (("HARDWARE_INTERFACE", "CONFIG_SCHEMA"), ("STATE_MACHINE",), ("NUMERIC_ROUTINE",)),
            ("UNIT", "INTEGRATION", "PROPERTY", "NUMERICAL", "HIL_SIMULATION", "CONTRACT"),
            {"HARDWARE_INTERFACE": ("HIL or simulator test",), "NUMERIC_ROUTINE": ("WCET or timing budget check",)},
            ("MISRA-style static rules", "WCET or timing budget checks", "HIL or simulator tests")),
    Profile("TELECOM_PROTOCOL", ("PROTOCOL_MESSAGE", "STATE_MACHINE", "CONFIG_SCHEMA"),
            (("PROTOCOL_MESSAGE", "CONFIG_SCHEMA"), ("STATE_MACHINE",)),
            ("UNIT", "INTEGRATION", "PROPERTY", "PROTOCOL_CONFORMANCE", "CONTRACT"),
            {"PROTOCOL_MESSAGE": ("conformance against the standard's message sequences", "decoder fuzzing"),
             "STATE_MACHINE": ("state machine refinement",)},
            ("conformance against the standard's message sequences", "fuzzing of decoders")),
    Profile("SCIENTIFIC_COMPUTING", ("NUMERIC_ROUTINE", "DATA_PIPELINE_STAGE", "CLI_COMMAND"),
            (("DATA_PIPELINE_STAGE",), ("NUMERIC_ROUTINE",), ("CLI_COMMAND",)),
            ("UNIT", "INTEGRATION", "END_TO_END", "PROPERTY", "NUMERICAL"),
            {"NUMERIC_ROUTINE": ("numerical tolerance tests", "seeded reproducibility", "replay profile C13.11")},
            ("numerical tolerance tests", "seeded reproducibility", "replay profile C13.11")),
    Profile("ML_SYSTEM", ("NUMERIC_ROUTINE", "DATA_PIPELINE_STAGE", "CLI_COMMAND"),
            (("DATA_PIPELINE_STAGE",), ("NUMERIC_ROUTINE",), ("CLI_COMMAND",)),
            ("UNIT", "INTEGRATION", "END_TO_END", "PROPERTY", "NUMERICAL"),
            {"NUMERIC_ROUTINE": ("numerical tolerance tests", "seeded reproducibility", "replay profile C13.11")},
            ("numerical tolerance tests", "seeded reproducibility", "replay profile C13.11")),
    Profile("MOBILE_APP", ("UI_VIEW", "API_OPERATION", "DATA_ENTITY", "JOB", "EVENT_MESSAGE"),
            (("DATA_ENTITY",), ("API_OPERATION", "JOB", "EVENT_MESSAGE"), ("UI_VIEW",)), _BASE_LEVELS,
            {"UI_VIEW": ("device emulator end-to-end",)}, ("UI_VIEW on device emulators",)),
    Profile("GENERIC", INTERFACE_KINDS, (INTERFACE_KINDS,), TEST_LEVELS, {}, ()),
]}


def profile(domain: str) -> Profile:
    try:
        return PROFILES[domain]
    except KeyError:
        raise ValidationError(f"unknown domain profile {domain!r}") from None


def check_profile_record(rec: Mapping[str, Any]) -> list[str]:
    """A submitted DOMAIN profile may only ADD to the core: it names known kinds and levels, keeps every kind in at most
    one layer, and never removes a core control."""
    E: list[str] = []
    if rec.get("removes_core_control") is not False:
        E.append("C10.9: a profile never removes a core gate or control")
    kinds = list(rec.get("interface_kinds") or [])
    seen: set[str] = set()
    for layer in rec.get("layer_order") or []:
        for k in layer:
            if k in seen:
                E.append(f"C10.9: kind {k} appears in two layers")
            seen.add(k)
            if k not in kinds:
                E.append(f"C10.9: layer kind {k} is not an interface kind of the profile")
    for lvl in rec.get("test_levels") or []:
        if lvl not in TEST_LEVELS:
            E.append(f"C10.9: unknown test level {lvl}")
    return E


__all__ = ["INTERFACE_KINDS", "PROFILES", "Profile", "TEST_LEVELS", "check_profile_record", "profile"]
