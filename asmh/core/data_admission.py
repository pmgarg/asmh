"""Phase data-admission profile (CR-0025, owner decision 2026-12-20; checkpoint 27 CP26-02; NFR-PR-06).

The owner's restriction: "Maintain the synthetic/public-data-only restriction throughout Phase 1. Do not claim
protection against arbitrary unclassified production data." It is an OPERATIONAL admission rule of the phase, not a
consequence of encryption readiness: before checkpoint 27 the plane refused a CUSTOMER_DATA prompt only while its
composed data protection was unproved (ControlPlane._sensitive_prompt_gate), so a development plane (no data protection
composed) and a plane whose protection was proved both forwarded production-classified prompts, and no run was bound to
the provenance of its data.

The profile in force is the one of `asmh.core.enablement.RUNTIME_PHASE`, which only a reviewed code change raises (no
plane field, environment variable or caller argument selects another profile; tests/dev/test_enablement.py keeps
every module under asmh/ at the runtime phase). A phase with no profile here admits NOTHING (fail closed): moving to a
phase that admits other data needs an owner change request that adds its profile.

* `admitted_provenance`: the provenance a project's data may have to be admitted at all (SYNTHETIC_FIXTURE: data made
  for the harness's own tests and trials; PUBLIC: data published under a licence that allows this use). Anything else
  (an unclassified project, production or customer data, a misspelt value) is refused.
* `refused_classes`: K5 data classes refused on every route of the phase, whatever the route allows and whatever the
  data protection status (CUSTOMER_DATA: production data, CR-0025). SECRET is refused by the gateway in every phase.

The provenance itself is bound per project by its human owner (ControlPlane.admit_project_data: the write-once
`record:data_admission`); `data_refusal` is the engine's write-time part of the same rule (asmh.core.enablement.refusal
calls it for every write): no task records a refused class, and an admission record is written once, with an admitted
provenance, by a human principal.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
PUBLIC = "PUBLIC"
ADMISSION_RECORD = "data_admission"            # record:data_admission, id = the project id


@dataclass(frozen=True)
class DataProfile:
    phase: int
    admitted_provenance: frozenset[str]
    refused_classes: frozenset[str]


# phase -> profile. Raised only with RUNTIME_PHASE, by a reviewed code change under an owner change request.
PHASE_DATA_PROFILES: Mapping[int, DataProfile] = MappingProxyType({
    1: DataProfile(1, frozenset({SYNTHETIC_FIXTURE, PUBLIC}), frozenset({"CUSTOMER_DATA"})),
})
# a phase without a profile: nothing is admitted and the production class stays refused
_NONE_ADMITTED = frozenset({"CUSTOMER_DATA"})


def data_profile(phase: int) -> DataProfile:
    p = PHASE_DATA_PROFILES.get(phase) if isinstance(phase, int) and not isinstance(phase, bool) else None
    return p if p is not None else DataProfile(phase if isinstance(phase, int) else -1, frozenset(), _NONE_ADMITTED)


def class_refusal(classes: Any, phase: int) -> str | None:
    """Why data of `classes` may not be used in `phase` on any route, or None. Non-iterable or string input counts as
    its own (unreadable) class set and is left to the callers' K5 checks; this check names only refused classes."""
    if isinstance(classes, (str, bytes)) or classes is None:
        items: tuple = (classes,) if isinstance(classes, str) else ()
    else:
        try:
            items = tuple(classes)
        except TypeError:
            items = ()
    prof = data_profile(phase)
    hit = sorted({c for c in items if isinstance(c, str)} & prof.refused_classes)
    if not hit:
        return None
    return (f"data classified {', '.join(hit)} is production data (CR-0025) and is refused in runtime phase {phase} on "
            f"every route, whatever the data protection status: phase {phase} admits only "
            f"{' or '.join(sorted(prof.admitted_provenance)) or 'no'} data")


def provenance_refusal(provenance: Any, phase: int) -> str | None:
    """Why data of `provenance` may not be admitted in `phase`, or None (exact names only: never normalised)."""
    prof = data_profile(phase)
    if isinstance(provenance, str) and provenance in prof.admitted_provenance:
        return None
    return (f"data provenance {provenance!r} is not admitted in runtime phase {phase} (admitted: "
            f"{', '.join(sorted(prof.admitted_provenance)) or 'none'}; CR-0025: synthetic or public data only)")


def data_refusal(entity_type: str, data: Mapping[str, Any], previous_state: str | None, phase: int,
                 actor: Mapping[str, Any] | None = None) -> str | None:
    """The engine's write-time part of the phase data rule (every write, through asmh.core.enablement.refusal)."""
    if entity_type == "task" and "data_classes" in data:
        return class_refusal(data.get("data_classes"), phase)
    if entity_type == f"record:{ADMISSION_RECORD}":
        if previous_state is not None:
            return "a project's data admission is written once (record:data_admission): it is never rewritten"
        why = provenance_refusal(data.get("provenance"), phase)
        if why:
            return why
        if actor is not None and (not isinstance(actor, Mapping) or actor.get("kind") != "human"):
            return "a project's data admission is attested by a human owner only"
    return None
