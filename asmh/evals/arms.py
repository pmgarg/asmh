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

Checkpoint 21 (owner decision 2026-12-17, comparison arms on shared run controls): for a comparison kind the kind is
DERIVED from the executable class (its MECHANISM_KIND), the class must be the registered implementation of that kind
(asmh.evals.arm_mechanisms.MECHANISMS; no subclass or lookalike), and the declared settings must be the settings the
object runs with. A class that names IMPLEMENTATION_SOURCES (the arm mechanisms: their module and the session runtime
asmh.evals.arm_runner) has those modules' source digests in its identity; a comparison mechanism whose source digest
or any of those is unknown (unreadable source) is refused (cold review 1 P2-8: fail closed).
"""
from __future__ import annotations

import hashlib
import inspect
from dataclasses import dataclass, field
from typing import Any, Mapping

from asmh.core.api import record_digest, same_json, thaw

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
    return _source_digest_of(cls)


def _module_digest(name: str) -> str:
    import importlib
    try:
        return _source_digest_of(importlib.import_module(name))
    except ImportError:
        return "UNKNOWN"


def _source_digest_of(obj: Any) -> str:
    try:
        path = inspect.getsourcefile(obj)
        data = open(path, "rb").read() if path else b""
    except (OSError, TypeError):
        data = b""
    return "sha256:" + hashlib.sha256(data).hexdigest() if data else "UNKNOWN"


def _is_digest(v: Any) -> bool:
    return isinstance(v, str) and v.startswith("sha256:") and len(v) == 71 and \
        all(c in "0123456789abcdef" for c in v[7:])


def registered_mechanisms() -> dict[str, type]:
    """The one executable implementation of each comparison kind (checkpoint 21, owner conditions 4 and 8): an arm of
    kind K runs only on an instance of exactly this class, never a subclass or another class declaring K."""
    from asmh.evals.arm_mechanisms import MECHANISMS
    return dict(MECHANISMS)


def comparison_mechanism_problems(m: "ArmMechanism") -> list[str]:
    """Why a comparison-arm mechanism's declared kind and settings are not what its composed object executes (empty =
    they are). The kind is derived from the executable class (its MECHANISM_KIND, and the class must be the registered
    implementation of that kind); the declared settings must be the settings the object actually runs with."""
    cls = type(m.composed)
    out = []
    want = registered_mechanisms().get(m.kind)
    if want is None or cls is not want:
        out.append(f"the composed mechanism {cls.__module__}.{cls.__qualname__} is not the registered implementation "
                   f"of {m.kind}: an execution cannot masquerade as another mechanism (checkpoint 21)")
    if getattr(cls, "MECHANISM_KIND", None) != m.kind:
        out.append(f"the composed mechanism executes {getattr(cls, 'MECHANISM_KIND', None)}, not {m.kind} "
                   f"(checkpoint 21)")
    # cold review 1 P2-8: the identity covers the code that runs only if every source digest is a real digest. An
    # unreadable source ("UNKNOWN") would let two different implementations share one configuration identity, so a
    # comparison mechanism whose own source or any IMPLEMENTATION_SOURCES module cannot be read fails closed.
    ident = m.identity()
    if not getattr(cls, "IMPLEMENTATION_SOURCES", None):
        out.append(f"the {m.kind} mechanism names no implementation sources: its identity would not cover the "
                   f"session runtime it executes (cold review 1 P2-8)")
    digests = {f"{cls.__module__}.{cls.__qualname__}": ident.get("source_digest"),
               **dict(ident.get("implementation_sources") or {})}
    unknown = sorted(k for k, v in digests.items() if not _is_digest(v))
    if unknown:
        out.append(f"the {m.kind} mechanism's identity has no source digest of {unknown} (unreadable source): two "
                   f"implementations could share one identity (cold review 1 P2-8)")
    live = getattr(m.composed, "settings", None)
    declared = {k: v for k, v in thaw(m.settings).items() if k != "model"}
    if not callable(live) or not same_json(live(), declared):
        out.append(f"the declared settings of the {m.kind} mechanism are not the settings it runs with "
                   f"(checkpoint 21)")
    return out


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
        out = {**thaw(self.settings), "mechanism": self.kind,
               "implementation": f"{cls.__module__}.{cls.__qualname__}", "source_digest": _source_digest(cls)}
        # checkpoint 21 (comparison arms, owner condition 4): a mechanism whose executable behaviour also lives in
        # other modules (the shared arm session runtime) names them; their source digests are part of its identity, so
        # a change to any code the arm executes changes the arm's configuration digest
        mods = getattr(cls, "IMPLEMENTATION_SOURCES", None)
        if mods:
            out["implementation_sources"] = {m: _module_digest(m) for m in sorted(mods)}
        return out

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
    if m.kind in COMPARISON_KINDS:
        out += [f"arm {arm}: {x}" for x in comparison_mechanism_problems(m)]
    diff = ablation_difference(p, arm)
    ignored = sorted(set(diff) - set(m.applies))
    if ignored:
        out.append(f"arm {arm}: the composed mechanism does not apply the registered difference {ignored}: it is no "
                   f"ablation (CP18-03)")
    if any(not same_json(thaw(m.settings).get(k), v) for k, v in diff.items()):
        out.append(f"arm {arm}: the composed mechanism's settings do not carry the registered difference (CP18-03)")
    conf = preregistered or {}
    if conf.get("config_digest") != m.config_digest() or not same_json(conf.get("settings"), m.identity()):
        out.append(f"arm {arm}: the preregistered configuration {conf.get('config_digest')} is not the identity of "
                   f"the composed mechanism {m.config_digest()} (CP18-03)")
    return out


__all__ = ["ASMH", "COMPARISON_KINDS", "KINDS", "ArmMechanism", "ablation_difference", "arm_kind",
           "comparison_mechanism_problems", "mechanism_problems", "registered_mechanisms"]
