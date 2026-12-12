"""Product threat model and ASVS-derived security obligations (S1.17.4; FR-VR-28, LLD C13.20, audit H20).

Every product gets its own threat model before implementation: assets, identities, data flows, trust boundaries,
external interfaces and abuse cases (STRIDE per boundary). Security requirements are derived from it and from the
applicable ASVS level, traced to verification obligations, and those obligations join the SECURITY gate as mandatory,
non-waivable items (SAST, dependency and secret scans stay in SEC-1; they do not replace these items).

* ``threat_model_problems``: structure (``THREAT_MODEL_SCHEMA``), every reference resolves, every data flow that crosses a
  boundary carries named assets, every boundary has each STRIDE category covered by an abuse case or excluded with a
  rationale, every external interface has an abuse case, ASVS level 1-3 (level 2 at least when an asset is HIGH).
* ``ThreatModelRegistry``: the controller's record of threat models per project (``record:threat_model``). A model counts
  only when it is valid, bound to the CURRENT requirement-set digest and reviewed by a registered human (security,
  architect, qa or owner role) who is not its author. A newer record replaces an older one; a requirement change makes it
  stale.
* ``spec_threat_model_ready`` / ``SPEC_GUARDS["threat_model_current"]``: what SPEC approval needs for a Web/SaaS product
  (and any profile listing ``asvs-derived-security-requirements``). ``spec_binds`` returns the threat model digest for the
  SPEC approval binds, and refuses when there is none, so SPEC cannot be approved without it and a changed model makes the
  approval stale (composition by workstreams A/B, tracked in the ledger as integration_pending).
* ``derive_security_obligations`` and ``with_threat_model_items``: one obligation per abuse case (its mitigation must be
  verified) and per applicable ASVS chapter, each a mandatory SECURITY gate item ``SEC-TM-*``.

Storage note (no contract change): K5 has no threat-model artifact type; this is a controller record validated by the
module's own schema, like ``record:judge_revocation``. A K5 type would be a contract change request.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

import jsonschema

from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest, thaw
from asmh.gates.api import GateCatalogue, GateItem
from asmh.req.api import spec_binding

STRIDE = ("SPOOFING", "TAMPERING", "REPUDIATION", "INFORMATION_DISCLOSURE", "DENIAL_OF_SERVICE", "ELEVATION_OF_PRIVILEGE")
REVIEW_ROLES = frozenset({"security", "architect", "qa", "owner"})
PROFILES_NEEDING_THREAT_MODEL = frozenset({"web-saas"})
PROFILE_CHECK = "asvs-derived-security-requirements"
_ID = {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_.-]{0,63}$"}
THREAT_MODEL_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object", "additionalProperties": False,
    "required": ["project_id", "version", "requirements_digest", "asvs_level", "assets", "identities", "trust_boundaries",
                 "interfaces", "data_flows", "abuse_cases", "stride_exclusions"],
    "properties": {
        "project_id": {"type": "string", "pattern": "^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$"},
        "version": {"type": "integer", "minimum": 1},
        "requirements_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        "asvs_level": {"type": "integer", "enum": [1, 2, 3]},
        "assets": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                   "required": ["id", "name", "sensitivity"], "properties": {"id": _ID, "name": {"type": "string", "minLength": 1},
                   "sensitivity": {"enum": ["LOW", "MEDIUM", "HIGH"]}, "tenant_scoped": {"type": "boolean"}}}},
        "identities": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                       "required": ["id", "kind"], "properties": {"id": _ID,
                       "kind": {"enum": ["END_USER", "ADMIN", "SERVICE", "ANONYMOUS", "OPERATOR"]}}}},
        "trust_boundaries": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                             "required": ["id", "name"], "properties": {"id": _ID, "name": {"type": "string", "minLength": 1}}}},
        "interfaces": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                       "required": ["id", "kind", "exposure"], "properties": {"id": _ID,
                       "kind": {"enum": ["HTTP_API", "WEB_UI", "CLI", "JOB", "FILE_IMPORT", "WEBHOOK", "MESSAGE"]},
                       "exposure": {"enum": ["EXTERNAL", "INTERNAL"]}}}},
        "data_flows": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                       "required": ["id", "source", "target", "assets", "crosses"], "properties": {"id": _ID,
                       "source": _ID, "target": _ID, "interface": _ID,
                       "assets": {"type": "array", "items": _ID}, "crosses": {"type": "array", "items": _ID}}}},
        "abuse_cases": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                        "required": ["id", "stride", "boundary", "asset", "description", "mitigation"], "properties": {
                        "id": _ID, "stride": {"enum": list(STRIDE)}, "boundary": _ID, "interface": _ID, "asset": _ID,
                        "description": {"type": "string", "minLength": 1}, "mitigation": {"type": "string", "minLength": 1}}}},
        "stride_exclusions": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                              "required": ["boundary", "stride", "rationale"], "properties": {"boundary": _ID,
                              "stride": {"enum": list(STRIDE)}, "rationale": {"type": "string", "minLength": 20}}}},
    },
}
# ASVS 4.0.3 chapters (identifiers only; requirement texts stay in the ASVS) and when each applies
ASVS_CHAPTERS = (
    ("V1", "architecture and threat modelling", lambda tm: True),
    ("V2", "authentication", lambda tm: _kinds(tm, "identities") & {"END_USER", "ADMIN", "OPERATOR"}),
    ("V3", "session management", lambda tm: _kinds(tm, "interfaces") & {"WEB_UI", "HTTP_API"}
     and _kinds(tm, "identities") & {"END_USER", "ADMIN"}),
    ("V4", "access control", lambda tm: len(_kinds(tm, "identities")) > 1 or any(a.get("tenant_scoped") for a in tm["assets"])),
    ("V5", "validation, sanitisation and encoding", lambda tm: any(i["exposure"] == "EXTERNAL" for i in tm["interfaces"])),
    ("V7", "error handling and logging", lambda tm: True),
    ("V8", "data protection", lambda tm: any(a["sensitivity"] != "LOW" for a in tm["assets"])),
    ("V9", "communication", lambda tm: any(i["exposure"] == "EXTERNAL" for i in tm["interfaces"])),
    ("V12", "files and resources", lambda tm: "FILE_IMPORT" in _kinds(tm, "interfaces")),
    ("V13", "API and web service", lambda tm: _kinds(tm, "interfaces") & {"HTTP_API", "WEBHOOK"}),
    ("V14", "configuration", lambda tm: tm["asvs_level"] >= 2),
)


def _kinds(tm, key) -> set[str]:
    return {x["kind"] for x in tm[key]}


def threat_model_problems(tm: Mapping) -> list[str]:
    """Why a threat model is not usable (empty = usable)."""
    try:
        jsonschema.Draft202012Validator(THREAT_MODEL_SCHEMA).validate(thaw(tm))
    except jsonschema.ValidationError as e:
        return [f"threat model structure: {e.message[:200]} at /{'/'.join(map(str, e.absolute_path))}"]
    except Exception as e:  # noqa: BLE001 - anything unreadable is a refusal
        return [f"threat model unreadable: {e!r}"[:200]]
    p: list[str] = []
    ids = {k: [x["id"] for x in tm[k]] for k in ("assets", "identities", "trust_boundaries", "interfaces", "data_flows",
                                                   "abuse_cases")}
    for k, v in ids.items():
        if len(set(v)) != len(v):
            p.append(f"duplicate ids in {k}")
    assets, bounds, ifaces = set(ids["assets"]), set(ids["trust_boundaries"]), set(ids["interfaces"])
    nodes = set(ids["identities"]) | ifaces | assets | {"system"}
    for f in tm["data_flows"]:
        for end in ("source", "target"):
            if f[end] not in nodes:
                p.append(f"data flow {f['id']}: unknown {end} {f[end]!r}")
        if f.get("interface") is not None and f["interface"] not in ifaces:
            p.append(f"data flow {f['id']}: unknown interface {f['interface']!r}")
        if set(f["assets"]) - assets or set(f["crosses"]) - bounds:
            p.append(f"data flow {f['id']}: unknown asset or boundary")
        if f["crosses"] and not f["assets"]:
            p.append(f"data flow {f['id']} crosses a boundary without naming the data it carries")
    for a in tm["abuse_cases"]:
        if a["boundary"] not in bounds or a["asset"] not in assets or (a.get("interface") is not None and a["interface"] not in ifaces):
            p.append(f"abuse case {a['id']}: unknown boundary, asset or interface")
    for x in tm["stride_exclusions"]:
        if x["boundary"] not in bounds:
            p.append(f"STRIDE exclusion for unknown boundary {x['boundary']!r}")
    crossed = {b for f in tm["data_flows"] for b in f["crosses"]}
    for b in sorted(bounds):
        if b not in crossed:
            p.append(f"trust boundary {b} is crossed by no data flow")
        covered = {a["stride"] for a in tm["abuse_cases"] if a["boundary"] == b} | \
                  {x["stride"] for x in tm["stride_exclusions"] if x["boundary"] == b}
        missing = [s for s in STRIDE if s not in covered]
        if missing:
            p.append(f"trust boundary {b}: STRIDE categories with no abuse case or reasoned exclusion: {missing}")
        both = {a["stride"] for a in tm["abuse_cases"] if a["boundary"] == b} & \
               {x["stride"] for x in tm["stride_exclusions"] if x["boundary"] == b}
        if both:
            p.append(f"trust boundary {b}: {sorted(both)} both analysed and excluded")
    for i in tm["interfaces"]:
        if i["exposure"] == "EXTERNAL" and not any(a.get("interface") == i["id"] for a in tm["abuse_cases"]):
            p.append(f"external interface {i['id']} has no abuse case")
    if any(a["sensitivity"] == "HIGH" for a in tm["assets"]) and tm["asvs_level"] < 2:
        p.append("a HIGH sensitivity asset needs ASVS level 2 or 3")
    return p


def threat_model_digest(tm: Mapping) -> str:
    return record_digest(thaw(tm))


@dataclass(frozen=True)
class SecurityObligation:
    id: str                 # SEC-TM-<n>
    source: str             # "abuse:<id>" | "asvs:<chapter>"
    text: str


def derive_security_obligations(tm: Mapping) -> tuple[SecurityObligation, ...]:
    """One obligation per abuse case (its mitigation is verified) and per applicable ASVS chapter at the model's level.
    Refuses an unusable model."""
    p = threat_model_problems(tm)
    if p:
        raise ValidationError("threat model unusable: " + "; ".join(p))
    out = [(f"abuse:{a['id']}", f"Mitigation of abuse case {a['id']} ({a['stride']} at {a['boundary']} on {a['asset']}) "
            f"verified: {a['mitigation']}") for a in sorted(tm["abuse_cases"], key=lambda a: a["id"])]
    out += [(f"asvs:{ch}", f"ASVS 4.0.3 {ch} ({name}) level {tm['asvs_level']} requirements verified")
            for ch, name, applies in ASVS_CHAPTERS if applies(tm)]
    return tuple(SecurityObligation(f"SEC-TM-{n + 1}", s, t) for n, (s, t) in enumerate(out))


def with_threat_model_items(cat: GateCatalogue, tm: Mapping) -> GateCatalogue:
    """The catalogue with each derived obligation as a mandatory, non-waivable SECURITY item (source threat-model:<digest>).
    Core and profile items are unchanged; the catalogue digest binds the threat model."""
    obl = derive_security_obligations(tm)
    if "SECURITY" not in cat.gates:
        raise ValidationError("catalogue has no SECURITY gate")
    dg = threat_model_digest(tm)
    taken = cat.item_ids()
    items = list(cat.items)
    for o in obl:
        if o.id in taken:
            raise ValidationError(f"gate item {o.id} already exists")
        items.append(GateItem("SECURITY", o.id, o.text, True, False, None, f"threat-model:{dg}"))
    return GateCatalogue(cat.version, record_digest({"catalogue": cat.digest, "threat_model": dg}), cat.gates, tuple(items))


@dataclass(frozen=True)
class ThreatModelRecord:
    id: str
    seq: int
    model: dict
    digest: str
    author: str
    reviewed_by: str | None


@dataclass
class ThreatModelRegistry:
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    engine: object | None = None
    controller: Mapping = field(default_factory=lambda: {"kind": "service", "id": "verification-controller"})
    _log: list[ThreatModelRecord] = field(default_factory=list)

    def __post_init__(self):
        if self.engine is not None:
            with self.engine.store.read() as u:
                self._load([thaw(p.data) for p in u.projections.list("record:threat_model")])

    def _load(self, rows: Iterable[Mapping]) -> None:
        for d in sorted((r for r in rows if r.get("project_id") == self.project_id), key=lambda r: r["seq"]):
            self._log.append(ThreatModelRecord(d["id"], d["seq"], d["model"], d["digest"], d["author"], d.get("reviewed_by")))

    @classmethod
    def from_view(cls, view, project_id: str) -> "ThreatModelRegistry":
        """Read-only registry over the records visible in a transaction's ReadView (binds providers, guards)."""
        reg = cls(project_id, lambda: "")
        reg._load([thaw(p.data) for p in view.projections("record:threat_model")])
        return reg

    def _human(self, principal) -> tuple[str, set[str]]:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" or not principal.get("id"):
            return "", set()
        return f"human:{principal['id']}", set(self.human_roles(str(principal["id"])))

    def _put(self, r: ThreatModelRecord) -> ThreatModelRecord:
        if self.engine is not None:
            self.engine.put_record("threat_model", new_id("art"),
                                   {"id": r.id, "seq": r.seq, "project_id": self.project_id, "model": r.model,
                                    "digest": r.digest, "author": r.author, "reviewed_by": r.reviewed_by},
                                   project_id=self.project_id, actor=dict(self.controller),
                                   idempotency_key=f"tm:{r.id}:{r.seq}")
        self._log.append(r)
        return r

    def submit(self, tm: Mapping, principal: Mapping) -> ThreatModelRecord:
        """A registered human (any project role) or the controller on a job's behalf submits a model; it is not yet usable."""
        who, roles = self._human(principal)
        if not who:
            if not (isinstance(principal, Mapping) and principal.get("kind") == "agent_role" and principal.get("id")):
                raise PolicyDenied("a threat model is submitted by a human or an agent role")
            who = f"agent_role:{principal['id']}"
        p = threat_model_problems(tm)
        if p:
            raise ValidationError("threat model refused: " + "; ".join(p))
        if tm["project_id"] != self.project_id:
            raise ValidationError("threat model of another project")
        return self._put(ThreatModelRecord(new_id("art"), len(self._log) + 1, thaw(tm), threat_model_digest(tm), who, None))

    def review(self, record_id: str, principal: Mapping) -> ThreatModelRecord:
        who, roles = self._human(principal)
        if not roles & REVIEW_ROLES:
            raise PolicyDenied("threat model review needs a registered human with the security, architect, qa or owner role")
        r = next((x for x in reversed(self._log) if x.id == record_id), None)
        if r is None:
            raise ValidationError(f"no threat model {record_id}")
        if r.author == who:
            raise PolicyDenied("separation of duties: the author cannot review their own threat model")
        if r.reviewed_by is not None:
            raise ValidationError("threat model already reviewed")
        return self._put(ThreatModelRecord(r.id, len(self._log) + 1, r.model, r.digest, r.author, who))

    def current(self, requirements_digest: str) -> tuple[ThreatModelRecord | None, str]:
        """(record, reason): the latest submitted model, usable only if reviewed and bound to these requirements."""
        if not self._log:
            return None, "no threat model"
        latest_id = next(x.id for x in reversed(self._log) if x.reviewed_by is None)    # newest submission decides
        r = next(x for x in reversed(self._log) if x.id == latest_id)
        if r.reviewed_by is None:
            return None, "the latest threat model is not reviewed"
        if r.model["requirements_digest"] != requirements_digest:
            return None, "the threat model is stale: requirements changed since it was made"
        if threat_model_problems(r.model) or threat_model_digest(r.model) != r.digest:
            return None, "the threat model record is invalid or altered"
        return r, ""


def needs_threat_model(profiles: Iterable[str] = (), extra_checks: Iterable[str] = ()) -> bool:
    norm = lambda xs: {str(x).strip().lower() for x in xs if x is not None}  # noqa: E731 - spelling never opts out
    return bool(norm(profiles) & PROFILES_NEEDING_THREAT_MODEL) or PROFILE_CHECK in norm(extra_checks)


def spec_threat_model_ready(reg: ThreatModelRegistry, requirements_digest: str, *, profiles: Iterable[str] = (),
                            extra_checks: Iterable[str] = ()) -> tuple[bool, str]:
    """May SPEC be approved as far as the threat model goes? (FR-VR-28: not without one for Web/SaaS)."""
    if not needs_threat_model(profiles, extra_checks):
        return True, "no active profile requires a product threat model"
    r, why = reg.current(requirements_digest)
    return (r is not None), why


def spec_binds(reg: ThreatModelRegistry, requirements_digest: str, *, profiles: Iterable[str] = (),
               extra_checks: Iterable[str] = ()) -> dict:
    """Binds the SPEC approval adds for the threat model; refuses when SPEC cannot be approved yet."""
    if not needs_threat_model(profiles, extra_checks):
        return {}
    r, why = reg.current(requirements_digest)
    if r is None:
        raise PolicyDenied(f"SPEC approval needs a current reviewed threat model (FR-VR-28): {why}")
    return {"artifact_digests": [r.digest]}        # B's canonical binds form (asmh.policy.api.canonical_binds)


def requirements_digest(view, project_id: str) -> str:
    """The digest a threat model binds (`requirements_digest`): every live requirement of the project (not SUPERSEDED or
    WITHDRAWN) by id, version and SPEC content binding (asmh.req spec_binding). Any requirement change makes it differ,
    so the threat model goes stale and SPEC approvals refuse until a new one is reviewed."""
    rows = []
    for p in view.projections("requirement"):
        d = thaw(p.data)
        if d.get("project_id") != project_id or p.state in ("SUPERSEDED", "WITHDRAWN"):
            continue
        rows.append({"id": p.entity_id, "version": d.get("version"), "binding": spec_binding({**d, "id": p.entity_id})})
    return record_digest(sorted(rows, key=lambda r: r["id"]))


def spec_binds_provider(profiles_of: Callable[[str], Iterable[str]],
                        extra_checks_of: Callable[[str], Iterable[str]] = lambda _pid: ()) -> Callable:
    """B's `compose_binds` part for subject type `requirement` (SPEC): (view, requirement id) -> the threat-model binds
    of the requirement's project; None when the requirement is unknown (binding unknown, approvals refuse); raises
    PolicyDenied when the active profile needs a threat model and there is no current reviewed one."""
    def provider(view, requirement_id: str):
        p = view.projection("requirement", requirement_id)
        if p is None:
            return None
        pid = p.data.get("project_id")
        if not isinstance(pid, str):
            return None
        return spec_binds(ThreatModelRegistry.from_view(view, pid), requirements_digest(view, pid),
                          profiles=profiles_of(pid), extra_checks=extra_checks_of(pid))
    return provider


SPEC_GUARDS = {"threat_model_current": spec_threat_model_ready}
