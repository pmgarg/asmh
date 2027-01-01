"""Product threat model and ASVS-derived security obligations (S1.17.4; FR-VR-28, LLD C13.20, audit H20).

Every product gets its own threat model before implementation: assets, identities, data flows, trust boundaries,
external interfaces and abuse cases (STRIDE per boundary). Security requirements are derived from it and from the
applicable ASVS level, traced to verification obligations, and those obligations join the SECURITY gate as mandatory,
non-waivable items (SAST, dependency and secret scans stay in SEC-1; they do not replace these items).

* ``threat_model_problems``: structure (the CR-0008 K5 ``ThreatModel`` artifact schema), every reference resolves, every data flow that crosses a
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

Contract: CR-0008 (approved 2026-12-12) makes the threat model a typed K5 artifact (``ThreatModel``, schema version
1.0.0-draft.6+CR-0008); the approved schema text is governance/change-requests/CR-0008.threat-model.schema.json and this
package holds a byte-identical copy (asmh/verify/contracts/, test-checked). Records stay ``record:threat_model``. The
artifact's optional ``review`` is not accepted from a submitter: the registry records the review (role and separation of
duties checked), and ``produced_by.principal`` must be the submitter.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

import json
from functools import lru_cache
from importlib import resources

import jsonschema

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, named_in, new_id, quotas, record_digest, thaw
from asmh.gates.api import GateCatalogue, GateItem
from asmh.req.api import pending_changes, spec_binding
from asmh.schemas import k5, validator_for

STRIDE = ("SPOOFING", "TAMPERING", "REPUDIATION", "INFORMATION_DISCLOSURE", "DENIAL_OF_SERVICE", "ELEVATION_OF_PRIVILEGE")
# the reference kernel's short role names and their K4 equivalents (asmh.policy.approvals: security -> security_approver,
# qa/architect -> reviewer): the composed plane's directory holds K4 roles (checkpoint 30, owner decision 5)
REVIEW_ROLES = frozenset({"security", "architect", "qa", "owner", "security_approver", "reviewer"})
PROFILES_NEEDING_THREAT_MODEL = frozenset({"web-saas"})
PROFILE_CHECK = "asvs-derived-security-requirements"
SCHEMA_FILE = "threat-model.cr-0008.schema.json"    # byte copy of governance/change-requests/CR-0008.threat-model.schema.json
SCHEMA_VERSION = "1.0.0-draft.6+CR-0008"


@lru_cache(maxsize=1)
def threat_model_schema() -> dict:
    """The CR-0008 K5 threat-model artifact schema (owner approval 2026-12-12 19:52 UTC), packaged with this module."""
    return json.loads(resources.files("asmh.verify").joinpath("contracts", SCHEMA_FILE).read_text("utf-8"))


@lru_cache(maxsize=1)
def _validator() -> jsonschema.Draft202012Validator:
    # $refs (../common.schema.json) resolve through the frozen K5 registry
    return validator_for(threat_model_schema(), registry=k5().registry)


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
        _validator().validate(thaw(tm))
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


MISSING_MODEL_ITEM = "SEC-TM-0"


def security_catalogue(cat: GateCatalogue, view, project_id: str, *, profiles: Iterable[str] = (),
                       extra_checks: Iterable[str] = ()) -> GateCatalogue:
    """The gate catalogue in force for a project now (FR-VR-28, AT-FR-VR-28 clause 2): unchanged when no active profile
    needs a threat model; with every obligation derived from the project's CURRENT reviewed threat model as a mandatory,
    non-waivable SECURITY item otherwise; and while there is no current reviewed model (none, unreviewed, stale after a
    requirement change, altered) with one mandatory, non-waivable item that no evidence names, so the SECURITY gate
    cannot pass (fail closed). Read from committed records only."""
    if not needs_threat_model(profiles, extra_checks):
        return cat
    r, why = ThreatModelRegistry.from_view(view, project_id).current(requirements_digest(view, project_id))
    if r is not None:
        return with_threat_model_items(cat, r.model)
    if MISSING_MODEL_ITEM in cat.item_ids():
        raise ValidationError(f"gate item {MISSING_MODEL_ITEM} already exists")
    item = GateItem("SECURITY", MISSING_MODEL_ITEM, f"A current reviewed product threat model (FR-VR-28): {why}", True,
                    False, None, "threat-model:missing")
    return GateCatalogue(cat.version, record_digest({"catalogue": cat.digest, "threat_model": None, "why": why}),
                         cat.gates, (*cat.items, item))


@dataclass(frozen=True)
class ThreatModelRecord:
    id: str
    seq: int
    model: dict
    digest: str
    author: str
    reviewed_by: str | None


@quotas.one_act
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
        author = thaw(tm["produced_by"]["principal"])
        if f"{author.get('kind')}:{author.get('id')}" != who:
            raise PolicyDenied("produced_by.principal must be the submitter")
        if "review" in tm:
            raise PolicyDenied("a submitted threat model carries no review: the registry records the review")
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
        if named_in(who, [r.author]):
            raise PolicyDenied("separation of duties: the author cannot review their own threat model")
        if r.reviewed_by is not None:
            raise ValidationError("threat model already reviewed")
        return self._put(ThreatModelRecord(r.id, len(self._log) + 1, r.model, r.digest, r.author, who))

    def current(self, requirements_digest: str, *, of_this_set: bool = False) -> tuple[ThreatModelRecord | None, str]:
        """(record, reason): the latest submitted model, usable only if reviewed and bound to these requirements. `of_this_set`: the
        latest of those submitted for these requirements (one made for a proposed change of them does not replace it)."""
        log = [x for x in self._log if not of_this_set or x.model.get("requirements_digest") == requirements_digest]
        if not log:
            return None, "no threat model" if not self._log else "the threat model is stale: requirements changed since it was made"
        latest_id = next(x.id for x in reversed(log) if x.reviewed_by is None)    # newest submission decides
        r = next(x for x in reversed(log) if x.id == latest_id)
        if r.reviewed_by is None:
            return None, "the latest threat model is not reviewed"
        if r.model["requirements_digest"] != requirements_digest:
            return None, "the threat model is stale: requirements changed since it was made"
        if threat_model_problems(r.model) or threat_model_digest(r.model) != r.digest:
            return None, "the threat model record is invalid or altered"
        return r, ""


@quotas.one_act
class ThreatModelDesk:
    """The K4 threat-model operations' component (checkpoint 30, owner decision 5 of 2026-12-23, FR-VR-28; operations
    from the CR-0040 K4 overlay): a human sends in and reviews a project's threat model through the API instead of
    internal code only. The API authorizer has already admitted the caller's token for the operation's K4 roles; here
    the plane's trusted directory decides again (a registered human; for a review, a review role and not the author:
    ThreatModelRegistry), the review binds the digest of the model it reviews, and stale work is refused:

    * submit: the model must bind the project's CURRENT requirements digest (409 otherwise);
    * review: `expected_digest` must be the reviewed record's digest (409), the record must be the project's newest
      submission (a replaced model: 409) and its requirements digest must still be current (409).

    `serial` (the plane's mutation lock) orders a registry read and its write against concurrent submissions."""

    def __init__(self, engine, *, clock: Callable[[], str], human_roles: Callable[[str], Iterable[str]],
                 serial=None, controller: Mapping | None = None):
        self.engine, self.clock, self.human_roles = engine, clock, human_roles
        self.serial = serial
        self.controller = dict(controller or {"kind": "service", "id": "verification-controller"})

    def _registry(self, project_id: str) -> ThreatModelRegistry:
        return ThreatModelRegistry(project_id, self.clock, human_roles=quotas.roles_for(self.human_roles, project_id), engine=self.engine,
                                   controller=self.controller)

    def _requirements_digest(self, project_id: str) -> str:
        from asmh.core.api import ReadView
        with self.engine.store.read() as u:
            return requirements_digest(ReadView(u), project_id)

    def _human(self, project_id: str, actor: Mapping) -> None:
        aid = actor.get("id") if isinstance(actor, Mapping) else None
        if not isinstance(actor, Mapping) or actor.get("kind") != "human" or not aid \
                or not set(quotas.roles_for(self.human_roles, project_id)(str(aid))):
            raise PolicyDenied("threat models are sent in and reviewed by a registered human of the plane's directory")

    @staticmethod
    def view(r: ThreatModelRecord, project_id: str) -> dict:
        return {"id": r.id, "seq": r.seq, "project_id": project_id, "digest": r.digest, "author": r.author,
                "reviewed_by": r.reviewed_by, "requirements_digest": r.model.get("requirements_digest")}

    def _locked(self, fn):
        if self.serial is None:
            return fn()
        with self.serial:
            return fn()

    def submit(self, project_id: str, tm: Mapping, actor: Mapping) -> dict:
        self._human(project_id, actor)

        def run():
            if not isinstance(tm, Mapping):
                raise ValidationError("the threat model is an object")
            current = self._requirements_digest(project_id)
            if tm.get("requirements_digest") != current:
                raise Conflict("the threat model is stale: it binds requirements that are no longer current",
                               current_requirements_digest=current)
            return self.view(self._registry(project_id).submit(tm, dict(actor)), project_id)
        return self._locked(run)

    def review(self, project_id: str, record_id: str, expected_digest: str, actor: Mapping) -> dict:
        self._human(project_id, actor)

        def run():
            reg = self._registry(project_id)
            mine = [x for x in reg._log if x.id == record_id]
            if not mine:
                raise NotFound(f"threat model {record_id} not found in this project")
            r = mine[-1]
            if r.digest != expected_digest:
                raise Conflict("expected_digest is not the digest of this threat model (stale binds digest)",
                               digest=r.digest)
            newest = next(x.id for x in reversed(reg._log) if x.reviewed_by is None)
            if newest != record_id:
                raise Conflict(f"threat model {record_id} was replaced by a newer submission {newest}")
            if r.model.get("requirements_digest") != self._requirements_digest(project_id):
                raise Conflict("the threat model is stale: requirements changed since it was submitted")
            return self.view(reg.review(record_id, dict(actor)), project_id)
        return self._locked(run)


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
               extra_checks: Iterable[str] = (), of_this_set: bool = False) -> dict:
    """Binds the SPEC approval adds for the threat model; refuses when SPEC cannot be approved yet."""
    if not needs_threat_model(profiles, extra_checks):
        return {}
    r, why = reg.current(requirements_digest, of_this_set=of_this_set)
    if r is None:
        raise PolicyDenied(f"SPEC approval needs a current reviewed threat model (FR-VR-28): {why}")
    return {"artifact_digests": [r.digest]}        # B's canonical binds form (asmh.policy.api.canonical_binds)


def requirements_digest(view, project_id: str, *, in_force: bool = False) -> str:
    """The digest a threat model binds (`requirements_digest`): every live requirement of the project (not SUPERSEDED or
    WITHDRAWN) by id, version and SPEC content binding (asmh.req spec_binding). Any requirement change makes it differ,
    so the threat model goes stale and SPEC approvals refuse until a new one is reviewed. `in_force`: without the proposed next
    versions of approved requirements (asmh.req pending_changes)."""
    left_out = pending_changes(view, project_id) if in_force else ()
    rows = []
    for p in view.projections("requirement"):
        d = thaw(p.data)
        if d.get("project_id") != project_id or p.state in ("SUPERSEDED", "WITHDRAWN") or p.entity_id in left_out:
            continue
        rows.append({"id": p.entity_id, "version": d.get("version"), "binding": spec_binding({**d, "id": p.entity_id})})
    return record_digest(sorted(rows, key=lambda r: r["id"]))


def spec_binds_provider(profiles_of: Callable[[str], Iterable[str]],
                        extra_checks_of: Callable[[str], Iterable[str]] = lambda _pid: ()) -> Callable:
    """B's `compose_binds` part for subject type `requirement` (SPEC): (view, requirement id) -> the threat-model binds
    of the requirement's project; None when the requirement is unknown (binding unknown, approvals refuse); raises
    PolicyDenied when the active profile needs a threat model and there is no current reviewed one. The approval of an APPROVED
    requirement rests on the model of the set in force: a proposed change of a requirement does not end it (V-TA-03)."""
    def provider(view, requirement_id: str):
        p = view.projection("requirement", requirement_id)
        if p is None:
            return None
        pid = p.data.get("project_id")
        if not isinstance(pid, str):
            return None
        reg, kw = ThreatModelRegistry.from_view(view, pid), {"profiles": profiles_of(pid), "extra_checks": extra_checks_of(pid)}
        in_force = requirements_digest(view, pid, in_force=True)
        if p.state == "APPROVED" and reg.current(in_force, of_this_set=True)[0] is not None:
            return spec_binds(reg, in_force, of_this_set=True, **kw)
        return spec_binds(reg, requirements_digest(view, pid), **kw)
    return provider


SPEC_GUARDS = {"threat_model_current": spec_threat_model_ready}
