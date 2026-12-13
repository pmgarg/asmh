"""Application runtime manifest registration (S1.18.1; FR-VR-36, LLD C13.23/C13.24, review K01/K02/K07/K08).

The manifest is untrusted data written by the project (often by a coding agent). :class:`RuntimeManifestRegistry` registers a
version only when every rule of the reference kernel's ``register_runtime_manifest`` holds:

* every section is present; the profile names a known category, non-empty known adapters and known oracles;
* the install script is a committed relative path; the product sandbox network is DENY_EXCEPT_DECLARED;
* every check is a valid obligation (oracles.check_spec_errors), every mandatory journey acts and checks an outcome;
* every MANDATORY criterion of an APPROVED requirement is covered by a mandatory obligation that a human with the QA role ATTESTED
  (digest of the obligation, :meth:`attest_obligations`); the manifest's own ``source`` label never counts (RV23-K07-a);
* every specification prohibition is a critical item of a mandatory attested JUDGED code review of the source (P10 §3.3);
* a product whose approved design keeps durable state needs the STATE_MODEL oracle with a write-restart-observe journey (K07);
  otherwise, a product that stores data needs a write-restart-observe obligation;
* obligations name only criteria of known requirements, ids are unique;
* a new version never narrows an earlier one silently (K08): an earlier still-mandatory obligation is unchanged, or REPLACED through
  a listed replacement that keeps its criteria covered, decided by a human with the QA or owner role with a reason; declared
  dependencies, pages and operations are never dropped.

A registered manifest is bound to the requirements digest; :meth:`active` returns it only while that digest is current (a
requirement change makes it STALE and P12 ``runtime_manifest_current`` refuses).
"""
from __future__ import annotations

import copy
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, new_id, thaw
from asmh.schemas import k5
from asmh.verify import oracles as OR

MANIFEST_KEYS = ("build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys", "resource_budgets",
                 "monitoring", "cleanup", "environment", "profile")
PRODUCT_CATEGORIES = ("WEB_APPLICATION", "SERVICE", "DESKTOP_APPLICATION", "MOBILE_APPLICATION", "CLI_TOOL", "LIBRARY",
                      "SCIENTIFIC_COMPUTATION", "EMBEDDED_OR_PROTOCOL", "DATA_PIPELINE", "ROBOTICS_OR_SIMULATION", "OTHER")
DEPENDENCY_ROLES = ("DATASTORE", "CACHE", "MESSAGE_BUS", "EXTERNAL_READWRITE", "EXTERNAL_READONLY", "STATELESS_SERVICE")
STATELESS_ROLES = ("EXTERNAL_READONLY", "STATELESS_SERVICE", "CACHE")
READ_KINDS = ("list", "get", "read", "search", "health")
PURE_KINDS = ("compute", "convert", "validate", "render", "transform", "calculate")
READ_VERBS = ("GET", "HEAD", "OPTIONS")
NEUTRAL_INTERFACE_KINDS = ("UI_VIEW", "CONFIG_SCHEMA")
ACT_STEPS = ("ui", "api", "cli", "device", "observe")
CHECK_STEPS = ("expect_listed", "expect_stored", "check")
QA_ROLES = frozenset({"qa"})
REPLACEMENT_ROLES = frozenset({"qa", "owner"})


def digest(obj) -> str:
    return bytes_digest(canonical_json(obj))


def obligation_digest(o: Mapping) -> str:
    """What a QA human attests: the obligation (criteria included) without its source label and mandatory flag."""
    return digest({k: v for k, v in (o or {}).items() if k not in ("source", "mandatory")})


# ------------------------------------------------------------------ durable-state rules (same semantics as asmh_ref.product_validation)
def is_write_op(o: Mapping) -> bool:
    if o.get("kind") in READ_KINDS:
        return False
    if o.get("kind") in PURE_KINDS and not o.get("entity"):
        return False
    return True


def interface_state(i) -> str:
    """STATEFUL, READ, NEUTRAL, PURE or UNDECIDED (which counts as STATEFUL) for one interface of the APPROVED design."""
    if not isinstance(i, dict):
        return "UNDECIDED"
    sem = i.get("semantics") if isinstance(i.get("semantics"), dict) else {}
    if i.get("kind") == "DATA_ENTITY" or sem.get("state_effects"):
        return "STATEFUL"
    if sem.get("pure") is True and sem.get("state_effects") == []:
        return "PURE"
    if i.get("kind") in NEUTRAL_INTERFACE_KINDS and sem.get("operation") in (None, "", "render", "view") and not sem.get("actions") \
            and sem.get("pure") is True:
        return "NEUTRAL"
    op = str((i.get("signature") or {}).get("operation") or sem.get("operation") or "").split()
    if i.get("kind") == "API_OPERATION" and op and op[0].upper() in READ_VERBS:
        return "READ"
    return "UNDECIDED"


def design_state(interfaces) -> str | None:
    if interfaces is None:
        return None
    return "STATELESS" if all(interface_state(i) in ("READ", "NEUTRAL", "PURE") for i in interfaces) else "STATEFUL"


def has_state_model_restart(manifest) -> bool:
    if "STATE_MODEL" not in (((manifest or {}).get("profile") or {}).get("oracles") or []):
        return False
    act = ("ui", "api", "cli", "device")
    for j in (manifest or {}).get("journeys") or []:
        if not isinstance(j, dict) or not j.get("mandatory", True):
            continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in act for y in k[:i]) and any(y in ("expect_listed", "expect_stored") for y in k[i + 1:]):
                return True
    return False


def needs_restart_check(manifest, sitemap=None, reported_dependencies=None) -> bool:
    itf = (manifest or {}).get("interfaces") or {}
    ops = list(itf.get("api") or []) + list((sitemap or {}).get("api") or [])
    writes = {o.get("name") for o in ops if isinstance(o, dict) and is_write_op(o)}
    if any(not isinstance(o, dict) for o in ops) or writes:
        return True
    roles = {d.get("name"): d.get("role") for d in (manifest or {}).get("dependencies") or [] if isinstance(d, dict)}
    for d in list((manifest or {}).get("dependencies") or []) + list(reported_dependencies or []):
        role = (d.get("role") or roles.get(d.get("name"))) if isinstance(d, dict) else roles.get(d)
        if role not in STATELESS_ROLES:
            return True
    return any(isinstance(c, dict) and c.get("api") in writes for p in (itf.get("pages") or {}).values() for c in (p or []))


def has_restart_check(manifest) -> bool:
    for c in (manifest or {}).get("checks") or []:
        if not isinstance(c, dict) or not c.get("mandatory", True):
            continue
        ops = [a.get("op") for a in c.get("actions") or [] if isinstance(a, dict)]
        if "restart" in ops:
            i = ops.index("restart")
            if any(o in ("api", "click", "call") for o in ops[:i]) and any(o in ("api", "click", "call", "page", "db") for o in ops[i + 1:]):
                return True
    act, chk = ("ui", "api", "cli", "device"), ("expect_listed", "expect_stored", "check")
    for j in (manifest or {}).get("journeys") or []:
        if not j.get("mandatory", True):
            continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in act for y in k[:i]):
                after = k[i + 1:]
                w = next((n for n, y in enumerate(after) if y in act), len(after))
                if any(y in chk for y in after[:w]):
                    return True
    return False


# ------------------------------------------------------------------ requirements view (trusted records from asmh.req)
@dataclass(frozen=True)
class RequirementsView:
    """What the registry needs from the requirement store, read from controller-owned records (C's asmh.req), never from the
    manifest: the requirements digest, the MANDATORY criteria of APPROVED requirements, every known criterion, the prohibitions of
    mandatory requirements and the approved design's interfaces (None before any design)."""
    digest: str
    mandatory_criteria: tuple[str, ...]
    known_criteria: frozenset[str]
    mandatory_prohibitions: tuple[str, ...] = ()
    approved_interfaces: tuple | None = None


@dataclass(frozen=True)
class RegisteredManifest:
    id: str
    record: dict
    digest: str
    status: str                 # ACTIVE | SUPERSEDED

    @property
    def manifest(self) -> dict:
        return self.record["manifest"]

    @property
    def version(self) -> int:
        return self.record["manifest_version"]


def _who(principal: Mapping) -> str:
    return f"{principal.get('kind')}:{principal.get('id')}"


@dataclass
class RuntimeManifestRegistry:
    project_id: str
    clock: Callable[[], str]
    # trusted role records (B's role store); roles claimed in a request never count
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    engine: object | None = None               # TransitionEngine: persists versions as record:runtime_manifest
    _versions: list[RegisteredManifest] = field(default_factory=list)
    _attested: dict[str, dict] = field(default_factory=dict)

    def __post_init__(self):
        if self.engine is not None:
            with self.engine.store.read() as u:
                rows = [thaw(p.data) for p in u.projections.list("record:runtime_manifest")]
                att = [thaw(p.data) for p in u.projections.list("record:obligation_attestation")]
            rows = sorted((r for r in rows if r["record"]["project_id"] == self.project_id),
                          key=lambda r: r["record"]["manifest_version"])
            self._versions = [RegisteredManifest(r["id"], r["record"], r["digest"],
                                                 "ACTIVE" if i == len(rows) - 1 else "SUPERSEDED") for i, r in enumerate(rows)]
            self._attested = {a["digest"]: a for a in att if a.get("project_id") == self.project_id}

    # ------------------------------------------------------------------ authority
    def _roles(self, principal: Mapping | None) -> set[str]:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human":
            return set()
        return set(self.human_roles(str(principal.get("id"))))

    def attest_obligations(self, obligations: Iterable[Mapping], principal: Mapping) -> list[str]:
        """A human with the QA role attests the exact obligations they authored (K07, RV23-K07-a). CANDIDATE_SUITE checks are never
        attested. Returns the attested digests."""
        if not QA_ROLES & self._roles(principal):
            raise PolicyDenied("K07: only a human with the QA role attests verification obligations")
        out = []
        for o in obligations or []:
            if not isinstance(o, Mapping) or o.get("source") == "CANDIDATE_SUITE":
                continue
            d = obligation_digest(dict(o))
            rec = {"project_id": self.project_id, "digest": d, "obligation": o.get("id"), "by": _who(principal), "at": self.clock()}
            if d not in self._attested and self.engine is not None:
                self.engine.put_record("obligation_attestation", new_id("art"), rec, project_id=self.project_id,
                                       actor=dict(principal), idempotency_key=f"attest:{self.project_id}:{d}")
            self._attested.setdefault(d, rec)
            out.append(d)
        return out

    def attested(self, o: Mapping) -> bool:
        return o.get("source", "QA_AUTHORED") == "QA_AUTHORED" and obligation_digest(dict(o)) in self._attested

    # ------------------------------------------------------------------ registration
    def problems(self, manifest, req: RequirementsView, *, decided_by: Mapping | None = None, reason: str = "",
                 open_defect_obligations: Iterable[str] = (),
                 attested: Callable[[Mapping], bool] | None = None) -> tuple[list[str], dict | None]:
        """All rule violations of registering ``manifest`` now (empty list -> registrable) and the normalised manifest.
        ``attested``: which obligations count as QA-attested (default: this project's human attestations)."""
        is_attested = attested or self.attested
        if not isinstance(manifest, Mapping):
            return ["FR-VR-36: the runtime manifest must be an object"], None
        m = copy.deepcopy(dict(manifest))
        E = [f"runtime manifest section {k!r} missing" for k in MANIFEST_KEYS if k not in m]
        if E:
            return E, None
        m.setdefault("checks", [])
        prof = m.get("profile") if isinstance(m.get("profile"), dict) else {}
        if prof.get("category") not in PRODUCT_CATEGORIES:
            E.append(f"FR-VR-36: profile category {prof.get('category')!r} unknown")
        ad, orc = list(prof.get("adapters") or []), list(prof.get("oracles") or [])
        if not ad or any(a not in OR.CHANNELS for a in ad):
            E.append(f"FR-VR-36: profile adapters {ad} must be non-empty and known ({OR.CHANNELS})")
        if any(o not in OR.ORACLE_TYPES for o in orc):
            E.append(f"FR-VR-36: profile oracles {orc} must be known ({OR.ORACLE_TYPES})")
        if not isinstance(m["journeys"], list) or not isinstance(m["checks"], list) or not isinstance(m["dependencies"], list) \
                or not isinstance(m["interfaces"], dict):
            return E + ["FR-VR-36: journeys, checks and dependencies are lists and interfaces an object"], None
        for d in m["dependencies"]:
            if not isinstance(d, dict) or not d.get("name"):
                E.append(f"FR-VR-36: dependency {d!r} needs a name")
            elif d.get("role") is not None and d.get("role") not in DEPENDENCY_ROLES:
                E.append(f"FR-VR-36: dependency {d.get('name')} role {d.get('role')!r} unknown")
        for o in m["interfaces"].get("api") or []:
            for f, ops in ((o or {}).get("transform") or {}).items():
                try:
                    OR.normalise("x", ops)
                except OR.Unverifiable as e:
                    E.append(f"FR-VR-36: operation {o.get('name')} transform of {f}: {e}")
        scr = (m.get("install") or {}).get("script") if isinstance(m.get("install"), dict) else None
        if not isinstance(scr, str) or not scr.strip() or scr.startswith("/") or ".." in scr.split("/"):
            E.append("FR-VR-39 (P09): install.script must name a setup script committed in the repository (relative path)")
        env = m.get("environment") if isinstance(m.get("environment"), dict) else None
        net = env.get("network", "DENY_EXCEPT_DECLARED") if env is not None else None
        if net != "DENY_EXCEPT_DECLARED":
            E.append(f"FR-VR-39 (P09): product sandbox network {net!r}; only DENY_EXCEPT_DECLARED is allowed")
        E += OR.limit_errors(env.get("limits") if env is not None else None, "FR-VR-36 (P10): environment")
        for c in m["checks"]:
            E += OR.check_spec_errors(c, orc)
        obl = [("journey", j) for j in m["journeys"] if isinstance(j, dict)] + [("check", c) for c in m["checks"] if isinstance(c, dict)]
        if len(obl) != len(m["journeys"]) + len(m["checks"]):
            E.append("FR-VR-36: every journey and check must be an object")
        if not obl:
            E.append("FR-VR-36: no verification obligation (journey or check)")
        cov = {c for _, j in obl if j.get("mandatory", True) and is_attested(j) for c in j.get("criteria") or []}
        miss = [c for c in req.mandatory_criteria if c not in cov]
        if miss:
            E.append(f"FR-VR-33/36: mandatory criteria with no mandatory QA-attested verification obligation: {miss}")
        crit = {i.get("prohibition") for _, j in obl if j.get("mandatory", True) and is_attested(j)
                and (j.get("oracle") or {}).get("type") == "JUDGED"
                and any(isinstance(a, dict) and a.get("op") == "source" for a in j.get("corroborate") or [])
                for i in (j.get("oracle") or {}).get("checklist") or [] if isinstance(i, dict) and i.get("critical")}
        pmiss = [p for p in req.mandatory_prohibitions if p not in crit]
        if pmiss:
            E.append(f"FR-VR-17 (P10): specification prohibitions with no critical item in a mandatory code review of the source: {pmiss}")
        ds = design_state(list(req.approved_interfaces) if req.approved_interfaces is not None else None)
        if ds == "STATEFUL" and not has_state_model_restart(m):
            E.append("FR-VR-36 (K07): the approved design keeps durable state, so the profile must use the STATE_MODEL oracle with a "
                     "mandatory journey that writes, restarts and compares the views with the expected state")
        elif needs_restart_check(m) and not has_restart_check(m):
            E.append("FR-VR-36: a product that keeps durable state needs a mandatory obligation that writes, restarts and then observes")
        for j in m["journeys"]:
            if not isinstance(j, dict):
                continue
            kinds = [s.get("do") for s in j.get("steps") or [] if isinstance(s, dict)]
            if j.get("mandatory", True) and not (any(k in ACT_STEPS for k in kinds) and any(k in CHECK_STEPS for k in kinds)):
                E.append(f"FR-VR-36: mandatory journey {j.get('id')} has no action step or no outcome check")
            if any(k in ("expect_listed", "expect_stored") for k in kinds) and "STATE_MODEL" not in orc:
                E.append(f"FR-VR-36: journey {j.get('id')} uses expected-state steps; declare the STATE_MODEL oracle in the profile")
            for s in j.get("steps") or []:
                if isinstance(s, dict) and s.get("do") == "check":
                    t = (s.get("oracle") or {}).get("type")
                    if t not in OR.ORACLE_TYPES or t == "STATE_MODEL" or t not in orc:
                        E.append(f"FR-VR-36: journey {j.get('id')} check oracle {t!r} unknown or not in the profile")
        for _, j in obl:
            bad = [c for c in j.get("criteria") or [] if c not in req.known_criteria]
            if bad:
                E.append(f"FR-VR-36: obligation {j.get('id')} names criteria of no known requirement: {bad}")
        ids = [j.get("id") for _, j in obl]
        if len(ids) != len(set(ids)):
            E.append("FR-VR-36: obligation ids must be unique across journeys and checks")
        E += self._version_problems(m, obl, req, decided_by, reason, set(open_defect_obligations))
        return list(dict.fromkeys(E)), m

    def _version_problems(self, m, obl, req, decided_by, reason, open_o) -> list[str]:
        E: list[str] = []
        mand = set(req.mandatory_criteria)
        newo = {j.get("id"): j for _, j in obl}
        repl = {r.get("obligation"): r for r in m.get("replacements") or [] if isinstance(r, dict)}
        strip = lambda j: digest({k: v for k, v in j.items() if k not in ("criteria", "mandatory")})  # noqa: E731
        used = set()
        for prev in self._versions:
            pm = prev.manifest
            for kind, j in [("journey", x) for x in pm.get("journeys") or []] + [("check", x) for x in pm.get("checks") or []]:
                keep = set(j.get("criteria") or []) & mand
                if j.get("criteria") and not keep and j.get("id") not in open_o:
                    continue
                nj = newo.get(j.get("id"))
                same = nj is not None and strip(j) == strip(nj) and not (j.get("mandatory", True) and not nj.get("mandatory", True)) \
                    and keep <= set(nj.get("criteria") or [])
                if same:
                    continue
                r = repl.get(j.get("id"))
                if r is None:
                    E.append(f"FR-VR-36: the new manifest changes or drops {kind} {j.get('id')} of v{prev.version} without a listed replacement")
                    continue
                by = [newo.get(b) for b in r.get("by") or []]
                if not by or any(b is None or not b.get("mandatory", True) for b in by):
                    E.append(f"FR-VR-36: replacement of {j.get('id')} names missing or optional obligations")
                    continue
                covered = {c for b in by for c in b.get("criteria") or []}
                if not keep <= covered:
                    E.append(f"FR-VR-36: replacement of {j.get('id')} loses coverage of {sorted(keep - covered)}")
                    continue
                used.add(j.get("id"))
            for what, get in (("dependency", lambda x: {d.get("name") for d in x.get("dependencies") or [] if isinstance(d, dict)}),
                              ("page", lambda x: set((x.get("interfaces") or {}).get("pages") or {})),
                              ("operation", lambda x: {o.get("name") for o in (x.get("interfaces") or {}).get("api") or [] if isinstance(o, dict)})):
                if get(pm) - get(m):
                    E.append(f"FR-VR-36: manifest drops declared {what}(s) {sorted(get(pm) - get(m))}")
        if used:
            if not REPLACEMENT_ROLES & self._roles(decided_by) or not str(reason or "").strip():
                E.append(f"FR-VR-36 (K08): replacing obligations {sorted(used)} needs a decision by a human with the QA or owner role, "
                         "with a reason")
            else:
                m["replacement_decision"] = {"by": {"kind": decided_by["kind"], "id": decided_by["id"]}, "reason": str(reason), "replaced": sorted(used)}
        return E

    def register(self, manifest, req: RequirementsView, *, produced_by: Mapping, decided_by: Mapping | None = None,
                 reason: str = "", open_defect_obligations: Iterable[str] = ()) -> RegisteredManifest:
        E, m = self.problems(manifest, req, decided_by=decided_by, reason=reason, open_defect_obligations=open_defect_obligations)
        if E:
            raise ValidationError("runtime manifest refused: " + "; ".join(E), problems=E)
        return self._store(m, req, produced_by=produced_by)

    def _store(self, m: dict, req: RequirementsView, *, produced_by: Mapping, extra: Mapping | None = None
               ) -> RegisteredManifest:
        n = len(self._versions) + 1
        record = {"artifact_type": "ApplicationRuntimeManifest", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                  "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(produced_by)}, "manifest_version": n,
                  "requirements_digest": req.digest, "mandatory_criteria": list(req.mandatory_criteria), "manifest": m}
        k5().validate("artifacts/application-runtime-manifest.schema.json", record)
        d = digest(record)
        aid = new_id("art")
        if self.engine is not None:
            self.engine.put_record("runtime_manifest", aid, {"id": aid, "record": record, "digest": d, **thaw(extra or {})},
                                   project_id=self.project_id,
                                   actor=dict(produced_by), idempotency_key=f"manifest:{self.project_id}:{n}")
        self._versions = [RegisteredManifest(v.id, v.record, v.digest, "SUPERSEDED") for v in self._versions]
        reg = RegisteredManifest(aid, record, d, "ACTIVE")
        self._versions.append(reg)
        return reg

    # ------------------------------------------------------------------ CR-0012 amendment 3: pre-attested per slice
    def register_preattested(self, template: Mapping, preattested: Mapping, req: RequirementsView, *, registrar: Mapping,
                             approved_digests: Iterable[str], protocol_digest: str,
                             operator_allowed: Callable[[str], bool],
                             criteria_texts: Mapping[str, Mapping]) -> RegisteredManifest:
        """The evaluation operator REGISTERS a slice's manifest template that a human QA pre-attested (never attests).

        ``req`` is this project's CURRENT requirements view (the caller reads it from committed state). Refused unless: the
        registrar is the evaluation operator and ``operator_allowed(project)`` is True; the pre-attestation names a human
        with the ``qa`` role (trusted role records) and is intact; the template and every obligation are byte-identical
        to what was attested (digests recomputed) and every digest is in the owner-approved protocol's
        ``approved_digests`` (from the owner-approved protocol ``protocol_digest``); coverage is exact in BOTH directions
        (``criteria_texts``: id -> given/when/then + requirement {id, version} of THIS project's APPROVED requirements,
        read by the caller from committed state): every mandatory trial criterion equals one attested reference criterion
        and every attested reference criterion is matched, and the project has no mandatory prohibition (owner decision
        12:00 UTC: exact match, else human QA); and every registration rule holds. The manifest records each mapping
        (trial requirement id + version, criterion, reference criterion, attested obligation digests, protocol digest)
        and only digests of the protected reference content. The record
        keeps the human QA as attester and the operator as registrar; no attestation is created here."""
        E = preattestation_problems(template, preattested, registrar=registrar, project_id=self.project_id,
                                    operator_allowed=operator_allowed, human_roles=self.human_roles,
                                    approved_digests=approved_digests)
        if E:
            raise PolicyDenied("pre-attested manifest refused: " + "; ".join(E), problems=E)
        cmap, unmatched, missing = criteria_coverage(req.mandatory_criteria, criteria_texts, preattested["criteria"])
        why = []
        if unmatched:
            why.append(f"trial mandatory criteria {unmatched} equal no QA-attested reference criterion exactly")
        if missing:
            why.append(f"attested reference criteria {missing} are matched by no mandatory trial criterion")
        if req.mandatory_prohibitions:
            why.append(f"mandatory prohibitions {list(req.mandatory_prohibitions)} have no attested coverage")
        if why:
            raise PolicyDenied("CR-0012 A3 item 3: no exact authorised mapping (" + "; ".join(why) +
                               "): a human QA registration is needed", problems=why)
        mapped = RequirementsView(digest=req.digest,
                                  mandatory_criteria=tuple(cmap[c] for c in req.mandatory_criteria),
                                  known_criteria=frozenset(req.known_criteria) | set(cmap.values()),
                                  approved_interfaces=req.approved_interfaces)
        names = {o.get("id"): set(o.get("criteria") or []) for o in template_obligations(template)}
        mappings = [{"requirement": dict((criteria_texts[c] or {}).get("requirement") or {}), "criterion": c,
                     "reference_criterion": ref,
                     "obligations": sorted(preattested["obligations"][oid] for oid, cs in names.items() if ref in cs),
                     "protocol_digest": protocol_digest} for c, ref in sorted(cmap.items())]
        if any(not m["requirement"].get("id") or m["requirement"].get("version") is None for m in mappings):
            raise PolicyDenied("CR-0012 A3 item 3: a mapped criterion has no requirement id and version")
        att = set(dict(preattested["obligations"]).values())
        E, m = self.problems(template, mapped, attested=lambda o: o.get("source", "QA_AUTHORED") == "QA_AUTHORED"
                             and obligation_digest(dict(o)) in att)
        if E:
            raise ValidationError("runtime manifest refused: " + "; ".join(E), problems=E)
        attestation = {"qa": {"kind": "human", "id": str(preattested["qa"]["id"])}, "attested_at": preattested["attested_at"],
                       "preattestation": preattested["digest"], "template_digest": preattested["template_digest"]}
        return self._store(m, req, produced_by=registrar,
                           extra={"attestation": attestation, "registrar": dict(registrar), "mappings": mappings})

    # ------------------------------------------------------------------ queries
    def versions(self) -> tuple[RegisteredManifest, ...]:
        return tuple(self._versions)

    def active(self, requirements_digest: str) -> RegisteredManifest | None:
        """The ACTIVE manifest while it is bound to the current requirements; None when missing or STALE (P12)."""
        a = next((v for v in reversed(self._versions) if v.status == "ACTIVE"), None)
        return a if a is not None and a.record["requirements_digest"] == requirements_digest else None

    def latest_active(self) -> RegisteredManifest | None:
        """The latest ACTIVE manifest even when stale: only for PRODUCTION_HEALTH of a release made under it."""
        return next((v for v in reversed(self._versions) if v.status == "ACTIVE"), None)


# ------------------------------------------------------------------ CR-0012 amendment 3: per-slice human QA pre-attestation
def template_obligations(template: Mapping) -> list[Mapping]:
    return [o for o in list(template.get("journeys") or []) + list(template.get("checks") or [])
            if isinstance(o, Mapping) and o.get("source") != "CANDIDATE_SUITE"]


def _preattestation_digest(rec: Mapping) -> str:
    return digest({k: v for k, v in dict(rec).items() if k != "digest"})


def normalised_criterion(c: Mapping) -> tuple[str, str, str]:
    """(given, when, then) under the conservative normalisation of CR-0012 amendment 3 item 3: Unicode NFC, runs of
    whitespace collapsed to one space, leading/trailing space removed. No case folding and no punctuation, number,
    unit or negation change (so "512 MB" and "512 mb", or "is" and "is not", never match)."""
    return tuple(" ".join(unicodedata.normalize("NFC", str((c or {}).get(k) or "")).split())
                 for k in ("given", "when", "then"))


def criteria_coverage(mandatory: Iterable[str], texts: Mapping[str, Mapping], reference: Mapping[str, Mapping]
                      ) -> tuple[dict[str, str], list[str], list[str]]:
    """Bidirectional exact coverage: (trial criterion -> reference criterion, unmatched trial criteria, reference criteria
    no trial criterion matched). A trial criterion whose text is unknown or has an empty part, or whose text equals
    two reference criteria, is unmatched."""
    by_text: dict[tuple, list[str]] = {}
    for rid, c in sorted(dict(reference or {}).items()):
        by_text.setdefault(normalised_criterion(c), []).append(rid)
    mapping, unmatched = {}, []
    for c in sorted(mandatory):
        t = texts.get(c)
        key = normalised_criterion(t) if isinstance(t, Mapping) else None
        refs = by_text.get(key, []) if key and all(key) else []
        if len(refs) == 1:
            mapping[c] = refs[0]
        else:
            unmatched.append(c)
    missing = sorted(set(dict(reference or {})) - set(mapping.values()))
    return mapping, unmatched, missing


def qa_preattestation(template: Mapping, principal: Mapping, *, criteria: Mapping[str, Mapping],
                      human_roles: Callable[[str], Iterable[str]], clock: Callable[[], str]) -> dict:
    """A human with the QA role attests a slice's manifest template and its obligations BEFORE any trial (CR-0012
    amendment 3 item 1): {qa, attested_at, template_digest, obligations {id: digest}, criteria {id: given/when/then},
    digest}; ``criteria`` are the reference criteria the obligations cover (every criterion an obligation names). The protocol lists the
    template and obligation digests; the owner's approval of the protocol authorises them for trials."""
    if not isinstance(principal, Mapping) or principal.get("kind") != "human" \
            or not QA_ROLES & set(human_roles(str(principal.get("id")))):
        raise PolicyDenied("K07: only a human with the QA role attests verification obligations")
    obl = template_obligations(template)
    ids = [o.get("id") for o in obl]
    if not obl or len(ids) != len(set(ids)) or not all(isinstance(i, str) and i for i in ids):
        raise ValidationError("a pre-attested template needs obligations with unique ids")
    named = {c for o in obl for c in o.get("criteria") or []}
    crit = {k: {f: str(v.get(f) or "") for f in ("given", "when", "then")} for k, v in dict(criteria or {}).items()
            if isinstance(v, Mapping)}
    if named - set(crit) or not all(all(normalised_criterion(v)) for v in crit.values()):
        raise ValidationError(f"reference criteria texts missing or empty for {sorted(named - set(crit))}")
    rec = {"artifact": "QaPreattestation", "qa": {"kind": "human", "id": str(principal["id"])}, "attested_at": clock(),
           "template_digest": digest(thaw(dict(template))),
           "obligations": {o["id"]: obligation_digest(dict(o)) for o in obl},
           "criteria": {k: crit[k] for k in sorted(named)}}
    rec["digest"] = _preattestation_digest(rec)
    return rec


def preattestation_problems(template: Mapping, pre: Mapping, *, registrar: Mapping, project_id: str,
                            operator_allowed: Callable[[str], bool], human_roles: Callable[[str], Iterable[str]],
                            approved_digests: Iterable[str]) -> list[str]:
    """Why the operator may not register ``template`` under ``pre`` in ``project_id`` (empty: it may)."""
    from asmh.verify.protected_store import EVAL_OPERATOR
    E = []
    if dict(registrar or {}) != EVAL_OPERATOR or operator_allowed(project_id) is not True:
        E.append("CR-0012 A3 item 2: only the evaluation operator registers pre-attested content, in an evaluation "
                 "project whose rule check passes")
    if not isinstance(pre, Mapping) or not isinstance(pre.get("obligations"), Mapping) \
            or not isinstance(pre.get("criteria"), Mapping):
        return E + ["no pre-attestation record"]
    qa = pre.get("qa") if isinstance(pre.get("qa"), Mapping) else {}
    if qa.get("kind") != "human" or not QA_ROLES & set(human_roles(str(qa.get("id")))):
        E.append("K07: the pre-attestation does not name a human with the QA role (forged attestation)")
    if pre.get("digest") != _preattestation_digest(pre):
        E.append("the pre-attestation record was altered (digest mismatch)")
    approved = set(approved_digests or ())
    td = digest(thaw(dict(template)))
    if td != pre.get("template_digest"):
        E.append("the manifest template differs from the one QA attested (template digest mismatch)")
    if pre.get("template_digest") not in approved:
        E.append("the template digest is not in the owner-approved protocol (qa_preattested)")
    obl = template_obligations(template)
    att = dict(pre.get("obligations") or {})
    if sorted(o.get("id") for o in obl) != sorted(att):
        E.append("the template's obligations are not exactly the attested set")
    for o in obl:
        d = obligation_digest(dict(o))
        if att.get(o.get("id")) != d:
            E.append(f"obligation {o.get('id')} differs from its QA attestation (modified obligation)")
        if d not in approved:
            E.append(f"obligation {o.get('id')} digest is not in the owner-approved protocol (qa_preattested)")
    return E


def runtime_manifest_current(registry: RuntimeManifestRegistry, requirements_digest: str) -> bool:
    """Guard P12: a release candidate needs an ACTIVE manifest bound to the current requirements."""
    return registry.active(requirements_digest) is not None


def require_active(registry: RuntimeManifestRegistry, requirements_digest: str) -> RegisteredManifest:
    """No current manifest, no validation (APV-16): a session without an ACTIVE manifest bound to the current requirements is
    refused, never run with a default."""
    a = registry.active(requirements_digest)
    if a is None:
        raise ValidationError("FR-VR-36: no current application runtime manifest (missing, or stale after a requirement change)")
    return a
