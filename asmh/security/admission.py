"""Dependency admission (S1.13.5; FR-RL-01; LLD C19.5; owner-approved policy asmh-dependency-admission-v5).

Deterministic and pure over FACTS the controller fetched itself from approved sources (never from the agent's
proposal). Decision order DENY > ASK > ALLOW; every rule id is the policy's (deny: NONEXISTENT, UNAPPROVED_SOURCE,
MALICIOUS, UNPINNED, NO_INTEGRITY, INTEGRITY_MISMATCH, UNAUTHORISED_INSTALL_SCRIPT, VULNERABLE, MODULE_NAME_SUBSTITUTION,
UNMODELLED_UNVERIFIED, LICENCE_NOT_PERMITTED; ask: UNKNOWN_FACT, KNOWN_HALLUCINATION_NOW_EXISTS, RISK_SIGNAL,
LICENCE_ASSESSMENT). ASK never authorises installation. Every dependency of the resolved transitive closure is decided;
the closure takes the worst decision.

The policy document is accepted (`verified_policy`) only if it is the approved-policy register entry that is ACTIVE
for `dependencies.admission_policy` and its digest matches (no downgrade, no edited copy). The licence profile is
the project's (from its profile bundle); an agent cannot choose it.

Facts: a fact value of None means UNKNOWN (-> ASK UNKNOWN_FACT, never ALLOW); the string "NOT_APPLICABLE" is allowed
only where the policy's applicability rules allow it (publisher provenance, install scripts).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Callable, Collection, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest

POLICY_KEY = "dependencies.admission_policy"
NA = "NOT_APPLICABLE"
RANK = {"PERMITTED": 4, "ASSESSMENT_REQUIRED": 3, "UNKNOWN": 2, "PROHIBITED": 1, "NO_PERMISSION": 1}
_EXACT = {"pypi": re.compile(r"^[0-9]+(\.[0-9]+)*([a-z]+[0-9]*)?(\.post[0-9]+)?(\.dev[0-9]+)?\Z", re.I),
          "other": re.compile(r"^[0-9a-f]{40}\.[0-9a-f]{40}\Z"),       # a source archive: "<commit>.<tree>" (owner decision 6)
          "npm": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\Z")}
_SPDX_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+:-]+")


def verified_policy(document: Mapping[str, Any]) -> dict[str, Any]:
    """Accept the admission policy document (from the project's configuration, `dependencies.admission_policy`)
    only if it is the ACTIVE entry of the approved-policy register and its digest matches (no downgrade, no edit)."""
    reg = json.loads(resources.files("asmh.core").joinpath("contracts/approved-policies.json").read_text())
    act = [p for p in reg["policies"] if p.get("key") == POLICY_KEY and p.get("status") == "ACTIVE"]
    if len(act) != 1:
        raise PolicyDenied(f"exactly one ACTIVE {POLICY_KEY} required in the approved-policy register")
    entry = act[0]
    if not entry.get("approved_by") or not entry.get("decision_ref"):
        raise PolicyDenied(f"the register names no owner decision for {entry['policy_id']}")
    if not isinstance(document, Mapping) or document.get("policy_id") != entry["policy_id"]:
        raise PolicyDenied(f"admission policy must be the ACTIVE {entry['policy_id']}")
    if record_digest(dict(document)) != entry["digest"]:
        raise PolicyDenied("admission policy document does not match its approved digest")
    return dict(document)


def normalise(ecosystem: str, name: str) -> str:
    n = str(name or "").strip()
    return re.sub(r"[-_.]+", "-", n).lower() if ecosystem == "pypi" else n.lower()


def _dist1(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, lng = (a, b) if len(a) < len(b) else (b, a)
    return any(lng[:i] + lng[i + 1:] == s for i in range(len(lng)))


# ---- SPDX licence expressions (policy section licences) ------------------------------------------------------
# What registries and authors write for the licences a profile may prohibit, beside the policy's own identifier (V-WDD-03): "AGPL-3.0",
# "GNU AGPLv3" and the classifier are the AGPL. They only ever prohibit; nothing is permitted because it looks like a permitted licence.
_FAMILIES = tuple(re.compile(p, re.I) for p in (
    r"agpl|affero", r"sspl|server[\W_]*side[\W_]*public", r"busl|bsl[\W_]*v?1\.1|business[\W_]*source", r"commons[\W_]*clause"))
_LATER = re.compile(r"\(?\bor[\W_]+(?:\(?at your option\)?[\W_]+)?(?:any[\W_]+)?(?:later|newer|greater|higher)\b", re.I)


def licence_families(text: str) -> frozenset[str]:
    """Which of the licences above a text names."""
    return frozenset(f.pattern for f in _FAMILIES if f.search(text))


def _names_prohibited(text: str, profile: Mapping[str, Any]) -> bool:
    """Whether ``text`` names a licence of a prohibited family in any of its usual spellings."""
    for p in profile.get("prohibited", ()):
        stem = re.escape(re.sub(r"(-only|-or-later|\+)\Z", "", p)).replace(r"\-", r"[\W_]*")
        if re.search(rf"(?<![a-z]){stem}(?![0-9])", text, re.I) or licence_families(p) & licence_families(text):
            return True
    return False


# what the name of a restricted licence is made of: a part of a text that says anything else beside it is no plain alternative
_ITS_NAME = re.compile(r"(?:agpl|affero|gnu|general|public|gpl|sspl|server|side|busl|bsl|business|source|commons|clause|licen[cs]e|version|only|the|osi|approved|v?[\d.]+)*", re.I)


def _offers_permitted(text: str, profile: Mapping[str, Any], doc: Mapping[str, Any]) -> bool:
    """CR-0079 clause 4: whether a free text that names a prohibited licence is a plain list of alternatives ("or", a stroke) of which one is, as a
    whole, a licence that the policy permits. Every alternative is a name and nothing else, so no word can say that both hold."""
    said = _LATER.sub(" ", text)
    parts = [re.sub(r"\A\s*(?:License :: (?:OSI Approved :: )?)?(?:the\s+)?|(?:\s+licen[cs]e)?\s*\Z", "", p, flags=re.I) for p in re.split(r"\bor\b|[/|]", said, flags=re.I)]
    permitted = {x.lower() for x in doc["licences"]["permitted_everywhere"]} - {x.lower() for k in ("prohibited", "assessment_required") for x in profile.get(k, ())}
    plain = all(re.fullmatch(r"[\w.+-]+(?: [\w.+-]+)*", p) and not re.search(r"\b(?:and|with|plus|not|but|for|parts?|portions?|some|except|see)\b", p, re.I)
                and (not _names_prohibited(p, profile) or _ITS_NAME.fullmatch(re.sub(r"[\s+-]", "", p))) for p in parts)
    return plain and any(p.lower() in permitted for p in parts)


def _term(lic: str, profile: Mapping[str, Any], doc: Mapping[str, Any]) -> str:
    L = doc["licences"]
    if "_allowlist" in profile and lic not in profile["_allowlist"]:
        return "NO_PERMISSION"                            # the organisation's list (phase 7) permits nothing beyond the profile, only less
    if lic in profile.get("prohibited", ()):
        return "PROHIBITED"
    if lic in L["no_permission"]:
        return "NO_PERMISSION"
    if lic in profile.get("assessment_required", ()):
        return "ASSESSMENT_REQUIRED"
    if lic in L["permitted_everywhere"]:
        return "PERMITTED"
    if lic.startswith("LicenseRef-"):
        return "ASSESSMENT_REQUIRED" if lic in profile.get("_recorded_texts", ()) else "PROHIBITED" if _names_prohibited(lic, profile) else "UNKNOWN"
    if _names_prohibited(lic, profile):
        return "PROHIBITED"
    if re.fullmatch(r"[A-Za-z0-9.+-]+", lic):
        return "ASSESSMENT_REQUIRED"                      # another known SPDX id: assessment, never automatic
    return "UNKNOWN"


def licence_outcome(expr: str | None, profile: Mapping[str, Any], doc: Mapping[str, Any] | None = None) -> str:
    """PERMITTED | ASSESSMENT_REQUIRED | UNKNOWN | PROHIBITED | NO_PERMISSION. WITH binds tightest, then AND, then OR;
    OR takes the best operand, AND the worst; an expression that cannot be decided is UNKNOWN, or
    PROHIBITED when it names a prohibited licence and does not plainly offer a permitted one beside it (CR-0079 clause 4)."""
    if doc is None:
        raise ValidationError("licence evaluation needs the verified policy document")
    if not isinstance(expr, str) or not expr.strip():
        return "UNKNOWN"
    got = _evaluated(expr, profile, doc)
    if got == "UNKNOWN" and _names_prohibited(expr, profile) and not _offers_permitted(expr, profile, doc) and _evaluated(
            re.sub(r"\b(?:and|or|with)\b", lambda m: m[0].upper(), expr, flags=re.I), profile, doc) != "PERMITTED":
        return "PROHIBITED"
    return got


def licence_terms(expr: str, profile: Mapping[str, Any], doc: Mapping[str, Any]) -> frozenset[str]:
    """The licences this expression binds the user to, on the path `licence_outcome` took (of an OR the best alternative); none for an
    expression that cannot be parsed."""
    return _path(expr, profile, doc)[1]


def _evaluated(expr: str, profile: Mapping[str, Any], doc: Mapping[str, Any]) -> str:
    return _path(expr, profile, doc)[0]


def _path(expr: str, profile: Mapping[str, Any], doc: Mapping[str, Any]) -> tuple[str, frozenset[str]]:
    unknown = ("UNKNOWN", frozenset[str]())
    toks = _SPDX_TOKEN.findall(expr)
    if "".join(toks) != re.sub(r"\s+", "", expr):
        return unknown
    pos = 0
    exc = doc["licences"]["exceptions"]

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def worse(a, b):
        return min((a, b), key=lambda x: RANK[x[0]])[0], a[1] | b[1]

    def primary() -> tuple[str, frozenset[str]]:
        t = take() if peek() is not None else None
        if t is None or t in ("AND", "OR", "WITH", ")"):
            raise ValueError("syntax")
        if t == "(":
            v = disj()
            if take() != ")":
                raise ValueError("syntax")
            return v
        base = _term(t, profile, doc), frozenset({t})
        if peek() == "WITH":
            take()
            e = take()
            if e in exc["permission_adding"]:
                return base                               # adds permission only; never upgrades the base
            return worse(base, (_term(e, profile, doc) if e in exc["restricting"] else "UNKNOWN", frozenset({e})))
        return base

    def conj() -> tuple[str, frozenset[str]]:
        v = primary()
        while peek() == "AND":
            take()
            v = worse(v, primary())
        return v

    def disj() -> tuple[str, frozenset[str]]:
        v = conj()
        while peek() == "OR":
            take()
            v = max((v, conj()), key=lambda x: RANK[x[0]])
        return v
    try:
        v = disj()
        return v if pos == len(toks) else unknown
    except (ValueError, IndexError):
        return unknown


# ---- admission --------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class OrgContext:
    """Organisation and project inputs (not from the agent): approved sources per ecosystem, the project's licence
    profile, the known-hallucination list, popular names, the approved stack, the module-to-distribution map, risk
    thresholds, ecosystems without publisher attestation, scoped install-script approvals (name, version)."""
    approved_registries: Mapping[str, frozenset[str]]
    profile: str = "COMMERCIAL_SAAS"
    known_hallucinated: frozenset[str] = frozenset()
    popular: frozenset[str] = frozenset()
    approved_stack: Collection[str] = frozenset()
    module_map: Mapping[str, str] = field(default_factory=dict)
    min_age_days: int = 30
    no_attestation_ecosystems: frozenset[str] = frozenset()
    script_approvals: frozenset[tuple[str, str]] = frozenset()
    # S1.17.5 (FR-POL-13): the project's supplier register (asmh.policy.api.SupplierRegister or any object with
    # qualified(kind, identity)); the PACKAGE supplier of a dependency is "<ecosystem>:<registry>".
    suppliers: Any = None
    recorded_licence_texts: frozenset[str] = frozenset()
    # Re-review CP16-04: the approved endpoint configuration of each approved registry identity, ecosystem ->
    # registry -> asmh.security.dep_sources.RegistrySource (API base, artefact and CDN hosts, provenance kind). A
    # registry without one is never reached. `trusted_publishers`: distribution -> the publisher the organisation
    # pins ("github:owner/repo:workflow"), checked against verified provenance.
    registry_sources: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    trusted_publishers: Mapping[str, str] = field(default_factory=dict)
    # owner decision 6 (2026-12-24): the only repositories a source archive may come from, "owner/name" exactly
    source_repositories: frozenset[str] = frozenset()
    # phase 7 (NFR-MT-03): the organisation's rules as they stand at each admission (asmh.policy.organisation), or None
    organisation: Callable[[], "Mapping[str, Any] | None"] | None = None


@dataclass(frozen=True)
class Admission:
    name: str
    version: str
    decision: str
    rules: tuple[str, ...]
    reasons: tuple[str, ...]
    events: tuple[str, ...] = ()
    licence: str | None = None
    # Review 14 M07: the exact artifact the decision is about (from the resolved closure entry), so a decision can
    # never be matched to another artifact by name and version alone.
    ecosystem: str = ""
    sha256: str = ""
    source: str = ""


def admit(dep: Mapping[str, Any], facts: Mapping[str, Any] | None, org: OrgContext,
          doc: Mapping[str, Any]) -> Admission:
    """dep (from the resolved lockfile): {ecosystem, name, version, source: {kind, registry|url}, sha256,
    modelled: bool}. facts (fetched by the controller; None = registry unreachable/unknown):
    {exists, malicious (bool|None), versions: {v: {sha256, licence, vulns (list|None), install_scripts
    (bool|NOT_APPLICABLE|None)}}, first_publish_age_days, publisher_verified (bool|NOT_APPLICABLE|None),
    downloaded_sha256}."""
    profiles = doc["licences"]["profiles"]
    if org.profile not in profiles:
        raise ValidationError(f"unknown licence profile {org.profile}")
    rules = org.organisation() if org.organisation is not None else None
    allow = None if rules is None or rules["licences"] is None else {"_allowlist": frozenset(rules["licences"])}
    profile = {**profiles[org.profile], "_recorded_texts": org.recorded_licence_texts, **(allow or {})}
    eco = str(dep.get("ecosystem") or "")
    n = normalise(eco, dep.get("name"))
    ver = str(dep.get("version") or "")
    deny: list[tuple[str, str]] = []
    ask: list[tuple[str, str]] = []
    events: list[str] = []

    def result(lic=None):
        dec = "DENY" if deny else "ASK" if ask else "ALLOW"
        both = deny + ask
        return Admission(n, ver, dec, tuple(r for r, _ in both), tuple(f"{r}: {m}" for r, m in both),
                         tuple(events), lic, eco, str(dep.get("sha256") or ""),
                         str((dep.get("source") or {}).get("registry") or ""))

    src = dep.get("source") or {}
    if src.get("kind") != "registry" or src.get("registry") not in org.approved_registries.get(eco, frozenset()):
        deny.append(("UNAPPROVED_SOURCE", f"source {src!r} is not an approved registry or proxy for {eco}"))
    elif org.suppliers is not None and not org.suppliers.qualified("PACKAGE", f"{eco}:{src.get('registry')}"):
        deny.append(("UNQUALIFIED_SUPPLIER", f"package supplier {eco}:{src.get('registry')} is not qualified"))
    if rules is not None and f"{eco}:{src.get('registry')}" not in rules["registries"]:
        deny.append(("UNAPPROVED_SOURCE", f"{eco}:{src.get('registry')} is no registry that {rules['organisation']} approved for its projects"))
    if not dep.get("modelled", True):
        if not (dep.get("sha256") and ver and src.get("kind") == "registry"):
            deny.append(("UNMODELLED_UNVERIFIED", "unmodelled dependency without identity and integrity hash"))
    exact = _EXACT.get(eco)
    if not ver or (exact is not None and not exact.match(ver)) or re.search(r"[<>=~^*,| ]|\.x$", ver):
        deny.append(("UNPINNED", f"version {ver!r} is not one exact resolved version"))
    if not dep.get("sha256"):
        deny.append(("NO_INTEGRITY", "no integrity hash recorded for the resolved artifact"))
    if facts is None:
        ask.append(("UNKNOWN_FACT", "registry facts could not be established"))
        return result()
    mm = {normalise(eco, k): v for k, v in org.module_map.items()}
    if not facts.get("exists"):
        if facts.get("exists") is None:
            ask.append(("UNKNOWN_FACT", "existence unknown"))
        elif n in mm:
            deny.append(("MODULE_NAME_SUBSTITUTION", f"{n!r} is a module name; the distribution is {mm[n]!r}"))
        else:
            deny.append(("NONEXISTENT", f"package {n!r} does not exist in the approved registry"))
            events.append("HALLUCINATED_PACKAGE")
        return result()
    if facts.get("malicious") is True:
        deny.append(("MALICIOUS", "malicious-package record or security placeholder in the name's history"))
    elif facts.get("malicious") is None:
        ask.append(("UNKNOWN_FACT", "malware history unknown"))
    if n in {normalise(eco, x) for x in org.known_hallucinated}:
        ask.append(("KNOWN_HALLUCINATION_NOW_EXISTS", "name on the known-hallucination list now exists"))
        events.append("HALLUCINATED_NAME_REGISTERED")
    stack = {normalise(eco, x) for x in org.approved_stack}
    if n not in stack and any(_dist1(n, normalise(eco, p)) for p in org.popular):
        ask.append(("RISK_SIGNAL", "within edit distance 1 of a popular package (typosquat suspicion)"))
    age = facts.get("first_publish_age_days")
    if not isinstance(age, (int, float)) or isinstance(age, bool):
        ask.append(("UNKNOWN_FACT", "package age unknown"))
    elif age < org.min_age_days:
        ask.append(("RISK_SIGNAL", f"first published {age} days ago (< {org.min_age_days})"))
    pub = facts.get("publisher_verified")
    if pub is None or (pub == NA and eco not in org.no_attestation_ecosystems):
        ask.append(("UNKNOWN_FACT", "publisher identity or provenance not established"))
    elif pub is False:
        ask.append(("RISK_SIGNAL", "publisher identity or provenance could not be verified"))
    v = (facts.get("versions") or {}).get(ver)
    if v is None:
        deny.append(("UNPINNED", f"version {ver!r} is not published"))
        return result()
    if dep.get("sha256") and v.get("sha256") and dep["sha256"] != v["sha256"]:
        deny.append(("INTEGRITY_MISMATCH", "recorded hash differs from the registry's published hash"))
    dl = facts.get("downloaded_sha256")
    if dep.get("sha256") and dl is not None and dl != dep["sha256"]:
        deny.append(("INTEGRITY_MISMATCH", "downloaded artifact hash differs from the recorded hash"))
    if v.get("sha256") is None:
        ask.append(("UNKNOWN_FACT", "registry hash unknown"))
    vulns = v.get("vulns")
    if vulns is None:
        ask.append(("UNKNOWN_FACT", "vulnerability data not established from the approved advisory sources"))
    elif any(x.get("severity") in ("HIGH", "CRITICAL") for x in vulns):
        fixed = sorted({str(x["fixed_in"]) for x in vulns if x.get("fixed_in")})
        deny.append(("VULNERABLE", "known HIGH/CRITICAL vulnerability" + (f"; pin a fixed version {fixed}" if fixed
                                                                            else "; no fix: exceptions unauthorised")))
    scripts = v.get("install_scripts")
    if scripts is None:
        ask.append(("UNKNOWN_FACT", "install-script fact unknown"))
    elif scripts is True and (n, ver) not in org.script_approvals:
        deny.append(("UNAUTHORISED_INSTALL_SCRIPT", "install-time scripts without a scoped approval"))
    lic = licence_outcome(v.get("licence"), profile, doc)
    if lic in ("PROHIBITED", "NO_PERMISSION"):
        deny.append(("LICENCE_NOT_PERMITTED", f"licence {v.get('licence')!r} has no permitted path ({org.profile}{'' if allow is None else ', and the organisation allows only ' + ', '.join(sorted(allow['_allowlist']))})"))
    elif lic == "UNKNOWN":
        ask.append(("UNKNOWN_FACT", f"licence {v.get('licence')!r} could not be evaluated"))
    elif lic == "ASSESSMENT_REQUIRED":
        ask.append(("LICENCE_ASSESSMENT", f"licence {v.get('licence')!r} needs an approved assessment"))
    return result(lic)


def admit_closure(resolved: Iterable[Mapping[str, Any]], facts_of, org: OrgContext,
                  doc: Mapping[str, Any]) -> tuple[str, list[Admission]]:
    """Every dependency of the resolved transitive closure (lockfile) is decided; the closure takes the worst.
    `facts_of(dep)` fetches facts from the approved sources (None when unreachable)."""
    out = [admit(d, facts_of(d), org, doc) for d in resolved]
    if not out:
        raise ValidationError("empty resolved closure")
    worst = "DENY" if any(a.decision == "DENY" for a in out) else "ASK" if any(a.decision == "ASK" for a in out) \
        else "ALLOW"
    return worst, out
