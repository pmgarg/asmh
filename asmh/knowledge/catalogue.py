"""Approved stack, templates, past ADRs and reviewed lessons (S3.2.2; FR-KN-02; LLD C20). PHASE 3 GROUNDWORK,
NOT WIRED.

The organisation's catalogue (where one exists) is a planning input: plans for eval projects cite the applicable
approved-stack entries (AT-FR-KN-02, Inspection), the research depth selector treats a dependency outside the approved
stack as depth 2 (C09.1), and dependency admission (C19.5, phase 1) asks on a typosquat of a popular package outside
it. Validated lessons enter only through reviewed proposals (C20.1, `KnowledgeLifecycle`).

Everything here is deterministic (owner principle 1): a catalogue document is validated and content-addressed into a
`CatalogueSnapshot`; `plan_citations` splits a plan's technology choices into cited approved entries and research
seeds; `citation_problems` is the inspection check that a plan's declared citations are exactly right. The catalogue
document format is an input format of this component (no K5 record), versioned by `CATALOGUE_FORMAT`.

Version ranges use a small comparator grammar on dotted numeric versions (`>=1.2,<2`, `==3.12`, `!=1.4.1`, `*`), so the
component needs no dependency beyond the baseline's.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, record_digest

STORY = "S3.2.2"
CATALOGUE_FORMAT = "asmh-catalogue/1"
CATEGORIES = ("language", "framework", "datastore", "library", "service", "tool")
_VER = re.compile(r"^\d+(\.\d+)*$")
_CLAUSE = re.compile(r"^(==|!=|>=|<=|>|<)\s*(\d+(?:\.\d+)*)$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def _norm(name: str) -> str:
    """PEP 503-style normalisation: case and runs of -_. are not significant."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _vtuple(v: str) -> tuple[int, ...]:
    if not isinstance(v, str) or not _VER.match(v):
        raise ValidationError(f"version {v!r} is not a dotted numeric version")
    t = [int(x) for x in v.split(".")]
    while len(t) > 1 and t[-1] == 0:
        t.pop()
    return tuple(t)


def parse_range(spec: str) -> tuple[tuple[str, tuple[int, ...]], ...]:
    if not isinstance(spec, str) or not spec.strip():
        raise ValidationError("a version range is required ('*' for any)")
    if spec.strip() == "*":
        return ()
    out = []
    for c in spec.split(","):
        m = _CLAUSE.match(c.strip())
        if not m:
            raise ValidationError(f"version clause {c.strip()!r} is not one of ==, !=, >=, <=, >, < and a version")
        out.append((m.group(1), _vtuple(m.group(2))))
    return tuple(out)


def in_range(version: str, spec: str) -> bool:
    v = _vtuple(version)
    ops = {"==": v.__eq__, "!=": v.__ne__, ">=": v.__ge__, "<=": v.__le__, ">": v.__gt__, "<": v.__lt__}
    return all(ops[op](bound) for op, bound in parse_range(spec))


@dataclass(frozen=True)
class ApprovedStackEntry:
    entry_id: str
    category: str                  # one of CATEGORIES
    name: str
    versions: str                  # allowed version range
    profile: str | None            # e.g. web-saas; None = all profiles
    adr_refs: Sequence[str] = ()   # adr_<ULID> that approved it


@dataclass(frozen=True)
class CatalogueSnapshot:
    """A content-addressed read of the catalogue; plans and discovery reports cite its digest."""
    digest: str
    organisation_id: str
    stack: Sequence[ApprovedStackEntry]
    template_refs: Sequence[Mapping[str, Any]]
    adr_refs: Sequence[str]


def snapshot(document: Mapping[str, Any]) -> CatalogueSnapshot:
    """Validate a catalogue document and fix its digest (RFC 8785 record digest of the whole document)."""
    if not isinstance(document, Mapping) or document.get("format") != CATALOGUE_FORMAT:
        raise ValidationError(f"catalogue document must declare format {CATALOGUE_FORMAT!r}")
    unknown = set(document) - {"format", "organisation_id", "approved_stack", "templates", "adrs"}
    if unknown:
        raise ValidationError(f"catalogue document has undeclared members {sorted(unknown)}")
    org = document.get("organisation_id")
    if not isinstance(org, str) or not org:
        raise ValidationError("catalogue document needs organisation_id")
    entries, seen = [], set()
    for i, raw in enumerate(document.get("approved_stack") or []):
        if not isinstance(raw, Mapping):
            raise ValidationError(f"approved_stack[{i}] is not an object")
        extra = set(raw) - {"id", "category", "name", "versions", "profile", "adrs"}
        if extra:
            raise ValidationError(f"approved_stack[{i}] has undeclared members {sorted(extra)}")
        eid, cat, name = raw.get("id"), raw.get("category"), raw.get("name")
        if not isinstance(eid, str) or not eid or eid in seen:
            raise ValidationError(f"approved_stack[{i}] needs a unique id")
        if cat not in CATEGORIES:
            raise ValidationError(f"approved_stack[{i}] category {cat!r} is not one of {CATEGORIES}")
        if not isinstance(name, str) or not _NAME.match(name):
            raise ValidationError(f"approved_stack[{i}] name {name!r} is not a package or product name")
        parse_range(raw.get("versions", ""))
        profile = raw.get("profile")
        if profile is not None and (not isinstance(profile, str) or not profile):
            raise ValidationError(f"approved_stack[{i}] profile must be a profile id or absent")
        adrs = raw.get("adrs") or []
        if not isinstance(adrs, list) or not all(isinstance(a, str) and a.startswith("adr_") for a in adrs):
            raise ValidationError(f"approved_stack[{i}] adrs must be adr_<ULID> ids")
        seen.add(eid)
        entries.append(ApprovedStackEntry(eid, cat, name, raw["versions"], profile, tuple(adrs)))
    templates = list(document.get("templates") or [])
    if not all(isinstance(t, Mapping) and set(t) == {"name", "artifact_id", "digest"} for t in templates):
        raise ValidationError("templates are {name, artifact_id, digest} references")
    adrs = list(document.get("adrs") or [])
    if not all(isinstance(a, str) and a.startswith("adr_") for a in adrs):
        raise ValidationError("adrs are adr_<ULID> ids")
    return CatalogueSnapshot(record_digest(dict(document)), org, tuple(entries),
                             tuple(dict(t) for t in templates), tuple(adrs))


def matching_entries(snap: CatalogueSnapshot, name: str, version: str, *, category: str | None = None,
                     profile: str | None = None) -> list[ApprovedStackEntry]:
    return [e for e in snap.stack
            if _norm(e.name) == _norm(name) and (category is None or e.category == category)
            and (e.profile is None or e.profile == profile) and in_range(version, e.versions)]


def is_approved(snap: CatalogueSnapshot, name: str, version: str, *, profile: str | None = None) -> bool:
    return bool(matching_entries(snap, name, version, profile=profile))


@dataclass(frozen=True)
class Citations:
    cited: Mapping[str, str]                  # choice key name@version -> approved entry id
    research_seeds: Sequence[str]             # choices outside the approved stack (C09.1: research depth 2)


def _choice_key(c: Mapping[str, Any]) -> str:
    if not isinstance(c, Mapping) or not isinstance(c.get("name"), str) or not isinstance(c.get("version"), str):
        raise ValidationError("a plan choice is {name, version[, category]}")
    return f"{c['name']}@{c['version']}"


def plan_citations(snap: CatalogueSnapshot, choices: Iterable[Mapping[str, Any]], *,
                   profile: str | None = None) -> Citations:
    """Each technology choice cites the first matching approved entry (catalogue order) or becomes a research seed."""
    cited, seeds = {}, []
    for c in choices:
        key = _choice_key(c)
        hits = matching_entries(snap, c["name"], c["version"], category=c.get("category"), profile=profile)
        if hits:
            cited[key] = hits[0].entry_id
        else:
            seeds.append(key)
    return Citations(cited, tuple(seeds))


def citation_problems(snap: CatalogueSnapshot, plan: Mapping[str, Any], *, profile: str | None = None) -> list[str]:
    """AT-FR-KN-02 inspection check. `plan` = {catalogue_digest, choices[], citations{key: entry_id},
    research_seeds[]}. Every choice must cite a matching approved entry or be declared a research seed; a citation
    of a non-matching entry, a seed that is in fact approved, or a plan against another catalogue version is a
    problem."""
    probs = []
    if plan.get("catalogue_digest") != snap.digest:
        probs.append(f"plan cites catalogue {plan.get('catalogue_digest')!r}, not the current {snap.digest}")
    by_id = {e.entry_id: e for e in snap.stack}
    declared = dict(plan.get("citations") or {})
    seeds = set(plan.get("research_seeds") or [])
    choices = list(plan.get("choices") or [])
    keys = {_choice_key(c) for c in choices}
    for c in choices:
        key = _choice_key(c)
        ok = {e.entry_id for e in matching_entries(snap, c["name"], c["version"], category=c.get("category"),
                                                    profile=profile)}
        if key in declared:
            if declared[key] not in by_id:
                probs.append(f"{key} cites unknown catalogue entry {declared[key]!r}")
            elif declared[key] not in ok:
                probs.append(f"{key} cites {declared[key]}, which does not approve it")
        elif key in seeds:
            if ok:
                probs.append(f"{key} is declared a research seed but is approved by {sorted(ok)}: cite it")
        else:
            probs.append(f"{key} neither cites an approved-stack entry nor is declared a research seed")
    probs += [f"citation for {k} names no plan choice" for k in sorted(set(declared) - keys)]
    probs += [f"research seed {k} names no plan choice" for k in sorted(seeds - keys)]
    return probs
