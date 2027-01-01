"""Generated product repository package (S2.7.7; FR-DT-08; LLD C18.7; final audit J10).

Every product repository carries a reviewable package generated from the authoritative digital-thread entities:

    AGENTS.md, README.md                       how agents and people work here, build/test commands, what is protected
    specs/<requirement>.md                     approved requirements and acceptance criteria
    architecture/decisions/<adr>.md            accepted ADRs
    architecture/contracts/<interface>.md      interface and event contracts
    architecture/boundaries/dependency-rules.md module boundaries and dependency rules
    engineering/build-and-test.md, operating-procedures.md, domain-knowledge.md, known-limitations.md

Each file starts with one header line naming its source entities (id, version, digest) and the digest of the body,
so the package is never a competing source of truth:

* `check` finds STALE files (a source digest changed: regenerate), HAND_EDITED files (the body digest no longer
  matches the header: the edit becomes a change proposal, never silently overwritten or accepted), MISSING and
  EXTRA files.
* README.md is also the name of a product's own file (a brownfield repository, or one a builder wrote): one that is not ours, which the
  missing header says, is no edit of the package. `own_files` names it, and the package leaves it as it is (P2C-07). (AGENTS.md is
  not one of them: it speaks to agents, so the owner sees one that is not generated.)
* Protected tests, held-out tasks, secrets, evaluator configuration and restricted records never enter the package:
  sources with a restricted data class or marked protected / held-out / evaluator-only are dropped before
  rendering, and the rendered package is scanned for every protected id, digest and marker before it is returned
  (defence in depth: a protected id quoted inside an allowed entity still refuses the package).

Generation is deterministic (sorted inputs, no timestamps in bodies), so regenerating unchanged sources yields
byte-identical files.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, record_digest, thaw

RESTRICTED_CLASSES = frozenset({"SECRET", "CUSTOMER_DATA", "EVIDENCE_AUDIT", "PROMPT_TRACE", "TEST_DATA"})
PROTECTED_FLAGS = ("protected", "held_out", "evaluator_only", "sealed")
HEADER_RE = re.compile(r"^<!-- asmh-generated (\{[^\n]*?\}) -->\n")              # one line; the text after it may hold anything


@dataclass(frozen=True)
class ProtectedSet:
    """What must never appear in a builder-visible export (from the protected-test manifest, the evaluation
    registry and the secret registry)."""
    ids: frozenset[str] = frozenset()
    digests: frozenset[str] = frozenset()
    markers: frozenset[str] = frozenset()                # e.g. sealed task names, secret canaries, evaluator paths


@dataclass(frozen=True)
class Sources:
    project: Mapping[str, Any]                                         # {id, name, purpose}
    requirements: Sequence[Mapping[str, Any]] = ()                     # approved
    decisions: Sequence[Mapping[str, Any]] = ()                        # accepted ADRs
    contracts: Sequence[Mapping[str, Any]] = ()                        # interface / event contracts
    boundaries: Sequence[Mapping[str, Any]] = ()                       # {module, may_import: [...]}
    constraints: Sequence[Mapping[str, Any]] = ()                      # accepted constraints
    build_and_test: Mapping[str, Any] = field(default_factory=dict)    # {id, version, commands: {name: cmd}}
    procedures: Sequence[Mapping[str, Any]] = ()                       # {id, version, title, text}
    knowledge: Sequence[Mapping[str, Any]] = ()                        # {id, version, title, text}
    limitations: Sequence[Mapping[str, Any]] = ()                      # {id, version, title, text}
    protected_paths: Sequence[str] = ()


def _digest(e: Mapping[str, Any]) -> str:
    return e.get("digest") or record_digest({k: v for k, v in thaw(e).items() if k != "digest"})


def _src(e: Mapping[str, Any]) -> dict[str, Any]:
    return {"id": str(e["id"]), "version": str(e.get("version", "1")), "digest": _digest(e)}


def _allowed(e: Mapping[str, Any], prot: ProtectedSet) -> bool:
    if e.get("data_class") in RESTRICTED_CLASSES or any(e.get(f) for f in PROTECTED_FLAGS):
        return False
    return str(e.get("id")) not in prot.ids and _digest(e) not in prot.digests


def _slug(s: str) -> str:
    """The file name of an id. One that could not be kept as it is gets a mark of its own: two ids never share a file."""
    plain = re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-")
    return plain if plain == s and s.strip(".") else f"{plain.strip('.') or 'item'}-{bytes_digest(s.encode()).split(':')[-1][:8]}"


def _file(body: str, sources: Iterable[Mapping[str, Any]]) -> str:
    src = sorted((_src(e) for e in sources), key=lambda x: (x["id"], x["version"]))
    head = {"sources": src, "body_digest": bytes_digest(body.encode())}
    return f"<!-- asmh-generated {json.dumps(head, sort_keys=True, separators=(',', ':'))} -->\n{body}"


def _parse(text: str) -> tuple[dict[str, Any] | None, str]:
    m = HEADER_RE.match(text)
    if not m:
        return None, text
    try:
        return json.loads(m.group(1)), text[m.end():]
    except json.JSONDecodeError:
        return None, text


def generate(s: Sources, protected: ProtectedSet) -> dict[str, str]:
    """{path: text} of the package. Raises PolicyDenied if any protected id, digest or marker would be exported."""
    if not s.project.get("name"):
        raise ValidationError("the package needs the project name")
    ok = lambda xs: sorted((thaw(x) for x in xs if _allowed(x, protected)), key=lambda x: str(x["id"]))  # noqa: E731
    reqs, adrs, cons = ok(s.requirements), ok(s.decisions), ok(s.constraints)
    contracts, bounds = ok(s.contracts), ok(s.boundaries)
    procs, know, lims = ok(s.procedures), ok(s.knowledge), ok(s.limitations)
    bt = thaw(s.build_and_test) if s.build_and_test and _allowed(s.build_and_test, protected) else {}
    files: dict[str, str] = {}

    for r in reqs:
        crit = "\n".join(f"- **{c['id']}**: {c.get('text', '')}" for c in r.get("criteria") or [])
        files[f"specs/{_slug(r['id'])}.md"] = _file(
            f"# {r['id']} v{r.get('version', 1)}: {r.get('title', '')}\n\nPriority: {r.get('priority', 'MANDATORY')}\n\n"
            f"{r.get('statement', '')}\n\n## Acceptance criteria\n\n{crit or '(none)'}\n", [r])
    for a in adrs:
        files[f"architecture/decisions/{_slug(a['id'])}.md"] = _file(
            f"# {a['id']}: {a.get('title', '')}\n\nStatus: {a.get('status', 'ACCEPTED')}\n\n## Context\n\n{a.get('context', '')}\n\n"
            f"## Decision\n\n{a.get('decision', '')}\n\n## Consequences\n\n{a.get('consequences', '')}\n", [a])
    for c in contracts:
        sig = json.dumps(c.get("signature") or {}, indent=2, sort_keys=True)
        files[f"architecture/contracts/{_slug(c['id'])}.md"] = _file(
            f"# {c['id']} ({c.get('kind', '')}): {c.get('name', '')}\n\nLocation: {c.get('location', '')}\n\n"
            f"```json\n{sig}\n```\n", [c])
    rules = "\n".join(f"- `{b['module']}` may import: {', '.join(sorted(b.get('may_import') or [])) or '(nothing)'}"
                      for b in sorted(bounds, key=lambda b: b["module"]))
    files["architecture/boundaries/dependency-rules.md"] = _file(f"# Module boundaries and dependency rules\n\n{rules or '(none)'}\n", bounds)
    cmds = "\n".join(f"- {k}: `{v}`" for k, v in sorted((bt.get("commands") or {}).items()))
    files["engineering/build-and-test.md"] = _file(f"# Build and test\n\n{cmds or '(not recorded)'}\n", [bt] if bt else [])
    for name, items, title in (("operating-procedures", procs, "Operating procedures"),
                               ("domain-knowledge", know, "Domain knowledge"),
                               ("known-limitations", lims, "Known limitations")):
        body = "\n\n".join(f"## {i.get('title', i['id'])}\n\n{i.get('text', '')}" for i in items)
        files[f"engineering/{name}.md"] = _file(f"# {title}\n\n{body or '(none recorded)'}\n", items)

    con_lines = "\n".join(f"- [{c.get('priority', 'MANDATORY')}] {c['id']} v{c.get('version', 1)}: {c.get('statement', '')}"
                          for c in cons)
    adr_lines = "\n".join(f"- [{a['id']}](architecture/decisions/{_slug(a['id'])}.md): {a.get('title', '')}" for a in adrs)
    prot_lines = "\n".join(f"- `{p}`" for p in sorted(s.protected_paths))
    agents = (f"# AGENTS.md: {s.project['name']}\n\nGenerated from the digital thread; edit the source entities, not this "
              f"file (a hand edit becomes a change proposal).\n\n## Build and test\n\n{cmds or '(not recorded)'}\n\n"
              f"## Constraints (accepted)\n\n{con_lines or '(none)'}\n\n## Design decisions\n\n{adr_lines or '(none)'}\n\n"
              f"## Protected paths (never edit)\n\n{prot_lines or '(none)'}\n\n## Where things are\n\n- specs/: approved "
              f"requirements and acceptance criteria\n- architecture/: decisions, contracts, boundaries\n- engineering/: "
              f"build and test, procedures, domain knowledge, known limitations\n")
    files["AGENTS.md"] = _file(agents, [*cons, *adrs, *([bt] if bt else [])])
    readme = (f"# {s.project['name']}\n\n{s.project.get('purpose', '')}\n\n## Requirements\n\n"
              + ("\n".join(f"- [{r['id']}](specs/{_slug(r['id'])}.md): {r.get('title', '')}" for r in reqs) or "(none)")
              + "\n\n## Build and test\n\nSee [engineering/build-and-test.md](engineering/build-and-test.md).\n")
    files["README.md"] = _file(readme, [dict(s.project) | {"version": s.project.get("version", "1")}, *reqs])

    leaks = scan(files, protected)
    if leaks:
        raise PolicyDenied(f"package would export protected material: {leaks[:5]}")
    return dict(sorted(files.items()))


OWN = ("README.md",)                                       # paths of the package that are commonly the product's own file


def own_files(on_disk: Mapping[str, str]) -> set[str]:
    """The product's own files at a path of the package: no header of ours, so nothing says it was ever generated."""
    return {p for p in OWN if p in on_disk and not on_disk[p].startswith("<!-- asmh-generated ")}


def scan(files: Mapping[str, str], protected: ProtectedSet) -> list[str]:
    needles = sorted(protected.ids | protected.digests | protected.markers)
    return [f"{p}: {n}" for p, t in files.items() for n in needles if n and n in t]


def check(on_disk: Mapping[str, str], s: Sources, protected: ProtectedSet, own: Iterable[str] | None = None) -> dict[str, list]:
    """Compare a repository's package with what the current sources generate. ``own``: the paths that are the product's (:func:`own_files`)."""
    own = own_files(on_disk) if own is None else set(own)
    want = {p: t for p, t in generate(s, protected).items() if p not in own}
    out: dict[str, list] = {"stale": [], "hand_edited": [], "missing": [], "extra": [], "proposals": [], "leaks": []}
    for p, text in sorted(on_disk.items()):
        head, body = _parse(text)
        if p not in want:
            if head is not None:
                out["extra"].append(p)
            continue
        if head is None or head.get("body_digest") != bytes_digest(body.encode()):
            out["hand_edited"].append(p)
            out["proposals"].append({"path": p, "kind": "PACKAGE_HAND_EDIT", "content_digest": bytes_digest(text.encode()),
                                     "sources": (head or {}).get("sources", [])})
            continue
        want_head, _ = _parse(want[p])
        if head.get("sources") != (want_head or {}).get("sources") or text != want[p]:
            out["stale"].append(p)
    out["missing"] = sorted(p for p in want if p not in on_disk)
    out["leaks"] = scan(on_disk, protected)
    return out
