"""Phase 2 wiring of the C10 design compiler into the DESIGN stage and P07 (S2.4.1-S2.4.4, S2.6.3, S2.6.4, S2.7.1,
S2.7.8, S2.7.9; FR-AC-05..FR-AC-14; review findings R8, R10). No agent and no service is added: the planner's
`design_compilation.submit` stays the only model output, and everything it states beyond its interfaces is re-derived.

:class:`DesignCompiler` (one per control plane, composed only when the deployed phase has the capability):

* :meth:`commit` is the committer of design_compilation.submit. The planner's interfaces go through
  `ProposedSynthesizer` into `compile_design` over the APPROVED requirement versions; the record stored is the
  compiler's output, written by the design controller, with the proposal it was compiled from (`compiled`). What only the
  planner or an earlier control needs is carried: startup settings (CR-0020), declared side effects (CR-0022).
* :meth:`step` (first thing DesignStageController.step does) asks the owner about low-confidence extractions, compiles
  again when an answer or the repository index changed, writes the controller's SR-01 coverage report of exactly the
  current record, and derives the implementation state from trace links and signed evidence into a record of its own (the
  design's `design_state` never moves with it; the compiled nodes keep NOT_STARTED).
* :meth:`problem` is P07's question about the current record, evaluated in the guard's own view. It trusts the event log
  (who wrote the last version) and nothing in the record: the compilation is repeated from the stored proposal, the
  requirements, the owner's confirmations and the catalogue in force, and must equal the record. A record a person or an
  agent wrote, an altered one, one compiled for older requirements or another baseline, or a missing report is refused.
* the SR-25 operations (:meth:`freeze_basis`, :meth:`record_feasibility`, :meth:`compare`) keep the frozen basis, the
  controller-observed feasibility checks and the comparison; :meth:`comparison_problem` derives the comparison again at P07.

Reading a source (asmh.arch.source_host) happens in a process of its own with limits, BEFORE a store transaction is opened: a file made
to be slow costs one bounded wait of its own request, holds no lock and becomes the owner's question.

Extraction (R8). `resolve_sources` gives a source confidence 1.0 only when the controller itself finds it: the exact
text in the accepted request or a tracked file (TEXT, CODE), the exact rows of a tracked CSV/TSV file (TABLE), a tracked
OpenAPI or Protocol Buffers file it can parse, and in it the words the planner states about it (API_SPEC), the exact text of a
tracked PDF file's pages (PDF); AND when the reader has no doubt about it (asmh.arch.source_text, asmh.arch.pdf_text: a page
with a picture, hidden or covered text, bytes that are no text, rows that do not fit their header; asmh.arch.reading: in a PDF the
doubts of the page or line it was found on and of the whole file; words that are only in a comment are never certain). `source_texts` gives the
planner the text and the doubts. What an IMAGE or DIAGRAM shows, a scanned or otherwise unreadable PDF, and any reading with a
doubt stays low confidence, whatever confidence the planner claims, and is a question that names the doubt, which the owner answers (record:source_extraction, a REVIEW with required role owner; C10.2). Trust: a tracked file is what
the project's baseline commit holds; the planner writes only the claim that is looked for in it."""
from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.arch.api import (PROFILES, adaptation_problems, CompileResult, HeldArtifacts, ProposedSynthesizer, SpecSynthesizer,
                           check_submitted_report, compare_architectures, comparison_problems, compile_design,
                           coverage_report, current_design_record, derive_coverage, derive_implementation_state,
                           design_record_digest, event_schemas, extraction_question, feasibility_check, freeze_basis, is_pdf, parse_spec, read_rows,
                           requirement_graph, suffix, Reading, SourceReader, NOT_FOUND, OPAQUE, SPECS, TABLES, TEXTS)
from asmh.core.api import (IDEMPOTENCY_SCOPE, AsmhError, Conflict, ReadView, ValidationError, new_id, record_digest,
                           thaw)
from asmh.req.api import accepted_request_text
from asmh.sched import design_stage as DS
from asmh.sched import phase2_adaptation as AD
from asmh.sched.phase2_repo import _stable, provenance_problem
from asmh.schemas.registry import k5
from asmh.verify.api import open_route
from asmh.verify.api import behaviour_stated, protocol_obligation, stated_on_wire, submitted_behaviour, submitted_steps

CONTROLLER = DS.DESIGN_CONTROLLER
VERIFICATION_CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
DESIGN = "design_compilation"
COVERAGE = "design_coverage_report"
CATALOGUE = "design_catalogue"
EXTRACTION = DS.SOURCE_EXTRACTION
# the runtime names a call by its content, so the very same call is answered with the stored refusal (proposal_tool.envelope_ids)
AGAIN = "with a `rationale` that says why (the same call without one only gets this answer again): the owner is then asked"
GAP_ATTEMPT = "verifier_gap_attempt"       # CR-0090: a criterion no route observes, given back to its author once
MAX_WORD_QUESTIONS = 3                     # TBC (owner-tunable): questions about names or words of one criterion, always other ones; then the owner
CONFIRMATION = "source_extraction_confirmation"
IMPLEMENTATION = "design_implementation_state"
BASIS = "architecture_basis"
FEASIBILITY = "feasibility_check"
LOW = 0.5                         # the ceiling of an extraction the controller could not reproduce (C10.2 asks below 0.7)
VISUAL = ("PAGE", "REGION", "FIGURE", "TABLE", "CELL")            # K5 sourceLocator kinds that are not plain text
ATTACHMENTS = (".pdf", *TABLES, *OPAQUE)   # a file of these kinds is asked about when no node names it, whatever part of it is cited
NOT_HELD = "the project's indexed baseline does not hold the file, or it is larger than 4 MB"
MAX_CATALOGUE = 20_000_000                 # characters of all specifications of a baseline together in the reuse catalogue
MAX_EXTRACTION_ASKS = 3           # TBC (owner-tunable): asks of one extraction question before the reviewer route decides
STATES = ("NOT_STARTED", "IN_PROGRESS", "IMPLEMENTED", "VERIFIED", "INTEGRATED")


def _norm(t: Any) -> str:
    return " ".join(str(t or "").split())


def _iso(at: datetime) -> str:
    n = at.astimezone(timezone.utc)
    return n.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n.microsecond // 1000:03d}Z"


def _records(view: Any, record_type: str, project_id: str) -> list:
    return DS._records(view, record_type, project_id)


# ------------------------------------------------------------------------------------------------ C10.2 extraction (R8)
def extract(source: Mapping[str, Any], request_text: str | None, tracked: Callable[[str], bytes | None],
            reader: SourceReader | None = None) -> dict[str, Any]:
    """The source as the controller could reproduce it: K5 fields only (anything else a caller adds, a `confirmed_by`
    for example, is dropped), confidence 1.0 when it found the extraction itself in a place no doubt concerns, else at most LOW with
    `doubts`, the reasons the owner is told. Never called while a store transaction is open (it may start the reading process)."""
    out = {"source_id": str(source.get("source_id")), "modality": source.get("modality") or "TEXT",
           **({"extraction": str(source["extraction"])} if source.get("extraction") else {})}
    sid, said, modality = out["source_id"], _norm(out.get("extraction")), out["modality"]
    body = None if sid == "request" else tracked(sid)
    doubts: list[str] = []
    found, file, got = False, None, Reading(request_text) if sid == "request" else Reading(None, (NOT_HELD,))
    if body is not None:
        file = (reader or SourceReader())(sid, body, code=modality == "CODE", spec=modality == "API_SPEC")
        got = file.reading

    def states() -> bool:
        """Whether the text states the words, with the doubts about them; words that only a comment holds are not stated."""
        ok, why = got.about(said) if got.text is not None and said else (False, got.doubts)
        doubts.extend(why)
        if ok and file is not None and file.stated is not None and not file.stated.about(said)[0]:
            doubts.append("the words are only in a comment or a hidden part of the file")
        return ok
    # a PDF named as TEXT is read as a PDF: its raw bytes hold strings no page shows; a table or a document of another program, by
    # whatever name, is not read at all
    if modality in ("TEXT", "CODE", "PDF") and (modality != "PDF" or body is not None and (is_pdf(body) or suffix(sid) == ".pdf")):
        found = states()
    elif modality == "TABLE" and suffix(sid) in TABLES and body is not None:
        doubts += got.doubts
        rows = {tuple(r) for r in read_rows(got.text or "", TABLES[suffix(sid)])[0]}
        want, bad = _claimed_rows(out.get("extraction") or "", TABLES[suffix(sid)])
        found = bool(want) and not bad and all(tuple(r) in rows for r in want)
    elif modality == "API_SPEC" and file is not None and file.document is not None:
        doubts += file.spec_doubts
        found = states() if said else True
        if found and not doubts:
            out["document"] = file.document
    else:
        doubts += [*got.doubts, *(file.spec_doubts if file is not None else ())] or [
            f"only the planner's model describes it: the controller does not read this file as {modality}"]
    if not found and got.text is not None and not doubts:
        doubts.append(NOT_FOUND if said else "nothing is stated about what it says")
    try:
        claimed = float(source.get("confidence", 0))
    except (TypeError, ValueError):
        claimed = 0.0
    return {**out, "confidence": 1.0} if found and not doubts else \
        {**out, "confidence": round(max(0.0, min(claimed, LOW)), 3), "doubts": list(dict.fromkeys(doubts))}


def _claimed_rows(said: str, delimiter: str) -> tuple[list[list[str]], bool]:
    """(the rows the planner quotes, whether they are no table); a quotation needs no header, so the doubts of a header do not apply."""
    rows, why = read_rows(said, delimiter)
    return rows, not rows and bool(why)


def resolve_sources(view: Any, project_id: str, nodes: Iterable[Mapping], extracted: Mapping[str, dict[str, Any]]
                    ) -> dict[str, list[dict[str, Any]]]:
    """`extracted`: `extract` of every source of `nodes` by `_claim`, made before the view was opened. {requirement id: extracted sources}: what the planner's nodes name, plus every visual or tabular source and
    attachment an APPROVED requirement cites that no node names (an unread attachment is a question, never silently absent)."""
    out: dict[str, dict[tuple, dict]] = {}                  # two statements about one file are two extractions
    approved = {r.entity_id: thaw(r.data) for r in view.projections("requirement")
                if r.data.get("project_id") == project_id and r.state == "APPROVED" and not r.data.get("stale")}
    for n in nodes:
        rid = (n.get("requirement") or {}).get("id")
        if rid in approved:
            for s in n.get("sources") or ():
                e = extracted[_claim(s)]
                out.setdefault(rid, {})[(e["source_id"], e["modality"], e.get("extraction") or "")] = e
    for rid, d in approved.items():
        for ref in d.get("source_refs") or ():
            sid = str(ref.get("source_id"))
            if (ref.get("kind") in VISUAL or suffix(sid) in ATTACHMENTS) and not any(k[0] == sid for k in out.get(rid, ())):
                out.setdefault(rid, {})[(sid, "", "")] = {
                    "source_id": sid, "modality": "PDF" if suffix(sid) == ".pdf" else
                    "TABLE" if ref["kind"] in ("TABLE", "CELL") or suffix(sid) in TABLES else "IMAGE",
                    "confidence": 0.0, "doubts": ["the design does not say what it took from it"]}
    return {rid: [s for _, s in sorted(v.items())] for rid, v in sorted(out.items())}


def _claim(source: Mapping[str, Any]) -> str:
    return record_digest(thaw(source))


def cited_files(view: Any, project_id: str, suffix: str | tuple[str, ...]) -> list[str]:
    """The files with ``suffix`` that the project's APPROVED requirements cite as a source."""
    return sorted({str(ref.get("source_id")) for r in view.projections("requirement")
                   if r.data.get("project_id") == project_id and r.state == "APPROVED" and not r.data.get("stale")
                   for ref in r.data.get("source_refs") or () if str(ref.get("source_id")).lower().endswith(suffix)})


def extraction_id(project_id: str, requirement: Mapping[str, Any], source: Mapping[str, Any]) -> str:
    """One id per requirement version and exact extraction: another reading of the same source is another question."""
    return _stable(EXTRACTION, project_id, requirement["id"], str(requirement["version"]),
                   record_digest({k: source.get(k) for k in ("source_id", "modality", "extraction")}))


def confirmation(view: Any, project_id: str, xid: str) -> str | None:
    """The owner's confirmation in force of an extraction: a confirmation record the design controller wrote for the
    extraction record as it is now, from a GRANTED REVIEW of this project whose required role is owner and that was not
    revoked since. Absent, another project's, another content's or a reviewer's approval: None."""
    ext = view.projection(f"record:{EXTRACTION}", xid)
    cid = _stable(CONFIRMATION, xid)
    c = view.projection(f"record:{CONFIRMATION}", cid)
    if ext is None or c is None or ext.data.get("project_id") != project_id or c.data.get("project_id") != project_id:
        return None
    if provenance_problem(view, EXTRACTION, xid, CONTROLLER) or provenance_problem(view, CONFIRMATION, cid, CONTROLLER):
        return None
    if c.data.get("extraction_digest") != DS.content_digest(ext.data):
        return None
    a = view.projection("approval", str(c.data.get("approval")))
    if a is None or a.state in ("REVOKED", "DENIED") or a.data.get("required_role") != "owner" \
            or (a.data.get("subject") or {}).get("id") != xid or a.data.get("project_id") != project_id:
        return None
    return cid


# ------------------------------------------------------------------------------------------------ C10.15 catalogue
_INDEX_KIND = {"HTTP_ROUTE": ("API_OPERATION", "operation"), "LIBRARY_API": ("LIBRARY_API", "symbol"),
               "PROTOCOL_MESSAGE": ("PROTOCOL_MESSAGE", "message"), "DB_TABLE": ("DATA_ENTITY", "entity"),
               "TOPIC": ("EVENT_MESSAGE", "name")}


def index_catalogue(index: Any) -> list[dict[str, Any]]:
    """The repository index (C08) as reuse-catalogue entries (FR-AC-11). The index knows that an interface exists and
    its name, not its full signature: such an entry lacks signature keys of its kind (SR-08), so no design interface can
    ever equal it (REUSE); a design interface of the same name adapts it and waits for a REVIEW."""
    out = []
    for iid, m in sorted(index.interfaces.items()):
        if m.get("kind") not in _INDEX_KIND:
            continue
        kind, key = _INDEX_KIND[m["kind"]]
        slug = re.sub(r"[^A-Z0-9]+", "-", iid.upper()).strip("-")[:60]
        out.append({"id": f"IF-REPO-{slug}-{record_digest({'i': iid})[-8:].upper()}", "kind": kind, "name": m["name"],
                    "location": f"{m.get('file') or '?'}:{m.get('line') or 0}", "signature": {key: m["name"]}})
    return out


_MAY_BE_SPEC = re.compile(rb"openapi|\\(?:u00[4-7]|x[4-7]|U000000[4-7])")       # the word, or a letter written as an escape


def read_specs(repository: Any) -> dict[str, Any] | None:
    """The interfaces every API specification of the indexed baseline declares, read before a view is opened: {commit, files: {path:
    interfaces}, unread: {path: why}}. A specification that is partly read gives what was read; one the reader gave up on, or that
    does not fit any more, is named in `unread`. Files that are no specification are left out."""
    if repository is None:
        return None
    _ix, meta, why = repository.current()
    if why:
        return None
    out: dict[str, Any] = {"commit": meta["commit"], "files": {}, "unread": {}}
    reader, room = SourceReader(), MAX_CATALOGUE
    for f in repository.baseline_files(suffixes=SPECS):
        body = repository.baseline_file(f)
        if body is None or not f.lower().endswith(".proto") and not _MAY_BE_SPEC.search(body):
            continue
        got = reader(f, body, spec=True)
        if got.interfaces:
            room -= sum(len(str(i)) for i in got.interfaces)
            if room < 0:
                out["unread"][f] = "the specifications of the baseline declare more than the controller reads"
            else:
                out["files"][f] = got.interfaces
        elif got.reading.text is None and got.spec_doubts:
            out["unread"][f] = got.spec_doubts[0]
    return out


def build_catalogue(view: Any, project_id: str, repository: Any, specs: Mapping[str, Any] | None) -> dict[str, Any]:
    """`specs`: `read_specs` of the same repository, made before the view was opened. The interfaces the project already has: those of its
    own designs that were implemented, those of the last accepted design the implementation works from (C10.5: changing a STABLE contract needs a new
    version, whether or not it is built yet), the API specifications
    tracked in its baseline (full signatures) and the baseline's indexed interfaces. `status` UNAVAILABLE with the reason
    when the project has a baseline whose index cannot be used now: P07 then waits, reuse is never assumed absent."""
    p = view.projection(f"record:{IMPLEMENTATION}", _stable(IMPLEMENTATION, project_id))
    entries: dict[str, dict] = {}
    if p is not None and provenance_problem(view, IMPLEMENTATION, p.entity_id, CONTROLLER) is None:
        entries.update({k: v for k, v in thaw(p.data)["definitions"].items()})
    base = current_baseline(view, project_id)
    out: dict[str, Any] = {"commit": (base or {}).get("commit"), "index_digest": None, "status": "CURRENT"}
    try:
        force = AD.in_force(view, project_id)                 # a design not accepted yet is no contract a later version answers to
        entries.update({i["id"]: i for i in (AD.accepted_base(force) or force or {"content": {"interfaces": ()}})["content"]["interfaces"]})
    except ValidationError as e:
        out.update(status="UNAVAILABLE", reason=str(e))
    if base is not None and out["status"] == "CURRENT":
        index, meta, why = repository.current() if repository is not None else (None, None, "no repository index job "
                                                                                "is composed for the project")
        if why or meta["commit"] != base["commit"]:
            out.update(status="UNAVAILABLE", reason=why or "the index is of another commit")
        else:
            out["index_digest"] = meta["index_digest"]
            if specs is None or specs["commit"] != meta["commit"]:       # indexed between the two: the next step reads them
                return {**out, "status": "UNAVAILABLE", "reason": "its specifications were read at another commit", "entries": []}
            if specs["unread"]:
                out["unread"] = dict(specs["unread"])
            for f, declared in specs["files"].items():
                for i in declared:
                    # an id of its own: a design interface that happens to have the same id is compared by signature,
                    # never as another version of an entry whose semantics were only read from the specification
                    sid = f"IF-SPEC-{i['id'][3:50]}-{record_digest({'f': f, 'i': i['id']})[-8:].upper()}"
                    entries.setdefault(sid, dict(i, id=sid, location=f"{f}#{i['name']}"))
            for i in index_catalogue(index):
                entries.setdefault(i["id"], i)
    return {**out, "entries": [entries[k] for k in sorted(entries)]}


def current_baseline(view: Any, project_id: str) -> dict | None:
    recs = [thaw(p.data) for p in view.projections("record:verified_baseline") if p.data.get("project_id") == project_id]
    return max(recs, key=lambda d: d["sequence"], default=None)


def implemented_interfaces(view: Any, project_id: str) -> set[str]:
    """The interfaces of the design in force the design controller derived IMPLEMENTED or later (C10.13). Trusts only
    its own record of exactly this design: absent, of another version or written by another identity, none is."""
    rid = _stable(IMPLEMENTATION, project_id)
    p, rec = view.projection(f"record:{IMPLEMENTATION}", rid), current_design_record(view, project_id)
    if p is None or rec is None or p.data.get("design_digest") != design_record_digest(rec.data) \
            or provenance_problem(view, IMPLEMENTATION, rid, CONTROLLER):
        return set()
    return {i for i, s in p.data["interfaces"].items() if STATES.index(s) >= STATES.index("IMPLEMENTED")}


# ------------------------------------------------------------------------------------------------ the compilation
def compile_proposal(view: Any, project_id: str, proposal: Mapping[str, Any], catalogue: Iterable[Mapping[str, Any]], *,
                     version: int, at: datetime) -> tuple[CompileResult | None, list[str]]:
    """Deterministic: the stored proposal, the requirements APPROVED now, the confirmations in force and the catalogue
    give the compilation. The same call checks the record at P07, so nothing here may read a clock or a file."""
    prof = PROFILES.get(str(proposal.get("domain_profile")))
    if prof is None:
        return None, [f"domain_profile {proposal.get('domain_profile')!r} is not a domain profile; use one of "
                      f"{sorted(PROFILES)} (GENERIC allows every interface kind)"]
    reqs, criteria = [], {}
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") != project_id or r.state != "APPROVED" or d.get("stale"):
            continue
        reqs.append({**d, "id": r.entity_id, "version": int(d.get("version", r.version)), "state": r.state,
                     "parent": d.get("parent") or (d.get("derived_from") or {}).get("parent")})
        criteria.update({c["id"]: r.entity_id for c in d.get("acceptance_criteria") or ()})
    if not criteria:
        return None, ["the project has no APPROVED requirement criteria"]
    errs, seen = [], {}
    sources = {rid: [dict(s) for s in v] for rid, v in (proposal.get("sources") or {}).items()}
    for r in reqs:
        for s in sources.get(r["id"], ()):
            s.pop("confirmed_by", None)
            if cid := confirmation(view, project_id, extraction_id(project_id, r, s)):
                s["confirmed_by"] = cid
    graph = requirement_graph(reqs, sources)
    per_node: dict[str, list[dict]] = {}
    for i in proposal.get("interfaces") or ():
        if i["id"] in seen:
            errs.append(f"interface {i['id']} is defined twice")
        seen[i["id"]] = i
        unknown = sorted(set(i.get("realises") or ()) - set(criteria))
        if unknown or not i.get("realises"):
            errs.append(f"interface {i['id']} realises {unknown or 'no criterion'}: name APPROVED criteria only")
            continue
        for rid in sorted({criteria[c] for c in i["realises"]}):
            nid = graph.by_requirement[rid]
            per_node.setdefault(nid, []).append(dict(i, requirement_nodes=[nid], realises=sorted(
                c for c in i["realises"] if criteria[c] == rid)))
    if errs:
        return None, errs
    try:
        res = compile_design(graph, prof, ProposedSynthesizer(per_node), project_id=project_id, version=version,
                             produced_by=proposal["produced_by"], catalogue=list(catalogue), now=at,
                             realisation_modes=proposal.get("realisation_modes") or ())
    except (ValidationError, KeyError, TypeError, ValueError, AttributeError) as e:       # a cycle, or a malformed interface part
        return None, [f"{type(e).__name__}: {e}"]
    errs += res.problems
    errs += [f"requirement {graph.nodes[n].requirement['id']} needs more than 7 interfaces: split it with "
             "requirement.derive first (C10.1)" for n in res.needs_decomposition]
    comp = res.compilation
    settings: dict[str, set[str]] = {}
    for e in proposal.get("configuration") or ():
        for c in e.get("criteria") or ():
            settings.setdefault(c, set()).add(e["name"])
    effects = proposal.get("side_effects") or {}
    for o in comp["test_obligations"]:
        if o["tier"] == 2 and (names := sorted(set().union(*(settings.get(c, set()) for c in o["criteria"])))):
            o["launch_settings"] = names
        if o["tier"] == 2 and (se := sorted({x for c in o["criteria"] for x in effects.get(c, ())})):
            o["contract"]["expected"]["side_effects"] = se
    state_behaviour(graph, comp, proposal.get("behaviour") or {})
    if proposal.get("configuration"):
        comp["configuration"] = copy.deepcopy(list(proposal["configuration"]))
    return res, errs


def declares_alternative(comp: Mapping[str, Any] | None) -> bool:
    """Whether a compilation realises a criterion by a selection among its interfaces (C10.19): only a REVIEWED SR-25
    selection of that design can approve it, whatever the project's risk."""
    return any(m.get("mode") == "ALTERNATIVE" for m in (comp or {}).get("realisation_modes") or ())


def state_behaviour(graph: Any, comp: dict, submitted: Mapping[str, Mapping[str, Any]]) -> None:
    """S2.7.5 (LLD C18.6: "gets a test obligation of that kind from C10"): each tier 2 obligation states, in the form the
    verifier can check, the state path and the time limit its criterion's text and its state machine interfaces fix; an
    obligation on the product's own TCP protocol also the messages and answers (C10.6: "protocol message sequences").
    Where the text leaves the path of a machine open, the planner's own statement of it (``submitted``, by criterion)
    counts when it is a run of that machine; the design's reviewer reads it in the compiled obligation."""
    texts = {c["id"]: c for n in graph.nodes.values() for c in n.criteria}
    ifaces = {i["id"]: i for i in comp.get("interfaces") or ()}
    for o in comp["test_obligations"]:
        if o["tier"] != 2:
            continue
        got = [behaviour_stated(texts[c], [ifaces[i] for i in o.get("interfaces") or () if i in ifaces])
               for c in o["criteria"] if c in texts]
        changes = list(dict.fromkeys(x for g in got for x in g.get("state_changes") or ()))
        if protocol_obligation(o, comp):
            changes, seq = [], None
            if len(o["criteria"]) == 1 and o["criteria"][0] in texts:
                c = o["criteria"][0]
                own = [ifaces[i] for i in o["interfaces"] if i in ifaces]
                say = stated_on_wire(texts[c], own, comp["interfaces"], texts.values()) or submitted_behaviour(
                    submitted.get(c) or {}, own, comp["interfaces"])
                changes, seq = say.get("state_changes") or [], say.get("sequence")
            if seq:
                o["contract"]["sequence"] = seq
        elif not changes:
            changes = list(dict.fromkeys(x for c in o["criteria"] for x in submitted_behaviour(
                submitted.get(c) or {}, [ifaces[i] for i in o["interfaces"] if i in ifaces], ()).get("state_changes") or ()))
        if changes:
            o["contract"]["expected"]["state_changes"] = changes
        if limits := [g["max_ms"] for g in got if "max_ms" in g]:
            o["contract"]["timing"] = {"max_ms": min(limits)}
    # what the author states of a data flow or of overlapping requests goes to one tier 2 obligation of the criterion: every
    # obligation that states a behaviour must be observed itself
    for c, say in submitted.items():
        mine = [o for o in comp["test_obligations"] if o["tier"] == 2 and c in o["criteria"] and not protocol_obligation(o, comp)]
        o = mine[0] if mine else {}
        own = [ifaces[i] for i in o.get("interfaces") or () if i in ifaces]
        # overlapping requests are about an operation of the criterion itself; a flow may be read back anywhere in the design
        if steps := [x for x in submitted_steps(say, comp["interfaces"]) if x.lstrip().startswith("FLOW")
                     or submitted_steps({"sequence": [x]}, own)] if mine else []:
            o["contract"]["sequence"] = list(dict.fromkeys([*(o["contract"].get("sequence") or ()), *steps]))


INSIDE = {k: "an API_OPERATION beside it" for k in ("DATA_ENTITY", "CONFIG_SCHEMA")}


def avoidable_gaps(comp: Mapping[str, Any], texts: Mapping[str, Any], timing: Any = None) -> list[str]:
    """What the author can put right in the run: a criterion a verifier route observes through some of its interfaces, realised also by
    an interface no route reaches (a view, a job, a message of a bus; stored data beside a command; a command beside an operation, which no
    one test drives both), or realised by stored data or configuration alone although the design has an operation or a command: these have
    no trigger, so the design leaves out what shows the criterion. A criterion no kind the design could use makes observable (a view alone) is
    not named here: that is the owner's question (CR-0022 condition 12)."""
    from asmh.verify.api import design_routes, unreachable_kind
    routes = design_routes(comp, criteria_texts=texts, phase=2, timing=timing)
    tier2 = [o for o in comp.get("test_obligations") or () if o.get("tier") == 2]
    kinds = {i["id"]: i["kind"] for i in comp["interfaces"]}
    out = []
    for c in sorted({c for o in tier2 for c in o["criteria"]}):
        mine = [o for o in tier2 if c in o["criteria"]]
        seen = sorted({x for o in mine if routes[o["id"]][0] is not None for x in o["interfaces"]})
        rest = {x for o in mine if routes[o["id"]][0] is None for x in o["interfaces"]} - set(seen)
        lost = {x: why for x in rest if (why := unreachable_kind(kinds[x]) or INSIDE.get(kinds[x]))}
        if not seen and rest - set(lost) and all(kinds[x] == "CLI_COMMAND" for x in rest - set(lost)):
            seen = sorted(rest - set(lost))              # without the others the product journey observes it (CR-0018)
        if seen and not lost and any(kinds[x] == "API_OPERATION" for x in seen):
            lost = {x: "a criterion of its own: no one test runs a command and calls an operation" for x in rest if kinds[x] == "CLI_COMMAND"}
        inside = sorted(x for x in rest if kinds[x] in INSIDE)
        if not seen and inside and set(inside) == rest and (shows := sorted(x for x, k in kinds.items() if k in ("API_OPERATION", "CLI_COMMAND"))):
            out.append(f"{c}: only {inside} realise this criterion, and stored data or configuration has no trigger a test could use: let also "
                       f"the operation or command that shows it realise it (the design has {shows[:10]})")
        if seen and lost:
            out.append(f"{c}: no test can observe {', '.join(f'{x} ({kinds[x]}: needs {w})' for x, w in sorted(lost.items()))}, but "
                       f"{seen} show this criterion: let only those realise it, state there what the others do, and leave an interface "
                       "that then realises nothing out of the compilation (a web page is an API_OPERATION `GET <path>` that answers its HTML)")
    return out


def unobservable(comp: Mapping[str, Any], texts: Mapping[str, Any], timing: Any = None) -> dict[str, list[Any]]:
    """{criterion: why} of the obligations no verifier route can observe (:func:`asmh.sched.design_stage.capability_gaps`)."""
    from asmh.verify.api import design_defect
    whys, out = dict(DS._unrouted(comp, texts, phase=2, timing=timing)), {}
    for o in comp.get("test_obligations") or ():
        why = whys.get(o["id"])
        for c in o["criteria"] if why and not design_defect(why) else ():
            out.setdefault(c, []).append(why)
    return out


def said_by_criterion(submitted: Mapping[str, Any]) -> dict[str, Any]:
    """What the author's submission says of effects and events, one entry per criterion: the ids of its obligations are its own and change
    from one submission to the next, and the compiled obligations have others."""
    said: dict[str, dict[str, list[str]]] = {}
    for o in submitted.get("test_obligations") or ():
        e = (o.get("contract") or {}).get("expected") or {}
        for c in o.get("criteria") or ():
            for k in DS.SAID_FIELDS:
                row = said.setdefault(str(c), {f: [] for f in DS.SAID_FIELDS})[k]
                row += [str(x) for x in e.get(k) or () if str(x) not in row]
    return {"test_obligations": [{"id": c, "contract": {"expected": e}} for c, e in sorted(said.items())]}


def said_by_proposal(proposal: Mapping[str, Any], submitted: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The same, of what the compiler made of a submission: its side effects are the compiled ones, also where a criterion keeps what the
    design before it said (one that the submission leaves out, or that a redesign was not asked to change: V-ZBE-01)."""
    said = {o["id"]: o for o in (submitted or {}).get("test_obligations") or ()}
    for c, effects in (proposal.get("side_effects") or {}).items():
        e = said[c]["contract"]["expected"] if c in said else {f: [] for f in DS.SAID_FIELDS}
        said[c] = {"id": c, "contract": {"expected": {**e, "side_effects": list(effects)}}}
    return {"test_obligations": [said[c] for c in sorted(said)]}


def unstated_behaviour(comp: Mapping[str, Any]) -> list[str]:
    """Every criterion a STATE_MACHINE interface realises, or a data flow of the design carries, for which no obligation states a
    path or a flow the verifier can check: its trace link could never be VALIDATED (FR-DT-07), so its author is told before
    anything is built on it."""
    from asmh.sched.phase2_trace import behaviour_kinds
    kinds, obls = behaviour_kinds(comp)
    return [f"criterion {c} is realised by a STATE_MACHINE interface, but the states it goes through are not certain: let "
            "each transition be {from, on, to} (on the product's own TCP protocol with `answer`, the word its answer line "
            "starts with), and state the path in this criterion's tier 2 obligation as contract.expected.state_changes "
            "[\"A -> B\"] (on TCP with contract.sequence [\"SEND <message> -> <answer>\"], one step per transition, from the "
            "machine's `initial` state); a criterion that takes no transition is not realised by the machine"
            for c, k in sorted(kinds.items()) if k == "STATE_MACHINE"
            and not any(o["kind"] == "TRANSITION_SEQUENCE" for o in obls.get(c, ()))] + [
        f"criterion {c} is realised by both ends of a data flow of this design, but no obligation states how the flow is seen: add "
        "to this criterion's tier 2 obligation the contract.sequence step \"FLOW <VERB> <path>#<field> -> <VERB> <path>#<field>\" "
        "with two HTTP operations of the design (what the first was given in the field is read back from the second, for example "
        "\"FLOW POST /orders#amount -> GET /ledger#amount\"); a criterion that is not about the flow is realised by one end only"
        for c, k in sorted(kinds.items()) if k in ("DATA_FLOW", "CROSS_COMPONENT_INVARIANT")
        and not any(o["kind"] == "DATA_FLOW_ASSERTION" for o in obls.get(c, ()))]


class DesignCompiler:
    def __init__(self, engine: Any, approvals: Any, clock: Callable[[], datetime], *,
                 repository_of: Callable[[str], Any] = lambda _pid: None,
                 trace_versions: Callable[[Any, str], Callable[[str, str], str | None]] | None = None,
                 waits: Any = None, timing_of: Callable[[str], Any] = lambda _pid: None):
        from asmh.sched.phase2_architecture import ArchitectureStage
        self.engine, self.approvals, self.clock = engine, approvals, clock
        self.repository_of, self.trace_versions = repository_of, trace_versions
        self.timing_of = timing_of         # decision 9: as DesignStagePredicates
        # SR-25: the comparison the control plane starts itself; its owner escalations need the plane's waits
        self.architecture = ArchitectureStage(self, waits) if waits is not None else None

    # -------------------------------------------------------------------------------------------- the committer
    def commit(self, project_id: str, submitted: Mapping[str, Any], *, by: Mapping[str, Any], run_id: str | None = None,
               task_id: str | None = None, idempotency_key: str) -> Any:
        """The planner's compilation as a proposal: compile it and store the compiler's output. Raises ValidationError
        with every finding the author can fix (told in the run)."""
        from asmh.req.api import approved_request_coverage_findings
        submitted = thaw(submitted)
        if submitted.get("project_id") != project_id:
            raise ValidationError("the design compilation names another project")
        open_route(self.engine, project_id)               # S2.2.3: this plane's QUALITY gate measures targets
        digest = record_digest(submitted)
        said, refusal = said_by_criterion(submitted), _stable(DS.DESIGN_REFUSAL, project_id, str(run_id), idempotency_key)

        def refuse(errs: list[str]) -> None:
            DS.record_design_refusal(self.engine, project_id, refusal, said, errs, unsaid=[], run_id=str(run_id), actor=CONTROLLER)
            raise ValidationError("; ".join(errs))
        repo = self.repository_of(project_id)
        text, extracted = self._extract(project_id, submitted, repo)
        with self.engine.store.read() as u:
            view = ReadView(u)
            if accepted_request_text(view, project_id) != text:
                raise Conflict("the accepted request changed while the design's sources were read: submit again")
            cur = current_design_record(view, project_id)
            if cur is not None and u.idempotency.get(
                    IDEMPOTENCY_SCOPE, f"record:{DESIGN}:{cur.entity_id}:{idempotency_key}") is not None:
                if (thaw(cur.data).get("compiled") or {}).get("submission_digest") != digest:
                    raise ValidationError("idempotency key already used for a different design compilation")
                return cur                                       # committed before a crash lost the ack
            errs = DS.requirement_version_problems(view, project_id, submitted)
            uncovered = approved_request_coverage_findings(view, project_id)
            if uncovered:
                errs.append("the APPROVED specification does not cover the accepted request yet, so no design can be "
                            "accepted (requirements must be approved or the owner must resolve the part first): "
                            + "; ".join(uncovered[:8]))
            errs += DS.setting_reference_problems(view, project_id, submitted)
            proposal = self._proposal(view, project_id, submitted, cur, extracted, by, run_id, task_id)
            # FR-AC-08: a redesign that feedback asked for changes the decision the feedback names, and no other
            if (ad := AD.scope(view, project_id, task_id, cur)) is not None:
                proposal = AD.carry(ad, proposal, submitted, DS.approved_criteria(view, project_id))
            if self.architecture is not None and self.architecture.asked_for(view, project_id, task_id) \
                    and (same := self.architecture.same_as(view, project_id, proposal)):
                errs.append(f"this task asks for ANOTHER architecture, and this submission has the same interface kinds, "
                            f"signatures, events and responsibilities as the design {same} the project already has: "
                            "decompose the product differently (names and wording do not make a different design)")
            replaced = ((thaw(cur.data).get("compiled") or {}).get("proposal") or {}) if cur is not None else {}
            withdrawn = DS.said_then_withdrawn(view, project_id, said_by_proposal(proposal, said),         # V-RCA-02: the reviewer sees it
                                               replaced=said_by_proposal(replaced))
        if errs:
            refuse(errs)
        return self._store(project_id, proposal, cur, submitted_by=by, submission_digest=digest, idempotency_key=idempotency_key,
                           submission=True, adaptation=ad, refuse=refuse, refusal=refusal, withdrawn=withdrawn)

    def _extract(self, pid: str, submitted: Mapping[str, Any], repo: Any) -> tuple[str | None, dict[str, dict[str, Any]]]:
        """(the accepted request, `extract` of every source the submission names by `_claim`): read before the view the design is made in
        is opened."""
        with self.engine.store.read() as u:
            text = accepted_request_text(ReadView(u), pid)
        reader, files = SourceReader(), {}

        def tracked(path: str) -> bytes | None:
            if path not in files:
                files[path] = repo.baseline_file(path) if repo is not None else None
            return files[path]
        return text, {_claim(s): extract(s, text, tracked, reader) for n in submitted.get("nodes") or () for s in n.get("sources") or ()}

    def source_texts(self, project_id: str) -> list[tuple[str, str, Reading]]:
        """Never called while a store transaction is open. (file, modality, reading) of every document, table, specification and text file an APPROVED requirement cites: what a DESIGN
        task is shown, and the text its extraction is looked for in. The reading says what was left out and why it is not certain; a file
        the repository baseline does not hold, or of a kind nothing here reads, has no text and the reason."""
        repo = self.repository_of(project_id)
        with self.engine.store.read() as u:
            cited = cited_files(ReadView(u), project_id, (*ATTACHMENTS, *SPECS, *TEXTS))
        out, reader = [], SourceReader()
        for f in cited:
            body, kind = repo.baseline_file(f) if repo is not None else None, suffix(f)
            file = reader(f, body, spec=kind in SPECS) if body is not None else None
            got = file.reading if file is not None else Reading(None, (NOT_HELD,))
            modality = "PDF" if kind == ".pdf" else "TABLE" if kind in TABLES else "TEXT" if kind in TEXTS else "IMAGE"
            if kind in SPECS:
                modality = "TEXT" if file is None or file.document is None else "API_SPEC"
                got = got if modality == "TEXT" else Reading(got.text, tuple(dict.fromkeys(got.doubts + file.spec_doubts)))
            out.append((f, modality, got))
        return out

    @staticmethod
    def _proposal(view, pid, submitted, cur, extracted, by, run_id, task_id) -> dict[str, Any]:
        effects: dict[str, set[str]] = {}
        for o in submitted.get("test_obligations") or ():
            for x in ((o.get("contract") or {}).get("expected") or {}).get("side_effects") or ():
                for c in o.get("criteria") or ():
                    effects.setdefault(c, set()).add(str(x))
        behaviour = {}
        for o in submitted.get("test_obligations") or ():
            k = o.get("contract") or {}
            say = {"state_changes": list((k.get("expected") or {}).get("state_changes") or ()), "sequence": list(k.get("sequence") or ())}
            for c in o.get("criteria") or () if o.get("tier") == 2 and (say["state_changes"] or submitted_steps(
                    say, submitted["interfaces"])) else ():
                known = behaviour.setdefault(c, {"state_changes": [], "sequence": []})
                if not known["state_changes"] and say["state_changes"]:
                    known.update(state_changes=say["state_changes"], sequence=say["sequence"] + known["sequence"])
                else:
                    known["sequence"] = known["sequence"] + submitted_steps(say, submitted["interfaces"])
        interfaces = [copy.deepcopy(dict(i)) for i in submitted["interfaces"]]
        for i in interfaces:
            i.pop("verification", None)
            i.update(reuse={"decision": "NEW"}, status="PROPOSED", requirement_nodes=[])
        # C10.5: the payload the design states in its events[] is the one of every producer and consumer whose signature states none; an
        # EVENT_MESSAGE of that name says it for all of them
        messages = {(i.get("signature") or {}).get("name") or i.get("name") for i in interfaces if i["kind"] == "EVENT_MESSAGE" and (i.get("signature") or {}).get("payload_schema")}
        payloads: dict[str, list[Any]] = {}
        for e in submitted.get("events") or ():
            if "payload_schema" in e and e["payload_schema"] not in payloads.setdefault(e.get("name"), []):
                payloads[e["name"]].append(e["payload_schema"])
        for i in interfaces:
            sig, own = i.get("signature") or {}, event_schemas(i)
            mine = {e: payloads[e][0] for e in (*(i.get("produces") or ()), *(i.get("consumes") or ())) if len(payloads.get(e, ())) == 1 and e not in own and e not in messages}
            if mine and (own or not sig.get("event_schemas")):                       # one of another form is the author's to correct
                i["signature"] = {**sig, "event_schemas": {**own, **mine}}
        sources = resolve_sources(view, pid, submitted.get("nodes") or (), extracted)
        # C10.4 on structured sources: an operation or message of a specification the controller read itself, whose name
        # a criterion uses, is an interface of the design even when the planner left it out (deterministic, no model)
        reqs = {r.entity_id: thaw(r.data) for r in view.projections("requirement")}
        ids, found = {i["id"] for i in interfaces}, {}
        prof = PROFILES.get(str(submitted.get("domain_profile")))
        for rid, srcs in sources.items():
            if prof is None or not any("document" in s for s in srcs):
                continue
            g = requirement_graph([{**reqs[rid], "id": rid, "state": "APPROVED",
                                    "version": reqs[rid].get("version", 1)}], {rid: srcs})
            for i in SpecSynthesizer().synthesize(next(iter(g.nodes.values())), [], prof):
                if (same := found.get(i["id"])) is not None and same["signature"] != i["signature"]:       # another file names another thing so
                    i = dict(i, id=f"{i['id'][:54]}-{record_digest({'signature': i['signature']})[-8:].upper()}")
                if i["id"] not in ids:
                    ids.add(i["id"])
                    found[i["id"]] = dict(i, requirement_nodes=[])
                    interfaces.append(found[i["id"]])
                elif i["id"] in found:                       # the same operation answers a criterion of another requirement too
                    found[i["id"]]["realises"] = sorted({*found[i["id"]]["realises"], *i["realises"]})
        # a requirement version the project already designed and this submission says nothing about keeps its interfaces
        covered = {c for i in interfaces for c in i.get("realises") or ()}
        old = thaw(cur.data) if cur is not None else {}
        prev = {(n["requirement"]["id"], n["requirement"]["version"])
                for n in (old.get("content") or {}).get("nodes") or () if n.get("design_state") == "DESIGNED"} \
            if old.get("compiled") else set()
        versions = DS.approved_requirement_versions(view, pid)
        for i in (old.get("compiled") or {}).get("proposal", {}).get("interfaces") or ():
            keep = [c for c in i["realises"] if c not in covered
                    and (r := c.rsplit(".", 1)[0], versions.get(c.rsplit(".", 1)[0])) in prev
                    and not any(x.startswith(r[0] + ".") for x in covered)]
            if keep and i["id"] not in ids:
                interfaces.append(dict(copy.deepcopy(i), realises=keep))
        # C10.19: the declarations of this submission, and those of the criteria an earlier design keeps
        modes = [dict(m) for m in submitted.get("realisation_modes") or ()]
        kept = {c for i in interfaces for c in i["realises"]} - covered
        before = (old.get("compiled") or {}).get("proposal", {})
        modes += [dict(m) for m in before.get("realisation_modes") or ()
                  if m["criterion"] in kept and m["criterion"] not in {x["criterion"] for x in modes}]
        for c in kept:                                       # what the earlier design said they do stays with them too
            if c not in effects and (before.get("side_effects") or {}).get(c):
                effects[c] = set(before["side_effects"][c])
            if c not in behaviour and (before.get("behaviour") or {}).get(c):
                behaviour[c] = copy.deepcopy(before["behaviour"][c])
        return {"interfaces": interfaces, "domain_profile": submitted.get("domain_profile"),
                "configuration": copy.deepcopy(list(submitted.get("configuration") or ())),
                **({"realisation_modes": modes} if modes else {}),
                "side_effects": {c: sorted(v) for c, v in sorted(effects.items())},
                **({"behaviour": {c: behaviour[c] for c in sorted(behaviour)}} if behaviour else {}),
                "sources": {rid: [{k: v for k, v in s.items() if k != "document"} for s in srcs]
                            for rid, srcs in sources.items()},
                "produced_by": {"principal": dict(CONTROLLER), **({"run_id": run_id} if run_id else {}),
                                **({"task_id": task_id} if task_id else {})}}

    def _store(self, pid: str, proposal: Mapping[str, Any], cur: Any, *, submitted_by: Mapping[str, Any],
               submission_digest: str, idempotency_key: str, submission: bool = False,
               adaptation: Mapping[str, Any] | None = None, refuse: Callable[..., None] | None = None, refusal: str = "",
               withdrawn: Sequence[Mapping[str, Any]] = ()) -> Any:
        from asmh.verify.api import validate_design_compilation
        repo, at = self.repository_of(pid), self.clock()
        at = at.replace(microsecond=at.microsecond // 1000 * 1000)
        version = 1 + (int((thaw(cur.data).get("content") or {}).get("version") or cur.version) if cur is not None else 0)
        specs, blind, versions = read_specs(repo), {}, {}
        with self.engine.store.read() as u:
            view = ReadView(u)
            cat = build_catalogue(view, pid, repo, specs)
            res, errs = compile_proposal(view, pid, proposal, cat["entries"], version=version, at=at)
            if res is not None and not errs:
                errs = list(validate_design_compilation(res.compilation)) or DS.configuration_problems(res.compilation, phase=2)
                # an undecided ALTERNATIVE is no error of the author: P07 keeps it closed until its review (C10.19)
                cov = derive_coverage(res.compilation, DS.approved_criteria(view, pid), alternatives_approved=True, phase=2)
                errs += [f"{k}: {v}" for k, v in cov.items() if v and k not in ("verdict", "unresolved_low_confidence")]
                # a design no verifier route can observe is the owner's question whatever its obligations state (CR-0022)
                if submission:
                    errs += avoidable_gaps(res.compilation, DS.approved_criterion_texts(view, pid), self.timing_of(pid))
                    blind = {} if errs else unobservable(res.compilation, DS.approved_criterion_texts(view, pid), self.timing_of(pid))
                if submission and not DS.capability_gaps(res.compilation, criteria_texts=DS.approved_criterion_texts(view, pid),
                                                         phase=2, timing=self.timing_of(pid)):
                    errs += unstated_behaviour(res.compilation)
                if submission and adaptation is not None:
                    errs += adaptation_problems(adaptation["old"], res.compilation, adaptation["decisions"])
            versions = {p.entity_id: int(p.data.get("version", p.version)) for p in view.projections("requirement") if p.data.get("project_id") == pid}
            risk, project = self._risk(view, pid), view.projection("project", pid)
            settled = project is not None and project.state in AD.SETTLED
            if settled:
                force = AD.in_force(view, pid)       # an altered record of the design in force: no design may replace it
                # another architecture to compare (SR-25), or a version of a design that is not in force itself, replaces nothing yet
                settled = (force is None or cur is None or (force["id"], force["version"]) == (cur.entity_id, cur.version)) and not (
                    submission and self.architecture is not None
                    and self.architecture.asked_for(view, pid, proposal["produced_by"].get("task_id")))
        if submission and not errs and (told := self._first_gap(pid, blind, versions, submission_digest, refusal)):
            errs = told
        if errs and refuse is not None:
            refuse(errs)
        if errs:
            raise ValidationError("; ".join(errs))
        cat_ref = self._put_catalogue(pid, cat)
        data = {"project_id": pid, "content": res.compilation, "submitted_by": dict(submitted_by),
                **({"said_then_withdrawn": [dict(w) for w in withdrawn]} if withdrawn else {}),
                "compiled": {"proposal": dict(proposal), "submission_digest": submission_digest, "catalogue": cat_ref,
                             "reuse_decisions": res.reuse_decisions, "pending_reviews": res.pending_reviews,
                             **({"adaptation": AD.stored(adaptation) if submission else dict(adaptation)} if adaptation else {})}}
        if cur is not None and (risk in DS.HIGH_RISK or declares_alternative(thaw(cur.data).get("content"))
                                or declares_alternative(res.compilation)) and \
                (thaw(cur.data).get("compiled") or {}).get("submission_digest") not in (None, submission_digest):
            self._retain(pid, cur)               # SR-25: the earlier alternative stays comparable
        before = thaw(cur.data).get("content") if cur is not None else None

        def then(ctx) -> None:                   # C03.4: what rests on a contract this design replaces goes with it (T20)
            AD.settle(ctx, pid, ctx.view.projection(f"record:{DESIGN}", ctx.entity_id), before)
        return self.engine.put_record(DESIGN, cur.entity_id if cur is not None else new_id("art"), data, project_id=pid,
                                      actor=CONTROLLER, idempotency_key=idempotency_key,
                                      expected_version=cur.version if cur is not None else 0,
                                      **({"then": then} if settled else {}))

    def _first_gap(self, pid: str, blind: Mapping[str, Sequence[str]], versions: Mapping[str, int], submission_digest: str, refusal: str) -> list[str]:
        """CR-0090: a criterion no verifier route can observe goes back to the author once per version of its requirement, recorded before
        the author is told; the next design that still has it is taken and the owner is asked (CR-0022 condition 12). The criterion itself
        is approved text: no design can change it or leave it out (P07's coverage). `refusal`: this submission's own; said again after a stop
        lost the answer, it is told again."""
        out = []
        for c, why in sorted(blind.items()):
            v = versions.get(c.split(".")[0])
            # other names or words than before are another question (E07: "from OPEN" explained, then "from RATES"); at most three per criterion
            words = sorted({x.lower() for w in why if getattr(w, "code", None) in DS.UNSAID for x in getattr(w, "said", ())})
            with self.engine.store.read() as u:
                asked = sorted(p.entity_id for p in u.projections.list(f"record:{GAP_ATTEMPT}") if p.data.get("project_id") == pid
                               and p.data.get("criterion") == c and p.data.get("requirement_version") == v)
                rid = _stable(GAP_ATTEMPT, pid, c, str(v), *words)
                known = u.projections.get(f"record:{GAP_ATTEMPT}", rid)
            if known is None and words and len(asked) >= MAX_WORD_QUESTIONS:
                continue
            if known is None or (refusal and known.data.get("refusal") == refusal):
                self._put(GAP_ATTEMPT, rid, {"criterion": c, "requirement_version": v, "why": [str(w)[:500] for w in why[:5]],
                                             "submission_digest": submission_digest, "refusal": refusal}, pid, CONTROLLER)
                if unsaid := [str(w) for w in why if getattr(w, "code", None) in DS.UNSAID]:      # the author wrote it, so it can say it (V-TCC-01)
                    out.append(f"{c}: {'; '.join(unsaid)} (correct this in your design and submit it "
                               f"again. If nobody can say it for certain, submit it as it is {AGAIN})")
                    continue
                out.append(f"{c}: no verifier route can observe it: {str(why[0])[:400]}. Try once to show the SAME criterion, with every word and value of "
                           "it, through an interface a route reaches (an HTTP operation, a command, a protocol message, a library call). Never leave "
                           "the criterion out or show less than it says. If the product has no such interface, submit this design again as it is "
                           f"{AGAIN}")
        return out

    def _put_catalogue(self, pid: str, cat: Mapping[str, Any]) -> dict[str, Any]:
        dig = record_digest(dict(cat))
        rid = _stable(CATALOGUE, pid, dig)
        self._put(CATALOGUE, rid, dict(cat), pid, CONTROLLER)
        return {"id": rid, "digest": dig, "commit": cat["commit"], "status": cat["status"]}

    def _put(self, record_type: str, rid: str, data: Mapping[str, Any], pid: str, actor: Mapping[str, str]) -> bool:
        """One versioned controller record; nothing is written when its content is already this one."""
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{record_type}", rid)
        if prior is not None and {k: v for k, v in thaw(prior.data).items() if k != "project_id"} == dict(data):
            return False
        v = prior.version if prior is not None else 0
        self.engine.put_record(record_type, rid, dict(data), project_id=pid, actor=dict(actor),
                               idempotency_key=f"{rid}:{v}:{record_digest(dict(data))}", expected_version=v)
        return True

    # -------------------------------------------------------------------------------------------- the controller's step
    def step(self, project_id: str) -> list[str]:
        done: list[str] = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, project_id)
            state = view.projection("project", project_id)
            ours = rec is not None and "compiled" in rec.data and \
                provenance_problem(view, DESIGN, rec.entity_id, CONTROLLER, last_only=True) is None
        if not ours:
            return done
        if state is not None and state.state == "DESIGN":
            done += self._extractions(project_id, rec)
            done += self._recompile(project_id, rec)
            done += self.architecture.step(project_id) if self.architecture is not None else []
            done += self._coverage(project_id)
        elif state is not None and state.state in AD.SETTLED:
            done += self._settled(project_id, rec)
            with self.engine.store.read() as u:
                open_ = self.unaccepted(ReadView(u), project_id, rec)
            if open_:                                # a design made after P07 gets what P07 would ask for, where the project is
                done += self._extractions(project_id, rec)
                done += self._recompile(project_id, rec, catalogue=False)
                done += self.architecture.step(project_id) if self.architecture is not None else []
                done += self._coverage(project_id)
                done += self._accept(project_id)
        return done + self._implementation(project_id)

    def _settled(self, pid: str, rec: Any) -> list[str]:
        """The design in force of a project that left the design stage before this record existed. Nothing is fanned out: what the
        earlier implementation worked from is not on record, and `review_pending` still judges it."""
        try:
            with self.engine.store.read() as u:
                if AD.in_force(ReadView(u), pid) is not None:
                    return []
        except ValidationError as e:
            return [f"the design in force is refused: {e}"]
        self.engine.put_record(AD.IN_FORCE, _stable(AD.IN_FORCE, pid), {"id": rec.entity_id, "version": rec.version, "digest":
                               design_record_digest(rec.data)}, project_id=pid, actor=CONTROLLER, expected_version=0,
                               idempotency_key=f"in-force:{rec.entity_id}:{rec.version}")
        return ["design in force recorded"]

    def _accept(self, pid: str) -> list[str]:
        """The current design of a settled project, once nothing P07 would wait for is open, is the one the implementation works
        from; one that a selection put in its place (SR-25) brings the fan-out with it only now."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, pid)
            try:
                prior = AD.in_force(view, pid)
            except ValidationError:
                return []                                # `_settled` said so
            if prior is None or not self.unaccepted(view, pid, rec) or self.review_pending(view, pid) is not None:
                return []
        moved = (prior["id"], prior["version"]) != (rec.entity_id, rec.version)
        try:
            self.engine.put_record(AD.IN_FORCE, _stable(AD.IN_FORCE, pid), {
                "id": rec.entity_id, "version": rec.version, "digest": design_record_digest(rec.data), "accepted": True}, project_id=pid,
                actor=CONTROLLER, expected_version=prior["record_version"], idempotency_key=f"accepted:{rec.entity_id}:{rec.version}",
                then=(lambda ctx: AD.fan_out(ctx, pid, prior["content"], thaw(rec.data)["content"])) if moved else None)
        except Conflict:
            return []                                    # another design came first: the next step reads it
        return [f"design accepted {rec.entity_id} v{rec.version}"]

    def unaccepted(self, view: Any, pid: str, rec: Any) -> bool:
        """Past the design stage: the current design was made after P07 and is not accepted yet, or the review of its ALTERNATIVE lapsed
        while builds are still planned on it (C10.19 counts a live review only)."""
        p = view.projection("project", pid)
        if p is None or p.state not in AD.SETTLED or rec is None or "compiled" not in rec.data:
            return False
        try:
            force = AD.in_force(view, pid)
        except ValidationError:
            force = None
        if force is None or not force["accepted"] or (force["id"], force["version"]) != (rec.entity_id, rec.version):
            return True
        comp = thaw(rec.data)["content"]
        return p.state == "IMPLEMENTATION" and declares_alternative(comp) and not self.alternatives_approved(
            view, pid, rec, comp, DS.approved_criteria(view, pid))

    def left_design(self, ctx: Any) -> None:
        """P07, in its own transaction (ProjectLifecycle): the design it accepted is the one the implementation works from now."""
        rec = current_design_record(ctx.view, ctx.entity_id)
        if rec is not None and "compiled" in rec.data:
            AD.settle(ctx, ctx.entity_id, rec, None, accepted=True)

    def review_pending(self, view: Any, project_id: str) -> str | None:
        """Past the design stage, why nothing may be planned on a current design P07 has not judged: what P07 waits for and a design can
        be stored without. Each of them has its actor in `step` or in the design stage controller's step: the owner answers what a
        source says; a route exists for every obligation, or the owner decides; SR-25 selected exactly this design and an architect
        reviewed that (FR-AC-08); and the independent reviewer granted this design: P07 needs the architecture checks, which are
        registered on that REVIEW alone, and SR-27 needs it where the compatibility of an adapted interface is UNKNOWN or BREAKING."""
        rec, p = current_design_record(view, project_id), view.projection("project", project_id)
        if p is not None and p.state == "DESIGN" and view.projection(f"record:{AD.IN_FORCE}", _stable(AD.IN_FORCE, project_id)) is not None:
            return "the project returned to its design stage (P09): P07 judges the new design before anything is planned on it"
        if not self.unaccepted(view, project_id, rec):
            return None
        d = thaw(rec.data)
        comp, crit = d["content"], DS.approved_criteria(view, project_id)
        if asked := comp.get("low_confidence_extractions"):
            return f"the design waits for the owner's answer about {', '.join(sorted({x['source_id'] for x in asked}))}"
        if gaps := self._gaps(view, project_id, comp):
            return "verifier capability gap, escalated to the owner (CR-0022 condition 12): " + "; ".join(gaps[:4])
        if self.architecture is not None and self.architecture.required(view, project_id, rec) and not DS.DesignStagePredicates(
                clock=self.clock, compiler=self).alternatives_approved(view, project_id, rec, comp, crit):
            return "the design waits for a reviewed architecture selection of exactly this compilation (SR-25, FR-AC-08)"
        if DS.granted_on(view, project_id, "REVIEW", rec.entity_id, design_record_digest(rec.data), self.clock()) is not None:
            return None
        rows = sorted({f"{r['interface']} adapts {r['adapts']}" for r in d["compiled"].get("pending_reviews") or ()})
        return "the design waits for a GRANTED REVIEW of exactly this version" + (
            f"; the compatibility of adapted interfaces is not decided (SR-27): {', '.join(rows)}" if rows else "")

    def _gaps(self, view: Any, pid: str, comp: Mapping[str, Any]) -> list[str]:
        """Obligations no verifier route can observe; none of a design of other requirement versions (its change replaces it)."""
        return [] if DS.requirement_version_problems(view, pid, comp) else DS.capability_gaps(
            comp, criteria_texts=DS.approved_criterion_texts(view, pid), phase=2, timing=self.timing_of(pid))

    def _open_sources(self, pid: str, rec: Any) -> list[tuple[str, dict, dict]]:
        """(extraction id, requirement ref, source) of every source of the record that is still a question of it."""
        d = thaw(rec.data)
        req = {n["requirement"]["id"]: n["requirement"] for n in d["content"]["nodes"]}
        asked = {x["question"] for x in d["content"]["low_confidence_extractions"]}
        return [(extraction_id(pid, req[rid], s), req[rid], s) for rid, v in d["compiled"]["proposal"]["sources"].items()
                if rid in req for s in v if extraction_question(s, req[rid]) in asked]

    def _extractions(self, pid: str, rec: Any) -> list[str]:
        done = []
        for xid, req, s in self._open_sources(pid, rec):
            self._put(DS.SOURCE_EXTRACTION, xid, {"source_id": s["source_id"], "modality": s["modality"],
                                        "extraction": s.get("extraction", ""), "confidence": s["confidence"],
                                        "requirement": dict(req), "question": extraction_question(s, req)}, pid, CONTROLLER)
            with self.engine.store.read() as u:
                view, now = ReadView(u), self.clock()
                dig = DS.content_digest(view.projection(f"record:{EXTRACTION}", xid).data)
                asks = self._asks(view, pid, xid, dig)
                granted = DS.granted_on(view, pid, "REVIEW", xid, dig, now)
                owner = granted if granted and view.projection("approval", granted).data.get(
                    "required_role") == "owner" else None
            if owner:
                if self._put(CONFIRMATION, _stable(CONFIRMATION, xid),
                             {"extraction": xid, "extraction_digest": dig, "approval": owner}, pid, CONTROLLER):
                    done.append(f"extraction confirmed by the owner {s['source_id']}")
            elif len(asks) < MAX_EXTRACTION_ASKS and not self._waiting(asks, now):
                self.approvals.request(project_id=pid, kind="REVIEW", subject=("artifact", xid),
                                       scope={"action": "approve.REVIEW", "target": f"artifact/{xid}"},
                                       binds={"artifact_digests": [dig]}, requested_by=dict(CONTROLLER),
                                       required_role="owner", idempotency_key=f"extraction:{xid}:{dig}:{len(asks)}")
                done.append(f"extraction question to the owner {s['source_id']}")
        return done

    @staticmethod
    def _asks(view: Any, pid: str, xid: str, dig: str) -> list:
        return [a for a in view.projections("approval") if a.data.get("project_id") == pid
                and (a.data.get("subject") or {}).get("id") == xid
                and dig in ((a.data.get("binds") or {}).get("artifact_digests") or ())]

    @staticmethod
    def _waiting(asks: Iterable[Any], now: datetime) -> bool:
        """The question is with the owner, or was answered no (a denied reading is not asked again: the design REVIEW
        then sees the open extraction and the planner's bounded rework revises it)."""
        return any(a.state == "DENIED" or (a.state in ("REQUESTED", "GRANTED") and
                                           DS._parse(a.data["expires_at"]) > now) for a in asks)

    def awaiting_owner(self, view: Any, project_id: str, rec: Any) -> bool:
        """Whether the design's REVIEW request should wait: an extraction question is still with the owner (its answer
        makes a new version, so a review now would review a version that cannot be the final one), or the architecture
        is not selected yet (SR-25: another design may take its place)."""
        return self.awaiting_sources(view, project_id, rec) or (
            self.architecture is not None and "compiled" in rec.data
            and self.architecture.pending(view, project_id, rec))

    def unsettled(self, view: Any, project_id: str, rec: Any) -> str | None:
        """The same question for the protected-test orders, while the project is in DESIGN or its design is not accepted yet."""
        p = view.projection("project", project_id)
        return "the design waits for the owner's extraction answers or the architecture selection (SR-25)" \
            if p is not None and (p.state == "DESIGN" or self.unaccepted(view, project_id, rec)) \
            and self.awaiting_owner(view, project_id, rec) else None

    def refused_sources(self, view: Any, project_id: str, rec: Any) -> tuple[str, list[str]] | None:
        """(the last ask, the questions) when the owner refused a reading or let every ask of it lapse: nobody is asked any more, and P07
        accepts no design with an open extraction, whoever reviews it. The author revises it, within the stage's rework bound."""
        p = view.projection("project", project_id)
        if p is None or rec is None or "compiled" not in rec.data or not (p.state == "DESIGN" or self.unaccepted(view, project_id, rec)) \
                or not (rows := self._open_sources(project_id, rec)) or self.awaiting_sources(view, project_id, rec):
            return None
        asks = [a for x, _r, _s in rows if (e := view.projection(f"record:{EXTRACTION}", x)) is not None
                for a in self._asks(view, project_id, x, DS.content_digest(e.data))]
        return (max(asks, key=lambda a: (a.state == "DENIED", a.last_seq)).entity_id, sorted(extraction_question(s, r) for _x, r, s in rows)) if asks else None

    def awaiting_sources(self, view: Any, project_id: str, rec: Any) -> bool:
        if "compiled" not in rec.data:
            return False
        now = self.clock()
        for xid, req, s in self._open_sources(project_id, rec):
            p = view.projection(f"record:{EXTRACTION}", xid)
            asks = self._asks(view, project_id, xid, DS.content_digest(p.data)) if p is not None else []
            if not any(a.state == "DENIED" for a in asks) and (self._waiting(asks, now) or len(asks) < MAX_EXTRACTION_ASKS):
                return True
        return False

    def _recompile(self, pid: str, rec: Any, *, catalogue: bool = True) -> list[str]:
        """Compile the stored proposal again when a confirmation arrived or (`catalogue`) the project's catalogue changed (its index
        became usable, or the baseline moved: past the design stage every merge moves it). Requirement changes are the planner's: P07
        names them."""
        d, repo = thaw(rec.data), self.repository_of(pid)
        specs = read_specs(repo)
        with self.engine.store.read() as u:
            view = ReadView(u)
            confirmed = any(confirmation(view, pid, x) for x, _r, _s in self._open_sources(pid, rec))
            cat = build_catalogue(view, pid, repo, specs)
            stale = DS.requirement_version_problems(view, pid, d["content"])
        dig = record_digest(cat)
        if stale or not (confirmed or catalogue and dig != d["compiled"]["catalogue"]["digest"]):
            return []
        try:
            new = self._store(pid, d["compiled"]["proposal"], rec, submitted_by=d["submitted_by"],
                              submission_digest=d["compiled"]["submission_digest"], adaptation=d["compiled"].get("adaptation"),
                              withdrawn=d.get("said_then_withdrawn") or (),
                              idempotency_key=f"recompile:{rec.entity_id}:{rec.version}:{dig}")
        except Conflict:
            return []                                            # a newer submission won: the next step reads it
        except ValidationError as e:
            return [f"design not compiled again: {e}"[:400]]      # P07 keeps refusing the record as it is
        return [f"design compiled again {new.entity_id} v{new.version}"]

    def _coverage(self, pid: str) -> list[str]:
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, pid)
            comp, _why = DS.compilation_of(rec)
            crit = DS.approved_criteria(view, pid)
            rid = _stable(COVERAGE, pid, rec.entity_id)
            prior = view.projection(f"record:{COVERAGE}", rid)
            alt = self.alternatives_approved(view, pid, rec, comp, crit) if comp is not None and crit else False
            if comp is None or not crit or (prior is not None and self._report_problem(view, pid, rec, comp, crit,
                                                                                      alt, verdict=False) is None):
                return []
        report, findings = coverage_report(comp, crit, phase=2, project_id=pid, version=prior.version + 1 if prior else 1,
                                           compilation_ref={"artifact_id": rec.entity_id, "digest": record_digest(comp)},
                                           alternatives_approved=alt, now=self.clock())
        k5().validate("artifacts/design-coverage-report.schema.json", report)
        self._put(COVERAGE, rid, {"report": report, "findings": findings}, pid, VERIFICATION_CONTROLLER)
        return [f"design coverage {report['verdict']}"]

    def _implementation(self, pid: str) -> list[str]:
        """C10.13, SR-08: the implementation state of each interface and node of the current design, derived from
        VALIDATED implements links into the interface version in force and CURRENT signed PASS evidence per obligation."""
        if self.trace_versions is None:
            return []
        from asmh.thread.api import observed_observations
        rid = _stable(IMPLEMENTATION, pid)
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, pid)
            comp, _ = DS.compilation_of(rec)
            if comp is None:
                return []
            cur = self.trace_versions(view, pid)
            links = {p.entity_id: thaw(p.data) for p in _records(view, "trace_link", pid)}
            evidence = {eid: {"obligation_id": o.get("obligation_id"), "outcome": "PASS", "current": True, "signed": True}
                        for (eid, _commit), o in observed_observations(view, pid).items() if cur("EVIDENCE", eid)}
            merged = {c for p in _records(view, "verified_baseline", pid) for c in (p.data.get("commit"),
                                                                                   p.data.get("verified_commit")) if c}
            busy = {c for t in view.projections("task") if t.data.get("project_id") == pid
                    and t.data.get("kind") in ("IMPLEMENTATION", "REPAIR") and t.state in ("LEASED", "RUNNING", "VERIFYING")
                    for c in t.data.get("acceptance_criteria_refs") or ()}
            prior = view.projection(f"record:{IMPLEMENTATION}", rid)
            old = thaw(prior.data) if prior is not None else {}
        states, defs = {}, dict(old.get("definitions") or {})
        for i in comp["interfaces"]:
            v = cur("INTERFACE", i["id"])
            into = [x for x in links.values() if x["edge"] == "implements" and x["to"]["id"] == i["id"]
                    and str(x["to"].get("version")) == str(v)]
            states[i["id"]] = derive_implementation_state(
                i["id"], v, links, evidence, [o["id"] for o in comp["test_obligations"] if i["id"] in o["interfaces"]],
                in_progress=bool(busy & set(i["realises"])),
                integrated=any(x["from"]["type"] == "COMMIT" and x["from"]["id"] in merged for x in into))
            if STATES.index(states[i["id"]]) >= STATES.index("IMPLEMENTED"):
                defs[i["id"]] = i
        nodes = {n["id"]: min((states[i["id"]] for i in comp["interfaces"] if n["id"] in i["requirement_nodes"]),
                              key=STATES.index, default="NOT_STARTED") for n in comp["nodes"]}
        changed = self._put(IMPLEMENTATION, rid, {"design": rec.entity_id, "design_digest": design_record_digest(rec.data),
                                                  "interfaces": states, "nodes": nodes, "definitions": defs}, pid,
                            CONTROLLER)
        return ["implementation state derived"] if changed and (old.get("interfaces") != states) else []

    # -------------------------------------------------------------------------------------------- P07
    def problem(self, view: Any, project_id: str, rec: Any, now: datetime) -> str | None:
        """Why the current design record is not a compilation the design stage may leave with (None: it is)."""
        d = thaw(rec.data)
        if not isinstance(d.get("compiled"), dict):
            return "the current design record was not produced by the design compiler (a manual or agent-written record)"
        if why := provenance_problem(view, DESIGN, rec.entity_id, CONTROLLER, last_only=True):
            return why
        cref = d["compiled"].get("catalogue") or {}
        cp = view.projection(f"record:{CATALOGUE}", str(cref.get("id")))
        if cp is None or provenance_problem(view, CATALOGUE, cp.entity_id, CONTROLLER) or \
                DS.content_digest(cp.data) != cref.get("digest") or cp.data.get("project_id") != project_id:
            return "the design's reuse catalogue is missing or altered"
        cat = thaw(cp.data)
        if cat.get("status") != "CURRENT":
            return f"the project's reuse catalogue is not available: {cat.get('reason')}"
        if cat.get("commit") != (current_baseline(view, project_id) or {}).get("commit"):
            return "the design was compiled against another baseline of the repository"
        content = d["content"]
        try:
            res, errs = compile_proposal(view, project_id, d["compiled"]["proposal"], cat["entries"],
                                         version=content["version"], at=DS._parse(content["created_at"]))
        except (KeyError, TypeError, ValueError, AsmhError) as e:
            return f"the design's stored proposal is unreadable ({type(e).__name__}: {e})"
        if errs or res is None:
            return "the design does not compile now: " + "; ".join(errs[:8])
        if record_digest(res.compilation) != record_digest(content) or \
                res.pending_reviews != d["compiled"].get("pending_reviews"):
            return "the design record differs from the compiler's output for its proposal and the current requirements"
        if res.pending_reviews and DS.granted_on(view, project_id, "REVIEW", rec.entity_id,
                                                 design_record_digest(rec.data), now) is None:
            return ("adapted interfaces whose compatibility is not decided wait for a REVIEW of this design (SR-27): "
                    + ", ".join(sorted({f"{p['interface']} adapts {p['adapts']}" for p in res.pending_reviews})))
        crit = DS.approved_criteria(view, project_id)
        return self._report_problem(view, project_id, rec, content, crit,
                                    self.alternatives_approved(view, project_id, rec, content, crit, now))

    def alternatives_approved(self, view: Any, project_id: str, rec: Any, comp: Mapping[str, Any],
                              criteria: Iterable[str], now: datetime | None = None) -> bool:
        """The one rule of design_stage.DesignStagePredicates.alternatives_approved, for the controller's own report."""
        return declares_alternative(comp) and DS.DesignStagePredicates(
            clock=(lambda: now) if now is not None else self.clock, compiler=self).alternatives_approved(
            view, project_id, rec, comp, criteria)

    @staticmethod
    def _report_problem(view, pid, rec, comp, criteria, alt: bool = False, *, verdict: bool = True) -> str | None:
        rid = _stable(COVERAGE, pid, rec.entity_id)
        p = view.projection(f"record:{COVERAGE}", rid)
        if p is None or p.data.get("project_id") != pid:
            return "no controller coverage report of the current design (SR-01)"
        if why := provenance_problem(view, COVERAGE, rid, VERIFICATION_CONTROLLER):
            return why
        rep = {**(thaw(p.data).get("report") or {}), **(thaw(p.data).get("findings") or {})}
        if (rep.get("compilation") or {}).get("digest") != record_digest(comp) \
                or rep["compilation"].get("artifact_id") != rec.entity_id:
            return "the controller's coverage report is of another version of the design"
        bad = check_submitted_report(rep, comp, criteria, alt, phase=2)
        if bad or rep.get("verdict") != derive_coverage(comp, criteria, alt, phase=2)["verdict"]:
            return "the coverage report is stale: " + "; ".join(bad[:4] or ["verdict"])
        return f"design coverage is {rep['verdict']}" if verdict and rep.get("verdict") != "COMPLETE" else None

    # -------------------------------------------------------------------------------------------- SR-25 (C10.12)
    @staticmethod
    def _risk(view: Any, pid: str) -> Any:
        p = view.projection("project", pid)
        return None if p is None else p.data.get("risk_class", "LOW")

    def _retain(self, pid: str, rec: Any) -> str:
        """The design record's current version as an alternative of its own (superseded: never the current design)."""
        rid = _stable(DESIGN, pid, "alternative", design_record_digest(rec.data))
        self._put(DESIGN, rid, {**{k: v for k, v in thaw(rec.data).items() if k != "project_id"}, "superseded": True},
                  pid, CONTROLLER)
        return rid

    @staticmethod
    def defines(view: Any, pid: str, interface: Mapping[str, Any]) -> bool:
        """Whether a retained design of the project (controller-written) defines exactly this interface: a contract copied
        from it describes that alternative, it asks for no change of the design in force."""
        dig = record_digest(dict(interface))
        return any(p.data.get("superseded") and provenance_problem(view, DESIGN, p.entity_id, CONTROLLER) is None
                   and any(record_digest(i) == dig for i in thaw(p.data)["content"]["interfaces"])
                   for p in _records(view, DESIGN, pid))

    def alternatives(self, project_id: str) -> list[dict[str, Any]]:
        """The designs an SR-25 comparison can name: the current one and the retained earlier submissions."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            return [{"id": p.entity_id, "current": not p.data.get("superseded"),
                     "submitted_by": thaw(p.data).get("submitted_by"),
                     "interfaces": [i["id"] for i in thaw(p.data)["content"]["interfaces"]]}
                    for p in _records(view, DESIGN, project_id) if "compiled" in p.data]

    def freeze_basis(self, project_id: str, constraints: Iterable[Mapping[str, Any]], *,
                     weights: Mapping[str, float] | None = None, quality_targets: Mapping[str, Any] | None = None) -> str:
        """C10.12 step 1: ONE current basis of the project, over the criteria approved now."""
        with self.engine.store.read() as u:
            crit = DS.approved_criteria(ReadView(u), project_id)
        if not crit:
            raise ValidationError("SR-25: no APPROVED criteria to freeze")
        rid = _stable(BASIS, project_id)
        self._put(BASIS, rid, freeze_basis(list(constraints), crit, weights, quality_targets), project_id, CONTROLLER)
        return rid

    def record_feasibility(self, project_id: str, constraint_id: str, design_id: str, outcome: str, method: str) -> str:
        """A controller-observed check of one constraint on one alternative; anything but PASS is FAIL. A later check of
        the same constraint and design is the one in force."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            basis = self._basis(view, project_id)
            comp = self._design_of(view, project_id, design_id)
            n = len(_records(view, FEASIBILITY, project_id))
        chk = feasibility_check(basis, constraint_id, outcome, method, comp)
        rid = _stable(FEASIBILITY, project_id, record_digest(chk), str(n))
        self._put(FEASIBILITY, rid, chk, project_id, CONTROLLER)
        return rid

    @staticmethod
    def _basis(view: Any, pid: str) -> dict[str, Any]:
        rid = _stable(BASIS, pid)
        p = view.projection(f"record:{BASIS}", rid)
        if p is None or p.data.get("project_id") != pid:
            raise ValidationError("SR-25: no frozen architecture basis")
        if why := provenance_problem(view, BASIS, rid, CONTROLLER):
            raise ValidationError(f"SR-25: {why}")
        return {k: v for k, v in thaw(p.data).items() if k != "project_id"}

    @staticmethod
    def _design_of(view: Any, pid: str, rid: str) -> dict[str, Any]:
        p = view.projection(f"record:{DESIGN}", rid)
        if p is None or p.data.get("project_id") != pid:
            raise ValidationError(f"SR-25: {rid} is not a design of this project")
        if why := provenance_problem(view, DESIGN, rid, CONTROLLER, last_only=True):
            raise ValidationError(f"SR-25: {why}")
        return thaw(p.data)["content"]

    @staticmethod
    def _held(view: Any, pid: str) -> HeldArtifacts:
        """What the controller holds for this project: feasibility checks it wrote, the research controller's spikes, and
        the artifacts a dimension may cite. A check another identity wrote is not held."""
        checks = [{"id": p.entity_id, "record": {k: v for k, v in thaw(p.data).items() if k != "project_id"}}
                  for p in _records(view, FEASIBILITY, pid)
                  if provenance_problem(view, FEASIBILITY, p.entity_id, CONTROLLER) is None]
        spikes = {p.entity_id: {"status": p.data.get("status"), "record": thaw(p.data).get("report") or {}}
                  for p in _records(view, "spike_report", pid)}
        other = {p.entity_id for t in (DS.RESEARCH_PLAN, DS.CLAIM_LEDGER, DS.ADR) for p in _records(view, t, pid)}
        other |= {p.entity_id for p in _records(view, "architecture_assessment", pid)
                  if provenance_problem(view, "architecture_assessment", p.entity_id, CONTROLLER) is None}
        return HeldArtifacts(checks, spikes, other)

    def _derive(self, view: Any, pid: str, alts: Iterable[Mapping[str, Any]]) -> tuple[dict, str]:
        basis = self._basis(view, pid)
        dig = record_digest(basis)
        return compare_architectures([{**a, "compilation": self._design_of(view, pid, a["design"])} for a in alts], basis,
                                     dig, dig, DS.approved_criteria(view, pid), self._held(view, pid)), dig

    def compare(self, project_id: str, alternatives: Iterable[Mapping[str, Any]], *,
                decision_ref: Mapping[str, Any]) -> dict[str, Any]:
        """C10.12 steps 2 to 5. alternatives: [{name, design (record id of `alternatives`), feasibility: [{constraint_id,
        verdict, evidence}], dimensions: [{dimension, value, evidence, method}]}]. The comparison is derived and stored
        whatever its outcome; the selected design becomes the current record; an architect's REVIEW is requested on the
        comparison. A tie or no eligible alternative selects nothing (P07 stays closed)."""
        alts = [dict(a) for a in alternatives]
        if len({a["name"] for a in alts}) != len(alts) or len({a["design"] for a in alts}) != len(alts) or len(alts) < 2:
            raise ValidationError("SR-25: a comparison needs two or more different designs with unique names")
        with self.engine.store.read() as u:
            view = ReadView(u)
            out, dig = self._derive(view, project_id, alts)
            rec = current_design_record(view, project_id)
        if out["problems"]:
            raise ValidationError("; ".join(out["problems"]))
        chosen = next((a for a in alts if out["outcome"] == "SELECTED" and a["name"] == out["selected"]), None)
        if chosen is not None and chosen["design"] != rec.entity_id:
            kept = self._retain(project_id, rec)
            with self.engine.store.read() as u:
                src = thaw(u.projections.get(f"record:{DESIGN}", chosen["design"]).data)
            self.engine.put_record(DESIGN, rec.entity_id, {k: v for k, v in src.items() if k != "superseded"},
                                   project_id=project_id, actor=CONTROLLER, expected_version=rec.version,
                                   idempotency_key=f"select:{rec.entity_id}:{rec.version}:{chosen['design']}")
            for a in alts:                       # the record ids follow the designs they named
                a["design"] = rec.entity_id if a is chosen else kept if a["design"] == rec.entity_id else a["design"]
        with self.engine.store.read() as u:
            view = ReadView(u)
            out, dig = self._derive(view, project_id, alts)      # the same derivation over what is stored now
            refs = {a["name"]: {"artifact_id": a["design"], "digest": design_record_digest(
                view.projection(f"record:{DESIGN}", a["design"]).data)} for a in alts}
            n = len(_records(view, DS.COMPARISON, project_id))
        body = {"artifact_type": "ArchitectureComparison", "schema_version": "1.0.0-draft.3", "project_id": project_id,
                "version": 1, "created_at": _iso(self.clock()), "produced_by": {"principal": dict(CONTROLLER)},
                "decision_ref": dict(decision_ref), "basis": {"artifact_id": _stable(BASIS, project_id), "digest": dig},
                "alternatives": [{**a, "compilation": refs[a["name"]]} for a in out["alternatives"]],
                "weights": out["weights"], "satisfaction": out["satisfaction"], "outcome": out["outcome"],
                **({"selected": out["selected"]} if out["selected"] else {})}
        rid = _stable(DS.COMPARISON, project_id, record_digest(body), str(n))
        p = DS.put_artifact(self.engine, DS.COMPARISON, body, project_id=project_id, actor=CONTROLLER, artifact_id=rid,
                            idempotency_key=rid)
        if out["outcome"] == "SELECTED":
            cd = DS.content_digest(p.data)
            self.approvals.request(project_id=project_id, kind="REVIEW", subject=("artifact", rid),
                                   scope={"action": "approve.REVIEW", "target": f"artifact/{rid}"},
                                   binds={"artifact_digests": [cd]}, requested_by=dict(CONTROLLER),
                                   required_role="reviewer", idempotency_key=f"review:{rid}:{cd}")
        return {"comparison": rid, "outcome": out["outcome"], "selected": out["selected"]}

    def comparison_problem(self, view: Any, project_id: str, comparison_id: str) -> str | None:
        """P07's architecture_selected: the stored comparison, derived again from the basis, designs, feasibility checks
        and criteria in force now. Trusts none of its derived fields; one the controller did not write is refused."""
        if why := provenance_problem(view, DS.COMPARISON, comparison_id, CONTROLLER):
            return f"SR-25: {why}"
        c = thaw(view.projection(f"record:{DS.COMPARISON}", comparison_id).data)["comparison"]
        alts = [{"name": a["name"], "design": a["compilation"]["artifact_id"], "dimensions": a["dimensions"],
                 "feasibility": [{"constraint_id": f["constraint_id"], "verdict": f.get("declared_verdict"),
                                  "evidence": f.get("evidence") or []} for f in a.get("feasibility") or ()
                                 if f.get("verdict") != "MISSING"]} for a in c["alternatives"]]
        try:
            for a in c["alternatives"]:
                p = view.projection(f"record:{DESIGN}", a["compilation"]["artifact_id"])
                if p is None or design_record_digest(p.data) != a["compilation"]["digest"]:
                    return f"SR-25: the design of alternative {a['name']} changed after the comparison"
            out, dig = self._derive(view, project_id, alts)
        except ValidationError as e:
            return str(e)
        if c["basis"]["digest"] != dig:
            return "SR-25: the comparison's architecture basis is no longer the frozen basis in force"
        bad = out["problems"] + comparison_problems(c, out)
        if out["outcome"] != "SELECTED" or c.get("outcome") != "SELECTED":
            bad.append(f"SR-25: the comparison's outcome is {out['outcome']}")
        return "; ".join(bad) or None


__all__ = ["CATALOGUE", "CONFIRMATION", "COVERAGE", "DesignCompiler", "EXTRACTION", "IMPLEMENTATION", "build_catalogue",
           "compile_proposal", "confirmation", "extract", "extraction_id", "implemented_interfaces", "index_catalogue", "parse_spec",
           "read_specs", "resolve_sources"]
