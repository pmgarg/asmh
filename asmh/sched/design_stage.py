"""Research and design-stage guard predicates (S1.16.1 part 2; K2 P05, P07; SR-01, SR-04, SR-08, SR-15, SR-25;
LLD C09.10, C10).

Phase 1 runs these on the fallbacks of the capability register (asmh/arch/contracts/capability-availability.yaml):

* research_level2 -> EXPERT_REVIEW_ROUTE: a human expert answers the research question. `research_resolved` holds
  when the project has at least one research plan (record:research_plan, a K5 research-plan) and EVERY plan has a
  GRANTED, unexpired REVIEW approval whose binds hold the plan's CURRENT digest. The automated C09 pipeline
  (claim-ledger audit, SR-09 outcome derivation) is not composed before its phase: with the capability available
  and no pipeline the predicate refuses (fail closed), it never falls back to the expert route silently.
* design_compiler -> MANUAL_DESIGN_RECORD: the current design compilation is C's manual record
  (record:design_compilation, asmh.arch.api.current_design_record). Its `content` must be a K5 design-compilation;
  `design_coverage_complete` re-derives SR-01 coverage from it (reference semantic.derive_coverage, ported here and
  checked differentially) against the project's APPROVED, non-stale criteria. An agent's coverage claim is never
  read.

ADRs (record:architecture_decision, K5 entities/architecture-decision) are submitted PROPOSED; ACCEPTED is never
taken from the record. `accept_adr` (a controller operation, A13) checks SR-04 against the CURRENT claim ledgers
and writes record:adr_acceptance bound to the ADR's digest; `adrs_accepted` re-checks both at evaluation time, so a
changed ADR, a claim that stopped being SUPPORTED, or a withdrawn RISK_ACCEPTANCE makes it fail again (INV-16).

Interface contracts (record:interface_contract, K5 interface-contract) that redefine an interface of the current
design compilation: until the C10.5 comparator of the design compiler is composed, every definition that is not
identical to the current one is UNDECIDED and needs a GRANTED REVIEW approval bound to the contract's digest
(`interface_reviews_resolved`). This can only ask for more reviews than the full comparator, never fewer.

Architecture checks (C10.8) are registered by the controller (`register_arch_checks`) bound to the current design
record digest; a new design record needs them registered again. `protected_suite_ready` asks the project's
protected test store (D, SR-15) whether every tier-2 obligation of the current compilation has a usable test (of a compiler's design: every
obligation a protected test is ordered for).

`architecture_selected` (SR-25): risk class LOW passes. MEDIUM and above need the LATEST record:architecture_
comparison that assessed the current compilation to select it: the selection is re-derived with B's
select_architecture, the satisfaction of each alternative is recomputed here from its own compilation (SR-01), the
basis is the project's current approved criteria, and an architect's GRANTED REVIEW binds the comparison digest.
Coverage and requirement satisfaction are recomputed against the criteria approved NOW, so a changed basis shows up
at evaluation. Limitation (phase 1): feasibility verdicts and the architecture basis (constraints) are read from the
reviewed comparison; their re-derivation from constraint evaluations (J02) arrives with the design compiler.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.arch.api import (adr_rule_problems, cli_only_criteria, current_design_record, derive_coverage, derive_flow_compat,
                           design_record_digest, register as capability_register)
from asmh.core.api import (RUNTIME_PHASE, Conflict, GuardContext, NotFound, PolicyDenied, ValidationError, new_id,
                           record_digest, thaw)
from asmh.policy.api import binds_digest, select_architecture
from asmh.schemas.registry import k5

RESEARCH_PLAN = "research_plan"
# phase 2 (C09): what a RISK_ACCEPTANCE or REVIEW of level 1 research, or a REVIEW that lowers a depth, binds
RESEARCH_SUBJECTS = ("research_evidence", "research_control", "research_depth_request", "research_depth")
CLAIM_LEDGER = "claim_ledger"
ADR = "architecture_decision"
ADR_ACCEPTANCE = "adr_acceptance"
ADR_REFUSAL = "adr_refusal"
INTERFACE_CONTRACT = "interface_contract"
COMPARISON = "architecture_comparison"
SOURCE_EXTRACTION = "source_extraction"          # phase 2 (C10.2, R8): a low-confidence extraction the owner confirms
ARCH_CHECKS_RECORD = "architecture_checks"
ARCH_CHECKS = ("no-cycles", "layering")          # C10.8 fitness checks the compiler registers with C13
DESIGN_CONTROLLER = {"id": "asmh-design-controller", "kind": "service"}
HIGH_RISK = ("MEDIUM", "HIGH", "CRITICAL")

# the task machine's end states (asmh.schemas entity task State); checkpoint 31: was ("SUCCEEDED", "CANCELLED",
# "INVALIDATED", "FAILED"), and "FAILED" is no task state, so a FAILED_TERMINAL stage task stayed live forever
BUILDING = ("IMPLEMENTATION", "VERIFICATION")                # the product is built on the accepted design; a redesign is a task of its own
TASK_ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL")


# ------------------------------------------------------------------------------------------------ SR-01 coverage
# derive_coverage and derive_flow_compat (C10.5, SR-01) come from asmh.arch.api: one copy, owned by C10 (phase 2 w1).


def criteria_by_product_validation(comp: Mapping[str, Any], approved_criteria: Iterable[str], *,
                                   phase: int = RUNTIME_PHASE) -> list[str]:
    """CR-0018: the APPROVED criteria of a compilation that no tier 2 obligation covers because only CLI_COMMAND
    interfaces realise them; the mandatory product-validation journey verifies them. Informational, so it is not a
    key of derive_coverage (run 28: an informational key there was rendered as a finding and refused the design)."""
    t2 = {c for o in comp.get("test_obligations", []) or () if o.get("tier") == 2 for c in o.get("criteria", []) or ()}
    return sorted(set(approved_criteria) & cli_only_criteria(comp, phase=phase) - t2)


# ------------------------------------------------------------------------------------------------ SR-04 ADR
RISK_NEEDED = "SR-04: unresolved limitations without a GRANTED RISK_ACCEPTANCE approval"


def sr04_adr(adr: Mapping[str, Any], claims: Mapping[str, str] | None = None,
             risk_approval_granted: bool = False) -> list[str]:
    """SR-04 (reference semantic.sr04_adr), evaluated as if the ADR were ACCEPTED."""
    e = []
    names = [o["name"] for o in adr.get("options", [])]
    if len(names) < 2:
        e.append("SR-04: fewer than two options")
    if len(set(names)) != len(names):
        e.append("SR-04: duplicate option names")
    if adr.get("choice") not in names:
        e.append(f"SR-04: choice {adr.get('choice')!r} is not one of the options")
    if adr.get("status") == "ACCEPTED":
        if not adr.get("evidence_refs"):
            e.append("SR-04: ACCEPTED without evidence_refs")
        cited = [c for o in adr.get("options", []) for c in o.get("evidence_claims", [])]
        if not cited:
            e.append("SR-04: ACCEPTED but no option cites a claim")
        if claims is not None:
            bad = [c for c in cited if claims.get(c) not in ("SUPPORTED", "CONTESTED")]
            if bad:
                e.append(f"SR-04: cited claims not SUPPORTED: {bad}")
        if adr.get("unresolved_limitations") and not risk_approval_granted and adr.get("research_level", 0) >= 2:
            e.append(RISK_NEEDED)
    return e


# ------------------------------------------------------------------------------------------------ reads
def _records(view, record_type: str, project_id: str) -> list:
    return sorted((p for p in view.projections(f"record:{record_type}") if p.data.get("project_id") == project_id),
                  key=lambda p: (p.last_seq, p.entity_id))


def content_digest(data: Mapping[str, Any]) -> str:
    """Digest of a record's content (project_id is the record's address, not its content)."""
    return record_digest({k: v for k, v in thaw(data).items() if k != "project_id"})


def artifact_binds(view, artifact_id: str) -> dict[str, Any] | None:
    """Binds provider for approvals whose subject is a design-stage artifact (research plan, ADR, interface
    contract, architecture comparison, claim ledger): one artifact digest of its current content (B's bind keys), and for a research plan
    of the C09 pipeline a second one of what its research found (V-TCC-02). None for any other artifact, so the composition can chain it
    with C's design_binds."""
    from asmh.research.api import research_found
    for rt in (RESEARCH_PLAN, CLAIM_LEDGER, ADR, INTERFACE_CONTRACT, COMPARISON, SOURCE_EXTRACTION, *RESEARCH_SUBJECTS):
        p = view.projection(f"record:{rt}", artifact_id)
        if p is not None:
            found = research_found(view, artifact_id) if rt == RESEARCH_PLAN else None
            return {"artifact_digests": sorted([content_digest(p.data), *([found] if found else [])])}
    return None


def artifact_types(make: Any) -> dict[str, Any]:
    """The typed records a person reads as K5 artifacts (K4 artifacts/{id}; `make` = asmh.api ArtifactType): what a SPEC or a
    REVIEW approval is about. The digest is the one that approval, or the requirement's reference, names. A protected test
    is never among them."""
    def at(schema: str, digest: Any) -> Any:
        return make("TYPED_RECORD", digest, k5().schema(f"{schema}.schema.json")["$id"])
    out = {"record:elicitation_report": at("artifacts/elicitation-report", lambda _id, d: d["digest"])}
    for rt, schema in ((RESEARCH_PLAN, "artifacts/research-plan"), (CLAIM_LEDGER, "artifacts/claim-ledger"),
                       (INTERFACE_CONTRACT, "artifacts/interface-contract"), (COMPARISON, "artifacts/architecture-comparison"),
                       (ADR, "entities/architecture-decision"), ("design_compilation", "artifacts/design-compilation")):
        out[f"record:{rt}"] = at(schema, lambda _id, d: content_digest(d))
    return out


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def granted_on(view, project_id: str, kind: str, artifact_id: str, digest: str | Iterable[str], now: datetime) -> str | None:
    """A GRANTED, unexpired approval of `kind` for this artifact of this project whose binds hold `digest` (each of several) and whose
    binds_digest is the digest of those binds (B's canonical form). Returns its id."""
    wanted = {digest} if isinstance(digest, str) else set(digest)
    for a in view.projections("approval") if wanted else ():
        d = thaw(a.data)
        b = d.get("binds") or {}
        if (a.state == "GRANTED" and d.get("kind") == kind and d.get("project_id") == project_id
                and (d.get("subject") or {}).get("id") == artifact_id
                and wanted <= set(b.get("artifact_digests") or [])
                and d.get("binds_digest") == binds_digest(b)
                and d.get("expires_at") and _parse(d["expires_at"]) > now):
            return a.entity_id
    return None


def approved_criteria(view, project_id: str) -> list[str]:
    out: set[str] = set()
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") == project_id and r.state == "APPROVED" and not d.get("stale"):
            out.update(c for c in d.get("criteria") or [] if isinstance(c, str))
    return sorted(out)


def approved_requirement_versions(view, project_id: str) -> dict[str, int]:
    """{requirement id: version} of the project's APPROVED, not stale requirements (the set approved_criteria reads)."""
    out: dict[str, int] = {}
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") == project_id and r.state == "APPROVED" and not d.get("stale"):
            out[r.entity_id] = int(d.get("version", r.version))
    return out


def requirement_version_problems(view, project_id: str, compilation: Mapping[str, Any]) -> list[str]:
    """The compilation's `requirement_versions` must be exactly the APPROVED requirement versions it was compiled
    from (phase 2 w2 finding: P07 re-derived coverage from the current criteria but never compared the versions the
    design claims to bind, so a design built on an older or unapproved requirement version could pass)."""
    approved = approved_requirement_versions(view, project_id)
    named: dict[str, Any] = {}
    for x in compilation.get("requirement_versions") or ():
        if isinstance(x, Mapping):
            named[str(x.get("id"))] = x.get("version")
    out = []
    for rid, v in sorted(approved.items()):
        if rid not in named:
            out.append(f"requirement_versions omits APPROVED requirement {rid} (version {v})")
        elif named[rid] != v:
            out.append(f"requirement_versions names {rid} at version {named[rid]}; the APPROVED version is {v}")
    for rid in sorted(set(named) - set(approved)):
        out.append(f"requirement_versions names {rid}, which is not an APPROVED requirement of this project")
    return out


def configuration_problems(comp: Mapping[str, Any], *, phase: int = RUNTIME_PHASE) -> list[str]:
    """CR-0020: a criterion about behaviour under a startup setting is verified by a protected test that launches the
    candidate with that setting, so the design must declare the setting (`configuration`) and give the criterion an
    obligation that names it (`launch_settings`). Refused when: a setting is declared twice or names no criterion; an
    obligation names an undeclared setting; a declared criterion has no tier 2 obligation naming the setting (one that
    only CLI_COMMAND interfaces realise has no protected test, so a startup setting on it cannot be observed: refused
    too, never silently left to the default launch)."""
    decl: dict[str, Mapping] = {}
    out: list[str] = []
    for e in comp.get("configuration") or ():
        if not isinstance(e, Mapping) or not isinstance(e.get("name"), str):
            out.append(f"configuration entry {e!r} has no name")
            continue
        if e["name"] in decl:
            out.append(f"configuration declares setting {e['name']} twice")
        decl[e["name"]] = e
        if not list(e.get("criteria") or ()):
            out.append(f"configuration setting {e['name']} names no criterion")
    obls = [o for o in comp.get("test_obligations") or () if isinstance(o, Mapping)]
    for o in obls:
        for n in o.get("launch_settings") or ():
            if n not in decl:
                out.append(f"obligation {o.get('id')} names launch setting {n}, which the design's configuration does not declare")
    cli_only = cli_only_criteria(comp, phase=phase)
    for n, e in sorted(decl.items()):
        for c in e.get("criteria") or ():
            if c in cli_only:
                out.append(f"criterion {c} depends on startup setting {n} but only CLI_COMMAND interfaces realise it: "
                           "no protected test can launch it with that setting")
            elif not any(o.get("tier") == 2 and c in (o.get("criteria") or ()) and n in (o.get("launch_settings") or ())
                         for o in obls):
                out.append(f"criterion {c} depends on startup setting {n}: give it a tier 2 test obligation whose "
                           f"launch_settings names {n}")
    return out


# "$EUR 5" is an amount of money (SW1-08): a currency's code before a number names no setting
_SETTING_REFS = (re.compile(r"\$\{?(?!(?:EUR|USD|GBP|CHF|JPY|CNY|INR|AUD|CAD|NZD|SEK|NOK|DKK|PLN|CZK|HUF|BRL|AED|SGD|HKD|MXN|ZAR|US|A|C|NZ|HK|S)"
                            r"\s?\d)([A-Z][A-Z0-9_]{0,63})\b"),
                 re.compile(r"\b([A-Z][A-Z0-9_]{1,63})`?\s+environment\s+variable", re.I),
                 re.compile(r"environment\s+variable\s+`?([A-Z][A-Z0-9_]{1,63})\b", re.I))


def criterion_setting_refs(texts: Mapping[str, Mapping[str, Any]]) -> dict[str, set[str]]:
    """CR-0020: {criterion id: startup-setting names its given/when/then text names}: `$NAME`, `${NAME}`, `NAME
    environment variable` or `environment variable NAME` (upper-case names only). Deterministic, from the APPROVED text."""
    out: dict[str, set[str]] = {}
    for cid, t in texts.items():
        text = " ".join(str(t.get(k) or "") for k in ("given", "when", "then"))
        names = {m.group(1) for rx in _SETTING_REFS for m in rx.finditer(text) if m.group(1).isupper()}
        if names:
            out[cid] = names
    return out


def approved_criterion_texts(view, project_id: str) -> dict[str, dict[str, Any]]:
    """{criterion id: the criterion (given/when/then)} of every acceptance criterion of the project's APPROVED, non-stale
    requirements (committed records): the same set as D's product_loop.criteria_texts. It feeds the startup-setting rule
    (CR-0020) and D's capability routing (cold review N2-13: a restart written only in a criterion's text)."""
    from asmh.verify.api import criterion_text_entry, measured_by
    texts: dict[str, dict[str, Any]] = {}
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") != project_id or r.state != "APPROVED" or d.get("stale"):
            continue
        for c in d.get("acceptance_criteria") or ():
            if isinstance(c, Mapping) and isinstance(c.get("id"), str):
                # CP22-05: with the requirement version it is current at, so D's routing refuses a design compiled
                # from another version of it (stale criterion mapping); Fverify-01: and the requirement's kind,
                # statement, quality characteristic and target (the same builder as D's criteria_texts)
                texts[c["id"]] = criterion_text_entry(c, r.entity_id, d.get("version", r.version), d,
                                                      measured_by(view, project_id, d))
    return texts


def setting_reference_problems(view, project_id: str, comp: Mapping[str, Any]) -> list[str]:
    """CR-0020 (run 36): a design that leaves a setting the APPROVED criterion text names undeclared gets a default-launch
    test that cannot observe it (run 36's PORT test passed on the default launch). Every setting a criterion's text
    names must be a `configuration` entry that lists the criterion."""
    from asmh.verify.api import reserved_launch_name
    texts = approved_criterion_texts(view, project_id)
    decl = {e.get("name"): set(e.get("criteria") or ()) for e in comp.get("configuration") or ()
            if isinstance(e, Mapping)}
    out = []
    for cid, names in sorted(criterion_setting_refs(texts).items()):
        for n in sorted(names):
            if why := reserved_launch_name(n):                     # declaring it would be refused: say what does help
                out.append(f"criterion {cid} names startup setting {n}, which no test can launch the product with ({why}): the "
                           "requirement needs another setting name, or a criterion that does not depend on it")
            elif cid not in decl.get(n, set()):
                out.append(f"criterion {cid} names startup setting {n}: declare it in the design's configuration "
                           f"with criteria including {cid}, and give the criterion a tier 2 obligation whose "
                           f"launch_settings names {n}")
    return out


def current_cli_only_criteria(view, project_id: str, *, phase: int = RUNTIME_PHASE) -> set[str]:
    """cli_only_criteria of the project's current design compilation (empty without a valid one)."""
    comp, _ = compilation_of(current_design_record(view, project_id))
    return cli_only_criteria(comp, phase=phase) if comp else set()


def compilation_of(rec) -> tuple[dict | None, str]:
    """(K5 design-compilation content, problem) of a design record."""
    if rec is None:
        return None, "no design compilation"
    content = thaw(rec.data).get("content")
    if not isinstance(content, dict):
        return None, "the design record has no design-compilation content"
    # K5 design-compilation with the CR-0020 overlay (startup-setting declarations), D's single validator
    from asmh.verify.api import validate_design_compilation
    errs = sorted(validate_design_compilation(content))
    if errs:
        return None, f"the design record is not a K5 design-compilation: {errs[:3]}"
    return content, ""


def _available(capability: str, phase: int) -> bool:
    for c in capability_register().get("capabilities") or []:
        if c.get("capability") == capability:
            return phase >= int(c.get("available_from_phase", 99))
    return False


def _project_of(ctx: GuardContext) -> str:
    return ctx.entity.entity_id if ctx.machine == "project" else ctx.command.project_id


CLAIM_ORDER = ("SUPPORTED", "CONTESTED")                 # best first; every other status is no support


def _claims(view, project_id: str, now: datetime, refs: Iterable[str] = ()) -> dict[str, str]:
    """Claim statuses are derived (SR-12; agents may set only PROPOSED). Before the C09 pipeline derives them, a
    ledger's statuses count only when an expert's GRANTED REVIEW binds the ledger's current digest; otherwise every
    claim in it is PROPOSED. Phase 2: they also count when the research controller derived exactly this ledger content
    from an APPLIED independent claim check (record:claim_check, written only by that controller).
    Claim ids are unique in one ledger only. An id that several ledgers define means the claim of the ledgers named in `refs`
    (the ADR's evidence_refs), and of those, or of all when none is named, the WORST status counts: a contested claim is never
    read as the supported one of another research task."""
    out: dict[str, str] = {}
    named: dict[str, str] = {}
    worst = lambda a, b: b if a is None else max(a, b, key=lambda s: CLAIM_ORDER.index(s) if s in CLAIM_ORDER else 9)   # noqa: E731
    checked = {(c.data.get("ledger_id"), c.data.get("applied_ledger_digest")) for c in _records(view, "claim_check", project_id)
               if c.data.get("status") == "APPLIED"}
    for led in _records(view, CLAIM_LEDGER, project_id):
        reviewed = granted_on(view, project_id, "REVIEW", led.entity_id, content_digest(led.data), now) is not None \
            or (led.entity_id, record_digest(thaw(led.data).get("ledger"))) in checked
        for c in thaw(led.data).get("ledger", {}).get("claims", []):
            st = c.get("status") if reviewed else "PROPOSED"
            for d in (out, named) if led.entity_id in refs else (out,):
                d[c.get("id")] = worst(d.get(c.get("id")), st)
    return {**out, **named}


def adr_evidence(view, project_id: str, now: datetime) -> list[tuple[Any, dict[str, str], dict[str, list[str]]]]:
    """(record, {cited claim id: its status now}, {claim id: its statements}) of each ADR of the project that cites a claim. The
    status is the one SR-04 decided the ADR with (`_claims`); a cited id that no ledger defines has the status UNSUPPORTED."""
    out = []
    for p in _records(view, ADR, project_id):
        body = thaw(p.data)
        cited = sorted({c for o in body.get("options") or () for c in o.get("evidence_claims") or ()})
        if not cited:
            continue
        refs = {str(r.get("id")) for r in body.get("evidence_refs") or ()}
        status = _claims(view, project_id, now, refs)
        texts: dict[str, dict[bool, list[str]]] = {}
        for led in _records(view, CLAIM_LEDGER, project_id):
            for c in thaw(led.data).get("ledger", {}).get("claims", []):
                texts.setdefault(c.get("id"), {True: [], False: []})[led.entity_id in refs].append(str(c.get("statement")))
        out.append((p, {c: status.get(c) or "UNSUPPORTED" for c in cited},
                    {c: texts[c][True] or texts[c][False] for c in cited if c in texts}))
    return out


def _adr_body(p) -> dict:
    return {k: v for k, v in thaw(p.data).items() if k != "project_id"}


def plans_in_force(view, project_id: str) -> list:
    """The project's research plans, without one whose question another task asks again (its REVIEW was denied: that task's plan is reviewed)."""
    from asmh.research.api import plan_task, repeated_by
    return [p for p in _records(view, RESEARCH_PLAN, project_id)
            if (t := plan_task(view, p.entity_id)) is None or repeated_by(view, project_id, t) == t]


def _no_research(_view: Any, _project_id: str, _adr: Mapping[str, Any], _part: str) -> list[str]:
    """The `research` port where no level 2 or 3 research is composed: nothing to add to SR-04."""
    return []


def adr_problems(view, project_id: str, adr, now: datetime, research: Callable[..., list[str]] = _no_research) -> list[str]:
    """SR-04 for this ADR as ACCEPTED, against the CURRENT claim ledgers and approvals of the project, and what the level 2 or 3 research it cites
    asks of it (S5.1.3; `research`: (view, project_id, adr, "ALL", "DRAFT" or "WAITS") -> problems, ResearchPlane.adr)."""
    body = _adr_body(adr)
    plans = _records(view, RESEARCH_PLAN, project_id)
    level = max([int(thaw(p.data).get("plan", {}).get("level", 0) or 0) for p in plans] or [0])
    risk = granted_on(view, project_id, "RISK_ACCEPTANCE", adr.entity_id, content_digest(adr.data), now) is not None
    errs = sr04_adr(dict(body, status="ACCEPTED", research_level=level), _claims(
        view, project_id, now, {str(r.get("id")) for r in body.get("evidence_refs") or ()}), risk)
    for r in body.get("evidence_refs") or []:
        found = None
        for rt in (RESEARCH_PLAN, CLAIM_LEDGER, INTERFACE_CONTRACT, COMPARISON):
            found = found or view.projection(f"record:{rt}", r.get("id", ""))
        if found is None or found.data.get("project_id") != project_id or found.version < int(r.get("version", 0) or 0):
            errs.append(f"SR-04: evidence_ref {r.get('id')} v{r.get('version')} is not a stored artifact version")
    return errs + research(view, project_id, body, "ALL")


def lost_support(view, project_id: str, adr, now: datetime) -> list[str]:
    """The claims an ADR cites that no longer support it: an answer of the independent check (or of a person on the ledger) says so. A ledger that
    is being checked again, or whose review only lapsed, has said nothing new (PROPOSED)."""
    body = _adr_body(adr)
    status = _claims(view, project_id, now, {str(r.get("id")) for r in body.get("evidence_refs") or ()})
    cited = sorted({c for o in body.get("options") or () for c in o.get("evidence_claims") or ()})
    return [f"SR-04: cited claim {c} is now {status[c]}" for c in cited if status.get(c) not in (None, "PROPOSED", *CLAIM_ORDER)]


def refusal_id(adr_id: str) -> str:
    return "art_" + record_digest({"adr_refusal": adr_id}).split(":", 1)[1][:26].upper()


def adr_refusal(view, adr) -> dict[str, Any] | None:
    """The controller's refusal of exactly this ADR (FR-02-2, FR-02-3): {adr, adr_digest, why, approval, before}; None: not refused.
    A refused ADR is final, also one that had been accepted when a claim it cites lost its support later (:func:`lost_support`). It is no decision of the project: its rules bind nothing, and the question is the next design task's."""
    p = view.projection(f"record:{ADR_REFUSAL}", refusal_id(adr.entity_id))
    return thaw(p.data) if p is not None and p.data.get("adr_digest") == content_digest(adr.data) else None


def decided_again(view, project_id: str, refusal: Mapping[str, Any]) -> bool:
    """A design task that was opened after the refusal (and so was shown it) has delivered."""
    return any(t.data.get("project_id") == project_id and t.data.get("kind") == "DESIGN" and t.state == "SUCCEEDED"
               and t.entity_id not in refusal["before"] for t in view.projections("task"))


def latest_interface_contracts(view, project_id: str) -> dict[str, Any]:
    """Interface id -> the project's latest interface contract for it (the one in force; an earlier contract for the
    same interface is superseded and defines nothing). A contract without an interface id is kept under its record id,
    so it is still checked."""
    out: dict[str, Any] = {}
    for c in _records(view, INTERFACE_CONTRACT, project_id):              # ordered by commit
        iface = thaw(c.data).get("contract", {}).get("interface") or {}
        out[iface.get("id") or c.entity_id] = c
    return out


def interface_contract_problems(view, project_id: str, contract: Mapping[str, Any]) -> list[str]:
    """In-run findings for an AGENT's interface_contract.update (real-model run 49555651867 stalled at P07: four
    contracts differed from the design compilation's own definition of their interfaces, so each needed a REVIEW that
    nothing in phase 1 requests). A contract for an interface the current compilation defines must carry exactly that
    definition; a change to an interface is made by a revised design_compilation.submit, then its contracts.
    Real-model run 49580153320: five contracts were accepted while no compilation existed (none was ever accepted), so
    a contract is also refused before the project has an accepted compilation, and for an interface id the current
    compilation does not define (a contract is the compilation's interface, never a second source of one)."""
    comp, _ = compilation_of(current_design_record(view, project_id))
    iface = thaw(contract).get("interface") or {}
    if comp is None:
        return [f"interface {iface.get('id')}: no design compilation of this project is accepted yet; submit "
                f"design_compilation.submit first, then send each contract with its interface copied from it"]
    current = {i.get("id"): i for i in comp.get("interfaces", [])}
    old = current.get(iface.get("id"))
    if old is None:
        return [f"interface {iface.get('id')}: the current design compilation defines no interface with this id "
                f"(it defines {sorted(str(k) for k in current)}); add it by a revised design_compilation.submit first"]
    if record_digest(old) == record_digest(iface):
        return []
    old, iface = thaw(old), thaw(iface)
    diff = sorted(k for k in set(old) | set(iface) if old.get(k) != iface.get(k))
    return [f"interface {iface.get('id')}: this contract's definition differs from the current design compilation's "
            f"in {diff}; send the interface exactly as the compilation defines it (copy that object), or change the "
            f"interface by submitting a revised design_compilation.submit first"]


def adr_submission_problems(view, project_id: str, adr: Mapping[str, Any], *, now: datetime,
                            research: Callable[..., list[str]] = _no_research) -> list[str]:
    """In-run findings for an AGENT's adr.draft (CR-0016 rev 2 item 2; real-model run 49504066819 stalled at P07 on two
    PROPOSED ADRs that no later step could ever accept): the SR-04 errors that no later human or controller step can
    cure. Curable, so NOT reported here: claims that exist in a claim ledger but whose statuses are not derived yet
    (PROPOSED), and unresolved limitations that wait for a RISK_ACCEPTANCE. Everything else (fewer than two
    options, a choice outside the options, no evidence_refs, no cited claim, a cited claim in no ledger of the
    project or one the independent check did not support (FR-02-3), an evidence_ref that is not a stored artifact version) can only be fixed by the author, so the agent is
    told now. accept_adr and adrs_accepted are unchanged (SR-04 at acceptance and at every evaluation)."""
    body = {k: v for k, v in thaw(adr).items() if k != "project_id"}
    recorded: dict[str, str] = {}
    for led in _records(view, CLAIM_LEDGER, project_id):
        for c in thaw(led.data).get("ledger", {}).get("claims", []):
            recorded[c.get("id")] = c.get("status")
    known = {c: "SUPPORTED" for c in recorded}                # not derived yet: curable by the check or the expert's REVIEW
    known.update((c, st) for c, st in _claims(view, project_id, now, {str(r.get("id")) for r in body.get("evidence_refs") or ()}).items()
                 if st != "PROPOSED")
    errs = sr04_adr(dict(body, status="ACCEPTED", research_level=0), known, True)
    for r in body.get("evidence_refs") or []:
        found = None
        for rt in (RESEARCH_PLAN, CLAIM_LEDGER, INTERFACE_CONTRACT, COMPARISON):
            found = found or view.projection(f"record:{rt}", r.get("id", ""))
        if found is None or found.data.get("project_id") != project_id or found.version < int(r.get("version", 0) or 0):
            errs.append(f"SR-04: evidence_ref {r.get('id')} v{r.get('version')} is not a stored artifact version")
    if errs:
        errs.append("An ADR is accepted only when it has two or more options, its choice is one of them, evidence_refs "
                    "name stored artifacts, and its options cite research claims (CLM-<n>) from this project's claim "
                    f"ledgers; claims in the project's ledgers now: {sorted(recorded) or 'none'}. If no claim supports the "
                    "decision, do not submit an ADR: record the design in the design compilation")
    return errs + research(view, project_id, body, "DRAFT")


# ------------------------------------------------------------------------------------------------ predicates
class DesignStagePredicates:
    """The P05/P07 design-stage predicates. Ports: clock() -> datetime (UTC); protected_readiness(project_id, obligation_ids)
    -> {obligation_id: usable} from the project's protected test store (D's obligation_readiness), or None when no
    store is composed (then protected_suite_ready refuses)."""

    def __init__(self, *, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 protected_readiness: Callable[[str, list[str]], Mapping[str, bool] | None] | None = None,
                 phase: int = RUNTIME_PHASE, timing_of: Callable[[str], Any] = lambda _pid: None,
                 automated_research: Callable[[GuardContext], tuple[bool, str]] | None = None,
                 compiler: Any = None, research: Callable[..., list[str]] = _no_research,
                 confirmed_methods: Callable[[Any, str], list] | None = None):
        self.clock, self.protected_readiness, self.phase = clock, protected_readiness, phase
        self.research = research           # S5.1.3: as in adr_problems
        self.confirmed_methods = confirmed_methods          # as TransitionEngine.confirmed_methods
        self.timing_of = timing_of         # decision 9: project id -> the routers' `timing` port (None: every time bound is refused)
        # C09 pipeline (asmh.research.api.research_resolved): composed from phase 2 on; absent = fail closed
        self.automated_research = automated_research
        # C10 design compiler (asmh.sched.phase2_design.DesignCompiler; a zero-argument callable gives the one composed
        # by now): with the design_compiler capability available P07 accepts only its record; absent = fail closed
        self._compiler = compiler

    def predicates(self) -> dict[str, Callable[[GuardContext], Any]]:
        return {"research_resolved": self.research_resolved, "adrs_accepted": self.adrs_accepted,
                "interface_reviews_resolved": self.interface_reviews_resolved,
                "design_coverage_complete": self.design_coverage_complete,
                "arch_checks_registered": self.arch_checks_registered,
                "protected_suite_ready": self.protected_suite_ready,
                "architecture_selected": self.architecture_selected}

    @property
    def compiler(self) -> Any:
        return self._compiler() if callable(self._compiler) else self._compiler

    # ---- P05
    def research_resolved(self, ctx: GuardContext):
        pid = _project_of(ctx)
        plans = plans_in_force(ctx.view, pid)
        level2 = _available("research_level2", self.phase)
        if self.phase >= 2 and self.automated_research is not None and not level2:
            # FR-RS-02, FR-RS-11: every research task resolves (level 1 by its independently checked evidence); every plan
            # (level 2 or 3) additionally keeps the expert route below until research_level2 is available
            ok, why = self.automated_research(ctx)
            if not ok or not plans:
                return ok, why
        if level2:                                   # S5.3.6: also a project whose research has no plan (level 1) resolves by its evidence
            if self.automated_research is None:
                return False, "the C09 research pipeline is not composed (fail closed)"
            return self.automated_research(ctx)
        if not plans:
            return False, "no research plan"
        now = self.clock()
        for p in plans:
            if granted_on(ctx.view, pid, "REVIEW", p.entity_id, artifact_binds(ctx.view, p.entity_id)["artifact_digests"], now) is None:
                return False, (f"research plan {p.entity_id} on the expert-review route needs a GRANTED REVIEW "
                               "approval bound to its current digest")
        return True, ""

    def adrs_accepted(self, ctx: GuardContext):
        pid = _project_of(ctx)
        now = self.clock()
        pj = ctx.view.projection("project", pid)
        bad = []
        for adr in _records(ctx.view, ADR, pid):
            if (no := adr_refusal(ctx.view, adr)) is not None:           # no decision of the project: the design stage decides again
                if not (pj is not None and pj.state == "RESEARCH" or decided_again(ctx.view, pid, no)):
                    bad.append(adr.entity_id)
                continue
            acc = ctx.view.projection(f"record:{ADR_ACCEPTANCE}", acceptance_id(adr.entity_id))
            if acc is None or acc.data.get("adr_digest") != content_digest(adr.data) \
                    or adr_problems(ctx.view, pid, adr, now, self.research):
                bad.append(adr.entity_id)
        return not bad, f"ADRs not ACCEPTED: {bad}"

    def interface_reviews_resolved(self, ctx: GuardContext):
        pid = _project_of(ctx)
        design = current_design_record(ctx.view, pid)
        comp, _ = compilation_of(design)
        current = {i["id"]: i for i in (comp or {}).get("interfaces", [])}
        now = self.clock()
        bad = []
        for c in latest_interface_contracts(ctx.view, pid).values():
            iface = thaw(c.data).get("contract", {}).get("interface") or {}
            old = current.get(iface.get("id"))
            if old is None or record_digest(old) == record_digest(iface):
                continue                                     # a new interface, or no change
            if design is not None and c.last_seq < design.last_seq:
                continue        # FR-02-6: the design was written after it and is the only source of its interfaces
            if self.compiler is not None and self.compiler.defines(ctx.view, pid, iface):
                continue                                     # phase 2: the contract of an alternative not selected (SR-25)
            if granted_on(ctx.view, pid, "REVIEW", c.entity_id, content_digest(c.data), now) is None:
                bad.append(c.entity_id)
        return not bad, f"interface changes awaiting REVIEW: {bad}"

    def design_coverage_complete(self, ctx: GuardContext):
        pid = _project_of(ctx)
        rec = current_design_record(ctx.view, pid)
        comp, why = compilation_of(rec)
        if comp is None:
            return False, why if rec is not None else "no accepted design compilation"
        if _available("design_compiler", self.phase):
            if self.compiler is None:
                return False, "the C10 design compiler is not composed (fail closed)"
            if why := self.compiler.problem(ctx.view, pid, rec, self.clock()):
                return False, why
        crit = approved_criteria(ctx.view, pid)
        if not crit:
            return False, "no APPROVED requirement criteria"
        from asmh.req.api import approved_request_coverage_findings
        uncovered = approved_request_coverage_findings(ctx.view, pid)    # run 41: never a design of a subset
        if uncovered:
            return False, "request coverage of the APPROVED specification is incomplete (CR-0021): " + "; ".join(uncovered[:8])
        stale = requirement_version_problems(ctx.view, pid, comp)
        if stale:
            return False, "design compiled against other requirement versions: " + "; ".join(stale)
        conf = configuration_problems(comp, phase=self.phase) + setting_reference_problems(ctx.view, pid, comp)
        if conf:
            return False, "startup settings not verifiable (CR-0020): " + "; ".join(conf)
        gaps = capability_gaps(comp, criteria_texts=approved_criterion_texts(ctx.view, pid), phase=self.phase,
                               timing=self.timing_of(pid))
        if gaps:     # CR-0022 condition 12: escalated to the owner by the design stage controller, never design rework
            return False, ("verifier capability gap, escalated to the owner (CR-0022 condition 12): no verification "
                           "route can observe " + "; ".join(gaps[:8]))
        from asmh.verify.api import methods_problem
        # E07-IR01, IR02: the words say a route; a person signs that it really observes it
        if unsigned := methods_problem(ctx.view, pid, self.confirmed_methods, phase=self.phase, timing=self.timing_of(pid)):
            return False, unsigned
        alt_ok = self.alternatives_approved(ctx.view, pid, rec, comp, crit)
        d = derive_coverage(comp, crit, alternatives_approved=alt_ok, phase=self.phase)
        return d["verdict"] == "COMPLETE", "coverage INCOMPLETE: " + ", ".join(
            k for k, v in d.items() if v and k != "verdict")

    def arch_checks_registered(self, ctx: GuardContext):
        pid = _project_of(ctx)
        rec = current_design_record(ctx.view, pid)
        if rec is None:
            return False, "no architecture checks registered"
        reg = ctx.view.projection(f"record:{ARCH_CHECKS_RECORD}", checks_id(rec.entity_id))
        ok = (reg is not None and reg.data.get("design_digest") == design_record_digest(rec.data)
              and set(ARCH_CHECKS) <= set(reg.data.get("checks") or []))
        return ok, "no architecture checks registered for the current design compilation"

    def protected_suite_ready(self, ctx: GuardContext):
        pid = _project_of(ctx)
        rec = current_design_record(ctx.view, pid)
        comp, why = compilation_of(rec)
        if comp is None:
            return False, "no compilation"
        # a design the phase 2 compiler wrote has a protected test of each tier 1 obligation too (asmh.verify.test_jobs
        # _ordered_tiers), and T12 needs its evidence: a build started before those tests are reviewed is a paid run that
        # can only end "missing obligations", terminally, while the person has not even read the test
        cli = cli_only_criteria(comp, phase=self.phase) if rec.data.get("compiled") else None
        needed = [o["id"] for o in comp["test_obligations"] if o.get("tier") == 2 or (
            cli is not None and o.get("tier") == 1 and not set(o.get("criteria") or ()) <= set(cli))]
        ready = self.protected_readiness(pid, needed) if self.protected_readiness else None
        if ready is None:
            return False, "no protected test store composed for the project (fail closed)"
        missing = [o for o in needed if ready.get(o) is not True]
        return not missing, f"protected tests missing or unreviewed: {missing}"

    def architecture_selected(self, ctx: GuardContext):
        pid = _project_of(ctx)
        project = ctx.view.projection("project", pid)
        risk = thaw(project.data).get("risk_class", "LOW") if project is not None else None
        if risk not in HIGH_RISK:
            return risk is not None, "no project"
        rec = current_design_record(ctx.view, pid)
        comp, why = compilation_of(rec)
        if comp is None:
            return False, "no current compilation"
        cid, problem = self._selected_comparison(ctx.view, pid, rec, comp, approved_criteria(ctx.view, pid))
        if cid is None:
            return False, problem
        p = ctx.view.projection(f"record:{COMPARISON}", cid)
        if granted_on(ctx.view, pid, "REVIEW", cid, content_digest(p.data), self.clock()) is None:
            return False, "architecture comparison not REVIEWED by an architect"
        if _available("design_compiler", self.phase):
            why = "the C10 design compiler is not composed (fail closed)" if self.compiler is None else \
                self.compiler.comparison_problem(ctx.view, pid, cid)
            if why:
                return False, why
        return True, ""

    def alternatives_approved(self, view, pid, rec, comp, criteria) -> bool:
        """C10.19 (K5 realisation_modes): an ALTERNATIVE realisation of the current design counts only after an architect
        REVIEWED the architecture selection of exactly this compilation: the latest comparison that assessed it selects
        it, a live GRANTED REVIEW binds that comparison, and (phase 2) the controller derives the same selection again.
        Trusts no field of the compilation; an absent, pending, denied, expired or superseded review approves nothing."""
        cid, _why = self._selected_comparison(view, pid, rec, comp, criteria)
        if cid is None:
            return False
        p = view.projection(f"record:{COMPARISON}", cid)
        if granted_on(view, pid, "REVIEW", cid, content_digest(p.data), self.clock()) is None:
            return False
        return not _available("design_compiler", self.phase) or (
            self.compiler is not None and self.compiler.comparison_problem(view, pid, cid) is None)

    def _selected_comparison(self, view, pid, rec, comp, criteria) -> tuple[str | None, str]:
        """The LATEST comparison that assessed the current compilation decides (a newer one that selected nothing is
        never skipped). Returns (comparison id, "") when it selects the current compilation, else (None, why)."""
        digest = design_record_digest(rec.data)
        latest = None
        for p in _records(view, COMPARISON, pid):
            c = thaw(p.data).get("comparison") or {}
            if any((a.get("compilation") or {}).get("digest") == digest for a in c.get("alternatives") or []):
                latest = (p, c)
        if latest is None:
            return None, "no controller-derived architecture selection for the current compilation (SR-25)"
        p, c = latest
        if not criteria:
            return None, "no APPROVED requirement criteria to compare against"
        sat: dict[str, float] = {}
        complete = []
        for a in c.get("alternatives") or []:
            ref = a.get("compilation") or {}
            other = view.projection("record:design_compilation", ref.get("artifact_id", ""))
            oc, _ = compilation_of(other)
            if oc is None or design_record_digest(other.data) != ref.get("digest"):
                continue                                     # an alternative that is not a stored compilation
            cov = derive_coverage(oc, criteria, alternatives_approved=True, phase=self.phase)      # what its REVIEW would approve
            sat[a["name"]] = round(1 - len(cov["criteria_without_interface"]) / max(len(criteria), 1), 6)
            if cov["verdict"] == "COMPLETE":                 # incomplete coverage is INELIGIBLE whatever its score
                complete.append(a)
        c = dict(c, alternatives=complete)
        try:
            sel = select_architecture(c, sat)
        except ValidationError as e:
            return None, f"architecture comparison invalid: {e}"
        chosen = next((a for a in c.get("alternatives") or [] if a.get("name") == sel.get("selected")), None)
        if chosen is None or (chosen.get("compilation") or {}).get("digest") != digest:
            return None, f"the latest architecture comparison selected {sel.get('selected')}, not the current compilation"
        return p.entity_id, ""


# ------------------------------------------------------------------------------------------------ operations
def acceptance_id(adr_id: str) -> str:
    return "art_" + record_digest({"adr_acceptance": adr_id}).split(":", 1)[1][:26].upper()


def checks_id(design_id: str) -> str:
    return "art_" + record_digest({"architecture_checks": design_id}).split(":", 1)[1][:26].upper()


def submit_adr(engine, adr: Mapping[str, Any], *, project_id: str, actor: Mapping[str, str],
               idempotency_key: str, expected_version: int = 0):
    """An ADR (K5 architecture-decision) is submitted PROPOSED; only accept_adr accepts it."""
    adr = thaw(adr)
    if adr.get("status") != "PROPOSED":
        raise PolicyDenied("an ADR is submitted PROPOSED; ACCEPTED comes only from accept_adr (A13)")
    errs = sorted(e.message for e in k5().validator("entities/architecture-decision.schema.json").iter_errors(adr))
    if errs:
        raise ValidationError(f"ADR violates K5: {errs[:3]}")
    if adr.get("project_id") != project_id:
        raise ValidationError("the ADR names another project")
    if E := adr_rule_problems(adr.get("checks") or []):                 # P2C-03: only the author can put right the rule it wrote
        raise ValidationError("; ".join(f"ADR rule {x}" for x in E))
    return engine.put_record(ADR, adr["id"], adr, project_id=project_id, actor=actor,
                             idempotency_key=idempotency_key, expected_version=expected_version)


def accept_adr(engine, adr_id: str, *, now: datetime, idempotency_key: str, research: Callable[..., list[str]] = _no_research):
    """The controller's ADR acceptance (A13): SR-04 against the current claim ledgers; the acceptance binds the
    ADR's digest, so any later edit needs a new acceptance."""
    with engine.store.read() as u:
        from asmh.core.api import ReadView
        view = ReadView(u)
        adr = view.projection(f"record:{ADR}", adr_id)
        if adr is None:
            raise NotFound(f"no ADR {adr_id}")
        pid = adr.data["project_id"]
        errs = adr_problems(view, pid, adr, now, research)
        if errs:
            raise PolicyDenied("SR-04: " + "; ".join(errs))
        aid = acceptance_id(adr_id)
        prior = view.projection(f"record:{ADR_ACCEPTANCE}", aid)
        digest = content_digest(adr.data)
    if prior is not None and prior.data.get("adr_digest") == digest:
        return prior
    return engine.put_record(ADR_ACCEPTANCE, aid, {"adr": adr_id, "adr_digest": digest,
                                                   "accepted_at": now.isoformat().replace("+00:00", "Z")},
                             project_id=pid, actor=DESIGN_CONTROLLER, idempotency_key=idempotency_key,
                             expected_version=prior.version if prior is not None else 0)


def register_arch_checks(engine, project_id: str, *, checks: Iterable[str] = ARCH_CHECKS, idempotency_key: str):
    """C10.8: register the architecture fitness checks for the CURRENT design record (bound to its digest)."""
    checks = sorted(set(checks))
    unknown = sorted(set(checks) - set(ARCH_CHECKS))
    if unknown:
        raise ValidationError(f"unknown architecture checks {unknown}")
    with engine.store.read() as u:
        from asmh.core.api import ReadView
        view = ReadView(u)
        rec = current_design_record(view, project_id)
        if rec is None:
            raise Conflict("no design compilation to register checks for")
        cid = checks_id(rec.entity_id)
        prior = view.projection(f"record:{ARCH_CHECKS_RECORD}", cid)
        digest = design_record_digest(rec.data)
    return engine.put_record(ARCH_CHECKS_RECORD, cid, {"design": rec.entity_id, "design_digest": digest,
                                                       "checks": checks},
                             project_id=project_id, actor=DESIGN_CONTROLLER, idempotency_key=idempotency_key,
                             expected_version=prior.version if prior is not None else 0)


def put_artifact(engine, record_type: str, artifact: Mapping[str, Any], *, project_id: str,
                 actor: Mapping[str, str], idempotency_key: str, artifact_id: str | None = None,
                 expected_version: int = 0):
    """A research plan, claim ledger, interface contract or architecture comparison, validated against its K5
    artifact schema and stored as record:<type> {<key>: artifact}. Derived fields are re-derived by the predicates,
    never read from here as a decision."""
    schema, key = {RESEARCH_PLAN: ("research-plan", "plan"), CLAIM_LEDGER: ("claim-ledger", "ledger"),
                   INTERFACE_CONTRACT: ("interface-contract", "contract"),
                   COMPARISON: ("architecture-comparison", "comparison")}[record_type]
    artifact = thaw(artifact)
    errs = sorted(e.message for e in k5().validator(f"artifacts/{schema}.schema.json").iter_errors(artifact))
    if errs:
        raise ValidationError(f"{schema} violates K5: {errs[:3]}")
    if artifact.get("project_id") != project_id:
        raise ValidationError("the artifact names another project")
    aid = artifact_id or new_id("art")
    return engine.put_record(record_type, aid, {key: artifact, "submitted_by": dict(actor)}, project_id=project_id,
                             actor=actor, idempotency_key=idempotency_key, expected_version=expected_version)


REWORK_RECORD = "stage_rework"
METHODS_DENIED = ("a person does not agree that the named routes can observe every criterion. A route sees only the product itself, at once: no other program, "
                  "person, place or device, and no passing of time. Write the obligations of the criteria named below so that the product alone shows them; "
                  "where a criterion itself asks for more, ask for a change of the requirement")
MAX_REWORK = 2          # CR-0016 (APPROVED 2026-12-15): rework tasks per stage kind before the stage escalates to the owner
CAPABILITY_GAP_RECORD = "verifier_capability_gap"   # CR-0022 condition 12: one per (project, design record digest)


def capability_gaps(compilation: Mapping[str, Any] | None, *, criteria_texts: Mapping[str, Any],
                    phase: int = 1, timing: Any = None) -> list[str]:
    """CR-0022 condition 12 (owner, 2026-12-17): the reasons of every test obligation of the design that NO verifier
    route can observe (D's capability register), except an obligation naming no interface of the design (a design
    defect the design checks refuse; reason code ROUTE_UNRESOLVED). Each is a verifier capability gap: the design stage
    escalates it to the owner and never sends an otherwise correct design into rework for it. Empty: every obligation has a route.
    ``criteria_texts`` (required, cold review N2-13): the APPROVED criteria's given/when/then
    (approved_criterion_texts), so a route that cannot restart the candidate is refused for an obligation covering a
    criterion whose text needs a restart."""
    from asmh.verify import api as verify_api
    # CP22 cold review C1-08: the design defect is recognised by the reason's CODE, never by a phrase in its text (a
    # reason embeds design-authored text such as a trigger ref); a reason without a code is a gap (fail closed)
    return [str(why) for _, why in _unrouted(compilation, criteria_texts, phase=phase, timing=timing) if not verify_api.design_defect(why)]


def _unrouted(compilation: Mapping[str, Any] | None, criteria_texts: Mapping[str, Any], *, phase: int = 1, timing: Any = None) -> list[tuple[str, Any]]:
    """(obligation id, the reason with its code) of every obligation of the design that no route takes. A need read from words that stand only
    in the design's own steps, data or expected results is its author's to say otherwise (NEED_WORDS_SAID): no requirement asks for it."""
    if not compilation:
        return []
    from asmh.verify import api as verify_api
    obs = {o.get("id"): o for o in compilation.get("test_obligations") or () if isinstance(o, Mapping)}
    out = []
    for oid, (route, why) in sorted(verify_api.design_routes(compilation, criteria_texts=criteria_texts, phase=phase, timing=timing).items()):
        if route is None and why:
            if getattr(why, "said", ()) and why.code not in UNSAID and not verify_api.criterion_states(
                    why, obs[oid], compilation, criteria_texts=criteria_texts, phase=phase, timing=timing):
                why = verify_api.Reason("NEED_WORDS_SAID", f"{why}. No criterion it covers says that, only the design's own words here ("
                                        f"{', '.join(map(repr, why.said))}): say what happens without them, or leave out what no criterion asks for. "
                                        "If the product really needs it, submit the design as it is; the owner is then asked", why.said)
            out.append((str(oid), why))
    return out


def open_slips(compilation: Mapping[str, Any] | None, *, criteria_texts: Mapping[str, Any]) -> list[Any]:
    """The reasons (asmh.verify.reason, with their code) of the obligations that `contract_slips` tells."""
    from asmh.verify import api as verify_api
    return [why for _, why in _unrouted(compilation, criteria_texts) if verify_api.route_reason_kind(why) == "CONTRACT_SLIP"]


def unsaid_words(compilation: Mapping[str, Any] | None, *, criteria_texts: Mapping[str, Any], phase: int = 1, timing: Any = None) -> list[dict[str, str]]:
    """The effects, events, names and other words of the design that do not say for certain what they are: {obligation, field, said}."""
    from asmh.verify.api import unsaid_entries
    obs = {str(o.get("id")): o for o in (compilation or {}).get("test_obligations") or () if isinstance(o, Mapping)}
    return [{"obligation": oid, "field": field, "said": said} for oid, why in _unrouted(compilation, criteria_texts, phase=phase, timing=timing)
            if getattr(why, "code", None) in UNSAID for field, said in ([("words", w) for w in why.said] or unsaid_entries(obs[oid], why.code)
                                                                       or [("side_effects", str(why))])]


def contract_slips(compilation: Mapping[str, Any] | None, *, criteria_texts: Mapping[str, Any]) -> list[str]:
    """E2E-05: the obligations a route could verify if their contract were written the way the route performs it (a build
    script's obligation triggered by CALL instead of CLI, a trigger ref naming none of its interfaces, no assertion): the
    design author's to correct, by the reason's CODE (CONTRACT_SLIP). design_compilation.submit refuses them in run, so that
    such a slip never reaches the owner as a verifier capability gap whose only answers change the requirements."""
    return [f"{why} (correct this obligation's contract in the design and submit it again)"
            for why in open_slips(compilation, criteria_texts=criteria_texts)]


# V-RCA-01, V-RCA-02: what was said in a design that the submission refused (one record per refused submission). The refused design itself
# is kept nowhere, so without this record nobody could tell how often the author was asked, or that an effect was said and then left out.
DESIGN_REFUSAL = "design_refusal"
MAX_UNSAID_REFUSALS = 2     # refusals of the same words of an effect or event not said for certain; then the owner is asked about it
MAX_UNSAID_ROUNDS = 6       # TBC (owner-tunable): refusals for such words, always other ones, of one design version; then the owner too
UNSAID = frozenset({"NEED_EFFECT_SAID", "NEED_EVENT_SAID", "NEED_NAME_SAID", "NEED_WORDS_SAID"})
SAID_FIELDS = ("side_effects", "events_emitted")


def _said(compilation: Any) -> list[dict[str, str]]:
    """Every expected side effect and event that the design's obligations say: {obligation, field, said}."""
    from asmh.core.api import says_none
    out = []
    for o in (compilation.get("test_obligations") or () if isinstance(compilation, Mapping) else ()):
        e = ((o.get("contract") or {}).get("expected") or {}) if isinstance(o, Mapping) and isinstance(o.get("contract"), Mapping) else {}
        for field in SAID_FIELDS if isinstance(e, Mapping) else ():
            v = e.get(field)
            out += [{"obligation": str(o.get("id")), "field": field, "said": str(x)}
                    for x in (v if isinstance(v, (list, tuple)) else ()) if not says_none(x)]
    return out


def _design_base(view, project_id: str) -> str:
    """The design version a submission would follow, and the requirements it is for: a new one of either starts the count again."""
    cur = current_design_record(view, project_id)
    n = sum(1 for p in view.projections("record:design_compilation") if p.data.get("project_id") == project_id)
    return f"{f'{cur.entity_id}@{cur.version}' if cur is not None else f'none-after-{n}'} {content_digest(approved_requirement_versions(view, project_id))}"


def _refusals(view, project_id: str) -> list:
    return sorted((p for p in view.projections(f"record:{DESIGN_REFUSAL}") if p.data.get("project_id") == project_id),
                  key=lambda p: p.last_seq)


def _word(e: Mapping[str, Any]) -> str:
    return " ".join(str(e["said"]).lower().split())


def unsaid_too_often(view, project_id: str, refusal_id: str, unsaid: list[dict[str, str]]) -> bool:
    """V-RCA-01: the author was asked MAX_UNSAID_REFUSALS times what each of these effects or events is, and said the same again, so
    nobody knows it and it is the owner's question (capability_gaps reads the recorded design). Words that the author never had refused
    are not put to the owner, until MAX_UNSAID_ROUNDS ends that too. `refusal_id`: this submission's own."""
    base = _design_base(view, project_id)
    asked = [{_word(e) for e in p.data["unsaid"]} for p in _refusals(view, project_id)
             if p.entity_id != refusal_id and p.data.get("base") == base and p.data.get("unsaid")]
    return len(asked) >= MAX_UNSAID_ROUNDS or all(sum(_word(e) in a for a in asked) >= MAX_UNSAID_REFUSALS for e in unsaid)


def say_it_again(view, project_id: str, refusal_id: str) -> str:
    """What to do for an author who cannot say an effect or event for certain."""
    base = _design_base(view, project_id)
    rows = [p.entity_id for p in _refusals(view, project_id) if p.data.get("base") == base and p.data.get("unsaid")]
    n = 1 + (rows.index(refusal_id) if refusal_id in rows else len(rows))                  # a repeat after a stop is told the same
    return (f"if neither the request nor a criterion tells what a name, effect or event named below is, submit the design again as it is, with a "
            f"`rationale` that begins with `not known, refused {n} times` and says why: the owner is then asked")


def record_design_refusal(engine, project_id: str, refusal_id: str, compilation: Any, why: list[str], *, unsaid: list[dict[str, str]], run_id: str,
                          actor: Mapping[str, str]) -> None:
    from asmh.core.api import ReadView
    with engine.store.read() as u:
        view = ReadView(u)
        if view.projection(f"record:{DESIGN_REFUSAL}", refusal_id) is not None:       # refused before a stop lost the answer
            return
        base = _design_base(view, project_id)
    engine.put_record(DESIGN_REFUSAL, refusal_id, {"project_id": project_id, "run_id": run_id, "base": base, "unsaid": list(unsaid),
                                                   "why": [str(w)[:2000] for w in why], "said": _said(compilation)},
                      project_id=project_id, actor=actor, idempotency_key=f"design-refusal:{refusal_id}")


def said_then_withdrawn(view, project_id: str, compilation: Mapping[str, Any], *, replaced: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """V-RCA-02: the effects and events that a refused version of this design said and this one does not say, each with what its
    obligation says now, as effect or event, and the other obligations that say the same words. A fact for the reviewer, never a judgement:
    a better wording of the same effect is listed too. V-YAD-03: read from the refused versions and from the recorded one that this design
    replaces, with what that one lists itself. `replaced`: what the recorded design says, where its obligations have other ids than
    `compilation` (a compiled design is read by criterion); None: its content as it stands."""
    now, there = _said(compilation), {str(o.get("id")) for o in compilation.get("test_obligations") or () if isinstance(o, Mapping)}
    out: dict[tuple, dict[str, Any]] = {}
    before, sources = current_design_record(view, project_id), [thaw(p.data).get("said") or () for p in _refusals(view, project_id)]
    if before is not None:
        sources += [[{k: r[k] for k in ("obligation", "field", "said")} for r in thaw(before.data).get("said_then_withdrawn") or ()],
                    _said(compilation_of(before)[0] or {} if replaced is None else replaced)]
    for said in sources:
        for e in said:
            same = [n for n in now if n["obligation"] == e["obligation"]] if e["obligation"] in there else now
            if not any(_word(n) == _word(e) for n in same):
                others = sorted({n["obligation"] for n in now if _word(n) == _word(e)})
                out.setdefault((e["obligation"], e["field"], _word(e)), {
                    **e, "now": [n["said"] for n in same] if e["obligation"] in there else "the design has no such obligation any more",
                    **({"said_by": others} if others else {})})
    return list(out.values())


def stage_wait_key(kind: str) -> str:
    """WaitBounds key of a stage kind's rework escalation (Fruntime-02)."""
    return f"stage-rework:{kind}"


MAX_GAP_ASKS = 3        # TBC (owner-tunable): asks of one capability gap through the bare escalation port (no WaitBounds)
GAP_LAPSED = ("EXPIRED", "REVOKED", "STALE", "SUPERSEDED", "CANCELLED")


def _round(gap: Mapping[str, Any]) -> str:
    """The part of an idempotency key that tells the asks of one gap apart: how often it was opened again. V-YAD-01: a record of d34497ac
    counted its noes instead, and the answers it has used hold those keys."""
    return f":again-{gap['again']}" if gap.get("again") else f":after-{len(gap['noes'])}" if gap.get("noes") else ""


def _no_opens(gap: Mapping[str, Any]) -> str:
    """V-WAC-01: the kind of the one task that the owner's no to this gap opens. The design is written again when better words can close
    the gap, or when a requirements task after an earlier no has left it there: the requirement is right, so the design is not."""
    return "DESIGN" if gap.get("only_unsaid") or any(n.get("opened", "REVISION_TASK") == "REVISION_TASK" for n in gap.get("noes") or ()) else "ELICITATION"


def _author_at_work(view, project_id: str) -> bool:
    """V-WAC-02: a requirements or design task is at work, or the owner is asked whether a failed one runs again: its result may
    replace the design, so an answer about the design of now opens no second one beside it."""
    asked = {(a.data.get("subject") or {}).get("id") for a in view.projections("approval") if a.state == "REQUESTED"}
    return any(t.data.get("project_id") == project_id and t.data.get("kind") in ("ELICITATION", "DESIGN")
               and (t.state not in TASK_ENDED or t.state == "FAILED_TERMINAL" and t.entity_id in asked) for t in view.projections("task"))


def _only_unsaid(gaps: list[str], unsaid: list[dict[str, str]]) -> bool:
    """Better words alone could close every one of these gaps."""
    return {g.split(":", 1)[0] for g in gaps} == {e["obligation"] for e in unsaid}


def _noes_before(view, project_id: str, gaps: list[str], unsaid: list[dict[str, str]]) -> dict[str, Any]:
    """{noes} when the owner said no to one of these gaps in an earlier version of the design: the new question says so."""
    said = lambda words, gaps: {*map(_word, words), *(str(g).split(":", 1)[-1] for g in gaps)}          # an obligation may have another id now
    open_now = said(unsaid, gaps)
    before = [p for p in view.projections(f"record:{CAPABILITY_GAP_RECORD}") if p.data.get("project_id") == project_id
              and (p.data.get("decision") == "DENIED" or p.data.get("noes") and p.data.get("decision") != "GRANTED") and open_now & said(p.data.get("unsaid") or (), p.data.get("gaps") or ())]
    if not before:
        return {}
    last = thaw(max(before, key=lambda p: p.last_seq).data)
    return {"noes": [*last.get("noes", ()), *([{"approval": last.get("approval"), "opened": last.get("disposition")}]
                                              if last.get("decision") == "DENIED" else ())]}


def capability_gap_wait_key(gid: str) -> str:
    """WaitBounds key of a capability gap's owner escalation (checkpoint 23 pass 3 P3-ER-02)."""
    return f"capability-gap:{gid}"


def capability_gap_id(project_id: str, design_digest: str) -> str:
    """A stable art_ id for the capability-gap record of one design record digest."""
    return rework_id(project_id, CAPABILITY_GAP_RECORD, design_digest)



def rework_id(project_id: str, record_id: str, digest: str) -> str:
    """A stable art_ id for a rework record; the controller keys it (project, stage kind, attempt slot)."""
    import hashlib
    from asmh.core.api import new_id as _nid
    h = hashlib.sha256(f"stage-rework\0{project_id}\0{record_id}\0{digest}".encode()).digest()
    return _nid("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def spec_review_failure(view, project_id: str) -> tuple[str, dict] | None:
    """(digest, findings) when the automated specification review attached to the project's current DRAFT requirement
    set (C's RequirementService.attach_review: the same `review` and `review_set` on every draft of the set) is not
    PASS on every verdict; None when there is no draft set, the drafts carry different reviews (a set being
    re-reviewed), or every verdict is PASS. The digest covers the set and its review, so a changed set is a new
    failure."""
    drafts = sorted((p for p in view.projections("requirement")
                     if p.data.get("project_id") == project_id and p.state == "DRAFT"
                     and not p.data.get("derived_from")), key=lambda p: p.entity_id)
    if not drafts:
        return None
    reviews = {content_digest({"review": thaw(p.data).get("review") or {},
                               "set": sorted(thaw(p.data).get("review_set") or ())}) for p in drafts}
    if len(reviews) != 1:
        return None
    d = thaw(drafts[0].data)
    review, members = d.get("review") or {}, sorted(d.get("review_set") or ())
    if members != [p.entity_id for p in drafts]:
        return None
    verdicts = {k: review.get(k) for k in ("unambiguity", "completeness", "consistency", "testability")}
    if all(v == "PASS" for v in verdicts.values()):
        return None
    findings = {"verdicts": verdicts, "findings": list(review.get("findings") or [])}
    return reviews.pop(), findings


def _binds_cover(approval_binds: Mapping[str, Any], current: Mapping[str, Any]) -> bool:
    """The approval's binds contain the subject's current binds (B's canonical form; a SPEC approval may also bind
    more, e.g. the threat model digest merged by compose_binds)."""
    from asmh.policy.api import canonical_binds
    a, c = canonical_binds(approval_binds), canonical_binds(current)
    for key in ("requirement_versions", "artifact_digests"):
        have = [_item_key(x) for x in a.get(key) or ()]
        if any(_item_key(x) not in have for x in c.get(key) or ()):
            return False
    return True


def _item_key(x: Any) -> str:
    return content_digest(x) if isinstance(x, Mapping) else str(x)


def spec_denial(view, project_id: str) -> tuple[str, dict] | None:
    """CR-0016 revision 2 item 3, an independent "no" on the ELICITATION deliverable: the project's DRAFT requirements
    (Q03 returned them to DRAFT) whose SPEC approval was DENIED while it still binds the requirement exactly as it is
    now (the agent has not revised it since) and no live (REQUESTED or GRANTED) SPEC approval binds it. (digest,
    findings) where findings maps each such requirement to its denied approval and the failed checks the deciding
    service recorded (the evaluation operator's record:operator_decision; a human denial records none). None when
    there is no such requirement. The digest covers the requirement ids and the denied approvals, so a new denial is a
    new digest and a revised requirement drops out."""
    from asmh.req.api import requirement_binds, spec_binding, withdrawals_awaiting_owner
    # Fruntime-02 (pass 2): a member returned with its set by a DEFECTS requirement review, with no defect of its own,
    # has nothing to revise: it is resubmitted with the revised set (never a rework of its own)
    drafts = {p.entity_id for p in view.projections("requirement")
              if p.data.get("project_id") == project_id and p.state == "DRAFT" and not p.data.get("derived_from")
              and not (p.data.get("returned_with_set") and not p.data.get("quality_defects")
                       and (p.data.get("quality_review") or {}).get("review_id") == p.data.get("returned_with_set"))}
    drafts -= withdrawals_awaiting_owner(view, project_id)      # RUN-09: nothing to revise until the owner answers the proposal
    if not drafts:
        return None
    defective = {p.entity_id: thaw(p.data) for p in view.projections("requirement")
                 if p.entity_id in drafts and p.data.get("quality_defects")}
    denied: dict[str, list[str]] = {}
    live: set[str] = set()
    for a in view.projections("approval"):
        d = thaw(a.data)
        rid = (d.get("subject") or {}).get("id")
        if (d.get("kind") != "SPEC" or d.get("project_id") != project_id or rid not in drafts
                or (d.get("subject") or {}).get("type") != "requirement"):
            continue
        current = requirement_binds(view, rid)
        if a.state == "DENIED" and rid in defective:
            # paid run 51895543022: the binds also hold the digest of the set's automated review, which changes with any
            # other draft of the set. Defects the human review recorded stay until this requirement itself is revised
            # (revise_draft clears them), so its denial stands on its content alone; before, a rework that left it
            # unrevised hid it here and the run stalled with nothing opened and nobody asked
            current = {"artifact_digests": [spec_binding(defective[rid])]}
        if current is None or not _binds_cover(thaw(d.get("binds") or {}), current):
            continue                                  # made for other content: the agent revised it since
        if a.state == "DENIED":
            denied.setdefault(rid, []).append(a.entity_id)
        elif a.state in ("REQUESTED", "GRANTED"):
            live.add(rid)
    findings = {}
    for rid in sorted(set(denied) - live):
        apr = sorted(denied[rid])[-1]
        findings[rid] = {"approval": apr, "checks": DesignStageController._decision_checks(view, apr)}
        # checkpoint 23 fix wave Fruntime-02: a SPEC approval denied for the defects the human REQUIREMENT_REVIEW
        # recorded (C06.7) carries them to the requirements agent's rework
        q = view.projection("requirement", rid)
        qd = thaw(q.data) if q is not None else {}
        defects = list(qd.get("quality_defects") or ())
        if defects:
            ptr = qd.get("quality_review") or {}
            rv = view.projection("record:requirement_review", ptr.get("review_id")) if ptr.get("review_id") else None
            verdicts = thaw(rv.data).get("verdicts") or {} if rv is not None else {}
            findings[rid]["quality_defects"] = [
                {"defect": x, "evidence": (verdicts.get(f"{'SET' if x.startswith('set ') else rid}:"
                                                        f"{x.removeprefix('set ').split(' ', 1)[0]}") or {})
                 .get("evidence")} for x in defects]
    if not findings:
        return None
    return content_digest({"spec_denied": {r: f["approval"] for r, f in findings.items()}}), findings


class DesignStageController:
    """The controller's own steps of the design stage between agent proposals and human review (phase 1 fallbacks
    EXPERT_REVIEW_ROUTE and MANUAL_DESIGN_RECORD; C09.10, C10). `step(project_id)` is idempotent and runs after every
    step of the loop:

    * requests ONE REVIEW approval (role reviewer) for each current research plan and for the current design record
      whose current digest has no REQUESTED or GRANTED REVIEW yet; the record's author is listed in `authors`, so
      separation of duties keeps an agent or human author from reviewing its own record. A new version gets a new
      review; the old approval no longer binds the current digest;
    * accepts a PROPOSED ADR when SR-04 passes against the current claim ledgers (accept_adr); a failing ADR stays
      PROPOSED and blocks adrs_accepted;
    * registers the architecture checks for the current design record once a GRANTED REVIEW binds its digest.

    It decides nothing a guard decides: P05 and P07 still evaluate their own predicates."""

    def __init__(self, engine, approvals, clock: Callable[[], datetime], *, requested_by: Mapping[str, str] = None,
                 escalate: Callable[[str, Mapping[str, Any]], Any] | None = None, waits: Any = None,
                 compiler: Any = None,
                 before: Callable[[str], list[str]] | None = None, phase: int = 1,
                 timing_of: Callable[[str], Any] = lambda _pid: None,
                 plan_open: Callable[[Any, str, str], str | None] = lambda _view, _pid, _plan: None,
                 research_open: Callable[[Any, str], str | None] = lambda _view, _pid: "nobody derives claims here",
                 research: Callable[..., list[str]] = _no_research):
        """`escalate(project_id, payload)`: the control plane's owner ESCALATION port (CR-0022 condition 12). Without it
        a capability gap is still recorded and P07 still refuses (fail closed); only the owner request is missing.
        `waits` (checkpoint 23 pass 2 Fruntime-02): the plane's WaitBounds. A stage whose rework is spent, or whose
        rework task ended WITHOUT revising the denied deliverable (the same denial of the same content), is escalated
        to the owner through it (project held, one ESCALATION ask); the owner's GRANT (hold released) allows another
        bounded round of rework, a DENY is durable (only the owner re-opens it). Without it the stage is only recorded
        ESCALATED (as before: nothing asks the owner)."""
        self.engine, self.approvals, self.clock, self.escalate = engine, approvals, clock, escalate
        self.waits = waits
        self.timing_of = timing_of         # decision 9: as DesignStagePredicates
        self.research_open = research_open # phase 2: why the claims an ADR cites can still change (it is refused only when none can)
        self.research = research           # S5.1.3: as in adr_problems
        self.plan_open = plan_open         # phase 2: why the research of a plan still works (its REVIEW is asked when it has ended)
        self.phase = phase                 # the plane's deployed phase: which verification routes exist
        self.compiler = compiler           # phase 2: C10 (asmh.sched.phase2_design.DesignCompiler); None in phase 1
        self.before = before                    # phase 2: the C09 research plane's step (asmh.sched.phase2_research)
        self.requested_by = dict(requested_by or DESIGN_CONTROLLER)

    def _generation(self, project_id: str, kind: str) -> tuple[int, bool]:
        """(rework generation of the stage kind, held): the generation counts the owner's releases of the stage's
        escalation (WaitBounds), so the MAX_REWORK bound applies per owner decision; held = escalated and not
        released (or DENIED): nothing is done for the stage."""
        if self.waits is None:
            return 0, False
        key = stage_wait_key(kind)
        w = self.waits.record(project_id, key) or {}
        gen = int(w.get("generation", 0))
        if w.get("status") == "ESCALATED":
            if self.waits.owner_granted(project_id, key):
                return gen + 1, False
            return gen, self.waits.held(project_id, key)
        return gen, False

    def step(self, project_id: str) -> list[str]:
        from asmh.core.api import ReadView
        done: list[str] = self.compiler.step(project_id) if self.compiler is not None else []
        done += list(self.before(project_id)) if self.before is not None else []
        now = self.clock()
        with self.engine.store.read() as u:
            view = ReadView(u)
            reviews = self._reviews(view, project_id, now)
            todo_reviews = []
            for rec in plans_in_force(view, project_id):
                d = tuple(artifact_binds(view, rec.entity_id)["artifact_digests"])
                if (rec.entity_id, d) not in reviews and self.plan_open(view, project_id, rec.entity_id) is None:
                    todo_reviews.append((rec.entity_id, d, self._author(u, rec)))
            design = current_design_record(view, project_id)
            design_digest = design_record_digest(design.data) if design is not None else None
            if design is not None and (design.entity_id, design_digest) not in reviews and not (
                    self.compiler is not None and self.compiler.awaiting_owner(view, project_id, design)):
                todo_reviews.append((design.entity_id, (design_digest,), self._author(u, design)))
            adrs, todo_risks, refused = self._adrs(u, view, project_id, now)
            # CR-0016 (PROPOSED; recommended option implemented pending the owner's decision): a current research
            # plan or design record whose REVIEW of exactly this digest was DENIED gets ONE rework task of its stage
            # kind carrying the denial and the independent check's findings, bounded by MAX_REWORK per stage kind;
            # once exhausted the stage is ESCALATED to the owner (no task). No check, reviewer or guard is changed.
            # CR-0016 (APPROVED 2026-12-15, revision 2 item 3): bounded rework after an independent "no" on the
            # stage's current deliverable. Candidates, one per stage kind at most:
            #   RESEARCH / DESIGN: the REVIEW of exactly the current research plan / design record digest is DENIED;
            #   DISCOVERY: the DISCOVERY approval of exactly the project's current discovery_report_digest is DENIED;
            #   ELICITATION: the automated specification review (FR-RQ-07) of the current DRAFT set fails, so Q01
            #   cannot submit it.
            # Each carries the exact deliverable (record, digest, version) and the applicable findings. Nothing is
            # granted, submitted or relaxed: P02-P07, Q01 and every reviewer and approver stay as they are.
            pj = view.projection("project", project_id)
            pstate = None if pj is None else pj.state
            again = self._decide_again(view, project_id) if pstate in ("DESIGN", *BUILDING) else {}
            denied = self._denied(view, project_id)
            cands = []
            for kind, rec, dig in ([("RESEARCH", p, content_digest(p.data)) for p in plans_in_force(view, project_id)]
                                   + ([("DESIGN", design, design_digest)] if design is not None else [])):
                apr = denied.get((rec.entity_id, dig if kind == "DESIGN" else tuple(artifact_binds(view, rec.entity_id)["artifact_digests"])))
                if apr is None:
                    continue
                findings = {}
                if kind == "DESIGN":
                    comp, why = compilation_of(rec)
                    crit = approved_criteria(view, project_id)
                    # an ALTERNATIVE waiting for its architecture review is no finding of the author's
                    cov = derive_coverage(comp, crit, alternatives_approved=True, phase=self.phase) if comp is not None and crit \
                        else {"verdict": why or "NO_CRITERIA"}
                    findings = {k: v for k, v in cov.items() if v}
                cands.append((kind, rec.entity_id, dig, rec.version, apr, findings, "REVIEW_DENIED"))
            if self.compiler is not None and not any(c[0] == "DESIGN" for c in cands) and (
                    no := self.compiler.refused_sources(view, project_id, design)) is not None:
                cands.append(("DESIGN", design.entity_id, design_digest, design.version, no[0],
                              {"unresolved_low_confidence": no[1]}, "REVIEW_DENIED"))
            if again and not any(c[0] == "DESIGN" for c in cands):       # FR-02-2, FR-02-3: no design task was shown the refusal yet
                p = view.projection(f"record:{ADR}", min(again))
                cands.append(("DESIGN", p.entity_id, content_digest(p.data), p.version, None, {"refused_decisions": again}, "ADR_REFUSED"))
            if design is not None and not any(c[0] == "DESIGN" for c in cands) and (no := self._methods_denied(view, project_id, design)) is not None:
                # a criterion the named route cannot observe, or nobody is sure of: the design author's next version, with the person's words
                cands.append(("DESIGN", design.entity_id, no[0], design.version, no[1], {"verification_methods": METHODS_DENIED}, "REVIEW_DENIED"))
            ddig = thaw(pj.data).get("discovery_report_digest") if pstate == "DISCOVERY" else None
            apr = self._denied(view, project_id, kind="DISCOVERY").get((project_id, ddig)) if ddig else None
            if apr is not None:
                cands.append(("DISCOVERY", project_id, ddig, pj.version, apr, {}, "REVIEW_DENIED"))
            from asmh.req.api import constraints_sent_back
            spec = spec_review_failure(view, project_id) if pstate == "REQUIREMENTS" else None
            if spec is not None:
                cands.append(("ELICITATION", project_id, spec[0], pj.version, None, spec[1], "SPEC_REVIEW_FAILED"))
            elif pstate == "REQUIREMENTS" and (den := spec_denial(view, project_id)) is not None:
                # the SPEC approval of an unrevised DRAFT was DENIED (Q03): the elicitation agent revises it
                cands.append(("ELICITATION", project_id, den[0], pj.version, None, den[1], "SPEC_DENIED"))
            elif pstate == "REQUIREMENTS" and (back := constraints_sent_back(view, project_id)) is not None:
                # SW3-05: the owner's DENY keeps a refused constraint: one more rewrite by the elicitation agent
                cands.append(("ELICITATION", project_id, back[0], pj.version, None, back[1], "CONSTRAINT_SENT_BACK"))
            rework, unrevised = [], []
            for kind, rid, dig, ver, apr, findings, cause in cands:
                if self._live_task(view, project_id, kind):
                    continue
                gen, held = self._generation(project_id, kind)
                if held:
                    continue                 # escalated to the owner: nothing for this stage until released
                if self._reworked(view, project_id, kind, rid, dig, gen):
                    # Fruntime-02: this exact denial of this exact content already had its rework, the rework's OWN
                    # task has ended (or the stage is spent) and the deliverable is unchanged: the revision did not
                    # revise it. Bounded: the owner is asked (never a silent dead end; before, the trial ended STALLED
                    # with nothing pending)
                    if self._rework_ended(view, project_id, kind, rid, dig, gen):
                        unrevised.append((kind, rid, dig, cause))
                    continue
                if apr is not None:
                    decided = self._decision_checks(view, apr)
                    if decided:
                        findings = {**findings, "decision_checks": decided}
                rework.append((kind, rid, dig, ver, apr, findings, cause, self._attempts(view, project_id, kind, gen),
                               gen))
            gap = None
            if design is not None and (pstate == "DESIGN" or self.compiler is not None
                                       and self.compiler.unaccepted(view, project_id, design)):
                # CR-0022 condition 12: obligations of the current design no verifier route can observe are a
                # capability gap of the VERIFIER, escalated once per design digest; no rework task is opened for them
                comp_now, _ = compilation_of(design)
                # checkpoint 31 (E05): a design compiled against other requirement versions (its requirement was
                # superseded by a change) is STALE, refused by P07 on that ground and replaced by the change's design;
                # its obligations on no-longer-approved criteria are not a gap of the verifier, never escalated
                stale = comp_now is not None and requirement_version_problems(view, project_id, comp_now)
                gaps = [] if stale else capability_gaps(comp_now,
                                                        criteria_texts=approved_criterion_texts(view, project_id),
                                                        phase=self.phase, timing=self.timing_of(project_id))
                gid = capability_gap_id(project_id, design_digest) if gaps else None
                unsaid = unsaid_words(comp_now, criteria_texts=approved_criterion_texts(view, project_id), phase=self.phase,
                                      timing=self.timing_of(project_id)) if gaps else []
                seen = view.projection(f"record:{CAPABILITY_GAP_RECORD}", gid) if gaps else None
                # CORE2-05: a gap on record whose ask was never made (a stop, or a refused write, between the two) is asked now
                if gaps and (seen is None or not any(seen.data.get(k) for k in ("approval", "asks", "disposition"))
                             and (self.waits is not None or self.escalate is not None)):
                    gap = (gid, {"project_id": project_id, "record": design.entity_id, "digest": design_digest,
                                 "version": design.version, "gaps": gaps, "unsaid": unsaid, "only_unsaid": _only_unsaid(gaps, unsaid), "status": "ESCALATED",
                                 "cause": "VERIFIER_CAPABILITY_GAP"})
            methods = None
            if design is not None and pstate not in (None, "CANCELLED") and granted_on(view, project_id, "REVIEW", design.entity_id, design_digest, now):
                # a person signs how each criterion is verified, once per design, requirement versions and register of the verifier
                methods = self._methods_to_ask(view, project_id, design, reviews)
            undelivered = self._undelivered_design(view, project_id, design) if pstate == "DESIGN" else None
            checks_due = False
            if design is not None and granted_on(view, project_id, "REVIEW", design.entity_id, design_digest, now):
                prior = view.projection(f"record:{ARCH_CHECKS_RECORD}", checks_id(design.entity_id))
                checks_due = prior is None or prior.data.get("design_digest") != design_digest
        for aid, digests, author in todo_reviews:
            self.approvals.request(project_id=project_id, kind="REVIEW",
                                   scope={"action": "approve.REVIEW", "target": f"artifact/{aid}"},
                                   binds={"artifact_digests": list(digests)}, subject=("artifact", aid),
                                   requested_by=self.requested_by, required_role="reviewer",
                                   authors=[author] if author else [],
                                   idempotency_key=f"review:{aid}:{':'.join(digests)}")
            done.append(f"review requested {aid}")
        for adr, author in todo_risks:                      # FR-02-2: the owner, by name, accepts what the decision leaves open
            dg = content_digest(adr.data)
            self.approvals.request(project_id=project_id, kind="RISK_ACCEPTANCE",
                                   scope={"action": "approve.RISK_ACCEPTANCE", "target": f"artifact/{adr.entity_id}"},
                                   binds={"artifact_digests": [dg]}, subject=("artifact", adr.entity_id),
                                   requested_by=self.requested_by, required_role="owner", authors=[author] if author else [],
                                   idempotency_key=f"adr-risk:{adr.entity_id}:{dg}:{now.isoformat()}")
            done.append(f"risk acceptance requested {adr.entity_id}")
        for adr, body in refused:
            try:
                self.engine.put_record(ADR_REFUSAL, refusal_id(adr.entity_id), body, project_id=project_id, actor=self.requested_by,
                                       idempotency_key=f"adr-refusal:{adr.entity_id}:{body['adr_digest']}",
                                       expected_version=0)
            except Conflict:
                continue                                    # another step took it first
            done.append(f"adr refused {adr.entity_id}: {'; '.join(body['why'])}")
        if methods is not None:
            # the record the person is shown, written before the question: the approval binds the digest of its table
            if methods["write"]:
                self.engine.put_record("verification_methods", design.entity_id, methods["record"], project_id=project_id, actor=self.requested_by,
                                       expected_version=methods["version"], idempotency_key=f"methods-table:{design.entity_id}:{methods['digest']}:{methods['version']}")
            self.approvals.request(project_id=project_id, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"verification_methods/{design.entity_id}"},
                                   binds={"artifact_digests": [methods["digest"]]}, subject=methods["subject"], requested_by=self.requested_by,
                                   required_role="reviewer", authors=[a] if (a := methods["author"]) else [],
                                   required_acknowledgements=methods["acknowledgements"], expires_in_s=7 * 86400, idempotency_key=f"methods:{design.entity_id}:{methods['digest']}:{methods['n']}")
            done.append(f"signature on the verification methods requested {design.entity_id}")
        for adr_id in adrs:
            accept_adr(self.engine, adr_id, now=now, idempotency_key=f"accept:{adr_id}", research=self.research)
            done.append(f"adr accepted {adr_id}")
        for kind, rid, dig, ver, apr, findings, cause, n, gen in rework:
            try:
                done.append(self._rework(project_id, kind, rid, dig, ver, apr, findings, n, cause, gen))
            except Conflict:
                # another controller took this attempt slot first (a duplicate event or a concurrent step): the
                # next step re-reads committed state, so no second task and no lost escalation
                continue
        for kind, rid, dig, cause in unrevised:
            if self.waits is not None:
                b = self.waits.escalate(project_id, stage_wait_key(kind),
                                        f"stage {kind}: the rework of {rid} ({cause}) ended or is spent and the denied "
                                        f"deliverable is unchanged (digest {str(dig)[-16:]}): the owner decides "
                                        f"(GRANT: another bounded rework round; DENY: it stays held)",
                                        details={"kind": kind, "record": rid, "digest": dig, "cause": cause})
                if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED"):
                    done.append(f"stage {kind} escalated to the owner: unrevised after rework ({cause})")
        if undelivered is not None:
            done += self._ask_for_design(project_id, *undelivered)
        done += self._gaps_after_a_no(project_id)                        # first: an answer about a design that was replaced opens nothing
        done += self._gap_dispositions(project_id)
        if gap is not None:
            done.append(self._capability_gap(project_id, *gap))
        if checks_due:
            # the version too: a record that returns to an earlier content (SR-25 selection, a repeated submission) needs
            # its checks registered again, and the earlier key would only answer with the earlier registration
            register_arch_checks(self.engine, project_id,
                                 idempotency_key=f"checks:{design.entity_id}:{design.version}:{design_digest}")
            done.append(f"architecture checks registered {design.entity_id}")
        return done

    def _adrs(self, u, view, project_id: str, now: datetime) -> tuple[list[str], list, list]:
        """(ids to accept, [(ADR, author)] whose unresolved limitations the owner is asked to accept, [(ADR, refusal)] of those that nothing
        can cure any more). FR-02-2, FR-02-3: an ADR that is not accepted holds P05 and P07, so each one is on its way to an answer here."""
        accepted = {p.data.get("adr") for p in _records(view, ADR_ACCEPTANCE, project_id)}
        pj = view.projection("project", project_id)
        asked, noes = self._reviews(view, project_id, now, kind="RISK_ACCEPTANCE"), self._denied(view, project_id, kind="RISK_ACCEPTANCE")
        accept, ask, refuse = [], [], []
        for p in _records(view, ADR, project_id):
            if p.data.get("status") != "PROPOSED" or adr_refusal(view, p) is not None:
                continue
            why = adr_problems(view, project_id, p, now, self.research)
            if not why:
                accept += [p.entity_id] if p.entity_id not in accepted else []
                continue
            if pj is not None and pj.state in BUILDING:     # the design was accepted: what lapsed since asks nobody again, what turned out wrong does
                if p.entity_id in accepted and not (why := lost_support(view, project_id, p, now)):
                    continue
            elif pj is None or pj.state not in ("RESEARCH", "DESIGN"):
                continue                                    # no stage waits for it
            if self.research(view, project_id, _adr_body(p), "WAITS"):
                continue                                    # S5.1.3: an expert's REVIEW or a reproduction is still owed: no fault of the ADR
            dg = content_digest(p.data)
            no = noes.get((p.entity_id, dg)) if RISK_NEEDED in why else None
            if no is None and why == [RISK_NEEDED]:
                ask += [(p, self._author(u, p))] if (p.entity_id, dg) not in asked else []
            elif no is not None or self.research_open(view, project_id) is None:
                refuse.append((p, {"adr": p.entity_id, "adr_digest": dg, "approval": no,
                                   "why": [f"the owner did not accept its unresolved limitations ({no})"] if no else why,
                                   "before": sorted(t.entity_id for t in view.projections("task")
                                                    if t.data.get("project_id") == project_id and t.data.get("kind") == "DESIGN")}))
        return accept, ask, refuse

    @staticmethod
    def _decide_again(view, project_id: str) -> dict[str, list[str]]:
        """{refused ADR: why} no later design task answered. A FAILED_TERMINAL design task has its own question to the owner (K2 T15)."""
        out = {}
        for p in _records(view, ADR, project_id):
            no = adr_refusal(view, p)
            if no is not None and not decided_again(view, project_id, no) and not any(
                    t.data.get("project_id") == project_id and t.data.get("kind") == "DESIGN" and t.state == "FAILED_TERMINAL"
                    and t.entity_id not in no["before"] for t in view.projections("task")):
                out[p.entity_id] = no["why"]
        return out

    @classmethod
    def _undelivered_design(cls, view, project_id: str, design) -> tuple[str, int, list[str]] | None:
        """V-RCA-01: (task, its version, why its last design was refused) when the project's design work has ended and
        there is no design to go on with: none was accepted, or only one for requirements that have changed since. Nothing would move the
        project any more and nobody would know. A task that ended FAILED_TERMINAL has its own question to the owner (K2 T15)."""
        from asmh.adapters.api import refused_deliverable
        tasks = [t for t in view.projections("task") if t.data.get("project_id") == project_id and t.data.get("kind") == "DESIGN"]
        if not tasks or any(t.state not in TASK_ENDED for t in tasks):
            return None
        last = max(tasks, key=lambda t: t.last_seq)
        if last.state != "SUCCEEDED":
            return None
        if design is not None:
            comp, _ = compilation_of(design)
            if comp is None or not requirement_version_problems(view, project_id, comp):
                return None
        why = refused_deliverable(view, last)
        return None if why is None else (last.entity_id, last.version, why)

    def _ask_for_design(self, project_id: str, task: str, version: int, why: list[str]) -> list[str]:
        """One named question to the owner. GRANT: one more design task; DENY: the project stays held (the owner reopens the wait)."""
        from asmh.core.api import ReadView
        gen, held = self._generation(project_id, "DESIGN")
        if self.waits is None or held:
            return []
        with self.engine.store.read() as u:
            n = self._attempts(ReadView(u), project_id, "DESIGN", gen)
        findings, digest = {"refused": why}, content_digest({"design_task": task, "refused": why})
        if gen and not n:
            try:
                return [self._rework(project_id, "DESIGN", task, digest, version, None, findings, n, "DESIGN_NOT_ACCEPTED", gen)]
            except Conflict:
                return []
        b = self.waits.escalate(project_id, stage_wait_key("DESIGN"),
                                f"stage DESIGN: task {task} ended and no design was accepted; the last refusal said: "
                                f"{'; '.join(why)[:1500] or 'nothing (no design was submitted in a readable form)'}. The owner decides (GRANT: "
                                "one more design task; DENY: it stays held; or change the requirement behind it)",
                                details={"kind": "DESIGN", "record": task, "digest": digest, "cause": "DESIGN_NOT_ACCEPTED"})
        return ["stage DESIGN escalated to the owner: no design was accepted"] if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED") else []

    @staticmethod
    def _reviews(view, project_id: str, now: datetime, *, kind: str = "REVIEW") -> set[tuple[str, str]]:
        """(artifact, digest) pairs that need no new request of `kind`: a live review (REQUESTED or GRANTED and not yet
        expired; an expired one gets a new request) or a DENIED one. A denial of a digest stands: requesting a review of
        the same content again only repeats it (real-model run 4: 31 requests and denials of one design until the
        round limit); a new version of the record gets its own review."""
        out = set()
        for a in view.projections("approval"):
            d = thaw(a.data)
            if d.get("kind") != kind or d.get("project_id") != project_id \
                    or a.state not in ("REQUESTED", "GRANTED", "DENIED"):
                continue
            if a.state != "DENIED" and (not d.get("expires_at") or _parse(d["expires_at"]) <= now):
                continue
            dgs = tuple((d.get("binds") or {}).get("artifact_digests") or ())
            for dg in (*dgs, tuple(sorted(dgs))):            # and all of them together: a plan with what its research found
                out.add(((d.get("subject") or {}).get("id"), dg))
        return out

    def _methods_to_ask(self, view, project_id: str, design, reviews: set) -> dict | None:
        """The question about the verification methods of the current design, when it is not put yet: only for a design compiled against the
        requirements in force and without a criterion that has no route (that one is the capability gap's, and no yes may cover it)."""
        from asmh.verify.api import methods_problem, methods_question
        comp, _ = compilation_of(design)
        if comp is None or requirement_version_problems(view, project_id, comp) \
                or _unrouted(comp, approved_criterion_texts(view, project_id), phase=self.phase, timing=self.timing_of(project_id)) \
                or self.compiler is not None and self.compiler.unsettled(view, project_id, design):     # it may still be replaced: one question, not two
            return None
        how = {"phase": self.phase, "timing": self.timing_of(project_id)}
        q = methods_question(view, project_id, **how)
        if q is None:
            return None
        asked = [a for a in view.projections("approval") if (a.data.get("subject") or {}).get("type") == q["subject"][0]
                 and q["digest"] in ((a.data.get("binds") or {}).get("artifact_digests") or ())]
        if (design.entity_id, q["digest"]) in reviews and (any(a.state in ("REQUESTED", "DENIED") for a in asked)
                                                           or methods_problem(view, project_id, self.engine.confirmed_methods, **how) is None):
            return None                                          # open, or answered by a no or a signed yes; a yes without a valid signature is no answer: asked again
        n = len(asked)
        had = view.projection("record:verification_methods", design.entity_id)
        return {**q, "author": self._author(None, design), "n": n, "version": had.version if had is not None else 0,
                "write": had is None or had.data.get("table_digest") != q["digest"]}

    def _methods_denied(self, view, project_id: str, design) -> tuple[str, str] | None:
        """(digest, approval) when a person said no to the verification methods of the design as it is now."""
        from asmh.verify.api import methods_question
        q = methods_question(view, project_id, phase=self.phase, timing=self.timing_of(project_id))
        apr = None if q is None else self._denied(view, project_id).get((design.entity_id, q["digest"]))
        return None if apr is None else (q["digest"], apr)

    @staticmethod
    def _denied(view, project_id: str, *, kind: str = "REVIEW") -> dict[tuple[str, str], str]:
        """(subject, digest) -> the DENIED approval of `kind` of exactly that digest."""
        out = {}
        for a in view.projections("approval"):
            d = thaw(a.data)
            if d.get("kind") == kind and d.get("project_id") == project_id and a.state == "DENIED":
                dgs = tuple((d.get("binds") or {}).get("artifact_digests") or ())
                for dg in (*dgs, tuple(sorted(dgs))):
                    out[((d.get("subject") or {}).get("id"), dg)] = a.entity_id
        return out

    @staticmethod
    def _live_task(view, project_id: str, kind: str) -> bool:
        """An experiment task revises no plan, and one without a budget never runs: it holds no rework back."""
        return any(t.data.get("project_id") == project_id and t.data.get("kind") == kind and not t.data.get("research_of")
                   and t.state not in TASK_ENDED
                   for t in view.projections("task"))

    @staticmethod
    def _stage_reworks(view, project_id: str, kind: str) -> list:
        return [p for p in view.projections(f"record:{REWORK_RECORD}")
                if p.data.get("project_id") == project_id and p.data.get("kind") == kind]

    @classmethod
    def _attempts(cls, view, project_id: str, kind: str, generation: int = 0) -> int:
        """Rework records of the stage kind so far in this owner generation: durable (committed records), so restarts,
        new deliverable versions and runtime retries of a rework task never reset the bound; only the owner's release
        of the stage's escalation starts a new generation."""
        return sum(1 for p in cls._stage_reworks(view, project_id, kind)
                   if int(p.data.get("generation", 0)) == generation)

    @classmethod
    def _reworked(cls, view, project_id: str, kind: str, rid: str, dig: str, generation: int = 0) -> bool:
        """This exact (deliverable, digest) already has a rework record (task or escalation) in this generation."""
        return any(p.data.get("record") == rid and p.data.get("digest") == dig
                   and int(p.data.get("generation", 0)) == generation
                   for p in cls._stage_reworks(view, project_id, kind))

    @classmethod
    def _rework_ended(cls, view, project_id: str, kind: str, rid: str, dig: str, generation: int = 0) -> bool:
        """The rework of exactly (deliverable, digest) in this generation is over: its record is the stage's
        escalation (spent), or the rework task it opened (the task of the kind whose reason names this record and
        digest) has ended. A rework task still pending or running is not over."""
        recs = [p for p in cls._stage_reworks(view, project_id, kind) if p.data.get("record") == rid
                and p.data.get("digest") == dig and int(p.data.get("generation", 0)) == generation]
        if any(p.data.get("status") == "ESCALATED" for p in recs):
            return True
        mine = [t for t in view.projections("task") if t.data.get("project_id") == project_id
                and t.data.get("kind") == kind
                and any(isinstance(r, Mapping) and r.get("record") == rid and r.get("digest") == dig
                        for r in (thaw(t.data).get("reason") or ()))]
        return bool(mine) and all(t.state in TASK_ENDED for t in mine)

    @staticmethod
    def _decision_checks(view, approval_id: str) -> dict:
        """The failed checks the deciding service recorded for this denial, when it recorded any (the CR-0012
        evaluation operator's durable record:operator_decision, written by asmh-eval-operator before the decision took
        effect). A human denial records no reasons in K5 (approval has no reason field): empty."""
        rec = view.projection("record:operator_decision", approval_id)
        if rec is None:
            return {}
        d = thaw(rec.data)
        if d.get("outcome") != "DENY" or d.get("decided_by") != "asmh-eval-operator":
            return {}
        return {k: v for k, v in (d.get("checks") or {}).items() if v}

    def _rework(self, project_id: str, kind: str, rid: str, dig: str, version: int, approval: str | None,
                findings: Mapping, n: int, cause: str = "REVIEW_DENIED", generation: int = 0) -> str:
        from asmh.sched.project import open_planning_task
        escalate = n >= MAX_REWORK
        reason = ([{"type": "REVIEW_DENIED", "id": approval, "record": rid, "digest": dig, "version": version,
                    "findings": dict(findings)}]
                  if cause == "REVIEW_DENIED" else
                  [{"type": cause, "record": rid, "digest": dig, "version": version, "findings": dict(findings)}])
        body = {"project_id": project_id, "kind": kind, "record": rid, "digest": dig, "version": version,
                "approval": approval, "cause": cause, "findings": dict(findings), "attempt": n + 1,
                "status": "ESCALATED" if escalate else "REWORK_TASK", "generation": int(generation)}

        def then(ctx) -> None:
            if not escalate:
                from asmh.research.api import REPEATS, plan_task
                old = ctx.view.projection("task", plan_task(ctx.view, rid) or "") if kind == "RESEARCH" else None
                body_task.append(open_planning_task(     # the other research stands for the refused one, also for what depends on it
                    ctx, project_id, kind, reason=reason, **({"like": {**old.data, REPEATS: old.entity_id}} if old is not None else {})))

        body_task: list = []
        # one record per (project, stage kind, attempt slot), created with expected_version 0: two steps acting on the
        # same or different denials at once collide on the slot, so the bound can never be exceeded
        slot = f"attempt-{n + 1}" if not generation else f"g{generation}-attempt-{n + 1}"
        self.engine.put_record(REWORK_RECORD, rework_id(project_id, kind, slot), body,
                               project_id=project_id, actor=self.requested_by,
                               idempotency_key=f"rework:{project_id}:{kind}:{slot}", expected_version=0, then=then)
        if escalate and self.waits is not None:
            # Fruntime-02: a spent stage is the owner's decision now (hold + ESCALATION ask), never only a record
            self.waits.escalate(project_id, stage_wait_key(kind),
                                f"stage {kind}: {n} rework tasks spent without an accepted deliverable ({cause} of "
                                f"{rid}); the owner decides (GRANT: another bounded round; DENY: held)",
                                details={"kind": kind, "record": rid, "digest": dig, "cause": cause})
        why = {"SPEC_REVIEW_FAILED": f"failed specification review of {rid}",
               "CONSTRAINT_SENT_BACK": f"the owner keeps the refused constraint {', '.join(sorted(findings))}",
               "DESIGN_NOT_ACCEPTED": f"no design was accepted from task {rid}",
               "ADR_REFUSED": f"refused architecture decision {rid}",
               "SPEC_DENIED": f"denied SPEC approval of {', '.join(sorted(findings))}"}.get(cause, f"denied approval of {rid}")
        return (f"stage {kind} escalated: {why} after {n} rework tasks" if escalate
                else f"rework {kind} task {body_task[0] if body_task else ''} for {why}")

    def _capability_gap(self, project_id: str, gid: str, body: Mapping[str, Any]) -> str:
        """Record the gap (one per design digest, created with expected_version 0), then ask the owner. A concurrent
        step that recorded it first wins. Checkpoint 23 pass 3 P3-ER-02: with the plane's WaitBounds the ask IS a
        bounded ASK-ONLY wait (key :func:`capability_gap_wait_key`, ``hold=False``: the project is not held, as
        before): one ESCALATION bound to the wait's escalation digest (never the project's changing binds), asked
        again when it lapses (``held``/``reask_lapsed``), the owner's decision consumed once (the wait DISPOSED). Without WaitBounds, the bare escalation port (asked
        again on a lapse up to MAX_GAP_ASKS, then UNDECIDED and listed: _gap_dispositions)."""
        from asmh.core.api import ReadView
        with self.engine.store.read() as u:                              # V-YAD-02: now, when a no to the replaced design is on record
            if u.projections.get(f"record:{CAPABILITY_GAP_RECORD}", gid) is None:
                body = {**body, **_noes_before(ReadView(u), project_id, body["gaps"], body["unsaid"])}
        try:
            self.engine.put_record(CAPABILITY_GAP_RECORD, gid, dict(body), project_id=project_id,
                                   actor=self.requested_by, idempotency_key=f"capgap:{gid}", expected_version=0)
        except Conflict:
            pass
        with self.engine.store.read() as u:                              # the record as it is, also when it was there before
            p = u.projections.get(f"record:{CAPABILITY_GAP_RECORD}", gid)
        if p is None or any(p.data.get(k) for k in ("approval", "asks", "disposition")):
            return f"verifier capability gap already recorded {gid}"
        body = thaw(p.data)
        apr, extra, noes = None, {}, list(body.get("noes") or ())
        if self.waits is not None:
            key = capability_gap_wait_key(gid)
            r = self.waits.escalate(project_id, key, self._gap_question(body),
                                    details={"reason": "VERIFIER_CAPABILITY_GAP", "record": body["record"],
                                             "digest": body["digest"], "gaps": list(body["gaps"])[:20], "noes": noes},
                                    hold=False)     # ask-only, as before: a gap never held the project
            apr, extra = r.get("escalation"), {"wait": key, "asks": 1}
        elif self.escalate is not None:
            apr, extra = self.escalate(project_id, {"reason": "VERIFIER_CAPABILITY_GAP", "record": body["record"],
                                                    "digest": body["digest"], "gaps": list(body["gaps"]),
                                                    **({"noes": noes} if noes else {})}), {"asks": 1}
        if extra:
            # P2-RV-04: the owner's decision of this ask is consumed (_gap_dispositions); keep which ask it is
            self._update_gap(project_id, gid, {**({"approval": apr} if isinstance(apr, str) and apr else {}), **extra},
                             f"capgap-ask:{gid}{_round(body)}")
        return f"verifier capability gap escalated {body['record']}: {len(body['gaps'])} obligation(s) unroutable"

    @staticmethod
    def _gap_question(body: Mapping[str, Any]) -> str:
        """V-UBA-02: what the owner reads: each gap in the design's words (the first ones; the rest is in the wait's details), then what
        each answer does."""
        if body.get("only_unsaid"):
            where: dict[str, list[str]] = {}
            for e in body["unsaid"]:
                where.setdefault(str(e["said"])[:120], []).append(str(e["obligation"]))
            rows = [f"{said!r} ({', '.join(obs[:3])}{f' and {len(obs) - 3} more' if len(obs) > 3 else ''})" for said, obs in where.items()]
            what = "it does not say for certain what these words, expected effects or events are"
        else:
            rows = [str(g)[:220] for g in body["gaps"]]
            what = f"{len(rows)} obligation(s) no verifier route of this control plane can observe"
        no = ("one more design task, which is shown your words: say what is meant, or that it is left out" if _no_opens(body) == "DESIGN" else
              "a requirements revision task; if that changes nothing, your next no has the design written once more")
        shown: list[str] = []
        while len(shown) < len(rows) and len("; ".join([*shown, rows[len(shown)]])) <= 480:
            shown.append(rows[len(shown)])
        more = f"; and {len(rows) - len(shown)} more" if len(rows) > len(shown) else ""
        again = " You said no to this before, and the design still says it." if body.get("noes") else ""
        return (f"VERIFIER_CAPABILITY_GAP: design record {body['record']}: {what}: {'; '.join(shown)}{more}.{again} The owner decides (DENY: {no}; "
                "GRANT: the owner withdraws or defers the requirement, or changes its words)")

    def _gaps_after_a_no(self, project_id: str) -> list[str]:
        """V-UBA-01: the owner's no opened a task, the task has ended and the design is still the same one: nothing would move the project any
        more, so the gap is open again and the next step asks. Not while anybody works on it or is asked something, and not for a task
        that ended FAILED_TERMINAL, which has its own question (K2 T15). A gap of a design that was replaced, or that is for requirements
        that changed since, is over, and so is its question; when exactly that design is the current one again, it is asked about again."""
        from asmh.core.api import ReadView
        from asmh.sched.waits import maintenance_questions
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            pj, design = view.projection("project", project_id), current_design_record(view, project_id)
            comp = compilation_of(design)[0] if design is not None else None
            current = design_record_digest(design.data) if comp is not None and not requirement_version_problems(view, project_id, comp) else None
            gaps = [p for p in view.projections(f"record:{CAPABILITY_GAP_RECORD}") if p.data.get("project_id") == project_id]
            used = [p for p in gaps if p.data.get("wait") and p.data.get("disposition")]
            over = [p for p in gaps if p.data.get("digest") != current and p.data.get("approval") and not p.data.get("disposition")]
            told = maintenance_questions(view, project_id) | {p.data.get("approval") for p in gaps if p.data.get("disposition") == "SUPERSEDED"}
            busy = _author_at_work(view, project_id) or any(
                a.state == "REQUESTED" and a.data.get("project_id") == project_id and a.entity_id not in told for a in view.projections("approval"))
            again = []
            for p in gaps if pj is not None and pj.state == "DESIGN" and not busy else ():
                if p.data.get("digest") == current and p.data.get("disposition") == "SUPERSEDED":
                    again.append((p, None))
                elif p.data.get("digest") == current and p.data.get("disposition") in ("REVISION_TASK", "DESIGN_TASK"):
                    mine = [t for t in view.projections("task") if t.data.get("project_id") == project_id and any(
                        isinstance(r, Mapping) and r.get("record") == p.entity_id and r.get("answer", p.data.get("approval")) == p.data.get("approval") for r in t.data.get("reason") or ())]
                    if mine and (last := max(mine, key=lambda t: t.last_seq)).state != "FAILED_TERMINAL":
                        again.append((p, last.entity_id))
        for p in used if self.waits is not None else ():                 # V-WAC-03: a stop came before the answer was marked as used
            self.waits.dispose(project_id, p.data["wait"], approval=p.data["approval"])
        for p in over:
            dec = None
            if p.data.get("wait") and self.waits is not None:
                if (dec := self.waits.owner_decision(project_id, p.data["wait"])) is not None:
                    self.waits.dispose(project_id, p.data["wait"], approval=dec[1])
                self.waits.settle(project_id, p.data["wait"])
            if self._update_gap(project_id, p.entity_id, {"disposition": "SUPERSEDED", **({"decision": dec[0], "approval": dec[1]} if dec else {})}, f"capgap-over:{p.entity_id}:{p.version}", version=p.version):
                out.append(f"verifier capability gap {p.entity_id}: its design was replaced: not asked any more")
        for p, task in again:
            noes = [*thaw(p.data).get("noes", ()), *([{"approval": p.data.get("approval"), "task": task, "opened": p.data["disposition"]}]
                                                     if p.data.get("decision") == "DENIED" else ())]
            if self._update_gap(project_id, p.entity_id, {"noes": noes, "again": int(p.data.get("again") or 0) + 1, **dict.fromkeys(("approval", "asks", "wait", "disposition", "decision"))},
                                f"capgap-again:{p.entity_id}:{p.version}", version=p.version):
                out.append(f"verifier capability gap {p.entity_id}: "
                           + (f"{task} ended and the design is unchanged" if task else "its design is the current one again") + ": the owner is asked again")
        return out

    def _update_gap(self, project_id: str, gid: str, change: Mapping[str, Any], idem: str,
                    version: int | None = None, then: Any = None) -> bool:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{CAPABILITY_GAP_RECORD}", gid)
        if p is None or (version is not None and p.version != version):
            return False
        try:
            self.engine.put_record(CAPABILITY_GAP_RECORD, gid, {**thaw(p.data), **dict(change)},
                                   project_id=project_id, actor=self.requested_by, idempotency_key=idem,
                                   expected_version=p.version, then=then)
            return True
        except Conflict:
            return False

    def _gap_dispositions(self, project_id: str) -> list[str]:
        """Checkpoint 23 pass 2 P2-RV-04: the owner's decision of a VERIFIER_CAPABILITY_GAP escalation has a
        disposition (before, nothing read it and P07 refused again, so the run STALLED at DESIGN):

        * DENIED, and every gap is only an effect or event that the author did not say for certain (V-UBA-01), or a requirements
          task after an earlier no left the gap there (V-WAC-01): ONE more DESIGN task (reason VERIFIER_CAPABILITY_GAP_DENIED)
          that is shown the owner's words;
        * any other DENIED: the owner refuses to carry the gap: ONE ELICITATION revision task (reason
          VERIFIER_CAPABILITY_GAP_DENIED, the unroutable obligations and the requirements they come from) asks the
          requirements agent to bring the requirements behind the gap back to what phase 1 verifies, through the
          existing change path (consultation to the owner, then clarification; P06 replans);
        * GRANTED: the owner takes the change on themselves (withdraw or defer the requirement through the same
          change path): recorded OWNER_CHANGE and listed as the owner's pending work (human_needs) while the design
          is unchanged. P07 is not relaxed: phase 1 still never passes a design with an unroutable obligation
          (CR-0022 condition 12).

        One answer opens at most one task, whose reason names it (`answer`). A DENIED waits while another author is at work
        (`_author_at_work`): a new design ends the question (`_gaps_after_a_no`), otherwise the answer counts then.

        Checkpoint 23 pass 3 P3-ER-02: an ask that LAPSED undecided (EXPIRED, REVOKED, STALE, ...) is never silent:
        a WaitBounds gap (``wait``) is asked again by the wait itself (``held``; the reask_lapsed sweep too) and its
        decision is read through ``owner_decision`` (this wait's own ask; the wait is then DISPOSED); a
        bare-port gap is asked again through the escalation port (a new payload: a new ask) up to MAX_GAP_ASKS, then
        recorded UNDECIDED and listed in human_needs."""
        from asmh.core.api import ReadView
        from asmh.sched.project import open_planning_task
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            gaps = [(p.entity_id, p.version, thaw(p.data)) for p in view.projections(f"record:{CAPABILITY_GAP_RECORD}")
                    if p.data.get("project_id") == project_id and p.data.get("approval")
                    and not p.data.get("disposition")]
            states = {gid: (view.projection("approval", d["approval"]).state
                            if view.projection("approval", d["approval"]) is not None else None)
                      for gid, _, d in gaps}
        for gid, ver, d in gaps:
            st, used = states.get(gid), None
            if d.get("wait"):
                if self.waits is None:
                    continue
                dec = self.waits.owner_decision(project_id, d["wait"])
                if dec is None:
                    self.waits.held(project_id, d["wait"])           # asks again when the ask lapsed (F-core-03)
                    cur = (self.waits.record(project_id, d["wait"]) or {}).get("escalation") or {}
                    if cur.get("approval") and cur["approval"] != d.get("approval") and \
                            self._update_gap(project_id, gid, {"approval": cur["approval"]},
                                             f"capgap-reask:{gid}:{cur['approval']}", version=ver):
                        out.append(f"verifier capability gap {gid}: the owner's open ask is {cur['approval']} "
                                   "(the wait's own; a lapsed one is asked again)")
                    continue
                st, used = dec[0], dec[1]
            elif st not in ("GRANTED", "DENIED", "REQUESTED"):
                if self.escalate is None:
                    continue
                asks = int(d.get("asks") or 1)
                lapsed = list(d.get("lapsed") or ()) + [{"approval": d.get("approval"), "state": st}]
                if asks >= MAX_GAP_ASKS:
                    if self._update_gap(project_id, gid, {"disposition": "UNDECIDED", "lapsed": lapsed,
                                                          "disposed_at": self.clock().isoformat()},
                                        f"capgap-undecided:{gid}", version=ver):
                        out.append(f"verifier capability gap {gid}: {asks} owner asks lapsed undecided: listed as "
                                   "the owner's pending decision")
                    continue
                try:
                    apr = self.escalate(project_id, {"reason": "VERIFIER_CAPABILITY_GAP", "record": d.get("record"),
                                                     "digest": d.get("digest"), "gaps": list(d.get("gaps") or ()),
                                                     "ask": asks + 1, "lapsed": d.get("approval")})
                except Exception as e:                                # noqa: BLE001 (the port refused: next round)
                    out.append(f"verifier capability gap {gid}: asking again refused ({type(e).__name__})")
                    continue
                if isinstance(apr, str) and apr and self._update_gap(
                        project_id, gid, {"approval": apr, "asks": asks + 1, "lapsed": lapsed},
                        f"capgap-reask:{gid}:{asks + 1}", version=ver):
                    out.append(f"verifier capability gap {gid}: the owner's {st or 'absent'} ask asked again ({apr})")
                continue
            if st not in ("GRANTED", "DENIED"):
                continue
            kind = _no_opens(d)
            disp = "OWNER_CHANGE" if st == "GRANTED" else "DESIGN_TASK" if kind == "DESIGN" else "REVISION_TASK"
            reason = [{"type": "VERIFIER_CAPABILITY_GAP_DENIED", "record": gid, "digest": d.get("digest"), "answer": used or d.get("approval"),
                       "findings": {"unsaid": list(d.get("unsaid") or ()), "gaps": list(d.get("gaps") or ())} if kind == "DESIGN" else {"gaps": list(d.get("gaps") or ()),
                                    "why": ("no verifier route measures what these obligations ask for on this control "
                                            "plane; the owner DENIED carrying the gap") if self.engine.deployed_phase >= 2 else
                                           ("phase 1 has no verifier route for these obligations (non-functional "
                                            "targets such as latency, throughput, availability or load are not "
                                            "verified in phase 1); the owner DENIED carrying the gap")}}]
            made: list = []

            def then(ctx, reason=reason, made=made, st=st, kind=kind) -> None:
                if st == "DENIED":
                    if _author_at_work(ctx.view, project_id):
                        raise Conflict("another author is at work: the answer waits for that")
                    made.append(open_planning_task(ctx, project_id, kind, reason=reason))
            try:
                self.engine.put_record(CAPABILITY_GAP_RECORD, gid, {**d, "approval": used or d.get("approval"), "disposition": disp, "decision": st,
                                                                    "disposed_at": self.clock().isoformat()},
                                       project_id=project_id, actor=self.requested_by,
                                       idempotency_key=f"capgap-disposition:{gid}{_round(d)}", expected_version=ver, then=then)
            except Conflict:
                continue
            if used is not None:
                self.waits.dispose(project_id, d["wait"], approval=used)     # used once: not listed as DENIED
            out.append(f"verifier capability gap {gid}: owner {st}: "
                       + (f"{'design' if kind == 'DESIGN' else 'revision'} task {made[0]}" if made else "the owner changes the requirement"))
        return out

    def human_needs(self, project_id: str) -> list[dict]:
        """P2-RV-04: the owner's pending work on a capability gap they GRANTED (they withdraw or defer the requirement
        behind it through the requirement change path) while the design it was found in is still current.
        P3-ER-02: and a gap whose bare-port asks all lapsed undecided (UNDECIDED: the owner decides it, or changes the
        requirement). (A WaitBounds gap's open ask is an open approval of the project, listed as such.)"""
        from asmh.core.api import ReadView
        with self.engine.store.read() as u:
            view = ReadView(u)
            design = current_design_record(view, project_id)
            cur = design_record_digest(design.data) if design is not None else None
            out = []
            for p in view.projections(f"record:{CAPABILITY_GAP_RECORD}"):
                if p.data.get("project_id") != project_id or p.data.get("digest") != cur:
                    continue
                if p.data.get("disposition") == "OWNER_CHANGE":
                    out.append({"kind": "VERIFIER_CAPABILITY_GAP_OWNER_CHANGE", "record": p.entity_id,
                                "gaps": list(p.data.get("gaps") or ())[:6],
                                "action": "withdraw or defer the requirement(s) behind the unroutable obligations "
                                          "through the requirement change path "
                                          + ("(no verifier route of this control plane measures them; P07 refuses)"
                                             if self.engine.deployed_phase >= 2 else
                                             "(phase 1 cannot verify non-functional targets; P07 refuses)")})
                elif p.data.get("disposition") == "UNDECIDED":
                    out.append({"kind": "VERIFIER_CAPABILITY_GAP_UNDECIDED", "record": p.entity_id,
                                "gaps": list(p.data.get("gaps") or ())[:6], "asks": p.data.get("asks"),
                                "action": "the owner's escalation of this verifier capability gap lapsed undecided "
                                          f"{p.data.get('asks')} times: withdraw or defer the requirement(s) behind "
                                          "it through the requirement change path (P07 refuses the design until "
                                          "then)"})
            return out

    def refused_work(self, project_id: str) -> list[dict]:
        """V-RCA-01: what the owner's question about a FAILED_TERMINAL stage task is about: the last refusal of its deliverable. The
        escalation itself (K2 T15) names only the task."""
        from asmh.adapters.api import refused_deliverable
        from asmh.core.api import ReadView
        from asmh.sched.accepted_work import STAGES
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for t in view.projections("task"):
                if t.data.get("project_id") != project_id or t.state != "FAILED_TERMINAL" or t.data.get("kind") not in STAGES \
                        or self._live_task(view, project_id, t.data["kind"]):
                    continue
                if why := refused_deliverable(view, t):
                    out.append({"kind": "STAGE_WORK_REFUSED", "stage": t.data["kind"], "task": t.entity_id, "refused": why,
                                "action": "answer the task's escalation (GRANT: the task runs again; DENY: it stays stopped), or change the "
                                          "requirement behind the refusal"})
        return sorted(out, key=lambda x: x["task"])

    @staticmethod
    def _author(u, rec) -> str | None:
        """The submitter stamped on the record by the controller (`submitted_by`; never taken from the content)."""
        actor = thaw(rec.data).get("submitted_by")
        if isinstance(actor, Mapping) and actor.get("id"):
            return str(actor["id"])
        return None


__all__ = ["ADR", "ADR_ACCEPTANCE", "ADR_REFUSAL", "adr_refusal", "CAPABILITY_GAP_RECORD", "MAX_GAP_ASKS", "capability_gap_wait_key", "approved_criterion_texts", "DesignStageController", "MAX_REWORK", "capability_gap_id", "capability_gaps", "REWORK_RECORD", "rework_id", "spec_denial", "spec_review_failure", "ARCH_CHECKS", "ARCH_CHECKS_RECORD", "CLAIM_LEDGER", "COMPARISON",
           "DESIGN_CONTROLLER", "DesignStagePredicates", "INTERFACE_CONTRACT", "interface_contract_problems",
           "approved_requirement_versions", "requirement_version_problems", "configuration_problems", "setting_reference_problems", "contract_slips", "open_slips", "unsaid_words", "said_then_withdrawn", "DESIGN_REFUSAL", "criterion_setting_refs", "cli_only_criteria",
           "current_cli_only_criteria", "criteria_by_product_validation",
           "latest_interface_contracts", "RESEARCH_PLAN", "accept_adr",
           "acceptance_id", "adr_problems", "approved_criteria", "artifact_binds", "checks_id", "compilation_of",
           "content_digest", "derive_coverage", "derive_flow_compat", "granted_on", "put_artifact",
           "adr_submission_problems", "register_arch_checks", "sr04_adr", "submit_adr"]
