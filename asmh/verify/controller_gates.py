"""The gate items of a merge tree in the verification controller's service (asmh/verify/controller_service.py): evaluated and signed here (FR-VR-11,
FR-AC-01 to FR-AC-03, FR-DT-05 to FR-DT-07; LLD C10.8, C13.19, C18.4). There is one call, ``gate_evidence``. It names a gate; :data:`GATES` says what is
evaluated for it. The control plane does not say what the result is and cannot ask for a certain one: whatever is found here is signed, a FAIL and an
UNVERIFIABLE too. The same functions decide on a plane that signs itself (asmh/verify/gate_checks.py, asmh/verify/trace_facts.py).

What the service establishes itself: the requirements and the design that are approved (asmh/verify/controller_approved.py), the tree (its own merge of the
candidate into the target revision, or the commit that was integrated) and all that is counted, read or run in it, the runs behind a target or an
observation (its own, from its own log), the evidence that a trace rests on (its own signatures, over an ancestor of the integrated commit), and a person's
confirmation of the design's mapping (their signature).

What it takes from the control plane, and the signed text says so: which architecture decisions are accepted and the rules that they name (the
controller accepts a decision, no person signs it); a decision that was named once for a design is not left out without a word; when coding began and a
target was set; how the build is cut into tasks; what a builder stated about its code, which counts only where the code shows it.

A new item is one more row of GATES: a :class:`Gate` with a function (session, job, asked) -> :class:`Found`."""
from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, NamedTuple, Sequence

from asmh.arch.api import compile_adr_checks, design_record_digest
from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, extract_tree, record_digest, thaw, tree_archive, workdirs
from asmh.thread.api import EvidenceProducer, TraceBaseline, TraceValidator, trace_builder
from asmh.verify import gate_checks as G
from asmh.verify import controller_release_data as D
from asmh.verify import controller_release_drills as W
from asmh.verify import controller_release_gates as R
from asmh.verify import controller_release_staging as P
from asmh.verify import trace_facts as T
from asmh.verify.controller_approved import approved
from asmh.verify.controller_constraints import git, merged_tree, person_decided
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_reviews import scope_problems
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.quality_route import measures
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID, EvidencePublisher

RULES, MAPPED, GATE = "RULES", "MAPPED", "GATE"
MOST_LINKS = 2000                                                    # as asmh.sched.phase2_trace.MAX_COVERAGE_LINKS


@dataclass
class Asked:
    """One question, with what the service holds for it: `what`: the approved requirements and design; `repo`: the commits that were handed over; `root`,
    `files`: the tree, as the service exported it; `about`: what the control plane names for this gate."""
    what: Any
    repo: Path
    root: Path
    files: Mapping[str, str]
    elsewhere: Sequence[str]
    commit: str
    tree: str
    task: str
    tasks: Mapping[str, Mapping[str, Any]]
    about: Mapping[str, Any]
    environment: str
    policy_bundle: Mapping[str, str]
    phase: int
    at: str


@dataclass
class Found:
    """`items`: name -> {outcome, details, scope, gate_item?}; `taken`: what of it is the control plane's word, in words; `value`: what the control plane
    stores beside the evidence; `extra`: further fields of the record of an item."""
    suite: Mapping[str, str]
    items: Mapping[str, Mapping[str, Any]]
    taken: str
    value: Mapping[str, Any]
    extra: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)


def _named(about: Any, shape: Mapping[str, type | tuple]) -> dict[str, Any]:
    if not isinstance(about, Mapping) or set(about) != set(shape) or not all(isinstance(about[k], t) for k, t in shape.items()):
        raise ValidationError(f"this gate is asked about with exactly {sorted(shape)}")
    return {k: thaw(about[k]) for k in shape}


def _runs(session: Any, a: Asked, target: str, merge_request: str) -> list[dict[str, Any]]:
    """This service's own verifications of the merge of the candidate into ``target`` for this merge request and build task, the oldest first (P2-IR03).
    Every run was told its request before it had a result, and its commit names what it merges. A run of the same tree for another request, commit or
    target is none of them."""
    return [{"attempt": e["run"], "run": e["verifying_run"], "outcome": e["outcome"], "tests": e["observed"], "coverage": e["coverage"], "parents": e["parents"],
             "environment": e["environment"], "approved": e["approved"]} for e in session.service.details.read(session.project)
            if (e.get("merge_request"), e.get("tree"), e.get("task"), e.get("parents")) == (merge_request, a.tree, a.task, [target, a.commit])]


# ------------------------------------------------------------------------------------------------------ ARCHITECTURE
def architecture(session: Any, job: Any, a: Asked) -> Found:
    """ARC-1 and ARC-3: every rule of the accepted decisions on the tree. ``decisions``: the accepted ones; ``rules``: {name: {kind, spec}} that a person
    recorded; ``ended``: {decision: why it is no longer one}."""
    about = a.about
    decisions = sorted((dict(d) for d in about["decisions"]), key=lambda d: str(d.get("id")))
    if not all(isinstance(d.get("id"), str) and d.get("project_id") == session.project and isinstance(d.get("version"), int) and isinstance(
            d.get("checks") or [], list) and all(isinstance(c, Mapping) for c in d.get("checks") or []) for d in decisions):
        raise ValidationError("an accepted decision is named with its id, its version, its checks and its project")
    _remembered(session, a, decisions, about["ended"])
    specs, problems = G.rule_specs(decisions, lambda ref, kind: (r["spec"] if (r := about["rules"].get(ref)) is not None and r.get("kind") == kind else None))
    checks, gaps = compile_adr_checks(decisions, specs)
    results = G.architecture_results(checks, a.files, a.elsewhere, a.what.design, G.sandbox_commands(session.service.executor, a.root))
    items = {k: {"scope": "GATE_ITEM", "gate_item": {"gate": "ARCHITECTURE", "item": k}, **r} for k, r in G.architecture_items(
        decisions, checks, results, [*problems, *gaps]).items()}
    return Found({"suite_id": G.ARCH_SUITE, "digest": G.architecture_suite(decisions, specs, a.what.design)}, items,
                 f"the merge into {about['target']}; decisions {[d['id'] for d in decisions]} accepted and {sorted(about['ended'])} ended as the control plane has them",
                 {"results": results})


def _remembered(session: Any, a: Asked, decisions: Sequence[Mapping[str, Any]], ended: Mapping[str, Any]) -> None:
    """A decision that was accepted under the approved design does not disappear, or change its rules, in silence."""
    design = record_digest(a.what.design)
    mine = {d["id"]: [d["version"], record_digest(d)] for d in decisions}
    with session.scope_lock:
        known: dict[str, list] = {}
        for e in session.service.entries(session.project):
            if e["kind"] == RULES and e["design"] == design:
                known = {**known, **e["decisions"]}
        if lost := sorted(i for i, was in known.items() if (mine[i] != was and mine[i][0] <= was[0] if i in mine else not str(ended.get(i) or "").strip())):
            raise PolicyDenied(f"the architecture decisions {lost[:5]} were accepted under this design, and are now left out or changed without a word")
        if any(known.get(i) != now for i, now in mine.items()):
            session.service.ledger(session.project, {"kind": RULES, "session": session.id, "design": design, "decisions": mine})


# ------------------------------------------------------------------------------------------------------ QUALITY
def quality(session: Any, job: Any, a: Asked) -> Found:
    """QLT-1: every approved target, measured in the tree or in this service's own runs of it. ``dated``: {target: {set_at, late?}} by the control plane's
    log (FR-AC-03, set before coding). ``merge_request``, ``attempt``: the request, and the run that verified it last ("" where no target is measured in
    a run). Only what this service measured for that request counts, in the environment in force, under the approvals in force and with the protected
    tests in force. That last run has to be such a one itself: no older run speaks in its place."""
    from asmh.req.api import tree_entries
    about = a.about
    reqs, dated = a.what.requirements, about["dated"]
    targets = G.quality_targets(reqs)
    if set(dated) != {t["id"] for t in targets} or not all(isinstance(d, Mapping) and set(d) <= {"set_at", "late"} for d in dated.values()):
        raise PolicyDenied(f"the targets that are approved here are {[t['id'] for t in targets]}: for each of them, and no other, it is said when it was set")
    criteria = {t["id"]: set(reqs[t["id"]].get("criteria") or ()) for t in targets}
    approved_now = T.approved_inputs(reqs, a.what.design)
    scopes = {t: G.target_scope(a.what.design, cs, a.what.texts, a.phase) for t, cs in criteria.items() if measures(reqs[t]) not in (None, "TREE")}
    mine = _runs(session, a, about["target"], about["merge_request"]) if scopes else []
    if (last := mine[-1]["run"] if mine else "") != about["attempt"]:
        raise PolicyDenied(f"the last verification of merge request {about['merge_request'][:60]} for this commit and target revision was the run "
                           f"{last or 'none'} here, not {about['attempt'][:60] or 'none'}")
    runs = G.of_these_inputs(mine, latest=about["attempt"], target=about["target"], commit=a.commit, environment=a.environment, approved=approved_now)

    def in_force(obligation: str) -> list[tuple[str, str]]:
        return [(t["handle"], t["body_digest"]) for t in session.store.usable_tests(CONTROLLER, obligation, purpose="the tests that measure a quality target")]
    suite = G.quality_suite(G.quality_rules(targets, approved_now, a.phase), merge_request=about["merge_request"], commit=a.commit, target=about["target"],
                            attempt=about["attempt"], tests=G.measuring_tests(a.what.design, {c for t in scopes for c in criteria[t]}, in_force))
    measured = G.measure_targets(targets, reqs, scopes, G.tree_measures(a.files, tree_entries(a.repo, a.tree), a.elsewhere), a.tree, runs, in_force)
    verdict, rows, text = G.quality_result([{**t, **dated[t["id"]]} for t in targets], measured)
    return Found({"suite_id": G.QUALITY_SUITE, "digest": suite}, {"QLT-1": {
        "scope": "GATE_ITEM", "gate_item": {"gate": "QUALITY", "item": "QLT-1"}, "outcome": verdict, "details": f"{len(rows)} targets, rows {record_digest(rows)}: {text}"}},
        f"the merge into {about['target']} for merge request {about['merge_request']}; when each target was set and coding began, as the control plane's log has it; "
        f"its runs {[r['attempt'] for r in runs]}, not counted {[r['attempt'] for r in mine if r['attempt'] not in {x['attempt'] for x in runs}]} (they, or "
        "the last of them, ran in another environment or under other approvals)",
        {"verdict": verdict, "rows": rows})


# ------------------------------------------------------------------------------------------------------ TRACE
def trace(session: Any, job: Any, a: Asked) -> Found:
    """The validator's report of the integrated tree, and REQ-2 and ARC-2 by it. ``integrated``: the commit on the protected branch; ``design``: the
    design's record; ``mapping``: {packet, signed} of the persons' reviews of designs and their mappings; ``evidence``: the signed records that the criteria rest on;
    ``stated``: what builders said about their code; ``merge_request``: the request that was
    integrated, whose own verification shows what the tests executed; ``report``: {artifact_id, version,
    design} under which the control plane keeps the report and the design."""
    about = a.about
    design, comp, reqs, commit = about["design"], a.what.design, T.requirement_facts(a.what.requirements), a.commit
    if design.get("project_id") != session.project or record_digest(design.get("content")) != record_digest(comp):
        raise PolicyDenied("the record of the design is not that of the design that is approved here")
    changed = _changed(a, about["integrated"])
    unread: dict[str, str] = {}
    symbols = T.tree_symbols(a.files, unread)
    target = git(a.repo, "rev-parse", "--verify", "-q", f"{about['integrated']}^1").stdout.decode().strip()
    run = T.last_completed(_runs(session, a, target, about["merge_request"]))
    coverage, regions = T.executed_symbols(run["coverage"], symbols), T.changed_regions(changed, commit, symbols)
    version_of = _versions(a, reqs, comp, symbols, run, commit)
    ref = {"artifact_id": str(about["report"].get("design")), "digest": record_digest(comp)}
    links = trace_builder.from_compilation(comp, ref, at=a.at, commit=commit, version_of=version_of)
    signed = _confirmed(session, about["mapping"])
    confirmed = {(x["from"]["id"], x["edge"], x["to"]["id"]) for x in links if x["edge"] == "realises" and _mapped(x) in signed}
    links += _implemented(session, comp, symbols, about["stated"], version_of, commit, a.at)
    links += _provenance(session, a, version_of, commit)
    links += T.executed_links(session.project, links, symbols, regions, coverage, run["tests"], lambda ob: version_of("TEST_OBLIGATION", ob), commit=commit, at=a.at,
                              most=MOST_LINKS)
    kinds, obligations = T.behaviour_kinds(comp)
    rows, more = _verified(session, a, about["evidence"], about["integrated"], kinds, obligations, version_of)
    links = list({x["link_id"]: x for x in [*links, *(lk for lk, _ob, _seen in rows), *more]}.values())
    versions = {(n["type"], n["id"]): str(n["version"]) for x in links for n in (x["from"], x["to"])}
    baseline = TraceBaseline(
        project_id=session.project, source_commit=commit, requirement_set_digest=record_digest(reqs), compilation=ref, requirements=reqs,
        symbols={s["id"]: s for s in symbols}, changed_regions=regions, interfaces=T.interface_facts(comp), protected_paths=T.PROTECTED_PATHS, behaviour_kinds=kinds,
        obligations=obligations, observations=T.observations(rows, obligations), confirmations=confirmed, coverage=coverage)
    res = TraceValidator(baseline, lambda t, i: versions.get((t, i)), phase=a.phase).run(links, version=_whole(about["report"].get("version")), created_at=a.at)
    status = {d["link_id"]: d["status"] for d in res["decisions"]}
    report = res["report"]
    return Found({"suite_id": G.TRACE_SUITE, "digest": T.trace_suite(reqs, design_record_digest(design))},
                 T.trace_items(report, comp, [{**x, "status": status[x["link_id"]]} for x in links], commit),
                 f"integrated as {about['integrated']}; task {a.task} as the control plane cut the build; {len(about['evidence'])} records of this service's evidence; "
                 f"run {run['attempt']}; {len(confirmed)} links of the design's mapping confirmed by a person" + (f"; not read {sorted(unread)[:5]}" if unread else ""),
                 {"report": report, "feedback": res["findings"]["feedback"]},
                 {"TRACE": {"trace_report": {"artifact_id": str(about["report"].get("artifact_id")), "digest": record_digest(report)}}})


def _whole(version: Any) -> int:
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValidationError("the report is kept under an id and a version from 1")
    return version


def _changed(a: Asked, integrated: str) -> list[str]:
    """The files that the integrated commit changed on the protected branch; refused when it holds another tree, or not the verified commit."""
    tree = git(a.repo, "rev-parse", "--verify", "-q", f"{integrated}^{{tree}}")
    if tree.returncode or tree.stdout.decode().strip() != a.tree or len(integrated) != 40:
        raise PolicyDenied(f"the integrated commit {integrated[:12]} was not handed over or does not hold the tree {a.tree[:12]}")
    if git(a.repo, "merge-base", "--is-ancestor", a.commit, integrated).returncode:
        raise PolicyDenied(f"the commit {integrated[:12]} does not hold the verified commit {a.commit[:12]}")
    parent = git(a.repo, "rev-parse", "--verify", "-q", f"{integrated}^1")
    if parent.returncode:
        return []
    r = git(a.repo, "diff", "--name-only", "--no-renames", "-z", parent.stdout.decode().strip(), integrated)
    if r.returncode:
        raise ValidationError(f"what the commit {integrated[:12]} changed cannot be read")
    return [p for p in r.stdout.decode("utf-8", "backslashreplace").split("\0") if p]


def _versions(a: Asked, reqs: Mapping[str, Mapping], comp: Mapping[str, Any], symbols: Sequence[Mapping[str, Any]], run: Mapping[str, Any], commit: str
              ) -> Callable[[str, str], str | None]:
    """The version of a node as this service holds it; None: there is no such node here."""
    code = {s["id"]: s["version"] for s in symbols}
    nodes = {"REQUIREMENT": {r: d["version"] for r, d in reqs.items()}, "CRITERION": {c: d["version"] for d in reqs.values() for c in d["criteria"]},
             "INTERFACE": {i["id"]: T.interface_version(i) for i in comp.get("interfaces") or []},
             "TEST_OBLIGATION": {o["id"]: record_digest(o) for o in comp.get("test_obligations") or []}, "CODE_SYMBOL": code,
             "TEST": {**{t: code[t] for t in run["coverage"] if t in code}, **{t["handle"]: t["test_digest"] for ts in run["tests"].values() for t in ts}},
             "TASK": dict.fromkeys(a.tasks, "1"), "COMMIT": {commit: commit}}
    return lambda kind, i: nodes.get(kind, {}).get(i)


def _confirmed(session: Any, shown: Sequence[Any]) -> set[str]:
    """What persons signed of the designs' mappings: :func:`_mapped` of every link of an interface to a criterion that it realises. Each decision is
    taken once: a key that is revoked later takes no confirmation away."""
    entries = [e for e in session.service.entries(session.project) if e["kind"] == MAPPED]
    known, out = {e["decision"] for e in entries}, {m for e in entries for m in e["links"]}
    for s in shown:
        try:
            subject, digest = str(s["packet"]["approval"]["subject"]["type"]), record_digest(s["signed"]["body"])
        except (KeyError, TypeError) as e:
            raise ValidationError(f"a person's decision about a design comes as its packet and the signed decision ({type(e).__name__})") from None
        if digest in known:
            continue
        if subject not in ("design_mapping", "artifact"):
            raise PolicyDenied("only a person's review of a design or of its mapping confirms the mapping")
        body, what = person_decided(session, s, subject, "design_compilation", "reviewer")
        comp = what["about"].get("content") or {}
        if body["verdict"] != "APPROVE" or what["binds"] != {"artifact_digests": [design_record_digest(what["about"])]}:
            raise PolicyDenied("OWNER: the signed review confirms no mapping of the design that it shows")
        links = [_mapped(x) for x in trace_builder.from_compilation(
            comp, {"artifact_id": str(s["packet"]["approval"]["subject"]["id"]), "digest": digest}, at="", commit="", version_of=_at_design(comp)) if x["edge"] == "realises"]
        session.service.ledger(session.project, {"kind": MAPPED, "session": session.id, "decision": digest, "links": links, "person": body["reviewer"]["identity"]})
        out |= set(links)
    return out


def _mapped(link: Mapping[str, Any]) -> str:
    return record_digest([link["from"], link["edge"], link["to"]])


def _at_design(comp: Mapping[str, Any]) -> Callable[[str, str], str | None]:
    """The versions of the interfaces and criteria that a design was made for."""
    versions = {str(r["id"]): str(r["version"]) for r in comp.get("requirement_versions") or ()}
    interfaces = {i["id"]: T.interface_version(i) for i in comp.get("interfaces") or ()}
    return lambda kind, i: interfaces.get(i) if kind == "INTERFACE" else versions.get(i.split(".", 1)[0]) if kind == "CRITERION" else None


def _implemented(session: Any, comp: Mapping[str, Any], symbols: Sequence[Mapping[str, Any]], stated: Sequence[Any], version_of: Callable, commit: str, at: str) -> list[dict]:
    """`implements` links: the symbols whose signature matches, and what a builder stated about a symbol that is there."""
    out = []
    said = [dict(r) for r in stated if isinstance(r, Mapping) and r.get("node_type") == "CODE_SYMBOL" and r.get("commit") == commit
            and version_of("CODE_SYMBOL", str(r.get("node_id"))) == r.get("node_version")]
    if len(said) != len(stated):
        raise ValidationError("a builder's statement names a symbol of the tree, at its version, for the verified commit")
    for i in comp.get("interfaces") or []:
        iv = version_of("INTERFACE", i["id"])
        out += trace_builder.from_ast(session.project, symbols, [i], interface_version=iv, at=at, commit=commit)
        have = {x["link_id"] for x in out}
        out += [x for x in trace_builder.from_provenance(session.project, [r for r in said if r.get("interface") == i["id"]], interface_version=iv, at=at,
                                                         by=trace_builder.DERIVER) if x["link_id"] not in have]
    return out


def _provenance(session: Any, a: Asked, version_of: Callable, commit: str) -> list[dict]:
    """The commit's task and what it serves: by the cut of the build, whose criteria name the requirements, and by the commit's own trailers."""
    from asmh.req.api import commit_message
    ev = [{"method": "PROVENANCE_RECORD", "ref": f"task {a.task} of the build"}]
    dg, task = record_digest({"task": a.task, "commit": commit, "cut": a.tasks[a.task]}), ("TASK", a.task, "1")
    of = sorted({str(c).split(".", 1)[0] for c in a.tasks[a.task].get("acceptance_criteria_refs") or ()})
    return [trace_builder.link(session.project, "produced_by", ("COMMIT", commit, commit), task, origin="STRUCTURAL_ANALYSIS", at=a.at, commit=commit, digest=dg, evidence=ev),
            *(trace_builder.link(session.project, "depends_on", task, ("REQUIREMENT", r, v), origin="STRUCTURAL_ANALYSIS", at=a.at, commit=commit, digest=dg, evidence=ev)
              for r in of if (v := version_of("REQUIREMENT", r)) is not None),
            *trace_builder.from_trailers(session.project, [{"sha": commit, "message": commit_message(a.repo, commit) or ""}], version_of, at=a.at)]


def own_evidence(session: Any, a: Asked, shown: Sequence[Any], integrated: str, version_of: Callable) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """(record, line of the ledger) of each envelope: a PASS that this service signed about a criterion for a commit that ``integrated`` holds, under what is
    approved and in force now, and that nobody revoked. Any other one is refused."""
    lines = session.service.entries(session.project)
    signed = {e["envelope"]: e for e in lines if e["kind"] == "EVIDENCE"}
    revoked = {e["evidence"] for e in lines if e["kind"] == REVOCATION}
    for envelope in shown:
        line = signed.get(record_digest(envelope))
        if line is None or line["evidence"] in revoked:
            raise PolicyDenied("a criterion rests on evidence that this service signed and that nobody revoked, never on another record")
        rec = json.loads(base64.b64decode(envelope["payload"]))["predicate"]          # its digest is that of one signed here
        req, commit = rec["subject"].get("requirement") or {}, rec["subject"]["source_commit"]
        crit, own_product = req.get("criterion_id"), rec["test_suite"]["suite_id"] == PRODUCT_SUITE_ID
        why = [w for w, bad in (
            ("it is no PASS", rec["result"]["outcome"] != "PASS"), ("its requirement is not approved at that version", version_of("CRITERION", str(crit)) != str(req.get("version"))),
            ("it was made under another policy", rec["policy_bundle"] != dict(a.policy_bundle)),
            ("it was made in another environment", rec["environment_digest"] != a.environment and not own_product),
            ("its commit is not part of what was integrated", git(a.repo, "merge-base", "--is-ancestor", commit, integrated).returncode != 0)) if bad]
        if why:
            raise PolicyDenied(f"the evidence {rec['id']} does not show {str(crit)[:60]} for what is approved and integrated now: {'; '.join(why)}")
        yield rec, line


def _verified(session: Any, a: Asked, shown: Sequence[Any], integrated: str, kinds: Mapping[str, str], obligations: dict[str, list[dict]], version_of: Callable
              ) -> tuple[list[tuple[dict, str, str]], list[dict]]:
    """(for each PASS record: its `verifies` link, its obligation, what was seen of the stated behaviour; `implements` links of the commits). Each record is
    one that this service signed for a commit that the integrated one holds, under what is approved and in force now, and that nobody revoked."""
    observed = {e["run"]: e["observed"] for e in session.service.details.read(session.project) if "observed" in e}
    by_id = {o["id"]: o for o in a.what.design.get("test_obligations") or ()}
    rows, links = [], []
    for rec, line in own_evidence(session, a, shown, integrated, version_of):
        req, commit, ob = rec["subject"].get("requirement") or {}, rec["subject"]["source_commit"], rec.get("obligation_id")
        crit = req.get("criterion_id")
        ref = [{"method": "TEST_RESULT", "ref": rec["id"]}]
        about = dict(origin="STRUCTURAL_ANALYSIS", at=a.at, commit=commit, digest=rec["subject"]["artifact_digests"][0], evidence=ref)
        lk = trace_builder.link(session.project, "verifies", ("EVIDENCE", rec["id"], str(rec["version"])), ("CRITERION", crit, version_of("CRITERION", crit)), **about)
        if ob not in {o["id"] for o in obligations.get(crit, [])}:   # e.g. a product validation journey (CR-0018)
            obligations.setdefault(crit, []).append({"id": ob, "kind": "TEST"})
        tests = (observed.get(line["run"]) or {}).get(ob) or ()
        rows.append((lk, ob, T.stated_behaviour((by_id.get(ob) or {}).get("contract"), tests) if crit in kinds else "PASS"))
        links += [trace_builder.link(session.project, "implements", ("COMMIT", commit, commit), ("INTERFACE", i, v), **about)
                  for i in (by_id.get(ob) or {}).get("interfaces") or () if (v := version_of("INTERFACE", i)) is not None]
    return rows, links


class Gate(NamedTuple):
    """One row: `find` evaluates; `about`: what the control plane names for it, by type; `merges`: the tree is that of the candidate merged into
    ``about["target"]`` here, not yet integrated; `of_task`: it is about the work of one build task. A release is about none."""
    find: Callable[[Any, Any, Asked], Found]
    about: Mapping[str, type | tuple]
    merges: bool = False
    of_task: bool = True


GATES = {
    "ARCHITECTURE": Gate(architecture, {"target": str, "decisions": (list, tuple), "rules": Mapping, "ended": Mapping}, merges=True),
    "QUALITY": Gate(quality, {"target": str, "merge_request": str, "attempt": str, "dated": Mapping}, merges=True),
    "TRACE": Gate(trace, {"integrated": str, "design": Mapping, "mapping": (list, tuple), "evidence": (list, tuple), "stated": (list, tuple), "merge_request": str,
                          "report": Mapping}),
    "RELEASE_PRODUCT": Gate(R.product, R.PRODUCT, of_task=False),
    "RELEASE_SUPPLY": Gate(R.supply, R.SUPPLY, of_task=False), "RELEASE_SECURITY": Gate(R.security, R.SECURITY, of_task=False),
    "RELEASE_DATA": Gate(D.data, D.DATA, of_task=False), "RELEASE_STAGING": Gate(P.staging, P.STAGING, of_task=False),
    "RELEASE_DRILLS": Gate(W.drills, W.DRILLS, of_task=False)}                             # CR-0137, proposed


def gate_evidence(session: Any, job: Any, *, gate: str, repository: str, commit: str, tree: str, task: str, tasks: Mapping[str, Mapping[str, Any]] | None,
                  about: Mapping[str, Any], environment_digest: str, phase: int, native: Any, policy_bundle: Mapping[str, str], created_at: str) -> dict[str, Any]:
    """{evidence: [the signed records], outcomes: {item: outcome}, value: what was found in full} of one row of GATES for the tree ``tree`` of ``commit``."""
    from asmh.req.api import outside_tree, tree_texts
    row = GATES.get(gate) if isinstance(gate, str) else None
    if row is None:
        raise ValidationError(f"this service evaluates no gate {str(gate)[:60]}")
    about = _named(about, row.about)
    if problems := scope_problems(session, policy_bundle):
        raise PolicyDenied(f"no evidence for the gate {gate}: " + "; ".join(problems), issues=problems)
    what = approved(session, design=True)
    if not row.of_task and task != "":
        raise ValidationError(f"the gate {gate} is about no build task")
    if row.of_task and (not isinstance(tasks, Mapping) or task not in tasks):
        raise PolicyDenied(f"task {str(task)[:80]} is none of the build tasks that were shown")
    if (env := record_digest(session.verification_identity(phase, native))) != environment_digest:
        raise PolicyDenied(f"the verification environment here is {env}, not {str(environment_digest)[:80]}")
    repo = session.repository(repository)
    if not isinstance(commit, str) or len(commit) != 40 or git(repo, "cat-file", "-e", f"{commit}^{{commit}}").returncode:
        raise ValidationError(f"the commit {str(commit)[:60]} was not handed over")
    if not isinstance(tree, str) or len(tree) != 40:
        raise ValidationError("the tree of a gate is named by its id")
    with workdirs.held("gate", session._sub("verify")) as d:
        if row.merges and (own := merged_tree(repo, about["target"], commit)) != tree:              # this also makes the tree's object
            raise PolicyDenied(f"the candidate merged into {about['target'][:12]} is the tree {own[:12]} here, not {tree[:12]}")
        if git(repo, "cat-file", "-e", f"{tree}^{{tree}}").returncode:
            raise PolicyDenied(f"the tree {tree[:12]} is not in the commits that were handed over")
        root = Path(d) / "tree"
        root.mkdir()
        extract_tree(tree_archive(repo, tree)[0], root, outside=False)
        files = tree_texts(root)
        found = row.find(session, job, Asked(what, repo, root, files, outside_tree(repo, tree, files), commit, tree, task, tasks, about, env, dict(policy_bundle), phase, created_at))
    number = "gate_" + secrets.token_hex(12)
    session.service.ledger(session.project, {
        "kind": GATE, "session": session.id, "run": number, "gate": gate, "candidate": commit, "tree": tree, "task": task, "suite": found.suite["digest"],
        "requirements": what.decision, "design": record_digest(what.design), "outcomes": {k: i["outcome"] for k, i in found.items.items()}, "taken": found.taken,
        **({"unmatched": T.unmatched_of(found.items["ARC-2"]["details"])} if "ARC-2" in found.items else {})})
    publisher = EvidencePublisher(EvidenceProducer(session.signing), None, session.project, lambda: created_at, dict(policy_bundle), session.harness_version)
    out = []
    for name, i in found.items.items():
        details = f"{found.taken}: {i['details']}"
        envelope = publisher.producer.produce(publisher.tree_record(
            scope=i["scope"], gate_item=i.get("gate_item"), commit=commit, tree=tree, outcome=i["outcome"], suite=found.suite, environment_digest=env,
            details=details, logs_digest=bytes_digest(details.encode()), extra=found.extra.get(name)))
        session.signed_evidence(run=number, attempt=number, key=f"{name}#{tree}", candidate=commit, envelope=envelope, bundle=policy_bundle, created_at=created_at)
        out.append(envelope)
    return {"evidence": out, "outcomes": {k: i["outcome"] for k, i in found.items.items()}, "value": thaw(dict(found.value))}


JOBS: dict[str, Callable[..., Any]] = {"gate_evidence": gate_evidence}
__all__ = ["GATES", "JOBS", "Asked", "Found", "gate_evidence"]
