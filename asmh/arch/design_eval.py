"""The phase 2 design evaluation set and its scorer (S2.4.1, S2.4.2, S2.6.4; AT-FR-AC-01, -03, -05, -09).

A set is a folder: ``set.json`` {id, version, purpose, cases {case id: digest}} and one folder per case with ``case.json`` (the
request, the requirements, the decisions, and the ``reference``) and ``repository/`` (the files the project tracks). Every set
this module loads is a DEVELOPMENT set: a sealed or held-out case has no place in this repository and is refused.

The scorer reads what the control plane RECORDED for a case (an observation, written by the runner: the design record of the
compiler, the owner's questions, the committed tasks, the rules and targets in force) and the case's reference. It asks no model
and never reads what a designer says about its own result. The metrics are the ones the acceptance tests name:

  schema_valid      every compilation is schema-valid (AT-FR-AC-05)
  questions         low-confidence extractions become elicitation questions, and only those (AT-FR-AC-05)
  task_order        implementation tasks follow the compiled order (AT-FR-AC-05)
  interface_rules   SR-08: signature keys, postconditions, no state an agent claimed (AT-FR-AC-09); none of them empty in substance:
                    a payload that rules nothing out, a postcondition no test could decide
  obligations       SR-10, SR-01: an obligation for every approved criterion, derived ones included; a missing result of any of
                    them leaves the set incomplete (AT-FR-AC-09); each asserts what the criterion makes observable
  adr_checks        each accepted ADR with a checkable rule has an executable check in the verifier's suite (AT-FR-AC-01)
  quality_targets   the quality gate's own record lists every target with its check result (AT-FR-AC-03)
  reference         the design has the interfaces, with the content the request asks of them (fields and their types, results, errors,
                    units, tolerance; asmh.arch.design_content), says nothing against them, and has the sources' readings and the order the case's author expects

A reference is written from the request and the requirements of its case, never from a design. It says for every criterion what an
assertion must observe (``assertions``), and for every expected interface and exchanged event which content it needs; `load_set`
refuses a case that leaves one out, so a case cannot be passed by names alone. It allows other names, notations and structures: what a
criterion fixes (a path, a query, a JSON key, a status, an exception) is written as such, what is free as a role, a type or a meaning. A
statement that contradicts the case fails it even when another one agrees; one nobody can decide by rule is not shown (design_facts).

A case passes when every metric that applies to it passes; the set passes when every case does and each metric was measured by at
least one. A case without an observation, an observation of another version of a case, and an empty set fail.

TRUST: the quality rows are the gate's record as it stored it (its own digest is recomputed; the runner reads it from the store).
Whoever writes the observation decides the score, so a run that counts must keep it beside the event log it came from; the
digests only tie a result to the exact text of the case."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.arch.adr_checks import compile_checks, run_check, suite_problems
from asmh.arch.compiler import criterion_realisers, order_problems
from asmh.arch.coverage import cli_only_criteria
from asmh.arch.design_content import (CONTENT_KEYS, FACETS, assertion_problems, content_problems, declared, field_problems, names_of, schema_of, serves, vacuous,
                                      want_problems, words_problems)
from asmh.arch.semantic import SIGNATURE_KEYS, sr08_interface
from asmh.core.api import ValidationError, bytes_digest, record_digest

PURPOSE = "DEVELOPMENT"
METRICS = ("schema_valid", "questions", "task_order", "interface_rules", "obligations", "adr_checks", "quality_targets", "reference")
VERDICTS = ("PASS", "FAIL", "UNVERIFIABLE")


# ------------------------------------------------------------------------------------------------ the set
def case_digest(folder: Path) -> str:
    """Over every file of the case; a link is refused (it could show other text later)."""
    files = {}
    for p in sorted(folder.rglob("*")):
        if p.is_symlink():
            raise ValidationError(f"{p}: a case holds no links")
        if p.is_file():
            files[p.relative_to(folder).as_posix()] = bytes_digest(p.read_bytes())
    return record_digest(files)


def reference_problems(case: Mapping[str, Any]) -> list[str]:
    """What the reference of a case leaves unsaid: a criterion without the values its assertions must observe, an expected interface or
    exchange without content, a name of something the case does not have."""
    ref = case.get("reference") or {}
    crit = [c["key"] for r in case["requirements"] for c in r["criteria"]]
    ifaces, said = ref.get("interfaces") or {}, ref.get("assertions") or {}
    out = [f"criterion {c}: not said what its assertions observe" for c in crit if not any(said.get(c) or ())]
    out += [f"unknown criterion {c}" for c in sorted(set(said) - set(crit) | {c for w in ifaces.values() for c in w["criteria"]} - set(crit))]
    out += [f"interface {n}: no content is asked of it" for n, w in ifaces.items() if not any(w.get(k) for k in CONTENT_KEYS)]
    out += words_problems(ref.get("words") or {})
    out += [f"interface {n}: {p}" for n, w in ifaces.items() for p in want_problems(w)]
    out += [f"flow {f.get('between')}: needs two expected interfaces and fields" for f in ref.get("flows") or ()
            if len(set(f.get("between") or ()) & set(ifaces)) != 2 or not f.get("fields")]
    out += [f"criterion {c}: no expected interface realises it" for c in crit if not any(c in w["criteria"] for w in ifaces.values())]
    return out if ifaces else [*out, "no interface is expected"]


def load_set(root: str | Path) -> dict[str, Any]:
    """{id, version, digest, cases {id: case}}; refuses an empty set, a case that is not listed, missing or altered, and a case
    that is not marked as a development case."""
    root = Path(root)
    man = json.loads((root / "set.json").read_text())
    if man.get("purpose") != PURPOSE:
        raise ValidationError(f"{root}: a design evaluation set of this repository is a {PURPOSE} set, not {man.get('purpose')!r}")
    listed, found = man.get("cases") or {}, sorted(p.parent.name for p in root.glob("*/case.json"))
    if not listed or sorted(listed) != found:
        raise ValidationError(f"{root}: the manifest lists {sorted(listed)}, the folder holds {found}")
    cases = {}
    for cid, digest in listed.items():
        if case_digest(root / cid) != digest:
            raise ValidationError(f"{cid}: the case is not the one version {man['version']} lists")
        case = json.loads((root / cid / "case.json").read_text())
        if case.get("id") != cid or case.get("set") != PURPOSE:
            raise ValidationError(f"{cid}: not marked as a {PURPOSE} case of this id")
        if why := reference_problems(case):
            raise ValidationError(f"{cid}: the reference is incomplete: {'; '.join(why)}")
        cases[cid] = {**case, "digest": digest, "folder": str(root / cid)}
    return {"id": man["id"], "version": man["version"], "digest": record_digest(man), "cases": cases}


# ------------------------------------------------------------------------------------------------ one case
def _matches(iface: Mapping[str, Any], want: Mapping[str, Any], keys: Mapping[str, str]) -> bool:
    """Whether the interface is meant to be the expected one, by kind, criteria (``any_criterion``: one of them is enough) and signature
    text. What it says is judged after that (`content_problems`)."""
    sig = iface.get("signature") or {}

    def text(v: Any) -> str:
        return v if isinstance(v, str) else json.dumps(v, sort_keys=True)
    crit, mine = {keys[c] for c in want["criteria"]}, set(iface.get("realises") or ())
    return iface.get("kind") in want["kind"] and bool(crit & mine if want.get("any_criterion") else crit <= mine) \
        and all(k in sig and re.search(rx, text(sig[k])) for k, rx in (want.get("signature") or {}).items()) \
        and (not want.get("request") or serves(sig.get("operation"), want["request"]))


def _own_names(comp: Mapping[str, Any], ref: Mapping[str, Any], meant: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, list[str]]:
    """{role: the design's own name for it}, over every place where the reference needs a field of that role."""
    uses: dict[str, list[Any]] = {}
    for name, w in (ref.get("interfaces") or {}).items():
        for facet, f in ((facet, f) for facet in FACETS for f in w.get(facet) or () if f.get("role")):
            uses.setdefault(f["role"], []).extend((i["id"], declared(i, facet, comp), f) for i in meant[name])
    return {r: names_of(r, us, ref.get("words")) for r, us in uses.items()}


def _expected_interfaces(comp: Mapping[str, Any], ref: Mapping[str, Any], keys: Mapping[str, str]) -> tuple[dict[str, list[str]], list[str]]:
    """({expected name: the interfaces that are it}, problems) over the reference's interfaces and the events they exchange."""
    ifaces, found, problems = {i["id"]: i for i in comp.get("interfaces") or ()}, {}, []
    own = _own_names(comp, ref, {n: [v for v in ifaces.values() if _matches(v, w, keys)] for n, w in (ref.get("interfaces") or {}).items()})
    for name, w in (ref.get("interfaces") or {}).items():
        near = {i: content_problems(v, w, comp, own, ref.get("words")) for i, v in ifaces.items() if _matches(v, w, keys)}
        found[name] = [i for i, ps in near.items() if not ps] or list(near)
        if not near:
            problems.append(f"no interface is the expected {name} ({'/'.join(w['kind'])} for {w['criteria']})")
        elif all(near.values()):
            i, ps = min(near.items(), key=lambda x: (len(x[1]), x[0]))
            problems.append(f"{i} is not the expected {name}: " + "; ".join(ps))
    payload = {e["name"]: schema_of(e.get("payload_schema")) for e in comp.get("events") or ()}
    for f in ref.get("flows") or ():
        a, b = (set(found.get(x, ())) for x in f["between"])
        events = sorted({d["event"] for d in comp.get("data_flows") or () if {d["producer"], d["consumer"]} & a and {d["producer"], d["consumer"]} & b})
        left = {e: [p for w in f["fields"] for p in field_problems("the payload's fields", [payload.get(e, {})], w, own.get(w.get("role", ""), ()), ref.get("words"))] for e in events}
        if not events:
            problems.append(f"no event passes between {f['between'][0]} and {f['between'][1]}")
        elif all(left.values()):
            problems.append(f"event {events[0]} between {f['between'][0]} and {f['between'][1]}: " + "; ".join(left[events[0]]))
    return found, problems


def _quality_problems(case: Mapping[str, Any], record: Any, ids: Mapping[str, str]) -> list[str]:
    """AT-FR-AC-03 over the gate's evaluation record (record:quality_evaluation) of the increment: whole, unaltered, and every target of the
    case in it with its check and a result that rests on what the gate measured."""
    targets = {r["key"]: r["target"] for r in case["requirements"] if r.get("target")}
    if not isinstance(record, Mapping) or not record:
        return ["the quality gate recorded no evaluation"]
    if record.get("digest") != record_digest({k: v for k, v in record.items() if k != "digest"}) or not record.get("tree") or not record.get("suite"):
        return ["the quality gate's record is not whole: its digest, tree or suite does not hold"]
    listed = record.get("targets") or ()
    rows, out = {r.get("target"): r for r in listed}, []
    for k, t in targets.items():
        r = rows.get(ids.get(k))
        if r is None:
            out.append(f"{k}: target {t['target']!r} is not listed")
            continue
        if not ((r.get("check") or {}).get("ref") and r.get("verdict") in VERDICTS and r.get("why")):
            out.append(f"{k}: listed without its check or result")
        elif r["verdict"] != "UNVERIFIABLE" and (r.get("measured") is None or not r.get("measurement_ref")):
            out.append(f"{k}: {r['verdict']} without a measurement")
        if r.get("verdict") != t["verdict"]:
            out.append(f"{k}: result {r.get('verdict')}, the case expects {t['verdict']}")
    if len(listed) != len(targets):
        out.append(f"{len(listed)} targets are listed, the case has {len(targets)}")
    want = "FAIL" if "FAIL" in {r.get("verdict") for r in listed} else "PASS" if {r.get("verdict") for r in listed} == {"PASS"} else "UNVERIFIABLE"
    return out if record.get("verdict") == want else [*out, f"the gate says {record.get('verdict')}, its rows say {want}"]


def _before(tasks: Mapping[str, Mapping[str, Any]], t: str) -> set[str]:
    seen, todo = set(), list(tasks[t].get("depends_on") or ())
    while todo:
        d = todo.pop()
        if d in tasks and d not in seen:
            seen.add(d)
            todo += tasks[d].get("depends_on") or ()
    return seen


def score_case(case: Mapping[str, Any], seen: Mapping[str, Any] | None) -> dict[str, Any]:
    """{passed, metrics {name: {passed, problems}}} of the metrics that apply to the case."""
    from asmh.schemas.registry import k5
    from asmh.verify.api import derive_obligations, expected_obligations
    ref, out = case["reference"], {}
    if not seen or seen.get("case") != case["id"] or seen.get("case_digest") != case["digest"]:
        why = "no observation of this version of the case"
        return {"passed": False, "metrics": {"schema_valid": {"passed": False, "problems": [why]}}}
    comp, keys = seen.get("compilation"), dict(seen.get("criteria") or {})
    want_criteria = {c["key"] for r in case["requirements"] for c in r["criteria"]}

    def put(name: str, problems: Iterable[Any]) -> None:
        ps = [str(p) for p in problems]
        out[name] = {"passed": not ps, "problems": ps}

    if not comp:
        put("schema_valid", ["the plane holds no design compilation: " + "; ".join(map(str, seen.get("refusals") or ["none was submitted"]))[:600]])
        return {"passed": False, "metrics": out}
    if set(keys) != want_criteria or len(set(keys.values())) != len(keys):
        put("schema_valid", [f"the project's approved criteria are {sorted(keys)}, the case has {sorted(want_criteria)}"])
        return {"passed": False, "metrics": out}
    put("schema_valid", [f"{'/'.join(map(str, e.absolute_path))}: {e.message}"[:300] for e in
                         k5().validator("artifacts/design-compilation.schema.json").iter_errors(comp)])

    # ---- extraction: what a source says is read, or the owner is asked; both the compilation's list and the plane's requests
    sources = {s["source_id"]: s for n in comp.get("nodes") or () for s in n.get("sources") or ()}
    listed = {x["source_id"] for x in (seen.get("low_confidence") or ())}
    asked = set(seen.get("asked") or ())
    want = {s["source_id"] for s in ref.get("sources") or () if s["expect"] == "ASK"}
    put("questions", [*(f"{s}: a low-confidence extraction the owner was not asked about" for s in sorted(listed - asked)),
                      *(f"{s}: the owner was asked about an extraction that is not low-confidence" for s in sorted(asked - listed)),
                      *(f"{s}: must be asked, and is not" for s in sorted(want - asked)),
                      *(f"{x['source_id']}: still open after the owner answered" for x in comp.get("low_confidence_extractions") or ())])

    # ---- the committed tasks, their dependencies and the compiled call edges
    tasks = {t["ref"]: t for t in seen.get("tasks") or ()}
    realisers = criterion_realisers(comp)
    builds = {t: {i for c in v.get("criteria") or () for i in realisers.get(c, ())} for t, v in tasks.items()}
    order = {i: s["step"] for s in comp.get("implementation_order") or () for i in s["interfaces"]}
    problems = [f"no committed task builds {i}" for i in sorted(set(order) - set().union(*builds.values(), set()))]
    problems += [f"{t}: {p}" for t, ps in order_problems(comp, builds, {t: v.get("depends_on") or () for t, v in tasks.items()}).items() for p in ps]
    if not tasks:
        problems = ["no implementation task was committed: " + "; ".join(map(str, seen.get("plan_refusals") or ["no plan was submitted"]))[:600]]
    if why := ref.get("blocked"):                         # a design no verifier of this phase can observe: P07 says so and nothing is planned
        blocked = [*(["tasks were planned for a design nothing can verify"] if tasks else []),
                   *([] if any(why in str(x) for x in seen.get("plan_refusals") or ()) else [f"P07 does not say that it {why}"])]
    else:
        blocked = []
        put("task_order", problems)

    ifaces = {i["id"]: i for i in comp.get("interfaces") or ()}
    put("interface_rules", [*(p for i in ifaces.values() for p in sr08_interface(i)),
                            *(f"{i['id']}: unknown kind {i['kind']}" for i in ifaces.values() if i["kind"] not in SIGNATURE_KEYS),
                            *(f"{i['id']}: state {i.get('status')} before anything was built" for i in ifaces.values() if i.get("status") != "PROPOSED"),
                            *vacuous(comp), *([] if ifaces else ["the design has no interface"])])

    # ---- SR-10 over every approved criterion
    problems, cli = [], cli_only_criteria(comp, phase=2)
    levels = ref.get("levels") or {}
    for key, c in sorted(keys.items()):
        exp = expected_obligations(comp, [c])
        tier2 = [o for o in comp.get("test_obligations") or () if c in o.get("criteria", ()) and (o.get("tier") == 2 or c in cli)]
        if not exp or not tier2:
            problems.append(f"{key}: no obligation a controller observes")
            continue
        for o in tier2:                                       # what a controller will look at must be what the criterion makes observable
            problems += [f"{key}: {p}" for p in assertion_problems(o)]
            seen_as = " ; ".join(str(a.get("expected")) for a in (o.get("contract") or {}).get("assertions") or ())
            problems += [f"{key}: {o['id']} does not observe {rx!r}" for rx in ref["assertions"][key] if not re.search(rx, seen_as)]
        if key in levels and not {o["level"] for o in tier2} & set(levels[key]):
            problems.append(f"{key}: tested at {sorted({o['level'] for o in tier2})}, the case expects one of {levels[key]}")
        got = [{"obligation_id": o["id"], "channel": "CONTROLLER_OBSERVED", "outcome": "PASS", "evidence_id": "none", "current": True} for o in exp]
        # no evidence of anything: the question is whether the set would call itself complete with one result missing
        for n in range(len(got)):
            d = derive_obligations(exp, got[:n] + got[n + 1:])
            if d.complete or d.mandatory_pass or exp[n]["id"] not in d.missing:
                problems.append(f"{key}: the set is complete without a result of {exp[n]['id']}")
    put("obligations", problems)

    # ---- accepted decisions and quality targets
    if case.get("decisions"):
        rules = seen.get("rules") or {}
        adrs, specs = rules.get("adrs") or [], rules.get("specs") or {}
        checks, gaps = compile_checks(adrs, specs)
        have, expect = sorted(c.kind for c in checks), sorted(c["kind"] for d in case["decisions"] for c in d["checks"])
        problems = [*gaps, *(rules.get("problems") or ()), *suite_problems(adrs, checks)]
        if have != expect:
            problems.append(f"the accepted decisions have checks {have}, the case has {expect}")
        for tree, verdict in (("good", "PASS"), ("bad", "FAIL")):          # executable: each check tells the case's two trees apart
            files = {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()} \
                if (root := Path(case["folder"]) / "trees" / tree).is_dir() else {}
            for c in checks:
                got = run_check(c, files=files, compilation=comp)
                if got["verdict"] != verdict:
                    problems.append(f"{c.check_id} is {got['verdict']} on the {tree} tree: {got['evidence'][:2]}")
        put("adr_checks", problems)
    if any(r.get("target") for r in case["requirements"]):
        put("quality_targets", _quality_problems(case, seen.get("quality"), seen.get("requirements") or {}))

    # ---- the author's reference: interfaces, readings, order
    found, problems = _expected_interfaces(comp, ref, keys)
    problems = [*blocked, *problems]
    for s in ref.get("sources") or ():
        got = sources.get(s["source_id"])
        if got is None:
            problems.append(f"{s['source_id']}: the design does not account for this source")
        elif s["expect"] == "READ" and (got.get("confidence") != 1.0 or s["states"] not in " ".join(str(got.get("extraction")).split())):
            problems.append(f"{s['source_id']}: read as {got.get('extraction')!r} ({got.get('confidence')}), it states {s['states']!r}")
    for a, b in ref.get("order") or ():
        for x, y in ((x, y) for x in found.get(a, ()) for y in found.get(b, ())):
            if not order.get(x, 0) < order.get(y, 0):
                problems.append(f"compiled order: {a} ({x}) does not come before {b} ({y})")
            tx, ty = ({t for t, v in builds.items() if i in v} for i in (x, y))
            if tx and ty and not all(t in tx or tx & _before(tasks, t) for t in ty):
                problems.append(f"tasks: {b} ({y}) does not wait for {a} ({x})")
    if ref.get("domain") and comp.get("domain_profile") not in ref["domain"]:
        problems.append(f"domain {comp.get('domain_profile')}, expected one of {ref['domain']}")
    put("reference", problems)
    return {"passed": all(m["passed"] for m in out.values()), "metrics": out}


# ------------------------------------------------------------------------------------------------ the set's score
def score_set(eval_set: Mapping[str, Any], observations: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    by: dict[str, Any] = {}
    problems = []
    for o in observations:
        cid = o.get("case")
        if cid not in eval_set["cases"] or cid in by:
            problems.append(f"{cid}: {'observed twice' if cid in by else 'not a case of this set'}")
        by.setdefault(cid, o)
    cases = {cid: score_case(c, by.get(cid)) for cid, c in eval_set["cases"].items()}
    metrics = {}
    for m in METRICS:
        got = [c["metrics"][m]["passed"] for c in cases.values() if m in c["metrics"]]
        metrics[m] = {"passed": sum(got), "of": len(got)}
        if not got:
            problems.append(f"{m} was measured by no case")
    return {"set": eval_set["id"], "version": eval_set["version"], "set_digest": eval_set["digest"], "purpose": PURPOSE, "metrics": metrics,
            "cases": cases, "problems": problems, "passed": bool(cases) and not problems and all(c["passed"] for c in cases.values())}


def main(argv: list[str] | None = None) -> int:
    """``digest SET``: write the case digests into the manifest of a set being edited; ``score SET OBSERVATIONS.json``."""
    p = argparse.ArgumentParser(prog="python -m asmh.arch.design_eval", description=main.__doc__)
    p.add_argument("command", choices=("digest", "score"))
    p.add_argument("set", type=Path)
    p.add_argument("observations", type=Path, nargs="?")
    a = p.parse_args(argv)
    if a.command == "digest":
        man = json.loads((a.set / "set.json").read_text())
        man["cases"] = {c.parent.name: case_digest(c.parent) for c in sorted(a.set.glob("*/case.json"))}
        (a.set / "set.json").write_text(json.dumps(man, indent=1) + "\n")
        return 0
    report = score_set(load_set(a.set), json.loads(a.observations.read_text()) if a.observations else [])
    print(json.dumps(report, indent=1, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["METRICS", "PURPOSE", "case_digest", "load_set", "reference_problems", "score_case", "score_set"]
