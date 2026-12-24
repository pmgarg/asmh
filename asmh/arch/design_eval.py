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
  interface_rules   SR-08: signature keys, postconditions, no state an agent claimed (AT-FR-AC-09)
  obligations       SR-10, SR-01: an obligation for every approved criterion, derived ones included; a missing result of any of
                    them leaves the set incomplete (AT-FR-AC-09)
  adr_checks        each accepted ADR with a checkable rule has an executable check in the verifier's suite (AT-FR-AC-01)
  quality_targets   the quality gate lists every target with its check result (AT-FR-AC-03)
  reference         the design has the interfaces, the sources' readings and the order the case's author expects

A case passes when every metric that applies to it passes; the set passes when every case does and each metric was measured by at
least one. A case without an observation, an observation of another version of a case, and an empty set fail.

TRUST: whoever writes the observation decides the score, so a run that counts must keep it beside the event log it came from; the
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
        cases[cid] = {**case, "digest": digest, "folder": str(root / cid)}
    return {"id": man["id"], "version": man["version"], "digest": record_digest(man), "cases": cases}


# ------------------------------------------------------------------------------------------------ one case
def _matches(iface: Mapping[str, Any], want: Mapping[str, Any], keys: Mapping[str, str]) -> bool:
    sig = iface.get("signature") or {}

    def text(v: Any) -> str:
        return v if isinstance(v, str) else json.dumps(v, sort_keys=True)
    return iface.get("kind") in want["kind"] and {keys[c] for c in want["criteria"]} <= set(iface.get("realises") or ()) \
        and all(k in sig and re.search(rx, text(sig[k])) for k, rx in (want.get("signature") or {}).items())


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
                            *([] if ifaces else ["the design has no interface"])])

    # ---- SR-10 over every approved criterion
    problems, cli = [], cli_only_criteria(comp)
    levels = ref.get("levels") or {}
    for key, c in sorted(keys.items()):
        exp = expected_obligations(comp, [c])
        tier2 = [o for o in comp.get("test_obligations") or () if c in o.get("criteria", ()) and (o.get("tier") == 2 or c in cli)]
        if not exp or not tier2:
            problems.append(f"{key}: no obligation a controller observes")
            continue
        problems += [f"{key}: {o['id']} has no assertion" for o in tier2 if not (o.get("contract") or {}).get("assertions")]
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
    targets = {r["key"]: r["target"] for r in case["requirements"] if r.get("target")}
    if targets:
        rows = {r["target"]: r for r in seen.get("quality") or ()}
        ids = seen.get("requirements") or {}
        put("quality_targets", [
            *(f"{k}: target {t['target']!r} is not listed" for k, t in targets.items() if ids.get(k) not in rows),
            *(f"{k}: listed without its check or result" for k in targets if (r := rows.get(ids.get(k))) and not (
                (r.get("check") or {}).get("ref") and r.get("verdict") in VERDICTS and r.get("why"))),
            *(f"{k}: result {r['verdict']}, the case expects {t['verdict']}" for k, t in targets.items()
              if (r := rows.get(ids.get(k))) and r.get("verdict") != t["verdict"]),
            *([] if len(rows) == len(targets) else [f"{len(rows)} targets are listed, the case has {len(targets)}"])])

    # ---- the author's reference: interfaces, readings, order
    problems, found = list(blocked), {}
    for name, w in (ref.get("interfaces") or {}).items():
        hits = [i for i, v in ifaces.items() if _matches(v, w, keys)]
        if not hits:
            problems.append(f"no interface is the expected {name} ({'/'.join(w['kind'])} for {w['criteria']})")
        found[name] = hits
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


__all__ = ["METRICS", "PURPOSE", "case_digest", "load_set", "score_case", "score_set"]
