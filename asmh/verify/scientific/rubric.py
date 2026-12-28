"""The hierarchical rubric of a scientific replay (S5.2.4; LLD C13.11; P21 section 3.4).

Leaves stand under MODELING (is the method there), EXECUTION (did the clean replay produce it) and VALIDATION (does it agree with the paper).
Every leaf names its evidence, in one of these forms, and is scored from that evidence alone:

  unit:<unit_id>       the requirement review's PASS for this unit on this commit
  metric:<name>        the numeric comparison of this metric target
  artifact:<path>      a file this replay wrote (a trailing * stands for any ending); for several seeds, in every run
  judge:<item>         the verdict of a calibrated judge
  expert               the expert's own score, given with the review

A leaf under EXECUTION or VALIDATION needs evidence that only a replay makes, so a result that was handed in and is not made again earns
nothing there. A leaf nobody could score has no score, and counts as 0.
"""
from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.schemas import k5

STAGES = ("MODELING", "EXECUTION", "VALIDATION")
FORMS = {"DETERMINISTIC": ("unit", "artifact"), "TOLERANCE": ("metric",), "JUDGE": ("judge",), "EXPERT": ("expert",)}
REPLAYED = ("artifact", "metric")


def _form(evidence: str) -> tuple[str, str]:
    kind, _, name = str(evidence).partition(":")
    return kind, name


def draft_rubric(contract: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The rubric that follows from the contract alone: every active unit, a replay that leaves its record, every metric. All mandatory."""
    active = [u for u in contract["units"] if u["status"] != "DESCOPED"]
    out = [{"id": f"M-{u['unit_id']}", "stage": "MODELING", "requirement": u["statement"], "evidence_needed": [f"unit:{u['unit_id']}"],
            "scoring_rule": "DETERMINISTIC", "weight": 1, "mandatory": True} for u in active]
    metrics = [t["metric"] for u in active for t in u["verification_targets"] if t["kind"] == "METRIC" and t.get("metric")]
    files = sorted({a for w in contract["work_packages"] for a in w["artifacts"]}) or [f"metrics/{m}.json" for m in metrics] or ["*"]
    out.append({"id": "E-artifacts", "stage": "EXECUTION", "requirement": "the clean replay writes every declared artifact again",
                "evidence_needed": [f"artifact:{f}" for f in files], "scoring_rule": "DETERMINISTIC", "weight": 1, "mandatory": True})
    out += [{"id": f"V-{m}", "stage": "VALIDATION", "requirement": f"{m} agrees with the paper", "evidence_needed": [f"metric:{m}"],
             "scoring_rule": "TOLERANCE", "weight": 1, "mandatory": True} for m in metrics]
    if not metrics:
        out.append({"id": "V-expert", "stage": "VALIDATION", "requirement": "the results support what the paper claims",
                    "evidence_needed": ["expert"], "scoring_rule": "EXPERT", "weight": 1, "mandatory": True})
    return out


def rubric_problems(leaves: Sequence[Mapping[str, Any]], contract: Mapping[str, Any]) -> list[str]:
    """Why this rubric cannot score a replay of this contract; empty: it can."""
    leaf_schema = k5().schema("artifacts/scientific-replay-record.schema.json")["properties"]["rubric"]["items"]
    out: list[str] = []
    for x in leaves:
        if set(x) - set(leaf_schema["properties"]) or set(leaf_schema["required"]) - set(x):
            return [f"leaf {x.get('id')!r} does not have the fields of a K5 rubric leaf"]
        if "score" in x or "evidence_refs" in x:
            out.append(f"{x['id']}: a rubric carries no score")
        if type(x["weight"]) not in (int, float) or not 0 < x["weight"] < 1e6 or type(x["mandatory"]) is not bool:
            out.append(f"{x['id']}: weight or mandatory is not usable")
    ids = [x["id"] for x in leaves]
    out += [f"{i}: two leaves of one id" for i in sorted({i for i in ids if ids.count(i) > 1})]
    units = {u["unit_id"] for u in contract["units"] if u["status"] != "DESCOPED"}
    metrics = {t["metric"] for u in contract["units"] if u["status"] != "DESCOPED" for t in u["verification_targets"]
               if t["kind"] == "METRIC" and t.get("metric")}
    for x in leaves:
        forms = [_form(e) for e in x["evidence_needed"]]
        allowed = FORMS.get(x["scoring_rule"], ())
        if not forms or any(k not in allowed or (k != "expert" and not n) for k, n in forms):
            out.append(f"{x['id']}: {x['scoring_rule']} is scored from {' or '.join(allowed) or 'nothing known'}, not from {list(x['evidence_needed'])}")
        out += [f"{x['id']}: the contract has no active unit {n}" for k, n in forms if k == "unit" and n not in units]
        out += [f"{x['id']}: the contract has no metric target {n}" for k, n in forms if k == "metric" and n not in metrics]
        if x["stage"] == "EXECUTION" and not any(k in REPLAYED for k, _ in forms):
            out.append(f"{x['id']}: an EXECUTION leaf needs something the replay itself makes (artifact or metric)")
        if x["stage"] == "VALIDATION" and any(k == "unit" for k, _ in forms):
            out.append(f"{x['id']}: a VALIDATION leaf is not earned by a review of the code")
    out += [f"no mandatory leaf under {s}" for s in STAGES if not any(x["stage"] == s and x["mandatory"] for x in leaves)]
    asked = {n for x in leaves if x["mandatory"] for k, n in map(_form, x["evidence_needed"]) if k == "metric"}
    out += [f"metric target {m} is asked by no mandatory leaf" for m in sorted(metrics - asked)]
    return out


def score(leaves: Iterable[Mapping[str, Any]], *, units: Mapping[str, str], metrics: Mapping[str, bool], artifacts: Sequence[Iterable[str]],
          judge: Callable[[str], bool | None] = lambda _item: None, expert: Mapping[str, float] | None = None) -> list[dict[str, Any]]:
    """The leaves with their scores. `units`: verdicts of the requirement review; `metrics`: comparisons that passed; `artifacts`: what each
    run wrote; `judge`: a calibrated judge's verdict, None = none; `expert`: the reviewing expert's scores by leaf id, None = not given yet."""
    runs = [sorted(a) for a in artifacts]
    out = []
    for x in leaves:
        got: list[float | None] = []
        refs: list[str] = []
        for kind, name in map(_form, x["evidence_needed"]):
            if kind == "unit":
                got.append(1.0 if units.get(name) == "PASS" else 0.0)
            elif kind == "metric":
                got.append(1.0 if metrics.get(name) is True else 0.0)
            elif kind == "artifact":
                hits = [next((p for p in run if fnmatchcase(p, name)), None) for run in runs]
                got.append(1.0 if hits and all(hits) else 0.0)
                refs += [f"run-{i}/{h}" for i, h in enumerate(hits) if h]
                continue
            elif kind == "judge":
                v = judge(name)
                got.append(None if v is None else float(bool(v)))
            else:
                got.append(None if expert is None or x["id"] not in expert else float(expert[x["id"]]))
            refs.append(f"{kind}:{name}" if name else kind)
        leaf = {k: v for k, v in x.items() if k not in ("score", "evidence_refs")}
        if None not in got:
            leaf["score"] = min(got)
        out.append({**leaf, "evidence_refs": refs})
    return out
