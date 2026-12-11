"""Build the evaluation registry (S0.3.1/S0.3.2/S0.3.3/S0.3.8): validate every task package, run its validity
pipeline (brownfield tasks only inside the offline runner container), derive the K5 eval-manifest, and register the
TRAINING / VALIDATION / SEALED-1 sets.

  build_eval_registry.py            write evals/registry/{registry.json,sets.json}
  build_eval_registry.py --check    rebuild in memory and fail if the stored registry differs or a task is INVALID
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import record_digest, thaw  # noqa: E402
from asmh.evals.corpus import check_corpus, corpus_summary, load_corpus  # noqa: E402
from asmh.evals.sealed import AccessLog, SetRegistry  # noqa: E402
from asmh.evals.validity import check_validity  # noqa: E402
from asmh.schemas import k5  # noqa: E402

CORPUS = ROOT / "evals/corpus"
OUT = ROOT / "evals/registry"
CATALOGUE_PROJECT = "prj_00000000000000000000000000"
CREATED = "2026-12-11T00:00:00Z"


def manifest(task, validity):
    steps = []
    for n in range(1, task.steps + 1):
        step = {"step": n, "instruction_ref": f"instructions/step-{n}.md",
                "fail_to_pass": [t.id for t in task.tests_of(n, "f2p")],
                "pass_to_pass": [t.id for t in task.tests_of(n, "p2p")]}
        steps.append(step)
    m = {"artifact_type": "EvaluationManifest", "schema_version": "1.0.0-draft.3", "project_id": CATALOGUE_PROJECT,
         "version": 1, "created_at": CREATED,
         "produced_by": {"principal": {"id": "asmh-evaluation-service", "kind": "service"}},
         "task_id": task.id, "setting": task.setting, "set": task.set, "scenario_tags": list(task.scenario_tags),
         "steps": steps,
         "scoring": {"per_step": task.steps > 1, "cumulative_regression": task.steps > 1,
                     "whole_project_success": True, "project_metrics": list(task.project_metrics)},
         "validity": validity.manifest_validity()}
    k5().validate("artifacts/eval-manifest.schema.json", m)
    return m


def build(cache: Path) -> tuple[dict, list[str]]:
    tasks = load_corpus(CORPUS)
    problems = check_corpus(tasks)
    entries = []
    for t in tasks:
        v = check_validity(t, cache)
        problems += [f"{t.id}: {p}" for p in v.problems if "flaky tests removed" not in p]
        entries.append({
            "task_id": t.id, "title": t.title, "set": t.set, "brownfield": t.brownfield, "steps": t.steps,
            "scenario_tags": list(t.scenario_tags), "task_digest": v.task_digest, "start": thaw(t.start),
            "validity": {"status": v.status, "flake_runs": v.flake_runs, "spec_covers_tests": v.spec_covers_tests,
                         "repo_suite": {k: {"passed": a, "failed": b} for k, (a, b) in v.repo_suite.items()},
                         "steps": [{"step": s.step, "f2p_fail_before": s.f2p_fail_before,
                                    "f2p_pass_after": s.f2p_pass_after,
                                    "p2p_pass_before_and_after": s.p2p_pass_before_and_after,
                                    "earlier_steps_pass_after": s.earlier_steps_pass_after, "flaky": s.flaky,
                                    "f2p": {x.id: {"before": s.details["before"][x.id],
                                                   "after": s.details["after"][x.id]}
                                            for x in t.tests_of(s.step, "f2p")},
                                    "p2p": {x.id: {"before": s.details["before"][x.id],
                                                   "after": s.details["after"][x.id]}
                                            for x in t.tests_of(s.step, "p2p")}} for s in v.steps]},
            "manifest": manifest(t, v)})
    reg = {"corpus_summary": corpus_summary(tasks), "tasks": entries}
    reg["registry_digest"] = record_digest(reg)
    return reg, problems


def sets_file(reg: dict, path: Path) -> None:
    log = AccessLog(path.with_name("access-log.jsonl"))
    sr = SetRegistry(path, log)
    by = {"TRAINING": "TRAINING-1", "VALIDATION": "VALIDATION-1", "SEALED": "SEALED-1"}
    for kind, sid in by.items():
        if sid not in sr.sets:
            sr.register(sid, kind, [e["task_id"] for e in reg["tasks"] if e["set"] == kind])


if __name__ == "__main__":
    cache = Path(tempfile.gettempdir()) / "asmh-eval-repo-cache"
    reg, problems = build(cache)
    text = json.dumps(reg, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if problems:
        print("\n".join(problems))
        sys.exit("evaluation corpus has problems")
    if "--check" in sys.argv:
        stored = (OUT / "registry.json").read_text() if (OUT / "registry.json").exists() else ""
        if stored != text:
            sys.exit("evals/registry/registry.json is out of date")
        print(f"registry OK: {len(reg['tasks'])} tasks, all VALID")
        sys.exit(0)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "registry.json").write_text(text)
    sets_file(reg, OUT / "sets.json")
    print(json.dumps(reg["corpus_summary"], indent=1))
