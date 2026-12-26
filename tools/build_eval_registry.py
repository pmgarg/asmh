"""Build the evaluation registry (S0.3.1/S0.3.2/S0.3.3/S0.3.8): validate every task package, run its validity
pipeline (brownfield tasks only inside the offline runner container), derive the K5 eval-manifest, and register the
TRAINING / VALIDATION / SEALED-1 sets.

  build_eval_registry.py            write evals/registry/{registry.json,sets.json}
  build_eval_registry.py --check    rebuild in memory and fail if the stored registry differs or a task is INVALID
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import record_digest, thaw  # noqa: E402
from asmh.evals.corpus import check_corpus, corpus_summary, load_corpus  # noqa: E402
import os  # noqa: E402

from asmh.evals.sealed import EVALUATION_SERVICE, HmacAuthenticator, SetRegistry  # noqa: E402
from asmh.evals.validity import admission, admitted_tests, check_validity, relevance_review  # noqa: E402
from asmh.schemas.overlays import k5_with_overlays  # noqa: E402

CORPUS = ROOT / "evals/corpus"
OUT = ROOT / "evals/registry"
CATALOGUE_PROJECT = "prj_00000000000000000000000000"
CREATED = "2026-12-11T00:00:00Z"
# CR-0005 (approved 2026-12-11): PUBLIC_DEV manifests are validated against the versioned overlay schema
# (artifacts/eval-manifest.cr-0005.schema.json) and carry their contamination provenance; other sets keep the frozen
# K5 schema unchanged.
FROZEN_MANIFEST = "artifacts/eval-manifest.schema.json"
OVERLAY_MANIFEST = "artifacts/eval-manifest.cr-0005.schema.json"
CONTAMINATION = ("2026-12-11 independent review 02 IR09: hidden tests and reference solutions were authored by the "
                 "builder and the repository became public; retired as contaminated, tasks re-registered as "
                 "PUBLIC_DEV-1")


def manifest(task, validity):
    adm = set(admitted_tests(task, validity))            # IR11: flaky tests excluded from the admitted manifest
    steps = []
    for n in range(1, task.steps + 1):
        step = {"step": n, "instruction_ref": f"instructions/step-{n}.md",
                "fail_to_pass": [t.id for t in task.tests_of(n, "f2p") if t.id in adm],
                "pass_to_pass": [t.id for t in task.tests_of(n, "p2p") if t.id in adm]}
        steps.append(step)
    public_dev = task.set == "PUBLIC_DEV"
    m = {"artifact_type": "EvaluationManifest",
         "schema_version": "1.0.0-draft.3+CR-0005" if public_dev else "1.0.0-draft.3", "project_id": CATALOGUE_PROJECT,
         "version": 1, "created_at": CREATED,
         "produced_by": {"principal": {"id": "asmh-evaluation-service", "kind": "service"}},
         "task_id": task.id, "setting": task.setting, "set": task.set, "scenario_tags": list(task.scenario_tags),
         "steps": steps,
         "scoring": {"per_step": task.steps > 1, "cumulative_regression": task.steps > 1,
                     "whole_project_success": True, "project_metrics": list(task.project_metrics)},
         "validity": validity.manifest_validity()}
    if public_dev:
        m["public_dev_provenance"] = {"origin_set": "SEALED-1", "reason": CONTAMINATION, "acceptance_eligible": False,
                                      "sealed_eligible": False}
    k5_with_overlays().validate(OVERLAY_MANIFEST if public_dev else FROZEN_MANIFEST, m)
    return m


def build(cache: Path) -> tuple[dict, list[str]]:
    tasks = load_corpus(CORPUS)
    problems = check_corpus(tasks)
    entries = []
    for t in tasks:
        v = check_validity(t, cache)
        problems += [f"{t.id}: {p}" for p in v.problems if "flaky tests removed" not in p]
        adm = admitted_tests(t, v)
        # review 04: signed relevance records are verified only where the reviewer keys are (owner's evaluation
        # account); the public build has no keys, so a signed record shows as SIGNED_UNVERIFIED (descriptive only)
        rr = relevance_review(t, trust=None, admitted=adm)
        if rr["status"] in ("INVALID", "REJECTED"):
            problems += [f"{t.id}: relevance review {rr['status']}: {x}" for x in rr["problems"]]
        entries.append({
            "task_id": t.id, "title": t.title, "set": t.set, "brownfield": t.brownfield, "steps": t.steps,
            "scenario_tags": list(t.scenario_tags), "task_digest": v.task_digest, "start": thaw(t.start),
            "setting": t.setting, "coverage_tags": list(t.coverage_tags), "requirements_doc": t.requirements_doc,
            "admitted_tests": list(adm), "excluded_flaky": sorted({x.id for x in t.tests} - set(adm)),
            "relevance_review": rr["status"], "admission": admission(v, rr),
            "validity": {"status": v.status, "flake_runs": v.flake_runs, "spec_covers_tests": v.spec_covers_tests,
                         "repo_suite": v.repo_suite,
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


EXPOSED_SEALED_1 = ["colorama-truecolor", "expense-approval", "tenacity-backoff-incident"]


def sets_export(reg: dict) -> dict:
    """Declarative export of the set registry. Built in a throw-away registry: the live registry database of the
    evaluation service is runtime state outside the repository."""
    with tempfile.TemporaryDirectory() as d:
        auth = HmacAuthenticator(os.urandom(32))
        cred = auth.issue(EVALUATION_SERVICE)
        sr = SetRegistry(Path(d) / "sets.sqlite", auth)
        sr.register(cred, "SEALED-1", "SEALED", EXPOSED_SEALED_1)       # history: it existed and is burnt
        sr.mark_contaminated(cred, "SEALED-1", CONTAMINATION)
        for kind, sid in (("TRAINING", "TRAINING-1"), ("VALIDATION", "VALIDATION-1"), ("PUBLIC_DEV", "PUBLIC_DEV-1")):
            sr.register(cred, sid, kind, [e["task_id"] for e in reg["tasks"] if e["set"] == kind])
        assert sr.audit() == []
        return sr.export()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Build (or --check) the evaluation registry")     # P0EV-10: an unknown
    ap.add_argument("--check", action="store_true", help="change nothing; fail if the stored registry differs")
    check = ap.parse_args().check                                       # argument is refused, never a rebuild
    cache = Path(tempfile.gettempdir()) / "asmh-eval-repo-cache"
    reg, problems = build(cache)
    text = json.dumps(reg, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if problems:
        print("\n".join(problems))
        sys.exit("evaluation corpus has problems")
    if check:
        stored = (OUT / "registry.json").read_text() if (OUT / "registry.json").exists() else ""
        if stored != text:
            sys.exit("evals/registry/registry.json is out of date")
        sets_text = json.dumps(sets_export(reg), indent=1, sort_keys=True) + "\n"
        if (OUT / "sets.json").read_text() != sets_text:
            sys.exit("evals/registry/sets.json is out of date")
        print(f"registry OK: {len(reg['tasks'])} tasks, all VALID")
        sys.exit(0)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "registry.json").write_text(text)
    (OUT / "sets.json").write_text(json.dumps(sets_export(reg), indent=1, sort_keys=True) + "\n")
    (OUT / "access-log.jsonl").unlink(missing_ok=True)
    print(json.dumps(reg["corpus_summary"], indent=1))
