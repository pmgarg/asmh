"""A project of evals/domain-projects on the composed control plane (S2.4.4): everything the trial needs is read from the project's
folder (asmh.arch.domain_projects); this module names no domain and holds no product text.

The scripted agents hand in the project's own requirements, reference design, protected tests and solution (or a wrong variant of
it). TRUST: the model is the only double. The author of a protected test finds the requirement by the text of its criterion."""
from __future__ import annotations

import copy
from pathlib import Path

from asmh.arch.domain_projects import load_set, variant
from asmh.core.api import thaw
from asmh.verify.api import TESTHOST_LANGUAGE
from tests.dev import phase2_trial as P2T
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as NT
from tests.dev.test_verify_protected_store import ptest

ROOT = Path(__file__).resolve().parents[2] / "evals" / "domain-projects" / "phase2-dev"
PROJECTS = load_set(ROOT)["projects"]


def keys(p, pr) -> dict[str, str]:
    """{criterion id: requirement key}, by the criterion's text."""
    of = {(r["given"], r["when"], r["then"]): r["key"] for r in pr["requirements"]}
    return {c: of[x["given"], x["when"], x["then"]] for c, x in NT._criteria(p).items()}


def interfaces(pr, ids) -> list[dict]:
    """The reference design's interfaces; ``ids``: {requirement key: criterion ids}."""
    return [dict(copy.deepcopy(i), realises=sorted(c for k in i["realises"] for c in ids.get(k, ()))) for i in pr["interfaces"]]


def elicitation(pr):
    return lambda p, t: [("requirement.draft", "artifact", {
        **{k: r[k] for k in ("title", "statement", "kind", "priority")}, "prohibitions": [], "assumption_ids": [],
        "acceptance_criteria": [{k: r[k] for k in ("given", "when", "then")}], "source_refs": IF._cite(p, *r["request_parts"])})
        for r in pr["requirements"]] + [("elicitation_report.submit", "artifact", {"report": IF.elicitation_report(p.prj)})]


def design(pr):
    def submit(p, t):
        ids: dict[str, list[str]] = {}
        for c, k in keys(p, pr).items():
            ids.setdefault(k, []).append(c)
        return [("design_compilation.submit", "artifact", {"compilation": P2T.submission(p, interfaces(pr, ids), pr["profile"])})]
    return submit


def author(pr):
    def submit(p, t):
        d = thaw(t.data)
        o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
        c = o["criteria"][0]
        name, text = pr["protected"][keys(p, pr)[c]]
        req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
        test = ptest(criterion=c, req=req["id"], oid=o["id"], interface=o["interfaces"][0], project_id=p.prj, mode="BLACK_BOX",
                     body=text.encode())
        if name.endswith(".json"):
            test["body"]["language"] = TESTHOST_LANGUAGE
        test["requirement"]["version"] = req["version"]
        test["authoring"]["job_task_id"] = t.entity_id
        test["contract"] = dict(test["contract"], polarity=(o.get("contract") or {}).get("polarity", "POSITIVE"))
        return [("protected_test.submit", "artifact", {"test": test}, [text.encode()])]
    return submit


def manifest(pr):
    def of(criteria, *, prohibitions=(), interfaces=None):
        m = copy.deepcopy(pr["manifest"])
        m["checks"] = [dict(c, criteria=sorted(criteria)) for c in m["checks"]]
        return m
    return of


def product(pr) -> dict:
    return {k: tuple(v) if isinstance(v, list) else v for k, v in pr["product"].items()}


def run(monkeypatch, pr, store, evidence, registry, work, *, wrong=None, rounds=60):
    """The conductor drives the project from its request; ``wrong`` names the variant the builder commits instead of the solution."""
    monkeypatch.setattr(IF, "TRIAL_REQUEST", {"text": pr["request"]})
    monkeypatch.setattr(IF, "TRIAL_PRODUCT", product(pr))
    monkeypatch.setattr(IF, "dev_qa_manifest", manifest(pr))
    if "native" in pr["product"]:
        NT.choose_cxx_profile(monkeypatch)                     # a C++ product commits the C++ profile (owner decision 7)
    files = variant(pr, wrong)
    return IF.trial(store, evidence=evidence, rounds=rounds, work=work, merges=True, policy_registry=registry, script=NT._script(
        ELICITATION=elicitation(pr), DESIGN=design(pr), VERIFICATION_JOB=author(pr), IMPLEMENTATION=NT._builder(lambda p, t: files)))
