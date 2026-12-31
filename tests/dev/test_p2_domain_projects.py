"""S2.4.4, FR-AC-07, AT-FR-AC-07: the projects of evals/domain-projects, their wrong variants on the running control plane, and the
"unchanged core" of the acceptance test.

test_p2_protocol_trial.py takes the reference solution of each project from its request to a verified increment. Here every wrong
variant takes the same way and must stop at its protected test: refused by T12, never merged. The core is unchanged when no module
outside the profile definitions names a domain, and when the design compiler and the verifier's routes read a profile's content only:
the same content under another name, or read back from its K5 profile-definition record, gives the same result.

TRUST: the name check reads the source text of ``asmh`` (string constants and identifiers, not docstrings), with the two exceptions
listed here by module and name; a decision that hid a name (built it from parts) is what the renaming test is for."""
from __future__ import annotations

import ast
import dataclasses
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from asmh.arch import profiles
from asmh.arch.compiler import ProposedSynthesizer, compile_design, requirement_graph
from asmh.arch.domain_projects import case_digest, load_set, variant
from asmh.arch.profiles import PROFILES, Profile, check_profile_record
from asmh.core.api import AsmhError
from asmh.verify.api import PROTOCOL_TEST, TEST_HOST_CHECK, design_routes
from tests.dev import domain_project_world as W
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import needs_native

CORE = Path(profiles.__file__).resolve().parents[1]
WRONG = [(pid, n) for pid, pr in W.PROJECTS.items() for n in pr["wrong"]]


# ------------------------------------------------------------------------------------------------ the wrong variants on the plane
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("pid, name", [pytest.param(p, n, id=f"{p}-{n}", marks=[needs_native] if "native" in W.PROJECTS[p]["product"] else [])
                                       for p, n in WRONG])
def test_a_wrong_variant_is_refused_by_the_protected_test_that_sees_it(store, evidence, base_registry, tmp_path, monkeypatch, pid, name):  # noqa: F811
    pr = W.PROJECTS[pid]
    p, rec, op, agents = W.run(monkeypatch, pr, store, evidence, base_registry, tmp_path / "w", wrong=name, rounds=14)
    refused = [a["action"] for a in rec.actions if a["actor"] == "verification" and a["action"].startswith("T12_REFUSED")]
    assert refused and "level 1" not in refused[0], (rec.outcome, rec.errors, rec.actions[-12:])      # it builds, and its own tests pass
    comp, key = p.cp._compilation(p.prj), W.keys(p, pr)
    failed = {key[c] for o in comp["test_obligations"] if o["tier"] == 2 and f"'{o['id']}'" in refused[0] for c in o["criteria"]}
    assert failed == set(pr["wrong"][name]["breaks"]), refused[0]
    assert not [a for a in rec.actions if a["actor"] == "integration" and a["action"].startswith(("AUTHORISED", "MERGED"))]
    assert not [t for t in p.tasks("IMPLEMENTATION") if t.state == "SUCCEEDED"] and rec.outcome != "DONE"


# ------------------------------------------------------------------------------------------------ the unchanged core
NAMED = {  # module: names of a domain in its code, and why this is no logic of the design or the verification of that domain
    "arch/profiles.py": set(PROFILES) - {"GENERIC"},              # the profile definitions
    "discovery/validation_plan.py": {"WEB_SAAS"},                 # the accessibility obligation the FRS gives web products by that name (FR-RQ-14)
    "policy/mandatory.py": {"WEB_SAAS"},                          # the project of the policy bundle's own example inputs
    "verify/manifest.py": {"DATA_PIPELINE"},                      # one of the product categories K5 allows in a runtime manifest
    "verify/test_plan.py": {"WEB_SAAS"},                          # the check items the FRS lists by that name (web products)
    "verify/threat_model.py": {"WEB_SAAS"},
    "research/depth.py": {"SCIENTIFIC_COMPUTING"},                # LLD C09.1: how deep a published number is reproduced (research)
}


def code_words(source: str) -> list[str]:
    """The string constants and identifiers of a module, upper case; docstrings and comments are left out."""
    tree = ast.parse(source)
    docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and n.body and isinstance(n.body[0], ast.Expr)}
    return [v.upper() for n in ast.walk(tree) if id(n) not in docs for f in ("value", "id", "attr", "name", "arg")
            if isinstance(v := getattr(n, f, None), str)]


def named_domains(source: str) -> set[str]:
    words = code_words(source)
    return {d for d in set(PROFILES) - {"GENERIC"}
            if any(re.search(rf"(?<![A-Z0-9_]){d.replace('_', '[_ -]')}(?![A-Z0-9_])", w) for w in words)}


def test_no_module_of_the_core_names_a_domain():
    for planted in ('x = 1 if d == "TELECOM_PROTOCOL" else 0', "telecom_protocol = 1", 'f(d.telecom_protocol)', 'x = f"a telecom protocol {d}"',
                    "def telecom_protocol(): pass"):
        assert named_domains(planted) == {"TELECOM_PROTOCOL"}, planted
    assert not named_domains('def f():\n    """TELECOM_PROTOCOL"""\n    return "DATA_PIPELINE_STAGE"')
    files = [f for f in sorted(CORE.rglob("*.py")) if f.relative_to(CORE).parts[0] != "schemas"]       # generated from K5
    found = {f.relative_to(CORE).as_posix(): named_domains(f.read_text()) for f in files}
    assert len(files) > 200 and {f: d for f, d in found.items() if d} == NAMED
    # nor does the code of any of them know the words of the two products
    assert not [f.name for f in files if re.search(r"\b(IMSI|NAS|NUMLIB)\b", " ".join(code_words(f.read_text())))]


def _compiled(pr, prof):
    reqs = [{"id": f"req_{n:026d}", "version": 1, "state": "APPROVED", "kind": r["kind"], "statement": r["statement"], "acceptance_criteria": [
        {"id": f"req_{n:026d}.AC1", **{k: r[k] for k in ("given", "when", "then")}}]} for n, r in enumerate(pr["requirements"])]
    ids = {r["key"]: [f"req_{n:026d}.AC1"] for n, r in enumerate(pr["requirements"])}
    graph = requirement_graph(reqs)
    ifaces = W.interfaces(pr, ids)
    per_node = {graph.by_requirement[r["id"]]: [i for i in ifaces if r["acceptance_criteria"][0]["id"] == min(i["realises"])] for r in reqs}
    comp = compile_design(graph, prof, ProposedSynthesizer(per_node), project_id="prj_x", now=datetime(2026, 1, 1, tzinfo=timezone.utc)).compilation
    texts = {c["id"]: {**c, "requirement": {"id": r["id"], "version": 1, "kind": r["kind"], "statement": r["statement"]}}
             for r in reqs for c in r["acceptance_criteria"]}
    return comp, {o: (route, getattr(why, "code", None)) for o, (route, why) in design_routes(comp, criteria_texts=texts, phase=2).items()}


@pytest.mark.parametrize("pid, route", [("nas-attach", PROTOCOL_TEST), ("numeric-stats", TEST_HOST_CHECK)])
def test_the_core_reads_the_content_of_a_profile_definition_and_never_its_name(pid, route):
    pr = W.PROJECTS[pid]
    prof = PROFILES[pr["profile"]]
    comp, routes = _compiled(pr, prof)
    assert comp["interfaces"] and comp["test_obligations"] and {routes[o["id"]][0] for o in comp["test_obligations"] if o["tier"] == 2} == {route}, routes
    rec = prof.record(project_id="prj_x")
    assert check_profile_record(rec) == []
    read = Profile(rec["domain"], tuple(rec["interface_kinds"]), tuple(map(tuple, rec["layer_order"])), tuple(rec["test_levels"]),
                   {m["interface_kind"]: tuple(m["methods"]) for m in rec["verification_methods"]}, tuple(rec["extra_checks"]))
    assert _compiled(pr, read) == (comp, routes)
    for name in ("WEB_SAAS", "a domain nobody defined"):                     # the same content under another name
        other, same = _compiled(pr, dataclasses.replace(prof, domain=name))
        assert {**other, "domain_profile": comp["domain_profile"]} == comp and same == routes
    # and the content does decide: without its own test level the obligations are of another one
    level = {"nas-attach": "PROTOCOL_CONFORMANCE", "numeric-stats": "NUMERICAL"}[pid]
    less, _ = _compiled(pr, dataclasses.replace(prof, test_levels=tuple(x for x in prof.test_levels if x != level)))
    levels = lambda c: {o["level"] for o in c["test_obligations"]}  # noqa: E731
    assert level in levels(comp) and level not in levels(less)


# ------------------------------------------------------------------------------------------------ the set
@pytest.fixture
def copied(tmp_path):
    shutil.copytree(W.ROOT, tmp_path / "set")
    return tmp_path / "set"


def _digests(root):
    man = json.loads((root / "set.json").read_text())
    man["projects"] = {p: case_digest(root / p) for p in man["projects"]}
    (root / "set.json").write_text(json.dumps(man))


def _edit(f, change):
    d = json.loads(f.read_text())
    change(d)
    f.write_text(json.dumps(d))


def test_the_set_loads_and_a_variant_differs_from_the_solution_in_one_file(copied):
    assert load_set(copied) == load_set(W.ROOT)
    assert {pr["profile"] for pr in W.PROJECTS.values()} == {"TELECOM_PROTOCOL", "SCIENTIFIC_COMPUTING"}
    for pid, n in WRONG:
        right, wrong = variant(W.PROJECTS[pid]), variant(W.PROJECTS[pid], n)
        assert [f for f in right if right[f] != wrong[f]] == [W.PROJECTS[pid]["wrong"][n]["file"]]


@pytest.mark.parametrize("change", [
    lambda r: (r / "nas-attach" / "solution" / "server.py").write_text("pass\n"),                    # altered
    lambda r: (r / "nas-attach" / "protected" / "attach.py").unlink(),                               # a file is gone
    lambda r: (r / "nas-attach" / "note.txt").write_text("x"),                                       # a file more
    lambda r: shutil.rmtree(r / "nas-attach"),                                                       # listed, not there
    lambda r: shutil.copytree(r / "nas-attach", r / "another"),                                      # there, not listed
    lambda r: ((r / "nas-attach").rename(r.parent / "away"), (r / "nas-attach").symlink_to(r.parent / "away")),
    lambda r: _edit(r / "set.json", lambda m: m.update(projects={})),
    lambda r: _edit(r / "set.json", lambda m: m.update(purpose="ACCEPTANCE")),
    lambda r: _edit(r / "set.json", lambda m: m.pop("purpose")),
], ids=["altered", "file-gone", "file-more", "missing", "unlisted", "link", "empty", "acceptance", "no-purpose"])
def test_a_set_that_is_not_the_listed_one_is_refused(copied, change):
    change(copied)
    with pytest.raises(AsmhError):
        load_set(copied)


@pytest.mark.parametrize("change, why", [
    (lambda d: d.update(profile="TELEPATHY"), "unknown domain profile"),
    (lambda d: d.update(profile="WEB_SAAS"), "no interface kind of WEB_SAAS"),
    (lambda d: d.update(set="ACCEPTANCE"), "not marked"),
    (lambda d: d.update(request=" "), "needs a request"),
    (lambda d: d.update(requirements=[]), "needs a request"),
    (lambda d: d.update(wrong={}), "no wrong variant shows"),
    (lambda d: d["wrong"].pop("unknown-is-released"), "requirement unknown: no wrong variant"),
    (lambda d: d["wrong"]["attach-is-forgotten"].update(new="        known.add(imsi)\n"), "does not change exactly one place"),
    (lambda d: d["wrong"]["attach-is-forgotten"].update(old="not in the file"), "does not change exactly one place"),
    (lambda d: d["wrong"]["attach-is-forgotten"].update(old=""), "does not change exactly one place"),
    (lambda d: d["wrong"]["attach-is-forgotten"].update(breaks=["nothing"]), "not requirements"),
    (lambda d: d["requirements"].append(dict(d["requirements"][0], key="more")), "requirement more: no protected test"),
    (lambda d: d["interfaces"][1].update(realises=["detach"]), "requirement unknown: no interface"),
])
def test_a_project_that_shows_nothing_is_refused_with_right_digests_too(copied, change, why):
    _edit(copied / "nas-attach" / "project.json", change)
    _digests(copied)
    with pytest.raises(AsmhError, match=why):
        load_set(copied)


@pytest.mark.parametrize("change, why", [
    (lambda d: (d / "attach.py").unlink(), "requirement attach: no protected test"),
    (lambda d: (d / "attach.py").write_text("\n"), "requirement attach: no protected test"),
    (lambda d: (d / "other.py").write_text("x = 1\n"), "protected test other"),
    (lambda d: (d / "attach.json").write_text("{}"), "two protected tests"),
])
def test_a_project_without_its_protected_tests_is_refused_with_right_digests_too(copied, change, why):
    change(copied / "nas-attach" / "protected")
    _digests(copied)
    with pytest.raises(AsmhError, match=why):
        load_set(copied)
