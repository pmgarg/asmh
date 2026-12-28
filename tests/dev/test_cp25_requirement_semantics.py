"""Checkpoint 24 review CP24-01: acceptance semantics must not be builder-controlled.

Before (dca1f90, unchanged tools, the reviewer's probe and the equivalent probes below run against the OLD public
entry points requirement_map.validate_at / requirement_checklist._assess_at with the real CI records): one unrelated
CI-passed test (tests/dev/test_phase_plan.py) labelled REAL, positive AND negative -> validator [] and VALIDATED True;
the same with a COMPONENT test labelled COMPOSED (level downgrade), with the same node reused for both polarities, with
an Analysis AT whose "measured data" is README.md, and with a parametrised node mapped without its case -> each
validator [] and VALIDATED True; and the committed counts made DONE = the builder's VALIDATED (31) with no independent
verdict anywhere.

Now (tools/requirement_map.py, requirement_checklist.py, requirement_verdict.py):
* positive/negative cases name a node AND one marked assertion inside it (`# AT-..: POSITIVE|NEGATIVE <scenario>` on
  the assert / pytest.raises line), distinct between polarities, with the exact case of a parametrised node present
  and passed in CI;
* COMPOSED/REAL is what the test composes (a production composition-root symbol of the map reached by the function,
  a fixture it requests or a helper it calls), REAL also needs a KVM record, else the level is capped;
* an Analysis AT's measured file must be a member of the candidate's CI artifact;
* BUILDER_VALIDATED is the builder's claim; DONE = INDEPENDENTLY_VERIFIED needs a VERIFIED verdict signed by an ACTIVE
  INDEPENDENT_VERIFIER / OWNER_APPROVER register key over the current frozen clause, map entry, test/code digests,
  candidate and CI records. Synthetic SSH keys only (asmh.evals.reviewers._provision_ssh in a temp dir).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402
import requirement_verdict as V  # noqa: E402
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, RELEVANCE_REVIEWER,  # noqa: E402
                                  ReviewerRegister, _provision_ssh, load_credential)
from tests.dev.test_cp24_requirement_map import BOTH, TEST_FILE, Repo, _ev, _not_done, good_map  # noqa: E402

X = "tests/dev/test_x.py::"
P, N = X + "test_at_fr_xx_01_valid_proposal_is_committed", X + "test_at_fr_xx_01_direct_write_is_refused"
BUILDER_OR_DONE = ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED")

EXTRA = '''

def test_component_only_proposal_check():
    """Proves AT-FR-XX-01: a unit check with no plane at all."""
    from asmh.proposals import check_proposal          # CP26-06: a production unit, not the composition root
    AT_LEVEL = "COMPOSED"  # a declaration proves nothing
    assert AT_LEVEL and check_proposal("valid") == 5  # AT-FR-XX-01: POSITIVE unit-valid
    assert check_proposal("direct") == 6  # AT-FR-XX-01: NEGATIVE unit-direct


def test_dual_polarity_on_the_plane():
    """Proves AT-FR-XX-01 on the plane: one test, two separately identified assertions."""
    plane = ControlPlane()
    assert plane.commit("valid") == "committed"  # AT-FR-XX-01: POSITIVE dual-commit
    assert plane.write("direct") == "denied"  # AT-FR-XX-01: NEGATIVE dual-deny


def test_one_assertion_two_labels():
    """Proves AT-FR-XX-01: a single assertion labelled both ways."""
    plane = ControlPlane()
    assert (plane.commit("valid"),  # AT-FR-XX-01: POSITIVE same-assert-pos
            plane.write("direct")) == ("committed", "denied")  # AT-FR-XX-01: NEGATIVE same-assert-neg


def test_markers_off_the_assertion():
    """Proves AT-FR-XX-01: markers that are not on an assertion statement."""
    plane = ControlPlane()
    plane.commit("valid")  # AT-FR-XX-01: POSITIVE on-a-call
    with pytest.raises(ValueError):
        int("x")  # AT-FR-XX-01: NEGATIVE in-with-body

    def inner():
        assert plane.write("d") == "denied"  # AT-FR-XX-01: NEGATIVE nested-def
    callback = inner                   # defined, never called by name here: identifies nothing


def test_called_helper_assertions():
    """Proves AT-FR-XX-01 through a nested helper the test calls by name."""
    plane = ControlPlane()

    def check(kind):
        assert plane.commit(kind) == "committed"  # AT-FR-XX-01: POSITIVE helper-commit
        assert plane.write(kind) == "denied"  # AT-FR-XX-01: NEGATIVE helper-deny
    check("x")


@pytest.mark.parametrize("kind", ["ok", "bad"])
def test_parametrised_proposal(kind):
    """Proves AT-FR-XX-01 per case."""
    plane = ControlPlane()
    assert plane.commit(kind) == "committed"  # AT-FR-XX-01: POSITIVE param-commit
    assert plane.write(kind) == "denied"  # AT-FR-XX-01: NEGATIVE param-deny


def test_fixture_parametrised(store_kind):
    """Proves AT-FR-XX-01 per store (parametrised by a fixture, not a decorator)."""
    plane = ControlPlane()
    assert plane.commit(store_kind) == "committed"  # AT-FR-XX-01: POSITIVE fixture-commit
    assert plane.write(store_kind) == "denied"  # AT-FR-XX-01: NEGATIVE fixture-deny
'''
OK_FUNCS = ["test_component_only_proposal_check", "test_called_helper_assertions", "test_dual_polarity_on_the_plane", "test_one_assertion_two_labels",
            "test_markers_off_the_assertion", "test_parametrised_proposal[ok]", "test_parametrised_proposal[bad]",
            "test_fixture_parametrised[memory]", "test_fixture_parametrised[sqlite]"]
ALL_PASS = {**BOTH, **{f: "passed" for f in OK_FUNCS}, "test_overhead_formula_component": "passed",
            "test_unrelated_helper_behaviour": "passed"}


def _node(fn: str, level: str = "COMPOSED") -> dict:
    return {"id": X + fn, "basis": "REFERENCES_AT", "level": level}


class SemRepo(Repo):
    def __init__(self, root, monkeypatch):
        super().__init__(root, monkeypatch)
        (root / "tests/dev/test_x.py").write_text("import pytest\n" + TEST_FILE + EXTRA, encoding="utf-8")
        (root / "governance/reviewers").mkdir(parents=True)
        self.keys = root.parent / "keys"
        self.keys.mkdir()
        self.verifier, entry = self.signer("independent-verifier-test", INDEPENDENT_VERIFIER)
        self.entries = [entry]
        self.write_register()
        self.commit("semantics fixture")

    def signer(self, identity: str, role: str):
        cred = self.keys / f"{identity}.json"
        entry = _provision_ssh(cred, identity, role, now="2026-12-20T00:00:00Z", passphrase="")
        return load_credential(cred), entry

    def write_register(self, entries=None) -> None:
        (self.root / "governance/reviewers/register.json").write_text(
            json.dumps(ReviewerRegister(entries if entries is not None else self.entries).dump()), encoding="utf-8")

    def set_at(self, **kw) -> dict:
        m = good_map()
        m["rows"][0]["acceptance_tests"][0].update(kw)
        self.write_map(m)
        self.commit("map")
        return m

    def run_ci(self, outcomes=None):
        return self.ingest(self.junit(outcomes or ALL_PASS))

    def at(self, rid="FR-XX-01", i=0) -> dict:
        return self.rows()[rid]["acceptance_tests"][i]

    def sign(self, at_out: dict, cred=None, verdict="VERIFIED", write=True, commit=True) -> dict:
        rec = V.sign_verdict(at_out["verdict_request"], cred or self.verifier, verdict=verdict, notes="read it",
                             confirm=lambda shown: re.search(r"Type exactly: (.*)\n", shown).group(1))
        if write:
            d = self.root / V.VERDICT_DIR
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{at_out['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
            if commit:
                self.commit("verdict (an output: the candidate is unchanged)")
        return rec


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return SemRepo(tmp_path / "r", monkeypatch)


def _reasons(row) -> str:
    return " | ".join(row["reasons"])


# ------------------------------------------------------------------------------------------- the reviewer's probe

def test_reviewer_probe_verbatim_no_longer_reaches_builder_validated_or_done():
    """The reviewer's probe on the real tree, verbatim. The candidate's CI records are stale against a work tree that
    changed after the run, so when no CI pass of test_phase_plan is left the adversary's best case is injected: the
    node passed in CI."""
    import requirement_checklist as C
    import requirement_execution as E
    import requirement_map as M  # noqa: F811
    root = ROOT
    funcs = M.test_functions(root)
    res, problems, candidate = E.verify(root, C.EXECUTION)
    if not any(funcs[n]['collected'] and E.node_result(n, res, 'CI')[0] and 'test_phase_plan' in n for n in funcs):
        n0 = "tests/dev/test_phase_plan.py::test_real_plan_passes_and_covers_every_phase1_story_once"
        res = {**res, n0: [{"source": "CI", "outcome": "passed", "junit": "j", "junit_sha256": "0" * 64,
                            "commit": candidate, "tree": "t", "ci_run": None, "ci": {}, "verification": "CI"}]}
    r = next(r for r in M.load(C.MAP)['rows'] if r['requirement'] == 'NFR-SE-02')
    a = r['acceptance_tests'][0]
    node = next(n for n in funcs if funcs[n]['collected']
                and E.node_result(n, res, 'CI')[0] and 'test_phase_plan' in n)
    a = dict(a, required_level='REAL', provided_level='REAL', builder_verdict='PROVES',
             verdict_reason='arbitrary assertion',
             nodes=[dict(id=node, level='REAL', basis='HAND_CHECKED', reason='arbitrary assertion')],
             positive=[node], negative=[node], artefacts=[], code_paths=[], blocked_on=None)
    frozen = {'method': a['method'], 'pass_condition': a['pass_condition']}
    problems = M.validate_at(a, frozen, funcs, root)
    _, reasons, tiers, _ = C._assess_at(a, funcs, res, True)
    assert node == "tests/dev/test_phase_plan.py::test_real_plan_passes_and_covers_every_phase1_story_once"
    assert any("bare node id" in p for p in problems), problems                    # was []
    assert tiers["EXECUTED"] is True                                                # positive control: it did run
    assert tiers["BUILDER_VALIDATED"] is False and tiers["INDEPENDENTLY_VERIFIED"] is False, tiers   # was VALIDATED
    assert "VALIDATED" not in tiers
    assert any("capped at COMPONENT" in x for x in reasons), reasons                # REAL label, no composition


def test_probe_escalated_markers_added_to_the_unrelated_test_still_never_done(repo):
    """The adversary also edits markers into an unrelated test and labels it COMPOSED: the test composes no
    production root (capped), and even a COMPONENT-level claim stops at BUILDER_VALIDATED (blocked on REVIEW)."""
    repo.set_at(nodes=[_node("test_component_only_proposal_check")],
                positive=[_ev(X + "test_component_only_proposal_check", "unit-valid")],
                negative=[_ev(X + "test_component_only_proposal_check", "unit-direct")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "EXECUTED" and "capped at COMPONENT" in _reasons(r), r
    repo.set_at(required_level="COMPONENT", provided_level="COMPONENT",
                nodes=[_node("test_component_only_proposal_check", "COMPONENT")],
                positive=[_ev(X + "test_component_only_proposal_check", "unit-valid")],
                negative=[_ev(X + "test_component_only_proposal_check", "unit-direct")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW", _reasons(r)
    assert RC.counts(list(repo.rows().values()))["all"]["DONE"] == 0
    assert "no independent verdict" in _reasons(r)


# ------------------------------------------------------------------------------------------- level downgrade

def test_level_downgrade_component_test_labelled_composed_caps_at_component(repo):
    repo.set_at(nodes=[_node("test_component_only_proposal_check", "COMPOSED")], provided_level="COMPOSED",
                positive=[_ev(X + "test_component_only_proposal_check", "unit-valid")],
                negative=[_ev(X + "test_component_only_proposal_check", "unit-direct")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    at = r["acceptance_tests"][0]
    assert r["reached"] == "EXECUTED" and at["provided_level"] == "COMPONENT", r
    assert "capped at COMPONENT" in _reasons(r) and "requires COMPOSED" in _reasons(r)


def test_level_downgrade_real_without_kvm_record_caps_at_composed_and_waits_on_kvm(repo):
    repo.set_at(required_level="REAL", provided_level="REAL", nodes=[_node(P[len(X):], "REAL"), _node(N[len(X):], "REAL")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["acceptance_tests"][0]["provided_level"] == "COMPOSED" and r["blocked_on"] == "KVM", r
    assert "no passing record of a KVM workflow run" in _reasons(r)


def test_composition_root_must_be_the_maps_production_symbol(repo):
    m = good_map()
    m["composition_roots"] = ["asmh.plane:SomethingElse"]          # the tests use ControlPlane, not this symbol
    repo.write_map(m)
    repo.commit("other root")
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "capped at COMPONENT" in _reasons(r)
    del m["composition_roots"]                                       # absent: nothing composes
    repo.write_map(m)
    repo.commit("no root")
    repo.run_ci()
    assert "lists no production composition root" in _reasons(repo.rows()["FR-XX-01"])


# ------------------------------------------------------------------------------------------- polarity / assertions

def test_reused_test_polarity_without_separately_traceable_assertions_is_refused(repo):
    # (a) bare node ids (the old format): no assertion named
    repo.set_at(positive=[P], negative=[P])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "bare node id" in _reasons(r), r
    # (b) one assertion statement carrying both labels
    repo.set_at(nodes=[_node("test_one_assertion_two_labels")],
                positive=[_ev(X + "test_one_assertion_two_labels", "same-assert-pos")],
                negative=[_ev(X + "test_one_assertion_two_labels", "same-assert-neg")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "names the same assertion" in _reasons(r), r
    # (c) the same node for both polarities, the negative scenario not marked in it
    repo.set_at(positive=[_ev(P, "valid-proposal-committed")], negative=[_ev(P, "direct-write-denied")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "no assertion marked '# AT-FR-XX-01: NEGATIVE direct-write-denied'" in _reasons(r), r


def test_genuinely_dual_polarity_test_with_distinct_identified_assertions_is_valid(repo):
    repo.set_at(nodes=[_node("test_dual_polarity_on_the_plane")],
                positive=[_ev(X + "test_dual_polarity_on_the_plane", "dual-commit")],
                negative=[_ev(X + "test_dual_polarity_on_the_plane", "dual-deny")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and r["acceptance_tests"][0]["provided_level"] == "COMPOSED", _reasons(r)


def test_an_assertion_in_a_nested_helper_the_test_calls_counts(repo):
    node = X + "test_called_helper_assertions"
    repo.set_at(nodes=[_node("test_called_helper_assertions")], positive=[_ev(node, "helper-commit")],
                negative=[_ev(node, "helper-deny")])
    repo.run_ci()
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"


@pytest.mark.parametrize("scenario,pol", [("on-a-call", "positive"), ("in-with-body", "negative"),
                                          ("nested-def", "negative")])
def test_a_marker_not_on_an_assertion_statement_identifies_nothing(repo, scenario, pol):
    other = "negative" if pol == "positive" else "positive"
    repo.set_at(nodes=[_node("test_markers_off_the_assertion"), _node(P[len(X):]), _node(N[len(X):])],
                **{pol: [_ev(X + "test_markers_off_the_assertion", scenario)],
                   other: [_ev(P, "valid-proposal-committed")] if other == "positive" else [_ev(N, "direct-write-denied")]})
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "is not on an assertion statement" in _reasons(r), r


# ------------------------------------------------------------------------------------------- parametrised cases

def test_missing_parametrised_case_is_refused_and_the_named_case_must_have_run(repo):
    node = X + "test_parametrised_proposal"
    repo.set_at(nodes=[_node("test_parametrised_proposal")], positive=[_ev(node, "param-commit")],
                negative=[_ev(node, "param-deny")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "is parametrised: name the exact case id" in _reasons(r), r
    repo.set_at(nodes=[_node("test_parametrised_proposal")], positive=[_ev(node, "param-commit", "ok")],
                negative=[_ev(node, "param-deny", "gone")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert f"{node}[gone] is not in the candidate's execution results" in _reasons(r), r
    repo.set_at(nodes=[_node("test_parametrised_proposal")], positive=[_ev(node, "param-commit", "ok")],
                negative=[_ev(node, "param-deny", "bad")])
    repo.run_ci()
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"          # positive control: named, run cases


def test_fixture_parametrised_node_needs_its_case_from_the_ci_results(repo):
    node = X + "test_fixture_parametrised"
    repo.set_at(nodes=[_node("test_fixture_parametrised")], positive=[_ev(node, "fixture-commit")],
                negative=[_ev(node, "fixture-deny")])
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert "runs as parametrised cases" in _reasons(r), r
    repo.set_at(nodes=[_node("test_fixture_parametrised")], positive=[_ev(node, "fixture-commit", "memory")],
                negative=[_ev(node, "fixture-deny", "sqlite")])
    repo.run_ci()
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"


# ------------------------------------------------------------------------------------------- measured data

def test_unrelated_measured_file_is_refused(repo):
    """An Analysis AT's measured data must be a member of the candidate's digest-checked CI/KVM artifact, named by its
    producing step; a file of the tree with its own digest (here a code file) proves nothing."""
    m = good_map()
    at = m["rows"][3]["acceptance_tests"][0]
    at.update(required_level="COMPONENT", provided_level="COMPONENT")
    unrelated = repo.root / "asmh/x.py"
    digest = hashlib.sha256(unrelated.read_bytes()).hexdigest()
    at["artefacts"] = [{"kind": "MEASURED_DATA", "path": "asmh/x.py", "sha256": digest}]
    repo.write_map(m)
    repo.commit("no producer")
    repo.run_ci()
    r = repo.rows()["FR-XX-04"]
    _not_done(r)
    assert "names no producing CI/KVM step" in _reasons(r), r
    for pb, why in (({"workflow": RE.CI_WORKFLOW, "artifact_name": "test-results-0", "member": "test-results-0.xml"},
                     "the test report is not measured data"),
                    ({"workflow": RE.CI_WORKFLOW, "artifact_name": "test-results-0", "member": "overhead.csv"},
                     "holds no member overhead.csv"),
                    ({"workflow": ".github/workflows/kvm-eval-trial.yml", "artifact_name": "overhead",
                      "member": "overhead.csv"}, "not produced by a valid CI/KVM record")):
        at["artefacts"] = [{"kind": "MEASURED_DATA", "path": "asmh/x.py", "sha256": digest, "produced_by": pb}]
        repo.write_map(m)
        repo.commit("unrelated measured file")
        repo.run_ci()
        r = repo.rows()["FR-XX-04"]
        _not_done(r)
        assert why in _reasons(r), (why, _reasons(r))
        assert "mapping:" not in _reasons(r)                           # well formed: refused on its semantics


# ------------------------------------------------------------------------------------------- independent verdict

def test_positive_control_proper_map_and_synthetic_verdict_is_independently_verified(repo):
    repo.run_ci()
    at = repo.at()
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    req = at["verdict_request"]
    assert req["frozen_clause_digest"] == V.digest(f"Test\n{at['verdict_request']['frozen']['pass_condition']}".encode())
    assert set(req["test_files"]) == {"tests/dev/test_x.py"} and set(req["code_files"]) == {"asmh/x.py", "asmh/plane.py"}
    assert req["ci_records"] and req["candidate"] == at["execution"][0]["commit"]
    repo.sign(at)
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == r["reached"] == "INDEPENDENTLY_VERIFIED" and r["blocked_on"] is None, _reasons(r)
    assert r["independent_verdict"][0]["identity"] == "independent-verifier-test"
    c = RC.counts(list(repo.rows().values()))
    assert c["all"]["DONE"] == c["all"]["INDEPENDENTLY_VERIFIED"] == 1
    owner, e2 = repo.signer("owner-approver-test", OWNER_APPROVER)       # the owner's key is a signer role too
    repo.entries.append(e2)
    repo.write_register()
    repo.commit("owner key")
    repo.run_ci()
    repo.sign(repo.at(), cred=owner)
    assert repo.rows()["FR-XX-01"]["status"] == "INDEPENDENTLY_VERIFIED"


def test_rejected_verdict_is_not_done(repo):
    repo.run_ci()
    repo.sign(repo.at(), verdict="REJECTED")
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and "independent verdict REJECTED" in _reasons(r), r


@pytest.mark.parametrize("change,field", [
    (lambda root: (root / "tests/dev/test_x.py").write_text(
        (root / "tests/dev/test_x.py").read_text() + "\n# reviewed later\n"), "test_files"),
    (lambda root: (root / "asmh/plane.py").write_text((root / "asmh/plane.py").read_text() + "# changed\n"),
     "code_files"),
])
def test_stale_verdict_after_test_or_code_digest_change(repo, change, field):
    repo.run_ci()
    repo.sign(repo.at())
    assert repo.rows()["FR-XX-01"]["status"] == "INDEPENDENTLY_VERIFIED"
    change(repo.root)
    repo.commit("change after the verdict")
    repo.run_ci()                                                     # fresh CI evidence for the new candidate
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED", _reasons(r)
    assert f"stale verdict: {field} changed" in _reasons(r), _reasons(r)
    problem = r["acceptance_tests"][0]["verdict_problem"]
    assert problem.startswith("stale verdict"), problem


def test_stale_verdict_after_map_entry_or_ci_record_change(repo):
    repo.run_ci()
    repo.sign(repo.at())
    m = good_map()
    m["rows"][0]["acceptance_tests"][0]["limitations"] = ["a later builder note"]
    repo.write_map(m)
    repo.commit("map entry edited")
    repo.run_ci()
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and "stale verdict: manifest_entry" in _reasons(r), _reasons(r)


def test_verdict_from_builder_identity_or_non_register_key_is_refused(repo, tmp_path):
    repo.run_ci()
    at = repo.at()
    # a key that is not in the register (generated by anyone, the builder included)
    other = tmp_path / "unregistered"
    other.mkdir()
    cred = other / "c.json"
    _provision_ssh(cred, "independent-verifier-test", INDEPENDENT_VERIFIER, now=None, passphrase="")
    repo.sign(at, cred=load_credential(cred))
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and "not in the reviewer register" in _reasons(r), _reasons(r)
    # a verdict naming a builder identity
    rec = repo.sign(at, write=False)
    rec["body"]["reviewer"]["identity"] = "claude"
    rec["confirmation"]["phrase"] = V.confirmation_phrase(rec["body"])
    (repo.root / V.VERDICT_DIR / "AT-FR-XX-01.json").write_text(json.dumps(rec))
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and "'claude'" in _reasons(r), _reasons(r)
    # a register that lists a builder identity verifies nothing at all
    bad = dict(repo.entries[0], identity="claude")
    (repo.root / "governance/reviewers/register.json").write_text(json.dumps({"format": "asmh-reviewer-register/1",
                                                                              "entries": [bad]}))
    repo.commit("a register naming the builder")
    repo.run_ci()
    repo.sign(repo.at())
    assert "reviewer register invalid" in _reasons(repo.rows()["FR-XX-01"])
    # a register key of a non-signer role (relevance reviewer)
    rel, e = repo.signer("relevance-test", RELEVANCE_REVIEWER)
    repo.write_register(repo.entries + [e])
    with pytest.raises(Exception, match="cannot sign a requirement verdict"):
        repo.sign(at, cred=rel, commit=False)


def test_verdict_trust_anchor_probes(repo):
    """ABSENT, EMPTY, OLDER COPY (a verdict over earlier digests), ALTERED TOGETHER WITH ITS OWN METADATA (the request
    digests rewritten to the current state), ALTERNATE PATH/ROOT (a symlinked verdict, another AT's verdict under this
    name, a register outside governance/reviewers), REVOKED key."""
    repo.run_ci()
    at = repo.at()
    path = repo.root / V.VERDICT_DIR / "AT-FR-XX-01.json"
    assert "no independent verdict" in _reasons(repo.rows()["FR-XX-01"])                 # ABSENT
    path.parent.mkdir(parents=True)
    path.write_text("")
    assert "empty or not JSON" in _reasons(repo.rows()["FR-XX-01"])                     # EMPTY
    old = repo.sign(at, commit=False)
    (repo.root / "asmh/x.py").write_text("X = 7\n")
    repo.commit("code moves on")
    repo.run_ci()
    path.write_text(json.dumps(old))
    assert "stale verdict" in _reasons(repo.rows()["FR-XX-01"])                         # OLDER COPY
    cur = repo.at()["verdict_request"]
    forged = copy.deepcopy(old)
    forged["body"]["request"] = cur                                                   # metadata altered to match
    forged["confirmation"]["phrase"] = V.confirmation_phrase(forged["body"])
    path.write_text(json.dumps(forged))
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and "signature invalid" in _reasons(r), _reasons(r)   # ALTERED
    good = repo.sign(repo.at(), write=False)
    elsewhere = repo.root.parent / "elsewhere.json"
    elsewhere.write_text(json.dumps(good))
    path.unlink()
    path.symlink_to(elsewhere)
    assert "not a regular file in the verdict directory" in _reasons(repo.rows()["FR-XX-01"])  # ALTERNATE PATH
    path.unlink()
    other = copy.deepcopy(good)
    other["body"]["request"]["at"] = "AT-FR-XX-02"
    path.write_text(json.dumps(other))
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"                  # another AT's verdict
    path.write_text(json.dumps(good))
    assert repo.rows()["FR-XX-01"]["status"] == "INDEPENDENTLY_VERIFIED"              # positive control
    (repo.root / "governance/reviewers/register.json").rename(repo.root / "register.json")
    repo.commit("register moved out of governance/reviewers")
    repo.run_ci()
    path.write_text(json.dumps(repo.sign(repo.at(), write=False)))
    assert "no reviewer register" in _reasons(repo.rows()["FR-XX-01"])                # ALTERNATE ROOT not read
    (repo.root / "register.json").rename(repo.root / "governance/reviewers/register.json")
    reg = ReviewerRegister.load(repo.root / "governance/reviewers/register.json").revoke(
        repo.entries[0]["key_id"], "test", now="2026-12-20T01:00:00Z")
    repo.write_register(reg.entries)
    repo.commit("key revoked")
    repo.run_ci()
    path.write_text(json.dumps(repo.sign(repo.at(), write=False)))
    assert "revoked" in _reasons(repo.rows()["FR-XX-01"])                             # REVOKED


def test_export_writes_the_request_without_any_key_and_verify_reports(repo, tmp_path, capsys):
    repo.run_ci()
    out = tmp_path / "requests"
    assert V.main(["export", "--requirement", "FR-XX-01", "--out", str(out)]) == 0
    req = json.loads((out / "AT-FR-XX-01.request.json").read_text())
    assert req["format"] == V.REQUEST_FORMAT and req["requirement"] == "FR-XX-01" and "signature" not in req
    assert V.main(["verify", "--requirement", "FR-XX-01"]) == 1                      # nothing signed yet
    repo.sign(repo.at())
    assert V.main(["verify", "--requirement", "FR-XX-01"]) == 0


def test_verify_never_answers_verified_for_nothing(repo, monkeypatch, capsys):
    """SW4-05: an unknown requirement, one without acceptance tests, or an empty checklist is not verified."""
    for cmd in ("verify", "export"):
        with pytest.raises(SystemExit) as e:
            V.main([cmd, "--requirement", "FR-XX-01", "--requirement", "FR-VR-91"])
        assert e.value.code == 2 and "FR-VR-91" in capsys.readouterr().err
    import requirement_checklist as RC
    monkeypatch.setattr(RC, "checklist", lambda phase: [{"requirement": "FR-XX-02", "acceptance_tests": []}])
    assert V.main(["verify", "--requirement", "FR-XX-02"]) == 1
    monkeypatch.setattr(RC, "checklist", lambda phase: [])
    assert V.main(["verify"]) == 1


def test_sign_needs_the_typed_confirmation_and_a_signer_role(repo):
    repo.run_ci()
    with pytest.raises(Exception, match="did not confirm"):
        V.sign_verdict(repo.at()["verdict_request"], repo.verifier, verdict="VERIFIED", notes="", confirm=lambda s: "yes")


# ------------------------------------------------------------------------------------------- the committed map

MIGRATED = ("FR-CP-02", "FR-CP-06", "FR-CP-08", "FR-CP-11", "FR-CP-15", "FR-SM-03", "FR-SM-09", "FR-TG-01", "FR-TG-02",
            "FR-TG-03", "FR-TG-05", "FR-TG-06", "FR-TG-07", "FR-POL-05", "FR-POL-08", "FR-POL-11", "FR-RT-05", "FR-RT-11",
            "FR-RT-16", "FR-RQ-03", "FR-RQ-06", "FR-RQ-10", "FR-RQ-11", "FR-VR-02", "FR-VR-09", "FR-VR-16", "FR-VR-22",
            "FR-VR-23", "FR-GT-04", "NFR-SE-08", "NFR-PR-06")           # the 31 rows the builder had VALIDATED (cp24)


def test_the_committed_map_uses_named_assertions_and_nothing_is_done_without_a_verdict():
    m = M.load(M.MAP)
    assert m["format"] == "asmh-requirement-map/2" and M.parse_roots(m["composition_roots"])
    per, glob = M.validate(m, "1")
    assert glob == [] and {k: v for k, v in per.items() if v} == {}
    funcs = M.test_functions(ROOT)
    rows = {r["requirement"]: r for r in m["rows"]}
    for row in m["rows"]:
        for a in row["acceptance_tests"]:
            for pol in ("positive", "negative"):
                assert all(isinstance(x, dict) and set(x) == {"node", "scenario", "case"} for x in a[pol]), a["id"]
    proves = []
    for rid in MIGRATED:                     # each previously VALIDATED row: named assertions, or downgraded
        for a in rows[rid]["acceptance_tests"]:
            assert not M.evidence_errors(a, funcs, ROOT), a["id"]
            if a["builder_verdict"] == "PROVES":
                proves.append(rid)
                for pol in ("positive", "negative"):
                    assert any(x["scenario"] for x in a[pol]), (rid, pol)
            else:
                assert a["builder_verdict"] in ("PARTIAL", "DOES_NOT_PROVE") and len(a["verdict_reason"]) > 60, rid
    # checkpoint 26: FR-POL-08 PROVES after CR-0027 (owner decision 2026-12-20, K2 T07 names policy.rejection_limit,
    # T10 fail-safe) and NFR-PR-06 PROVES on the classification reading of CR-0025 (Option A); FR-VR-09 PROVES after
    # CR-0026 and its start-baseline addendum (owner decision card 2026-12-21 01:25 UTC); builder verdicts only.
    # Checkpoint 27 (CP26-05): FR-VR-09 back to PARTIAL (multi-dependency and divergent starts have no start baseline;
    # integration-baseline CR draft open), so 29.
    # Checkpoint 30: FR-VR-09 PROVES on the real Pi multi-task DAG (lane V06: restore, dependant blocking, restart
    # recomposition on the real container path) and FR-TG-02 PROVES on the composed scheduler (lane L2a: every
    # eligible task leased, each single violated guard never leased, mutation T03 disabled -> failures); builder
    # verdicts only, each with named positive and negative assertions (checked above), so 31.
    # External review of 2026-12-28 (FR-12-3): FR-POL-11 back to PARTIAL until a signed base bundle holds the autonomy rows, so 30.
    assert len(proves) == 30 and "FR-POL-11" not in proves, proves
    for rid in ("FR-TG-02", "FR-VR-09"):
        a = rows[rid]["acceptance_tests"][0]
        assert a["builder_verdict"] == "PROVES" and a["independent_verdict"] is None, rid
    assert "real" in rows["FR-VR-09"]["acceptance_tests"][0]["verdict_reason"].lower()
    assert "mutation" in rows["FR-TG-02"]["acceptance_tests"][0]["verdict_reason"]
    # FR-TG-07 was PARTIAL ("and complete" unasserted); it PROVES only through the named SUCCEEDED assertion of the
    # trial conductor on a new project (CP25 row audit), never on the leasing test alone
    tg07 = rows["FR-TG-07"]["acceptance_tests"][0]
    assert tg07["builder_verdict"] == "PROVES" and {"node": "tests/dev/test_integration_flow.py::"
                                                    "test_trial_conductor_runs_the_whole_loop_to_a_verified_increment",
                                                    "scenario": "pre-spec-tasks-reach-succeeded",
                                                    "case": "sqlite"} in tg07["positive"]
    live = RC.checklist("1")
    for r in live:                                       # BUILDER_VALIDATED only with identified assertions
        if r["reached"] in BUILDER_OR_DONE:
            for a in r["acceptance_tests"]:
                assert any(x["scenario"] for x in a["positive"]) and any(x["scenario"] for x in a["negative"]), r
    if not (ROOT / V.VERDICT_DIR).exists():
        assert RC.counts(live)["all"]["DONE"] == 0
        assert all(r["status"] != "INDEPENDENTLY_VERIFIED" for r in live)
