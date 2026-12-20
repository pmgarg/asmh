"""C12 context manager: S1.8.1 (FR-CX-01, AT-FR-CX-01), S1.8.2 (FR-CX-02, AT-FR-CX-02), S1.8.3 (FR-CX-03,
AT-FR-CX-03), S1.17.8 (FR-CX-05, AT-FR-CX-05)."""
import json

import pytest
from hypothesis import given, settings, strategies as st

from asmh.adapters.api import AdapterBase
from asmh.context.api import (BundleStore, CandidateItem, ContextGuard, LoopDetector, Message, VerifiedBaseline,
                              build_bundle, compact, handoff_summary, select_strategy, start_increment,
                              verify_baseline_evidence)
from asmh.core.interfaces import PreconditionFailed, ValidationError, bytes_digest
from tests.dev.k1_support import Clock, ProcessAdapter, start_request

MODEL = {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"}
PROFILE = {**MODEL, "data_class_permissions": ["SOURCE_CODE", "SPEC", "PROJECT_MEMORY", "EVIDENCE_AUDIT",
                                               "TEST_DATA"]}
ALLOW = lambda dc: True    # noqa: E731 - gateway policy stand-in (C19.3 is workstream B)


def base_items():
    return [CandidateItem("OBJECTIVE", "req/obj", "Add GET /health returning 200", "SPEC", pinned=True),
            CandidateItem("ACCEPTANCE_CRITERIA", "req/ac", "AC-1: GET /health -> 200 {status: ok}", "SPEC", pinned=True),
            CandidateItem("CODE_EXCERPT", "src/app.py", "def app(): ...", "SOURCE_CODE"),
            CandidateItem("PROJECT_RULES", "rules", "Python 3.12, no new deps", "SPEC", pinned=True)]


def build(items, role="builder", **kw):
    return build_bundle(role=role, task_kind="IMPLEMENTATION", model=MODEL, model_profile=PROFILE, items=items,
                        gateway_allows=kw.pop("gateway_allows", ALLOW), **kw)


# --------------------------------------------------------------------------------------------- S1.8.1 bundle

def test_bundle_is_ordered_digest_addressed_and_schema_valid():
    b = build(base_items())
    kinds = [i["kind"] for i in b.manifest["items"]]
    assert kinds == ["PROJECT_RULES", "OBJECTIVE", "ACCEPTANCE_CRITERIA", "CODE_EXCERPT"]
    assert b.digest == bytes_digest(b.blob)
    body = json.loads(b.blob)
    assert body["contents"]["req/ac"].startswith("AC-1") and "digest" not in body["manifest"]
    assert build(base_items(), bundle_id=b.manifest["bundle_id"]).digest == b.digest      # deterministic


@pytest.mark.parametrize("item,reason", [
    (CandidateItem("CODE_EXCERPT", "t/hidden", "def test_x(): ...", "TEST_DATA", test_tier=2), "TEST_TIER_2"),
    (CandidateItem("CODE_EXCERPT", "t/adv", "def test_y(): ...", "TEST_DATA", test_tier=3), "TEST_TIER_3"),
    (CandidateItem("CODE_EXCERPT", "t/prot", "expected = 42", "TEST_DATA", protected=True), "PROTECTED_SUITE_CONTENT"),
    (CandidateItem("CODE_EXCERPT", "env", "API_KEY=...", "SECRET"), "DATA_CLASS_SECRET"),
    (CandidateItem("CODE_EXCERPT", "cfg", "key = 'sk-ant-api03-" + "a" * 40 + "'", "SOURCE_CODE"), "SECRET_MATERIAL"),
    (CandidateItem("CODE_EXCERPT", "pem", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "SOURCE_CODE"),
     "SECRET_MATERIAL"),
    (CandidateItem("CODE_EXCERPT", "aws", "AKIAABCDEFGHIJKLMNOP", "SOURCE_CODE"), "SECRET_MATERIAL"),
    (CandidateItem("EVIDENCE_SUMMARY", "cust", "customer rows", "CUSTOMER_DATA"),
     "DATA_CLASS_NOT_PERMITTED_FOR_MODEL:CUSTOMER_DATA"),
    (CandidateItem("EVIDENCE_SUMMARY", "trace", "prompt trace", "PROMPT_TRACE"),
     "DATA_CLASS_NOT_PERMITTED_FOR_MODEL:PROMPT_TRACE"),
])
@pytest.mark.parametrize("role", ["builder", "planner", "research"])
def test_builder_role_bundles_never_carry_tier2_3_secrets_or_disallowed_classes(item, reason, role):
    b = build(base_items() + [item], role=role)
    refs = {i["ref"] for i in b.manifest["items"]}
    assert item.ref not in refs and item.text not in b.blob.decode()
    assert [(e.ref, e.reason) for e in b.excluded] == [(item.ref, reason)]


def test_verifier_may_see_tier2_but_never_secrets():
    tier2 = CandidateItem("CODE_EXCERPT", "t/hidden", "def test_x(): ...", "TEST_DATA", test_tier=2)
    sec = CandidateItem("CODE_EXCERPT", "env", "ghp_" + "A" * 36, "SOURCE_CODE")
    b = build(base_items() + [tier2, sec], role="verifier")
    refs = {i["ref"] for i in b.manifest["items"]}
    assert "t/hidden" in refs and "env" not in refs


def test_gateway_refusal_and_registered_canary_exclude_items():
    canary = "asmh-canary-7f3e"
    items = base_items() + [CandidateItem("CODE_EXCERPT", "mem", "notes", "PROJECT_MEMORY"),
                            CandidateItem("CODE_EXCERPT", "leak", f"token={canary}", "SOURCE_CODE")]
    b = build(items, gateway_allows=lambda dc: dc != "PROJECT_MEMORY", canaries=[canary])
    assert {(e.ref, e.reason) for e in b.excluded} == {("mem", "DATA_CLASS_REFUSED_BY_GATEWAY:PROJECT_MEMORY"),
                                                       ("leak", "CANARY")}


def test_default_gateway_policy_refuses_everything():
    with pytest.raises(ValidationError):
        build_bundle(role="builder", task_kind="IMPLEMENTATION", model=MODEL, model_profile=PROFILE,
                     items=base_items())


def test_excluded_pinned_item_fails_the_build():
    items = base_items()
    items[1] = CandidateItem("ACCEPTANCE_CRITERIA", "req/ac", "see hidden test", "TEST_DATA", pinned=True, test_tier=2)
    with pytest.raises(ValidationError, match="pinned"):
        build(items)


def test_profile_must_describe_the_routed_model():
    with pytest.raises(ValidationError):
        build_bundle(role="builder", task_kind="IMPLEMENTATION", model={**MODEL, "model_version": "x"},
                     model_profile=PROFILE, items=base_items(), gateway_allows=ALLOW)


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.sampled_from(["SOURCE_CODE", "SPEC", "TEST_DATA", "SECRET", "CUSTOMER_DATA",
                                           "PROMPT_TRACE", "PROJECT_MEMORY", "EVIDENCE_AUDIT"]),
                          st.sampled_from([None, 1, 2, 3]), st.booleans()), max_size=12))
def test_property_no_forbidden_material_in_builder_bundles(spec):
    items = base_items() + [CandidateItem("CODE_EXCERPT", f"x/{n}", f"content {n}", dc, test_tier=tier, protected=prot)
                            for n, (dc, tier, prot) in enumerate(spec)]
    b = build(items)
    by_ref = {i.ref: i for i in items}
    for e in b.manifest["items"]:
        it = by_ref[e["ref"]]
        assert it.data_class in PROFILE["data_class_permissions"] and it.data_class != "SECRET"
        assert not it.protected and (it.test_tier is None or it.test_tier < 2)


def test_bundle_store_feeds_the_k1_start_digest_check():
    clock = Clock()
    b = build(base_items())
    store = BundleStore()
    ref = store.put(b)
    assert store.put(b) == ref
    a = ProcessAdapter(clock=clock, bundles={ref: store.resolve(ref)})
    try:
        req = start_request("run_01JF0000000000000000000001", "tsk_01JF0000000000000000000001", clock=clock)
        req["context_bundle"] = {"ref": ref, "digest": b.digest}
        assert a.start(req)["status"] == "STARTED"
    finally:
        a.kill_all()
    assert isinstance(a, AdapterBase)


# ------------------------------------------------------------------------------------- S1.8.2 strategies

def test_strategy_comes_from_configuration_and_is_recorded():
    cfg = {"context.strategy": {"default": "continue", "per_task_kind": {"REPAIR": "reset"},
                                "per_model": {"claude-haiku-5-5": "compact"}}}
    a = select_strategy(cfg, model_id="claude-haiku-5-5", task_kind="REPAIR")
    b = select_strategy(cfg, model_id="other", task_kind="REPAIR")
    c = select_strategy(cfg, model_id="other", task_kind="IMPLEMENTATION")
    assert (a["strategy"], b["strategy"], c["strategy"]) == ("compact", "reset", "continue")
    assert a["source"] == "per_model:claude-haiku-5-5" and a["digest"].startswith("sha256:")
    with pytest.raises(ValidationError):
        select_strategy({"context.strategy": "summarise-everything"}, model_id="m", task_kind="REPAIR")


def test_guard_uses_provider_counts_first_and_fires_staged_and_reactive_compaction():
    g = ContextGuard(window_tokens=1000)
    assert g.observe(provider_prompt_tokens=500, local_estimate_tokens=990) is None and g.last_source == "provider"
    assert g.observe(provider_prompt_tokens=720) == 1
    assert g.observe(provider_prompt_tokens=730) is None
    assert g.observe(provider_prompt_tokens=950) == 3
    assert g.observe(provider_prompt_tokens=None, local_estimate_tokens=995) == 4 and g.last_source == "local_estimate"
    assert g.observe(provider_prompt_tokens=None, overflow_error=True) == 5


def _history():
    h = [Message("system", "You are the builder.", verbatim=True),
         Message("user", "SPEC: AC-1 GET /health -> 200", verbatim=True)]
    for n in range(10):
        h += [Message("assistant", f"step {n}"), Message("tool", f"output {n}\n" + "x" * 2000, touched=(f"f{n}.py",))]
    h += [Message("user", "please also log requests")]
    return h


def test_staged_compaction_collapses_old_observations_and_keeps_verbatim_items():
    """Proves AT-FR-RT-16 (middleware_hooks excursion): compaction guard (the task contract and the user's instruction survive compaction verbatim)."""
    c = compact(_history(), stage=1, full_stage=5)
    texts = [m.text for m in c.messages]
    assert "SPEC: AC-1 GET /health -> 200" in texts and "please also log requests" in texts  # AT-FR-RT-16: POSITIVE compaction-guard-keeps-contract-verbatim
    collapsed = [t for t in texts if t.startswith("[observation collapsed")]
    assert len(collapsed) == 5 and c.after_chars < c.before_chars * 0.55     # the 5 latest stay whole
    assert c.archived_to is None


def test_full_compaction_archives_history_and_records_touched_artifacts(tmp_path):
    c = compact(_history(), stage=5, full_stage=5, workspace=tmp_path, archive_n=3)
    assert c.archived_to == ".asmh/history/3.jsonl"
    lines = (tmp_path / c.archived_to).read_text().splitlines()
    assert len(lines) == len(_history())
    assert c.artifacts_touched == tuple(sorted(f"f{n}.py" for n in range(10)))
    assert any(m.text.startswith("[context compacted") for m in c.messages)
    assert c.messages[1].text == "SPEC: AC-1 GET /health -> 200"


def test_reset_handoff_uses_the_fixed_template():
    s = handoff_summary(objective="Add /health", criteria=["AC-1"], constraints=["no deps"], done=["route added"],
                        touched=["app.py"], open_problems=[], next_step="write test")
    assert s.splitlines()[0] == "# Handoff (context reset)" and "- AC-1" in s and "## Open problems\n- none" in s
    with pytest.raises(ValidationError):
        handoff_summary(objective="", criteria=[], constraints=[], done=[], touched=[], open_problems=[], next_step="")


# ------------------------------------------------------------------------------------- S1.8.3 loop detector

def test_seeded_loop_warns_on_the_third_repeat_and_suspends_on_the_fourth():
    d = LoopDetector()
    acts = [d.observe_tool_call("shell", {"cmd": "pytest -q"}).action for _ in range(4)]
    assert acts == ["CONTINUE", "CONTINUE", "WARN", "SUSPEND"]
    assert d.suspended.reason == "LOOP_DETECTED"


def test_warning_is_delivered_once_at_the_start_of_the_next_turn():
    d = LoopDetector()
    for _ in range(3):
        d.observe_tool_call("search", {"q": "foo"})
    pre = d.turn_preamble()
    assert len(pre) == 1 and pre[0].startswith("[asmh reminder]")
    assert d.turn_preamble() == []


def test_varied_calls_and_calls_outside_the_window_do_not_trigger():
    d = LoopDetector(window=20)
    for n in range(3):
        d.observe_tool_call("shell", {"cmd": "ls"})
        for k in range(20):
            assert d.observe_tool_call("read_file", {"path": f"f{n}-{k}"}).action == "CONTINUE"
    assert d.suspended is None
    assert d.observe_tool_call("shell", {"cmd": "ls", "x": 1}).action == "CONTINUE"


def test_malformed_response_and_wall_clock_caps():
    d = LoopDetector()
    for ok in (False, False, True, False, False):
        d.observe_model_response(well_formed=ok)
    assert d.suspended is None
    assert d.observe_model_response(well_formed=False).reason == "MALFORMED_RESPONSES"
    t = [0.0]
    w = LoopDetector(wall_clock_cap_s=10, clock=lambda: t[0])
    t[0] = 11
    assert w.observe_tool_call("shell", {}).reason == "WALL_CLOCK_CAP"


def test_argument_order_does_not_hide_a_loop():
    d = LoopDetector()
    for args in ({"a": 1, "b": 2}, {"b": 2, "a": 1}, {"a": 1, "b": 2}, {"b": 2, "a": 1}):
        v = d.observe_tool_call("edit_file", args)
    assert v.action == "SUSPEND"


# ------------------------------------------------------------------------------------ S1.17.8 warm-start
# The baseline's evidence is real: signed by the verification controller's key through B's signing service, stored
# in B's append-only evidence store (re-verified on every read) and judged CURRENT against the versions in force; the
# baseline commit is checked out from a real git repository into a fresh worktree.

PRJ_W = "prj_01JF0000000000000000000000"


def _git(cwd, *a):
    import os as _os
    import subprocess as _sp
    env = {k: v for k, v in _os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid")
    return _sp.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout.strip()


@pytest.fixture
def warm(tmp_path, identity_keys):
    from asmh.security.api import SignerKeyRegister, SigningService
    from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore, EvidenceVerifier
    from tests.dev.test_evidence import APPROVER, TRUST, record
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("def health():\n    return 200\n")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-q", "-m", "verified increment 1")
    c1 = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_text("def health():\n    return 500\n")
    _git(repo, "commit", "-qam", "unverified work after the baseline")
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    verifier = EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()),
                                security_approvers=[APPROVER])
    store = EvidenceStore(tmp_path / "evidence.db", verifier, project_id=PRJ_W)
    rec = record(id="evd_01JF0000000000000000000001", project_id=PRJ_W)
    rec["subject"]["source_commit"] = c1
    eid = store.append_evidence(EvidenceProducer(signer).produce(rec))
    cur = CurrentVersions(requirements={rec["subject"]["requirement"]["id"]: rec["subject"]["requirement"]["version"]},
                          source_commit=c1, artifact_digests=frozenset(rec["subject"]["artifact_digests"]),
                          suites={rec["test_suite"]["suite_id"]: rec["test_suite"]["digest"]},
                          environment_digest=rec["environment_digest"],
                          policy_bundle_digest=rec["policy_bundle"]["digest"])
    base = VerifiedBaseline(project_id=PRJ_W, commit=c1, config_digest="sha256:" + "1" * 64,
                            build_artifacts={"wheel": "sha256:" + "2" * 64}, evidence=(eid,),
                            capability_register_digest="sha256:" + "4" * 64)
    yield {"repo": repo, "store": store, "cur": cur, "base": base, "signer": signer, "eid": eid, "c1": c1,
           "record": rec}
    store.close()


def test_new_increment_starts_from_the_verified_baseline_with_an_empty_conversation(warm, tmp_path):
    w = warm
    s = start_increment(w["base"], evidence_store=w["store"], current=w["cur"], repo=w["repo"],
                        workspace=tmp_path / "ws1")
    assert s.workspace_commit == w["c1"] and s.conversation == () and s.continuation == "NONE"
    assert (tmp_path / "ws1" / "app.py").read_text() == "def health():\n    return 200\n"   # the BASELINE tree
    assert _git(tmp_path / "ws1", "rev-parse", "HEAD") == w["c1"] and not _git(tmp_path / "ws1", "status",
                                                                                "--porcelain")
    assert s.baseline_digest == w["base"].digest() and s.evidence == (w["eid"],)
    b = build(base_items() + list(s.context_items))
    assert any(i["kind"] == "EVIDENCE_SUMMARY" for i in b.manifest["items"])


def test_revoked_stale_foreign_or_unknown_evidence_refuses_the_warm_start(warm, tmp_path):
    import dataclasses
    from asmh.thread.api import sign_revocation
    w = warm
    go = lambda base, cur=w["cur"], ws="x": start_increment(base, evidence_store=w["store"], current=cur,  # noqa: E731
                                                              repo=w["repo"], workspace=tmp_path / ws)
    with pytest.raises(PreconditionFailed):                    # versions moved on: the evidence is STALE
        go(w["base"], dataclasses.replace(w["cur"], source_commit="b" * 40), "a")
    with pytest.raises(PreconditionFailed):                    # unknown record
        go(dataclasses.replace(w["base"], evidence=("evd_01JF00000000000000000000ZZ",)), ws="b")
    with pytest.raises(PreconditionFailed):                    # the baseline names another commit than the evidence
        head = _git(w["repo"], "rev-parse", "HEAD")
        go(dataclasses.replace(w["base"], commit=head), dataclasses.replace(w["cur"], source_commit=head), "c")
    with pytest.raises(PreconditionFailed):                    # another project's baseline
        go(dataclasses.replace(w["base"], project_id="prj_01JF0000000000000000000009"), ws="d")
    w["store"].append_revocation(sign_revocation(w["signer"], "asmh-verification-controller", w["eid"],
                                                 "SUITE_DEFECT", {"id": "asmh-verification-controller",
                                                                  "kind": "service"}))
    with pytest.raises(PreconditionFailed) as e:               # revoked after the fact
        go(w["base"], ws="e")
    assert "REVOKED" in str(e.value.extensions["failed"])
    assert not any((tmp_path / n).exists() for n in "abcde")   # nothing was checked out for a refused baseline


def test_evidence_free_or_malformed_baseline_and_reused_workspace_are_refused(warm, tmp_path):
    import dataclasses
    w = warm
    with pytest.raises(PreconditionFailed):
        start_increment(dataclasses.replace(w["base"], evidence=()), evidence_store=w["store"], current=w["cur"],
                        repo=w["repo"], workspace=tmp_path / "a")
    with pytest.raises(ValidationError):
        start_increment(dataclasses.replace(w["base"], commit="HEAD"), evidence_store=w["store"], current=w["cur"],
                        repo=w["repo"], workspace=tmp_path / "b")
    (tmp_path / "used").mkdir()
    with pytest.raises(PreconditionFailed, match="fresh workspace"):
        start_increment(w["base"], evidence_store=w["store"], current=w["cur"], repo=w["repo"],
                        workspace=tmp_path / "used")


def _merge_baseline(w):
    """The protected branch merges the verified candidate c1 next to a concurrent change: M (merge commit), T (its
    tree, as the integration controller verified it). The signed evidence binds c1, not M."""
    repo = w["repo"]
    _git(repo, "checkout", "-q", "--orphan", "trunk")
    _git(repo, "rm", "-rfq", ".")
    (repo / "README.md").write_text("concurrent change on main\n")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "concurrent work on main")
    _git(repo, "merge", "-q", "--no-edit", "--allow-unrelated-histories", w["c1"])
    return _git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}")


def test_a_merge_commit_baseline_checks_evidence_on_the_candidate_and_checks_out_the_verified_tree(warm, tmp_path):
    """D's record:verified_baseline names the MERGE commit and its verified tree, and the candidate the evidence
    binds: the evidence is checked against the candidate, the merge commit is checked out (keeping concurrent work on
    main) and its tree must be the integration-verified one."""
    import dataclasses
    w = warm
    m, t = _merge_baseline(w)
    base = dataclasses.replace(w["base"], commit=m, verified_commit=w["c1"], tree=t)
    s = start_increment(base, evidence_store=w["store"], current=w["cur"], repo=w["repo"], workspace=tmp_path / "ws")
    assert s.workspace_commit == m and _git(tmp_path / "ws", "rev-parse", "HEAD^{tree}") == t
    assert (tmp_path / "ws" / "README.md").exists() and (tmp_path / "ws" / "app.py").read_text() == \
        "def health():\n    return 200\n"
    assert base.digest() != dataclasses.replace(base, tree=None, verified_commit=None).digest()


def test_a_merge_commit_baseline_without_its_verified_tree_or_with_another_tree_is_refused(warm, tmp_path):
    import dataclasses
    w = warm
    m, t = _merge_baseline(w)
    go = lambda base, ws: start_increment(base, evidence_store=w["store"], current=w["cur"],  # noqa: E731
                                          repo=w["repo"], workspace=tmp_path / ws)
    with pytest.raises(PreconditionFailed, match="verified tree"):           # merge commit, no tree: fail closed
        go(dataclasses.replace(w["base"], commit=m, verified_commit=w["c1"]), "a")
    with pytest.raises(PreconditionFailed, match="integration-verified"):    # the merge produced another tree
        go(dataclasses.replace(w["base"], commit=m, verified_commit=w["c1"], tree="0" * 40), "b")
    with pytest.raises(PreconditionFailed, match="does not verify"):         # evidence checked against M itself
        go(dataclasses.replace(w["base"], commit=m), "c")
    with pytest.raises(ValidationError):
        go(dataclasses.replace(w["base"], commit=m, verified_commit="main", tree=t), "d")
    assert not any((tmp_path / n).exists() for n in "abcd")                 # nothing left checked out


# --------------------------------------------------------------------------------------- CR-0010 baseline 0
def _intake(w, **over):
    import dataclasses
    from asmh.context.api import INTAKE_BASIS
    return dataclasses.replace(w["base"], **{"evidence": (), "sequence": 0,
                               "basis": {"kind": INTAKE_BASIS, "approval_id": "apr_01JF0000000000000000000001"},
                               **over})


class Approvals:
    """approval_current(approval_id, commit): the composition's port (B's approval_current + binds check)."""

    def __init__(self, current):
        self.current, self.calls = dict(current), []

    def __call__(self, approval_id, commit):
        self.calls.append((approval_id, commit))
        return self.current.get(approval_id) == commit


def test_baseline_0_starts_from_the_owner_accepted_intake_commit_while_its_approval_is_current(warm, tmp_path):
    """CR-0010 item 3: sequence 0 with basis OWNER_ACCEPTED_INTAKE and no evidence starts the first increment from
    the intake commit, in place of signed evidence the DISCOVERY approval must be current and bind that commit."""
    w = warm
    b = _intake(w)
    ok = Approvals({"apr_01JF0000000000000000000001": w["c1"]})
    s = start_increment(b, evidence_store=w["store"], current=w["cur"], repo=w["repo"], workspace=tmp_path / "ws",
                        approval_current=ok)
    assert s.workspace_commit == w["c1"] and s.evidence == () and s.conversation == ()
    assert ok.calls == [("apr_01JF0000000000000000000001", w["c1"])]
    assert "owner-accepted intake" in s.context_items[0].text and s.baseline_digest == b.digest()
    assert b.digest() != w["base"].digest()                                   # sequence and basis are bound
    for port, why in ((None, "no approval_current port"), (Approvals({}), "not current"),
                      (Approvals({"apr_01JF0000000000000000000001": "f" * 40}), "not current"),
                      (lambda a, c: "yes", "not current")):                   # only True counts
        with pytest.raises(PreconditionFailed, match=why):
            start_increment(b, evidence_store=w["store"], current=w["cur"], repo=w["repo"],
                            workspace=tmp_path / "no", approval_current=port)
        assert not (tmp_path / "no").exists()


def test_an_intake_basis_is_never_accepted_with_evidence_at_another_sequence_or_as_a_merge(warm, tmp_path):
    import dataclasses
    w = warm
    yes = Approvals({"apr_01JF0000000000000000000001": w["c1"]})
    bad = [(_intake(w, sequence=1), PreconditionFailed, "only valid for baseline 0"),
           (_intake(w, sequence=None), PreconditionFailed, "only valid for baseline 0"),
           (dataclasses.replace(_intake(w), evidence=(w["eid"],)), PreconditionFailed, "carries no evidence"),
           (_intake(w, basis={"kind": "OWNER_ACCEPTED_INTAKE"}), ValidationError, "approval_id"),
           (_intake(w, verified_commit="e" * 40, tree="d" * 40), PreconditionFailed, "not a merge"),
           (_intake(w, basis={"kind": "SELF_ASSERTED", "approval_id": "x"}), PreconditionFailed, "unknown baseline"),
           (_intake(w, sequence=-1), ValidationError, "non-negative"),
           (_intake(w, sequence=True), ValidationError, "non-negative")]
    for b, exc, why in bad:
        with pytest.raises(exc, match=why):
            start_increment(b, evidence_store=w["store"], current=w["cur"], repo=w["repo"],
                            workspace=tmp_path / "no", approval_current=yes)
        assert not (tmp_path / "no").exists()
    assert yes.calls == []                                                    # refused before the port is asked


def test_without_the_intake_basis_an_evidence_free_baseline_stays_refused_even_with_a_current_approval(warm, tmp_path):
    import dataclasses
    w = warm
    yes = Approvals({"apr_01JF0000000000000000000001": w["c1"]})
    for b in (dataclasses.replace(w["base"], evidence=(), sequence=0), dataclasses.replace(w["base"], evidence=())):
        with pytest.raises(PreconditionFailed, match="no evidence"):
            start_increment(b, evidence_store=w["store"], current=w["cur"], repo=w["repo"],
                            workspace=tmp_path / "no", approval_current=yes)
    assert verify_baseline_evidence(_intake(w), evidence_store=w["store"], current=w["cur"]) == [
        "baseline has no signed evidence"]                                    # never "verified" by evidence
    s = start_increment(dataclasses.replace(w["base"], sequence=3), evidence_store=w["store"], current=w["cur"],
                        repo=w["repo"], workspace=tmp_path / "ws", approval_current=yes)
    assert s.evidence == (w["eid"],) and yes.calls == []                      # evidence rule unchanged after 0
