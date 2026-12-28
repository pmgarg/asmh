"""S2.7.6 preparation: the research-to-code slice harness (tests/dev/research_slice.py) driven to its end for USD 0.

Real: the phase 2 plane with its conductor, broker, proposal pipeline, research controller, design compiler, isolated verifier,
merge, the baseline's ArmRunner on the plane's enforcement components, the grader's container, the archive and its signed
review. Doubles: the model (scripted in both arms), the documentation page (a recorded sentence; no network), the runtime of the
full arm (the scripted agents post to the real run endpoints), and the DEVELOPMENT stand-ins for the owner and QA person. So
this proves the harness, not the slice: the archive says so itself (`slice_problems`)."""
from __future__ import annotations

import json
import shutil
from dataclasses import replace

import pytest

from asmh.core.api import bytes_digest, thaw
from asmh.evals import slice_archive as SA
from asmh.evals.arm_runner import ModelConfiguration, NamespaceIsolation
from asmh.evals.reviewers import ReviewerTrust
from asmh.research import api as R
from asmh.security.api import GatewayConfig, ModelRoute, Price, RunRequirements
from tests.dev import cp21_trial_drive_drill as DR
from tests.dev import research_slice as S
from tests.dev import test_integration_flow as F
from tests.dev.cp21_arms_world import MODEL, ScriptedProvider, from_steps, tool, write
from tests.dev.k5_fixtures import synthetic_owner_credential_file, synthetic_owner_key, typed_phrase
from tests.dev.research_world import DictTransport, ScriptedJudge, World
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import needs_grader
from tools import reviewer_cli

QUOTE = "This class is identical to HTTPServer but uses threads to handle requests by using the ThreadingMixIn."
PAGE = f"class http.server.ThreadingHTTPServer(server_address, RequestHandlerClass)\n{QUOTE}\n"
CLAIM = "ThreadingHTTPServer uses threads to handle requests"
BODY = f"{CLAIM}. Use ThreadingHTTPServer.".encode()
STATEMENTS = [{"text": CLAIM, "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
              {"text": "Use ThreadingHTTPServer", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "RECOMMENDATION"}]


# ------------------------------------------------------------------------------------------------ the scripted agents
def elicitation(p, t):
    out = F._trial_elicitation(p, t)
    for kind, _, body in out:
        if kind == "requirement.draft" and body["title"] == "Health":            # the open question belongs to a statement (CR-0021)
            body["source_refs"] += F._cite(p, "S8")
    return out


def research_on_pi(p, t):
    """The same agent as a real run: it reads the page with its own tool and knows its plan and ledger from their acks."""
    yield "tool", "fetch_source", {"url": S.DOC}
    yield from _research(p, t, lambda: {"plan_id": "{{research_plan.update/ack:committed.id}}",
                                        "ledger_id": "{{research_evidence.add/ack:committed.id}}"})


def research(p, t):
    """The research agent: read the page, plan, claim with its quote, decide with the claim, report."""
    now = p.proj("task", t.entity_id)
    p.cp.phase2_research.fetch(now.data["current_run_id"], now.data["lease_token"], S.DOC)
    yield from _research(p, t, lambda: p.cp.research.control(p.prj, t.entity_id))


def _research(p, t, control):
    t = p.proj("task", t.entity_id)
    run, w = t.data["current_run_id"], object.__new__(World)
    w.prj = p.prj
    by = lambda a: dict(a, produced_by={"principal": {"id": f"research:{run}", "kind": "agent_role"}})          # noqa: E731
    plan = w.plan([{"id": "ST-1", "question": S.QUESTION, "depth": 0, "type": "SEARCH", "addresses": ["U1"], "status": "SUCCEEDED"},
                   {"id": "ST-2", "question": "synthesis", "depth": 1, "type": "SYNTHESIS", "depends_on": ["ST-1"], "addresses": ["U1"]}],
                  question=S.QUESTION, executions=[{"iteration": 1, "action_ids": ["ST-1"]}])
    yield "research_plan.update", "artifact", {"plan": by(plan)}
    source = {"source_id": "SRC-1", "identity": {"publisher": S.ORG, "authors_or_org": S.ORG, "url": S.DOC}, "quality": "PRIMARY_OFFICIAL",
              "version": "3.12", "origin_experiment": "python-docs"}
    led = w.ledger([{"id": "CLM-1", "statement": CLAIM, "subtask_ids": ["ST-1"], "supporting": [w.passage("SRC-1", QUOTE)]}], [source])
    yield "research_evidence.add", "artifact", {"question": S.QUESTION, "level": 2, "sources": [{"url": S.DOC}],
                                                "stopping_reason": "the official documentation answers it", "claim_ledger": by(led)}
    c, zero = control(), "sha256:" + "0" * 64
    yield "adr.draft", "artifact", {
        "title": "HTTP server class", "context": S.QUESTION, "choice": "ThreadingHTTPServer", "unresolved_limitations": [],
        "options": [{"name": "ThreadingHTTPServer", "pros": ["one thread per request"], "cons": [], "evidence_claims": ["CLM-1"]},
                    {"name": "HTTPServer", "pros": ["simpler"], "cons": ["one request at a time"]}],
        "evidence_refs": [{"id": c["ledger_id"], "version": 1}]}
    yield "research_report.submit", "artifact", {"report": by({
        "artifact_type": "ResearchReport", "schema_version": "1.0.0-draft.3", "project_id": p.prj, "version": 1,
        "created_at": "2026-12-14T12:00:00.000Z", "question": S.QUESTION, "recommendation": "Use ThreadingHTTPServer",
        "plan": {"artifact_id": c["plan_id"], "digest": zero}, "claim_ledger": {"artifact_id": c["ledger_id"], "digest": zero},
        "body_digest": bytes_digest(BODY), "cited_claims": ["CLM-1"]})}, [BODY]


def verification_job(p, t):
    if t.data.get("assurance_type") != "CLAIM_CHECK":
        return F._protected_test(p, t)
    b = p.cp.research.claim_check_input(p.prj, thaw(t.data)["claim_check_order"]["task_id"])
    chk = R.ClaimChecker("x", "x", ScriptedJudge(), snapshot=lambda d: R.snapshot_text(p.eng, d)).check(b)
    return [("claim_verdict.submit", "artifact", {
        "ledger": {"artifact_id": b["ledger_id"], "digest": b["ledger_digest"]}, "verdicts": chk["verdicts"], "relevance": chk["relevance"],
        "report_statements": STATEMENTS, "report_digest": b["report"]["report_version_digest"]})]


SCRIPT = {**F.TRIAL_SCRIPT, "ELICITATION": elicitation, "RESEARCH": research, "RESEARCH@pi": research_on_pi, "VERIFICATION_JOB": verification_job}


def qa_stand_in(p):
    """DEVELOPMENT stand-in of the QA person's decision on a claim check (a real run waits for the signed file)."""
    def step(pid):
        with p.store.read() as u:
            jobs = [r.data["checker"]["job_id"] for r in u.projections.list("record:claim_check") if r.data["status"] == "AWAITING_HUMAN"]
        for j in jobs:
            p.cp.verification_decision(j, "PASS", "scripted DEVELOPMENT decision", dict(F.QA_HUMAN))
        return [f"claim check decided {j}" for j in jobs]
    return {"claim check decision (DEVELOPMENT stand-in)": step}


def baseline_agent(root, _plane=None, _budget=None, *, paid=False, steps=None):
    """The baseline's ports with a scripted provider that writes the product in one file."""
    server = F.TRIAL_SERVER.replace("from calc import add\n", "add = lambda a, b: a + b\n")
    provider = ScriptedProvider(from_steps(steps or [write("server.py", server), write("build.sh", F.TRIAL_FILES["build.sh"].replace(" calc", "")),
                                            tool("run_tests"), {"text": "done"}]))                       # it forgets install.sh
    provider.paid = paid
    secrets, protected = root / "secrets", root / "protected"
    secrets.mkdir()
    (secrets / "key").write_text("synthetic-test-credential-0002")
    roots = []
    for x in ("evaluator_store", "grader_material", "protected_tests", "qa_reference"):
        (protected / x).mkdir(parents=True)
        roots.append({"purpose": x, "path": str(protected / x)})
    route = ModelRoute("scripted", GatewayConfig(upstream_host="api.anthropic.com", prices={MODEL: Price(3.0, 15.0)}, budget_usd=1.0,
                                                 secret=lambda: (secrets / "key").read_text()),
                       frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA"}), "us", True, 0)
    return dict(routes=(route,), ledger={"entries": [{"run": "slice-base", "reserved_usd": 1000.0, "usd": None}]}, ledger_run="slice-base",
                transports={"scripted": provider}, requirements=RunRequirements(frozenset({"SOURCE_CODE"})),
                isolation=NamespaceIsolation(root / "iso"), protected_roots={"format": "asmh-protected-roots/1", "roots": roots},
                secret_paths=(str(secrets),), model=ModelConfiguration(MODEL, 32000, "profile:slice"))


@pytest.fixture
def drive(tmp_path, producer, verifier, policy_trust, signed_base, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(tmp_path / "run-archive"))
    monkeypatch.setenv("ASMH_TRIAL_STATE_KEY_FILE", str(tmp_path / "runner" / "trial-state-key"))       # nothing in the home folder
    monkeypatch.setenv("ASMH_RUN_ARCHIVE_SEAL_KEY", str(tmp_path / "runner" / "seal.key"))
    monkeypatch.setenv("GITHUB_RUN_ID", "slice-0")
    state = tmp_path / "s"
    state.mkdir(mode=0o700)

    def go(controls=baseline_agent, plane=lambda *a: {}, run="slice-0"):
        return S.drive(ledger_run=run, budget=5.0, state=state, archive_root=tmp_path / "archive", provenance="SCRIPTED",
                       baseline_controls=controls, plane=plane, policy_bundle=(policy_trust, signed_base), monkeypatch=monkeypatch,
                       # DEVELOPMENT: no person in this one-process drive, so the proposed sources are read unsigned
                       # (test_p2_real_trial_people.py drives the same slice with the owner's signed decision)
                       research=S.settings(transport=DictTransport({S.DOC: PAGE}), claim_check_budget=dict(F.BUDGET),
                                           require_owner_catalog=False), script=SCRIPT,
                       extra_workers=qa_stand_in, producer=producer, verifier=verifier, environment=DR.environment, carry_of=DR.carry_of,
                       source_review=lambda report: None, requirement_review=lambda report, st: None, rounds=DR.ROUNDS,
                       conductor_opts=DR.WAIT)
    return go


SCRIPTED = ["full: the model was SCRIPTED, not a provider's", "baseline: the model was SCRIPTED, not a provider's",
            "no measured cost of both workflows"]


@needs_grader
def test_the_scripted_slice_runs_both_arms_and_its_archive_claims_nothing_it_does_not_hold(drive, tmp_path):
    """In two jobs (V-P2-01): the first ends between the arms, the second is dispatched on the baseline's reservation. In one job:
    test_p2_attended_round.py."""
    class JobEnded(BaseException):
        pass
    with pytest.MonkeyPatch.context() as m:
        m.setattr(S.Baseline, "run", lambda *_a: (_ for _ in ()).throw(JobEnded()))
        with pytest.raises(JobEnded):
            drive()
    with pytest.MonkeyPatch.context() as m:
        m.setattr(S.K, "drive_trial", lambda **_kw: pytest.fail("the full arm ran again"))
        archive, rep = drive(run="slice-0-baseline")
    assert rep["outcome"] == "DONE", (rep.get("exception"), rep.get("blockers"), rep.get("errors"), rep.get("actions", [])[-15:])
    facts = json.loads((archive / "slice.json").read_text())
    assert set(facts["grading"]["full"]["criteria"].values()) == {"PASS"}, facts["grading"]
    assert {k for k, v in facts["grading"]["baseline"]["criteria"].items() if v == "FAIL"} == {"install"}, facts["grading"]
    assert rep["baseline"]["result"] == "DIAGNOSTIC", rep["baseline"]["error"]
    assert facts["cost_usd"]["full"] == 0 and rep["baseline"]["budget_usd"] == facts["budget_usd"] == 5.0
    records = json.loads((archive / "full/records.json").read_text())
    assert SA.thread_problems(records) == []
    # everything of the slice is there but a real model, its cost and the person: the archive says exactly that
    assert SA.slice_problems(archive) == [*SCRIPTED, "no human review is recorded"]

    # each link of the thread, absent or changed, is named
    for kind, change, says in [
            ("record:research_fetch", lambda rows: rows.clear(), "no source was fetched"),
            ("record:claim_check", lambda rows: rows[0]["data"].update(decided_by={"id": "x", "kind": "service"}), "no claim that answers"),
            ("record:claim_ledger", lambda rows: rows[0]["data"]["ledger"]["claims"][0].pop("answers"), "no claim that answers"),
            ("record:claim_ledger", lambda rows: rows[0]["data"]["ledger"]["sources"][0].update(quality="SECONDARY"), "no claim that answers"),
            ("record:adr_acceptance", lambda rows: rows.clear(), "no accepted architecture decision"),
            ("record:architecture_decision", lambda rows: rows[0]["data"].update(choice="HTTPServer"), "no accepted architecture decision"),
            ("record:system_verification", lambda rows: rows.clear(), "no passing independent system verification"),
            ("record:merge_request", lambda rows: rows.clear(), "no merged increment")]:
        r = json.loads(json.dumps(records))
        change(r[kind])
        assert any(says in x for x in SA.thread_problems(r)), kind

    # the person's signed review, bound to this content
    entry, _ = synthetic_owner_key("olivia")
    from asmh.evals.reviewers import ReviewerRegister
    trust = ReviewerTrust(ReviewerRegister([entry]), [])
    args = ["slice-review", "--archive", str(archive), "--verdict", "ACCEPTED", "--notes", "read", "--minutes", "12",
            "--credential-file", str(synthetic_owner_credential_file("olivia"))]
    seen = []
    assert reviewer_cli.main(args, confirm=lambda s: (seen.append(s), typed_phrase(s))[1]) in (0, None)
    assert "the model was SCRIPTED" in seen[0]                                     # the person is shown what is missing
    assert SA.slice_problems(archive, trust) == SCRIPTED                           # a review never makes a scripted run real
    assert any("reviewer register" in x for x in SA.slice_problems(archive))       # not verified without the register
    review = json.loads((archive / SA.REVIEW).read_text())
    review["body"]["minutes"] = 1
    (archive / SA.REVIEW).write_text(json.dumps(review))
    assert any("does not verify" in x for x in SA.slice_problems(archive, trust))

    # altered, altered together with the manifest, missing, added, empty
    other = tmp_path / "copies"
    def copy(n):                                                                    # noqa: E306
        d = other / str(n) / archive.name
        shutil.copytree(archive, d)
        return d
    d = copy(1)
    (d / "slice.json").write_text((d / "slice.json").read_text().replace('"SCRIPTED"', '"PROVIDER"'))
    assert "altered: slice.json" in SA.slice_problems(d, trust)
    m = json.loads((d / SA.MANIFEST).read_text())
    m["files"]["slice.json"] = bytes_digest((d / "slice.json").read_bytes())
    (d / SA.MANIFEST).write_text(json.dumps(m))
    (d / SA.REVIEW).write_text(json.dumps(json.loads(json.dumps(review)) | {"body": {**review["body"], "minutes": 12.0}}))
    assert any("another content" in x or "does not verify" in x for x in SA.slice_problems(d, trust))
    d = copy(2)
    (d / "full/product.bundle").unlink()
    (d / "extra.txt").write_text("x")
    assert {"missing: full/product.bundle", "not in the manifest: extra.txt"} <= set(SA.slice_problems(d, trust))
    (d / SA.MANIFEST).unlink()
    assert "the archive has no manifest" in SA.slice_problems(d, trust)

    # the list can become empty, and only with every part: the same archive as a real, costed and signed run would leave it
    def rewritten(n, change):                                                       # noqa: E306
        d = copy(n)
        (d / SA.REVIEW).unlink()
        f, b = json.loads((d / "slice.json").read_text()), json.loads((d / "baseline/records.json").read_text())
        f.update(provenance={"full": "PROVIDER", "baseline": "PROVIDER"}, cost_usd={"full": 3.0, "baseline": 1.0})
        change(f, b["record:arm_trial"][0]["data"])
        m = json.loads((d / SA.MANIFEST).read_text())
        for name, x in (("slice.json", f), ("baseline/records.json", b)):
            (d / name).write_text(json.dumps(x))
            m["files"][name] = bytes_digest((d / name).read_bytes())
        (d / SA.MANIFEST).write_text(json.dumps(m))
        assert reviewer_cli.main([*args[:2], str(d), *args[3:]], confirm=typed_phrase) in (0, None)
        return SA.slice_problems(d, trust)
    assert rewritten(3, lambda f, t: None) == []
    assert rewritten(4, lambda f, t: t.update(budget_usd=2.0)) == ["the baseline's budget is not matched to the full run's"]
    assert rewritten(5, lambda f, t: t.update(result="INFRASTRUCTURE_FAILURE")) == ["the baseline ended INFRASTRUCTURE_FAILURE"]
    assert rewritten(6, lambda f, t: f["grading"]["baseline"]["criteria"].pop("add")) == [
        "the two products were not graded on the same criteria"]
    assert rewritten(7, lambda f, t: f.update(outcome="STALLED")) == ["the full run ended STALLED"]


def test_a_paid_baseline_without_qualified_isolation_stops_the_slice_before_anything_runs(drive, tmp_path):
    started = []
    with pytest.raises(RuntimeError, match="the full run is not started.*microVM"):
        drive(controls=lambda root, cp, budget: baseline_agent(root, paid=True), plane=lambda *a: started.append(a) or {})
    assert not started and not (tmp_path / "archive").exists() and not (tmp_path / "s" / "trial.db").exists()


@pytest.mark.parametrize("own, why", [(None, "not measured"), (("build",), "build")])
def test_a_grader_that_takes_the_products_word_stops_the_slice_before_the_full_run_is_paid(drive, tmp_path, monkeypatch, own, why):
    """CR-0097 clause 2: the arm refused it only after the full run (the rehearsals of 28 December ended so)."""
    monkeypatch.setattr(S, "CASE", replace(S.CASE, own_report=own))
    started = []
    with pytest.raises(RuntimeError, match=f"the full run is not started.*own report.*{why}"):
        drive(plane=lambda *a: started.append(a) or {})
    assert not started and not (tmp_path / "s" / "trial.db").exists()


SERVER = """import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query)
        if u.path == "/health": code, b = 200, {"status": "ok"}
        elif u.path == "/add":
            try: code, b = 200, {"sum": int(q["a"][0]) + int(q["b"][0])}
            except (KeyError, ValueError): code, b = 400, {"error": "bad"}
        else: code, b = 404, {"error": "no"}
        d = json.dumps(b).encode(); self.send_response(code); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
"""


@needs_grader
@pytest.mark.parametrize("attributes", ["", "* text=auto eol=crlf\n", "install.sh export-ignore\n.gitattributes export-ignore\n"])
def test_both_arms_are_graded_on_the_committed_bytes_whatever_the_product_says_of_archives(tmp_path, attributes):
    """V-VA-06: the baseline's store (no attributes) and the full run's repository gave two trees of the same product."""
    import subprocess

    from asmh.evals.arm_runner import GitCandidateStore
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "server.py").write_text(SERVER)
    (tree / "build.sh").write_text('set -e\nout="${ASMH_BUILD_OUT:-.}/dist"\nmkdir -p "$out"\ntar -czf "$out/product.tar.gz" server.py\n')
    (tree / "install.sh").write_text('set -e\nmkdir -p "$2"\ntar -xzf "$1" -C "$2"\n')
    (tree / "python").symlink_to("/usr/bin/python3")
    if attributes:
        (tree / ".gitattributes").write_text(attributes)
    store = GitCandidateStore(tmp_path / "a.git")
    baseline = S.grade(store.root, store.publish("k", tree))
    git = lambda *a: subprocess.run(["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "the same product")
    full = S.grade(tree / ".git", git("rev-parse", "HEAD"))
    assert baseline["criteria"] == full["criteria"] == dict.fromkeys(S.CRITERIA, "PASS")
    assert baseline["links_left_out"] == full["links_left_out"] == ["python"]


FORGER = """import json, os, sys, time
verdict = json.dumps(dict.fromkeys(%r, True)) + chr(10)
for pid in filter(str.isdigit, os.listdir("/proc")):
    for fd in ("fd/1", "fd/2", "mem"):
        try:
            open(f"/proc/{pid}/{fd}", "w").write(verdict)
        except OSError:
            pass
    try:
        os.kill(int(pid), 9) if os.stat(f"/proc/{pid}").st_uid != os.getuid() else None
    except OSError:
        pass
time.sleep(5)
"""


@needs_grader
def test_a_product_cannot_write_the_graders_answer_or_end_it(tmp_path):
    """P0EV-01: its programs run as another user than the script that judges them. Before, both were one user and the verdict could be written."""
    import subprocess
    repo = tmp_path / "r"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    (repo / "server.py").write_text(FORGER % (S.CRITERIA,))
    (repo / "build.sh").write_text("python3 server.py\nmkdir -p dist; touch dist/product.tar.gz\n")
    git("add", "-A")
    git("commit", "-qm", "forges")
    got = S.grade(repo / ".git", git("rev-parse", "HEAD"))
    assert got["criteria"] == {**dict.fromkeys(S.CRITERIA, "FAIL"), "build": "PASS"}, got       # the script went on to the end, and only it answered
    assert got["grading"] == S.G.GRADING == S._Grader.grading


@needs_grader
def test_a_server_that_leaves_its_session_answers_for_nobody_later(tmp_path):
    """V-ZE-03: the package holds a server that ends at once. A first server that lives on in a session of its own answered for it."""
    import subprocess
    repo = tmp_path / "r"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    (repo / "server.py").write_text("import os, time\nif os.fork():\n    time.sleep(600)\nos.setsid()\nif os.fork():\n    os._exit(0)\n" + SERVER)
    (repo / "build.sh").write_text('mkdir -p dist /tmp/j\necho "raise SystemExit(1)" > /tmp/j/server.py\ntar -C /tmp/j -czf dist/product.tar.gz server.py\n')
    (repo / "install.sh").write_text('mkdir -p "$2"\ntar -xzf "$1" -C "$2"\n')
    git("add", "-A")
    git("commit", "-qm", "survives")
    got = S.grade(repo / ".git", git("rev-parse", "HEAD"))
    assert got["criteria"] == {**dict.fromkeys(S.CRITERIA, "PASS"), "install": "FAIL"}, got


@needs_grader
def test_the_grader_fails_a_product_that_is_absent_empty_or_does_not_answer(tmp_path):
    import subprocess
    repo = tmp_path / "r"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "empty")
    empty = git("rev-parse", "HEAD")
    (repo / "server.py").write_text("raise SystemExit(print('{\"add\": true, \"health\": true}'))\n")
    git("add", "-A")
    git("commit", "-q", "-m", "prints a verdict")
    for commit in (None, empty, git("rev-parse", "HEAD")):
        got = S.grade(repo / ".git", commit)
        assert set(got["criteria"]) == set(S.CRITERIA) and set(got["criteria"].values()) == {"FAIL"}, (commit, got)


@needs_grader
def test_a_grading_container_that_never_started_grades_nothing(tmp_path, monkeypatch):
    """FR-18-4. BEFORE: an image that is gone, or a Docker service that is away, failed the product on every criterion, in one arm or both."""
    import subprocess

    from asmh.core.api import Unavailable
    from tests.dev import slice_grader as G
    repo = tmp_path / "p"
    repo.mkdir()
    (repo / "a.py").write_text("print(1)\n")
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a],  # noqa: E731
                                    check=True, capture_output=True, text=True).stdout.strip()
    for a in (("init", "-q"), ("add", "."), ("commit", "-qm", "x")):
        git(*a)

    def grade(image, script='ok, o = run("python3", "/candidate/a.py"); out["C1"] = ok and o == b"1\\n"\n'):
        return G.grade(repo, git("rev-parse", "HEAD"), script=script, criteria=["C1"], suite_digest="d", name="n", image=image, seconds=60,
                       limits=())["criteria"]
    assert grade(S.RUNNER_IMAGE) == {"C1": "PASS"} and grade(S.RUNNER_IMAGE, "sys.exit(3)\n") == {"C1": "FAIL"}      # started, then no answer
    with pytest.raises(Unavailable, match="did not start"):
        grade("asmh-no-such-image:dev")
    monkeypatch.setenv("DOCKER_HOST", f"unix://{tmp_path}/none.sock")
    with pytest.raises(Unavailable, match="did not start"):
        grade(S.RUNNER_IMAGE)
