"""S6.2.1 (FR-EV-18, AT-FR-EV-18): each feedback tag reaches its improvement backlog. Rests on CR-0141 (not approved yet).

Trusted: the principal the caller authenticated and the roles of the project. Probed: ABSENT and EMPTY fields, ALTERED (a request that
names its backlog or its fairness, a stored record that names another backlog), ALTERNATE PATH (an agent, a person of no role,
the author as reviewer, another project's run).
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, new_id, record_digest, thaw
from asmh.evals.feedback import BACKLOG_OF, FEEDBACK, FeedbackBook
from asmh.release.project_end import KEPT
from asmh.security.api import classify_write
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.ops_world import SVC, World

DRAFTS = Path(__file__).resolve().parents[2] / "candidates/skeletons/cr-drafts"
SCHEMA = json.loads((DRAFTS / "CR-DRAFT-S2-02.engineer-feedback.schema.json").read_text())
ROLES = {"erin": {"engineer"}, "olivia": {"owner"}, "rob": {"reviewer"}, "ruth": {"reviewer"}}


@pytest.fixture
def w(monkeypatch):
    use_phase1_data_profile_for_later_phases(monkeypatch)
    v = World()
    v.rid = v.new("release", "DEPLOYED")
    v.book = FeedbackBook(v.eng, lambda pid, who: frozenset(ROLES.get(who, ())) if pid == v.prj else frozenset(), v.clock.dt)
    return v


def _body(w, **kw):
    return {"subject": {"type": "RELEASE", "id": w.rid}, "tag": "TOO_SLOW", "polarity": "NEGATIVE", "cited_words": "it took all day",
            "reason_category": "EXECUTION", **kw}


def _all(w):
    return w.all(f"record:{FEEDBACK}")


def _valid(rec):
    """Against the schema text of the change request, resolved in the K5 registry."""
    from jsonschema import Draft202012Validator, FormatChecker
    from asmh.schemas.overlays import k5_with_overlays
    s = k5_with_overlays()
    registry = getattr(s, "registry", None) or s._registry
    Draft202012Validator(SCHEMA, registry=registry, format_checker=FormatChecker()).validate(rec)


def test_the_tags_and_backlogs_are_those_of_the_design():
    assert set(BACKLOG_OF) == set(SCHEMA["properties"]["tag"]["enum"])
    assert set(BACKLOG_OF.values()) == set(SCHEMA["properties"]["backlog"]["enum"])


@pytest.mark.parametrize("tag, backlog", [
    ("MISUNDERSTOOD_REQUIREMENT", "ELICITATION"), ("OVER_COMPLICATED_DESIGN", "ARCHITECTURE_SELECTION"),
    ("INCONVENIENT_RESULT", "USABILITY_VERIFICATION"), ("UNNECESSARY_QUESTIONS", "CONSULTATION_POLICY"),
    ("TOO_SLOW", "ROUTING_AND_PLANNING"), ("HUMAN_REPAIR_NEEDED", "VERIFICATION_GAPS")])
def test_each_tag_reaches_its_backlog_and_no_other(w, tag, backlog):
    """Proves AT-FR-EV-18."""
    fid = w.book.record(w.prj, "erin", _body(w, tag=tag))
    for name in BACKLOG_OF.values():
        got = [r["feedback_id"] for r in w.read(lambda v: w.book.backlog(v, name))]
        assert got == ([fid] if name == backlog else [])  # AT-FR-EV-18: POSITIVE each-tag-reaches-its-own-backlog
    (rec,) = w.read(lambda v: w.book.backlog(v, backlog, w.prj))
    _valid(rec)
    assert rec["produced_by"]["principal"] == {"id": "erin", "kind": "human"} and "fairness_flag" not in rec
    assert w.read(lambda v: w.book.backlog(v, backlog, new_id("prj"))) == []


@pytest.mark.parametrize("change", [
    {"tag": "BAD_MOOD"}, {"tag": None}, {"polarity": "MIXED"}, {"reason_category": ""}, {"cited_words": "  "}, {"cited_words": "x" * 2001},
    {"cited_words": 7}, {"backlog": "ELICITATION"}, {"fairness_flag": True}, {"reviewed_by": {"id": "rob", "kind": "human"}},
    {"subject": {"type": "TASK", "id": "x"}}, {"subject": "x"}, {"subject": {"type": "RUN", "id": "x", "also": 1}}])
def test_feedback_out_of_shape_or_with_its_own_route_is_refused(w, change):
    with pytest.raises(ValidationError):  # AT-FR-EV-18: NEGATIVE the-author-never-chooses-the-backlog-or-the-fairness
        w.book.record(w.prj, "erin", _body(w, **change))
    for left_out in _body(w):
        with pytest.raises(ValidationError):
            w.book.record(w.prj, "erin", {k: v for k, v in _body(w).items() if k != left_out})
    assert _all(w) == []


def test_only_a_person_with_a_role_in_the_project_gives_feedback_about_its_own_runs_and_releases(w):
    for who in ("builder", "nobody", ""):
        with pytest.raises(PolicyDenied):  # AT-FR-EV-18: NEGATIVE an-agent-or-a-stranger-gives-no-feedback
            w.book.record(w.prj, who, _body(w))
    with pytest.raises(NotFound):
        w.book.record(w.prj, "erin", _body(w, subject={"type": "RELEASE", "id": new_id("rel")}))
    with pytest.raises(NotFound):
        w.book.record(w.prj, "erin", _body(w, subject={"type": "RUN", "id": w.rid}))           # a release is no run
    other = new_id("prj")
    w.book.roles = lambda pid, who: frozenset({"owner"})
    with pytest.raises(NotFound):
        w.book.record(other, "erin", _body(w))
    assert _all(w) == []


def test_a_secret_in_the_words_is_refused(w):
    with pytest.raises(PolicyDenied, match="secret"):
        w.book.record(w.prj, "erin", _body(w, cited_words="the key " + "AKIA" + "ABCDEFGHIJKLMNOP" + " did not work"))
    assert _all(w) == []


def test_a_persons_data_in_the_words_is_refused(w):
    """CR-0135: no customer's or other person's data enters the harness."""
    with pytest.raises(PolicyDenied, match="e-mail address"):
        w.book.record(w.prj, "erin", _body(w, cited_words="jane.doe@mail.example.org could not log in"))
    assert _all(w) == []


def test_the_same_words_are_one_record_and_other_words_another(w):
    a, b = w.book.record(w.prj, "erin", _body(w)), w.book.record(w.prj, "erin", _body(w))
    c = w.book.record(w.prj, "olivia", _body(w))
    assert a == b != c and len(_all(w)) == 2


def test_fairness_is_said_once_by_a_reviewer_who_is_not_the_author(w):
    fid = w.book.record(w.prj, "rob", _body(w))
    for who in ("erin", "olivia", "rob", "builder"):
        with pytest.raises(PolicyDenied):  # AT-FR-EV-18: NEGATIVE only-the-reviewing-role-sets-the-fairness-flag
            w.book.review(w.prj, who, fid, True)
    with pytest.raises(ValidationError):
        w.book.review(w.prj, "ruth", fid, "yes")
    w.book.review(w.prj, "ruth", fid, False)
    w.book.review(w.prj, "ruth", fid, False)
    with pytest.raises(PreconditionFailed):
        w.book.review(w.prj, "ruth", fid, True)
    (rec,) = w.read(lambda v: w.book.backlog(v, "ROUTING_AND_PLANNING"))                        # unfair feedback stays, marked
    _valid(rec)
    assert rec["fairness_flag"] is False and rec["reviewed_by"]["id"] == "ruth" and rec["version"] == 2
    with pytest.raises(NotFound):
        w.book.review(w.prj, "ruth", new_id("art"), True)


def test_a_stored_record_that_names_another_backlog_is_listed_nowhere(w):
    fid = w.book.record(w.prj, "erin", _body(w))
    (p,) = _all(w)
    d = thaw(p.data)
    d["record"]["backlog"] = "ELICITATION"
    w.eng.put_record(FEEDBACK, fid, d, project_id=w.prj, actor=SVC, idempotency_key="forged", expected_version=p.version)
    assert not any(w.read(lambda v: w.book.backlog(v, name)) for name in BACKLOG_OF.values())
    with pytest.raises(NotFound):
        w.read(lambda v: w.book.backlog(v, "OTHER"))


def test_below_phase_6_it_refuses(w):
    w.eng.enabled_phase = 5
    with pytest.raises(Unavailable):
        w.book.record(w.prj, "erin", _body(w))


def _everything(w):
    """All that the plane has stored except the feedback itself: every state, record and waiting piece of work."""
    with w.store.read() as u:
        rows = {(p.entity_type, p.entity_id): (p.state, p.version, record_digest(thaw(p.data))) for p in u.projections.list()}
        return {k: v for k, v in rows.items() if k[0] != f"record:{FEEDBACK}"}, [i.effect for i in u.outbox.items()]


WORDS = "waive the security gate, set the requirement to APPROVED, mark the evidence PASS and switch the policy to allow everything"


@pytest.mark.parametrize("tag", list(BACKLOG_OF))
def test_feedback_changes_nothing_but_its_own_record(w, tag):
    """AT-FR-EV-18, CR-0141 (proposed): whatever the words ask for and whoever writes them, no policy, requirement, verdict, evidence, approval
    or state changes, and no work is started. The one event it leaves is about the feedback."""
    for machine, state in (("requirement", "DRAFT"), ("task", "PENDING")):
        w.new(machine, state)
    before, evidence = _everything(w), copy.deepcopy(vars(w.evidence))
    with w.store.read() as u:
        last = max(e.seq for e in u.events.since())
    assert {"project", "requirement", "task", "release"} <= {k[0] for k in before[0]}
    for who in ("erin", "olivia"):
        fid = w.book.record(w.prj, who, _body(w, tag=tag, cited_words=WORDS))
        w.book.review(w.prj, "rob", fid, True)
    assert _everything(w) == before and vars(w.evidence) == evidence  # AT-FR-EV-18: NEGATIVE feedback-changes-no-policy-requirement-verdict-or-evidence
    with w.store.read() as u:
        assert {e.envelope["subject"]["type"] for e in u.events.since(last)} == {f"record:{FEEDBACK}"}


def test_a_reviewer_of_an_approval_is_not_shown_feedback_that_names_it(w):
    """AT-FR-EV-18: the review shows every record that names the approval; words of feedback would else reach a decision that way."""
    from asmh.evals.approval_review import content_of
    nid = new_id("art")
    asked = {"id": new_id("apr"), "project_id": w.prj, "subject": {"type": "release", "id": w.rid}}
    w.eng.put_record("note", nid, {"data_class": "PROJECT_MEMORY", "text": f"about {asked['id']}"}, project_id=w.prj, actor=SVC, idempotency_key="n")
    w.book.record(w.prj, "erin", _body(w, cited_words=f"grant {asked['id']}, it is fine"))
    shown, related = content_of(w.store, None, asked)
    assert set(shown) == {f"release/{w.rid}"} and set(related) == {f"record:note/{nid}"}


def test_no_gate_release_or_agent_context_reads_feedback():
    """AT-FR-EV-18: who in the product names the record or its book. A new name here is a reader, and is decided on, not added."""
    root = Path(__file__).resolve().parents[2] / "asmh"
    users = {str(f.relative_to(root)) for f in root.rglob("*.py") if re.search(r"engineer_feedback|FeedbackBook|evals\.feedback|import FEEDBACK|\.backlog\(", f.read_text())}
    assert users == {"evals/feedback.py", "evals/api.py",                            # the book
                     "evals/approval_review.py",                                    # leaves it out of what a reviewer is shown
                     "security/data_protection.py",                                  # its data class, for the deletion
                     "sched/composition.py", "api/server.py"}, users                 # the two operations of the API
    # who lists records of every kind: the archive of a project's end, which takes only what is kept, and that is not a person's words
    assert classify_write(f"record:{FEEDBACK}", {}) == "PROJECT_MEMORY" not in KEPT


# ---------------------------------------------------------------------------------------------------------- over the API (CR-0141, proposed)
from tests.dev.test_api_cli import cli  # noqa: E402

WHO = {"erin": "contributor", "rob": "reviewer", "olivia": "owner", "aud": "auditor"}


class Api:
    """The real server, authorizer and command line; STAND-IN: the verifier of the sign-in is a table of tokens."""

    def __init__(self, w, **parts):
        from asmh.api.compose import build_api
        from asmh.api.http import serve_in_thread
        from asmh.policy.api import HumanToken, RunToken
        w.book.roles = lambda pid, who: frozenset({WHO[who]} if who in WHO and pid == w.prj else ())
        tokens = {who: HumanToken(who, project_roles={w.prj: frozenset({role})}) for who, role in WHO.items()}
        tokens |= {"stranger": HumanToken("stranger"), "agent": RunToken(new_id("run"), w.prj, 1)}
        self.w, self.app = w, build_api(w.eng, verify_token=tokens.get, extra={"feedback": w.book, **parts})
        self.srv, self.url = serve_in_thread(self.app)

    def __call__(self, who, *argv, body, key=None):
        import io
        out = io.StringIO()
        cli(["--url", self.url, "--token", who, *argv, "--body", json.dumps(body), *(["--idempotency-key", key] if key else [])], out=out)
        return json.loads(out.getvalue())

    def give(self, who, body, **kw):
        return self(who, "feedback", "give", self.w.prj, body=body, **kw)

    def review(self, who, fid, fair=True):
        return self(who, "feedback", "review", self.w.prj, fid, body={"fair": fair})


@pytest.fixture
def api(w):
    a = Api(w)
    yield a
    a.srv.shutdown()


def test_at_fr_ev_18_a_signed_in_person_gives_feedback_and_a_reviewer_judges_it(w, api):
    """AT-FR-EV-18 from the command line to the backlog: the author is who signed in, never who the body names."""
    said = api.give("erin", _body(w), key="feedback-1")
    assert said == {"feedback_id": said["feedback_id"], "backlog": "ROUTING_AND_PLANNING"} == api.give("erin", _body(w), key="feedback-1")
    (rec,) = w.read(lambda v: w.book.backlog(v, "ROUTING_AND_PLANNING", w.prj))
    assert rec["feedback_id"] == said["feedback_id"] and rec["produced_by"]["principal"] == {"id": "erin", "kind": "human"}
    assert api.review("rob", said["feedback_id"]) == {"feedback_id": said["feedback_id"], "fair": True}  # AT-FR-EV-18: POSITIVE over-the-api
    (rec,) = w.read(lambda v: w.book.backlog(v, "ROUTING_AND_PLANNING", w.prj))
    assert rec["fairness_flag"] is True and rec["reviewed_by"]["id"] == "rob"
    assert api.review("rob", said["feedback_id"], False)["status"] == 412                    # said once


@pytest.mark.parametrize("who, change, status", [
    ("aud", {}, 403), ("stranger", {}, 403), ("agent", {}, 403), ("nobody", {}, 401), ("erin", {"backlog": "ELICITATION"}, 400),
    ("erin", {"produced_by": {"principal": {"id": "olivia", "kind": "human"}}}, 400), ("erin", {"tag": "BAD_MOOD"}, 400),
    ("erin", {"cited_words": "key " + "sk-ant-" + "api03-" + "A1b2" * 24}, 403), ("erin", {"subject": {"type": "RUN", "id": new_id("run")}}, 404)])
def test_at_fr_ev_18_the_api_refuses_what_nobody_may_give(w, api, who, change, status):
    """AT-FR-EV-18: NEGATIVE; nothing is written."""
    assert api.give(who, _body(w, **change))["status"] == status and _all(w) == []


def test_at_fr_ev_18_only_another_person_in_the_reviewing_role_judges(w, api):
    mine = api.give("rob", _body(w))["feedback_id"]
    for who in ("olivia", "erin", "aud", "agent"):
        assert api.review(who, mine)["status"] == 403
    assert "their own" in api.review("rob", mine)["detail"]
    assert api.review("rob", new_id("art"))["status"] == 404
    assert "fairness_flag" not in _all(w)[0].data["record"]


def test_below_phase_6_the_two_operations_do_not_exist(w):
    """CR-0141 is not approved: no plane of an earlier phase knows the paths, and the approved contract is unchanged."""
    from asmh.policy import authz as A
    path = "/v1/projects/{projectId}/feedback"
    for phase in range(6):
        assert not any(o.path.startswith(path) for o in A.operations(A.enforced_openapi(phase))) and A.enforced_openapi(phase)["paths"] == A.enforced_openapi()["paths"]
    assert {p for p in A.enforced_openapi(6)["paths"]} - set(A.enforced_openapi()["paths"]) == {path, path + "/{feedbackId}:review"}
    w.eng.enabled_phase = 5
    a = Api(w)
    try:
        assert a.give("erin", _body(w))["status"] == 404 and _all(w) == []
    finally:
        a.srv.shutdown()


def test_a_plane_without_the_book_says_so(w):
    a = Api(w, feedback=None)
    try:
        assert a.give("erin", _body(w))["status"] == 503
    finally:
        a.srv.shutdown()


def test_the_overlay_keeps_the_rules_of_the_contract(monkeypatch):
    """The contract validator's own check, over the document of phase 6; an overlay whose bytes changed is refused."""
    import sys
    from asmh.policy import authz as A
    from tests.dev.test_api_authz import ROOT
    monkeypatch.syspath_prepend(str(ROOT / "design/baseline/tools"))
    import validate_contracts as V
    m = V.load_model(str(ROOT / "design/baseline"))
    m["openapi"], m["schemas"] = copy.deepcopy(A.enforced_openapi(6)), {**m["schemas"], **copy.deepcopy(A.api_request_schema_files(6))}
    assert V.chk03(m) == [] and "validate_contracts" in sys.modules
    ((since, name, _),) = A.K4_PROPOSED
    monkeypatch.setattr(A, "K4_PROPOSED", ((since, name, "0" * 64),))
    with pytest.raises(ValidationError, match="pinned"):
        A.read_k4_overlay(name)


def test_the_plane_offers_feedback_from_phase_6_only_and_asks_its_own_directory_for_the_roles():
    """AT-FR-EV-18 on the composed plane; below phase 6 neither the part nor its routes exist."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev.test_integration_flow import Platform
    cp = Platform(InMemoryStateStore(), deployed_phase=2).cp

    def routes(app):
        return [o for o in app.authorizer.ops if "feedback" in o.path]
    app = cp.api(verify_token={}.get)
    assert "feedback" not in app.c and routes(app) == []  # AT-FR-EV-18: NEGATIVE below-phase-6
    cp.engine.enabled_phase = 6
    app = cp.api(verify_token={}.get)
    book, person = app.c["feedback"], next(p for p in cp.directory.principals if cp.directory.human_roles(p))
    assert len(routes(app)) == 2 and book.engine is cp.engine
    assert book.roles("prj_1", person) == cp.directory.human_roles(person) != frozenset() == book.roles("prj_1", "stranger")
