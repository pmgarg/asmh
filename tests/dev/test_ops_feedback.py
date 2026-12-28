"""S6.2.1 (FR-EV-18, AT-FR-EV-18): each feedback tag reaches its improvement backlog. Rests on CR-0141 (not approved yet).

Trusted: the principal the caller authenticated and the roles of the project. Probed: ABSENT and EMPTY fields, ALTERED (a request that
names its backlog or its fairness, a stored record that names another backlog), ALTERNATE PATH (an agent, a person of no role,
the author as reviewer, another project's run).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, new_id, thaw
from asmh.evals.feedback import BACKLOG_OF, FEEDBACK, FeedbackBook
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


def test_no_gate_release_or_agent_context_reads_feedback():
    root = Path(__file__).resolve().parents[2] / "asmh"
    users = {str(f.relative_to(root)) for f in root.rglob("*.py") if "engineer_feedback" in f.read_text() or "FeedbackBook" in f.read_text()}
    allowed = {"evals/feedback.py", "evals/api.py", "security/data_protection.py", "sched/composition.py"}
    assert users <= allowed or all(u.startswith("api/") for u in users - allowed), users
