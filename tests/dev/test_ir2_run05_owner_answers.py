"""Internal review finding RUN-05 (FR-RQ-06, S1.7.3): an agent's blocking question to the owner could never be answered. Its
ASK was bound to a digest A01 never compares with, no channel took the owner's choice, and the next run was not shown it. Now
the ASK is bound to the task as it is, the owner signs an owner operation CONSULTATION / answer naming one option, the grant and
the choice are recorded together, the task resumes and its context holds the answer.

E2E-08: a failure that a retry has already replaced no longer makes a wait for a person an infrastructure failure."""
import json
from datetime import timedelta

import pytest

from asmh.context.api import TaskContext
from asmh.core.api import AsmhError, new_id, thaw
from asmh.evals.conductor import Conductor, TrialRecord, completion_facts
from asmh.sched.api import OwnerOperations
from tests.dev import test_runflow as RF
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_cp19_run_failure_diagnosis import SCHED, diagnose, fail, plat  # noqa: F401 - the fixture
from tests.dev.test_req_proposals import OWNER, ctx, draft_body, p, run_task, store, to_requirements  # noqa: F401

KEY = owner_key(OWNER["id"])                       # the register's identity is the principal of the plane's directory
QUESTION = {"question": "EUR or USD?", "options": ["EUR", "USD"], "blocking": True}


class NoJobs:
    def __getattr__(self, name):
        return lambda *a, **k: []


class Asked:
    """A composed plane whose ELICITATION run asked the owner a question."""

    def __init__(self, p, tmp_path, **over):  # noqa: F811
        self.p, self.task = p, to_requirements(p).entity_id
        self.rid = p.c["requirement.draft"](ctx(p, self.task, "requirement.draft", draft_body()))["id"]
        run_task(p, self.task)
        p.cp.checkpoints.write(run_id=p.proj("task", self.task).data["current_run_id"],
                               context_bundle_digest="sha256:" + "c" * 64)
        self.ask(**over)
        self.ops = OwnerOperations(p.cp, tmp_path / "ops", trust_of=lambda: owner_register(KEY[0], owner_key()[0]))
        self.dir = tmp_path / "ops" / p.prj
        self.dir.mkdir(parents=True)

    def ask(self, key="q1", **over):
        body = {"requirement_ref": {"id": self.rid, "version": 1}, **QUESTION, **over}
        self.p.c["consultation.request"](ctx(self.p, self.task, "consultation.request", body, key=key))

    def records(self):
        return thaw(self.p.proj("task", self.task).data)["consultations"]

    def answer(self, projects=None, key=KEY, question=None, **over):
        (q,) = [question] if question else self.p.req.open_questions(self.p.prj)
        target = {"consultation": q["consultation"], "digest": q["digest"], "choice": "USD", **over}
        now = self.p.cp.clock.dt()
        (self.dir / f"{new_id('evt')}.json").write_text(json.dumps(signed_operation({
            "capability": "CONSULTATION", "operation": "answer", "projects": projects or [self.p.prj],
            "target": {k: v for k, v in target.items() if v is not None}, "decision_ref": "d 1", "nonce": new_id("evt"),
            "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()}, key=key)))
        (line,) = self.ops.step(self.p.prj)
        return line


@pytest.fixture
def asked(p, tmp_path):  # noqa: F811
    return Asked(p, tmp_path)


def test_the_owners_signed_answer_resumes_the_task_and_reaches_its_next_run(asked):
    p = asked.p  # noqa: F811
    assert p.state("task", asked.task) == "SUSPENDED"
    assert ": applied (" in asked.answer()
    ((cid, rec),) = asked.records().items()
    assert (rec["status"], rec["answer"], rec["answered_by"]["kind"]) == ("ANSWERED", "USD", "human")
    grant = p.proj("approval", rec["approval"])
    assert grant.state == "GRANTED" and grant.data["approver"]["id"] == rec["answered_by"]["id"]
    p.cp.triggers.advance(p.prj)
    assert p.state("task", asked.task) in ("READY", "LEASED", "RUNNING")
    c = TaskContext.__new__(TaskContext)
    c.max_chars = 10_000
    with p.cp.store.read() as u:
        own = {"id": asked.task}
        (item,) = c._owner_answers(u, p.prj, "ELICITATION", own)
        (other,) = c._owner_answers(u, p.prj, "ELICITATION", {"id": "tsk_other"})
        assert c._owner_answers(u, p.prj, "IMPLEMENTATION", {"id": "tsk_other"}) == []
    assert "EUR or USD?" in item.text and "Answer: USD" in item.text and f"consultation_id {cid}" in item.text and item.pinned
    assert "Answer: USD" in other.text and "requirement.clarify" not in other.text
    out = p.c["requirement.clarify"](ctx(p, asked.task, "requirement.clarify", {
        "requirement_ref": {"id": asked.rid, "version": 1}, "consultation_id": cid, "clarification": "Amounts are in USD."}))
    assert out["id"] == asked.rid and p.req.open_questions(p.prj) == []


def test_a_grant_without_an_answer_resumes_nothing_and_the_answer_still_counts(asked):
    p = asked.p  # noqa: F811
    ((_, rec),) = asked.records().items()
    ask = p.proj("approval", rec["approval"])
    p.cp.approvals.grant(rec["approval"], OWNER, ask.data["binds_digest"])               # refused before: a stale digest
    p.cp.triggers.advance(p.prj)
    assert p.state("task", asked.task) == "SUSPENDED"
    assert ": applied (" in asked.answer()
    p.cp.triggers.advance(p.prj)
    assert p.state("task", asked.task) != "SUSPENDED"


@pytest.mark.parametrize("over,why", [({"choice": "GBP"}, "not one of the options"), ({"digest": "sha256:" + "0" * 64}, "another digest"),
                                      ({"consultation": "evd_01J00000000000000000000000"}, "NotFound|consultation evd_"),
                                      ({"digest": None}, "exactly"), ({"note": "x"}, "exactly"),
                                      ({"projects": ["prj_01J00000000000000000000000"]}, "not exactly project")])
def test_an_answer_that_does_not_fit_the_question_is_refused_and_changes_nothing(asked, over, why):
    import re
    line = asked.answer(**over)
    assert ": refused: " in line and re.search(why, line), line
    ((_, rec),) = asked.records().items()
    assert rec["status"] == "OPEN" and asked.p.proj("approval", rec["approval"]).state == "REQUESTED"
    assert asked.p.state("task", asked.task) == "SUSPENDED"


def test_a_signer_who_may_not_decide_records_no_answer(asked):
    (q,) = asked.p.req.open_questions(asked.p.prj)
    target = {k: q[k] for k in ("consultation", "digest")} | {"choice": "EUR"}
    for who in ({"id": "nobody", "kind": "human"}, {"id": "asmh-eval-operator", "kind": "service"}):
        with pytest.raises(AsmhError):
            asked.p.req.answer_question(asked.p.prj, target, who)
    assert "refused: olivia-owner is no human owner of this plane" in asked.answer(key=owner_key())        # a register key, no such principal
    ((_, rec),) = asked.records().items()
    assert rec["status"] == "OPEN"


def test_a_denied_question_stays_denied(asked):
    ((_, rec),) = asked.records().items()
    (q,) = asked.p.req.open_questions(asked.p.prj)
    asked.p.cp.approvals.deny(rec["approval"], OWNER)
    assert "is DENIED" in asked.answer(question=q)
    assert asked.p.req.open_questions(asked.p.prj) == []                                  # V-SEE-03: not offered again
    assert asked.p.req.ensure_consultation_asks(asked.p.prj) == []
    assert asked.p.state("task", asked.task) == "SUSPENDED"


def test_a_question_whose_ask_lapsed_is_asked_again(asked):
    ((cid, rec),) = asked.records().items()
    asked.p.clock.advance(days=8)
    asked.p.cp.approvals.expire_due()
    asked.p.req.ensure_consultation_asks(asked.p.prj)
    new = asked.records()[cid]
    assert new["approval"] != rec["approval"] and new["asks"] == [rec["approval"]]
    assert asked.p.proj("approval", new["approval"]).state == "REQUESTED"
    assert ": applied (" in asked.answer()


def test_a_question_that_blocks_nothing_is_asked_on_an_approval_of_its_own(p, tmp_path):  # noqa: F811
    a = Asked(p, tmp_path, blocking=False)
    a.ask("q2", blocking=False, question="Light or dark?", options=["light", "dark"])
    recs = a.records()
    assert len({r["approval"] for r in recs.values()}) == 2 and p.state("task", a.task) == "RUNNING"
    assert [q["blocking"] for q in p.req.open_questions(p.prj)] == [False, False]         # V-SEE-03: put with their options too


def test_the_conductor_names_the_question_a_person_has_to_answer(asked):
    c = Conductor(asked.p.cp, asked.p.prj, human=object(), jobs=NoJobs(), wait=lambda s: None)
    (need,) = [n for n in c.pending_human() if n.get("kind") == "OWNER_QUESTION"]
    assert need["question"] == "EUR or USD?" and need["options"] == ["EUR", "USD"] and need["digest"].startswith("sha256:")
    assert c.no_progress_reason(TrialRecord(asked.p.prj)) == "AWAITING_HUMAN"


# ------------------------------------------------------------------------------------------------ E2E-08
def test_a_failure_a_retry_has_replaced_does_not_end_a_wait_for_a_person(plat):  # noqa: F811
    impl, run, _ = RF.started(plat)
    fail(plat, impl, run, "INFRASTRUCTURE")
    diagnose(plat)
    c = Conductor(plat.cp, plat.prj, human=object(), jobs=NoJobs(), wait=lambda s: None)
    c.pending_human = lambda: [{"approval": "apr_x", "kind": "TEST_REVIEW"}]
    assert plat.state("task", impl) == "FAILED_RETRYABLE"
    assert c.no_progress_reason(TrialRecord(plat.prj)) == "INFRASTRUCTURE_FAILURE"
    plat.fire("task", impl, "T14", SCHED)
    assert plat.proj("task", impl).data["last_failure_class"] == "INFRASTRUCTURE"
    assert c.no_progress_reason(TrialRecord(plat.prj)) == "AWAITING_HUMAN"


def test_one_question_is_one_need_and_leaves_nothing_open_behind_it(asked):
    """V-SEE-03: its ASK and the escalation of its suspended task were named as pending approvals too: a no to the first ended the question
    for good, a yes to the second resumed nothing, and the escalation kept the finished product from DONE after the answer."""
    p = asked.p  # noqa: F811
    p.cp.triggers.advance(p.prj)
    assert {(a.data["kind"], a.state) for a in p.listing("approval")} >= {("ASK", "REQUESTED"), ("ESCALATION", "REQUESTED")}
    c = Conductor.__new__(Conductor)
    c.cp, c.project_id, c.human_dependencies = p.cp, p.prj, {}
    assert [n["kind"] for n in c.pending_human()] == ["OWNER_QUESTION"]
    asked.answer()
    p.cp.triggers.advance(p.prj)
    assert p.state("task", asked.task) != "SUSPENDED" and c.pending_human() == []
    (left,) = [a for a in p.listing("approval") if a.state == "REQUESTED"]
    assert left.data["kind"] == "ESCALATION" and left.entity_id not in completion_facts(p.cp, p.prj)["no_open_approvals"]


def test_a_denied_question_says_what_is_left_to_do(asked):
    p = asked.p  # noqa: F811
    ((_, rec),) = asked.records().items()
    p.cp.approvals.deny(rec["approval"], OWNER)
    (row,) = p.req.denied_questions(p.prj)
    assert row["kind"] == "OWNER_DENIED_QUESTION" and "cancel the task" in row["action"]
