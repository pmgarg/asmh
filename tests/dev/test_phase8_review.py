"""The external reviews of phase 8 (findings P8-IR01 to P8-IR10): for each finding, tests that fail without its correction, and the same kind of gap
elsewhere. IR06 and IR08 have theirs in test_phase8_safety.py and test_phase8_loop.py."""
from __future__ import annotations

import copy
import threading

import pytest

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, thaw
from asmh.evals.optimiser.control_map import build
from asmh.evals.optimiser.diagnosis import label_body
from asmh.evals.optimiser.rounds import LOST_AFTER_S, MAX_RETRIES, LEDGER, RoundBook, settlement_body, sign
from asmh.evals.optimiser.variants import VARIANT, disposition
from tests.dev.phase8_world import ADMISSIONS, OWNER, TRAINING, VALIDATION, World, artifact_of, base, signed_build, signed_by
from tests.dev.test_harness_release import svc  # noqa: F401  (fixture)
from tests.dev.test_sr23_promotion import cred
from tests.dev.test_phase8_loop import OFF, REMINDERS, grant, release, result, sealed, to_validated, variant_world


@pytest.fixture
def w(tmp_path, monkeypatch, svc):  # noqa: F811
    return World(tmp_path, monkeypatch, svc)


def helps_one_model(w, b):
    plain = b.digest()
    w.agents.change = lambda key, out: result(out, False) if key[0] == "m-2" and w.agents.calls[-1][0] != plain and "careless" in key[1] else out


# ------------------------------------------------------------------------------------------------ P8-IR01: an approval is read, never told
def test_a_variant_needs_the_owners_grant_for_exactly_this_build(w, tmp_path):
    """Registered by hand while the owner was only asked, with a state set by hand, with another build: refused each time; nothing is routed."""
    b = base(**OFF)
    helps_one_model(w, b)
    rec = to_validated(w, b)
    cid, build_ = rec["candidate_id"], artifact_of(build(b, REMINDERS, True))
    with pytest.raises(PreconditionFailed, match="VALIDATED"):
        w.variants.register(cid, b, build_)
    w.opt.conclude(cid, b, **sealed(w, b, rec, tmp_path))
    with pytest.raises(PreconditionFailed, match="AWAITING_APPROVAL"):
        w.variants.register(cid, b, build_)
    apr = w.opt.ask(cid)
    w.opt._move(cid, ("AWAITING_APPROVAL",), state="INSTALLING", approval_id=apr)           # a caller that writes the state
    with pytest.raises(PolicyDenied, match="no current HARNESS_PROMOTION approval"):
        w.variants.register(cid, b, build_)
    w.approvals.grant(apr, OWNER, w.approvals._get("approval", apr).data["binds_digest"])
    with pytest.raises(PolicyDenied, match="not the evaluated one"):
        w.variants.register(cid, b, artifact_of(b))
    w.opt._move(cid, ("INSTALLING",), state="INSTALLING", approval_id="apr_01J00000000000000000000001")
    with pytest.raises(PolicyDenied, match="not the one this installation began with"):
        w.variants.register(cid, b, build_)
    assert w.variants.variants() == []


def test_evidence_that_changed_after_the_grant_needs_a_new_one(w, tmp_path):
    b = base(**OFF)
    helps_one_model(w, b)
    rec = to_validated(w, b)
    cid = rec["candidate_id"]
    rec = w.opt.conclude(cid, b, **sealed(w, b, rec, tmp_path))
    apr = grant(w, cid)
    for field, other in (("statements", {**rec["statements"], "x": 1}), ("charged", {**rec["charged"], "usd": 0.0}), ("plan", {**rec["plan"], "token_cap": 1})):
        w.opt._move(cid, ("AWAITING_APPROVAL", "INSTALLING"), state="INSTALLING", approval_id=apr, **{field: other})
        with pytest.raises(PolicyDenied, match="no current HARNESS_PROMOTION approval"):
            w.variants.register(cid, b, artifact_of(build(b, REMINDERS, True)))
        w.opt._move(cid, ("INSTALLING",), state="INSTALLING", **{field: rec[field]})


def test_a_row_without_an_installed_candidate_is_not_routed_to(w, tmp_path, svc):  # noqa: F811
    b, cid, go = variant_world(w, tmp_path, svc)
    w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    (v,) = w.variants.variants()
    assert w.variants.route("greenfield", "m-1")["variant_id"] == v["variant_id"]
    _, version = w.opt._read(VARIANT, v["variant_id"])
    for patch in ({"candidate_id": "hrc_01J00000000000000000000001"}, {"approval_id": "apr_01J00000000000000000000001"}, {"task_classes": ["greenfield", "brownfield"]},
                  {"settings": {"context.reminders": {"shallow": 9}}}):
        w.opt._put(VARIANT, v["variant_id"], {**v, **patch}, version)
        version += 1
        got = w.variants.route("greenfield", "m-1")
        assert got["variant_id"] is None and [s["variant_id"] for s in got["stale"]] == [v["variant_id"]] and got["context_config"]["context.reminders"] is False, patch
    w.opt._put(VARIANT, v["variant_id"], v, version)
    assert w.variants.route("greenfield", "m-1")["variant_id"]
    w.opt.approval_state = lambda _id: "REVOKED"                                                       # the owner takes the approval back
    assert w.variants.route("greenfield", "m-1")["variant_id"] is None


def test_only_a_signed_release_is_adopted(w, svc):  # noqa: F811
    """The same kind of gap: which harness is installed was the caller's word, and a candidate could come in by that door."""
    b = base(**OFF)
    w.adopt(b)
    rec = w.propose(b)
    cand, other = build(b, REMINDERS, True), base(**{"context.strategy": "continue"})
    for bad in ({"artifact": artifact_of(cand), "envelope": {}}, signed_build(svc, cand, candidate=cand.digest()), signed_build(svc, cand, release="release-2"),
                signed_build(svc, other, candidate="x", release="r"), signed_build(svc, other), {**signed_build(svc, base(), release="r"), "artifact": artifact_of(cand)}):
        with pytest.raises(PolicyDenied):
            w.opt.adopt(**bad)
    assert w.opt.installed()["digest"] == b.digest() and rec["state"] == "PROPOSED"


# ------------------------------------------------------------------------------------------------ P8-IR02: every read and every write belongs to one project
def test_another_project_sees_and_moves_nothing(w, tmp_path, svc):  # noqa: F811
    b, cid, go = variant_world(w, tmp_path, svc)
    diagnosis, statements = w.opt.candidate(cid)["diagnosis"], w.opt.candidate(cid)["statements"]
    rounds, opt, variants = w.other_project()
    with pytest.raises(PreconditionFailed, match="not the installed one"):
        opt._in_force(b)                                                                  # its installed harness is its own matter too
    w.adopt(b, opt=opt)
    before = w.opt.candidate(cid)
    full = dict(round_=statements["round"], transfer=statements["transfer"], security=statements["security"])
    for call in (lambda: opt.candidate(cid), lambda: opt.validated(cid, b, **full), lambda: opt.charge(cid, b), lambda: opt.conclude(cid, b, report={}, evidence={}, configuration="cand"),
                 lambda: opt.ask(cid), lambda: opt.withdraw(cid, "mine now"), lambda: opt.install(cid, b, **go, installer=print, variants=variants),
                 lambda: opt._move(cid, ("AWAITING_APPROVAL",), state="INSTALLED"), lambda: variants.register(cid, b, go["artifact"])):
        with pytest.raises(NotFound):
            call()
    assert w.opt.candidate(cid) == before and opt.candidates() == [] and opt._approval(cid, ("GRANTED",)) is None and opt.approval_state(w.opt._approval(cid, ("GRANTED",))) is None
    with pytest.raises(PolicyDenied, match="another project"):                             # what was observed for one project starts nothing in another
        w.opt.project_id, mine = opt.project_id, w.opt.project_id
        try:
            w.propose(b, diagnosis)
        finally:
            w.opt.project_id = mine
    w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    (v,) = w.variants.variants()
    with pytest.raises(PreconditionFailed, match="no variant"):
        variants.archive(v["variant_id"], "mine now")
    assert variants.variants() == [] and variants.route("greenfield", "m-1")["variant_id"] is None and w.variants.route("greenfield", "m-1")["variant_id"]


# ------------------------------------------------------------------------------------------------ P8-IR03, P8-IR07: training evidence is no validation
def verdict(w, change, **kw):
    b = base(**OFF)
    w.adopt(b)
    rec = w.propose(b, **kw)
    plain = b.digest()
    w.agents.change = lambda key, out: change("before" if w.agents.calls[-1][0] == plain else "after", key, out)
    return w.opt.validated(rec["candidate_id"], b, **w.statements(b, rec))


def cut(out, n=3):
    run = out.seen.runs[0]
    return type(out)(out.result, type(out.seen)(out.seen.trace_ref, (type(run)(run.run_id, run.events[:n], run.strategy, 0.1),), (), out.seen.tokens))


def test_a_change_that_acted_in_training_runs_only_did_not_act(w):
    rec = verdict(w, lambda side, key, out: cut(out) if side == "after" and key[1].startswith("va-") else out)
    body = rec["statements"]["round"]["body"]
    assert body["training"]["executed"][REMINDERS] and body["executed"][REMINDERS] == {}
    assert rec["state"] == "ROLLED_BACK" and any("did not act in any validation run" in p for p in rec["problems"])


def test_the_evidence_names_validation_trials_and_their_traces(w):
    rec = verdict(w, lambda side, key, out: out)
    body = rec["statements"]["round"]["body"]
    rows = body["executed"][REMINDERS]
    assert rec["state"] == "VALIDATED" and rows and {k.split("#")[0] for k in rows} <= set(VALIDATION) and all(body["traces"][k] == r["trace_digest"] for k, r in rows.items())
    assert {k.split("#")[0] for k in body["training"]["executed"][REMINDERS]} <= set(TRAINING)


def test_the_token_cap_is_measured_on_validation_runs(w):
    def dear(side, key, out):
        return type(out)(out.result, type(out.seen)(out.seen.trace_ref, out.seen.runs, out.seen.labels, 6000 if key[1].startswith("va-") else 10))
    rec = verdict(w, dear)
    assert rec["state"] == "ROLLED_BACK" and "exceeds the cap" in " ".join(rec["problems"])


def test_a_class_that_gains_in_training_only_gets_no_variant(w, tmp_path, svc):  # noqa: F811
    """Two classes gain on training tasks, one of them on a validation task: only that one is routed to."""
    classes = {"tr-careless-1": "seen", "tr-careless-2": "unproven", "tr-careful-1": "seen", "va-careless-1": "seen", "va-careful-1": "seen", "va-hard-1": "unproven"}
    b, cid, go = variant_world(w, tmp_path, svc, other_model_helps=True, classes=classes)
    done = w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    assert done["result"]["classes"] == {"seen": 0.5, "unproven": 0.0} and done["disposition"]["task_classes"] == ["seen"]
    assert w.variants.route("seen", "m-1")["variant_id"] and w.variants.route("unproven", "m-1")["variant_id"] is None


def test_a_class_without_validation_tasks_is_unknown_and_training_alone_validates_nothing(w):
    rec = verdict(w, lambda side, key, out: out, task_classes={**dict.fromkeys(VALIDATION, "a"), **dict.fromkeys(TRAINING, "b")})
    assert rec["state"] == "VALIDATED" and rec["result"]["classes"]["b"] is None and rec["result"]["classes"]["a"] > 0
    assert disposition({"a": 0.3, "b": None}, False, "m-1") == {"disposition": "ROUTE", "task_classes": ["a"], "model": None} and disposition({"b": None}, False, "m-1")["disposition"] == "ARCHIVE"


def test_a_gain_on_training_tasks_alone_is_rolled_back(w):
    """Attribution holds and the change acted; only the validation tasks show no improvement."""
    rec = verdict(w, lambda side, key, out: result(out, False) if key[1] == "va-careless-1" else out)
    assert rec["state"] == "ROLLED_BACK" and rec["result"]["training"]["delta"] > 0 and any("no task class gains on the validation tasks" in p for p in rec["problems"])


def test_the_gain_on_the_second_model_is_measured_on_validation_tasks(w):
    """The second model gains in training alone: the change is the first model's only."""
    rec = verdict(w, lambda side, key, out: result(out, False) if key[0] == "m-2" and key[1] == "va-careless-1" else out)
    assert rec["result"]["model_specific"] is True and rec["result"]["transfer"][0]["delta"] == 0


# ------------------------------------------------------------------------------------------------ P8-IR04: what the tries cost is asked, not remembered
def dear_try(w, b, usd=5.0):
    """Another try on the base, cut short before anybody kept a statement of it."""
    spend, w.agents.spend = w.agents.spend, usd
    with pytest.raises(PolicyDenied, match="above its share"):
        w.rounds.observe_training(b, "m-9", ADMISSIONS, TRAINING, trials=2, budget_usd=6.0)
    w.agents.spend = spend
    w.settle(b)


def test_a_try_that_left_no_statement_is_charged(w, tmp_path):
    """The reviewer's case: the ledger of the service holds more than the kept statements."""
    b = base(**OFF)
    rec = to_validated(w, b)
    kept = sum(s["body"]["spend_usd"] for s in (rec["diagnosis"], rec["statements"]["round"], *rec["statements"]["transfer"]))
    dear_try(w, b, usd=25.0)
    charged = w.opt.charge(rec["candidate_id"], b)["charged"]["usd"]
    assert charged == pytest.approx(kept + 25.0) == pytest.approx(w.rounds.account(b.digest())["spent_on_base_usd"])
    got = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path, spend=kept))
    assert got["state"] == "REJECTED" and "its tries cost" in " ".join(got["problems"])


def test_the_sealed_comparison_waits_for_the_statement_and_no_try_starts_behind_it(w):
    b = base(**OFF)
    rec = to_validated(w, b)
    with pytest.raises(PreconditionFailed, match="`charge`"):
        w.opt.conclude(rec["candidate_id"], b, report={}, evidence={}, configuration="cand")
    w.opt.charge(rec["candidate_id"], b)
    with pytest.raises(PolicyDenied, match="a sealed comparison on this base is being decided"):
        w.diagnosis(b)
    w.opt.withdraw(rec["candidate_id"], "the comparison will not be made")
    assert w.diagnosis(b) and w.opt.candidate(rec["candidate_id"])["state"] == "REJECTED"


@pytest.mark.parametrize("when", ["conclude", "install"])
@pytest.mark.parametrize("again", [False, True])
def test_a_hold_that_is_gone_stops_the_candidate(w, tmp_path, svc, when, again):  # noqa: F811
    """The reviewer's case: the hold is taken out of the book. Nothing was spent, and a new hold is not the one under which the cost was stated."""
    b = base(**OFF)
    rec = to_validated(w, b)
    cid = rec["candidate_id"]
    s = sealed(w, b, rec, tmp_path)
    if when == "install":
        w.opt.conclude(cid, b, **s)
        grant(w, cid)
    state = w.opt.candidate(cid)["state"]
    with pytest.raises(PolicyDenied, match="its hold ends with it"):                       # the service itself does not take it away
        w.rounds.release(cid)
    w.rounds.book.release(w.prj, b.digest(), cid)
    if again:
        w.rounds.book.hold(w.prj, b.digest(), cid)
    with pytest.raises(PolicyDenied, match="does not hold its book for this candidate any more"):
        if when == "conclude":
            w.opt.conclude(cid, b, **s)
        else:
            w.opt.install(cid, b, **release(svc, build(b, REMINDERS, True)), installer=lambda *a: pytest.fail("installed"))
    assert w.opt.candidate(cid)["state"] == state and w.opt.installed()["digest"] == b.digest()


@pytest.mark.parametrize("when", ["conclude", "install"])
def test_spend_that_appears_later_stops_the_promotion(w, tmp_path, svc, when):  # noqa: F811
    """Checked again at each later step."""
    b = base(**OFF)
    rec = to_validated(w, b)
    cid = rec["candidate_id"]
    s = sealed(w, b, rec, tmp_path)
    if when == "install":
        w.opt.conclude(cid, b, **s)
        grant(w, cid)
    with w.rounds.book._db() as db:                                                        # a book that counts on behind a hold that still stands
        db.execute("UPDATE attempts SET spend = spend + 5 WHERE n = 1")
    if when == "conclude":
        got = w.opt.conclude(cid, b, **s)
        assert got["state"] == "REJECTED" and "was stated before the sealed comparison" in " ".join(got["problems"])
    else:
        with pytest.raises(PolicyDenied, match="not promoted"):
            w.opt.install(cid, b, **release(svc, build(b, REMINDERS, True)), installer=lambda *a: pytest.fail("installed"))
        assert w.opt.installed()["digest"] == b.digest()


def test_an_old_or_foreign_or_shrunken_ledger_is_refused(w):
    b = base(**OFF)
    rec = to_validated(w, b)
    cid, real = rec["candidate_id"], w.rounds.ledger
    old = real(b.digest(), challenge="0" * 32, hold_for=cid)

    def say(**patch):
        return lambda base_digest, *, challenge, hold_for=None: sign({**thaw(real(base_digest, challenge=challenge, hold_for=hold_for)["body"]), **patch}, w.service)
    unsigned = copy.deepcopy(old)
    unsigned["body"]["spent_on_base_usd"] = 0.0
    for fake, word in ((lambda *a, **k: old, "another question"), (say(base_digest="sha256:" + "0" * 64), "another question"), (say(spent_on_base_usd=0.0), "lost entries"),
                       (say(hold=None), "does not hold"), (say(hold={"n": 1, "candidate_id": "hrc_x"}), "does not hold"), (say(project_id="prj_01J00000000000000000000001"), "another project"),
                       (say(statement="x"), LEDGER), (lambda *a, **k: unsigned, "signature")):
        w.opt.service = type("S", (), {"ledger": staticmethod(fake)})()
        with pytest.raises(PolicyDenied, match=word):
            w.opt.charge(cid, b)
    assert not w.opt.candidate(cid).get("charged")


def test_trials_without_a_known_cost_count_with_their_share(w):
    from asmh.evals.api import TrialResult
    b = base(**OFF)
    w.agents.change = lambda key, out: type(out)(TrialResult({}, 0.0, "INFRA_FAILURE", "lost"), out.seen) if key[1:] == ("tr-careful-1", 1) else out
    w.diagnosis(b)
    assert w.rounds.account(b.digest())["spent_on_base_usd"] == pytest.approx(8 * 0.01 + 5.0 / 9)


# ------------------------------------------------------------------------------------------------ P8-IR05: one attempt at a time
def test_two_rounds_at_once_are_one_round(w, tmp_path):
    """The reviewer's case, with two service objects on one book: the second is refused before its first trial."""
    b = base(**OFF)
    w.adopt(b)
    rec = w.propose(b)
    inside, go_on, got = threading.Event(), threading.Event(), []

    def wait(key, out):
        inside.set()
        assert go_on.wait(60)
        return out
    w.agents.change = wait
    first = threading.Thread(target=lambda: got.append(w.rounds.validate(b, rec["candidate_id"], ADMISSIONS)))
    first.start()
    assert inside.wait(60)
    n = len(w.agents.calls)
    second = copy.copy(w.rounds)
    second.book = RoundBook(w.rounds.book.path)
    try:
        for rounds in (w.rounds, second):
            with pytest.raises(PolicyDenied, match="running or was interrupted"):
                rounds.validate(b, rec["candidate_id"], ADMISSIONS)
        with pytest.raises(PolicyDenied, match="may still be running"):
            w.settle(b)
        assert len(w.agents.calls) == n
    finally:
        go_on.set()
        first.join(60)
    assert len(got) == 1
    with pytest.raises(PolicyDenied, match="measured on this model already"):
        second.validate(b, rec["candidate_id"], ADMISSIONS)
    attempt = w.rounds.account(b.digest())["attempts"][-1]
    assert w.rounds.result(attempt["n"]) == got[0]                       # an answer that got lost is given again, not measured again


def test_many_reservations_at_once_give_one(tmp_path):
    path, got, start = tmp_path / "b.sqlite", [], threading.Barrier(8)
    RoundBook(path)

    def reserve():
        book = RoundBook(path)
        start.wait()
        try:
            got.append(book.begin("prj", "base", "round:c:m", 1.0, once=True, now=0.0))
        except PolicyDenied:
            pass
    threads = [threading.Thread(target=reserve) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(got) == 1 and RoundBook(path).spent("prj", "base") == 1.0


def test_a_lost_attempt_is_settled_keeps_its_cost_and_signs_nothing_later(tmp_path):
    book = RoundBook(tmp_path / "b.sqlite")
    n = book.begin("prj", "base", "round:c:m", 4.0, once=True, now=0.0)                  # the process dies here
    book = RoundBook(tmp_path / "b.sqlite")
    with pytest.raises(PolicyDenied):
        book.begin("prj", "base", "round:c:m", 4.0, once=True, now=LOST_AFTER_S + 1)     # time alone settles nothing
    with pytest.raises(PolicyDenied, match="may still be running"):
        book.settle("prj", n, {}, now=LOST_AFTER_S - 1)
    with pytest.raises(PolicyDenied, match="settled before the cost is stated"):
        book.hold("prj", "base", "c")
    book.settle("prj", n, {"by": "olivia"}, now=LOST_AFTER_S + 1)
    for late in (lambda: book.end(n, 0.1, {}, 1.0), lambda: book.spent_at_least(n, 0.1, 1.0), lambda: book.settle("prj", n, {}, now=1.0), lambda: book.statement("prj", n)):
        with pytest.raises((PolicyDenied, NotFound)):
            late()
    row = book.account("prj", "base")["attempts"][0]
    assert book.spent("prj", "base") == 4.0 and (row["state"], row["settlement"]) == ("SETTLED", {"by": "olivia"})
    for _ in range(MAX_RETRIES):
        n = book.begin("prj", "base", "round:c:m", 1.0, once=True, now=0.0)
        book.broke(n)
        book.settle("prj", n, {}, now=1.0)
    with pytest.raises(PolicyDenied, match="it is not tried again"):
        book.begin("prj", "base", "round:c:m", 1.0, once=True, now=0.0)


# ------------------------------------------------------------------------------------------------ second review: the book belongs to one project (IR02, IR04, IR05)
def broken_try(w, b):
    w.agents.spend = 9.0
    with pytest.raises(PolicyDenied, match="above its share"):
        w.rounds.observe_training(b, "m-9", ADMISSIONS, TRAINING, trials=2, budget_usd=6.0)
    w.agents.spend = 0.01
    return w.rounds.account(b.digest())["attempts"][-1]


def test_another_project_learns_nothing_of_the_book_and_changes_nothing_in_it(w):
    b = base(**OFF)
    rec = to_validated(w, b)
    w.opt.charge(rec["candidate_id"], b)
    rounds, opt, _ = w.other_project(owner="mia")
    w.adopt(b, opt=opt)
    mine = w.rounds.account(b.digest())
    assert mine["spent_on_base_usd"] > 0 and mine["hold"]["candidate_id"] == rec["candidate_id"]
    said = rounds.ledger(b.digest(), challenge="c")["body"]
    assert (said["spent_on_base_usd"], said["hold"]) == (0.0, None) and rounds.account(b.digest())["attempts"] == []
    for call in (lambda: rounds.release(rec["candidate_id"]), lambda: rounds.ledger(b.digest(), challenge="c", hold_for=rec["candidate_id"]), lambda: rounds.result(mine["attempts"][0]["n"]),
                 lambda: rounds.validate(b, rec["candidate_id"], ADMISSIONS), lambda: rounds.security(b, rec["candidate_id"])):
        with pytest.raises(NotFound):
            call()
    assert rounds.observe_training(b, "m-1", ADMISSIONS, TRAINING, trials=2, budget_usd=1.0)                 # nor does the hold of one stop the other
    assert w.rounds.account(b.digest()) == mine


def test_only_an_owner_settles_and_only_with_a_signature(w):
    """Somebody's name, another person's key, another role's key, the owner of another project, another attempt: refused. Nothing is settled."""
    b = base(**OFF)
    w.adopt(b)
    attempt = broken_try(w, b)
    mia, lea, nobody = cred("mia", "OWNER_APPROVER"), cred("lea", "LABELLER"), cred("olivia", "OWNER_APPROVER")
    w.trust = w.register((mia, "Mia Moor"), (lea, "Lea Lang"))
    w.rounds.trust = w.trust
    rounds, _, _ = w.other_project(owner="mia")
    body = settlement_body(w.prj, attempt, "lost")
    good = signed_by(w.owner, body)
    for where, bad in ((w.rounds, {"body": body, "signer": "olivia"}), (w.rounds, {**good, "signature": nobody.sign(body)}), (w.rounds, signed_by(nobody, body)), (w.rounds, signed_by(lea, body)),
                       (w.rounds, signed_by(mia, body)), (rounds, signed_by(mia, body)), (rounds, signed_by(mia, settlement_body(rounds.project_id, attempt, "lost"))), (rounds, good),
                       (w.rounds, signed_by(w.owner, {**body, "n": 99})), (w.rounds, signed_by(w.owner, {**body, "begun": 1.0})), (w.rounds, {**good, "body": {**body, "why": "other"}})):
        with pytest.raises(PolicyDenied):
            where.settle(bad)
    assert w.rounds.account(b.digest())["attempts"][-1]["state"] == "BROKEN"
    w.rounds.settle(good)
    row = w.rounds.account(b.digest())["attempts"][-1]
    assert row["state"] == "SETTLED" and row["settlement"] == good and row["spend_usd"] == 9.0
    with pytest.raises(PolicyDenied):                                                                          # once
        w.rounds.settle(good)


# ------------------------------------------------------------------------------------------------ second review: who wrote a task stands in its record (IR08)
@pytest.mark.parametrize("author,counts", [(("asmh-task-writer", "service"), True), (("ann", "human"), True), (("max", "human"), False), (("max-private", "human"), False),
                                           (("unknown-person", "human"), False)])
def test_an_author_is_excluded_by_the_records(w, author, counts):
    """`accuracy` takes no list of authors. The author is known by any key they ever had; one whose person nobody knows lets no label count."""
    from tests.dev.phase8_world import admit
    b = base(**OFF)
    d = w.diagnosis(b, admissions=[admit(t, author=author) for t in TRAINING])
    w.propose(b, d)
    lea, max_ = cred("lea", "LABELLER"), cred("max", "LABELLER")
    w.opt.trust = w.register((lea, "Lea Lang"), (max_, "Max Moll"), (cred("max-private", "HELDOUT_TASK_AUTHOR"), "Max Moll"), (cred("ann", "HELDOUT_TASK_AUTHOR"), "Ann Aal"))
    labels = [{"trace_digest": s["trace_digest"], "root_cause": "HARNESS_DEFECT", "by": c.identity, "kind": "HUMAN", "key_id": c.key_id,
               "signature": c.sign(label_body(s["task_id"], s["trace_digest"], "HARNESS_DEFECT"))} for s in d["body"]["clusters"][0]["spans"] for c in (lea, max_)]
    got = w.opt.accuracy(labels)
    assert got["against_people"]["status"] == ("MEASURED" if counts else "NOT_ESTABLISHED") and bool(got["refused"]) is not counts
    with pytest.raises(TypeError):
        w.opt.accuracy(labels, authors=[])


def test_a_task_whose_record_names_no_author_is_not_diagnosed(w):
    from tests.dev.phase8_world import MANIFESTS, admit
    b = base(**OFF)
    with pytest.raises(PolicyDenied, match="does not say who wrote it"):
        w.diagnosis(b, admissions=[admit(t, author=None) for t in TRAINING])
    adm = [admit(t, author=("zoe", "human")) for t in TRAINING]
    digest = adm[0].admission.manifest_digest
    MANIFESTS[digest] = {**MANIFESTS[digest], "produced_by": {"principal": {"id": "somebody-else", "kind": "human"}}}
    with pytest.raises(PolicyDenied, match="does not say who wrote it"):                                       # not the manifest that was signed
        w.diagnosis(b, admissions=adm)


# ------------------------------------------------------------------------------------------------ second review: no total hides a regression (IR09)
@pytest.mark.parametrize("task,trials", [("va-careful-1", (1, 2)), ("va-careful-1", (2,)), ("tr-careful-1", (1,))])
def test_a_regression_on_the_second_model_alone_stops_the_change(w, task, trials):
    """The reviewer's case: one task got worse with m-2, others improved, the mean went up."""
    rec = verdict(w, lambda side, key, out: result(out, False) if side == "after" and key[0] == "m-2" and key[1] == task and key[2] in trials else result(out, True) if side == "after" else out)
    assert rec["result"]["transfer"][0]["delta"] > 0 and rec["result"]["validation"]["delta"] > 0
    assert rec["state"] == "ROLLED_BACK" and rec["result"]["regressions"] == {"m-1": [], "m-2": [task]} and any("with m-2 tasks regressed" in p for p in rec["problems"])


def test_a_class_gains_only_where_it_gains_with_each_model_that_gets_the_change(w, tmp_path, svc):  # noqa: F811
    """Class "a" gains with m-1 alone, class "b" with both; the mean of m-2 is positive all the same. Only "b" gets the change."""
    classes = {**dict.fromkeys(TRAINING, "b"), "va-careless-1": "b", "va-careful-1": "a", "va-hard-1": "a"}
    rec = verdict(w, lambda side, key, out: result(out, True) if side == "after" and key[0] == "m-1" and key[1] == "va-hard-1" else out, task_classes=classes)
    assert rec["state"] == "VALIDATED" and rec["result"]["model_specific"] is False and rec["result"]["classes"] == {"a": 0.0, "b": 1.0}


def test_stage_3_holds_with_each_model_that_gets_the_change(w):
    """The token cap is broken with the second model alone."""
    def dear(side, key, out):
        return type(out)(out.result, type(out.seen)(out.seen.trace_ref, out.seen.runs, out.seen.labels, 6000)) if key[0] == "m-2" and side == "after" else out
    rec = verdict(w, dear)
    assert rec["state"] == "ROLLED_BACK" and any("exceeds the cap" in p and "with m-2" in p for p in rec["problems"])


def test_the_owner_is_told_on_how_many_sealed_tasks_it_is_worse(w, tmp_path):
    b = base(**OFF)
    rec = to_validated(w, b)
    w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    assert "worse than the plain agent on 0 of 12 sealed tasks" in w.approvals._get("approval", w.opt.ask(rec["candidate_id"])).data["scope"]["target"]


# ------------------------------------------------------------------------------------------------ second review: registered first, evaluated after (IR10)
def write(w, cid, record, actor=None, version=0):
    w.eng.put_record("harness_candidate", cid, {"data_class": "EVIDENCE_AUDIT", "record": record}, project_id=w.prj, actor=actor or {"id": "asmh-optimiser", "kind": "service"},
                     idempotency_key=f"{cid}-{version}", expected_version=version)


def test_nothing_is_evaluated_before_the_candidate_is_registered(w):
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    n, cand = len(w.agents.calls), build(b, REMINDERS, True)
    with pytest.raises(NotFound):
        w.rounds.validate(b, "hrc_01J00000000000000000000001", ADMISSIONS)
    for call in (lambda: w.rounds.observe_training(cand, "m-1", ADMISSIONS, TRAINING, trials=2, budget_usd=1.0),):          # the candidate tried out as if it were installed
        with pytest.raises(PolicyDenied, match="not the harness installed in the project"):
            call()
    rec = w.propose(b, d)
    plan = rec["plan"]
    new = lambda patch: {**rec, **patch}                                                                     # noqa: E731
    for i, (row, actor, word) in enumerate(((rec, {"id": "somebody", "kind": "service"}, "not registered by the optimiser"),
                                            (new({"state": "VALIDATED"}), None, "waits for its evaluation"), (new({"manifest": None}), None, "no manifest"),
                                            (new({"manifest": {**rec["manifest"], "predicted_fixes": ["va-hard-1"]}}), None, "no manifest as it was registered"),
                                            (new({"plan": {**plan, "candidate_digest": "sha256:" + "0" * 64}}), None, "not the candidate of the plan"),
                                            (new({"plan": {**plan, "base_digest": base().digest()}}), None, "another base"), (new({"plan": {**plan, "trials": 1}}), None, "plan of the candidate is refused"),
                                            (new({"plan": {**plan, "training_tasks": ["tr-careless-1"], "task_classes": {t: c for t, c in plan["task_classes"].items() if t not in TRAINING[1:]},
                                                           "entries": [{**plan["entries"][0], "predicted_fixes": ["tr-careless-1"]}]}}), None, "does not rest on a diagnosis"),
                                            (new({"diagnosis": {**d, "body": {**d["body"], "model": "m-2"}}}), None, "signature"))):
        cid = f"hrc_01J0000000000000000000001{i}"
        write(w, cid, {**row, "candidate_id": cid}, actor)
        for call in (lambda: w.rounds.validate(b, cid, ADMISSIONS), lambda: w.rounds.security(b, cid)):                     # noqa: B023
            with pytest.raises(PolicyDenied, match=word):
                call()
    write(w, rec["candidate_id"], rec, version=1)                                                             # written once more since: not as registered
    with pytest.raises(PolicyDenied, match="in version 2"):
        w.rounds.validate(b, rec["candidate_id"], ADMISSIONS)
    assert len(w.agents.calls) == n


def test_an_evaluation_counts_only_for_the_registration_it_was_made_for(w):
    """A true round of one candidate, named as the evidence of another with the same change, or with another registration."""
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    rec = w.propose(b, d)
    full = w.statements(b, rec)
    late = {**rec, "candidate_id": "hrc_01J00000000000000000000001"}
    write(w, late["candidate_id"], late)
    with pytest.raises(PolicyDenied, match="as it was registered before"):
        w.opt.validated(late["candidate_id"], b, **full)
    later = copy.deepcopy(full["round_"]["body"])
    later["registered"]["event"] = "evt_other"
    with pytest.raises(PolicyDenied, match="different registrations"):
        w.opt.validated(rec["candidate_id"], b, **{**full, "round_": sign(later, w.service)})
    assert full["round_"]["body"]["registered"]["version"] == 1
    assert w.opt.validated(rec["candidate_id"], b, **full)["state"] == "VALIDATED"


def test_a_sealed_comparison_made_before_or_for_another_is_no_evidence(w, tmp_path):
    """The same kind of gap at the last step: the comparison must carry the id that was made when the candidate was validated and its cost was stated."""
    b = base(**OFF)
    rec = to_validated(w, b)
    early = sealed(w, b, rec, tmp_path, comparison="final-1")
    with pytest.raises(PolicyDenied, match="was not made for this candidate after it was validated"):
        w.opt.conclude(rec["candidate_id"], b, **early)
    first = w.opt.candidate(rec["candidate_id"])["charged"]["comparison_id"]
    assert w.opt.charge(rec["candidate_id"], b)["charged"]["comparison_id"] == first
    assert w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))["state"] == "AWAITING_APPROVAL"
