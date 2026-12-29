"""CR-0120, FR-CP-06, FR-CP-11, FR-IN-01: every write on the repository host has a durable intent bound to its parameters before it and a confirmed
or reconciled outcome after it, an open outcome stops what depends on it, and whose repository, task, pull request and branch it is comes from the
composed configuration and the control plane's records. GitHub is the local stand-in tests/dev/fake_github.py: no acceptance of FR-IN-01."""
from __future__ import annotations

import pytest

from asmh.api.integrations import OPEN_STATES, WRITE_ORIGIN, HostConfig, RepositoryHostAdapter, pull_request_id
from asmh.core.api import Command, Outage, PolicyDenied, ReadView, Unavailable, new_id, record_digest, resolve_mismatch, submit_intent, thaw
from asmh.sched.code_host import INTEGRATION, host_write_refusal
from asmh.sched.scheduler import intent_task
from tests.dev.fake_github import BOT, REPO
from tests.dev.test_integration_controller import A, PRJ
from tests.dev.test_p3_repository_host import OWNERS, h  # noqa: F401 - the fixture


def intents(x):
    with x.store.read() as u:
        return [p for p in u.projections.list("side_effect_intent") if p.data["kind"] == "TICKET"]


def writes_on(gh):
    return [c for c in gh.calls if c[0] != "GET"]


# ------------------------------------------------------------------------------------------ an intent before, an outcome after
def test_each_write_is_recorded_with_its_parameters_before_anything_is_on_the_host(h):  # noqa: F811
    c = h.candidate()
    with pytest.raises(Unavailable, match="push of task .* its outcome is not confirmed yet"):
        h.ask(c)
    (i,) = intents(h)
    assert i.state == "INTENDED" and h.gh.head(f"asmh/{h.task}") is None and not writes_on(h.gh)
    b = thaw(i.data)["params"]
    assert (b["operation"], b["repository"], b["project_id"], b["task"], b["branch"], b["commit"], b["candidate"], b["expected"]) \
        == ("push", REPO, PRJ, h.task, f"asmh/{h.task}", c, c, "") and i.data["params_digest"] == record_digest(b)
    h.d.drain()
    assert intents(h)[0].state == "CONFIRMED" and h.gh.head(f"asmh/{h.task}") == c and not h.gh.pulls
    with pytest.raises(Unavailable, match="pull_request.open"):
        h.ask(c)
    assert not h.gh.pulls and h.writes()[-1] == ("pull_request.open", "INTENDED")
    h.d.drain()
    (n,) = h.gh.pulls
    assert h.ask(c)["number"] == n
    with pytest.raises(Unavailable, match="pull_request.update"):
        h.ask(c, evidence_ids=["evd_3"])
    assert "evd_3" not in h.gh.pulls[n]["body"]
    h.d.drain()
    assert "evd_3" in h.gh.pulls[n]["body"] and h.ask(c, evidence_ids=["evd_3"])["evidence"] == ["evd_3"]
    assert h.writes() == [("push", "CONFIRMED"), ("pull_request.open", "CONFIRMED"), ("pull_request.update", "CONFIRMED")]
    h.d.drain()
    assert [m for m, _p in writes_on(h.gh)] == ["POST", "PATCH"]


def upto(h, operation):  # noqa: F811
    """The round that has just recorded this write: the evidence that makes the last one necessary."""
    c, kw = h.candidate(), {}
    if operation == "pull_request.update":
        h.deliver(c)
        kw = {"evidence_ids": ["evd_9"]}
    for _ in range(3):
        with pytest.raises(Unavailable):
            h.ask(c, **kw)
        if h.writes()[-1] == (operation, "INTENDED"):
            return c, kw
        h.d.drain()
    raise AssertionError(operation)


OPERATIONS = ["push", "pull_request.open", "pull_request.update"]


def lose_the_answer(h, monkeypatch):  # noqa: F811
    """The next write is made, and its answer never comes."""
    h.gh.lose += [("POST", "/pulls$"), ("PATCH", "/pulls/")]
    real = h.adapter._git

    def git(*a, **kw):
        out = real(*a, **kw)
        if a[0] == "push":
            raise Outage("the line was cut")
        return out
    monkeypatch.setattr(h.adapter, "_git", git)


@pytest.mark.parametrize("operation", OPERATIONS)
def test_a_lost_answer_is_reconciled_from_the_host_and_never_written_twice(h, monkeypatch, operation):  # noqa: F811
    c, kw = upto(h, operation)
    before = len(writes_on(h.gh))
    with monkeypatch.context() as m:
        lose_the_answer(h, m)
        h.d.drain()                                         # UNKNOWN, then the reconciler looks
    assert h.writes()[-1] == (operation, "CONFIRMED")
    receipts = [r["kind"] for r in thaw(intents(h)[-1].data)["receipts"]]
    assert receipts == ["RESPONSE_UNKNOWN", "OBSERVATION"] and len(writes_on(h.gh)) == before + (operation != "push")
    h.gh.lose.clear()
    assert h.deliver(c, **kw)["commit"] == c and len(h.gh.pulls) == 1 and [o for o, _s in h.writes()].count(operation) == 1


@pytest.mark.parametrize("operation", OPERATIONS)
def test_an_open_outcome_stops_what_depends_on_it_until_it_is_settled(h, operation):  # noqa: F811
    c, kw = upto(h, operation)
    h.gh.repo.rename(h.gh.repo.with_name("away"))           # neither Git nor the API answers
    h.gh.down = True
    h.d.drain()
    assert h.writes()[-1] == (operation, "UNKNOWN")
    before = len(h.writes())
    for _ in range(3):
        with pytest.raises(Unavailable, match="is UNKNOWN"):
            h.ask(c, **kw)
        h.rec.reconcile_pending()
    assert len(h.writes()) == before and h.codes(c) == ["HOST_PR_MISSING"]       # no further write, and the merge is refused
    i = intents(h)[-1]
    with h.store.read() as u:                               # a task that depends on this one is not started (INV-11)
        assert intent_task(ReadView(u), i) == h.task
    h.gh.repo.with_name("away").rename(h.gh.repo)
    h.gh.down = False
    for _ in range(3):                                      # it was never made: seen twice after the settle window
        h.now += 61
        h.rec.reconcile_pending()
    assert h.writes()[-1] == (operation, "ABORTED")
    assert h.deliver(c, **kw)["commit"] == c
    assert h.writes()[before - 1:before + 1] == [(operation, "ABORTED"), (operation, "CONFIRMED")]


def test_what_somebody_else_did_meanwhile_is_a_mismatch_that_only_the_owner_ends(h):  # noqa: F811
    c, _kw = upto(h, "push")
    h.gh.git("update-ref", f"refs/heads/asmh/{h.task}", h.main)
    h.d.drain()
    assert h.writes() == [("push", "MISMATCH")] and h.gh.head(f"asmh/{h.task}") == h.main
    h.d.drain()
    with pytest.raises(Unavailable, match="the owner resolves it"):
        h.ask(c)
    assert h.writes() == [("push", "MISMATCH")] and "MISMATCH" in OPEN_STATES and not h.gh.pulls


def test_the_same_push_can_be_needed_twice(h):  # noqa: F811
    c = h.candidate()
    h.deliver(c)
    c2 = h.candidate({**A, "x.txt": "x\n"}, branch="again")
    h.deliver(c2)
    h.gh.git("update-ref", "-d", f"refs/heads/asmh/{h.task}")                    # deleted on the host by a person
    h.deliver(c)
    assert h.gh.head(f"asmh/{h.task}") == c and [o for o, _s in h.writes()].count("push") == 3


# ------------------------------------------------------------------------------------------ which repository it is
@pytest.mark.parametrize("operation", [*OPERATIONS, "merge"])
def test_a_repository_that_took_over_the_name_gets_nothing(h, operation):  # noqa: F811
    """The number the host gave the repository when it was composed, not its name, says that it is the project's."""
    if operation == "merge":
        c, _n = h.ready()
        h.merge(c)
    else:
        upto(h, operation)
    before, branch = len(writes_on(h.gh)), h.gh.head(f"asmh/{h.task}")
    h.gh.number += 1
    h.d.drain()
    assert len(writes_on(h.gh)) == before and h.gh.head(f"asmh/{h.task}") == branch and h.gh.head("main") == h.main
    assert (h.state() if operation == "merge" else h.writes()[-1][1]) == "MISMATCH"         # the owner decides: what stands there now is no evidence


@pytest.mark.parametrize("operation", [*OPERATIONS, "merge"])
def test_a_write_whose_answer_was_lost_is_never_settled_from_another_repository(h, monkeypatch, operation):  # noqa: F811
    """CR-0120 points 3 and 5: the identity is asked again by the reconciler. What the other repository shows is exactly what was written."""
    if operation == "merge":
        c, n = h.ready()
        h.merge(c)
        h.gh.lose.append(("PUT", "/merge$"))
    else:
        c, _kw = upto(h, operation)
        lose_the_answer(h, monkeypatch)
    real = h.adapter.observe
    monkeypatch.setattr(h.adapter, "observe", lambda i: setattr(h.gh, "number", 2002) or real(i))
    main = h.repo.host.head("main")
    h.d.drain()
    assert (h.state() if operation == "merge" else h.writes()[-1][1]) == "MISMATCH" and h.repo.host.head("main") == main
    with pytest.raises(PolicyDenied, match="number 2002, not number 1001"):
        real(thaw(intents(h)[-1].data) if operation != "merge" else merge_intent(h))


@pytest.mark.parametrize("operation", [*OPERATIONS, "merge"])
def test_a_repository_that_takes_over_the_name_right_after_a_write_confirms_nothing(h, monkeypatch, operation):  # noqa: F811
    """CR-0120 points 3 and 5: the write was made and answered, and the name leads elsewhere before it is confirmed. The answer and the other
    repository's identical content count for nothing: no confirmation, no step of the harness's own copy."""
    def taken(out):
        h.gh.number = 2002
        return out
    if operation == "merge":
        c, _n = h.ready()
        h.merge(c)
    else:
        upto(h, operation)
    if operation == "push":
        real = h.adapter._git
        monkeypatch.setattr(h.adapter, "_git", lambda *a, **kw: taken(real(*a, **kw)) if a[0] == "push" else real(*a, **kw))
    else:
        answer = h.gh.answer
        monkeypatch.setattr(h.gh, "answer", lambda m, *a: answer(m, *a) if m == "GET" else taken(answer(m, *a)))
    main, before = h.repo.host.head("main"), h.record()
    h.d.drain()
    assert h.gh.number == 2002 and (h.state() if operation == "merge" else h.writes()[-1][1]) == "MISMATCH"
    assert h.repo.host.head("main") == main and h.record() == before
    if operation == "merge":
        assert h.gh.head("main") != main                                           # the merge itself is there: the owner decides what it means


@pytest.mark.parametrize("operation", OPERATIONS)
def test_a_name_that_is_taken_over_during_the_look_settles_nothing(h, monkeypatch, operation):  # noqa: F811
    """CR-0120 point 3: the reconciler asks for the identity after what it saw, too."""
    upto(h, operation)
    lose_the_answer(h, monkeypatch)
    real, git, answer = h.adapter.observe, h.adapter._git, h.gh.answer

    def look(i):
        monkeypatch.setattr(h.adapter, "_git", lambda *a, **kw: (git(*a, **kw), setattr(h.gh, "number", 2002))[0])
        monkeypatch.setattr(h.gh, "answer", lambda m, path, *a: (answer(m, path, *a), "/pulls" in path and setattr(h.gh, "number", 2002))[0])
        return real(i)
    monkeypatch.setattr(h.adapter, "observe", look)
    h.d.drain()
    assert h.gh.number == 2002 and h.writes()[-1][1] == "MISMATCH"


@pytest.mark.parametrize("last", ["ls-remote", "fetch"])
def test_what_is_fetched_moves_nothing_here_when_the_name_leads_elsewhere(h, monkeypatch, last):  # noqa: F811
    """The same rule where no write is open: commits of another repository are never taken for changes that people made in this one."""
    here = h.repo.host.head("main")
    h.gh.git("update-ref", "refs/heads/main", h.gh.git("commit-tree", f"{here}^{{tree}}", "-p", here, "-m", "elsewhere"))
    real = h.adapter._git

    def git(*a, **kw):
        out = real(*a, **kw)
        if a[0] == last:
            h.gh.number = 2002
        return out
    monkeypatch.setattr(h.adapter, "_git", git)
    with pytest.raises(PolicyDenied, match="number 2002, not number 1001"):
        h.adapter.refresh()
    assert h.repo.host.head("main") == here


def merge_intent(h):  # noqa: F811
    with h.store.read() as u:
        return thaw(u.projections.get("side_effect_intent", h.intent).data)


# ------------------------------------------------------------------------------------------ the text of a pull request
@pytest.mark.parametrize("when", ["before the write", "after a lost answer", "before the harness needed it"])
@pytest.mark.parametrize("field", ["title", "body"])
def test_a_text_that_somebody_changed_is_different_never_absent_and_never_overwritten(h, monkeypatch, when, field):  # noqa: F811
    """CR-0120 point 5: the intended digest is PRESENT, the previous one ABSENT, any other DIFFERENT; then nothing is written again and the owner decides."""
    if when == "before the harness needed it":
        c = h.candidate()
        h.gh.pulls[h.deliver(c)["number"]][field] = "a person's words"
        with pytest.raises(Unavailable, match="pull_request.update"):
            h.ask(c, evidence_ids=["evd_9"])
    else:
        c, _kw = upto(h, "pull_request.update")
    (n,) = h.gh.pulls
    if when == "before the write":
        h.gh.pulls[n][field] = "a person's words"
    if when == "after a lost answer":
        lose_the_answer(h, monkeypatch)
        real = h.adapter.observe
        monkeypatch.setattr(h.adapter, "observe", lambda i: h.gh.pulls[n].update({field: "a person's words"}) or real(i))
    before = sum(m == "PATCH" for m, _p in writes_on(h.gh))
    h.d.drain()
    made = before + (when == "after a lost answer")
    for _ in range(4):
        h.now += 61
        h.rec.reconcile_pending()
        h.d.drain()
        with pytest.raises(Unavailable, match="the owner resolves it"):
            h.ask(c, evidence_ids=["evd_9"])
    assert h.writes()[-1] == ("pull_request.update", "MISMATCH") and h.gh.pulls[n][field] == "a person's words"
    assert sum(m == "PATCH" for m, _p in writes_on(h.gh)) == made and [o for o, _s in h.writes()].count("pull_request.update") == 1


@pytest.mark.parametrize("observed", ["PRESENT", "ABSENT"])
def test_the_owner_ends_it_and_the_persons_text_still_stands(h, observed):  # noqa: F811
    """PRESENT: the owner leaves the person's text, and the delivery goes on. ABSENT: the harness tries again, and only over its own text."""
    c, kw = upto(h, "pull_request.update")
    (n,) = h.gh.pulls
    own = h.gh.pulls[n]["body"]
    h.gh.pulls[n]["body"] = "a person's words"
    h.d.drain()
    h.engine.guards["mismatch_resolution_recorded"] = lambda ctx: True             # STAND-IN: this light plane has no register of owners
    resolve_mismatch(h.engine, intents(h)[-1].entity_id, observed=observed, observation_ref="the page", by={"kind": "human", "id": "olivia"})
    if observed == "PRESENT":
        assert h.deliver(c, **kw)["evidence"] == ["evd_9"] and h.gh.pulls[n]["body"] == "a person's words"
        return
    with pytest.raises(Unavailable):
        h.deliver(c, **kw)
    assert h.writes()[-1] == ("pull_request.update", "MISMATCH") and h.gh.pulls[n]["body"] == "a person's words"
    h.gh.pulls[n]["body"] = own                                                    # the owner puts the harness's text back
    resolve_mismatch(h.engine, intents(h)[-1].entity_id, observed=observed, observation_ref="the page", by={"kind": "human", "id": "olivia"})
    assert h.deliver(c, **kw)["evidence"] == ["evd_9"] and "evd_9" in h.gh.pulls[n]["body"]


def test_an_update_binds_the_text_it_replaces_and_the_text_it_writes(h):  # noqa: F811
    c, _kw = upto(h, "pull_request.update")
    opened, update = (thaw(i.data)["params"] for i in intents(h)[-2:])
    assert update["previous_text"] == opened["text"] != update["text"]
    h.d.drain()
    h.deliver(c, evidence_ids=["evd_9"])
    h.deliver(c, evidence_ids=["evd_10"])
    assert thaw(intents(h)[-1].data)["params"]["previous_text"] == update["text"]


def test_a_text_the_harness_has_no_newer_one_for_stays_as_a_person_left_it(h):  # noqa: F811
    c = h.candidate()
    h_step(h, c), h_step(h, c)
    (n,) = h.gh.pulls
    h.gh.pulls[n]["body"] += "\nA note of a reviewer."
    assert h.ask(c)["number"] == n and "A note of a reviewer." in h.gh.pulls[n]["body"] and h.writes()[-1][0] == "pull_request.open"


def h_step(h, c):  # noqa: F811
    with pytest.raises(Unavailable):
        h.ask(c)
    h.d.drain()


def test_a_new_candidate_before_the_opened_number_was_recorded_still_updates_the_same_pull_request(h):  # noqa: F811
    """The number is recorded before the update is asked for, and not taken from the request."""
    c = h.candidate()
    h_step(h, c), h_step(h, c)
    assert h.record().get("number") is None
    (n,) = h.gh.pulls
    c2 = h.candidate({**A, "x.txt": "x\n"}, branch="again")
    assert h.deliver(c2)["number"] == n and c2 in h.gh.pulls[n]["body"] and h.writes()[-1] == ("pull_request.update", "CONFIRMED")


def test_the_projects_repository_is_recorded_once_and_no_other_is_taken(h):  # noqa: F811
    with h.store.read() as u:
        rec = thaw(u.projections.get("record:repository_host", PRJ).data)
    assert (rec["host"], rec["name"], rec["number"], rec["release_branch"]) == ("github", REPO, 1001, "main")
    for config in ({"repository": "acme/other"}, {"release_branch": "develop"}):
        with pytest.raises(PolicyDenied, match="the repository of project"):
            h.make(config=config).adopt()
    h.make().adopt()


@pytest.mark.parametrize("etype,data,says", [
    ("verified_baseline", {"repository": {"host": "github", "name": REPO, "number": 7}}, "the owner accepted repository"),
    ("verified_baseline", {"repository": {"host": "github", "name": REPO, "number": 1001}}, None)])
def test_the_repository_the_owner_accepted_as_the_starting_point_decides(h, etype, data, says):  # noqa: F811
    h.engine.put_record(etype, new_id("art"), {**data, "project_id": PRJ}, project_id=PRJ, actor={"id": "c", "kind": "service"}, idempotency_key="b")
    if says is None:
        assert h.make().adopt() == h.main
        return
    with pytest.raises(PolicyDenied, match=says):
        h.make().adopt()


# ------------------------------------------------------------------------------------------ on the plane: its records, its guards, a signed bundle
class Delivery:
    """The composed plane with a verified candidate of one task. STAND-IN: the task and its merge request are put into the store as the scheduler and
    the integration controller write them; the whole way is walked by test_p36_path.py."""

    def __init__(self, tmp_path, registry):
        from tests.dev.test_at_project_memory_context import _Plane
        from tests.dev.test_integration_flow import Clock, _policy_engine, to_requirements
        from tests.dev.test_p3_repository_host import Host
        from asmh.core.api import InMemoryStateStore
        self.h = Host(tmp_path, OWNERS)
        clock = Clock()
        self.store = InMemoryStateStore(clock=clock.dt)
        self.p = _Plane(self.store, clock, policy_engine=_policy_engine(registry, self.store))
        to_requirements(self.p)
        self.p.cp.engine.enabled_phase = 3                  # phase 3 begins on a project of phase 2
        self.eng, self.prj = self.p.eng, self.p.prj
        from asmh.api.github_rest import RestClient
        from asmh.sched.integration.githost import SourceTrack
        mirror = self.h.repo.host
        self.host = RepositoryHostAdapter(
            HostConfig(host="github", repository=REPO, release_branch="main", required_checks={"tests": "FUNCTIONALITY"},
                       ci_runner_identities=["app:github-actions"], harness_login=BOT, git_url=str(self.h.gh.repo)),
            RestClient(self.h.gh.url, lambda: "tok", timeout_s=5), mirror=mirror, engine=self.eng, project_id=self.prj, poll_s=0,
            source=SourceTrack.for_host(mirror, self.eng, project_id=self.prj, repo=REPO, protected={"main"}, clock=clock.iso))
        self.p.cp.compose_repository_host(self.prj, self.host)
        self.p.cp.external_operations({})
        self.commit, self.other = self.h.candidate(), self.h.candidate({**A, "y.txt": "y\n"}, branch="other")
        self.task = self.a_task()
        self.request(self.task, self.commit)

    def a_task(self, state="SUCCEEDED", project=None, candidate=None):
        from tests.dev.k5_fixtures import k5_task
        tid = new_id("tsk")
        data = k5_task(project_id=project or self.prj, verification_job={"candidate": candidate or self.commit})
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command("task", tid, "", 0, {"id": "s", "kind": "service"}, "", project or self.prj), "task", tid, state, data, 0,
                                   causation_id=None, note="STAND-IN")
        return tid

    def request(self, task, commit, target="main", status="AWAITING_VERIFICATION"):
        self.eng.put_record("merge_request", new_id("art"), {"task": task, "requested_commit": commit, "target_branch": target, "status": status,
                                                            "integration": None}, project_id=self.prj, actor={"id": "c", "kind": "service"},
                            idempotency_key=new_id("evt"))

    def direct(self, task=None, named=True, record=None, target=None, **over):
        """An intent that did not come from `deliver`, with whatever parameters its author likes, and its state after the plane had its turn."""
        task = task or self.task
        op = over.get("operation", "push")
        b = {"operation": op, "project_id": self.prj, "repository": REPO, "task": task, "branch": f"asmh/{task}", "sequence": 1, "commit": self.commit,
             "candidate": self.commit, **({"expected": ""} if op == "push" else {
                 "base": "main", "requirements": ["req_1"], "evidence": ["evd_1"], "issue": None, "text": None,
                 **({"previous": 0} if op.endswith("open") else {"number": 1})}), **over}
        rid = pull_request_id(self.prj, task)
        rec = {"task": task, **(record or {}), "writing": record_digest(b) if named else None}
        self.eng.put_record("pull_request", rid, rec, project_id=self.prj, actor={"id": "asmh-integration-controller", "kind": "service"},
                            idempotency_key=new_id("evt"))
        iid = submit_intent(self.eng, "TICKET", target or f"{b['repository']}:{b['branch'] if op == 'push' else b['base']}", b, project_id=self.prj,
                            actor={"id": "x", "kind": "service"}, origin=WRITE_ORIGIN + rid, idempotency_key="k")
        self.p.cp.dispatcher.drain()
        with self.store.read() as u:
            return u.projections.get("side_effect_intent", iid).state


    def asked(self, task, **kw):
        """The same for a task that a merge request asks for."""
        self.request(task, self.commit, **kw)
        return self.direct(task=task)

    def part(self):
        with self.store.read() as u:
            return self.p.cp._project_decision_part(ReadView(u), self.prj)


@pytest.fixture
def d(tmp_path, phase4_registry, phase6_data):
    x = Delivery(tmp_path, phase4_registry)
    yield x
    x.h.gh.close()


def test_on_the_plane_a_verified_candidate_is_delivered_by_the_executor_under_the_signed_rules(d):
    for _ in range(3):
        try:
            rec = d.host.deliver(d.task, d.commit, requirement_ids=["req_1"], evidence_ids=["evd_1"])
        except Unavailable:
            d.p.cp.dispatcher.drain()
    assert rec["number"] in d.h.gh.pulls and [s for _i, s, _b in d.host._writes(d.task)] == ["CONFIRMED"] * 2


def test_the_control_the_direct_write_of_the_right_parameters_is_made(d):
    assert d.direct() == "CONFIRMED" and d.h.gh.head(f"asmh/{d.task}") == d.commit


CASES = {
    "another repository of a correct form": ("the project's is acme/shop", lambda d: d.direct(repository="acme/other")),
    "a task nobody knows": ("is no task of project", lambda d: d.direct(task=new_id("tsk"))),
    "a task of another project": ("is no task of project", lambda d: d.asked(d.a_task(project=new_id("prj")))),
    "a task that is not verified": ("is VERIFYING", lambda d: d.asked(d.a_task(state="VERIFYING"))),
    "a task without a merge request": ("no open merge request", lambda d: d.direct(task=d.a_task())),
    "a merge request that is closed": ("no open merge request", lambda d: d.asked(d.a_task(), status="REFUSED")),
    "a merge request to another branch": ("no open merge request", lambda d: d.asked(d.a_task(), target="develop")),
    "a commit that is not the candidate": ("is neither the candidate nor", lambda d: d.direct(commit=d.other)),
    "another candidate than the verified one": ("the verified candidate of task", lambda d: (d.request(d.task, d.other),
                                                                                             d.direct(commit=d.other, candidate=d.other))[1]),
    "a write the pull request record does not name": ("does not name this write", lambda d: d.direct(named=False)),
    "another target branch": ("is not the task's own branch or the release branch", lambda d: d.direct(operation="pull_request.open", base="develop",
                                                                                                       record={"commit": d.commit})),
    "a pull request before its branch": ("was not pushed", lambda d: d.direct(operation="pull_request.open")),
    "a number that the task's record does not hold": ("the task's record holds no number", lambda d: d.direct(operation="pull_request.update", number=5,
                                                                                                            record={"commit": d.commit})),
    "a text that the harness did not write last": ("not the one that the harness wrote last", lambda d: d.direct(
        operation="pull_request.update", number=4, record={"commit": d.commit, "number": 4}, previous_text="sha256:" + "1" * 64)),
    "an update without the text it replaces": ("not the one that the harness wrote last", lambda d: d.direct(
        operation="pull_request.update", number=4, record={"commit": d.commit, "number": 4})),
    "the number of another pull request": ("the task's is 4", lambda d: d.direct(operation="pull_request.update", number=5,
                                                                                 record={"commit": d.commit, "number": 4})),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_well_formed_parameters_that_the_records_do_not_carry_write_nothing(d, case):
    """The signed rules allow each of these: they see only that the parameters fit each other. The records decide, each for its own reason."""
    says, attack = CASES[case]
    before = len(writes_on(d.h.gh))
    assert attack(d) == "ABORTED"
    assert len(writes_on(d.h.gh)) == before and not d.h.gh.git("for-each-ref", "refs/heads/asmh") and not d.h.gh.pulls
    with d.store.read() as u:
        (i,) = u.projections.list("side_effect_intent")
        why = host_write_refusal(ReadView(u), d.host, i.data)
    assert says in why, why
    decided = d.p.cp.policy_engine.decide({"subject": dict(INTEGRATION), **d.part(), "data_classes": [], "history": {"prior_denials_same_params": 0},
                                           "action": {"type": "api.call", "target": i.data["target"], "params": thaw(i.data["params"]),
                                                      "params_digest": i.data["params_digest"]}})
    assert (decided["decision"], decided.get("obligations") or []) == ("ALLOW", []), decided


def test_a_pull_request_goes_where_its_target_says(d):
    """Refused twice: by the signed rules, which hold the two against each other, and by the project's configuration."""
    assert d.direct(operation="pull_request.open", base="develop", target=f"{REPO}:main", record={"commit": d.commit}) == "ABORTED"
    with d.store.read() as u:
        (i,) = u.projections.list("side_effect_intent")
        assert "the project's release branch is main" in host_write_refusal(ReadView(u), d.host, i.data)
