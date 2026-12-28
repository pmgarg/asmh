"""S3.1.1 (FR-IN-01; AT-FR-IN-01 is a demonstration on the real host and stays open): the repository host adapter against a local stand-in of
the host (tests/dev/fake_github.py) with real Git, A's real intents, executor and reconciler, and B's real source provenance and branch guard."""
from __future__ import annotations

import shutil
import socket

import pytest

from asmh.api import code_owners
from asmh.api.github_rest import AppTokens, RestClient, checked_origin
from asmh.api.integrations import (HOST_REASONS, TRAILER, HostConfig, RepositoryHostAdapter, pull_request_id)
from asmh.core.api import Conflict, Outage, PolicyDenied, Unavailable, ValidationError, new_id, thaw
from asmh.core.intents import IntentOwner, Reconciler, SideEffectExecutor, intent_guards, submit_intent
from asmh.core.outbox import OutboxDispatcher
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.sched.integration import githost
from asmh.sched.integration.githost import SourceTrack
from tests.dev.fake_github import BOT, REPO, FakeGitHub
from tests.dev.test_integration_controller import A, IN_TXN, PREDICATES, PRJ, Repo

OWNERS = {".github/CODEOWNERS": "* @olivia\n/docs/ @acme/writers\n"}


class Current:
    """The adapter the harness has now (a test puts another one in its place)."""

    def __init__(self, h):
        self.h = h

    def perform(self, intent, *, idempotency_key):
        return self.h.adapter.perform(intent, idempotency_key=idempotency_key)

    def observe(self, intent):
        return self.h.adapter.observe(intent)


class Host:
    """One project: the controller's mirror, the host with the same history, the adapter and the executor."""

    def __init__(self, tmp, owners=OWNERS):
        self.repo = Repo(tmp)
        self.main = self.repo.commit("main", owners, new=False) if owners else self.repo.main
        shutil.copytree(self.repo.host.repo, tmp / "github.git")
        self.gh = FakeGitHub(tmp / "github.git")
        self.store, self.now, self.decided = InMemoryStateStore(), 1e9, []
        self.engine = TransitionEngine(self.store, guards={**{p: (lambda ctx: True) for p in PREDICATES}, **intent_guards(clock=lambda: self.now)},
                                       effects={**{n: (lambda ctx: None) for n in IN_TXN}, "intent.create": IntentOwner().effect})
        self.source = SourceTrack.for_host(self.repo.host, self.engine, project_id=PRJ, repo=REPO, protected={"main"},
                                           clock=lambda: "2026-12-28T10:00:00Z")
        self.adapter = self.make()
        self.adapter.adopt()                                # as the plane does when it composes the host
        self.task = new_id("tsk")
        self.start()

    def make(self, **kw):
        cfg = HostConfig(**{**dict(host="github", repository=REPO, release_branch="main", required_checks={"tests": "FUNCTIONALITY"},
                                   ci_runner_identities=["app:github-actions"], harness_login=BOT, git_url=str(self.gh.repo)), **kw.pop("config", {})})
        return RepositoryHostAdapter(cfg, RestClient(self.gh.url, lambda: "tok", timeout_s=5), **{
            **dict(mirror=self.repo.host, source=self.source, engine=self.engine, project_id=PRJ, poll_s=0,
                   trusted_runners=lambda: ["app:github-actions"], authorise=lambda *a: self.decided.append(a)), **kw})

    def start(self):
        """A plane started on this store: its dispatcher, executor and reconciler."""
        self.d = OutboxDispatcher(self.store, clock=lambda: 1e12)
        targets = {"MERGE": Current(self), "TICKET": Current(self)}
        self.rec = Reconciler(self.engine, targets, clock=lambda: self.now)
        self.d.register("intent.execute", "C02.side_effect_executor", SideEffectExecutor(self.engine, targets, clock=lambda: self.now).handle)
        self.d.register("reconciler.enqueue", "C02.reconciler", self.rec.handle)

    def candidate(self, files=A, branch="work"):
        return self.repo.commit(branch, files)

    def ask(self, commit, **kw):
        """One round of the integration worker: it records at most one write and never makes it."""
        return self.adapter.deliver(self.task, commit, **{"requirement_ids": ["req_1"], "evidence_ids": ["evd_1", "evd_2"], **kw})

    def deliver(self, commit, **kw):
        """Rounds of the worker with the plane's executor and reconciler between them, until the pull request is as it has to be."""
        for _ in range(4):
            try:
                return self.ask(commit, **kw)
            except Unavailable as e:
                last = e
                self.d.drain()
        raise last

    def writes(self):
        """[operation, state] of every write of this task besides the merge."""
        return [(b["operation"], s) for _i, s, b in self.adapter._writes(self.task)]

    def ready(self, files=A):
        c = self.candidate(files)
        n = self.deliver(c)["number"]
        self.gh.check(c)
        self.gh.says(n, "olivia")
        return c, n

    def codes(self, commit, target=None):
        return [r.code for r in self.adapter.review(self.task, commit, target or self.repo.host.head("main"))]

    def merge(self, commit):
        rev = self.repo.host.head("main")
        b = {"task": self.task, "commit": commit, "target_branch": "main", "target_revision": rev, "merge_request": new_id("art"),
             "tree": self.repo.host.merge_tree(rev, commit).tree, "evidence": ["evd_1"]}
        self.intent = submit_intent(self.engine, "MERGE", "main", b, project_id=PRJ, actor={"id": "c", "kind": "service"}, origin="t", idempotency_key=self.task)
        return self.intent

    def state(self):
        with self.store.read() as u:
            return u.projections.get("side_effect_intent", self.intent).state

    def record(self):
        with self.store.read() as u:
            return thaw(u.projections.get("record:pull_request", pull_request_id(PRJ, self.task)).data)

    def merges(self):
        return [c for c in self.gh.calls if c[0] == "PUT"]


@pytest.fixture
def h(tmp_path):
    x = Host(tmp_path)
    yield x
    x.gh.close()


# ------------------------------------------------------------------------------------------ the honest way
def test_at_fr_in_01_a_verified_candidate_is_merged_through_a_pull_request_with_checks_and_code_owner(h):
    """AT-FR-IN-01 (against the stand-in): branch, pull request naming requirements and evidence, required check, code owner, merge intent."""
    c = h.candidate()
    rec = h.deliver(c)
    pr = h.gh.pulls[rec["number"]]
    assert pr["by"] == BOT and pr["branch"] == f"asmh/{h.task}" and h.gh.head(pr["branch"]) == c
    assert all(x in pr["body"] for x in ("req_1", "evd_1", "evd_2", c)) and rec["url"].endswith(f"/pull/{rec['number']}")
    assert h.codes(c) == ["HOST_CHECK_WAITING", "HOST_APPROVAL_MISSING"]
    h.gh.check(c)
    assert h.codes(c) == ["HOST_APPROVAL_MISSING"]
    h.gh.says(rec["number"], "olivia")
    assert h.codes(c) == []
    h.merge(c)
    h.d.drain()
    assert h.state() == "CONFIRMED"
    mc = h.repo.host.head("main")
    assert mc == h.gh.head("main") != h.main and h.repo.host.trailer(mc) == h.intent and h.repo.host.parents_of(mc) == [h.main, c]
    assert h.source.log.find(REPO, "main", mc)[0]["intent_id"] == h.intent and h.record()["merge_commit"] == mc
    assert h.repo.host.merge_commit_for("main", h.intent) == mc           # what the integration controller's reconcile reads
    assert set(h.gh.tokens) == {"Bearer tok"}


def test_the_trailer_is_the_one_the_controllers_host_reads():
    assert TRAILER == githost.TRAILER


def test_a_repeated_delivery_asks_and_writes_nothing_and_a_new_candidate_updates_the_same_pull_request(h):
    c = h.candidate()
    n = h.deliver(c)["number"]
    before = len(h.gh.calls)
    assert h.deliver(c)["number"] == n and len(h.gh.calls) == before
    c2 = h.candidate({**A, "x.txt": "x\n"}, branch="again")              # rebuilt from main: not a fast forward
    assert h.deliver(c2)["number"] == n and h.gh.head(f"asmh/{h.task}") == c2 and c2 in h.gh.pulls[n]["body"]
    assert [a[2]["operation"] for a in h.decided] == ["push", "pull_request.open", "push", "pull_request.update"]


# ------------------------------------------------------------------------------------------ refusals
def test_nothing_is_written_without_a_policy_decision(h):
    h.adapter = h.make(authorise=None)
    with pytest.raises(PolicyDenied, match="no policy decision"):
        h.deliver(h.candidate())
    assert h.gh.head(f"asmh/{h.task}") is None and not h.gh.pulls

    def no(*_a):
        raise PolicyDenied("frozen")
    h.adapter = h.make(authorise=no)
    with pytest.raises(PolicyDenied, match="frozen"):
        h.deliver(h.candidate())
    assert not h.gh.pulls


@pytest.mark.parametrize("change,code", [
    (lambda h, c, n: h.gh.runs.clear(), "HOST_CHECK_WAITING"),
    (lambda h, c, n: h.gh.check(c, "failure"), "HOST_CHECK_FAILED"),                       # the newest run decides
    (lambda h, c, n: h.gh.check(c, None, status="in_progress"), "HOST_CHECK_WAITING"),
    (lambda h, c, n: h.gh.check(c, "skipped"), "HOST_CHECK_UNDECIDED"),
    (lambda h, c, n: h.gh.check(c, "cancelled"), "HOST_CHECK_UNDECIDED"),
    (lambda h, c, n: (h.gh.runs.clear(), h.gh.check(c, app="somebodys-app")), "HOST_CHECK_WAITING"),     # a green check of another app
    (lambda h, c, n: (h.gh.runs.clear(), h.gh.check(h.main)), "HOST_CHECK_WAITING"),                      # of another commit
    (lambda h, c, n: h.gh.reviews.clear(), "HOST_APPROVAL_MISSING"),
    (lambda h, c, n: h.gh.says(n, "olivia", "DISMISSED"), "HOST_APPROVAL_MISSING"),
    (lambda h, c, n: h.gh.says(n, "olivia", "CHANGES_REQUESTED"), "HOST_CHANGES_REQUESTED"),
    (lambda h, c, n: (h.gh.reviews.clear(), h.gh.says(n, "rita")), "HOST_APPROVAL_MISSING"),              # writes, owns nothing
    (lambda h, c, n: (h.gh.reviews.clear(), h.gh.says(n, BOT, kind="Bot")), "HOST_APPROVAL_MISSING"),
    (lambda h, c, n: (h.gh.reviews.clear(), h.gh.says(n, "olivia", sha=h.main)), "HOST_APPROVAL_MISSING"),   # of an earlier commit
    (lambda h, c, n: h.gh.people.update(olivia="read"), "HOST_APPROVAL_MISSING"),                         # an owner who lost the right
    (lambda h, c, n: h.gh.pulls[n].update(state="closed"), "HOST_PR_CLOSED"),
    (lambda h, c, n: h.gh.pulls[n].update(state="closed", merged="t"), "HOST_PR_CLOSED"),
    (lambda h, c, n: h.gh.pulls[n].update(base="other"), "HOST_HEAD_MOVED"),
    (lambda h, c, n: h.gh.git("update-ref", f"refs/heads/asmh/{h.task}", h.main), "HOST_HEAD_MOVED"),
    (lambda h, c, n: setattr(h.gh, "protection", None), "HOST_PROTECTION"),
    (lambda h, c, n: setattr(h.gh, "down", True), "HOST_UNREACHABLE"),
])
def test_each_missing_condition_of_the_host_is_named_and_stops_the_merge(h, change, code):
    c, n = h.ready()
    assert h.codes(c) == []
    change(h, c, n)
    got = h.codes(c)
    assert code in got and set(got) <= set(HOST_REASONS), got
    h.gh.enforce = False                                    # the adapter's own check stops it, not only the host's
    h.merge(c)
    h.d.drain()
    assert h.state() != "CONFIRMED" and not h.merges() and h.gh.head("main") == h.main == h.repo.host.head("main")


@pytest.mark.parametrize("at,value,says", [
    (("required_status_checks", "strict"), False, "up to date"), (("required_status_checks", "strict"), None, "up to date"),
    (("required_pull_request_reviews", "require_code_owner_reviews"), False, "code owners"),
    (("required_pull_request_reviews", "required_approving_review_count"), 0, "no approval"),
    (("enforce_admins", "enabled"), False, "administrators"), (("enforce_admins", "enabled"), None, "administrators"),
    (("allow_force_pushes", "enabled"), True, "force pushes"), (("allow_deletions", "enabled"), None, "deleted"),
    (("required_linear_history", "enabled"), True, "linear")])
def test_a_protection_setting_that_is_off_or_not_stated_is_a_problem(h, at, value, says):
    assert h.adapter.branch_protection("main") == {"enabled": True, "problems": []}
    part = h.gh.protection[at[0]]
    part.pop(at[1]) if value is None else part.update({at[1]: value})
    (problem,) = h.adapter.branch_protection("main")["problems"]
    assert says in problem
    h.gh.protection = {"url": "nothing stated"}
    assert len(h.adapter.branch_protection("main")["problems"]) == 7


def test_a_strangers_review_neither_approves_nor_blocks(h):
    c, n = h.ready()
    h.gh.says(n, "passer-by", "CHANGES_REQUESTED")
    assert h.codes(c) == []
    h.gh.reviews.clear()
    h.gh.says(n, "passer-by")
    assert h.codes(c) == ["HOST_APPROVAL_MISSING"]


def test_a_candidate_never_changes_what_a_green_check_means(h):
    c = h.candidate({**A, ".github/workflows/tests.yml": "on: push\n"})
    with pytest.raises(PolicyDenied) as e:
        h.deliver(c)
    assert e.value.extensions["issues"][0].code == "HOST_AUTOMATION_CHANGED" and h.gh.head(f"asmh/{h.task}") is None


def test_the_hosts_automation_is_looked_at_again_before_the_merge(h, monkeypatch):
    """A pull request that got there another way (an older version of the harness, a push by hand) is stopped too."""
    with monkeypatch.context() as m:
        m.setattr(h.adapter, "_automation", lambda commit: [])
        c, _n = h.ready({**A, ".github/workflows/tests.yml": "on: push\n"})
    assert h.codes(c) == ["HOST_AUTOMATION_CHANGED"]
    h.merge(c)
    h.d.drain()
    assert h.state() != "CONFIRMED" and not h.merges()


def test_the_merge_itself_never_uses_an_answer_from_before(h):
    c, _n = h.ready()
    h.adapter.poll_s = 3600.0
    assert h.codes(c) == []
    h.gh.reviews.clear()
    assert h.codes(c) == []                                 # reused while the round only looks
    h.gh.enforce = False
    h.merge(c)
    h.d.drain()
    assert h.state() != "CONFIRMED" and not h.merges()


def test_a_candidates_own_codeowners_file_does_not_name_its_approver(h):
    c, n = h.ready({**A, ".github/CODEOWNERS": "* @rita\n"})
    h.gh.reviews.clear()
    h.gh.says(n, "rita")
    assert h.codes(c) == ["HOST_APPROVAL_MISSING"]
    h.gh.says(n, "olivia")
    assert h.codes(c) == []


def test_every_owned_part_needs_its_owner_and_a_team_is_asked_by_membership(h):
    c, n = h.ready({**A, "docs/use.md": "# use\n"})
    assert h.codes(c) == ["HOST_APPROVAL_MISSING"]
    h.gh.teams["acme/writers"] = {"rita"}
    h.gh.says(n, "rita")
    assert h.codes(c) == []


@pytest.mark.parametrize("owners", [None, {"CODEOWNERS": "* olivia\n"}, {"CODEOWNERS": "[ab].py @olivia\n"}])
def test_no_readable_code_owners_is_told_to_the_owner(tmp_path, owners):
    x = Host(tmp_path, owners)
    try:
        c, _n = x.ready()
        assert x.codes(c) == ["HOST_OWNERS_UNREADABLE"]
    finally:
        x.gh.close()


def test_somebody_elses_commit_on_the_task_branch_is_never_overwritten(h):
    c = h.candidate()
    h.deliver(c)
    other = h.gh.git("commit-tree", h.gh.git("rev-parse", f"{c}^{{tree}}"), "-p", c, stdin="by hand")
    h.gh.git("update-ref", f"refs/heads/asmh/{h.task}", other)
    with pytest.raises(Conflict, match="did not push"):
        h.deliver(h.candidate({**A, "x.txt": "x\n"}, branch="again"))
    assert h.gh.head(f"asmh/{h.task}") == other


def test_a_pull_request_opened_under_another_name_is_refused(h):
    h.adapter = h.make(config={"harness_login": "somebody"})
    with pytest.raises(Unavailable, match="the owner resolves it"):
        h.deliver(h.candidate())
    assert h.writes() == [("push", "CONFIRMED"), ("pull_request.open", "MISMATCH")] and len(h.gh.pulls) == 1


def test_a_person_closed_the_pull_request_and_the_next_candidate_gets_a_new_one(h):
    c, n = h.ready()
    h.gh.pulls[n]["state"] = "closed"
    with pytest.raises(PolicyDenied, match="said no"):
        h.deliver(c, evidence_ids=["evd_3"])
    n2 = h.deliver(h.candidate({**A, "x.txt": "x\n"}, branch="again"))["number"]
    assert n2 != n and h.gh.pulls[n2]["state"] == "open"


# ------------------------------------------------------------------------------------------ crash, lost answers, others' commits
@pytest.mark.parametrize("lost", [("POST", "/pulls$"), ("GET", "/pulls$")])
def test_a_lost_answer_while_opening_gives_one_pull_request(h, lost):
    c = h.candidate()
    with pytest.raises(Unavailable, match="push"):
        h.ask(c)
    h.d.drain()
    with pytest.raises(Unavailable, match="pull_request.open"):
        h.ask(c)
    h.gh.lose.append(lost)
    h.adapter = h.make()                                    # a restart: nothing is known but the records
    h.start()
    h.d.drain()
    for _ in range(3):                                      # the listing before the opening was lost: nothing was opened, which is seen twice
        h.now += 61
        h.rec.reconcile_pending()
    assert not h.gh.lose and h.deliver(c)["number"] in h.gh.pulls and len(h.gh.pulls) == 1
    assert [s for o, s in h.writes() if o != "push"] == (["CONFIRMED"] if lost[0] == "POST" else ["ABORTED", "CONFIRMED"])


def test_a_stop_between_push_and_record_goes_on_with_the_pushed_branch(h, monkeypatch):
    c = h.candidate()
    real = h.engine.put_record

    def stop(kind, rid, data, **kw):
        if data.get("commit"):
            raise RuntimeError("killed")
        return real(kind, rid, data, **kw)
    monkeypatch.setattr(h.engine, "put_record", stop)
    with pytest.raises(RuntimeError):
        h.deliver(c)
    monkeypatch.undo()
    assert h.gh.head(f"asmh/{h.task}") == c
    assert h.deliver(c)["commit"] == c and h.record()["writing"] is None and h.writes()[0] == ("push", "CONFIRMED")


def test_a_merge_whose_answer_was_lost_is_found_by_its_trailer_and_never_repeated(h):
    c, _n = h.ready()
    h.gh.lose.append(("PUT", "/merge$"))
    h.merge(c)
    h.d.drain()                                             # UNKNOWN, then the reconciler looks
    assert h.state() == "CONFIRMED" and len(h.merges()) == 1
    mc = h.gh.head("main")
    assert h.repo.host.head("main") == mc and h.source.log.find(REPO, "main", mc)


@pytest.mark.parametrize("where", ["record", "update_branch"])
def test_a_stop_between_the_hosts_merge_and_the_mirror_is_finished_by_the_reconciler(h, monkeypatch, where):
    c, _n = h.ready()

    def stop(*_a, **_k):
        raise RuntimeError("killed")
    if where == "record":
        monkeypatch.setattr(type(h.source.log), "record", stop)
    else:
        monkeypatch.setattr(type(h.repo.host), "update_branch", stop)
    b = h.merge(c)
    with h.store.read() as u:
        intent = thaw(u.projections.get("side_effect_intent", b).data)
    with pytest.raises(RuntimeError):
        h.adapter.perform(intent, idempotency_key=b)
    monkeypatch.undo()
    assert h.repo.host.head("main") == h.main != h.gh.head("main")
    seen, said = h.make().observe(intent)
    assert seen == "PRESENT" and h.repo.host.head("main") == said["merge_commit"] == h.gh.head("main")
    assert len(h.source.log.find(REPO, "main", said["merge_commit"])) == 1


def test_a_merge_the_host_refused_is_absent_and_the_intent_ends_so_that_a_new_one_can_be_made(h):
    c, _n = h.ready()
    h.gh.protection["required_status_checks"]["contexts"].append("other")       # the host asks for more than the harness knows of
    h.merge(c)
    h.d.drain()
    assert h.state() == "UNKNOWN"
    for _ in range(3):
        h.now += 121
        h.rec.reconcile_pending()
    assert h.state() == "ABORTED" and h.gh.head("main") == h.main


@pytest.mark.parametrize("how", ["by hand", "other tree"])
def test_a_merge_that_is_not_the_authorised_one_is_different_and_never_enters_the_mirror(h, how):
    c, n = h.ready()
    b = h.merge(c)
    with h.store.read() as u:
        intent = thaw(u.projections.get("side_effect_intent", b).data)
    if how == "by hand":
        h.gh._merge(n, {"sha": c, "commit_title": "Merge", "commit_message": "by hand"})
    else:                                                   # the trailer alone proves nothing
        mc = h.gh.git("commit-tree", h.gh.git("rev-parse", f"{h.main}^{{tree}}"), "-p", h.main, "-p", c, stdin=f"Merge\n\n{TRAILER}: {b}\n")
        h.gh.git("update-ref", "refs/heads/main", mc)
    assert h.adapter.observe(intent)[0] == "DIFFERENT" and h.repo.host.head("main") == h.main


def test_a_target_that_moved_on_the_host_waits_for_a_new_verification_and_refresh_brings_it_in(h):
    c, _n = h.ready()
    out = h.gh.git("commit-tree", h.gh.git("rev-parse", f"{h.main}^{{tree}}"), "-p", h.main, stdin="hotfix")
    h.gh.git("update-ref", "refs/heads/main", out)
    assert h.codes(c) == ["HOST_BEHIND"]
    assert h.adapter.refresh()["action"] == "OUTSIDE_COMMITS" and h.repo.host.head("main") == out
    assert h.adapter.refresh()["action"] == "CURRENT"
    assert h.codes(c) == ["HOST_BEHIND"]                     # the candidate itself has to be brought up to date
    h.gh.git("update-ref", "refs/heads/main", h.main)
    assert h.adapter.refresh()["action"] == "REWRITTEN" and h.repo.host.head("main") == out


class Second:
    """A second builder's candidate, made before the first one's merge, and the merge commit that its integration verification ran on."""

    def __init__(self, h, files=None):
        self.h, self.c = h, h.candidate(files or {**A, "second.txt": "2\n"}, branch="second")
        self.first, self.task = h.ready({"first.txt": "1\n"})[0], None
        h.merge(self.first)
        h.d.drain()
        assert h.state() == "CONFIRMED" and not h.repo.host.is_ancestor(h.repo.host.head("main"), self.c)
        h.task = new_id("tsk")

    def integrated(self, tree=None, parents=None):
        host = self.h.repo.host
        main = host.head("main")
        return host.commit_tree(tree or host.merge_tree(main, self.c).tree, parents or [main, self.c], "prospective merge\n")


def test_two_builders_at_once_the_second_is_merged_as_it_was_tested_without_a_new_build(h):
    two = Second(h)
    h.deliver(two.c)
    assert "HOST_BEHIND" in h.codes(two.c)                   # the candidate alone was never tested with the first one's work
    m, main = two.integrated(), h.repo.host.head("main")
    n = h.deliver(two.c, integrated=m)["number"]
    assert len(h.gh.pulls) == 2 and h.gh.head(f"asmh/{h.task}") == m and two.c in h.gh.pulls[n]["body"] and m in h.gh.pulls[n]["body"]
    h.gh.check(two.c)
    h.gh.says(n, "olivia", sha=two.c)
    # the check counts for what is merged; the approval holds, because the host carries it over to the same change on a newer main
    assert h.codes(two.c) == ["HOST_CHECK_WAITING"]
    h.gh.check(m)
    assert h.codes(two.c) == []
    h.merge(two.c)
    h.d.drain()
    mc = h.repo.host.head("main")
    assert [r["commit_id"] for r in h.gh._reviews(n)] == [m]
    assert h.state() == "CONFIRMED" and h.repo.host.parents_of(mc) == [main, m] and h.repo.host.tree_of(mc) == h.repo.host.tree_of(m)
    assert {"first.txt", "second.txt"} <= set(h.repo.host.tree_paths(mc)) and h.gh.head("main") == mc


def test_an_approval_is_not_carried_over_to_another_change(h):
    first = h.candidate({**A, "second.txt": "2\n"}, branch="first-try")
    n = h.deliver(first)["number"]
    h.gh.says(n, "olivia")
    h.gh.check(first)
    assert h.codes(first) == []
    host = h.repo.host
    more = host.commit_tree(host.tree_of(h.candidate({**A, "second.txt": "2\n", "third.txt": "3\n"}, branch="more")), [first], "one more file\n")
    assert h.deliver(more)["number"] == n
    h.gh.check(more)
    assert h.codes(more) == ["HOST_APPROVAL_MISSING"]


def test_a_lost_answer_of_such_a_merge_is_found_again(h):
    two = Second(h)
    m = two.integrated()
    n = h.deliver(two.c, integrated=m)["number"]
    h.gh.check(m)
    h.gh.says(n, "olivia")
    h.gh.lose.append(("PUT", "/merge$"))
    h.merge(two.c)
    h.d.drain()
    assert h.state() == "CONFIRMED" and len(h.merges()) == 2


@pytest.mark.parametrize("wrong", ["other tree", "other order", "other candidate", "old target"])
def test_only_the_merge_that_git_itself_makes_of_the_candidate_stands_for_it(h, wrong):
    two, host = Second(h), h.repo.host
    main = host.head("main")
    m = {"other tree": lambda: two.integrated(tree=host.tree_of(main)), "other order": lambda: two.integrated(parents=[two.c, main]),
         "other candidate": lambda: two.integrated(parents=[main, two.first]), "old target": lambda: two.integrated(parents=[h.main, two.c])}[wrong]()
    with pytest.raises(Conflict, match="is not the merge of candidate"):
        h.deliver(two.c, integrated=m)
    assert h.gh.head(f"asmh/{h.task}") is None
    # the same commit merged on the host under the harness's trailer is not the authorised merge either
    b = h.merge(two.c)
    with h.store.read() as u:
        intent = thaw(u.projections.get("side_effect_intent", b).data)
    h.gh.git("fetch", str(host.repo), m, two.integrated())
    mc = h.gh.git("commit-tree", intent["params"]["tree"], "-p", main, "-p", m, stdin=f"Merge\n\n{TRAILER}: {b}\n")
    h.gh.git("update-ref", "refs/heads/main", mc)
    assert h.adapter.observe(intent)[0] == "DIFFERENT" and host.head("main") == main


def test_when_the_target_moves_again_the_next_merge_commit_replaces_the_first_and_is_approved_anew(h):
    two = Second(h)
    m = two.integrated()
    n = h.deliver(two.c, integrated=m)["number"]
    h.gh.check(m)
    h.gh.says(n, "olivia")
    main = h.gh.head("main")
    out = h.gh.git("commit-tree", h.gh.git("rev-parse", f"{main}^{{tree}}"), "-p", main, stdin="hotfix")
    h.gh.git("update-ref", "refs/heads/main", out)
    h.adapter.refresh()
    assert h.codes(two.c) == ["HOST_BEHIND"]
    m2 = two.integrated()
    assert m2 != m and h.deliver(two.c, integrated=m2)["number"] == n and h.gh.head(f"asmh/{h.task}") == m2
    assert h.codes(two.c) == ["HOST_CHECK_WAITING", "HOST_APPROVAL_MISSING"]


def test_a_persons_no_stands_for_the_candidate_whatever_it_is_merged_onto(h):
    two = Second(h)
    n = h.deliver(two.c, integrated=two.integrated())["number"]
    h.gh.pulls[n]["state"] = "closed"
    main = h.gh.head("main")
    h.gh.git("update-ref", "refs/heads/main", h.gh.git("commit-tree", h.gh.git("rev-parse", f"{main}^{{tree}}"), "-p", main, stdin="hotfix"))
    h.adapter.refresh()
    with pytest.raises(PolicyDenied, match="said no"):
        h.deliver(two.c, integrated=two.integrated())
    assert len(h.gh.pulls) == 2


def test_a_candidate_that_is_up_to_date_is_shown_as_it_is(h):
    c = h.candidate()
    m = h.repo.host.commit_tree(h.repo.host.tree_of(c), [h.main, c], "prospective merge\n")
    assert h.deliver(c, integrated=m)["commit"] == c == h.gh.head(f"asmh/{h.task}")


def test_refresh_leaves_a_merge_that_is_being_settled_to_its_intent(h):
    c, _n = h.ready()
    h.merge(c)
    assert h.adapter.refresh()["action"] == "WAITING"


# ------------------------------------------------------------------------------------------ client, tokens, code owners
def test_the_credential_goes_to_one_origin_only():
    for bad in ("http://api.github.com", "https://u:p@api.github.com", "https://api.github.com?x=1", "ftp://x"):
        with pytest.raises(ValidationError):
            checked_origin(bad)
    assert checked_origin("https://api.github.com/") == "https://api.github.com"


def test_no_connection_is_an_outage_that_names_its_cause():
    with socket.socket() as s:                              # a port that nobody listens on
        s.bind(("127.0.0.1", 0))
        with pytest.raises(Outage, match=r"no answer of the host to GET /app \(URLError: ConnectionRefusedError\)"):
            RestClient(f"http://127.0.0.1:{s.getsockname()[1]}", lambda: "tok", timeout_s=5).get("/app")


def test_app_tokens_are_signed_reused_and_renewed_and_the_key_file_is_closed(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from asmh.api import github_rest as G
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    f = tmp_path / "app.pem"
    f.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    f.chmod(0o600)
    now, asked = [1_800_000_000.0], []

    def once(self, method, path, body, query):
        asked.append((path, body, self._token()))
        return G.Answer(201, {"token": f"t{len(asked)}", "expires_at": "2027-01-15T09:00:00Z"})      # an hour after now
    monkeypatch.setattr(G.RestClient, "_once", once)
    t = AppTokens("https://api.github.com", app_id="1", installation_id="2", repository=REPO, key_file=f, clock=lambda: now[0])
    assert t() == t() == "t1" and asked[0][:2] == ("/app/installations/2/access_tokens", {"repositories": ["shop"]})
    head, body, sig = asked[0][2].split(".")
    assert _verified(key.public_key(), f"{head}.{body}", sig)["iss"] == "1"
    now[0] += 3400
    assert t() == "t2"
    t.renew()
    assert t() == "t3"
    f.chmod(0o644)
    t.renew()
    with pytest.raises(PolicyDenied, match="chmod 600"):
        t()
    f.unlink()
    with pytest.raises(Unavailable):
        t()


def _verified(public, signed, sig):
    import base64
    import json
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    def raw(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    public.verify(raw(sig), signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    return json.loads(raw(signed.split(".")[1]))


def test_a_listing_is_read_to_its_end(h):
    c, _n = h.ready()
    for i in range(130):
        h.gh.check(c, name=f"other-{i}")
    h.gh.check(c, "failure")                                # on the second page
    assert h.codes(c) == ["HOST_CHECK_FAILED"]


@pytest.mark.parametrize("pattern,yes,no", [
    ("*", ["a", "a/b.py"], []), ("*.js", ["x.js", "a/b.js"], ["x.jsx"]), ("/build/logs/", ["build/logs/a", "build/logs/a/b"], ["build/logs", "x/build/logs/a"]),
    ("docs/*", ["docs/a.md"], ["docs/a/b.md", "x/docs/a.md"]), ("apps/", ["apps/a", "x/apps/a/b"], ["apps"]), ("**/logs", ["a/logs/x", "logs/x"], ["logsx/a"]),
    ("/apps/github", ["apps/github", "apps/github/x"], ["apps/githubx", "x/apps/github"]), ("/a/**/z.py", ["a/z.py", "a/b/c/z.py"], ["z.py"])])
def test_code_owner_patterns_mean_what_the_host_documents(pattern, yes, no):
    assert [p for p in yes if not code_owners.matches(pattern, p)] == [] == [p for p in no if code_owners.matches(pattern, p)]


def test_the_last_matching_line_wins_and_one_without_owners_frees_the_path():
    o = code_owners.parse("* @a  # all\n/docs/ @b @o/t\n/docs/free\nmy\\ file @c\n# x\n")
    assert not o.problems and [o.owners_of(p) for p in ("x", "docs/y", "docs/free", "my file")] == [("@a",), ("@b", "@o/t"), (), ("@c",)]
    assert set(o.wanted(["x", "docs/free", "z"])) == {o.rules[0]}


@pytest.mark.parametrize("odd", ["\u2028", "\x0b", "\x0c", "\x85", "\u00a0", "\ufeff", "\u200b"])
def test_a_character_that_only_some_programs_read_as_a_line_end_is_told_and_makes_no_rule(odd):
    """Known mistakes, kind 65: the host ends a line at \\n only. Python's splitlines() would make a rule of its own from the second half."""
    o = code_owners.parse(f"* @a{odd}/docs/ @b\r\n/src/ @c\r\n# a note{odd}* @d\n")
    assert [r.pattern for r in o.rules] == ["/src/"] and len(o.problems) == 1 and "line 1" in o.problems[0]


def test_a_check_for_the_stand_in_itself_it_refuses_what_the_host_refuses(h):
    c = h.candidate()
    n = h.deliver(c)["number"]
    assert h.gh._merge(n, {"sha": c, "commit_title": "t", "commit_message": "m"})[0] == 405
