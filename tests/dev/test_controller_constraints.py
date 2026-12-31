"""The accepted constraints of a merge tree, evaluated and signed by the verification controller's service (asmh/verify/controller_constraints.py;
FR-RQ-09, FR-VR-11): before, a plane with that service merged no task with an accepted constraint, because nothing signed its evaluation.

Trusts: the owner's and the QA person's signatures under the service's own register, its ledger, and git over the commits that were handed over.
Probes: every argument with a false value, a constraint that is hidden, reworded, older or never signed, a check about another tree, a candidate that
breaks a rule and is presented as good."""
from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id, record_digest
from asmh.evals import approval_review as AR
from asmh.req import api as RQ
from asmh.security import zones
from asmh.verify.api import RemotePublisher
from asmh.verify.controller_constraints import accepted_constraints
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key
from tests.dev.test_controller_service import NOW, OBLIGATIONS, PRJ, TASKS, zone  # noqa: F401 (fixture)

TASK = next(iter(TASKS))
OWNER = "olivia-owner"
GONE = new_id("tsk")


def constraint(statement="Product code never imports pickle.", *, version=1, cid=None, project=PRJ, **over):
    c = {"id": cid or new_id("con"), "version": version, "project_id": project, "statement": statement, "priority": "MANDATORY", "source_kind": "REQUIREMENT",
         "created_at": NOW, "created_by": {"id": "tsk_writer", "kind": "agent_role"}, "check_kind": "RULE", "evidence_type": "SOURCE",
         "checker": {"name": "import_check", "params": {"module": "pickle"}}, "data_class": "SPEC", "applies_to": []}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def signed(about, sid, content, binds, *, role="owner", verdict="APPROVE", key=None, project=PRJ, **approval):
    """{packet, signed} of an approval review, as the runner writes the packet and tools/reviewer_cli.py signs it."""
    aid = new_id("apr")
    a = {"id": aid, "kind": "REVIEW", "project_id": project, "subject": {"type": about, "id": sid}, "binds": binds, "binds_digest": record_digest(binds),
         "required_role": role, "required_acknowledgements": [], **approval}
    packet = {"format": AR.PACKET_FORMAT, "effect": "", "project_id": project, "approval_id": aid, "binds_digest": record_digest(binds), "approval": a,
              "content": content, "related": {}}
    entry, cred, _path = key or owner_key()
    body = AR.decision_body(packet, verdict, identity=cred.identity, role=entry["role"], key_id=cred.key_id, reviewed_at="2026-12-20T00:00:00Z")
    return {"packet": {k: v for k, v in packet.items() if k != "related"}, "signed": AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))}


def accepted(*versions, **kw):
    c = versions[-1]
    content = {f"record:constraint/{c['id']}": {"constraint_id": c["id"], "versions": {str(v["version"]): {"constraint": v, "status": "PROPOSED"} for v in versions}}}
    return signed("constraint", c["id"], content, {"artifact_digests": [record_digest({"constraint": c})]}, project=c["project_id"], **kw)


def checked(c, tree, commit, target, verdict="APPROVE", *, project=PRJ, edit=None):
    rid = new_id("art")
    about = {"constraint": f"{c['id']}@{c['version']}", "statement": c["statement"], "tree": tree, "commit": commit, "target": target, "project_id": project, **(edit or {})}
    return signed("constraint_check", rid, {f"record:constraint_check_request/{rid}": about}, {"artifact_digests": [record_digest(about)]}, role="reviewer",
                  verdict=verdict, project=project)


@pytest.fixture
def asked(zone, tmp_path):  # noqa: F811
    """asked(constraints, ...) -> the evidence record that the service signed for the merge of a candidate, or its refusal. What a control plane says
    comes from its own evaluation of the same tree; ``lies`` changes any of it."""
    from asmh.thread.api import EvidenceStore
    SA.keep_shown(zone.service, SA.requirement(TVS.REQ), obligations=OBLIGATIONS)
    kept = EvidenceStore(tmp_path / "evidence.sqlite", zone.sz.verifier, project_id=PRJ)
    shown_tasks = {"now": TASKS}
    publisher = RemotePublisher(zone.service, kept, PRJ, lambda: NOW, Z.BUNDLE, "0.1.0", tasks_of=lambda _project: shown_tasks["now"])
    environment = record_digest(environment_identity(zone.service.executor, DEFAULT_LOCKFILE, lambda: verification_config("0.1.0")))
    repo, target = TVS.make_repo(tmp_path / "r", TVS.GOOD)
    made = {}

    def candidate(extra, message="a store"):
        key = json.dumps([extra, message], sort_keys=True)
        if key not in made:
            TVS.git(repo, "checkout", "-q", "-b", f"c{len(made)}", target)
            for name, text in extra.items():
                (repo / name).parent.mkdir(parents=True, exist_ok=True)
                (repo / name).write_text(text)
            TVS.git(repo, "add", "-A")
            TVS.git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", message)
            commit = TVS.git(repo, "rev-parse", "HEAD")
            made[key] = commit, TVS.git(repo, "merge-tree", "--write-tree", target, commit).splitlines()[0]
        return made[key]

    def ask(constraints, *, extra=None, message="a store", onto=None, shown=None, checks=(), commands=(), tasks=TASKS, over=None, **lies):
        """``onto``: another target revision than the one that the candidate began from. ``over``: the tool calls that the control plane says it evaluated."""
        shown_tasks["now"], target = tasks, onto or ask.target
        commit, tree = candidate(extra or {"calc/store.py": "import json\n"}, message)
        checks = [f(tree, commit, target) for f in checks]
        root = tmp_path / f"t{new_id('art')}"
        root.mkdir()
        TVS.git(repo, "--work-tree", str(root), "checkout", "-q", tree, "--", ".")
        TVS.git(repo, "read-tree", "HEAD")
        calls = {"runs": ["run_a"], "commands": [{"seq": n, "argv": list(a)} for n, a in enumerate(commands, 1)], "network": []}
        evidence = RQ.checked_evidence(repo, target=target, tree=tree, commit=commit, files=RQ.tree_texts(root), **calls)
        recorded = {c["packet"]["content"][next(iter(c["packet"]["content"]))]["constraint"]: {
            "verdict": "PASS" if c["signed"]["body"]["verdict"] == "APPROVE" else "FAIL", "ref": f"check by {OWNER}"} for c in checks}
        mine = sorted(constraints, key=lambda c: (c["id"], c["version"]))
        said = RQ.constraint_statement(RQ.constraint_evaluation(mine, evidence, recorded), mine, task=TASK, commit=commit, tree=tree, target=target, calls=RQ.constraint_calls(**(over or calls))) if mine else {}
        eid = publisher.publish_constraints(**{
            "repo": repo, "commit": commit, "target": target, "tree": tree, "task": TASK, "accepted": [accepted(c) for c in constraints] if shown is None else shown,
            "checks": checks, "evaluated": [f"{c['id']}@{c['version']}" for c in mine], "calls": calls,
            "said": {k: said.get(k) for k in ("outcome", "suite", "details")}, "environment_digest": environment, "native": None, **lies})
        return kept.get(eid)
    ask.repo, ask.target, ask.candidate, ask.publisher, ask.environment = repo, target, candidate, publisher, environment
    return ask


def signatures(zone):  # noqa: F811
    return zone.cz.report()["signatures"]["by_signer"]


def lines(zone, kind):  # noqa: F811
    return [e for e in zone.controller.entries(PRJ) if e["kind"] == kind]


def test_the_service_evaluates_and_signs_a_constraint_itself(zone, asked):  # noqa: F811
    c = constraint()
    good = asked([c])
    commit, tree = asked.candidate({"calc/store.py": "import json\n"})
    assert good["scope"] == "CONSTRAINTS" and good["result"]["outcome"] == "PASS" and good["subject"] == {
        "source_commit": commit, "artifact_digests": [record_digest({"git_tree": tree})]}
    assert good["environment_digest"] == asked.environment and good["policy_bundle"] == Z.BUNDLE
    assert asked.target in good["result"]["details"] and "as the control plane's log has them" in good["result"]["details"]      # what it did not establish itself
    bad = asked([c], extra={"calc/store.py": "import pickle\n"})
    assert bad["result"]["outcome"] == "FAIL" and signatures(zone) == 2
    assert [(e["outcome"], e["candidate"]) for e in lines(zone, "CONSTRAINTS")] == [("PASS", commit), ("FAIL", bad["subject"]["source_commit"])]
    (line,) = lines(zone, "CONSTRAINT")                                       # taken once
    assert line["person"] == OWNER and line["constraint"] == f"{c['id']}@1"


def test_a_failing_candidate_is_not_signed_as_good(zone, asked):  # noqa: F811
    c = constraint()
    good = asked([c])
    said = {"outcome": "PASS", "suite": {"suite_id": good["test_suite"]["suite_id"], "digest": good["test_suite"]["digest"]}, "details": "[]"}
    with pytest.raises(PolicyDenied, match="this service finds FAIL"):
        asked([c], extra={"calc/store.py": "import pickle\n"}, said=said)
    other_tree = asked.candidate({"calc/store.py": "import json\n"})[1]
    with pytest.raises(PolicyDenied, match="is the tree .* here, not"):       # the good tree under the bad candidate's name
        asked([c], extra={"calc/store.py": "import pickle\n"}, tree=other_tree)
    bad = asked.candidate({"calc/store.py": "import pickle\n"})[0]
    with pytest.raises(PolicyDenied, match="holds the candidate .* already"):                   # nothing would be changed by it
        asked([c], extra={"calc/store.py": "import pickle\n"}, target=bad)
    assert signatures(zone) == 1


def test_only_what_the_owner_signed_is_an_accepted_constraint(zone, asked):  # noqa: F811
    c, stranger = constraint(), owner_key("someone-else")
    for shown, why in (
            ([accepted(c, key=stranger)], "does not count"), ([accepted(c, verdict="DENY")], "does not accept"),
            ([{**accepted(c), "signed": accepted(constraint())["signed"]}], "answers another packet"),
            ([accepted(c, kind="ESCALATION")], "another approval"), ([accepted(c, required_role="reviewer")], "another approval"),
            ([signed("constraint", c["id"], accepted(c)["packet"]["content"], {"artifact_digests": ["sha256:" + "0" * 64]})], "does not accept"),
            ([], "no constraints that the owner's signature accepted")):
        with pytest.raises(PolicyDenied, match=why):
            asked([c], shown=shown)
    foreign = constraint(project=new_id("prj"))
    with pytest.raises(PolicyDenied, match="another approval"):
        asked([foreign])
    assert signatures(zone) == 0 and not lines(zone, "CONSTRAINT")


def test_an_accepted_constraint_is_never_forgotten_or_reworded(zone, asked):  # noqa: F811
    c, other = constraint(), constraint("Product code never imports marshal.", checker={"name": "import_check", "params": {"module": "marshal"}})
    asked([c, other])
    with pytest.raises(PolicyDenied, match="were accepted and are not shown"):
        asked([c])
    with pytest.raises(PolicyDenied, match="apply to this task and were not evaluated"):
        asked([c], shown=[accepted(c), accepted(other)])
    reworded = {**c, "checker": {"name": "import_check", "params": {"module": "nothing"}}}
    with pytest.raises(PolicyDenied, match="accepted with other words"):
        asked([reworded, other])
    second = {**reworded, "version": 2}
    assert asked([second, other], shown=[accepted(c, second), accepted(other)])["result"]["outcome"] == "PASS"          # the owner signed a new version
    with pytest.raises(PolicyDenied, match="were accepted and are not shown"):                                    # the old one does not come back
        asked([c, other])
    assert len(lines(zone, "CONSTRAINT")) == 3


def test_a_constraint_stays_in_force_when_its_owners_key_is_revoked(zone, asked, monkeypatch):  # noqa: F811
    c = constraint()
    asked([c])
    gone = {**zones.revocations(zone.controller._now()), "keys": {owner_key()[0]["key_id"]: NOW}}
    monkeypatch.setattr(zones, "revocations", lambda _doc: gone)
    session = SimpleNamespace(service=zone.controller, project=PRJ, id="s", scope_lock=threading.Lock())
    assert list(accepted_constraints(session, [accepted(c)])) == [f"{c['id']}@1"]
    with pytest.raises(PolicyDenied, match="does not count"):
        accepted_constraints(session, [accepted(c), accepted(constraint())])


def test_a_constraint_of_another_task_need_not_be_evaluated(asked):
    mine, other = constraint(), constraint("Only the store task uses json.", applies_to=[{"id": GONE, "version": 1}])
    tasks = {**TASKS, GONE: {"kind": "IMPLEMENTATION", "acceptance_criteria_refs": [], "depends_on": []}}
    got = asked([mine], shown=[accepted(mine), accepted(other)], tasks=tasks)["result"]
    assert got["outcome"] == "PASS" and f"as the control plane cut the build: {other['id']}@1;" in got["details"]


@pytest.mark.parametrize("scope", [[TVS.REQ, 1], [TVS.C1, 1], [TASK, 1], [TVS.REQ, 7], [GONE, 1]])
def test_a_constraint_of_this_task_or_of_nothing_that_exists_must_be_evaluated(asked, scope):
    mine, c = constraint(), constraint("Never marshal.", applies_to=[{"id": scope[0], "version": scope[1]}])
    with pytest.raises(PolicyDenied, match="apply to this task and were not evaluated"):
        asked([mine], shown=[accepted(mine), accepted(c)])


def test_a_persons_check_counts_with_their_signature_for_this_tree(zone, asked):  # noqa: F811
    c = constraint("Names of public functions are plain English.", check_kind="MANUAL", checker=None)
    nobody = asked([c])                                                       # nobody checked it: signed as undecided, which is no pass
    assert nobody["result"]["outcome"] == "UNVERIFIABLE" and signatures(zone) == 1
    for edit, why in (({"tree": "0" * 40}, "another tree, commit, target or text"), ({"commit": "0" * 40}, "another tree, commit, target or text"),
                      ({"target": "0" * 40}, "another tree, commit, target or text"),
                      ({"statement": "Names are short."}, "another tree, commit, target or text"), ({"constraint": f"{new_id('con')}@1"}, "no person decides")):
        with pytest.raises(PolicyDenied, match=why):
            asked([c], checks=[lambda *of, edit=edit: checked(c, *of, edit=edit)], said={}, evaluated=[f"{c['id']}@1"])
    assert signatures(zone) == 1
    assert asked([c], checks=[lambda *of: checked(c, *of)])["result"]["outcome"] == "PASS"
    no = asked([c], extra={"calc/x.py": "def blorb():\n    pass\n"}, checks=[lambda *of: checked(c, *of, "DENY")])
    assert no["result"]["outcome"] == "FAIL"


def test_a_persons_check_never_replaces_a_rule(asked):
    c = constraint()
    with pytest.raises(PolicyDenied, match="no person decides"):
        asked([c], checks=[lambda *of: checked(c, *of)])


def test_the_tool_calls_are_named_as_the_control_planes_word(zone, asked):  # noqa: F811
    c = constraint("The builder never calls curl.", evidence_type="TRAJECTORY", checker={"name": "command_presence", "params": {"command": "curl", "present": False}})
    got = asked([c], commands=[["python", "-m", "pytest"]])
    assert got["result"]["outcome"] == "PASS" and "1 commands of 1 runs, sha256:" in got["result"]["details"]
    assert asked([c], extra={"calc/y.py": "Y = 1\n"}, commands=[["curl", "http://x"]])["result"]["outcome"] == "FAIL"


def test_the_signed_evaluation_is_of_the_runs_and_their_tool_calls(asked):
    """The external reviewer's later item of 29 December 2026: the same constraints, commit and tree after other tool calls are another evaluation."""
    c = constraint()
    none, one = asked([c]), asked([c], commands=[["pytest", "-q"]])
    assert none["result"]["outcome"] == one["result"]["outcome"] == "PASS" and none["subject"] == one["subject"]
    assert none["test_suite"]["digest"] != one["test_suite"]["digest"] == asked([c], commands=[["pytest", "-q"]])["test_suite"]["digest"]
    with pytest.raises(PolicyDenied, match="this service finds PASS"):                     # evidence over other calls than the ones it is shown
        asked([c], commands=[["pytest", "-q"]], over={"runs": ["run_a"], "commands": [], "network": []})


def test_no_evidence_without_the_owners_scope(zone, asked):  # noqa: F811
    session = next(iter(zone.controller._live.values()))
    session.protocol, protocol = None, session.protocol
    with pytest.raises(PolicyDenied, match="no execution scope that an owner signed"):
        asked([constraint()])
    session.protocol = protocol
    assert asked([constraint()])["result"]["outcome"] == "PASS"



# ------------------------------------------------------------------------------------------- the tree of a later commit (R31 P13-c)
@pytest.fixture
def ships(asked):
    """ships(constraints, later=...) -> the record about a commit that ships the merge of a good candidate with the later files ``later``."""
    git = lambda *a: TVS.git(asked.repo, "-c", "user.name=b", "-c", "user.email=b@x", *a)  # noqa: E731
    commit, own = asked.candidate({"calc/store.py": "import json\n"})

    def made(later=None, *, first=None, merged=None):
        """(the commit that ships, its tree): the merge into the target, and one more commit on it."""
        merge = git("commit-tree", merged or own, "-p", first or asked.target, "-p", commit, "-m", "merge")
        git("checkout", "-q", "--detach", merge)
        for name, text in (later or {"calc/later.py": "import os\n"}).items():
            (asked.repo / name).write_text(text)
        git("add", "-A")
        git("commit", "-q", "-m", "a later change")
        return git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")

    def ask(constraints, later=None, *, ship=None, checks=(), plain=False, **lies):
        shipped, tree = ship or made(later)
        files = {n: git("show", f"{tree}:{n}") + "\n" for n in git("ls-tree", "-r", "--name-only", tree).splitlines()}
        calls = {"runs": ["run_a"], "commands": [], "network": []}
        evidence = RQ.checked_evidence(asked.repo, target=asked.target, tree=own, commit=commit, files=files, on=tree, **calls)
        mine = sorted(constraints, key=lambda c: c["id"])
        said = RQ.constraint_statement(RQ.constraint_evaluation(mine, evidence, {}), mine, task=TASK, commit=commit, tree=tree, target=asked.target, calls=RQ.constraint_calls(**calls),
                                       shipped=None if plain else shipped)
        eid = asked.publisher.publish_constraints(**{
            "repo": asked.repo, "commit": commit, "target": asked.target, "tree": tree, "shipped": shipped, "task": TASK, "accepted": [accepted(c) for c in constraints],
            "checks": checks, "evaluated": [f"{c['id']}@1" for c in mine], "calls": calls, "said": {k: said[k] for k in ("outcome", "suite", "details")},
            "environment_digest": asked.environment, "native": None, **lies})
        return asked.publisher.store.get(eid), shipped, tree
    ask.made, ask.commit, ask.own, ask.git = made, commit, own, git
    return ask


def test_the_tree_that_ships_is_evaluated_for_a_change_merged_before(zone, ships):  # noqa: F811
    """The later commit brings what the constraint of the earlier task forbids: the merge was good, what ships is not. The record says what it is."""
    c = constraint()
    good, shipped, tree = ships([c])
    assert good["result"]["outcome"] == "PASS" and good["subject"] == {"source_commit": ships.commit, "artifact_digests": [record_digest({"git_tree": tree})]}
    assert good["test_suite"]["suite_id"] == "asmh-constraints-shipped"
    assert f"as the later commit {shipped} ships it, which is no evidence for a merge" in good["result"]["details"]
    bad, *_ = ships([c], {"calc/later.py": "import pickle\n"})
    assert bad["result"]["outcome"] == "FAIL"
    assert [(e["outcome"], e["shipped"] == shipped) for e in lines(zone, "CONSTRAINTS")] == [("PASS", True), ("FAIL", False)]


def test_nobody_chooses_the_target_or_the_commit_that_ships(zone, ships, asked):  # noqa: F811
    c = constraint()
    elsewhere = ships.git("commit-tree", f"{asked.target}^{{tree}}", "-m", "another start")
    beside = ships.git("commit-tree", f"{asked.target}^{{tree}}", "-p", asked.target, "-m", "a later target")
    tree_of = lambda x: (x, ships.git("rev-parse", f"{x}^{{tree}}"))  # noqa: E731
    for ship in (ships.made(first=elsewhere), ships.made(first=beside),        # the same tree, merged into another commit than the target that is named
                 ships.made(merged=ships.git("rev-parse", f"{asked.target}^{{tree}}")),       # a merge that left the change out
                 tree_of(asked.target),                                        # the target alone
                 tree_of(ships.git("commit-tree", ships.made()[1], "-p", beside, "-p", ships.made()[0], "-m", "turned around"))):    # only by its second parent
        with pytest.raises(PolicyDenied, match="no merge into .* is in the history of"):
            ships([c], ship=ship)
    shipped, tree = ships.made()
    with pytest.raises(PolicyDenied, match="holds the tree"):
        ships([c], ship=(shipped, ships.own))
    for false in ("0" * 40, "HEAD", ""):
        with pytest.raises((ValidationError, PolicyDenied, Unavailable), match="commit"):
            ships([c], ship=(shipped, tree), shipped=false)
    assert not lines(zone, "CONSTRAINTS")


def test_what_ships_never_answers_for_a_merge_and_a_merge_not_for_what_ships(ships):
    """The other tree without `shipped`, and the statement of a merge with it: both are refused."""
    c = constraint()
    with pytest.raises(PolicyDenied, match="merged into .* is the tree"):
        ships([c], shipped=None)
    with pytest.raises(PolicyDenied, match="with other results than the control plane"):
        ships([c], plain=True)


def test_the_evidence_of_a_merge_is_worded_as_before(zone, asked):  # noqa: F811
    """Without `shipped` nothing of the signed text, the suite, the key or the ledger line is new."""
    c = constraint()
    got = asked([c])
    (line,), (signed_line,) = lines(zone, "CONSTRAINTS"), [e for e in lines(zone, "EVIDENCE")]
    commit, tree = asked.candidate({"calc/store.py": "import json\n"})
    result = RQ.constraint_statement({"strict_all_mandatory": "PASS", "constraint_set_digest": "sha256:" + "1" * 64, "results": [
        {"constraint": {"id": c["id"], "version": 1}, "verdict": "PASS", "evidence": ["X"]}]}, [c], task=TASK, commit=commit, tree=tree, target=asked.target, calls="sha256:" + "2" * 64)
    assert result == {"scope": "CONSTRAINTS", "commit": commit, "tree": tree, "outcome": "PASS", "suite": {"suite_id": "asmh-constraints", "digest": record_digest(
                          {"constraints": "sha256:" + "1" * 64, "task": TASK, "target": asked.target, "calls": "sha256:" + "2" * 64})},
                      "details": json.dumps([{"constraint": {"id": c["id"], "version": 1}, "verdict": "PASS", "evidence": ["X"]}], sort_keys=True)}
    assert got["test_suite"]["digest"] == line["set"]
    assert got["test_suite"]["suite_id"] == "asmh-constraints" and "ships" not in json.dumps(got) and "shipped" not in line
    assert got["result"]["details"].startswith(f"1 accepted constraints on the merge into {asked.target}; not of task {TASK} as the control plane cut the build: none; "
                                               f"tool calls as the control plane's log has them (0 commands of 1 runs, {line['calls']}): [")
    assert signed_line["key"] == f"CONSTRAINTS#{tree}"


def test_the_same_tree_of_another_commit_is_another_evaluation(zone, asked):  # noqa: F811
    """P2-IR01: a rule reads the commit's message, so two commits with one tree had opposite results under one identifier."""
    c = constraint("A commit names its ticket.", evidence_type="COMMIT_MESSAGE", checker={"name": "commit_message", "params": {"pattern": "^T-[0-9]+"}})
    extra = {"calc/store.py": "import json\n"}
    good, bad = asked([c], message="T-1 a store"), asked([c], message="a store")
    assert asked.candidate(extra, "T-1 a store")[1] == asked.candidate(extra, "a store")[1]
    assert (good["result"]["outcome"], bad["result"]["outcome"]) == ("PASS", "FAIL")
    assert good["subject"]["artifact_digests"] == bad["subject"]["artifact_digests"] and good["subject"]["source_commit"] != bad["subject"]["source_commit"]


def test_the_same_tree_of_another_target_is_another_evaluation(zone, asked):  # noqa: F811
    """P2-IR01: a target that holds a part of the change already has the same merge, and less is changed."""
    c = constraint("The store is no part of the change.", evidence_type="DIFF", checker={"name": "path_filter", "params": {"deny": ["calc/store.py"]}})
    extra = {"calc/store.py": "import json\n", "calc/more.py": "import json\n"}
    TVS.git(asked.repo, "checkout", "-q", "--detach", asked.target)
    (asked.repo / "calc" / "store.py").write_text(extra["calc/store.py"])
    TVS.git(asked.repo, "add", "-A")
    TVS.git(asked.repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "somebody else's store")
    later = TVS.git(asked.repo, "rev-parse", "HEAD")
    first, second = asked([c], extra=extra), asked([c], extra=extra, onto=later)
    assert first["subject"] == second["subject"] and (first["result"]["outcome"], second["result"]["outcome"]) == ("FAIL", "PASS")
    assert first["test_suite"]["digest"] != second["test_suite"]["digest"] and later in second["result"]["details"]
    said = {"outcome": "PASS", "suite": first["test_suite"], "details": "[]"}
    with pytest.raises(PolicyDenied, match="this service finds FAIL"):
        asked([c], extra=extra, said=said)
    assert [e["target"] for e in lines(zone, "CONSTRAINTS")] == [asked.target, later]
