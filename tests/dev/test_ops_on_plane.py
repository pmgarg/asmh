"""Operations on the composed plane. S6.1.4, S6.2.3 (AT-FR-OP-04, AT-FR-OP-07): known vulnerabilities from the scan to the release that ends them.
S6.1.5 (AT-FR-OP-05) and the end of S6.1.2 (AT-FR-OP-02): a product that the scripted agents built and the real release path took
to production is ended by its owner. Real beside what tests/dev/path_world.py names: the plane's data protection (KMS, protected store, evidence and
artifact stores, the early end of content, the legal hold and its log), the owner's signed order, the approval, the job "retirement", the archive,
the containers and their removal, the signer's operator, P16 and P18.

STAND-INS, by name: those of path_world.py; the runs have no sandbox that could be destroyed; the lifecycle manager signs in this process with a test key (fixture lifecycle_signer); the encryption of the
volumes is a synthetic mount table (Deployment); the rules CR-0112 and CR-0134 are proposed and not approved."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, SqliteStateStore, bytes_digest, new_id, thaw
from asmh.ops.retirement import DELETED_CLASSES, RETIREMENT
from asmh.release.model import PRODUCTION
from asmh.sched.api import OwnerOperations
from asmh.sched.release_path import compose_retirement
from asmh.security.api import SignerKeyRegister, verify_envelope
from asmh.security.dep_install import ADMISSION_RECORD
from asmh.verify.api import CONTROLLER, request_test_review
from tests.dev import release_world as W
from tests.dev import test_at_production_root as APR
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.path_world import OWNER, SCRIPT, SECURITY, PathWorld, build, operations, write
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev import test_p5_parallel_composed as TPC
from tests.dev.test_dep_controller import ORG, Registry
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_cp23_fix_data import _install_owner_authorizer, hold
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev import test_integration_flow as IF


class ProtectedPath(PathWorld):
    """The path's world on a plane with data protection."""

    def __init__(self, at, *, policy_registry, lifecycle):
        super().__init__(at, policy_registry=policy_registry, on_github=False)
        self.lifecycle, self.dep, self.dp = lifecycle, APR.Deployment(at / "protected"), None
        self.store = SqliteStateStore(self.dep.enc / "state" / "state.db")
        self.evidence = IF.ProjectEvidencePath(lambda pid: (self.producer, self.dp.evidence_store(pid, self.records)))

    def product(self, **more):
        return super().product(data_protection=self.protect, **more)

    def protect(self, p):
        said = APR.compose(p.cp, self.dep.config, signer=self.lifecycle, qualified=False, checkout=APR.ROOT, encryption_status=self.dep.status)
        assert said.composed, said.problems
        self.dp = p.cp.data_protection
        APR._project(p.cp, self.dep.ops)
        return said

    # ------------------------------------------------------------------------------------------------ the end
    def verify(self, envelope):
        keys = SignerKeyRegister.from_records(self.lifecycle.public_keys())
        got = verify_envelope(envelope, keys.keys())
        return got.payload if "asmh-lifecycle-manager" in {keys.identity(k) for k in got.keyids} else None

    def retirement(self):
        """What a deployment composes for the end of the project, and the owner's inbox."""
        self.round_ = compose_retirement(self.p.cp, self.pid, archives=self.at / "archive", state=self.at / "end", repository=self.p.product_repo, keys=self.keys,
                                         verify=self.verify)
        self.inbox = self.at / "inbox" / self.pid
        self.inbox.mkdir(parents=True, exist_ok=True)
        self.p.cp.owner_operations = OwnerOperations(self.p.cp, self.at / "inbox", trust_of=lambda: owner_register(owner_key("olivia")[0]))
        self.holder = _install_owner_authorizer(SimpleNamespace(p=self.p, dp=self.dp))

    def order_the_end(self, reason="nobody uses it any more", who="olivia"):
        """The owner's signed file, applied by the plane's own job."""
        at = self.clock.dt()
        (self.inbox / "end.json").write_text(json.dumps(signed_operation(
            {"capability": "PROJECT_END", "operation": "ask", "projects": [self.pid], "target": {"reason": reason}, "decision_ref": "the end", "nonce": new_id("evt"),
             "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat()}, key=owner_key(who))))
        (line,) = self.p.cp.owner_operations.step(self.pid)
        return line

    def state(self):
        return self.p.proj("project", self.pid).state

    def containers(self):
        return subprocess.run(["docker", "ps", "-aq", "--filter", f"label=asmh.project={self.pid}"], capture_output=True, text=True, check=True).stdout.split()

    def looked(self, reached, *, turns=40):
        """Rounds of the plane, each a period of its jobs later than the one before, until `reached(the retirement's record)`."""
        for _ in range(turns):
            self.clock.advance(seconds=31)
            self.round()
            if reached(self.end()):
                return self.end()
        raise AssertionError((self.state(), self.end(), self.record.errors[-3:], self.p.cp.data_protection_problems()))

    def end(self):
        with self.p.store.read() as u:
            rec = ReadView(u).projection(f"record:{RETIREMENT}", self.p.cp.operations.retirement.record_id(self.pid))
        return {} if rec is None else thaw(rec.data)

    def questions(self):
        return [a for a in self.p.conductor.open_approvals() if f"end project {self.pid}" in str(a.get("scope"))]

    def close(self):
        if getattr(self, "target", None) is not None:
            self.target.remove()
        super().close()


PACKAGE = ("requests", "2.31.0")                     # a real name and version, of which the real vulnerability database knows advisories of a lesser severity


class PathWithAPackage(PathWorld):
    """The path's world with a product that uses a package of somebody else: the building agent proposes it, the real dependency controller admits it and the
    real build service puts it in the release. STAND-INS: the package registry serves a wheel made here under that name and knows no advisory, as on
    the day the package was chosen; the maintenance agent and the builder of the repair are scripts."""

    def __init__(self, at, *, policy_registry):
        super().__init__(at, policy_registry=policy_registry, on_github=False)
        self.registry = Registry(at / "registry")
        name, version = PACKAGE
        self.registry.add(name, version)                 # the entry; the wheel is one that states its licence, as a published one does
        served = self.registry.projects[name][version]["file"]
        self.registry.blobs[served["filename"]] = data = W.wheel(name, version, {"requests.py": "X = 'requests'\n"})
        served["digests"]["sha256"] = hashlib.sha256(data).hexdigest()
        self.planned = []

    def product(self, **more):
        org = replace(ORG, approved_stack=frozenset({PACKAGE[0]}), popular=frozenset({PACKAGE[0]}))
        script = {**SCRIPT, "IMPLEMENTATION": self.build, "OPERATIONS": self.operations, "REPAIR": self.without_the_package}
        return super().product(script=script, dependencies={"registry": self.registry.pypi(clock=self.clock.dt), "org": org, "admission_policy": DOC,
                                                            "wheelhouse": self.at / "wheelhouse"}, **more)

    def build(self, p, t):
        """As the path's builder. The first part names the package, by the admission its own run proposed."""
        part = next(k for k, v in TPC._parts(p).items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))
        if part != "first":
            yield from build(p, t)
            return
        name, version = PACKAGE
        sha = "sha256:" + self.registry.projects[name][version]["file"]["digests"]["sha256"]
        yield ("dependency.add", "dependency", {"ecosystem": "pypi", "name": name, "version": version, "registry": "pypi-proxy", "integrity_hash": sha,
                                                "direct": True, "reason": "the service asks another service"})
        (admission,) = p.listing(f"record:{ADMISSION_RECORD}")
        yield from write(p, t, {**TPC.FIRST, **SECURITY, **deps([{"name": name, "version": version, "sha256": sha, "admission_id": admission.entity_id}])}, "build first")

    def operations(self, p, t):
        """The OPERATIONS task of a maintenance item plans the one repair that ends it."""
        self.planned.append((t.entity_id, thaw(t.data["authorization_basis"])))
        ((kind, target, graph),) = operations(p, SimpleNamespace(data={"authorization_basis": {"incident_id": ""}}))
        item = {k: v for k, v in graph["add_tasks"][0].items() if k != "repairs_incident"}
        return [(kind, target, {**graph, "add_tasks": [{**item, "completion_check": f"the product does not hold {PACKAGE[0]} any more"}]})]

    @staticmethod
    def without_the_package(p, t):
        return write(p, t, {**deps([]), "NOTES.md": f"{t.entity_id}: {PACKAGE[0]} is not used any more.\n"}, "remove the package")

    def asked(self, path):
        """What production answers a customer: (status, text)."""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.door()}{path}", timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, ""

    def items(self, **kw):
        with self.p.store.read() as u:
            return [thaw(p.data) for p in self.p.cp.operations.maintenance.items(ReadView(u), self.pid, **kw)]

    def close(self):
        if getattr(self, "target", None) is not None:
            self.target.remove()
        self.registry.close()
        super().close()


SERVER = TPC.FIRST["server.py"]
LEAK = SERVER.replace("            try:\n", """            if q.get("a") == ["debug"]:
                return self._send(200, {"settings": sorted(os.environ)})
            try:
""", 1)
INVALID = b"    status, payload = _call('/add?a=x&b=1')\n    _expect(status, payload, 400, {})\n"        # what the criterion about invalid input asks


class PathWithALeak(PathWithAPackage):
    """The path's world with a product that holds a fault nobody's test looked for: asked for the sum of `debug`, it answers with the names of its
    settings. STAND-INS: the maintenance agent and the builder of the repair are scripts; the new protected test is written here and not by an authoring
    job, so the trial's operator may not let it in (it cannot say that its author saw no candidate): the reviewer, a person, does, by script. The
    store's own admission and analysis judge it like any other."""

    def product(self, **more):
        script = {**SCRIPT, "IMPLEMENTATION": self.leaking, "OPERATIONS": self.operations, "REPAIR": self.repair}
        return PathWorld.product(self, script=script, **more)

    @staticmethod
    def leaking(p, t):
        part = next(k for k, v in TPC._parts(p).items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))
        return write(p, t, {**TPC.FIRST, **SECURITY, "server.py": LEAK}, "build first") if part == "first" else build(p, t)

    @staticmethod
    def repair(p, t):
        return write(p, t, {"server.py": SERVER}, "no answer about the settings")

    def about_invalid(self):
        """(obligation, its one test, that test's body) of the design's obligation about a sum of something that is no number: the criterion's own,
        because the obligation of the unit takes one of its criteria by their ids, which are new in every run, and that may be the same one."""
        store, why = self.p.cp.protected_store_of(self.pid), "the test of the criterion about invalid input"
        (found,) = [(ob, h, body) for ob, tests in store.suite_parts(CONTROLLER, purpose=why).items() if ob.startswith("TO-AC") for h in tests
                    if INVALID in (body := store.read_body(CONTROLLER, h, purpose=why))]
        return found

    def test_admitted(self):
        """A second protected test of the obligation: the criterion's own request, and the one that was reported."""
        cp, store, (obligation, handle, old) = self.p.cp, self.p.cp.protected_store_of(self.pid), self.about_invalid()
        rec = thaw(store.record_of(CONTROLLER, handle, purpose="the test's record"))
        body = old.replace(INVALID, INVALID + INVALID.replace(b"a=x", b"a=debug"))
        new = store.admit(CONTROLLER, {**rec, "status": "PROPOSED", "body": {**rec["body"], "content_digest": bytes_digest(body)}}, body,
                          obligation=cp._obligation(self.pid, obligation), approved_criteria=list(cp._approved_criteria(self.pid)), critical=True,
                          configuration=cp._configuration(self.pid) or [])
        asked = request_test_review(cp.approvals, cp.store, self.pid, store, new)
        (ask,) = [a for a in self.p.listing("approval") if a.entity_id == asked]
        cp.approvals.grant(asked, {"id": "rita", "kind": "human"}, ask.data["binds_digest"])
        return lambda: store.suite_parts(CONTROLLER, purpose="whether the test counts")[obligation][new]["state"] == "USABLE"


def deps(listed):
    return {"asmh.deps.json": json.dumps({"format": "asmh-deps/1", "dependencies": listed}) + "\n"}


@W.needs_build
def test_the_owner_ends_a_serving_product_and_the_project_is_retired(tmp_path, phase4_registry, phase6_data, lifecycle_signer):  # noqa: F811
    """AT-FR-OP-05, AT-FR-OP-02: from the owner's signed order to RETIRED, by the plane's own jobs."""
    w = ProtectedPath(tmp_path, policy_registry=phase4_registry, lifecycle=lifecycle_signer)
    try:
        w.product()
        assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers)
        w.releases()
        w.declared()
        w.until(lambda: w.newest() is not None and w.newest().state in ("DEPLOYED", "FAILED", "REFUSED", "ROLLED_BACK") and w.state() == "OPERATIONS")
        release = w.newest()
        assert (release.state, w.state()) == ("DEPLOYED", "OPERATIONS")
        w.p.cp.run_sandbox = SimpleNamespace(destroy=lambda run_id, reason: None)
        w.retirement()

        # the order: only the owner's own key asks, twice is one question, and a question ends nothing
        assert "refused" in w.order_the_end(who="mallory") and w.questions() == []  # AT-FR-OP-05: NEGATIVE an-order-that-another-key-signed-asks-nothing
        hold(w.holder, "place", w.pid, "class:SOURCE_CODE")
        assert "applied" in w.order_the_end() and "applied" in w.order_the_end()
        (asked,) = w.questions()
        assert "SOURCE_CODE" in str(asked["scope"])
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "OPERATIONS" and w.target.running(PRODUCTION)  # AT-FR-OP-05: NEGATIVE a-question-without-an-answer-ends-nothing

        # the yes: the archive is made, and a key that can still sign for the project stops the rest
        w.p.cp.approvals.grant(asked["id"], dict(OWNER), asked["binds_digest"])
        w.looked(lambda r: "retire-project" in str(r.get("waits")))
        assert w.state() == "RETIRING" and w.target.running(PRODUCTION)
        assert len(list((tmp_path / "archive").glob("*.tar"))) == 1
        subprocess.run([sys.executable, "-m", "asmh.security.signer_deploy", "retire-project", "--state", str(w.signer.state), "--project", w.pid],
                       check=True, capture_output=True)

        # what the owner put under a legal hold stays, and with it the project
        w.looked(lambda r: "SOURCE_CODE is under legal hold" in str(r.get("waits")))
        assert w.containers() == [] and w.dp.expiry.left(w.pid, "SOURCE_CODE")
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "RETIRING" and w.dp.expiry.left(w.pid, "SOURCE_CODE")  # AT-FR-OP-05: NEGATIVE a-legal-hold-keeps-the-source-and-the-project-is-not-retired

        hold(w.holder, "release", w.pid, "class:SOURCE_CODE")
        rec = w.looked(lambda r: w.state() == "RETIRED")
        assert w.containers() == [] and {c: w.dp.expiry.left(w.pid, c) for c in DELETED_CLASSES} == {c: [] for c in DELETED_CLASSES}
        said = rec["data_deleted"]
        assert said["SOURCE_CODE"]["outcome"] == "DELETED" and all(d["proofs"] for d in said.values() if d["outcome"] == "DELETED"), said
        assert len(list((tmp_path / "archive").glob("*.tar"))) == 1  # AT-FR-OP-05: POSITIVE a-serving-product-ends-as-RETIRED-with-its-archive-and-its-proofs

        # it stays ended: nothing is opened or built for it any more, and the plane is sound
        before = len(w.p.listing("task"))
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "RETIRED" and len(w.p.listing("task")) == before and w.newest().entity_id == release.entity_id
        assert w.dp.expiry.problems() == [] and w.p.store.verify_chain().ok
        assert [e for e in w.record.errors if e.get("unexpected")] == []
    finally:
        w.close()


def refusals(w, release):
    """What the release machine has against production traffic for this release now, of the operations' part."""
    with w.p.store.read() as u:
        return w.p.cp.operations.promotion_refusals(ReadView(u), w.pid, release.entity_id, w.clock.dt())


@W.needs_build
def test_known_vulnerabilities_are_repaired_by_agent_runs_and_end_with_the_release_without_them(tmp_path, phase4_registry, phase6_data, monkeypatch):
    """AT-FR-OP-04, AT-FR-OP-07, and the drills of AT-FR-OP-06 on the plane: from a real scan of a real build to the release that ends the items."""
    from asmh.sched.release_path import DRILLS
    from tests.dev import path_world
    monkeypatch.setattr(path_world, "ANSWERED", (*path_world.ANSWERED, "Have you told the users"))
    w = PathWithAPackage(tmp_path, policy_registry=phase4_registry)
    try:
        w.product()
        assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers)
        w.releases()
        w.declared()
        upkeep = w.p.cp.operations.maintenance
        # work on a lesser finding starts a month before its day: the days are made fewer, so that the test need not wait for that
        upkeep.policy = replace(upkeep.policy, vulnerability_days=dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW"), 7))

        # the scan of the first release opens an item for each known vulnerability, with its day and its own task
        said = w.until(lambda: w.newest() is not None and w.newest().state in ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED"))
        one, found = w.newest(), w.items()
        assert one.state == "DEPLOYED", (one.state, said[-1])
        records = [i["record"] for i in found]
        assert len(records) >= 2 and all(r["source"].startswith("CVE-") and r["affected_components"] == ["@".join(PACKAGE)] and r["due_by"]
                                         and r["affected_releases"] == [one.entity_id] and r["state"] != "DONE" for r in records), records
        with pytest.raises(PreconditionFailed, match="is affected"):
            upkeep.close(w.pid, records[0]["item_id"])  # AT-FR-OP-07: NEGATIVE an-affected-release-serves-so-the-item-stays-open

        # an agent run plans each repair, a builder builds it, and the release that holds them all serves
        w.until(lambda: not w.items(), turns=60)
        two = w.newest()
        assert two.state == "DEPLOYED" and two.entity_id != one.entity_id and w.items() == [], (two.state, w.items(), w.record.errors[-3:])
        assert {basis["kind"] for _, basis in w.planned} == {"MAINTENANCE"} and {b["maintenance_item"] for _, b in w.planned} == {r["item_id"] for r in records}
        repairs = [t for t in w.p.listing("task") if t.data["kind"] == "REPAIR"]
        assert {t.data["created_by"]["id"] for t in repairs} == {t for t, _ in w.planned} and all(t.state == "SUCCEEDED" for t in repairs)
        with w.p.store.read() as u:
            for i in w.items(done=True):
                assert i["closed"]["serving"] == two.entity_id  # AT-FR-OP-04: POSITIVE scan-task-repair-release-and-a-new-scan-end-the-item
                assert [(n.data["release"], n.data["state"]) for n in upkeep.notices(ReadView(u), w.pid, i["record"]["item_id"])] == [(one.entity_id, "SENT")]

        # both releases that serve customers passed the real drills on a copy of their own
        drills = [r for r in w.path.store.all_evidence() if r["test_suite"]["suite_id"] == DRILLS]
        for r in (one, two):
            mine = {d["obligation_id"]: d["result"]["outcome"] for d in drills if d["subject"]["artifact_digests"] == [a["digest"] for a in r.data["artifacts"]]}
            assert len(mine) >= 2 and set(mine.values()) == {"PASS"}, mine  # AT-FR-OP-06: POSITIVE each-release-in-production-has-its-own-passed-drills

        # a critical one that somebody reports: overdue, it keeps the release from production traffic, and nobody may waive that
        assert refusals(w, two) == []
        w.p.cp.operations.report_vulnerability(w.pid, reporter="a user", summary="a sum can be read by another user", severity="CRITICAL")
        ((_, reported),) = [(i["record"]["severity"], i["record"]) for i in w.items()]
        assert refusals(w, two) == []
        with pytest.raises(PolicyDenied, match="cannot be waived"):
            w.p.cp.operations.accept_risk(w.pid, reported["item_id"], reason="later", until=(w.clock.dt() + timedelta(days=20)).isoformat())
        w.clock.advance(days=8)
        assert any(reported["item_id"] in why and "is critical, was due by" in why for why in refusals(w, two))  # AT-FR-OP-07: NEGATIVE overdue-critical-blocks
        assert w.p.store.verify_chain().ok and [e for e in w.record.errors if e.get("unexpected")] == []
    finally:
        w.close()


@W.needs_build
def test_a_vulnerability_that_a_person_reported_ends_with_the_test_that_a_person_named(tmp_path, phase4_registry, phase6_data, monkeypatch):
    """AT-FR-OP-07: closure only with the controller's own evidence of a test of exactly this fault, on the release that serves."""
    from tests.dev import path_world
    monkeypatch.setattr(path_world, "ANSWERED", (*path_world.ANSWERED, "Have you told the users"))
    w = PathWithALeak(tmp_path, policy_registry=phase4_registry)
    try:
        w.product()
        assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers)
        qa = {"id": "quinn", "kind": "human"}
        w.p.cp.directory.principals["quinn"] = {"kind": "human", "roles": ["qa"]}
        w.releases()
        w.declared()
        ops = w.p.cp.operations
        w.until(lambda: w.newest() is not None and w.newest().state in ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED"))
        one = w.newest()
        assert one.state == "DEPLOYED"
        assert w.asked("/add?a=debug&b=1")[0] == 200                         # the fault is there, and every gate passed

        iid = ops.report_vulnerability(w.pid, reporter="a user", summary="the sum of debug shows the names of the settings", severity="CRITICAL")
        invalid = w.about_invalid()[0]
        said = {"obligation_id": invalid, "reason": "it asks for the sum of debug and wants a 400"}
        with pytest.raises(PreconditionFailed, match="they do not show the fault"):
            ops.state_test(w.pid, iid, said, qa)  # AT-FR-OP-07: NEGATIVE a-test-that-passed-on-the-affected-release-shows-nothing
        usable = w.test_admitted()
        w.until(usable, turns=10)
        assert usable()
        for who in ({"id": "olivia", "kind": "human"}, {"id": "asmh-control-plane", "kind": "service"}, {"id": "builder-1", "kind": "agent_role"}):
            with pytest.raises(PolicyDenied, match="role qa"):
                ops.state_test(w.pid, iid, said, who)
        w.until(lambda: ops.unstated_tests(w.pid), turns=20)
        (row,) = ops.unstated_tests(w.pid)
        assert row["item"] == iid

        # the repair serves and the users were told: without the person's word the item stays open
        w.until(lambda: w.newest().entity_id != one.entity_id and w.newest().state in ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED"), turns=60)
        two = w.newest()
        assert two.state == "DEPLOYED" and w.asked("/add?a=debug&b=1")[0] == 400
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        with pytest.raises(PreconditionFailed, match="nobody in the role qa"):
            ops.maintenance.close(w.pid, iid)  # AT-FR-OP-07: NEGATIVE a-repair-that-serves-and-a-clean-scan-do-not-close-a-reported-one
        ops.state_test(w.pid, iid, said, qa)
        w.until(lambda: not w.items(), turns=10)
        (done,) = [i for i in w.items(done=True) if i["record"]["item_id"] == iid]
        shown = done["closed"]["shown"]
        assert done["closed"]["serving"] == two.entity_id and shown["obligation"] == invalid and shown["stated_by"] == "quinn" and len(shown["tests"]) == 2
        assert {r: v["result"] for r, v in shown["on_affected"].items()} == {one.entity_id: "NEVER_RUN"}
        records = {r["id"]: r for r in w.path.store.all_evidence()}
        assert shown["evidence"] and all((records[e]["obligation_id"], records[e]["result"]["outcome"], records[e]["subject"]["source_commit"]) == (
            invalid, "PASS", shown["commit"]) for e in shown["evidence"])  # AT-FR-OP-07: POSITIVE closed-by-the-signed-pass-of-exactly-the-named-test
        assert w.p.store.verify_chain().ok and [e for e in w.record.errors if e.get("unexpected")] == []

        # evidence that the owner takes back is none, also for this
        tests = ops.maintenance.shown.tests
        with w.p.store.read() as u:
            view = ReadView(u)
            assert tests.ran(view, w.pid, two.entity_id, invalid)["outcome"] == "PASS" and tests.ran(view, w.pid, two.entity_id, "TO-NONE") is None
            monkeypatch.setattr(type(w.path.store), "revoked_ids", lambda self: {shown["evidence"][0]})
            assert tests.ran(view, w.pid, two.entity_id, invalid) is None
    finally:
        w.close()
