"""Independent review CP33-IR04: the product's acceptance checks come from a suite the builder did not write, a person signs the
runtime manifest for exactly this project's requirements and design, and a person signs the verdict on exactly what was delivered.
The development QA stand-in has no part in it. Synthetic keys and a synthetic suite only: the real suite is never here."""
from __future__ import annotations

import copy
import json
import subprocess
import zipfile
from functools import lru_cache
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, ValidationError, thaw, workdirs
from asmh.evals import qa_review as Q
from asmh.verify.api import CONTROLLER, QaSignerRegister, manifest_attestation, register_entry, sign_attestation
from tests.dev import test_integration_flow as IF

TASK = "Make a small service that adds two whole numbers. SENTINEL-TASK"
SUITE = {"format": Q.SUITE_FORMAT, "checks": [
    {"id": "a-1", "behaviour": "SENTINEL-BEHAVIOUR adds two numbers", "method": "GET", "path": "/add?a=2&b=3", "body": None,
     "expect": [{"field": "code", "equals": 200}, {"field": "body.result", "equals": 5}]},
    {"id": "a-2", "behaviour": "refuses a missing number", "method": "GET", "path": "/add?a=2", "body": None,
     "expect": [{"field": "code", "equals": 400}]}]}


def write_zip(path, task=TASK, suite=SUITE, **more):
    with zipfile.ZipFile(path, "w") as z:
        for name, text in {"x/task.txt": task, "x/checks.json": json.dumps(suite), **more}.items():
            if text is not None:
                z.writestr(name, text)
    return path


@pytest.fixture
def loaded(tmp_path):
    return Q.load_suite(write_zip(tmp_path / "suite.zip"))


@lru_cache(maxsize=None)
def second_key(name="rhea"):
    d = Path(workdirs.make("qa-key"))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(d / name)], check=True)
    return d / name, (d / f"{name}.pub").read_text()


def register(status="ACTIVE", use="DEVELOPMENT", second=None, author=None):
    """Two people of QA (CR-0091): Quinn, who writes the manifests here, and Rhea. ``second``, ``author``: changed fields of an entry."""
    def entry(key, who, name, **kw):
        e = {**register_entry(key, who, use=use, registered_by="owner", now="2026-12-13T10:00:00Z", person=name), **kw}
        return {k: v for k, v in e.items() if v is not None}
    return QaSignerRegister([entry(IF._qa_key()[1], IF.QA_HUMAN["id"], "Quinn One", status=status, **(author or {})),
                             entry(second_key()[1], "rhea", "Rhea Two", **(second or {}))])


def signer(use="DEVELOPMENT", key=None):
    return {"identity": IF.QA_HUMAN["id"], "key_id": register().entries[0]["key_id"], "use": use,
            "sign": lambda body: sign_attestation(body, key or IF._qa_key()[0])}


def approver(use="DEVELOPMENT"):
    return {"identity": "rhea", "key_id": register().entries[1]["key_id"], "use": use,
            "sign": lambda body: sign_attestation(body, second_key()[0])}


def typed(*answers):
    """The person's terminal: the given answers in order, then the confirmation phrase the tool shows."""
    left = list(answers)

    def ask(text):
        return left.pop(0) if left else text.rsplit("Type exactly: ", 1)[1].strip()
    return ask


class World:
    def __init__(self, loaded, tmp_path, *, design=True, use="DEVELOPMENT", status="ACTIVE"):
        self.p, _op, self.pv, self.rid = IF._manifest_world(InMemoryStateStore(), given="none")
        self.state = {"status": status}
        self.pv.qa_signers = self.signers = lambda: register(self.state["status"])
        self.logged = []
        self.ch = Q.QaManifestChannel(tmp_path / "review", self.signers, loaded, require_use=use, log=self.logged.append)
        self.loaded = loaded
        if design:
            self.design()

    def design(self):
        IF.to_design(self.p)
        self.p.tick()
        IF.manual_design(self.p)

    @property
    def prj(self):
        return self.p.prj

    def packet(self):
        return json.loads((self.ch.folder(self.prj) / Q.PACKET_FILE).read_text())

    def signed(self, packet=None, **kw):
        return Q.answer(packet or self.packet(), self.loaded, ask=typed("", "LIST", "9", "1,2"), **{**signer(), **kw})

    def deliver(self, a):
        (self.ch.folder(self.prj) / Q.DECISION_FILE).write_text(json.dumps(a))
        return self.ch.step(self.pv, self.prj)

    def refusal(self):
        return (self.ch.folder(self.prj) / Q.REFUSAL_FILE).read_text()


@pytest.fixture
def w(loaded, tmp_path):
    return World(loaded, tmp_path)


# ---------------------------------------------------------------------------------------------- independent intake
def test_a_suite_is_read_only_from_the_file_whose_hash_is_recorded(tmp_path, loaded):
    f = tmp_path / "suite.zip"
    assert loaded["task"] == TASK and Q.load_suite(f, sha256=loaded["file_sha256"]) == loaded
    with pytest.raises(PolicyDenied, match="hash is recorded"):
        Q.load_suite(f, sha256="0" * 64)
    j = tmp_path / "checks.json"
    j.write_text(json.dumps(SUITE))
    assert Q.load_suite(j)["task"] is None and Q.load_suite(j)["digest"] == loaded["digest"]


@pytest.mark.parametrize("change", [
    lambda s: s.update(format="other/1"), lambda s: s.update(checks=[]), lambda s: s["checks"][0].update(method="POST"),
    lambda s: s["checks"][0].update(path="add"), lambda s: s["checks"][0].update(expect=[]),
    lambda s: s["checks"][0].update(expect=[{"field": "body.result"}]), lambda s: s["checks"][1].update(id="a-1"),
    lambda s: s["checks"][0].update(body={"x": 1}), lambda s: s["checks"][0].update(id="a.1")])
def test_a_malformed_suite_is_refused_without_repeating_its_content(tmp_path, change):
    s = copy.deepcopy(SUITE)
    change(s)
    with pytest.raises(ValidationError) as e:
        Q.load_suite(write_zip(tmp_path / "bad.zip", suite=s))
    assert "SENTINEL" not in str(e.value) and "/add" not in str(e.value)


@pytest.mark.parametrize("files", [{"task": None}, {"task": "  "}, {"y/task.txt": "another task"}])
def test_a_suite_zip_without_exactly_one_task_and_one_check_list_is_refused(tmp_path, files):
    with pytest.raises(ValidationError):
        Q.load_suite(write_zip(tmp_path / "bad.zip", **files))


# ---------------------------------------------------------------------------------------------- the signed manifest
def test_the_project_waits_for_a_person_until_their_signed_manifest_is_registered(loaded, tmp_path):
    w = World(loaded, tmp_path, design=False)
    assert w.ch.step(w.pv, w.prj) == [] and w.ch.needs(w.pv, w.prj) == []          # nothing to review before a design
    w.design()
    assert w.ch.step(w.pv, w.prj) == ["QA packet written for 1 criteria"]
    assert [n["kind"] for n in w.ch.needs(w.pv, w.prj)] == ["QA_MANIFEST"] and w.pv.manifest_ready(w.prj)[0] is False
    assert w.ch.step(w.pv, w.prj) == [] and w.p.listing("record:runtime_manifest") == []     # no stand-in fills the gap
    packet = w.packet()
    (msg,) = w.deliver(w.signed())
    assert "signed by quinn for this packet" in msg
    assert not (w.ch.folder(w.prj) / Q.PACKET_FILE).exists()                         # nothing is asked any more
    assert w.pv.manifest_ready(w.prj) == (True, "") and w.ch.needs(w.pv, w.prj) == []
    (man,) = w.p.listing("record:runtime_manifest")
    checks = {c["id"]: c for c in man.data["record"]["manifest"]["checks"]}
    assert {"a-1.code", "a-1.body.result", "a-2.code"} <= set(checks)
    assert all(c["mandatory"] for c in checks.values())
    att = manifest_attestation(w.p.eng, w.prj)
    assert att["use"] == "DEVELOPMENT" and att["signer"] == "quinn" and att["acceptance"]["digest"] == loaded["digest"]
    assert att["requirements_digest"] == w.pv.requirements(w.prj).digest
    said = json.dumps([w.logged, msg, packet])
    assert "SENTINEL" not in said and "/add?" not in said                           # no check in a log or a packet


def test_a_check_no_criterion_names_still_runs_and_must_pass(w):
    w.ch.step(w.pv, w.prj)
    w.deliver(Q.answer(w.packet(), w.loaded, ask=typed("", "1"), **signer()))
    (man,) = w.p.listing("record:runtime_manifest")
    checks = {c["id"]: c for c in man.data["record"]["manifest"]["checks"]}
    assert list(checks["a-2.code"]["criteria"]) == [] and checks["a-2.code"]["mandatory"] is True
    assert w.pv.manifest_ready(w.prj) == (True, "")


def test_a_second_delivery_after_registration_changes_nothing(w):
    w.ch.step(w.pv, w.prj)
    a = w.signed()
    w.deliver(a)
    assert "refused" in w.deliver(a)[0] and "another QA packet" in w.refusal()
    assert len(w.p.listing("record:runtime_manifest")) == 1 and w.pv.manifest_ready(w.prj) == (True, "")


def test_a_qa_corrects_their_registered_manifest_with_their_own_replacements(w, monkeypatch):
    """VER-04: a decision beside a registered manifest was never read, so nobody could correct one that fits the requirements. With
    an open defect ticket the QA person gets the packet to correct from; an earlier signature never comes back."""
    w.ch.step(w.pv, w.prj)
    first = w.signed()                                                               # checks 1 and 2 show the criterion
    w.deliver(first)
    correction = w.ch.folder(w.prj) / Q.CORRECTION_FILE
    assert w.ch.step(w.pv, w.prj) == [] and not correction.exists()
    monkeypatch.setattr(w.pv, "_open_obligations", lambda pid: {"a-1.code"})
    assert w.ch.step(w.pv, w.prj) == [] and w.ch.needs(w.pv, w.prj) == [] and w.pv.manifest_ready(w.prj) == (True, "")
    packet = json.loads(correction.read_text())
    assert packet["open_defects"] == ["a-1.code"] and not (w.ch.folder(w.prj) / Q.PACKET_FILE).exists()
    why = [{"obligation": f"a-1.{f}", "by": ["a-2.code"], "reason": "check 1 does not show it"} for f in ("code", "body.result")]
    shown = []
    ask = typed("", "2")
    right = Q.answer(packet, w.loaded, ask=lambda t: (shown.append(t), ask(t))[1], **signer(), replaced=why)
    assert "a-1.code is replaced by a-2.code: check 1 does not show it" in shown[-1]
    w.deliver(first)
    assert "another QA packet" in w.refusal()
    assert "waits for an independent approval of 2 replacements" in w.deliver(right)[0]
    assert [n["kind"] for n in w.ch.needs(w.pv, w.prj)] == ["QA_REPLACEMENT"] and w.ch.step(w.pv, w.prj) == []
    d = w.ch.folder(w.prj)
    ok = Q.approve(json.loads((d / Q.REPLACEMENT_FILE).read_text()), ask=typed("check 2 shows the refusal, check 1 never did"), **approver())
    (d / Q.APPROVAL_FILE).write_text(json.dumps(ok))
    assert "registered, signed by quinn" in w.ch.step(w.pv, w.prj)[0]
    assert not (d / Q.REPLACEMENT_FILE).exists() and not (d / Q.APPROVAL_FILE).exists()
    m = max((x.data["record"] for x in w.p.listing("record:runtime_manifest")), key=lambda x: x["manifest_version"])["manifest"]
    assert m["replacement_decision"] == {"by": {"kind": "human", "id": "rhea"}, "replaced": ("a-1.body.result", "a-1.code"),
                                         "reason": "check 1 does not show it"}
    assert w.pv.manifest_ready(w.prj) == (True, "") and w.ch.needs(w.pv, w.prj) == []


def test_a_check_with_an_open_ticket_is_replaced_whatever_its_criteria_are():
    packet = {"mandatory_criteria": ["C1"], "prohibitions": {}, "previous": [
        {"version": 1, "kind": "check", "id": "old", "mandatory": True, "criteria": ["C2"], "content": "sha256:x", "only_prohibitions": []}]}
    new = {"journeys": [], "checks": [{"id": "new", "criteria": ["C1"]}]}
    assert Q.replacements(packet, new) == []
    with pytest.raises(ValidationError, match="takes over old"):
        Q.replacements({**packet, "open_defects": ["old"]}, new)
    own = {"obligation": "old", "by": ["new"], "reason": "the criterion was withdrawn"}
    assert Q.replacements({**packet, "open_defects": ["old"]}, new, [own]) == [own]


def edit(a, f):
    f(a)
    return a


@pytest.mark.parametrize("change,why", [
    (lambda a: a["manifest"]["checks"].pop(1), "is missing"),
    (lambda a: a["manifest"]["checks"][0]["oracle"].update(expected=404), "was changed"),
    (lambda a: a["manifest"]["checks"][0].update(mandatory=False), "was changed"),
    (lambda a: a["manifest"]["startup"].update(command=["python", "other.py"]), "differs from the one QA signed"),
    (lambda a: a["manifest"]["checks"][0].update(criteria=[]), "differs from the one QA signed"),
    (lambda a: a["signed"]["body"].update(attested_at="2027-01-01T00:00:00Z"), "body digest does not match"),
    (lambda a: a["signed"]["body"]["acceptance"].update(digest="sha256:" + "0" * 64), "another acceptance suite"),
    (lambda a: a["signed"].update(signature=""), "signature"),
    (lambda a: a.update(signed={}), "another acceptance suite"),
    (lambda a: a.update(format="x"), "not a signed QA manifest answer")])
def test_an_altered_or_unsigned_answer_registers_nothing_and_the_project_keeps_waiting(w, change, why):
    w.ch.step(w.pv, w.prj)
    out = w.deliver(edit(w.signed(), change))
    assert out == ["the signed QA manifest was refused; the reason is beside the packet on the runner"]
    assert why in w.refusal() and "SENTINEL" not in w.refusal()
    assert w.p.listing("record:runtime_manifest") == [] and w.ch.needs(w.pv, w.prj)
    assert "registered" in w.deliver(w.signed())[0]                                  # the right answer is still taken


@pytest.mark.parametrize("change,why", [
    (lambda p: p["criteria"][next(iter(p["criteria"]))].update(then="something weaker"), "another QA packet"),
    (lambda p: p["prohibitions"].update({"req_X.P1": "a prohibition nobody approved"}), "another QA packet"),
    (lambda p: p.update(requirements_digest="sha256:" + "1" * 64), "other requirements"),
    (lambda p: p.update(project_id="prj_other"), "another project")])
def test_an_answer_to_another_packet_is_refused(w, change, why):
    w.ch.step(w.pv, w.prj)
    w.deliver(w.signed(edit(w.packet(), change)))
    assert why in w.refusal() and w.p.listing("record:runtime_manifest") == []


def test_a_changed_design_makes_an_older_signature_stale(w):
    from asmh.arch.api import current_design_record
    from asmh.core.api import new_id
    w.ch.step(w.pv, w.prj)
    a = w.signed()
    with w.p.store.read() as u:
        rec = current_design_record(ReadView(u), w.prj)
    content = thaw(rec.data)["content"]
    content["interfaces"] = [dict(i, name=i["name"] + "-2") for i in content["interfaces"]]
    w.p.eng.put_record("design_compilation", rec.entity_id, {"project_id": w.prj, "content": content}, project_id=w.prj,
                       actor=IF.DESIGNER, idempotency_key=new_id("evt"), expected_version=rec.version)
    out = w.deliver(a)
    assert "refused" in out[-1] and "another QA packet" in w.refusal()


def test_only_a_registered_active_key_for_the_required_use_counts(loaded, tmp_path):
    q = World(loaded, tmp_path / "q", use="QUALIFIED")                               # a rehearsal key where the owner's is due
    q.ch.step(q.pv, q.prj)
    q.deliver(q.signed())
    assert "QUALIFIED" in q.refusal() and q.p.listing("record:runtime_manifest") == []
    q.deliver(q.signed(use="QUALIFIED"))                                             # claiming the use does not make it so
    assert q.p.listing("record:runtime_manifest") == []
    r = World(loaded, tmp_path / "r", status="REVOKED")
    r.ch.step(r.pv, r.prj)
    r.deliver(r.signed())
    assert r.p.listing("record:runtime_manifest") == []
    n = World(loaded, tmp_path / "n")
    n.ch.step(n.pv, n.prj)
    a = n.signed()
    n.pv.qa_signers = lambda: None
    n.deliver(a)
    assert "no QA signer register" in n.refusal()


def test_a_key_revoked_after_registration_no_longer_vouches_for_the_manifest(w):
    w.ch.step(w.pv, w.prj)
    w.deliver(w.signed())
    assert w.pv.manifest_ready(w.prj)[0] is True
    w.state["status"] = "REVOKED"
    ok, why = w.pv.manifest_ready(w.prj)
    assert ok is False and "sign" in why.lower()
    assert w.ch.needs(w.pv, w.prj)


def test_nobody_but_the_controller_registers_a_signed_manifest(w):
    w.ch.step(w.pv, w.prj)
    a = w.signed()
    for who in (IF.QA_HUMAN, {"kind": "agent", "id": "builder"}, {}):
        with pytest.raises(PolicyDenied, match="only the verification controller"):
            w.pv.register_signed(w.prj, a["manifest"], a["signed"], registrar=who)
    assert w.pv.register_signed(w.prj, a["manifest"], a["signed"], registrar=CONTROLLER, require_use="DEVELOPMENT")


def test_the_person_must_place_every_criterion_and_confirm(w):
    w.ch.step(w.pv, w.prj)
    packet, c = w.packet(), next(iter(w.packet()["criteria"]))
    with pytest.raises(ValidationError, match="no check shows"):
        Q.build_manifest(packet, SUITE, {})
    with pytest.raises(ValidationError, match="unknown criteria or checks"):
        Q.build_manifest(packet, SUITE, {c: ["nope"]})
    with pytest.raises(PolicyDenied, match="nothing was signed"):
        Q.answer(packet, w.loaded, ask=lambda text: "ALL" if "Criterion" in text else "yes", **signer())
    by_source = Q.build_manifest(packet, SUITE, {}, [c])
    judged = [x for x in by_source["checks"] if x["oracle"]["type"] == "JUDGED"]
    assert judged and judged[0]["criteria"] == [c] and Q.suite_problems(by_source, SUITE) == []


# ---------------------------------------------------------------------------------------------- the signed verdict
def evidence():
    d = "sha256:" + "a" * 64
    return {"format": Q.VERDICT_PACKET_FORMAT, "project_id": "prj_1", "project_state": "VERIFICATION", "requirements_digest": d,
            "completion": {"project_in_verification": "", "no_live_runs": ""},
            "criteria": ["r.AC1"], "manifest": {"use": "DEVELOPMENT", "requirements_digest": d, "acceptance": {"digest": d}},
            "delivered": {"sequence": 1, "commit": "c" * 40, "tree": "d" * 40},
            "session": {"id": "pvs_1", "verdict": "PASS", "executed": True, "evidence_digest": d, "environment": d,
                        "attempt": "vat_1", "phases": {}, "checks": {"a-1.code": "PASS"}, "journeys": {"qa-package": "PASS"}},
            "verification": {"tsk_1": {"candidate": "c" * 40, "evidence": ["evd_1"]}},
            "isolation": {"run:1": "MICROVM"}, "acceptance": {"format": Q.SUITE_FORMAT, "digest": d}}


def sign_verdict(packet, *answers, **kw):
    return Q.decide(packet, ask=typed(*answers), **{**signer(), **kw})


def test_a_signed_pass_counts_for_exactly_the_packet_it_was_signed_for():
    e = evidence()
    v = sign_verdict(e, "PASS", "PASS read the source and the session")
    assert Q.verdict_problems(e, v, register()) == []
    assert Q.verdict_problems(e, v, register(), require_use="QUALIFIED")             # a rehearsal verdict is never the real one
    assert Q.verdict_problems(e, v, register("REVOKED")) and Q.verdict_problems(e, v, None)
    for k, new in (("delivered", {"sequence": 1, "commit": "e" * 40, "tree": "d" * 40}), ("requirements_digest", "sha256:" + "b" * 64),
                   ("session", {**e["session"], "evidence_digest": "sha256:" + "b" * 64}), ("verification", {"t": {"evidence": ["x"]}}),
                   ("isolation", {"run:1": "MICROVM", "run:2": "MICROVM"})):
        assert "the verdict was signed for another evidence packet" in Q.verdict_problems({**e, k: new}, v, register()), k


@pytest.mark.parametrize("change", [
    {"completion": {"no_live_runs": "run_1"}}, {"completion": {}}, {"session": None}, {"delivered": {}}, {"verification": {}}, {"isolation": {}},
    {"isolation": {"run:1": "UNAUTHENTICATED"}}, {"manifest": {"use": "UNSIGNED"}}, {"acceptance": {"digest": "sha256:" + "0" * 64}}])
def test_no_pass_can_be_signed_over_a_problem(change):
    e = {**evidence(), **change}
    assert Q.readiness_problems(e)
    v = sign_verdict(e, "PASS looks fine", "FAIL the evidence is incomplete")
    assert v["body"]["verdict"] == "FAIL" and "the QA verdict is FAIL" in Q.verdict_problems(e, v, register())


def test_a_qualified_verdict_needs_every_execution_in_a_microvm():
    e = evidence()
    e["manifest"]["use"] = "QUALIFIED"
    assert Q.readiness_problems(e) == []
    for iso in ("CONTAINER_NOT_MICROVM", "", None):
        assert any("microVM" in p for p in Q.readiness_problems({**e, "isolation": {"run:1": "MICROVM", "session:1": iso}}))


def test_one_failed_or_blocked_check_leaves_no_pass():
    for verdict in ("FAIL", "BLOCKED"):
        e = evidence()
        e["session"]["checks"]["a-2.code"] = verdict
        assert any("every check and journey passed" in p for p in Q.readiness_problems(e))


def test_a_manifest_signature_is_no_verdict_and_a_verdict_is_no_manifest_signature(w):
    w.ch.step(w.pv, w.prj)
    a = w.signed()
    assert any("format" in p for p in Q.verdict_problems(evidence(), a["signed"], register()))
    v = sign_verdict(evidence(), "PASS checked")
    with pytest.raises(PolicyDenied, match="format"):
        w.pv.register_signed(w.prj, a["manifest"], v, registrar=CONTROLLER)


# ---------------------------------------------------------------------------------------------- the checks lie with the verification controller's service
def test_an_outline_is_registered_only_where_the_service_holds_the_checks(w):
    """Owner decision I of 2026-12-27: what the engine keeps names every check, its criteria and digest, and neither request nor answer."""
    from asmh.verify.acceptance_suite import outline
    w.ch.step(w.pv, w.prj)
    a = w.signed()
    w.ch.answers = lambda packet: {"manifest": outline(a["manifest"]), "signed": a["signed"]} if packet == w.packet() else None
    w.ch.suite = {k: v for k, v in w.loaded.items() if k != "suite"}
    assert "refused" in w.ch.step(w.pv, w.prj)[-1] and "differs from the one QA signed" in w.refusal()
    assert "no service of the verification controller holds" in w.pv.registry(w.prj).problems(outline(a["manifest"]), w.pv.requirements(w.prj))[0][0]
    w.pv.remote = object()
    assert w.ch.step(w.pv, w.prj) == []                                       # one answer is refused once
    w.ch._refused.clear()
    assert "registered, signed by" in w.ch.step(w.pv, w.prj)[-1], w.refusal()
    assert w.pv.manifest_problems(w.prj) == [] and w.ch.needs(w.pv, w.prj) == []
    ma = w.pv.registry(w.prj).active(w.pv.requirements(w.prj).digest)
    assert ma.signed["body"] == a["signed"]["body"] and "/add" not in json.dumps(ma.record) and '"expected"' not in json.dumps(ma.record)
    assert [c["id"] for c in ma.manifest["checks"]] == [c["id"] for c in a["manifest"]["checks"]]
    assert w.pv.registry(w.prj).previous_obligations() == [{**o, "version": 1} for o in _facts(a["manifest"])]   # the next QA packet is the same
    other = outline(a["manifest"])
    other["checks"][0]["oracle"]["withheld"]["obligation"] = "sha256:" + "0" * 64
    with pytest.raises(PolicyDenied, match="not exactly the signed ones"):
        w.pv.register_signed(w.prj, other, a["signed"], registrar=CONTROLLER)


def _facts(manifest):
    from asmh.verify.manifest import manifest_obligations
    return manifest_obligations(manifest, 1)
