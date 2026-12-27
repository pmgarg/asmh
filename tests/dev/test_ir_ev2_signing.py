"""Internal review EV2-01, 02, 03, 06, 10 and VIR-01, 02: an outage of the QA signer register is waited out, a person can sign a second
manifest after a requirement change, one broken client never ends the signing endpoint, and a verdict, a public summary and a suite result
say only what was shown. Synthetic keys and suites only."""
from __future__ import annotations

import copy
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError
from asmh.evals import heldout_approval as H
from asmh.evals import qa_review as Q
from asmh.evals.conductor import UNREADABLE_NEED, Conductor
from asmh.security import signer_server as S
from asmh.verify.api import CONTROLLER
from asmh.verify.manifest import ReplacementApprovalNeeded, RequirementsView, RuntimeManifestRegistry
from tests.dev import acceptance_run as A
from tests.dev import protected_ref as R
from tests.dev import test_cp33_heldout_approval as HT
from tests.dev import test_cp33_independent_qa as T
from tests.dev.test_cp33_heldout_approval import w as suite_world  # noqa: F401 - a fixture

PRJ = "prj_01MASMFC3HXP05G2DHJ3CZQQ6N"
A1, B1 = "req_01MASMFC3HXP05G2DHJ3CZQQ6N.AC1", "req_01MASMFC3HXP05G2DHJ3CZQQ6P.AC1"
P1, P2 = "req_01MASMFC3HXP05G2DHJ3CZQQ6N.P1", "req_01MASMFC3HXP05G2DHJ3CZQQ6N.P2"


@pytest.fixture
def loaded(tmp_path):
    return Q.load_suite(T.write_zip(tmp_path / "suite.zip"))


# ---------------------------------------------------------------------------------------------- EV2-01: the register's outage
@pytest.fixture
def ref(tmp_path, monkeypatch):
    """A checkout whose origin has the governance ref; ``broken`` makes git unable to reach it."""
    git = lambda d, *a: subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", *a],  # noqa: E731
                                       check=True, capture_output=True)
    origin, here = tmp_path / "origin", tmp_path / "here"
    for d in (origin, here):
        d.mkdir()
        git(d, "init", "-q")
    git(here, "remote", "add", "origin", str(origin))
    f = origin / A.QA_SIGNERS_PATH
    f.parent.mkdir(parents=True)

    def put(raw):
        f.write_bytes(raw)
        git(origin, "add", "-A")
        git(origin, "commit", "-qm", "x")
        git(origin, "branch", "-f", A.GOVERNANCE_REF)
    put(json.dumps({"entries": T.register().entries}).encode())
    monkeypatch.setattr(R, "PAUSES_S", (0, 0))
    return SimpleNamespace(here=here, put=put, broken=lambda yes: git(here, "remote", "set-url", "origin",
                                                                      str(tmp_path / "gone") if yes else str(origin)))


def test_a_protected_file_is_read_now_or_not_at_all(ref, monkeypatch):
    read = lambda p=A.QA_SIGNERS_PATH: A.protected_file(p, ref.here)  # noqa: E731
    assert json.loads(read())["entries"] and read("governance/none.json") is None
    ref.broken(True)
    for kind in (Unavailable, AsmhError, A.AcceptanceRefused):            # the copy fetched a moment ago is never used
        with pytest.raises(kind, match="could not be fetched"):
            read()
    ref.broken(False)
    real, seen = R._git, []

    def once(root, *args):
        seen.append(args)
        return subprocess.CompletedProcess(args, 255, b"", b"lost") if len(seen) == 1 else real(root, *args)
    monkeypatch.setattr(R, "_git", once)
    assert json.loads(read())["entries"]                                  # one lost fetch is tried again


def hang(ref, tmp_path, seconds):
    """origin answers a fetch only after `seconds`, or when the returned file is gone."""
    gate, pack = tmp_path / "gate", tmp_path / "slow-upload-pack"
    gate.write_text("")
    pack.write_text(f"#!/bin/sh\ni=0\nwhile [ -e {gate} ] && [ $i -lt {seconds * 20} ]; do sleep 0.05; i=$((i+1)); done\nexec git-upload-pack \"$@\"\n")
    pack.chmod(0o755)
    subprocess.run(["git", "-C", str(ref.here), "config", "remote.origin.uploadpack", str(pack)], check=True)
    return gate


def test_a_hanging_fetch_never_holds_the_planes_lock_for_long(ref, tmp_path, monkeypatch):
    """V-SCC-01, V-SCC-03: a read inside a turn waits three seconds in all, however many reads the turns make meanwhile; the fetch goes
    on beside them and its answer is used once. A register changed after that fetch began is not missed by the read after it."""
    from tests.dev import kvm_real_model_trial as K
    from tests.dev import owner_policy as OP
    monkeypatch.setattr(R, "TURN_WAIT_S", 1.0)
    gate = hang(ref, tmp_path, 60)
    turn = lambda: A.protected_file(A.QA_SIGNERS_PATH, ref.here, patient=False)  # noqa: E731
    t0 = time.monotonic()
    for _ in range(5):
        with pytest.raises(A.ProtectedRefUnavailable, match="still being fetched"):
            turn()
    with pytest.raises(OP.OwnerPolicyRefused, match="still being fetched"):
        OP.protected_register(ref.here, A.QA_SIGNERS_PATH, patient=False)
    assert time.monotonic() - t0 < 2.5, "six reads share one wait"
    gate.unlink()
    until = time.monotonic() + 20
    while not (f := R._left[str(ref.here.resolve())]).done.is_set() and time.monotonic() < until:
        time.sleep(0.02)
    assert f.commit and json.loads(turn())["entries"]                     # the fetch it gave up on ended well
    ref.put(json.dumps({"entries": []}).encode())
    assert json.loads(turn())["entries"] == []                            # every other read is a fetch of its own
    assert K.owner_trust.__kwdefaults__ == {"patient": False}             # the owner's operations are read inside a turn too


def test_an_old_or_failed_fetch_is_never_the_answer(ref, tmp_path, monkeypatch):
    monkeypatch.setattr(R, "TURN_WAIT_S", 0.3)
    turn = lambda: A.protected_file(A.QA_SIGNERS_PATH, ref.here, patient=False)  # noqa: E731
    gate = hang(ref, tmp_path, 60)
    with pytest.raises(A.ProtectedRefUnavailable):
        turn()
    gate.unlink()
    assert R._left[str(ref.here.resolve())].done.wait(20)
    ref.put(json.dumps({"entries": []}).encode())
    monkeypatch.setattr(R, "TURN_WAIT_S", 20)
    monkeypatch.setattr(R, "LEFT_OVER_S", 0.0)
    assert json.loads(turn())["entries"] == []                            # too old: fetched again


def test_a_stopped_fetch_leaves_the_checkout_usable(ref, tmp_path, monkeypatch):
    """V-SCC-02: SIGKILL inside a shallow fetch left .git/shallow.lock, and every later fetch failed."""
    assert A.protected_file(A.QA_SIGNERS_PATH, ref.here)
    ref.put(json.dumps({"entries": []}).encode())
    bin_, git = tmp_path / "bin", shutil.which("git")                     # stalls while the pack is indexed, the lock already taken
    bin_.mkdir()
    stall = tmp_path / "stall"
    stall.write_text("")
    exec_path = subprocess.run([git, "--exec-path"], capture_output=True, text=True, check=True).stdout.strip()
    for f in Path(exec_path).iterdir():
        (bin_ / f.name).symlink_to(f)
    (bin_ / "git").unlink(missing_ok=True)
    (bin_ / "git").write_text(f"#!/bin/sh\ncase \"$*\" in *index-pack*|*unpack-objects*) [ -e {stall} ] && sleep 30;; esac\nexec {git} \"$@\"\n")
    (bin_ / "git").chmod(0o755)
    monkeypatch.setattr(R, "FETCH_TIMEOUT_S", 1.5)
    monkeypatch.setenv("GIT_EXEC_PATH", str(bin_))
    with pytest.raises(A.ProtectedRefUnavailable, match="no answer in time"):
        A.protected_file(A.QA_SIGNERS_PATH, ref.here)
    monkeypatch.delenv("GIT_EXEC_PATH")
    stall.unlink()
    assert not list((ref.here / ".git").glob("*.lock"))
    assert json.loads(A.protected_file(A.QA_SIGNERS_PATH, ref.here))["entries"] == []


@pytest.fixture
def silent():
    """An origin over HTTP, as GitHub is, that takes every connection and never answers."""
    s, taken = socket.create_server(("127.0.0.1", 0)), []

    def take():
        while True:
            try:
                taken.append(s.accept())
            except OSError:
                return
    threading.Thread(target=take, daemon=True).start()
    yield SimpleNamespace(url=f"http://127.0.0.1:{s.getsockname()[1]}/x.git", taken=taken)
    s.close()
    for c, _ in taken:
        c.close()


def helpers(url):
    ps = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True, check=True).stdout.splitlines()
    return [x for x in ps if "remote-http" in x and url in x]


@pytest.mark.parametrize("patient", [False, True])
def test_a_connection_that_hangs_costs_its_own_time_and_nothing_after_it(ref, silent, monkeypatch, patient):
    """V-UD-01: git's helper for http outlived git and held its pipes, so the fetch never ended, no other one began and the register
    was unreadable for the rest of the generation; before the trial the job stood still."""
    for k in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False), monkeypatch.delenv(k.upper(), raising=False)
    monkeypatch.setattr(R, "FETCH_TIMEOUT_S", 2.0)
    monkeypatch.setattr(R, "STOP_S", 1.0)
    monkeypatch.setattr(R, "TURN_WAIT_S", 0.5)
    good = subprocess.run(["git", "-C", str(ref.here), "remote", "get-url", "origin"], capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(["git", "-C", str(ref.here), "remote", "set-url", "origin", silent.url], check=True)
    t0 = time.monotonic()
    with pytest.raises(A.ProtectedRefUnavailable):
        A.protected_file(A.QA_SIGNERS_PATH, ref.here, patient=patient)
    assert silent.taken and time.monotonic() - t0 < (3 * 3 + 5 if patient else 1.5)
    subprocess.run(["git", "-C", str(ref.here), "remote", "set-url", "origin", good], check=True)
    if not patient:
        assert R._left[str(ref.here.resolve())].done.wait(5), "the fetch ends although its connection hangs"
    monkeypatch.setattr(R, "TURN_WAIT_S", 20)
    assert json.loads(A.protected_file(A.QA_SIGNERS_PATH, ref.here, patient=False))["entries"]
    assert helpers(silent.url) == []


def test_a_fetch_past_its_time_is_replaced_and_the_end_of_the_process_ends_it(ref, silent, monkeypatch):
    for k in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False), monkeypatch.delenv(k.upper(), raising=False)
    key, stuck = str(ref.here.resolve()), SimpleNamespace(began=time.monotonic() - R.FETCH_TIMEOUT_S - R.STOP_S - 1, commit=None,
                                                          why="still being fetched", done=threading.Event())
    monkeypatch.setitem(R._left, key, stuck)                              # whatever keeps a fetch from its end
    assert json.loads(A.protected_file(A.QA_SIGNERS_PATH, ref.here, patient=False))["entries"]
    subprocess.run(["git", "-C", str(ref.here), "remote", "set-url", "origin", silent.url], check=True)
    code = ("from pathlib import Path; from tests.dev import protected_ref as R\nR.TURN_WAIT_S = 1.0\n"
            f"try: R.read('x', Path({str(ref.here)!r}), patient=False)\nexcept R.RefUnreadable as e: print(e)")
    r = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[2], capture_output=True, text=True, timeout=60)
    assert "still being fetched" in r.stdout and not r.stderr, r
    assert silent.taken and helpers(silent.url) == []


def signers_of(ref, monkeypatch, tmp_path):
    """The reader a dispatched run composes (acceptance_for), over ``ref``."""
    real = A.protected_file
    monkeypatch.setattr(A, "protected_file", lambda p, **kw: real(p, ref.here, **kw))
    monkeypatch.setenv("ASMH_ACCEPTANCE_DIR", str(tmp_path))
    f = T.write_zip(tmp_path / "s.zip")
    row = {"name": "s", "file": "s.zip", "sha256": Q.load_suite(f)["file_sha256"], "reservations": ["r"]}
    return A.acceptance_for("r", suites=json.dumps({"format": A.SUITES_FORMAT, "suites": [row]}).encode(), require_use="DEVELOPMENT")["signers"]


def conductor(w, rounds, during):
    waits = []

    def wait(_s):
        waits.append(1)
        during(len(waits))
    c = Conductor(w.p.cp, w.prj, human=SimpleNamespace(decide=lambda a: None), max_rounds=rounds, wait=wait, human_wait_s=1e9,
                  workers={"qa manifest": lambda pid: w.ch.step(w.pv, pid)},
                  human_dependencies={"qa manifest": lambda pid: w.ch.needs(w.pv, pid)})
    return c.run()


def test_an_outage_is_waited_out_and_accepts_and_refuses_nothing(loaded, tmp_path, ref, monkeypatch):
    w = T.World(loaded, tmp_path)
    w.pv.qa_signers = w.ch.signers = signers_of(ref, monkeypatch, tmp_path)
    w.ch.step(w.pv, w.prj)
    answer = w.signed()
    folder = w.ch.folder(w.prj)
    ref.broken(True)
    (folder / Q.DECISION_FILE).write_text(json.dumps(answer))
    rec = conductor(w, 6, lambda n: None)
    assert rec.outcome == "ROUND_LIMIT" and any("Unavailable" in e["error"] for e in rec.errors)      # alive in every round
    assert (folder / Q.DECISION_FILE).exists() and not (folder / Q.REFUSAL_FILE).exists()             # the answer is untouched
    assert w.p.listing("record:runtime_manifest") == [] and [n["kind"] for n in w.ch.needs(w.pv, w.prj)] == ["QA_SIGNER_REGISTER"]
    ref.broken(False)
    assert "registered" in w.ch.step(w.pv, w.prj)[0]
    assert [n["kind"] for n in w.ch.needs(w.pv, w.prj)] == [] and w.pv.manifest_ready(w.prj) == (True, "")
    # with a registered manifest: the merge waits, nobody is asked for a new one, and it goes on afterwards
    ref.broken(True)
    ok, why, _ = w.pv.merge_check(w.prj)("task_1", "t" * 40)
    assert (ok, why.code) == (False, "PV_SIGNERS_UNAVAILABLE") and w.pv.manifest_ready(w.prj)[0] is False
    with pytest.raises(Unavailable):
        w.ch.step(w.pv, w.prj)
    assert not (folder / Q.PACKET_FILE).exists()
    ref.broken(False)
    assert [n["kind"] for n in w.ch.needs(w.pv, w.prj)] == ["QA_SIGNER_REGISTER"]     # something was held back: one more round
    assert w.ch.needs(w.pv, w.prj) == [] and w.pv.merge_check(w.prj)("task_1", "t" * 40)[1].code != "PV_SIGNERS_UNAVAILABLE"


def test_the_merge_waits_for_the_register_as_for_any_missing_condition():
    from asmh.sched.integration import controller as C
    assert C.REASON_KINDS["PV_SIGNERS_UNAVAILABLE"] == C.WAIT


def test_a_register_nobody_can_read_and_a_revoked_key_still_count_for_nothing(loaded, tmp_path, ref, monkeypatch):
    w = T.World(loaded, tmp_path)
    w.pv.qa_signers = w.ch.signers = signers_of(ref, monkeypatch, tmp_path)
    w.ch.step(w.pv, w.prj)
    w.deliver(w.signed())
    assert w.pv.manifest_ready(w.prj)[0] is True
    ref.put(b"{not json")
    assert w.pv.manifest_ready(w.prj)[0] is False and w.pv.merge_check(w.prj)("t", "t")[1].code == "PV_SIGNERS_UNAVAILABLE"
    ref.put(json.dumps({"entries": T.register("REVOKED").entries}).encode())
    assert "not ACTIVE" in w.pv.manifest_ready(w.prj)[1] and w.pv.merge_check(w.prj)("t", "t")[1].code == "PV_MANIFEST_NOT_CURRENT"


# ---------------------------------------------------------------------------------------------- EV2-02: a second signed manifest
API = ({"name": "add", "kind": "API_OPERATION", "realises": [A1], "signature": {"operation": "GET /add"},
        "semantics": {"operation": "GET /add", "pure": True, "state_effects": []}},)


class Project:
    def __init__(self, loaded):
        self.loaded, self.n = loaded, 0
        self.reg = RuntimeManifestRegistry(PRJ, clock=lambda: "2026-12-13T10:00:00Z")

    def ask(self, crits, bans, *answers, change=lambda pk: None):
        self.n += 1
        req = RequirementsView("sha256:" + str(self.n) * 64, tuple(crits), frozenset(crits), tuple(bans), API)
        prev = self.reg.previous_obligations()
        pk = {"format": "asmh-qa-packet/1", "project_id": PRJ, "requirements_digest": req.digest,
              "criteria": {c: {"given": "a service", "when": "asked", "then": f"answer {c} v{self.n}"} for c in crits},
              "mandatory_criteria": list(crits), "cli_only_criteria": [], "prohibitions": {p: "no x" for p in bans},
              "design_state": "STATELESS", "interfaces": list(API), **({"previous": prev} if prev else {})}
        change(pk)
        self.shown = []
        typed = T.typed("", *answers)
        a = Q.answer(pk, self.loaded, ask=lambda text: self.shown.append(text) or typed(text), **T.signer())
        return a, pk, req

    def register(self, a, pk, req, **kw):
        return self.reg.register_signed(a["manifest"], a["signed"], pk, req, registrar=CONTROLLER,
                                        **{"signers": T.register(), "require_use": "DEVELOPMENT", **kw})

    def approved(self, a, pk, req):
        """Registered, with the approval of another person where one is needed (CR-0091)."""
        try:
            return self.register(a, pk, req)
        except ReplacementApprovalNeeded as e:
            return self.register(a, pk, req, approval=Q.approve(e.request, ask=T.typed("each new check shows it"), **T.approver()))


@pytest.mark.parametrize("first, second, replaced", [
    (([A1], [], "1"), ([A1, B1], [], "1", "2"), []),                                        # only added
    (([A1], [], "SOURCE"), ([A1, B1], [], "SOURCE", "SOURCE"), ["qa-source-review"]),
    (([A1], [P1], "SOURCE"), ([A1], [P1, P2], "SOURCE"), ["qa-source-review"]),
    (([A1], [], "1"), ([A1], [], "2"), ["a-1.body.result", "a-1.code"]),
    (([A1], [], "SOURCE"), ([A1], [], "1"), ["qa-source-review"]),
    (([A1], [P1], "1"), ([A1], [], "1"), []),                                               # its only prohibition is gone
    (([A1, B1], [], "1", "2"), ([B1], [], "2"), []),                                        # a criterion is gone
])
def test_the_person_signs_what_replaces_the_earlier_obligations(loaded, first, second, replaced):
    p = Project(loaded)
    assert p.register(*p.ask(*first)).version == 1
    a, pk, req = p.ask(*second)
    if replaced:
        with pytest.raises(ReplacementApprovalNeeded):
            p.register(a, pk, req)
    assert "SENTINEL" not in json.dumps(pk) and "/add?" not in json.dumps(pk)               # facts and digests, no check content
    m = p.approved(a, pk, req)
    assert m.version == 2 and [r["obligation"] for r in m.manifest.get("replacements") or []] == replaced
    if replaced:
        assert m.manifest["replacement_decision"]["by"] == {"kind": "human", "id": "rhea"}
        assert m.manifest["replacement_decision"]["replaced"] == replaced and "v1" in m.manifest["replacement_decision"]["reason"]
        assert all(f"{x} is replaced by" in p.shown[-1] for x in replaced)                   # shown before the confirmation
    third = p.ask([A1, B1], [P1], "2", "SOURCE")
    assert p.approved(*third).version == 3


def test_a_change_nobody_signed_for_is_refused(loaded):
    def fresh():
        p = Project(loaded)
        p.register(*p.ask([A1], [], "1"))
        return p
    p = fresh()
    with pytest.raises(ValidationError, match="without a listed replacement"):              # a packet that hides the earlier version
        p.register(*p.ask([A1], [], "2", change=lambda pk: pk.pop("previous")))
    p = fresh()
    a, pk, req = p.ask([A1], [], "2")
    for change in (lambda m: m.pop("replacements"), lambda m: m["replacements"][0].update(reason="another")):
        b = copy.deepcopy(a)
        change(b["manifest"])
        with pytest.raises(PolicyDenied, match="differs from the one QA signed"):           # the runner cannot edit the list
            p.register(b, pk, req)
    with pytest.raises(PolicyDenied):
        p.reg.register_signed(a["manifest"], a["signed"], pk, req, registrar=CONTROLLER, signers=T.register("REVOKED"))

    def resign(change):
        b = copy.deepcopy(a["manifest"])
        change(b)
        body = Q.project_attestation_body(b, pk, qa_identity=T.signer()["identity"], key_id=T.signer()["key_id"],
                                          attested_at="2026-12-13T10:00:00Z", use="DEVELOPMENT")
        return {"manifest": b, "signed": T.signer()["sign"](body)}
    for change, why in ((lambda m: [r.update(by=["a-1.code"]) for r in m["replacements"]], "loses coverage"),
                        (lambda m: [r.update(reason=" ") for r in m["replacements"]], "with a reason"),
                        (lambda m: [r.update(by=["nothing"]) for r in m["replacements"]], "missing or optional")):
        with pytest.raises(ValidationError, match=why):                                     # signed, and still against the rules
            p.register(resign(change), pk, req)
    # the ordinary path still needs a recorded role
    with pytest.raises(ValidationError, match="needs a decision by a human with the QA or owner role"):
        p.reg.register(a["manifest"], req, produced_by=CONTROLLER, decided_by={"kind": "human", "id": "somebody"}, reason="r")


def test_the_planes_packet_names_the_earlier_obligations(loaded, tmp_path):
    w = T.World(loaded, tmp_path)
    w.ch.step(w.pv, w.prj)
    assert "previous" not in w.packet()
    w.deliver(w.signed())
    prev = w.pv.qa_packet(w.prj)["previous"]
    assert {x["id"] for x in prev} >= {"qa-package-and-install", "a-1.code"} and {x["version"] for x in prev} == {1}
    assert set(prev[0]) == {"version", "kind", "id", "mandatory", "criteria", "content", "only_prohibitions"}


# ---------------------------------------------------------------------------------------------- EV2-03: the signing endpoints
class Signing:
    def sign(self, who, payload, payload_type):
        if payload == b"boom":
            raise RuntimeError("secret detail")
        return {"by": who}


@pytest.fixture(params=["tls", "unix"])
def endpoint(request, tmp_path, monkeypatch):
    monkeypatch.setattr(S, "CONNECTION_S", 1.5)
    if request.param == "unix":
        os.chmod(tmp_path, 0o700)
        s = S.SignerServer(Signing(), tmp_path / "s.sock", {os.getuid(): "asmh-verification-controller"})

        def connect():
            c = socket.socket(socket.AF_UNIX)
            c.connect(str(tmp_path / "s.sock"))
            return c
        go = lambda payload=b"{}": S.sign_via_socket(tmp_path / "s.sock", payload, "x", timeout=5)  # noqa: E731
        bare = connect
    else:
        ca = S.SignerCa(tmp_path / "ca")
        (sc, sk), (cc, ck) = ca.issue("srv", server_host="127.0.0.1"), ca.issue("cli", identity="asmh-verification-controller")
        s = S.SignerTlsServer(Signing(), "127.0.0.1", 0, ca_pem=ca.ca_pem, cert=sc, key=sk)
        bare = lambda: socket.create_connection(s.address)  # noqa: E731

        def connect():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(ca.ca_pem))
            ctx.load_cert_chain(str(cc), str(ck))
            return ctx.wrap_socket(bare(), server_hostname="127.0.0.1")
        go = lambda payload=b"{}": S.sign_via_mtls(s.address, payload, "x", ca_pem=ca.ca_pem, cert=cc, key=ck,  # noqa: E731
                                                   server_name="127.0.0.1", timeout=5)
    yield SimpleNamespace(server=s, connect=connect, bare=bare, go=go)
    s.close()


def test_no_client_can_end_or_block_the_endpoint(endpoint):
    want = {"by": "asmh-verification-controller"}
    silent = [endpoint.connect(), endpoint.bare(), endpoint.bare()]             # connected, and for TLS before the handshake
    t0 = time.monotonic()
    assert endpoint.go() == want and time.monotonic() - t0 < 1.0                # nobody waits for them
    for cut in (b"", b'{"payload', b"\xff\xfe\n", b"[]\n", b'{"payload_type": 1, "payload_b64": 5}\n'):
        c = endpoint.connect()
        c.sendall(cut)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.close()
        assert endpoint.go() == want, cut
    with pytest.raises(Unavailable, match="nothing was signed") as e:           # an unexpected failure of the service itself
        endpoint.go(b"boom")
    assert "secret detail" not in str(e.value) and endpoint.go() == want
    drip = endpoint.connect()                                                   # one byte now and then does not hold it open
    gone = False
    for _ in range(12):
        time.sleep(0.25)
        try:
            drip.sendall(b"{")
            drip.settimeout(0.01)
            gone = gone or drip.recv(1) == b""
        except TimeoutError:
            continue
        except OSError:
            gone = True
    assert gone and endpoint.go() == want and endpoint.server._thread.is_alive()
    for c in [*silent, drip]:
        c.close()


def test_as_many_silent_clients_as_fit_only_delay_the_next_one(endpoint):
    held = [endpoint.bare() for _ in range(S.MAX_CONNECTIONS)]
    assert endpoint.go() == {"by": "asmh-verification-controller"}              # served once their time is over
    for c in held:
        c.close()


# ---------------------------------------------------------------------------------------------- EV2-06, EV2-10: the verdict
def test_a_qualified_verdict_needs_a_manifest_signed_for_qualified_use():
    e, seen = T.evidence(), []
    typed = T.typed("PASS read all")
    v = Q.decide(e, ask=lambda t: seen.append(t) or typed(t), **T.signer("QUALIFIED"))
    reg = T.register(use="QUALIFIED")
    assert "signed for: DEVELOPMENT use" in seen[0] and "does not count" in seen[0]
    assert any("signed for DEVELOPMENT use" in p for p in Q.verdict_problems(e, v, reg, require_use="QUALIFIED"))
    e["manifest"]["use"] = "QUALIFIED"
    v = Q.decide(e, ask=T.typed("PASS read all"), **T.signer("QUALIFIED"))
    assert Q.verdict_problems(e, v, reg, require_use="QUALIFIED") == []


def test_only_a_task_that_succeeded_needs_evidence_and_it_must_have_passed():
    good = {"candidate": "c" * 40, "state": "SUCCEEDED", "evidence": ["evd_1"], "outcomes": {"evd_1": "PASS"}}
    e = T.evidence()

    def why(**tasks):
        return [p for p in Q.readiness_problems({**e, "verification": tasks}) if "signed evidence" in p]
    empty = {"candidate": "d" * 40, "evidence": [], "outcomes": {}}
    for state in ("CANCELLED", "INVALIDATED", "FAILED_TERMINAL"):
        assert why(t1=good, t2={**empty, "state": state}) == []
        assert why(t2={**empty, "state": state})                                 # but something must have been verified
    assert why(t1=good, t2={**empty, "state": "SUCCEEDED"}) and why(t1=good, t2=empty)
    assert why(t1={**good, "outcomes": {"evd_1": "FAIL"}}) and why(t1={k: v for k, v in good.items() if k != "outcomes"})
    seen, typed = [], T.typed("PASS read all")
    Q.decide({**e, "verification": {"t1": {**good, "evidence": ["evd_1", "evd_2"], "outcomes": {"evd_1": "PASS", "evd_2": "FAIL"}},
                                    "t2": {**empty, "state": "CANCELLED"}}},
             ask=lambda t: seen.append(t) or typed(t), **T.signer())
    assert "task t2 is CANCELLED" in seen[0] and "evidence evd_2 of task t1 says FAIL" in seen[0]


def test_an_evidence_record_is_listed_with_its_worst_outcome():
    rows = [{"evidence_id": "e1", "outcome": "PASS"}, {"evidence_id": "e1", "outcome": "FAIL"}, {"evidence_id": "e2", "outcome": "PASS"},
            {"evidence_id": None, "outcome": "PASS"}]
    assert Q._signed_evidence({"observed": rows}) == {"evidence": ["e1", "e2"], "outcomes": {"e1": "FAIL", "e2": "PASS"}}
    assert Q._signed_evidence(None) == {"evidence": [], "outcomes": {}}


# ---------------------------------------------------------------------------------------------- VIR-01, VIR-02
def test_the_public_summary_names_no_hidden_check_anywhere():
    ids = ["div-by-zero-returns-400", "path-is-slash-divide"]
    s = A.public_summary({"acceptance": {"suite": "e07", "checks": 2, "waiting": [ids[0]],
                                         "manifest": {"signer": "prateek-qa", "acceptance": {"digest": "sha256:ab", "checks": ids}}},
                          "statuses": {f"check:{ids[0]}.code": "PASS", "run:1": "DONE"}, "tasks": [{"kind": "BUILD", "note": ids[1]}],
                          "final_state": ids[1]})
    assert not [i for i in ids if i in json.dumps(s)]
    assert s["acceptance"]["manifest"]["acceptance"] == {"checks": 2, "digest": "sha256:ab"} and s["acceptance"]["checks"] == 2
    assert s["statuses"]["run:1"] == "DONE" and s["tasks"][0]["kind"] == "BUILD"


@pytest.mark.parametrize("change, said", [
    (lambda r: [x.update(missed=x["missed"] + 1, detected=x["detected"] - 1) for x in r["per_level"] if x["detected"]], "do not meet"),
    (lambda r: [x.update(false_alarms=r["suite"]["known_good_candidates"]) for x in r["per_level"]], "do not meet"),
    (lambda r: r["thresholds"].update(max_fnr_mandatory=1.0, max_fpr=1.0), "not the ones its counts and the policy give"),
    (lambda r: r["per_level"][0].update(fnr=0.123), "not the ones its counts and the policy give"),
    (lambda r: r["per_level"][0].update(detected=r["per_level"][0]["detected"] + 1), "do not count every seeded candidate"),
    (lambda r: r.update(per_level=[]), "do not meet"),
    (lambda r: r["per_level"][0].update(detected="3"), "malformed"),
    (lambda r: r["suite"].update(known_good_candidates=0), "do not meet")])
def test_a_signed_status_the_counts_contradict_is_not_believed(suite_world, change, said):  # noqa: F811
    w = suite_world
    shared = H.aggregate(w.raw)
    assert shared["report"]["status"] == "VALID"
    change(shared["report"])
    signed = H.sign_result(w.owner, shared, w.approval, confirm=HT.yes, now=HT.NOW + timedelta(hours=2))
    assert any(said in p for p in HT.status(w, result=signed))


def test_a_need_that_cannot_be_read_is_a_wait_and_not_the_end_of_the_run():
    """EV2-01: what a person must do is read outside every actor's turn, so one refused read ended the whole trial. It is
    listed as a need of its own; the run waits and reads it again. Trusts the error the port raised."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as IF
    p, *_ = IF._manifest_world(InMemoryStateStore(), given="none")

    def unreadable(pid):
        raise Unavailable("the store of the need is away")
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), human_dependencies={"x": unreadable})
    assert [d for d in c.pending_human() if d.get("dependency") == "x"] == [
        {"dependency": "x", "kind": UNREADABLE_NEED, "action": "could not be read: Unavailable: the store of the need is away"}]
