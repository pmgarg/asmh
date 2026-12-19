"""Checkpoint 23 TB-2: the owner's requirement review on the real-model trial's runner path ($0, scripted).

Before: the real-model trial driver (tests/dev/kvm_real_model_trial.py drive_trial, the F.trial path it uses and its
resume) never composed ControlPlane.requirement_review_dir, so a real run had no channel for the owner's signed
stakeholder map and REQUIREMENT_REVIEW: it waited at REQUIREMENTS (AWAITING_HUMAN) with nothing written for the owner
to sign, and no later generation could ever ingest a signature. Now the driver composes
asmh.evals.requirement_review.RequirementReviewChannel (as the source review: packets on the runner, under the
trial's state directory; signatures verified against the governance reviewer register; no DEVELOPMENT stand-in), the
plane's `signed_requirement_review` maintenance job writes the packets and ingests the signed files, and the report
(printed in the job log) and <review dir>/OWNER-STEPS.txt carry the exact reviewer_cli commands.

The cycle test drives the REAL driver one process per generation (tests/dev/cp21_trial_drive_drill.py with
ASMH_DRILL_REQUIREMENT_REVIEW=1: kvm_real_model_trial._requirement_review itself), with scripted agents, a synthetic
OWNER_APPROVER key made for the test (ssh-keygen, empty passphrase) in a temporary register: never a real key.

Trust anchors (owner standing rule):
* the reviewer register: $ASMH_REVIEWER_REGISTER, the copy of the PROTECTED governance ref's register (owner-written;
  the runner user can read it, the workflow fetches it outside the checkout). Never the run's state directory, the
  review directory or the dispatched checkout (TR.governance_register refuses a path inside the checkout).
* the owner role of the signer: derived from that register's ACTIVE OWNER_APPROVER entries (RequirementReviewChannel
  .principals), never from a file in the review directory.
* the packets and signed files in <state>/requirement-review: writable by the runner user (and so by anything running
  as it); UNTRUSTED input. C verifies every signed file against the register and committed state (review id, set
  digest, binding, items, the open ask) before anything is recorded; the packet file on disk is not trusted.
Probes: ABSENT (no signed file: the trial waits AWAITING_HUMAN, resumable, nothing recorded); EMPTY (an empty decision
file is refused aside, nothing recorded); OLDER COPY (a decision for an earlier ask is refused: P2-RV-03, and here the
ingested file is consumed once and the generation after it records nothing twice); CONSISTENT FORGERY (a map and a
decision signed with a key the governance register does not hold, written with a matching register INSIDE the review
directory: refused, nothing recorded); ALTERNATE PATH/ROUTE (the signed file of the right project under another
project's directory is never read; no DEVELOPMENT stand-in decides on a channel trial; a register inside the checkout
is refused).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, thaw
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import OWNER_APPROVER, REGISTER_FORMAT, ReviewerRegister, ReviewerTrust, _provision_ssh, \
    load_credential
from tests.dev.test_integration_flow import needs_grader

ROOT = Path(__file__).resolve().parents[2]
BASE = "rm-drill-cp23-rr"
OWNER_ID = "owner-test-approver"


def _confirm(summary: str) -> str:
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


def _cli():
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


def _owner(tmp_path: Path, identity: str = OWNER_ID):
    tmp_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    entry = _provision_ssh(tmp_path / f"{identity}.json", identity, OWNER_APPROVER, now=None, passphrase="")
    return entry, tmp_path / f"{identity}.json"


def _drill(state: Path, ledger_run: str, register: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    home = state.parent / "home"                  # never the runner's ~/.config/asmh: keys and witness stay in tmp
    home.mkdir(mode=0o700, exist_ok=True)
    env.update({"HOME": str(home), TR.KEY_ENV: str(home / ".config" / "asmh" / "trial-state-key"),"ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"), "PYTHONPATH": str(ROOT),
                "ASMH_DRILL_LEDGER_RUN": ledger_run, "ASMH_DRILL_BUDGET_USD": "2.0", "ASMH_DRILL_SPEND_USD": "0",
                "ASMH_DRILL_FAIL_BEFORE_MODEL": "0", "ASMH_DRILL_KILL_AFTER_COMMITS": "0",
                "ASMH_DRILL_REQUIREMENT_REVIEW": "1", "ASMH_DRILL_ADVANCE_S": "31",
                TR.REVIEWER_REGISTER_ENV: str(register),
                "ASMH_RUN_ARCHIVE": str(state.parent / "archive"), "GITHUB_RUN_ID": ledger_run})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/dev/cp21_trial_drive_drill.py::test_generation"], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=1500)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    return json.loads((state.parent / f"result-{ledger_run}.json").read_text())


RUNNER = "asmh-paid-drill"


def _run_command(step: dict, credential: Path, *, register: Path, owner_dir: Path, extra=()) -> None:
    """Run the EXACT commands the trial printed for the owner (checkpoint 24 / CP23-05: export on the runner, sign
    offline on the owner's machine from the transferred request only, import on the runner), in process so the
    confirmation phrase can be typed by the test. Placeholders: the runner name, the governance register copy, the
    digest export printed and the owner's own credential."""
    import contextlib
    import io
    import shutil
    cli = _cli()

    def argv_of(cmd: str, fill: dict) -> list[str]:
        argv = shlex.split(cmd)
        assert argv[:2] == ["python", "tools/reviewer_cli.py"], argv
        return [fill.get(a, a) for a in argv[2:]]

    for k in ("export", "import"):
        assert "--credential-file" not in step[k] and "$ASMH_REVIEWER_CREDENTIAL_FILE" not in step[k], step[k]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(argv_of(step["export"], {"$RUNNER_NAME": RUNNER})) == 0
    digest = json.loads(buf.getvalue().strip().splitlines()[-1])["request_digest"]
    owner_dir.mkdir(parents=True, exist_ok=True)
    req = Path(step["transfer_out"])
    shutil.copyfile(req, owner_dir / req.name)                      # transfer out: the request only
    argv = argv_of(step["sign_offline"], {"$REQUEST_DIGEST": digest, "$ASMH_REVIEWER_CREDENTIAL_FILE": str(credential)})
    assert str(req.parent) not in step["sign_offline"], step["sign_offline"]       # no runner path on the owner side
    cwd = os.getcwd()
    os.chdir(owner_dir)
    try:
        assert cli.main(argv + list(extra), confirm=_confirm) == 0
        signed = owner_dir / argv[argv.index("--out") + 1]
    finally:
        os.chdir(cwd)
    shutil.copyfile(signed, step["transfer_back"])                  # transfer back: the signed decision only
    assert cli.main(argv_of(step["import"], {"$RUNNER_NAME": RUNNER, "$ASMH_REVIEWER_REGISTER": str(register)})) == 0
    assert Path(step["out"]).is_file()


def _store_view(state: Path):
    s = SqliteStateStore(state / "trial.db")
    try:
        with s.read() as u:
            maps = [thaw(m.data) for m in u.projections.list("record:stakeholder_map")]
            reviews = [thaw(r.data) for r in u.projections.list("record:requirement_review")]
            reqs = [(q.state, thaw(q.data).get("project_id")) for q in u.projections.list("requirement")]
            prj = [(x.entity_id, x.state) for x in u.projections.list("project")]
        return {"maps": maps, "reviews": reviews, "requirements": reqs, "projects": prj}
    finally:
        s.close()


@needs_grader
def test_a_real_run_pauses_for_the_owners_signed_map_and_review_and_the_resumed_run_ingests_them(tmp_path):
    root = tmp_path / "runner"
    root.mkdir(mode=0o700)
    state = root / "st"
    entry, cred = _owner(tmp_path / "owner-keys")
    register = tmp_path / "governance-ref" / "register.json"          # the protected ref's copy (outside the state)
    register.parent.mkdir()
    register.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    (root / "reviewers.json").write_text(register.read_text())        # the drill's source review reads this copy

    # generation 0: the requirements are submitted; nobody confirmed the map: the trial waits, resumable
    g0 = _drill(state, BASE, register)
    assert g0["report"]["outcome"] == "AWAITING_HUMAN" and g0["final_state"] == "REQUIREMENTS", g0
    rec = g0["record"]
    assert rec["status"] == TR.SUSPENDED and TR.resumable(rec), rec
    rr = g0["requirement_review"]
    assert rr["dir"] == str(state / "requirement-review") and rr["owners"] == [OWNER_ID], rr
    (step,) = rr["owner_steps"]                                        # ABSENT: exactly what the owner must sign
    prj = rec["project_id"]
    assert step["step"] == "stakeholder-map"
    assert step["packet"] == str(state / "requirement-review" / prj / "stakeholder-map-packet.json")
    assert step["out"] == str(state / "requirement-review" / prj / "stakeholder-map.json")
    assert shlex.split(step["export"]) == [
        "python", "tools/reviewer_cli.py", "export-request", "--kind", "stakeholder-map", "--packet", step["packet"],
        "--runner", "$RUNNER_NAME", "--out", step["transfer_out"]]
    assert shlex.split(step["import"]) == [
        "python", "tools/reviewer_cli.py", "import-decision", "--request", step["transfer_out"], "--decision",
        step["transfer_back"], "--runner", "$RUNNER_NAME", "--register", "$ASMH_REVIEWER_REGISTER", "--ledger",
        str(state / "requirement-review" / "owner-decisions-used"), "--out", step["out"]]
    assert shlex.split(step["sign_offline"])[2:4] == ["sign-offline", "--request"]
    steps_txt = (state / "requirement-review" / "OWNER-STEPS.txt").read_text()
    assert all(step[k] in steps_txt for k in ("export", "sign_offline", "import"))
    assert "never put it on this runner" in steps_txt
    v = _store_view(state)
    assert v["maps"] == [] and v["reviews"] == [] and {s for s, _ in v["requirements"]} == {"PROPOSED"}, v

    # the owner signs the map OFF the runner with the printed commands (export / sign offline / import)
    _run_command(step, cred, register=register, owner_dir=tmp_path / "owner-machine" / "map")
    # generation 1: the job ingests the map (HUMAN, signer = owner), opens the review, writes its packet, waits again
    g1 = _drill(state, f"{BASE}-resume-1", register)
    assert g1["report"]["outcome"] == "AWAITING_HUMAN" and g1["final_state"] == "REQUIREMENTS", g1
    assert g1["record"]["status"] == TR.SUSPENDED and TR.resumable(g1["record"])
    v = _store_view(state)
    (m,) = v["maps"]
    assert m["use"] == "HUMAN" and m["recorded_by"]["id"] == OWNER_ID, m
    assert m["authentication"]["path"] == "SIGNED_REVIEWER_KEY", m["authentication"]
    (rstep,) = g1["requirement_review"]["owner_steps"]
    assert rstep["step"] == "requirement-review" and rstep["ask"], rstep
    packet = json.loads(Path(rstep["packet"]).read_text())
    assert packet["project_id"] == prj and Path(rstep["packet"]).parent.parent == state / "requirement-review" / prj
    assert [r["status"] for r in v["reviews"]] == ["OPEN"], v["reviews"]

    # the owner reviews the set with the printed command (every item PASS with evidence)
    _run_command(rstep, cred, register=register, owner_dir=tmp_path / "owner-machine" / "review",
                 extra=[a for i in packet["items"] for a in ("--verdict", f"{i}=PASS:read {i}")])
    # generation 2: the job ingests the signed review, B grants the REVIEW, the SPEC approvals follow: past REQUIREMENTS
    g2 = _drill(state, f"{BASE}-resume-2", register)
    assert g2["final_state"] not in ("DISCOVERY", "REQUIREMENTS"), g2
    assert g2["requirement_review"]["owner_steps"] == [], g2["requirement_review"]
    v = _store_view(state)
    (r,) = [r for r in v["reviews"] if r.get("status") == "DECIDED"]
    assert r["use"] == "HUMAN" and r["reviewer"]["id"] == OWNER_ID and r["authentication"]["path"] == "SIGNED_REVIEWER_KEY"
    assert all(x["verdict"] == "PASS" for x in r["verdicts"].values())
    assert {s for s, p in v["requirements"] if p == prj} == {"APPROVED"}, v["requirements"]
    # consumed once: both signed files moved aside as ingested, nothing left to answer a later ask
    d = state / "requirement-review" / prj
    assert not (d / "stakeholder-map.json").exists() and not Path(rstep["out"]).exists()
    assert list(d.glob("stakeholder-map.json.ingested-*")) and list(Path(rstep["out"]).parent.glob("decision.json.ingested-*"))
    assert all(not str(x.get("use")) == "DEVELOPMENT" for x in v["maps"] + v["reviews"])      # no stand-in decided


# ------------------------------------------------------------------------------------- the probes, in process
@pytest.fixture
def channel_plane(tmp_path):
    """A plane composed as the trial composes it with the owner's channel (F.trial's Platform kwargs), with the
    project's set submitted and no map."""
    from asmh.core.api import InMemoryStateStore
    from asmh.evals.api import RequirementReviewChannel
    from tests.dev.test_cp23_fix2_review import _submitted
    from tests.dev.test_integration_flow import OPERATOR_DIRECTORY, Platform
    from asmh.policy.approvals import Directory
    entry, cred = _owner(tmp_path / "owner-keys")
    ch = RequirementReviewChannel(tmp_path / "rv", ReviewerTrust(ReviewerRegister([entry])))
    directory = Directory({**{k: dict(v) for k, v in OPERATOR_DIRECTORY.principals.items()}, **ch.principals})
    s = InMemoryStateStore()
    p = Platform(s, directory=directory, reviewer_trust=ch.trust, requirement_review_dir=ch.review_dir)
    _submitted(p, map_=False)
    yield p, ch, cred, tmp_path
    s.close()


def _job(p):
    return p.cp.maintenance(p.prj).jobs["signed_requirement_review"].fn


def test_the_channel_derives_owners_from_the_register_only_and_needs_one(tmp_path):
    from asmh.evals.api import RequirementReviewChannel
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER
    owner, _ = _owner(tmp_path / "a")
    (tmp_path / "b").mkdir(mode=0o700)
    verifier = _provision_ssh(tmp_path / "b" / "v.json", "verifier-x", INDEPENDENT_VERIFIER, now=None, passphrase="")
    revoked, _ = _owner(tmp_path / "c", "owner-revoked")
    reg = ReviewerRegister([owner, verifier, {**revoked, "status": "REVOKED"}])
    ch = RequirementReviewChannel(tmp_path / "rv", ReviewerTrust(reg))
    assert ch.principals == {OWNER_ID: {"kind": "human", "roles": ["owner"]}}
    with pytest.raises(ValueError, match="register"):
        RequirementReviewChannel(tmp_path / "rv", None)                       # no register: no channel (fail closed)
    # ALTERNATE PATH: the trial's register is never one inside the dispatched checkout
    with pytest.raises(TR.TrialStateError, match="inside the dispatched checkout"):
        TR.governance_register(str(ROOT / "governance/reviewers/register.json"), checkout=ROOT)


def test_a_map_signed_with_a_key_outside_the_governance_register_is_refused_even_with_its_own_register(channel_plane):
    """CONSISTENT FORGERY: a key the runner user made, with a register naming it written next to the forged file."""
    p, ch, _, tmp_path = channel_plane
    rogue, rogue_cred = _owner(tmp_path / "rogue-keys", OWNER_ID)        # same identity, another key
    _job(p)()
    mp = json.loads((ch.review_dir / p.prj / "stakeholder-map-packet.json").read_text())
    signed = _cli().stakeholder_map(load_credential(rogue_cred), mp, confirm=_confirm)
    (ch.review_dir / p.prj / "register.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [rogue]}))
    (ch.review_dir / p.prj / "stakeholder-map.json").write_text(json.dumps(signed))
    _job(p)()
    assert p.proj("record:stakeholder_map", p.prj) is None
    assert (ch.review_dir / p.prj / "refused.txt").exists() and not (ch.review_dir / p.prj / "stakeholder-map.json").exists()
    assert ch.owner_steps(p.prj)[0]["step"] == "stakeholder-map"            # still the owner's open step


def test_an_empty_file_or_another_projects_directory_records_nothing(channel_plane):
    """EMPTY and ALTERNATE PATH: an empty map file is refused aside; the owner's valid signature placed under another
    project's directory is never read for this project."""
    p, ch, cred, _ = channel_plane
    _job(p)()
    d = ch.review_dir / p.prj
    (d / "stakeholder-map.json").write_bytes(b"")
    _job(p)()
    assert p.proj("record:stakeholder_map", p.prj) is None and (d / "refused.txt").exists()
    signed = _cli().stakeholder_map(load_credential(cred), json.loads((d / "stakeholder-map-packet.json").read_text()),
                                    confirm=_confirm)
    other = ch.review_dir / "prj_other"
    other.mkdir()
    (other / "stakeholder-map.json").write_text(json.dumps(signed))
    _job(p)()
    assert p.proj("record:stakeholder_map", p.prj) is None
    (d / "stakeholder-map.json").write_text(json.dumps(signed))            # the right place: recorded, HUMAN
    _job(p)()
    assert p.proj("record:stakeholder_map", p.prj).data["use"] == "HUMAN"


def test_an_older_decision_never_answers_a_new_ask_and_owner_steps_follow_the_open_ask(channel_plane):
    """OLDER COPY: the review is decided once from the owner's signed file (consumed); a copy of that file put back
    answers nothing new (recorded once, no second record), and owner_steps names no step for an answered ask."""
    p, ch, cred, _ = channel_plane
    _job(p)()
    d = ch.review_dir / p.prj
    c = load_credential(cred)
    (d / "stakeholder-map.json").write_text(json.dumps(_cli().stakeholder_map(
        c, json.loads((d / "stakeholder-map-packet.json").read_text()), confirm=_confirm)))
    _job(p)()
    _job(p)()
    (step,) = ch.owner_steps(p.prj)
    packet = json.loads(Path(step["packet"]).read_text())
    signed = _cli().requirement_review(c, packet, verdicts=[f"{i}=PASS:read {i}" for i in packet["items"]], notes="",
                                       confirm=_confirm)
    Path(step["out"]).write_text(json.dumps(signed))
    _job(p)()
    recs = [r for r in p.listing("record:requirement_review") if r.data.get("status") == "DECIDED"]
    assert len(recs) == 1 and recs[0].data["use"] == "HUMAN" and ch.owner_steps(p.prj) == []
    before = {r.entity_id: r.version for r in p.listing("record:requirement_review")}
    Path(step["out"]).write_text(json.dumps(signed))                         # the older copy, put back
    _job(p)()
    after = {r.entity_id: r.version for r in p.listing("record:requirement_review")}
    assert after == before                                                   # nothing recorded twice or anew
    assert not Path(step["out"]).exists()                                    # moved aside (refused or consumed)
    assert ch.owner_steps(p.prj) == []
