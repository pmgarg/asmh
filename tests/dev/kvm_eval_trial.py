"""THROWAWAY REHEARSAL, never evidence and never merged: the protected free run's own content, options and live human wait
(tests/dev/kvm_real_protected_e05.py) in Firecracker microVMs, with a synthetic owner key that signs every packet. No
provider route, no model spend, no paid-runner state. It replaces the KVM trial file on this branch only."""
import atexit, shutil, tempfile
import json, os, re, threading, time
from pathlib import Path
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import REGISTER_FORMAT, load_credential
from tests.dev import kvm_real_model_trial as K, kvm_real_protected_e05 as E, protected_run_product as P
from tests.dev import cp21_trial_drive_drill as D
from tests.dev.test_cp23_trial_requirement_review import _owner, _cli, _confirm
from tests.dev.test_evidence import producer, signer, verifier  # noqa
from tests.dev.test_pi_composed import pi_image  # noqa
HERE = Path(tempfile.mkdtemp(prefix="zr-", dir="/tmp")); atexit.register(shutil.rmtree, HERE, True)
OUT = HERE / "out"; OUT.mkdir()
(HERE / "dk").mkdir(mode=0o700); os.environ["ASMH_DEV_KEY_ROOT"] = str(HERE / "dk")
def test_r(producer, verifier, policy_trust, signed_base, monkeypatch, tmp_path, pi_image):
    entry, cred = _owner(tmp_path/"keys"); reg = tmp_path/"gov"/"register.json"; reg.parent.mkdir()
    reg.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    home=tmp_path/"home"; home.mkdir(mode=0o700)
    state=HERE/"s"
    from asmh.core.api import workdirs
    for k,v in {TR.KEY_ENV: home/".config"/"asmh"/"trial-state-key", TR.REVIEWER_REGISTER_ENV: reg, "ASMH_SOURCE_REVIEW_DIR": tmp_path/"src", "ASMH_RUN_ARCHIVE": tmp_path/"archive","GITHUB_RUN_ID":"local1"}.items(): monkeypatch.setenv(k,str(v))
    state.mkdir(mode=0o700, exist_ok=True)
    stop=threading.Event(); log=open(OUT/"sign.log","w"); t0=time.time()
    def signing():
        c=load_credential(cred); cli=_cli()
        while not stop.wait(3):
            try:
                for d in (state/"requirement-review").glob("prj_*"):
                    from asmh.evals.requirement_review import owner_steps
                    for s in owner_steps(state/"requirement-review", d.name):
                        if Path(s["out"]).exists(): continue
                        pk=json.loads(Path(s["packet"]).read_text())
                        (OUT/f"{s['step']}.json").write_text(json.dumps(pk,indent=1))
                        x=cli.stakeholder_map(c,pk,confirm=_confirm) if s["step"]=="stakeholder-map" else cli.requirement_review(c,pk,verdicts=[f"{i}=PASS:read {i}" for i in pk["items"]],notes="",confirm=_confirm)
                        tmp=Path(s["out"]+".tmp"); tmp.write_text(json.dumps(x)); tmp.rename(s["out"]); print(f"{time.time()-t0:.0f}s signed {s['step']}",file=log,flush=True)
                for f in (tmp_path/"src").glob("run-*/*/packet.json"):
                    if (f.parent/"decision.json").exists() or any(f.parent.glob("decision.json.applied-*")): continue
                    pk=json.loads(f.read_text()); (OUT/"source.json").write_text(json.dumps(pk,indent=1))
                    x=cli.source_review(c,pk,verdicts=[f"{i['item']}=PASS" for i in pk["checklist"]],notes="",confirm=_confirm)
                    tmp=f.parent/"d.tmp"; tmp.write_text(json.dumps(x)); tmp.rename(f.parent/"decision.json"); print(f"{time.time()-t0:.0f}s signed source {f.parent.name}",file=log,flush=True)
            except Exception as e: print(f"{time.time()-t0:.0f}s {type(e).__name__} {e}"[:600],file=log,flush=True)
    th=threading.Thread(target=signing,daemon=True); th.start()
    real=__import__("asmh.evals.conductor",fromlist=["Conductor"]).Conductor; rr=real.round; st={"n":0}; rl=open(OUT/"rounds.log","w")
    def r(self,rec):
        x=rr(self,rec); a=[f"{y['actor']}:{str(y['action'])[:260]}" for y in rec.actions[st["n"]:] if y["actor"] not in("scheduler","trace")]; st["n"]=len(rec.actions)
        if a: print(f"== {rec.rounds} {time.time()-t0:.0f}s {[str(e)[:200] for e in rec.errors][-1:]}",*a,sep="\n   ",file=rl,flush=True)
        return x
    monkeypatch.setattr(real,"round",r)
    content=P.compose(monkeypatch)
    try:
        report=K.drive_trial(ledger_run="rehearsal-cp33",budget=0.3,state=state,report_path=Path(os.environ["ASMH_KVM_REPORT"]),producer=producer,verifier=verifier,
          policy_bundle=(policy_trust,signed_base),monkeypatch=monkeypatch,environment=D.environment,plane=lambda a,b,g:{"pi":True,"microvm":{"artefacts":Path(os.environ["ASMH_BENCH_ARTEFACTS"]),"rootfs":Path(os.environ["ASMH_TRIAL_ROOTFS"])},**content},carry_of=K._pi_carry,conductor_opts=E.CONDUCTOR_OPTS)
        report["e05_gate"]=E.e05_gate(report)
        Path(os.environ["ASMH_KVM_REPORT"]).write_text(json.dumps(report,indent=1,default=str)); print(report["e05_gate"])
        assert report["model_calls"]==0
        assert "MICROVM" in report["isolation"] and not any(i.startswith(("CONTAINER","UNAUTH")) and "run:" in i for i in report["isolation"]), report["isolation"]
        assert report["e05_gate"].startswith("TERMINAL PASS")
    finally:
        stop.set()
        print("SIGN LOG", (OUT/"sign.log").read_text(), "ROUNDS", (OUT/"rounds.log").read_text()[-6000:], flush=True)
