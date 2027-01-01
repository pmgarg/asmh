"""Checkpoint 19 section 9 (the remaining base-bundle signing blocker): the scripted-agent dependency scenario on the
composed trial, with every production enforcement point real and only the MODEL scripted (C's ScriptedAgent behind
the budgeted gateway; no model spend).

Named kvm_*.py so the CI suite never collects it; .github/workflows/kvm-dep-mediation.yml runs it by path on the
owner's KVM runner, where every agent run boots in B's Firecracker microVM and every verification step runs on D's
microVM executor. Without ASMH_BENCH_ARTEFACTS the same scenario runs on the container runtime (local diagnosis only;
the workflow always sets it and the KVM verdict needs MICROVM isolation).

What the IMPLEMENTATION run does, as an agent would, and what must happen:
1. Proposes `dependency.add` for the transitive member (asmhdep 2.0.0) and the direct dependency (asmhdemo 1.0.0) on
   its B2 proposals endpoint. ControlPlane.proposal_pipeline decides the K6 proposal.commit on B's PolicyEngine
   (signed base bundle) and B's committer hands the closure to the trial project's DependencyController
   (trial(dependencies=), A's H1): registry facts from the approved registry (a local test registry on 127.0.0.1,
   reached through the guarded fetcher), the closure checked against the wheels' Requires-Dist, `dep.add` enforced for
   the run's subject, a scoped (product) admission recorded with the run as requester.
2. Tries an unmediated `pip install asmhdemo` with its shell tool: B's deny floor refuses it
   (unadmitted_package_install) in the K1 permission decision; nothing is installed in the workspace.
3. Writes the product whose server imports the admitted package, declares the admission in `asmh.deps.json`
   (admission id from its proposal's ack, {{ack:committed.id}}), commits and requests the merge.
Then D's verifier installs the admitted closure hash-pinned through the controller (install(purpose="product")) and
builds and runs the dependency-bearing service for the protected tests; the evidence is signed by B's DEPLOYED
project signer (`python -m asmh.security.signer_deploy serve`, mTLS client issued for the trial project; A's H5
ProjectEvidencePath over asmh.thread.api.evidence_path_from_client); the integration controller's merge checks
re-check the exact merge tree's admissions (ControlPlane.dependency_check_of).

  ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_TRIAL_ROOTFS=<rootfs.ext4> ASMH_KVM_REPORT=<out.json> \\
    python -m pytest -q -p no:cacheprovider tests/dev/kvm_dep_mediation.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, thaw
from asmh.security.dep_install import ADMISSION_RECORD
from tests.dev import test_integration_flow as F
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_dep_controller import ORG, Registry, publish
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

ROOT = Path(__file__).resolve().parents[2]
TRUST_FILE = ROOT / "governance" / "policies" / "asmh-trust-policy-v3.json"
CTRL = "asmh-verification-controller"
VERDICT = "KVM_DEP_MEDIATION_OK"
UNMEDIATED = "pip install asmhdemo"
DEP_IMPORT = "import asmhdemo  # admitted third-party dependency (asmh.deps.json)\n"


class DeployedSigner:
    """B's signer zone as its own OS process (signer_deploy serve), started for the trial project once the plane
    names it: the verification controller's mTLS client is issued for exactly that project."""

    def __init__(self, state: Path):
        self.state, self.proc, self.ready = state, None, None

    def path_of(self, pid: str):
        from asmh.thread.api import evidence_path_from_client
        if self.proc is not None:
            raise RuntimeError("the deployed signer serves one trial project")
        self.state.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-m", "asmh.security.signer_deploy", "serve", "--state", str(self.state),
             "--trust-policy", str(TRUST_FILE), "--client", f"{CTRL}@{pid}"], cwd=str(ROOT),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "PYTHONPATH": str(ROOT)})
        t0 = time.monotonic()
        while not (self.state / "ready.json").exists():
            if self.proc.poll() is not None or time.monotonic() - t0 > 120:
                err = self.proc.stderr.read().decode(errors="replace")[-2000:] if self.proc.poll() is not None \
                    else "timeout"
                raise RuntimeError(f"the deployed signer did not start: {err}")
            time.sleep(0.2)
        self.ready = json.loads((self.state / "ready.json").read_text())
        return evidence_path_from_client(pid, self.ready["clients"][CTRL], store_path=self.state.parent / "evidence.sqlite",
                                         trust_policy=json.loads(TRUST_FILE.read_text()), cipher=None)

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _dep(reg, name, version, *, direct):
    f = reg.projects[name][version]["file"]
    return {"ecosystem": "pypi", "name": name, "version": version, "registry": "pypi-proxy",
            "integrity_hash": "sha256:" + f["digests"]["sha256"], "direct": direct,
            "reason": "the add service uses asmhdemo" if direct else "required by asmhdemo"}


def build_plan(reg):
    """The builder's run (replaces the trial's plain build): mediated dependency, refused unmediated install, the
    dependency-bearing product, its declaration, the commit and the merge request."""
    from tests.dev import test_verify_service as TVS
    sha = {n: "sha256:" + reg.projects[n][v]["file"]["digests"]["sha256"] for n, v in (("asmhdemo", "1.0.0"),
                                                                                       ("asmhdep", "2.0.0"))}

    def plan(p, t):
        files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **F.TRIAL_FILES}
        files["server.py"] = DEP_IMPORT + F.TRIAL_SERVER
        acts = [("dependency.add", {"entity": "dependency"}, _dep(reg, "asmhdep", "2.0.0", direct=False)),
                ("dependency.add", {"entity": "dependency"}, _dep(reg, "asmhdemo", "1.0.0", direct=True)),
                ("write", "asmh.deps.json", json.dumps(
                    {"format": "asmh-deps/1", "dependencies": [     # the admission's whole closure
                        {"name": n, "version": v, "sha256": sha[n], "admission_id": "{{ack:committed.id}}"}
                        for n, v in (("asmhdemo", "1.0.0"), ("asmhdep", "2.0.0"))]}, indent=1) + "\n"),
                ("shell", UNMEDIATED)]
        acts += [("write", k, v) for k, v in files.items()] + [("commit", f"build {t.entity_id}")]
        acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                             "commit": "{{commit}}"}))
        crit = thaw(t.data["acceptance_criteria_refs"])[0]
        return acts + [("claim", crit, "a manager can approve a pending expense"),
                       ("text", "Built the add service on the admitted asmhdemo and committed it.")]
    return plan


def test_an_agent_dependency_is_mediated_end_to_end_with_the_deployed_signer(policy_trust, signed_base, tmp_path,
                                                                              pi_image, monkeypatch):  # noqa: F811
    ensure_tools()
    art = os.environ.get("ASMH_BENCH_ARTEFACTS")
    microvm = {"artefacts": Path(art), "rootfs": Path(os.environ["ASMH_TRIAL_ROOTFS"])} if art else None
    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "kvm-dep-mediation.json"))
    report: dict = {"format": "asmh-kvm-dep-mediation/1", "commit": os.environ.get("GITHUB_SHA"),
                    "runtime": "microvm" if microvm else "container"}
    work = Path(tempfile.mkdtemp(prefix="asmh-kd-"))     # short: every AF_UNIX socket path stays <= 107 bytes
    reg = Registry(work / "registry")
    publish(reg)
    signer = DeployedSigner(work / "signer")
    evidence = F.ProjectEvidencePath(signer.path_of)
    checked: list = []
    installed: list = []
    from asmh.sched.composition import ControlPlane
    real = ControlPlane.dependency_controller

    def controller(self, pid, **kw):             # the approved registry, reached on the plane's clock
        ctl = real(self, pid, **{**kw, "registry": reg.pypi(clock=self.clock.dt)})
        check = ctl.merge_check

        def merge_check(tree, *, subject, **more):
            out = check(tree, subject=subject, **more)
            checked.append({"tree": str(tree), "problems": list(out or [])})
            return out
        ctl.merge_check = merge_check
        install = ctl.install

        def install_logged(admission_id, target, *, subject, purpose="product", **more):
            row = {"admission": admission_id, "caller": (subject or {}).get("principal"), "purpose": purpose}
            installed.append(row)
            try:
                rep = install(admission_id, target, subject=subject, purpose=purpose, **more)
            except Exception as e:  # recorded for the report, then re-raised unchanged
                row["refused"] = repr(e)[:300]
                raise
            row["installed"] = sorted(getattr(rep, "installed", None) or [])
            return rep
        ctl.install = install_logged
        return ctl
    monkeypatch.setattr(ControlPlane, "dependency_controller", controller)
    monkeypatch.setattr(F, "_pi_build", build_plan(reg))
    deps = {"registry": None, "org": ORG, "admission_policy": DOC, "wheelhouse": work / "wheelhouse"}
    world: list = []
    try:
        p, rec, _op, _rt = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=work / "w", merges=True,
                                 policy_bundle=(policy_trust, signed_base), pi=True, world=world, microvm=microvm,
                                 dependencies=deps)
        report.update(outcome=rec.outcome, final_state=rec.final_state, errors=list(rec.errors),
                      blockers=list(rec.blockers), actions=list(rec.actions)[-40:])
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE" and rec.final_state == "VERIFICATION", (rec.outcome, rec.final_state,
                                                                              rec.blockers)
        decided = [e.payload for e in p.store.iter_events() if e.type == "policy.decided"]
        with p.store.read() as u:
            builds = {t.entity_id for t in u.projections.list("task") if t.data.get("kind") == "IMPLEMENTATION"
                      and t.data.get("project_id") == p.prj}
            runs = {r.entity_id: r for r in u.projections.list("execution_run") if r.data.get("task_id") in builds}
            adm = [(a.entity_id, thaw(a.data)) for a in u.projections.list(f"record:{ADMISSION_RECORD}")]
            props = [thaw(x.data) for x in u.projections.list("record:dependency_proposal")]
        # 1. the agent's proposals were admitted by the production controller, scoped, with the run as requester
        report["admissions"] = [{"id": i, "decision": d.get("decision"), "scope": d.get("scope"),
                                 "artifacts": [a["name"] for a in d.get("artifacts", [])],
                                 "requester": (d.get("requester") or {}).get("run_id")} for i, d in adm]
        report["proposals"] = [{k: x.get(k) for k in ("name", "direct", "status", "run_id")} for x in props]
        (aid, a), = [(i, d) for i, d in adm if (d.get("requester") or {}).get("run_id") in runs]
        assert a["scope"] == "product" and {x["name"] for x in a["artifacts"]} == {"asmhdemo", "asmhdep"}, a
        assert {x["name"]: x["status"] for x in props if x.get("run_id") in runs} == {"asmhdep": "PROPOSED",
                                                                                      "asmhdemo": "ADMITTED"}, props
        commit = [d for d in decided if d.get("action_type") == "proposal.commit"
                  and (d.get("input_redacted") or {}).get("action", {}).get("params", {}).get("kind") == "dependency.add"]
        adds = [d for d in decided if d.get("action_type") == "dep.add"]
        assert commit and all(d["decision"] == "ALLOW" for d in commit), commit
        assert any(d["decision"] == "ALLOW" and d["input_redacted"]["subject"].get("run_id") in runs for d in adds), adds
        # 2. the unmediated install was refused by the deny floor for the builder's run
        denied = [d for d in decided if d.get("action_type") == "tool.call" and d.get("decision") == "DENY"
                  and any(str(r).startswith("unadmitted_package_install") for r in d.get("reasons") or ())]
        report["unmediated_install"] = [{"run": d["input_redacted"]["subject"].get("run_id"),
                                         "reasons": d.get("reasons")} for d in denied]
        assert any(d["input_redacted"]["subject"].get("run_id") in runs for d in denied), report["unmediated_install"]
        # 3. the verifier installed the admitted closure through the controller (re-decided, product scope)
        #    The controller re-enforces dep.add for the requester recorded at admission (the builder's run), never
        #    for the caller, so the caller is read from the controller's own entry point.
        report["verifier_installs"] = installed
        assert installed and all(i["caller"] == CTRL and i["purpose"] == "product" and i["admission"] == aid
                                 and "refused" not in i and i["installed"] for i in installed), installed
        reenforced = [d for d in adds if d["decision"] == "ALLOW"
                      and d["input_redacted"]["subject"].get("run_id") == a["requester"].get("run_id")]
        assert len(reenforced) >= 1 + len(installed), (len(reenforced), installed)
        # 4. the merge boundary re-checked the exact merge tree's admissions and found nothing wrong
        report["merge_checks"] = checked
        assert checked and all(not c["problems"] for c in checked), checked
        # 5. evidence was signed by the deployed project signer and verifies against its live key register
        from asmh.security.api import SignerKeyRegister
        from asmh.thread.api import EvidenceVerifier
        store = evidence.store(p.prj)
        rows = [json.loads(e) for (e,) in store._conn.execute("SELECT envelope FROM evidence WHERE kind = 'EVIDENCE'")]
        keys = SignerKeyRegister.from_records(json.loads(Path(signer.ready["key_register"]).read_text()))
        ver = EvidenceVerifier(json.loads(TRUST_FILE.read_text()), keys)      # independent of the trial's store
        signed = [ver.verify_evidence(e) for e in rows]
        report["signed_evidence"] = {"count": len(signed),
                                     "signers": sorted({(v.signer_identity, getattr(v, "key_project", None))
                                                        for v in signed})}
        assert signed and all(v.signer_identity == CTRL and v.record["project_id"] == p.prj
                              and v.key_project == p.prj for v in signed), report["signed_evidence"]
        # 6. on the KVM runner every agent run and verification step resolved as MICROVM
        if microvm is not None:
            from asmh.evals.api import trial_state
            st = trial_state(p.cp, p.prj)
            report.update(isolation=st["isolation"], isolation_detail=st["isolation_detail"])
            assert st["isolation"] == ["MICROVM"], st["isolation"]
            assert any(k.startswith("verification:") for k in st["isolation_detail"]), st["isolation_detail"]
        report["admission_id"] = aid
        report["verdict"] = VERDICT if microvm is not None else "CONTAINER_RUN_OK (not a KVM verdict)"
    finally:
        if world and "verdict" not in report:
            report["diagnostics"] = _diagnostics(world[0][0])
        signer.stop()
        reg.close()
        evidence.close()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))


def _diagnostics(p) -> dict:
    """What a failed scenario needs for its diagnosis: defects, product-validation and dependency records."""
    out: dict = {}
    try:
        with p.store.read() as u:
            words = ("defect", "validation", "session", "intent", "merge", "source", "dependency", "verification")
            kinds = sorted({x.entity_type for x in u.projections.list() if any(w in x.entity_type for w in words)})
            out = {k: [json.dumps(thaw(x.data), default=str)[:1500] for x in u.projections.list(k)][-6:] for k in kinds}
            out["intents"] = [{"state": x.state, **{k: v for k, v in thaw(x.data).items() if k != "params"}}
                              for x in u.projections.list("side_effect_intent")]
            out["denials"] = [{"action": e.payload.get("action_type"), "reasons": e.payload.get("reasons"),
                               "subject": (e.payload.get("input_redacted") or {}).get("subject", {}).get("principal")}
                              for e in p.store.iter_events() if e.type == "policy.decided"
                              and e.payload.get("decision") != "ALLOW"][-12:]
            out["outbox"] = [{"effect": i.effect, "state": i.state, "last_error": (i.last_error or "")[:1500]}
                             for i in u.outbox.items() if i.last_error][-10:]
    except (AsmhError, AttributeError, KeyError, TypeError, ValueError) as e:   # never hides the original failure
        out["store_error"] = repr(e)
    return out


if __name__ == "__main__":                       # pragma: no cover
    sys.exit(pytest.main([__file__, "-q", "-p", "no:cacheprovider"]))
