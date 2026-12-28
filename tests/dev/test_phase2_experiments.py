"""S2.6.1 (FR-RS-08, AT-FR-RS-08, SR-16, RX3-07; LLD C09.9, C09.14 G03) on the running phase 2 plane: the control plane's
experiment task runs in a REAL Pi container under the research_experiment profile (scripted model), and the controller
replays its spike in a second container.

What the checks trust, and who can write it: the spike report, the scratch workspace and everything committed in it are the
agent's and prove nothing. The verdict is derived from the metrics the controller's own replay produced; the environment
digest, product snapshot and datasets come from `record:experiment_workspace` (adapter manager, written once); Not covered here: a microVM boot of the profile (no KVM in this lane)."""
from __future__ import annotations

import json
import os
import re
import subprocess
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.adapters.container.stores import workspace_problems as adapter_workspace_problems
from asmh.adapters.experiments import (INPUTS, MAX_READ_BYTES, MAX_READ_FILES, METRICS_FILE, MODES, NOTE_FILE, SCRATCH,
                                       ExperimentWorkspaces)
from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, Unavailable, thaw
from asmh.research import api as R
from asmh.sched.phase2_research import ResearchSettings
from asmh.security.roles import workspace_problems as sandbox_workspace_problems
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import EXPERIMENT_BUDGET, DictTransport
from tests.dev.test_dep_controller import ORG, Registry, publish
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import experiment, level2, plane, records, spike_report  # noqa: F401
from tests.dev.test_phase2_research_sources import OWN, Desk, call, pi, pi_image, wait_for  # noqa: F401

DATA = b"3\n4\n5\n"
DIGEST = "sha256:" + sha256(DATA).hexdigest()
BENCH = f'''import json, sys
rows = [int(x) for x in open("/datasets/{DIGEST.replace(":", "-")}")]
base = int(open("/product/base.txt").read())
json.dump([{{"name": "p95_ms", "option": "postgres", "value": base + sum(rows)}}], open("metrics.json", "w"))
'''


@pytest.fixture
def lab(pi, base_registry, tmp_path):  # noqa: F811
    """A plane whose experiment task is leased and prepared, with a product repository, one dataset and a registry."""
    regs = []

    def make(datasets=None, bundles=None):
        repo = tmp_path / "product.git-work"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "base.txt").write_text("20\n")
        for a in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "product"]):
            subprocess.run(["git", "-C", str(repo), *a], check=True)
        (tmp_path / "data.txt").write_bytes(DATA)
        store = InMemoryStateStore()
        f, t, model = pi(DictTransport({}), bind={"repo_of": lambda pid: repo}, experiment_budget=EXPERIMENT_BUDGET,
                         datasets=lambda pid: datasets or {DIGEST: tmp_path / "data.txt"},
                         plane_kw={"store": store, "policy_engine": IF._policy_engine(bundles or base_registry, store)})
        res, _ = level2(f)
        reg = Registry(tmp_path / "registry")
        regs.append(reg)
        publish(reg)
        f.cp.dependency_controller(f.prj, registry=reg.pypi(clock=f.p.clock.dt), org=ORG, admission_policy=DOC,
                                   wheelhouse=tmp_path / "wheelhouse")
        f.step()
        f.step()
        (exp,) = experiment(f)
        assert exp.state == "LEASED"
        return SimpleNamespace(f=f, t=t, model=model, reg=reg, res=res, task=exp.entity_id, run=exp.data["current_run_id"],
                               root=t.root.resolve())
    yield make
    for r in regs:
        r.close()


def prepared(x):
    x.t.experiments.prepare({"id": x.task, "project_id": x.f.prj})
    return x.t.experiments.record(x.task)


def dep(x, name, version, **kw):
    f = x.reg.projects.get(name, {}).get(version)
    return {"ecosystem": "pypi", "name": name, "version": version, "registry": "pypi-proxy", "scope": "SCRATCH", "reason": "spike",
            "integrity_hash": "sha256:" + (f["file"]["digests"]["sha256"] if f else "0" * 64), **kw}


def report(x, value=32, commands=("python3 bench.py",), digest=None):
    r = spike_report(x.f)
    r["metrics"][0]["value"] = value
    return x.f.by_run(x.run, dict(r, commands=list(commands), environment_digest=digest or prepared(x)["environment_digest"]))


def submit(rep):
    return call("propose", kind="spike_report.submit", body={"report": rep})


def shell(c):
    return call("shell", command=c)


def run(x, *script):
    x.model.script += [*script, {"text": "done"}]
    x.t.launcher.launch(x.run)
    x.f.cp.dispatcher.drain()
    with x.f.p.store.read() as u:
        errs = [(i.effect, i.last_error) for i in u.outbox.items() if i.last_error]
    assert x.f.p.state("execution_run", x.run) == "RUNNING", errs
    assert wait_for(lambda: x.f.p.state("execution_run", x.run) != "RUNNING"), x.model.tool_results()[-3:]
    return x.model.tool_results()


def ended(x):
    x.f.cp.dispatcher.drain()
    x.f.vc.work(x.f.prj)
    assert x.f.state(x.task) == "SUCCEEDED", thaw(x.f.p.proj("execution_run", x.run).data)
    done = x.f.step()
    x.f.cp.dispatcher.drain()
    return done + x.f.step()


def spikes(x):
    return [p.data["status"] for p in records(x.f, "spike_report")]


def test_an_experiment_works_only_in_its_scratch_and_a_consistent_spike_is_replayed_and_then_destroyed(lab):
    x = lab()
    rec = prepared(x)
    got = run(x, shell("cat /product/base.txt /datasets/*; pwd; cat asmh-experiment.json"),
              shell("echo x > /product/base.txt"), shell("echo x > /datasets/new"), shell("ls /assurance /evidence /state"),
              call("write", path="bench.py", content=BENCH), shell("python3 bench.py && cat metrics.json"), submit(report(x)))
    assert "20\n3\n4\n5\n/workspace" in got[0] and rec["environment_digest"] in got[0]
    assert all("exit code: 0" not in g and ("ead-only" in g or "ermission denied" in g) for g in got[1:3]), got[1:3]
    assert "exit code: 0" not in got[3]
    assert '"value": 32' in got[5] and '"ACCEPTED"' in got[6], got[4:]
    # CHK-12: the plan the container was started from is the profile's, checked as the sandbox manager checked it
    with x.f.p.store.read() as u:
        box = thaw(u.projections.get("record:sandbox", x.run).data)
    assert box["profile"] == R.EXPERIMENT_PROFILE and box["identity"] == "run-workload"
    assert box["stores"] == {"scratch_workspace": "rw", "product_snapshot": "ro", "dataset_registry": "ro", "context_bundle": "ro"}
    assert R.check_experiment_plan(R.ExperimentPlan(x.task, tuple(box["stores"].items()), box["network"], box["identity"],
                                                    tuple(box["routes"]), "per_task", 0.5)) == []
    assert box["backend"]["network_enforced"] == "none"
    assert spikes(x) == ["CLAIMED"]
    done = ended(x)
    assert spikes(x) == ["REPLAYED_CONSISTENT"], [thaw(p.data) for p in records(x.f, "spike_replay")]
    (rp,) = records(x.f, "spike_replay")
    assert rp.data["problem"] is None and rp.data["metrics"][0]["value"] == 32 and rp.data["exit"] == 0
    assert any("destroyed" in d for d in done)
    assert not (x.root / "scratch" / x.task).exists() and not (x.root / "experiment-inputs" / x.task).exists()
    assert subprocess.run(["git", "-C", str(x.root.parent / "product.git-work"), "status", "--porcelain"], capture_output=True,
                          text=True).stdout == ""


@pytest.mark.parametrize("case", ["other_number", "saved_metrics", "uncommitted_input", "other_environment", "failing"])
def test_a_spike_whose_replay_differs_or_gives_nothing_is_rejected(lab, case):
    """Inconsistent; a metrics file that was only committed; a file the run did not commit; another environment; a command
    that fails when it runs again."""
    x = lab()
    kw = {"other_number": {"value": 64}, "saved_metrics": {"commands": ["true"]}, "other_environment": {"digest": "sha256:" + "1" * 64},
          "uncommitted_input": {"commands": ["test -f /tmp/local && python3 bench.py"]},
          "failing": {"commands": ["python3 bench.py", "exit 3"]}}[case]
    run(x, call("write", path="bench.py", content=BENCH), shell("touch /tmp/local; python3 bench.py"), submit(report(x, **kw)))
    ended(x)
    assert spikes(x) == ["REPLAY_FAILED"]
    (rp,) = records(x.f, "spike_replay")
    assert (rp.data["problem"] is None) == (case == "other_number"), thaw(rp.data)


GRANT = {"tokens": 1000, "cost_usd": 0.4, "wall_seconds": 60}


def signed_experiment(pi, tmp_path, trial_kw=None):  # noqa: F811
    """No research policy in code (`ResearchSettings()` is what a plane without one gets): only the owner's signed file grants
    the experiment. Also run in microVMs by tests/dev/kvm_research_experiment.py."""
    root = tmp_path / "decisions"
    root.mkdir()
    f, t, model = pi(DictTransport({}), policy=ResearchSettings(), plane_kw={"requirement_review_dir": root}, trial_kw=trial_kw)
    res, _ = level2(f)
    f.step()
    d = Desk(f, root)
    d.job()
    (exp,) = experiment(f)
    x = SimpleNamespace(f=f, t=t, model=model, res=res, task=exp.entity_id, root=t.root.resolve())
    waits = lambda: f.step() is not None and f.state(x.task) == "READY" and not records(f, "experiment_budget")       # noqa: E731
    assert waits()                                                                    # nothing granted
    assert d.place(d.catalog(OWN))[0] == "applied decision.json" and waits()          # a catalogue alone grants nothing
    grants = d.catalog({**OWN, "experiment_budget": GRANT})
    larger = json.loads(json.dumps(grants))
    larger["body"]["content"]["experiment_budget"]["cost_usd"] = 0.9
    assert "refused" in d.place(larger)[0] and waits()                                # not what the owner signed
    assert d.place(grants)[0] == "applied decision.json"
    d.place(d.catalog(OWN))
    assert waits()                                                                    # withdrawn before the lease
    assert "refused" in d.place(grants)[0] and waits()                                # the used file does not open it again
    d.place(d.catalog({**OWN, "experiment_budget": GRANT}))
    f.step()
    assert f.state(x.task) == "LEASED"
    x.run = f.data(x.task)["current_run_id"]
    (b,) = records(f, "experiment_budget")
    assert b.data["run_id"] == x.run and b.data["state"] == "RESERVED" and thaw(b.data["grant"]) == GRANT
    code = 'import json; json.dump([{"name": "p95_ms", "option": "postgres", "value": 8 * 4}], open("metrics.json", "w"))'
    got = run(x, call("write", path="bench.py", content=code), shell("python3 bench.py && cat metrics.json"),
              shell("echo x > /product/new"), submit(report(x)))
    assert '"value": 32' in got[1] and "exit code: 0" not in got[2] and '"ACCEPTED"' in got[3], got
    ended(x)
    return x


def test_the_owners_signed_budget_alone_leads_to_a_leased_run_and_replayed_experiment(pi, tmp_path):  # noqa: F811
    """Trusted: the owner's key in the reviewer register, and the budget record T03 writes from the decision in force at the
    lease. Untrusted: the decision directory. Probed: no decision, one without a grant, an altered one, one withdrawn, one used."""
    x = signed_experiment(pi, tmp_path)
    assert spikes(x) == ["REPLAYED_CONSISTENT"], [thaw(p.data) for p in records(x.f, "spike_replay")]
    assert [p.data["state"] for p in records(x.f, "experiment_budget")] == ["SETTLED"]
    assert not (x.root / "scratch" / x.task).exists()


def asking(x):
    """The experiment's live run in its ACTIVE sandbox, and what its proposal endpoint answers."""
    f = x.f
    run_id, tok = f.start(x.task)

    def sandbox(profile, actor="asmh-sandbox-manager"):
        with f.p.store.read() as u:
            p = u.projections.get("record:sandbox", run_id)
        f.p.eng.put_record("sandbox", run_id, {"run_id": run_id, "status": "ACTIVE", "profile": profile}, project_id=f.prj,
                           actor={"id": actor, "kind": "service"}, idempotency_key=f"sb{p.version if p else 0}",
                           expected_version=p.version if p else 0)
    sandbox(R.EXPERIMENT_PROFILE)
    return lambda body, kind="experiment_dependency.add": json.dumps(f.propose(x.task, run_id, tok, kind, body)), sandbox


def decisions(f):
    return [thaw(e.payload) for e in f.p.store.iter_events() if e.type == "policy.decided" and e.payload["action_type"] == "dep.add"]


def test_no_dependency_reaches_an_experiment_that_the_admission_refuses(lab):
    """The scratch twin of RX3-07 through the run's proposal endpoint: a package the registry does not serve, a hash that is
    not the registry's, another source, another scope and a product dependency admit nothing, under the bundle that allows scratch dependencies."""
    x = lab()
    prepared(x)
    f = x.f
    ask, _ = asking(x)
    for body, why in ((dep(x, "reqeusts-totally-real", "99.0.0"), "not the registry's|DENY"),
                      (dep(x, "asmhdep", "2.0.0", integrity_hash="sha256:" + "0" * 64), "not the registry's"),
                      (dep(x, "asmhdemo", "1.0.0"), "not in the locked closure"),
                      (dep(x, "asmhdep", "2.0.0", registry="pypi.org"), "approved dependency source"),
                      (dep(x, "asmhdep", "2.0.0", scope="PRODUCT"), "scope|SCRATCH")):
        got = ask(body)
        assert "ACCEPTED" not in got and re.search(why, got), (body, got)
    product = {k: v for k, v in dep(x, "asmhdep", "2.0.0", direct=True).items() if k != "scope"}
    assert "not permitted" in ask(product, "dependency.add")
    assert not records(f, "dependency_admission") and not list((x.root / "scratch" / x.task).glob("asmh-deps-*"))


def test_the_older_bundle_has_no_rule_for_scratch_dependencies(lab, old_registry):
    """A package that passes every other check is refused while the bundle before owner decision 10 is in force."""
    x = lab(bundles=old_registry)
    prepared(x)
    ask, _ = asking(x)
    assert "no rule for scratch experiment dependencies" in ask(dep(x, "asmhdep", "2.0.0"))
    assert not records(x.f, "dependency_admission") and not list((x.root / "scratch" / x.task).glob("asmh-deps-*"))


def test_an_experiment_gets_an_admitted_package_in_its_scratch_and_nowhere_else(lab, tmp_path):
    """Owner decision 10 with the bundle in force. Trusted: the sandbox record of B's sandbox manager and the admission's own
    scope. Probed: an agent that sends the policy's own values, a run whose sandbox has another profile, a sandbox record
    somebody else wrote, and the scratch admission used for a product."""
    x = lab()
    prepared(x)
    f, good = x.f, dep(x, "asmhdep", "2.0.0")
    ask, sandbox = asking(x)
    for extra in ({"profile": "research_experiment"}, {"params": {"scope": "SCRATCH", "profile": "research_experiment"}}):
        assert "ACCEPTED" not in ask({**good, **extra})                                  # the body has no such field
    for profile, actor in (("research", "asmh-sandbox-manager"), (R.EXPERIMENT_PROFILE, "somebody")):
        sandbox(profile, actor)
        assert "ACCEPTED" not in ask(good)
    assert not decisions(f) and not records(f, "dependency_admission")
    sandbox(R.EXPERIMENT_PROFILE)
    got = ask(good)
    assert "ACCEPTED" in got, got
    d = decisions(f)[0]
    assert d["decision"] == "ALLOW" and d["confinement"]["run_profile"] == R.EXPERIMENT_PROFILE
    asked = d["input_redacted"]
    assert (asked["action"]["params"]["scope"], asked["action"]["params"]["profile"]) == ("SCRATCH", R.EXPERIMENT_PROFILE)
    assert asked["subject"]["kind"] == "agent_role" and asked["subject"]["run_id"] == d["run_id"]      # the log names the run
    (adm,) = records(f, "dependency_admission")
    ws = x.root / "scratch" / x.task
    assert [p.name for p in ws.glob("asmh-deps-*")] == [f"asmh-deps-{adm.entity_id}"]
    ctl = f.cp._dependencies[f.prj]
    with pytest.raises(PolicyDenied, match="never a product install"):
        ctl.install(adm.entity_id, tmp_path / "product", subject=asked["subject"])


def test_an_admitted_package_is_placed_without_following_what_the_agent_planted(lab, tmp_path):
    """Component level (the plane decides the admission before this, see above): the host side of a scratch install."""
    x = lab()
    prepared(x)
    ws, outside = x.root / "scratch" / x.task, tmp_path / "outside"
    outside.mkdir()
    install = lambda target: (target / "pkg.py").write_text("X = 1\n")                  # noqa: E731
    (ws / "asmh-experiment.lock.json").symlink_to(outside / "lock.json")
    x.t.experiments.add_dependency(x.task, "art_1", {"admission_id": "art_1"}, install)
    assert json.loads((ws / "asmh-experiment.lock.json").read_text())["admissions"] == [{"admission_id": "art_1"}]
    assert (ws / "asmh-deps-art_1" / "pkg.py").is_file() and not (ws / "asmh-experiment.lock.json").is_symlink()
    (ws / "asmh-deps-art_2").symlink_to(outside)
    with pytest.raises(PreconditionFailed, match="holds something at"):
        x.t.experiments.add_dependency(x.task, "art_2", {"admission_id": "art_2"}, install)
    assert not list(outside.iterdir())


def test_the_stores_are_the_controllers_and_belong_to_one_task(lab, tmp_path):
    x = lab()
    rec = prepared(x)
    own = {"ref": "context_bundle", "mode": "ro"}                    # K5: a RESEARCH start request is read-only (CR-0014 item 2)
    for problems in (adapter_workspace_problems, lambda prof, _run, ws: sandbox_workspace_problems(prof, ws)):
        assert problems("research_experiment", x.run, own) == []
        for ws in ({"ref": f"scratch/{x.task}", "mode": "rw"}, {**own, "mode": "rw"}, {"ref": f"projects/{x.f.prj}", "mode": "ro"}):
            assert problems("research_experiment", x.run, ws), ws
    req = {"run_id": x.run, "task_id": x.res, "workspace": own}         # another task's scratch: not what the plan names
    x.f.p.eng.put_record("sandbox", x.run, {"run_id": x.run, "status": "ACTIVE", "profile": "research_experiment", "network": "none",
                         "stores": {**{s: m for s, m in MODES.items()}, "context_bundle": "ro"}, "backend": {
                             "kind": "container", "network_enforced": "none", "paths": x.t.sandbox.backend.host_paths(x.run, "research_experiment")}},
                         project_id=x.f.prj, actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key="sb")
    x.t.adapter.launch_spec({**req, "task_id": x.task})
    with pytest.raises(Exception, match="another task|another host path|WORKSPACE_REFUSED"):
        x.t.adapter.launch_spec(req)
    # a store that is gone, and a record someone else rewrote, start nothing
    (x.root / "experiment-inputs" / x.task / "datasets").rename(tmp_path / "moved")
    with pytest.raises(PreconditionFailed, match="is gone"):
        prepared(x)
    x.f.p.eng.put_record("experiment_workspace", x.task, {k: v for k, v in rec.items() if k != "project_id"}, project_id=x.f.prj,
                         actor={"id": "someone", "kind": "service"}, idempotency_key="forge", expected_version=1)
    with pytest.raises(PreconditionFailed, match="not written once"):
        prepared(x)


def test_a_store_the_agent_nested_deep_or_closed_goes_and_one_that_cannot_go_stops_nothing(lab, monkeypatch):
    """V-YC-03 and avoid-list kind 7 at the experiments: shutil.rmtree ended in a RecursionError here, at every later step of the project."""
    x = lab()
    prepared(x)
    nest = "import os\nos.mkdir('closed', 0)\nfor _ in range(1500):\n    os.mkdir('d')\n    os.chdir('d')\n"
    run(x, call("write", path="bench.py", content=BENCH), shell("python3 bench.py"), call("write", path="nest.py", content=nest),
        shell("python3 nest.py; ls"), submit(report(x)))
    stores, real = x.f.cp.phase2_research.experiments, type(x.f.cp.phase2_research.experiments).destroy

    def stuck(task):
        raise PreconditionFailed("a link: not removed")
    monkeypatch.setattr(stores, "destroy", stuck)
    assert any("not destroyed yet: a link" in d for d in ended(x)) and spikes(x) == ["REPLAYED_CONSISTENT"]
    monkeypatch.setattr(stores, "destroy", lambda task: real(stores, task))
    ws = x.root / "scratch" / x.task
    assert (ws / "d" / "d" / "d").is_dir() and any(d.endswith("destroyed") for d in x.f.step()) and not ws.exists()


def test_a_dataset_that_is_not_the_approved_file_starts_no_experiment(lab, tmp_path):
    (tmp_path / "bad.txt").write_bytes(b"other")
    x = lab(datasets={DIGEST: tmp_path / "bad.txt"})
    with pytest.raises(PolicyDenied, match="not the approved file"):
        prepared(x)
    assert x.t.experiments.record(x.task) is None


def test_a_spike_that_only_copies_its_answer_is_shown_as_such(lab):
    """SR-16 compares numbers, so a command that copies a committed file replays consistently. What the reviewer is shown comes from
    the commit's own blobs, read by the controller before the commands ran; the agent can write the files, not this record.
    Probed: an invented number copied from a file, a link, a binary file and a file that holds none of the numbers."""
    x = lab()
    saved = json.dumps([{"name": "p95_ms", "option": "postgres", "value": 12.75}])
    got = run(x, call("write", path="saved.json", content=saved), call("write", path="notes.md", content="112.75 or 12.9 are other numbers"),
              shell("ln -s /etc/passwd link; printf 'a\\0b' > blob.bin; cp saved.json metrics.json"),
              submit(report(x, value=12.75, commands=["cp saved.json metrics.json"])))
    assert '"ACCEPTED"' in got[-1], got
    ended(x)
    assert spikes(x) == ["REPLAYED_CONSISTENT"]
    (e,) = x.f.research.experiments_of(x.f.prj, x.res)
    assert e["commands"] == ["cp saved.json metrics.json"] and e["copied_from"] == ["saved.json"], e
    files = {f["path"]: f for f in e["committed_files"]}
    assert set(files) == {"saved.json", "notes.md", "link", "blob.bin", NOTE_FILE} and e["committed_files"][0]["path"] == "saved.json"
    assert files["saved.json"]["holds"] == ["p95_ms/postgres"] and json.loads(files["saved.json"]["text"])[0]["value"] == 12.75
    assert files["link"]["kind"] == "link" and files["link"]["text"] == "/etc/passwd" and files["blob.bin"]["text"] is None
    assert files["notes.md"]["holds"] == []


# ------------------------------------------------------------------------- what the controller reads of a commit (no container)
COPY = json.dumps([{"name": "p95_ms", "option": "postgres", "value": 12.75}])
CLAIMED = {"metrics": json.loads(COPY)}


def committed(root, *commits):
    """A repository with these commits, one after another ({path: content}). Returns (directory, last commit)."""
    def git(*args):
        return subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args], check=True,
                              capture_output=True, text=True).stdout.strip()
    root.mkdir(parents=True, exist_ok=True)
    git("init", "-q")
    for files in commits:
        for name, text in files.items():
            (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
        git("add", "-A")
        git("commit", "-q", "-m", "x")
    return root, git("rev-parse", "HEAD")


def read_of(root, files, report=CLAIMED):
    return {r["path"]: r for r in ExperimentWorkspaces._inputs(*committed(root, files), report)}


def test_no_other_file_hides_the_one_that_holds_the_answer(tmp_path):
    """Everything here is the agent's to write. A large file, many files and the controller's own note file are the ways around."""
    big = read_of(tmp_path / "big", {"a.bin": b"x" * (MAX_READ_BYTES + 1), "saved.json": COPY})
    assert big["saved.json"]["holds"] == ["p95_ms/postgres"] and big["a.bin"]["read"] is False
    many = read_of(tmp_path / "many", {**{f"f{i:04}": COPY[:9] * 9 for i in range(MAX_READ_FILES + 20)}, "z.json": COPY})
    assert many["z.json"]["holds"] and any(not r["read"] for r in many.values())
    assert read_of(tmp_path / "note", {NOTE_FILE: COPY})[NOTE_FILE]["holds"] == ["p95_ms/postgres"]
    forms = read_of(tmp_path / "forms", {"unit": "12.75ms", "digit": "12.7500001", "end": "12.75.", "other": "12.9 or 112.75", "id": "a12.75 12abcdef"})
    assert {n for n, r in forms.items() if r["holds"]} == {"unit", "digit", "end"}


def test_a_file_that_holds_a_secret_is_named_and_its_text_withheld(tmp_path):
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    row = read_of(tmp_path / "s", {"conf": f"aws_key = {key}\n12.75"})["conf"]
    assert key not in json.dumps(row) and "withheld" in row["text"] and row["holds"] and row["digest"]


@pytest.mark.parametrize("command,problem", [
    (f"cp {NOTE_FILE} metrics.json", None),                                       # replays, and the file is shown
    (f"cp {NOTE_FILE} metrics.json && chmod 000 metrics.json", None),             # V-YDD-03: closed against its own user (not seen by root)
    ("git show HEAD:metrics.json > m2 && mv m2 metrics.json", "ended with exit code"),
    ("git show HEAD~1:old.json > metrics.json", "ended with exit code")])
def test_the_replay_gives_the_commands_only_files_the_reviewer_is_shown(tmp_path, command, problem):
    """The controller's own replay, with a local process in the container's place: the committed metrics and earlier commits are
    neither in the tree nor in a history the commands could read."""
    root, tid = tmp_path / "root", "tsk_1"
    (root / INPUTS / tid).mkdir(parents=True)
    _, commit = committed(root / SCRATCH / tid, {"old.json": COPY}, {"old.json": "", NOTE_FILE: COPY, METRICS_FILE: COPY})
    if "chmod" in command:
        for p in (root / SCRATCH / tid / ".git" / "objects").glob("??"):
            p.chmod(0)

    def run_once(_image, argv, _flags, _timeout):
        (clone,) = (root / INPUTS / tid).glob(".replay-*/workspace")
        r = subprocess.run(argv, cwd=clone, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "GIT_CEILING_DIRECTORIES": str(root)})
        return r.returncode, r.stdout + r.stderr
    w = ExperimentWorkspaces(SimpleNamespace(), SimpleNamespace(rt=SimpleNamespace(run_once=run_once), image="i", network="none"), root=root)
    w.record = lambda _t: {"environment_digest": "d"}
    got = w.replay(tid, commit, {**CLAIMED, "environment_digest": "d", "commands": [command]})
    assert problem in got["problem"] if problem else got["metrics"] == CLAIMED["metrics"]
    assert {r["path"]: r["holds"] for r in got["inputs"]}[NOTE_FILE] == ["p95_ms/postgres"]


@pytest.mark.parametrize("answer, told", [((125, "no such image"), "did not start"), ((124, "timeout"), "did not end"), ((124, ""), None)])
def test_a_runtime_that_does_not_answer_says_nothing_about_the_spike(tmp_path, answer, told):
    """Kind 28. BEFORE: an engine that hung to the end of its own limit counted as a failed replay. The commands' own limit (124 from inside) does."""
    root, tid = tmp_path / "root", "tsk_1"
    (root / INPUTS / tid).mkdir(parents=True)
    _, commit = committed(root / SCRATCH / tid, {"old.json": COPY}, {NOTE_FILE: COPY})
    w = ExperimentWorkspaces(SimpleNamespace(), SimpleNamespace(rt=SimpleNamespace(run_once=lambda *_: answer), image="i", network="none"), root=root)
    w.record = lambda _t: {"environment_digest": "d"}
    replay = lambda: w.replay(tid, commit, {**CLAIMED, "environment_digest": "d", "commands": ["true"]})  # noqa: E731
    if told is None:
        assert "exit code 124" in replay()["problem"]
    else:
        with pytest.raises(Unavailable, match=told):
            replay()


ROW = '[{"name": "m", "option": "a", "value": 1.5}]'


@pytest.mark.parametrize("put,why", [
    (None, "wrote no"), ("", "is not a list"), (ROW[:-5], "is not a list"), ("{}", "without a name"), ("[1]", "is not a list"), ("[" * 100_000, "is not a list"),
    ('[{"name": "m", "option": "a", "value": NaN}]', "finite number"), ('[{"name": "m", "option": "a", "value": 1' + "0" * 400 + '}]', "finite number"), ('[{"name": "m", "option": "a", "value": true}]', "finite number"),
    ("dir", "is not a file"), ("link", "cannot be read"), ("fifo", "is not a file"), (b"\xff\xfe", "is not a list"), (ROW, None)])
def test_a_result_that_cannot_be_read_is_named_and_never_taken(tmp_path, put, why):
    f = tmp_path / METRICS_FILE
    f.parent.mkdir(parents=True, exist_ok=True)
    if put == "dir":
        f.mkdir()
    elif put == "link":
        (tmp_path / "other").write_text(ROW)
        f.symlink_to(tmp_path / "other")
    elif put == "fifo":
        os.mkfifo(f)
    elif put is not None:
        f.write_bytes(put if isinstance(put, bytes) else put.encode())
    rows, said = ExperimentWorkspaces._metrics(tmp_path)
    assert (rows == [{"name": "m", "option": "a", "value": 1.5}] and said is None) if why is None else (rows == [] and why in said), said
