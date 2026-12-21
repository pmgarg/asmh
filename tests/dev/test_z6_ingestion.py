"""Review 03: private Z6 ingestion of held-out packages, exercised with SYNTHETIC fixtures only (generated here;
no real sealed material is used or requested). Builder tests."""
import io
import json
import pathlib
import tarfile

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.admission import AdmissionAuthority, AdmissionVerifier, ReviewerCredential
from asmh.evals.corpus import load_task
from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, HmacAuthenticator, SetRegistry
from asmh.evals.z6 import HoldoutAuthor, Z6Ingestor, build_package

ROOT = pathlib.Path(__file__).resolve().parents[2]
KEY, AUTHOR_KEY = b"s" * 32, b"a" * 32
SET = "SEALED-90"                       # synthetic set id (development fixture)


def synthetic_task(root: pathlib.Path, name: str, salt: str = "") -> pathlib.Path:
    t = root / name
    (t / "instructions").mkdir(parents=True)
    (t / "instructions" / "step-1.md").write_text(f"Create `synth_{name.replace('-', '_')}.value()` returning 7 [B1]. {salt}\n")
    mod = f"synth_{name.replace('-', '_')}"
    (t / "solution" / "step-1").mkdir(parents=True)
    (t / "solution" / "step-1" / f"{mod}.py").write_text(f"def value():\n    return 7  # {salt}\n")
    (t / "tests" / "step-1").mkdir(parents=True)
    (t / "tests" / "step-1" / "test_v.py").write_text(f"from {mod} import value\n\n\ndef test_v():\n    assert value() == 7\n")
    (t / "tests" / "tests.toml").write_text(
        f'[[test]]\nid = "step-1/test_v.py::test_v"\nstep = 1\nkind = "f2p"\nbehaviours = ["B1"]\n'
        f'[[expected_missing]]\nstep = 1\nsymbols = ["{mod}"]\n')
    (t / "start").mkdir()
    (t / "start" / "README.md").write_text(f"synthetic {name} {salt}\n")
    (t / "task.toml").write_text(
        f'id = "{name}"\ntitle = "synthetic"\nsetting = "SINGLE_STEP"\nset = "SEALED"\n'
        f'scenario_tags = ["GREENFIELD_SAAS"]\nbrownfield = false\nsteps = 1\n'
        f'project_metrics = ["BUILD_SUCCESS"]\n[start]\nkind = "dir"\n[run]\ntimeout_s = 60\npythonpath = ["."]\n')
    return t


@pytest.fixture
def env(tmp_path):
    auth = HmacAuthenticator(KEY)
    store = tmp_path / "z6-store"
    store.mkdir()
    log = AccessLog(tmp_path / "z6-access.jsonl")
    reg = SetRegistry(tmp_path / "sets.sqlite", auth)
    ing = Z6Ingestor(store, log, auth, reg, {"holdout-author": AUTHOR_KEY}, ROOT / "evals/corpus")
    src = tmp_path / "authoring"
    synthetic_task(src, "synth-alpha", "a1")
    synthetic_task(src, "synth-beta", "b2")
    author = HoldoutAuthor("holdout-author", AUTHOR_KEY)
    return {"auth": auth, "cred": auth.issue(EVALUATION_SERVICE), "ing": ing, "log": log, "reg": reg,
            "pkg": build_package(author, SET, "synthetic-pkg-1", src), "author": author, "src": src, "tmp": tmp_path}


def test_ingest_positive_control(env):
    r = env["ing"].ingest(env["cred"], env["pkg"])
    assert r.tasks == ("synth-alpha", "synth-beta") and r.author == "holdout-author"
    assert env["reg"].get(SET).kind == "SEALED" and env["reg"].get(SET).state == "AVAILABLE"
    t = env["ing"].load(env["cred"], SET, "synth-alpha")
    assert t.set == "SEALED" and r.task_digests["synth-alpha"].startswith("sha256:")
    assert env["log"].verify() == [] and env["log"].entries()[-1]["granted"] is True


def test_public_loader_still_refuses_ingested_sealed_tasks(env):
    r = env["ing"].ingest(env["cred"], env["pkg"])
    with pytest.raises(ValidationError) as e:
        load_task(r.store_dir / "tasks" / "synth-alpha")
    assert any("SEALED" in i for i in e.value.extensions["issues"])


@pytest.mark.parametrize("who", ["builder", "other-service"])
def test_only_the_evaluation_service_ingests_and_loads(env, who):
    with pytest.raises(PolicyDenied):
        env["ing"].ingest(env["auth"].issue(who), env["pkg"])
    with pytest.raises(PolicyDenied):
        env["ing"].ingest(HmacAuthenticator(b"x" * 32).issue(EVALUATION_SERVICE), env["pkg"])   # forged token
    env["ing"].ingest(env["cred"], env["pkg"])
    with pytest.raises(PolicyDenied):
        env["ing"].load(env["auth"].issue(who), SET, "synth-alpha")
    assert any(not e["granted"] for e in env["log"].entries())


def _repack(pkg: bytes, mutate) -> bytes:
    src = tarfile.open(fileobj=io.BytesIO(pkg), mode="r:gz")
    files = {m.name: src.extractfile(m).read() for m in src.getmembers() if m.isfile()}
    mutate(files)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for n, d in files.items():
            info = tarfile.TarInfo(n)
            info.size = len(d)
            tar.addfile(info, io.BytesIO(d))
    return buf.getvalue()


def test_altered_or_forged_package_refused(env):
    def tamper(files):
        files["tasks/synth-alpha/solution/step-1/synth_synth_alpha.py"] = b"def value():\n    return 8\n"
    with pytest.raises(PolicyDenied, match="digests"):
        env["ing"].ingest(env["cred"], _repack(env["pkg"], tamper))

    def extra(files):
        files["tasks/synth-alpha/extra.py"] = b"x = 1\n"
    with pytest.raises(PolicyDenied, match="differ from the signed manifest"):
        env["ing"].ingest(env["cred"], _repack(env["pkg"], extra))

    def resign(files):
        m = json.loads(files["package.json"])
        m["set_id"] = "SEALED-91"
        files["package.json"] = json.dumps(m).encode()
    with pytest.raises(PolicyDenied, match="signature invalid"):
        env["ing"].ingest(env["cred"], _repack(env["pkg"], resign))
    rogue = HoldoutAuthor("holdout-author", b"r" * 32)
    with pytest.raises(PolicyDenied, match="signature invalid"):
        env["ing"].ingest(env["cred"], build_package(rogue, SET, "p", env["src"]))
    stranger = HoldoutAuthor("someone", AUTHOR_KEY)
    with pytest.raises(PolicyDenied, match="registered holdout author"):
        env["ing"].ingest(env["cred"], build_package(stranger, SET, "p", env["src"]))
    assert env["reg"].get(SET) is None


@pytest.mark.parametrize("name,kind", [("../escape.txt", None), ("/abs.txt", None), ("link", "sym")])
def test_unsafe_archive_members_refused(env, name, kind):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name)
        if kind == "sym":
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(info)
        else:
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(PolicyDenied):
        env["ing"].ingest(env["cred"], buf.getvalue())
    assert not any((env["tmp"]).rglob("escape.txt"))


def test_contaminated_package_refused(env):
    src = env["tmp"] / "contaminated"
    synthetic_task(src, "md-table-injection")                         # id of a public corpus task
    with pytest.raises(PolicyDenied, match="contaminated"):
        env["ing"].ingest(env["cred"], build_package(env["author"], "SEALED-92", "p", src))
    src2 = env["tmp"] / "copied"
    t = synthetic_task(src2, "synth-gamma")
    pub = ROOT / "evals/corpus/md-table-injection/tests/step-1/test_parse.py"
    (t / "tests" / "step-1" / "test_copied.py").write_bytes(pub.read_bytes())   # copied public hidden test
    with pytest.raises(PolicyDenied, match="contaminated"):
        env["ing"].ingest(env["cred"], build_package(env["author"], "SEALED-93", "p", src2))


def test_store_inside_a_repository_refused(env, tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "store").mkdir()
    ing = Z6Ingestor(repo / "store", env["log"], env["auth"], env["reg"], {"holdout-author": AUTHOR_KEY},
                     ROOT / "evals/corpus")
    with pytest.raises(PolicyDenied, match="git work tree"):
        ing.ingest(env["cred"], env["pkg"])


def test_non_sealed_task_in_package_refused(env):
    src = env["tmp"] / "notsealed"
    t = synthetic_task(src, "synth-delta")
    (t / "task.toml").write_text((t / "task.toml").read_text().replace('set = "SEALED"', 'set = "TRAINING"'))
    with pytest.raises(ValidationError):
        env["ing"].ingest(env["cred"], build_package(env["author"], "SEALED-94", "p", src))
    assert env["reg"].get("SEALED-94") is None and not (env["ing"].root / "SEALED-94").exists()


def test_double_ingest_refused_and_set_single_use_applies(env):
    env["ing"].ingest(env["cred"], env["pkg"])
    with pytest.raises(ValidationError, match="already ingested"):
        env["ing"].ingest(env["cred"], env["pkg"])
    r = env["reg"].reserve_final(env["cred"], SET, "cmp-1", ["asmh"])
    assert set(r.tasks) == {"synth-alpha", "synth-beta"}


def test_z6_admissions_for_ingested_tasks(env):
    env["ing"].ingest(env["cred"], env["pkg"])
    zkey, rkey = b"z" * 32, b"q" * 32
    ver = AdmissionVerifier({"asmh-eval-runner": (zkey, "Z6"), "asmh-evaluation-service": (b"p" * 32, "PUBLIC")},
                            {"independent-reviewer": rkey})
    z6 = AdmissionAuthority("asmh-eval-runner", zkey, "Z6", ver)
    public = AdmissionAuthority("asmh-evaluation-service", b"p" * 32, "PUBLIC", ver)
    tests = ("step-1/test_v.py::test_v",)
    man = {"task_id": "synth-alpha", "set": "SEALED",
           "steps": [{"step": 1, "fail_to_pass": list(tests), "pass_to_pass": []}]}
    from asmh.evals.validity import task_digest
    digest = task_digest(env["ing"].load(env["cred"], SET, "synth-alpha"))
    att = ReviewerCredential("independent-reviewer", rkey).attest(digest, tests)
    entry = {"task_id": "synth-alpha", "set_id": SET, "validity_status": "VALID", "admitted_tests": tests,
             "manifest": man}
    [sa] = env["ing"].admissions(env["cred"], z6, [entry], {"synth-alpha": att})
    a = ver.verify(sa)
    assert a.set == "SEALED" and a.issuer_zone == "Z6" and a.admission == "ACCEPTANCE_ELIGIBLE"
    with pytest.raises(PolicyDenied, match="Z6 authority"):
        env["ing"].admissions(env["cred"], public, [entry])
    stale = ReviewerCredential("independent-reviewer", rkey).attest("sha256:" + "0" * 64, tests)
    with pytest.raises(PolicyDenied, match="not bound"):
        env["ing"].admissions(env["cred"], z6, [entry], {"synth-alpha": stale})



def test_holdout_author_cannot_attest_its_own_package(env):
    """Review 04: the held-out task author and the relevance reviewer are separate signers."""
    env["ing"].ingest(env["cred"], env["pkg"])
    zkey = b"z" * 32
    ver = AdmissionVerifier({"asmh-eval-runner": (zkey, "Z6")}, {"holdout-author": AUTHOR_KEY})
    z6 = AdmissionAuthority("asmh-eval-runner", zkey, "Z6", ver)
    tests = ("step-1/test_v.py::test_v",)
    man = {"task_id": "synth-alpha", "set": "SEALED",
           "steps": [{"step": 1, "fail_to_pass": list(tests), "pass_to_pass": []}]}
    from asmh.evals.validity import task_digest
    digest = task_digest(env["ing"].load(env["cred"], SET, "synth-alpha"))
    self_review = ReviewerCredential("holdout-author", AUTHOR_KEY).attest(digest, tests)
    entry = {"task_id": "synth-alpha", "set_id": SET, "validity_status": "VALID", "admitted_tests": tests,
             "manifest": man}
    with pytest.raises(PolicyDenied, match="cannot also attest"):
        env["ing"].admissions(env["cred"], z6, [entry], {"synth-alpha": self_review})


def test_credentials_end_to_end_author_package_and_signed_relevance(tmp_path):
    """Review 04 integration, synthetic keys only: a HELDOUT_TASK_AUTHOR credential signs the package, Z6 trusts
    author keys from the register, an owner-confirmed RELEVANCE_REVIEWER record admits the task as
    ACCEPTANCE_ELIGIBLE; a revoked reviewer or a record for a changed admitted set is refused."""
    from asmh.evals.reviewers import (HELDOUT_TASK_AUTHOR, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                      confirmation_phrase, load_credential, prepare_record, provision, sign_record)
    from asmh.evals.validity import task_digest
    keys = tmp_path / "owner-account"
    keys.mkdir()
    ea = provision(keys / "author.cred", "synthetic-holdout-author", HELDOUT_TASK_AUTHOR)
    er = provision(keys / "relevance.cred", "synthetic-relevance-signer", RELEVANCE_REVIEWER)
    author, reviewer = load_credential(keys / "author.cred"), load_credential(keys / "relevance.cred")
    register = ReviewerRegister([ea, er])
    trust = ReviewerTrust(register, [author, reviewer])
    auth = HmacAuthenticator(KEY)
    cred = auth.issue(EVALUATION_SERVICE)
    store = tmp_path / "z6-store"
    store.mkdir()
    ing = Z6Ingestor(store, AccessLog(tmp_path / "log.jsonl"), auth, SetRegistry(tmp_path / "s.sqlite", auth),
                     trust.author_keys(), ROOT / "evals/corpus")
    src = tmp_path / "authoring"
    synthetic_task(src, "synth-gamma", "g3")
    ing.ingest(cred, build_package(author.holdout_author(), SET, "synthetic-pkg-3", src))
    tests = ["step-1/test_v.py::test_v"]
    digest = task_digest(ing.load(cred, SET, "synth-gamma"))
    reg = {"tasks": [{"task_id": "synth-gamma", "task_digest": digest, "admitted_tests": tests}]}
    rec = prepare_record(reg, "synth-gamma", verdict="RELEVANT_ALL", review_author="ChatGPT (independent technical "
                         "reviewer)", review_ref="sha256:" + "e" * 64, signer_identity=reviewer.identity,
                         signer_key_id=reviewer.key_id)
    signed = sign_record(rec, reviewer, lambda s: confirmation_phrase(rec))
    zkey = b"z" * 32
    ver = AdmissionVerifier({"asmh-eval-runner": (zkey, "Z6")}, trust)
    z6 = AdmissionAuthority("asmh-eval-runner", zkey, "Z6", ver)
    man = {"task_id": "synth-gamma", "set": "SEALED", "steps": [{"step": 1, "fail_to_pass": tests,
                                                                 "pass_to_pass": []}]}
    entry = {"task_id": "synth-gamma", "set_id": SET, "validity_status": "VALID", "admitted_tests": tests,
             "manifest": man}
    [sa] = ing.admissions(cred, z6, [entry], records={"synth-gamma": signed}, trust=trust)
    a = ver.verify(sa)
    assert a.admission == "ACCEPTANCE_ELIGIBLE" and a.reviewer == reviewer.identity and a.set_id == SET
    with pytest.raises(PolicyDenied, match="ReviewerTrust"):
        ing.admissions(cred, z6, [entry], records={"synth-gamma": signed})
    changed = {**entry, "admitted_tests": tests + ["step-1/test_v.py::test_extra"],
               "manifest": {**man, "steps": [{"step": 1, "fail_to_pass": tests + ["step-1/test_v.py::test_extra"],
                                              "pass_to_pass": []}]}}
    with pytest.raises(PolicyDenied, match="changed since review"):
        ing.admissions(cred, z6, [changed], records={"synth-gamma": signed}, trust=trust)
    revoked = ReviewerTrust(register.revoke(reviewer.key_id, "test"), [author, reviewer])
    with pytest.raises(PolicyDenied, match="revoked"):
        ing.admissions(cred, z6, [entry], records={"synth-gamma": signed}, trust=revoked)
    with pytest.raises(PolicyDenied, match="without a registered reviewer"):
        AdmissionVerifier({"asmh-eval-runner": (zkey, "Z6")}, revoked).verify(sa)


def test_no_public_ci_job_fetches_private_material():
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    # The only allowed mention is the review 05 synthetic-fixture demonstration step: exactly these two lines, no env,
    # no secrets, no inputs. Any other reference to Z6 or sealed material in public CI fails.
    demo = ("      - name: Z6 private ingestion demonstration with synthetic fixtures (review 05 IR21)\n"
            "        run: uv run --frozen python -I -B tools/z6_demonstration.py\n")   # -B: cp23 workflows patch
    assert ci.count(demo) == 1
    rest = ci.replace(demo, "")
    assert "z6" not in rest.lower() and "sealed" not in rest.lower()
    assert "secrets." not in demo and "env:" not in demo
    src = (ROOT / "tools/z6_demonstration.py").read_text()
    assert "environ" not in src and "secrets" not in src.lower().replace("non-secret", "")
