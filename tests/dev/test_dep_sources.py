"""Re-review CP16-04 (FR-RL-01, FR-POL-07, NFR-SE-01, LLD C19.5, K6): approved dependency sources, mediated download,
publisher provenance, admission scope, revocation and the merge-boundary re-check.

The registry is the real HTTP registry of tests/dev/test_dep_controller.py behind the guarded fetcher. Only the
transport is the test's: names resolve to the addresses the test sets, and every connection reaches the local server.
The destination, redirect and address checks are the production ones. Provenance is verified on a real PyPI file and
its real PEP 740 attestation (tests/dev/data, sampleproject 4.0.0), against the pinned Sigstore roots.

Each negative test names the af97e7a behaviour it detects ("on af97e7a: ..."). The handoff records the run of these
tests against af97e7a."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.admission import NA
from asmh.security.dep_controller import DEPS_FILE, DependencyController, PypiRegistry
from asmh.security.dep_install import InstallRefused
from asmh.security.dep_sources import GuardedFetcher, RegistrySource
from asmh.security.pep740 import verify_provenance
from tests.dev.policy_fixtures import AGENT, PRJ
from tests.dev.test_dep_controller import (API_HOST, FILES_HOST, LOCK, ORG, PUBLIC, SOURCE, env,  # noqa: F401
                                           publish)
from tests.dev.test_dep_install_hashes import run_import, wheel
from tests.dev.test_dependency_admission import DOC

DATA = Path(__file__).with_name("data")
SAMPLE = DATA / "sampleproject-4.0.0-py3-none-any.whl"
SAMPLE_PROV = json.loads((DATA / "pep740-sampleproject-4.0.0.json").read_text())
SAMPLE_SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"
SEC_HUMAN = {"id": "sec", "kind": "human", "role": "security_approver"}


# ------------------------------------------------------------------------------------------------ destinations
def test_an_approved_registry_name_at_another_endpoint_is_refused(env, tmp_path):
    """On af97e7a: PypiRegistry(base_url, registry="pypi-proxy") reached any URL under the approved name."""
    ctl, reg, w, _ = env
    rogue = RegistrySource("pypi", "pypi-proxy", "https://rogue.test", ("rogue.test:443",))
    with pytest.raises(PolicyDenied, match="approved endpoint configuration"):
        DependencyController(w.engine, project_id=PRJ, pep=ctl.pep, approvals=w.svc, registry=reg.pypi(source=rogue),
                             org=ORG, admission_policy=DOC, wheelhouse=tmp_path, policy_input=ctl.policy_input)
    # a fetcher bound to another source is refused, and so is a plain-HTTP or credentialled endpoint
    with pytest.raises(ValidationError):
        PypiRegistry(SOURCE, fetcher=GuardedFetcher(rogue))
    for api in ("http://pypi.proxy.test", "https://user:pw@pypi.proxy.test", "https://10.0.0.5",
                "https://metadata.google.internal"):
        with pytest.raises(ValidationError):
            RegistrySource("pypi", "pypi-proxy", api, ())


def test_an_artefact_url_outside_the_approved_destinations_is_never_connected(env):
    """On af97e7a: the wheel was downloaded from whatever URL the registry metadata named."""
    ctl, reg, w, _ = env
    publish(reg)
    f = reg.projects["asmhdep"]["2.0.0"]["file"]
    reg.dns["cdn.attacker.test"] = [PUBLIC]
    f["url"] = "https://cdn.attacker.test/files/" + f["filename"]
    before = len(reg.connects)
    with pytest.raises(PolicyDenied, match="not an approved destination"):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert all(a == PUBLIC for a, _ in reg.connects[before:])
    trail = ctl.registry.fetcher.trail
    assert trail[-1]["decision"] == "REFUSED" and "cdn.attacker.test" in trail[-1]["url"]
    for url in ("http://" + FILES_HOST + "/files/x.whl", "https://" + FILES_HOST + ":8443/files/x.whl",
                "https://" + API_HOST + "@cdn.attacker.test/x.whl"):
        f["url"] = url
        with pytest.raises(PolicyDenied):
            ctl.request(LOCK, root="asmhdemo", subject=AGENT)


def test_a_redirect_outside_the_approved_destinations_is_refused_before_connecting(env):
    """On af97e7a: urllib followed redirects anywhere."""
    ctl, reg, w, _ = env
    publish(reg)
    f = reg.projects["asmhdep"]["2.0.0"]["file"]
    reg.dns["evil.test"] = [PUBLIC]
    f["url"] = f"https://{FILES_HOST}/r1/{f['filename']}"
    reg.redirects["r1"] = (302, "https://evil.test/files/" + f["filename"])
    with pytest.raises(PolicyDenied, match="not an approved destination"):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    hops = [t for t in ctl.registry.fetcher.trail if "/r1/" in t["url"] or "evil.test" in t["url"]]
    assert [h["decision"] for h in hops] == ["ALLOWED", "REFUSED"] and hops[0]["status"] == 302
    reg.redirects["r1"] = (302, "http://" + FILES_HOST + "/files/" + f["filename"])        # downgrade to HTTP
    with pytest.raises(PolicyDenied, match="HTTPS only"):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    reg.redirects["r1"] = (302, f"https://{FILES_HOST}/files/{f['filename']}")             # inside: followed
    assert ctl.request(LOCK, root="asmhdemo", subject=AGENT).status == "ADMITTED"


@pytest.mark.parametrize("addr", ["169.254.169.254", "10.0.0.7", "127.0.0.1", "::ffff:169.254.169.254",
                                  "fd00:ec2::254"])
def test_an_approved_name_resolving_to_a_refused_address_is_never_connected(env, addr):
    """On af97e7a: no resolved-address check on the controller's downloads (DNS rebinding to metadata)."""
    ctl, reg, w, _ = env
    publish(reg)
    reg.dns[FILES_HOST] = [PUBLIC, addr]
    before = len(reg.connects)
    with pytest.raises(PolicyDenied, match="resolved address"):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert not [c for c in reg.connects[before:] if c[0] != PUBLIC]


def test_the_api_is_reached_only_at_the_approved_base_path():
    src = RegistrySource("pypi", "corp", "https://proxy.corp.test/pypi", ("proxy.corp.test:443",))
    f = GuardedFetcher(src, resolve=lambda h, p: [PUBLIC], connect=lambda a, p: (_ for _ in ()).throw(OSError("no")))
    with pytest.raises(PolicyDenied, match="approved API endpoint"):
        f.get("https://proxy.corp.test/other/simple/x/", api=True)
    with pytest.raises(OSError):                       # passes the checks, then the (absent) transport is reached
        f.get("https://proxy.corp.test/pypi/x/json", api=True)


# ------------------------------------------------------------------------------------------------ provenance
def test_pep740_provenance_of_a_real_pypi_file_verifies_and_tampering_fails():
    ok = verify_provenance(SAMPLE_PROV, filename=SAMPLE.name, sha256_hex=SAMPLE_SHA)
    assert ok.verified is True and ok.publishers == ("github:pypa/sampleproject:release.yml",)
    assert verify_provenance(SAMPLE_PROV, filename=SAMPLE.name, sha256_hex="0" * 64).verified is False
    assert verify_provenance(SAMPLE_PROV, filename="other-1.0-py3-none-any.whl", sha256_hex=SAMPLE_SHA).verified is False
    assert verify_provenance(SAMPLE_PROV, filename=SAMPLE.name, sha256_hex=SAMPLE_SHA,
                             pinned_publisher="github:evil/sampleproject:release.yml").verified is False

    def mutate(fn):
        d = copy.deepcopy(SAMPLE_PROV)
        fn(d)
        return verify_provenance(d, filename=SAMPLE.name, sha256_hex=SAMPLE_SHA)

    def at(d):
        return d["attestation_bundles"][0]["attestations"][0]
    st = json.loads(base64.b64decode(at(SAMPLE_PROV)["envelope"]["statement"]))
    st["subject"][0]["name"] = SAMPLE.name                 # same subject, re-encoded with a different predicate
    st["predicateType"] = "https://evil.test/v1"
    assert mutate(lambda d: at(d)["envelope"].update(statement=base64.b64encode(json.dumps(st).encode()).decode())
                  ).verified is False                                                        # statement swapped
    assert mutate(lambda d: at(d)["envelope"].update(signature=base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x01"
                                                                                ).decode())).verified is False
    assert mutate(lambda d: d["attestation_bundles"][0]["publisher"].update(repository="evil/sampleproject")
                  ).verified is False                                                        # publisher claim swapped
    assert mutate(lambda d: at(d)["verification_material"]["transparency_entries"][0].update(integratedTime="1"))\
        .verified is False                                                                   # SET no longer verifies
    assert mutate(lambda d: at(d)["verification_material"]["transparency_entries"][0].pop("inclusionPromise"))\
        .verified is None                                                                    # unsupported, not True
    assert verify_provenance(None, filename=SAMPLE.name, sha256_hex=SAMPLE_SHA).verified is None


def _pep740_controller(env, tmp_path, org=ORG):
    ctl, reg, w, _ = env
    src = RegistrySource("pypi", "pypi-proxy", SOURCE.api, SOURCE.artefact_hosts, "pep740")
    o = type(org)(**{**org.__dict__, "registry_sources": {"pypi": {"pypi-proxy": src}},
                     "no_attestation_ecosystems": frozenset(), "popular": frozenset({"sampleproject"}),
                     "approved_stack": frozenset({"sampleproject", "peppercorn"})})
    return DependencyController(w.engine, project_id=PRJ, pep=ctl.pep, approvals=w.svc,
                                registry=reg.pypi(clock=w.clock, source=src), org=o, admission_policy=DOC,
                                wheelhouse=tmp_path / "wh", policy_input=ctl.policy_input, clock=w.clock), o


def test_publisher_provenance_is_a_verified_fact_of_admission(env, tmp_path):
    """On af97e7a: publisher_verified was always NOT_APPLICABLE for PyPI."""
    ctl, reg, w, _ = env
    reg.add_wheel(SAMPLE, provenance=SAMPLE_PROV)
    pep, _h = wheel(tmp_path / "src", "peppercorn", "0.6", "X = 'pep'\n")
    reg.add_wheel(pep)                                     # no provenance published for this one
    pctl, org = _pep740_controller(env, tmp_path)
    lock = [{"name": "sampleproject", "version": "4.0.0"}, {"name": "peppercorn", "version": "0.6"}]
    out = pctl.request(lock, root="sampleproject", subject=AGENT)
    facts = {c["name"]: c["facts"] for c in _view(w, pctl, lock)}
    assert facts["sampleproject"]["publisher_verified"] is True
    assert facts["sampleproject"]["provenance"]["publishers"] == ["github:pypa/sampleproject:release.yml"]
    assert facts["peppercorn"]["publisher_verified"] is None            # unproven: admission asks, never allows
    assert out.status == "APPROVAL_REQUIRED" and any("peppercorn:UNKNOWN_FACT" in r for r in out.rules)
    # an organisation pin on another publisher turns the verified provenance into a refusal fact
    pinned = type(org)(**{**org.__dict__, "trusted_publishers": {"sampleproject": "github:evil/x:release.yml"}})
    pctl2 = DependencyController(w.engine, project_id=PRJ, pep=ctl.pep, approvals=w.svc, registry=pctl.registry,
                                 org=pinned, admission_policy=DOC, wheelhouse=tmp_path / "wh2",
                                 policy_input=ctl.policy_input, clock=w.clock)
    facts = {c["name"]: c["facts"] for c in _view(w, pctl2, lock)}
    assert facts["sampleproject"]["publisher_verified"] is False


def _view(w, ctl, lock):
    _r, _a, _worst, view = ctl._decide(lock, lock[0]["name"], "product")
    return view["closure"]


def test_a_registry_without_provenance_support_stays_not_applicable(env):
    ctl, reg, w, _ = env
    publish(reg)
    closure = _view(w, ctl, LOCK)
    assert {c["facts"]["publisher_verified"] for c in closure} == {NA}


# ------------------------------------------------------------------------------------------------ scope, revocation
def test_a_scratch_admission_never_installs_into_or_merges_with_a_product(env, tmp_path):
    """On af97e7a: install() ignored the admission's scope (it lived only in the view)."""
    ctl, reg, w, _ = env
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT, scope="scratch_experiment")
    assert out.status == "ADMITTED"
    with pytest.raises(InstallRefused, match="scratch_experiment admission: never a product install"):
        ctl.install(out.admission_id, tmp_path / "p", subject=AGENT)
    rep = ctl.install(out.admission_id, tmp_path / "s", subject=AGENT, purpose="scratch_experiment")
    assert run_import(tmp_path / "s", "asmhdemo") == "demo"
    tree = _tree(tmp_path / "tree", ctl, out.admission_id)
    assert any("never merged into a product" in p for p in ctl.merge_check(tree, subject=AGENT))
    assert rep.installed


def test_a_revoked_admission_never_installs_or_merges_again(env, tmp_path):
    """On af97e7a: an admission could not be revoked (only its approvals)."""
    ctl, reg, w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    tree = _tree(tmp_path / "tree", ctl, aid)
    assert ctl.merge_check(tree, subject=AGENT) == []
    with pytest.raises(PolicyDenied):
        ctl.revoke(aid, reason="x", by={"id": "builder-1", "kind": "agent_role", "role": "builder"})
    ctl.revoke(aid, reason="supplier compromise reported", by=SEC_HUMAN)
    with pytest.raises(InstallRefused, match="revoked"):
        ctl.install(aid, tmp_path / "t", subject=AGENT)
    assert any("revoked" in p for p in ctl.merge_check(tree, subject=AGENT))
    with w.engine.store.read() as u:
        assert u.projections.get("record:dependency_admission", aid).version == 1          # never rewritten


def test_install_and_merge_re_enforce_dep_add_for_the_recorded_requester(env, tmp_path, monkeypatch):
    """The callers (D's verifier and integration controller) pass their own service subjects; dep.add is
    re-enforced for the requester recorded at admission, never for the caller, and an admission without a recorded
    requester cannot be re-checked (fail closed)."""
    ctl, reg, w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    seen = []
    real = ctl._policy
    monkeypatch.setattr(ctl, "_policy", lambda subj, entry, scope: (seen.append(dict(subj)), real(subj, entry, scope))[1])
    merged = []
    real_current = ctl._policy_current
    monkeypatch.setattr(ctl, "_policy_current",
                        lambda subj, entry: (merged.append(dict(subj)), real_current(subj, entry))[1])
    caller = {"principal": "asmh-verification-controller", "kind": "service", "role": "verification_controller"}
    ctl.install(aid, tmp_path / "b", subject=caller)
    assert ctl.merge_check(_tree(tmp_path / "tree", ctl, aid), subject=caller) == []
    assert seen and all(s == dict(AGENT) for s in seen)
    assert merged and all(s == dict(AGENT) for s in merged)
    with w.engine.store.read() as u:
        assert dict(u.projections.get("record:dependency_admission", aid).data["requester"]) == dict(AGENT)
    import dataclasses
    other = dataclasses.replace(ctl.admissions.load(aid), scope="scratch_experiment")
    with pytest.raises(InstallRefused, match="other scope"):  # owner decision 10: a decision counts only for its own scope
        ctl.admissions.record(other)
    other = dataclasses.replace(ctl.admissions.load(aid), view_digest="sha256:" + "0" * 64)
    bare = ctl.admissions.record(other)                       # an admission recorded without its requester
    with pytest.raises(InstallRefused, match="records no requester"):
        ctl.current(bare, subject=caller)


def _policy_events(w) -> int:
    return sum(1 for e in w.engine.store.iter_events() if e.type == "policy.decided")


def test_the_merge_boundary_recheck_runs_inside_a_committing_transaction_and_writes_nothing(env, tmp_path):
    """Section 9 (KVM scenario): the integration controller's I01 guard runs the merge check inside its committing
    transaction. Before this fix the re-enforcement of dep.add wrote a decision log there, the store refused the
    nested transaction and every merge with dependencies was refused (fail closed, but never mergeable). The merge
    boundary now re-decides with the engine's recheck: the same pipeline, no write."""
    ctl, reg, w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    tree = _tree(tmp_path / "tree", ctl, aid)
    before, events = _policy_events(w), sum(1 for _ in w.engine.store.iter_events())
    with w.engine.store.transaction():
        assert ctl.merge_check(tree, subject=AGENT) == []
    assert sum(1 for _ in w.engine.store.iter_events()) == events          # the check wrote nothing
    ctl.install(aid, tmp_path / "b", subject=AGENT)                 # the install still logs its re-enforcement
    assert _policy_events(w) == before + 1
    # the same recheck still refuses inside the transaction: a revoked admission, and a policy DENY
    ctl.revoke(aid, reason="supplier compromise reported", by=SEC_HUMAN)
    with w.engine.store.transaction():
        assert any("revoked" in p for p in ctl.merge_check(tree, subject=AGENT))


def test_the_merge_boundary_recheck_needs_a_granted_ask_and_never_requests_one(env, tmp_path):
    """A dep.add that the active policy now ASKs passes the merge boundary only with an approval GRANTED for the exact
    scope and binds; without one the merge is refused and no approval is requested from inside the check."""
    from tests.dev.test_dep_controller import SEC
    ctl, reg, w, risk = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    tree = _tree(tmp_path / "tree", ctl, aid)
    risk["class"] = "HIGH"                                          # the active policy now ASKs for dep.add
    events = sum(1 for _ in w.engine.store.iter_events())
    with w.engine.store.transaction():
        problems = ctl.merge_check(tree, subject=AGENT)
    assert any("needs an approval that is not granted" in p for p in problems)
    assert sum(1 for _ in w.engine.store.iter_events()) == events      # no approval request, no decision log
    with pytest.raises(InstallRefused) as e:                        # the logged path requests the review
        ctl.install(aid, tmp_path / "t", subject=AGENT)
    rid = str(e.value).split("approval ")[1].split(" ")[0]
    rec = w.svc.record(rid)
    w.svc.grant(rid, SEC, rec["binds_digest"])
    with w.engine.store.transaction():
        assert ctl.merge_check(tree, subject=AGENT) == []
    w.svc.revoke(rid, SEC)
    with w.engine.store.transaction():
        assert any("not granted" in p for p in ctl.merge_check(tree, subject=AGENT))


# ------------------------------------------------------------------------------------------------ merge boundary
def _tree(root: Path, ctl, aid: str, extra=()) -> Path:
    ca = ctl.admissions.load(aid)
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text("import asmhdemo\n")
    deps = [{"name": a.name, "version": a.version, "sha256": a.sha256, "admission_id": aid} for a in ca.artifacts]
    (root / DEPS_FILE).write_text(json.dumps({"format": "asmh-deps/1", "dependencies": deps + list(extra)}))
    return root


def test_proposal_admission_install_build_merge_path(env, tmp_path):
    """The complete path: the agent's dep.add request -> controller admission -> hash-pinned install into the
    product's build environment -> the product builds and runs against it -> the merge-boundary re-check passes on
    the exact tree, and fails once the facts change."""
    ctl, reg, w, _ = env
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    build_env = tmp_path / "build-env"
    ctl.install(out.admission_id, build_env, subject=AGENT)
    tree = _tree(tmp_path / "tree", ctl, out.admission_id)
    assert run_import(build_env, "asmhdemo") == "demo"                  # the product's build sees the admitted code
    assert ctl.merge_check(tree, subject=AGENT) == []
    reg.projects["asmhdep"]["2.0.0"]["vulns"] = [{"id": "MAL-2026-9", "aliases": []}]   # prohibited after admission
    problems = ctl.merge_check(tree, subject=AGENT)
    assert problems and "MALICIOUS" in problems[0]


def test_the_merge_boundary_refuses_unadmitted_transitive_and_unmediated_dependencies(env, tmp_path):
    """On af97e7a: there was no merge-boundary dependency check at all."""
    ctl, reg, w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    extra = {"name": "asmhsneaky", "version": "1.0.0", "sha256": "sha256:" + "1" * 64, "admission_id": aid}
    tree = _tree(tmp_path / "t1", ctl, aid, extra=[extra])
    assert any("asmhsneaky" in p for p in ctl.merge_check(tree, subject=AGENT))
    ca = ctl.admissions.load(aid)
    tree2 = tmp_path / "t2"
    tree2.mkdir()
    (tree2 / DEPS_FILE).write_text(json.dumps({"format": "asmh-deps/1", "dependencies": [
        {"name": ca.artifacts[0].name, "version": ca.artifacts[0].version, "sha256": "sha256:" + "2" * 64,
         "admission_id": aid}]}))                                                       # changed hash, partial closure
    probs = ctl.merge_check(tree2, subject=AGENT)
    assert any("exactly its closure" in p for p in probs) and any("without a current product admission" in p
                                                                   for p in probs)
    for rel, text in [("requirements.txt", "requests==2.32.3\n"), ("web/package.json", '{"dependencies": {}}'),
                      ("pyproject.toml", '[project]\nname = "x"\ndependencies = ["requests"]\n'),
                      ("svc/go.mod", "module x\n"), ("requirements-dev.in", "x\n"),
                      ("pyproject.toml", '[build-system]\nrequires = ["setuptools"]\n')]:
        t = _tree(tmp_path / ("m" + str(abs(hash(rel + text)))), ctl, aid)
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        (t / rel).write_text(text)
        assert ctl.merge_check(t, subject=AGENT), rel
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1"\n')
    assert ctl.merge_check(clean, subject=AGENT) == []                  # no dependencies declared: nothing to admit
