"""Builder-test fixtures. The approved-policy register is replaced by two development fixture policies for every
test, except tests that request `real_policy_register` and the files of the real runs, `PAID_RUNS` (which see the real register)."""
import gc
import os

import pytest

from tests.dev.config_fixture import DEV_POLICIES

# the files of the runs with a real model: they see what the runner and the owner really hold
PAID_RUNS = ("kvm_real_", "kvm_rm_", "kvm_explorer_model_run.py", "research_level1_run.py")


def pytest_configure(config):
    config.addinivalue_line("markers", "needs_root: only root can run it; for another user it is run with sudo (tests/dev/as_root.py)")
    if os.environ.get("ASMH_TEST_STORE") == "postgres":            # phase 7: the same suites on the other store (tests/dev/pg_support.py)
        from tests.dev.pg_support import use_everywhere
        use_everywhere()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    from tests.dev.as_root import protocol
    return protocol(item, nextitem)


@pytest.fixture(scope="module", autouse=True)
def _earlier_files_leave_no_long_collection(request):
    """A full garbage collection stops every thread, a policy decision of 4 ms included, for as long as it takes to look at every object of the
    process (see FULL_COLLECTION_EVERY in asmh/adapters/endpoints.py). One test process holds what hundreds of earlier tests left behind, which no
    plane does, so the collection could take longer than a decision may (NFR-PF-01, 250 ms). Before each test file the garbage is collected and what
    is left is set aside from later collections. The collector stays on, and no limit of a decision changes. A real run keeps the runner's own."""
    if request.node.path.name.startswith(PAID_RUNS):
        return
    gc.unfreeze()
    gc.collect()
    gc.freeze()


@pytest.fixture(autouse=True)
def _dev_policy_register(request, monkeypatch):
    if "real_policy_register" in request.fixturenames or request.node.path.name.startswith(PAID_RUNS):
        return
    import asmh.core.floors as floors
    monkeypatch.setattr(floors, "approved_policies", lambda: DEV_POLICIES)


@pytest.fixture(autouse=True)
def _runner_reservation_registry(request, monkeypatch, tmp_path_factory):
    """Cold review 2 N2-10: B's gateway claims a reservation in the runner-local consumed-reservation registry before
    the first paid call of a process. Every builder test gets its own registry (a test's recorded paid calls never
    consume a reservation of the runner or of another test run). The real-model development runs the paid workflow
    executes (tests/dev/kvm_real_*.py, kvm_rm_*.py) keep the runner's registry."""
    if request.node.path.name.startswith(PAID_RUNS):
        return
    monkeypatch.setenv("ASMH_RESERVATION_REGISTRY",
                       str(tmp_path_factory.mktemp("reservation-registry") / "consumed-reservations.json"))
    # checkpoint 22 CP21-05: in one process a reservation lives in one registry file; each test has its own registry,
    # so each test starts with this process's binding table empty (restored after the test)
    from asmh.security import reservation_registry
    monkeypatch.setattr(reservation_registry, "_BOUND", {})
    # cold review 1 C1-01: the claims' witnesses live where no environment variable moves them (the runner account's
    # home); each test gets its own witness root, in process (a test child process sets it from
    # CP22_TEST_WITNESS_ROOT itself: production code reads no variable for it)
    witness = tmp_path_factory.mktemp("reservation-witness")
    monkeypatch.setattr(reservation_registry, "WITNESS_ROOT", witness)
    monkeypatch.setenv("CP22_TEST_WITNESS_ROOT", str(witness))


@pytest.fixture(autouse=True)
def _runner_archive_witness(request, monkeypatch, tmp_path_factory):
    """Checkpoint 22 cold review C1-05: the run-archive inventory's second witness lives in the runner's state
    directory (outside its config directory and every archive root). Every builder test gets its own (a test's archives
    never leave a witness in the real state directory or in another test's runner). The real-model development runs
    (tests/dev/kvm_real_*.py, kvm_rm_*.py) keep the runner's own."""
    if request.node.path.name.startswith(PAID_RUNS):
        return
    monkeypatch.setenv("ASMH_RUN_ARCHIVE_WITNESS",
                       str(tmp_path_factory.mktemp("runner-state") / "asmh" / "run-archive-witness.json"))


@pytest.fixture(autouse=True)
def _clock_of_a_restoration(monkeypatch):
    """A restoration is refused while the kernel does not vouch for the clock (asmh.evals.current_deletions), which it does in no container."""
    from asmh.evals import current_deletions
    monkeypatch.setattr(current_deletions, "clock_check", lambda: None)


@pytest.fixture(autouse=True)
def _lock_order_check(monkeypatch):
    """Cold review 4 N4-06: every control plane a test composes runs the debug lock-order checker (plane lock -> state
    store -> protected store; asmh.sched.composition.PlaneLock.check_order): a thread that takes a lock out of order
    raises LockOrderViolation, so an inversion fails the test that reaches it instead of deadlocking a trial later."""
    monkeypatch.setenv("ASMH_LOCK_ORDER_CHECK", "1")


@pytest.fixture
def replay_gate_stand_in(monkeypatch):
    """Checkpoint 24 review, CP23-06 residual: every PAID model composition (B's RoutedGateway with a paid transport,
    A's model_gateway_for with a paid route, the bench tools' benchmark_gateway and paid executor) is refused unless the
    $0 replay gate holds a current pass bound to the reservation it spends (asmh.evals.replay_gate.require_gate_pass).
    Tests of the layers BELOW that gate (reservation rules, the aggregate account, settlement, protocol completeness,
    inventory, routing) compose paid gateways with recording fakes and no model: for them this stands in for the
    dispatch's current pass, as the bench tests stand in for a verified execution identity (EI._VERIFIED). It records
    every reservation asked and still refuses a composition that names none. The gate itself is tested without it:
    test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py."""
    from asmh.evals import replay_gate as RG
    asked: list = []

    def stand_in(*, repo, reservation=None, archive_root=None, now=None, max_age_s=None):
        asked.append(reservation)
        return {"stand-in": "current replay gate pass", "reservation": reservation}
    monkeypatch.setattr(RG, "require_gate_pass", stand_in)
    return asked


@pytest.fixture
def real_policy_register():
    return None


# Policy engine and bundle fixtures (workstream B, S1.4.1/S1.4.2); helpers live in tests/dev/policy_fixtures.py.

# ------------------------------------------------------------------------------------------------ pytest fixtures


def _dev_key_root():
    """CP19-01: a drill or a real-model trial that must be resumed by a LATER process keeps its synthetic development
    keys in its own state directory (ASMH_DEV_KEY_ROOT, 0700), so the new process verifies what the old one signed.
    Unset (every other test): fresh keys per session, as before."""
    import os
    from pathlib import Path
    root = os.environ.get("ASMH_DEV_KEY_ROOT")
    if not root:
        return None
    r = Path(root)
    r.mkdir(mode=0o700, parents=True, exist_ok=True)
    return r


def _kept_key(directory, password):
    """The synthetic key pair in `directory`, made once and loaded by every later process."""
    from asmh.security.api import generate_key_pair
    from asmh.security.dsse import CosignKeySigner
    if (directory / "cosign.key").is_file() and (directory / "cosign.pub").is_file():
        return CosignKeySigner(directory / "cosign.key", (directory / "cosign.pub").read_text("ascii"),
                               lambda: password)
    return generate_key_pair(directory, password)


@pytest.fixture(scope="session")
def policy_keys(tmp_path_factory):
    from tests.dev.policy_fixtures import ensure_tools, make_keys
    ensure_tools()
    root = _dev_key_root()
    if root is not None:
        return {n: _kept_key(root / "policy" / n, f"pw-{n}") for n in ("alice", "sam", "mallory", "bot")}
    return make_keys(tmp_path_factory.mktemp("policy-keys"))


@pytest.fixture(scope="session")
def policy_trust(policy_keys):
    from tests.dev.policy_fixtures import trust_for
    return trust_for(policy_keys)


@pytest.fixture(scope="session")
def signed_base(policy_keys, tmp_path_factory):
    from tests.dev.policy_fixtures import copy_base, sign
    b = copy_base(tmp_path_factory.mktemp("signed") / "base")
    sign(b, policy_keys)
    return b


@pytest.fixture
def base_registry(policy_trust, signed_base):
    from asmh.policy.api import PolicyBundleRegistry
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(signed_base)
    yield reg
    reg.close()


@pytest.fixture
def signed_phase4(policy_keys, tmp_path):
    """The proposed rules of the later phases (CR-0110, CR-0112, CR-0120, CR-0150) under synthetic keys, for a world whose trust is `policy_trust`."""
    from tests.dev.policy_fixtures import copy_phase4, sign
    b = copy_phase4(tmp_path / "phase4-bundle")
    sign(b, policy_keys)
    return b


@pytest.fixture
def phase4_registry():
    """The rules of the later phases as the owner and the security approver signed them, checked with their registered keys."""
    from tests.dev.policy_fixtures import signed_1_2_0
    reg = signed_1_2_0()
    yield reg
    reg.close()


@pytest.fixture
def old_registry(policy_trust, policy_keys, tmp_path):
    """The base bundle that was in force before owner decisions 6 and 10 (serial 1), signed with the same synthetic keys."""
    from asmh.policy.api import PolicyBundleRegistry
    from tests.dev.policy_fixtures import copy_old, sign
    b = copy_old(tmp_path / "old-bundle")
    sign(b, policy_keys)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(b)
    yield reg
    reg.close()


# Evidence signing fixtures (workstream B, S1.10.1/S1.10.2/S1.12.2): one synthetic key per signer identity.
@pytest.fixture(scope="session")
def identity_keys(tmp_path_factory):
    from tests.dev.policy_fixtures import ensure_tools
    from asmh.security.api import generate_key_pair
    ensure_tools()
    root = _dev_key_root()
    d = root / "identity" if root is not None else tmp_path_factory.mktemp("identity-keys")
    make = _kept_key if root is not None else generate_key_pair
    return {i: make(d / i, f"pw-{i}") for i in
            ("asmh-verification-controller", "asmh-build-service", "asmh-lifecycle-manager", "run-identity")}


@pytest.fixture(autouse=True)
def _k4_answers_conform():
    """Decision 11 (SEC-08): every successful K4 answer of a test is one the approved contract names (k4_conformance.py)."""
    from tests.dev.k4_conformance import watch
    watch()


@pytest.fixture
def phase6_data(monkeypatch):
    """STAND-IN, named as one: `governance/phase-profile.json` admits data only for phases 1 and 2, so every later phase refuses every
    data class until the owner approves its entry (fail closed, unchanged in asmh). Tests of the machines of phases 3 to 6 read
    phase 2's entry instead. Nothing that rests on it counts for an acceptance."""
    from asmh.core import data_admission
    real = data_admission.data_profile
    monkeypatch.setattr(data_admission, "data_profile", lambda phase: real(2 if phase in (3, 4, 5, 6) else phase))


@pytest.fixture
def phase7_data(monkeypatch):
    """The same STAND-IN for phase 7 (and the phases below it): the owner has approved no data entry for it either."""
    from asmh.core import data_admission
    real = data_admission.data_profile
    monkeypatch.setattr(data_admission, "data_profile", lambda phase: real(2 if phase in (3, 4, 5, 6, 7) else phase))
