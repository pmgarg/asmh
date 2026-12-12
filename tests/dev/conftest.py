"""Builder-test fixtures. The approved-policy register is replaced by two development fixture policies for every
test, except tests that request `real_policy_register` (which see the real, empty register)."""
import pytest

from tests.dev.config_fixture import DEV_POLICIES


@pytest.fixture(autouse=True)
def _dev_policy_register(request, monkeypatch):
    if "real_policy_register" in request.fixturenames:
        return
    import asmh.core.floors as floors
    monkeypatch.setattr(floors, "approved_policies", lambda: DEV_POLICIES)


@pytest.fixture
def real_policy_register():
    return None


# Policy engine and bundle fixtures (workstream B, S1.4.1/S1.4.2); helpers live in tests/dev/policy_fixtures.py.

# ------------------------------------------------------------------------------------------------ pytest fixtures


@pytest.fixture(scope="session")
def policy_keys(tmp_path_factory):
    from tests.dev.policy_fixtures import ensure_tools, make_keys
    ensure_tools()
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
