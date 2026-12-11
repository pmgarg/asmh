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
