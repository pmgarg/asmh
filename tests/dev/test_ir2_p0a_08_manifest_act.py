"""Internal review P0A-08: registering the slice's QA manifest is done once it took effect, not when it was begun."""
from types import SimpleNamespace

import pytest

from tests.dev.test_integration_flow import InMemoryStateStore, _manifest_world


class _Once:
    """`target` with one of its methods failing at its n-th call, as on a disk that was full for a moment."""
    def __init__(self, target, name, n=1):
        self.target, self.name, self.n, self.calls = target, name, n, 0

    def __getattr__(self, k):
        real = getattr(self.target, k)
        return self._fails(real) if k == self.name else real

    def _fails(self, real):
        def call(*a, **kw):
            self.calls += 1
            if self.calls == self.n:
                raise OSError(28, "No space left on device")
            return real(*a, **kw)
        return call


def _outcomes(p):
    return [r.data["outcome"] for r in p.listing("record:operator_decision")]


def test_a_fault_of_a_moment_does_not_leave_the_registration_pending(monkeypatch):
    p, op, pv, _ = _manifest_world(InMemoryStateStore())
    once = _Once(pv, "register_preattested")
    with pytest.raises(OSError):
        op.register_manifests(p.prj, once)
    assert not op.log and not p.listing("record:runtime_manifest") and "PENDING" in _outcomes(p)
    assert op.register_manifests(p.prj, once) == ["registered the QA pre-attested SLICE-1 manifest"] and once.calls == 2
    assert pv.manifest_ready(p.prj) == (True, "") and "PENDING" not in _outcomes(p)
    assert op.register_manifests(p.prj, once) == [] and once.calls == 2 and len(p.listing("record:runtime_manifest")) == 1


def test_a_final_record_that_could_not_be_written_is_written_later_and_nothing_registered_twice(monkeypatch):
    p, op, pv, _ = _manifest_world(InMemoryStateStore())
    hold = SimpleNamespace(record=op.record)
    fails = _Once(hold, "record", 2)                    # the pending record, then the final one
    monkeypatch.setattr(op, "record", lambda *a, **k: fails.record(*a, **k))
    with pytest.raises(OSError):
        op.register_manifests(p.prj, pv)
    assert len(p.listing("record:runtime_manifest")) == 1 and "PENDING" in _outcomes(p)
    op.register_manifests(p.prj, pv)
    assert "PENDING" not in _outcomes(p) and len(p.listing("record:runtime_manifest")) == 1


def test_a_registration_that_was_refused_is_left_to_a_person_once(monkeypatch):
    p, op, pv, _ = _manifest_world(InMemoryStateStore())
    op.qa_manifests = {}
    assert op.register_manifests(p.prj, pv)[0].startswith("left the runtime manifest") and op.register_manifests(p.prj, pv) == []
    assert len(op.log) == 1
