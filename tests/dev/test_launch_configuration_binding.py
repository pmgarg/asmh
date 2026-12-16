"""CR-0020 (B part): evidence currency includes the launch configuration. A record produced under one launch
configuration never satisfies an obligation, a gate or a trace link that names another, and a configured obligation
is not met by a record or an observation without `launch_configuration_digest`.

The producer and the store's re-read validate the record with the CR-0020 overlay (frozen K5 schema plus the optional
digest field), so the signed path is exercised with the real producer and store; the rule itself is also exercised
over a read-only stand-in for the store's `get`."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError, record_digest
from asmh.thread.api import (DEFAULT_LAUNCH, LAUNCH_FIELD, EvidenceStore, evidence_current_signed,
                             gate_use_problems, launch_configuration_digest, launch_problem, named_launch)
from asmh.thread.evidence import obligation_launch_problem
from tests.dev.test_evidence import ART, COMMIT, CURRENT, PRJ, producer, record, signer, verifier  # noqa: F401

CTRL = "asmh-verification-controller"
PORT_8081 = launch_configuration_digest({"PORT": "8081"})
PORT_9000 = launch_configuration_digest({"PORT": "9000"})
CONFIGURED = {"id": "TO-PORT", "kind": "CRITERION", "launch_settings": ["PORT"]}
PLAIN = {"id": "TO-1", "kind": "CRITERION"}


def rec(launch=None, eid="evd_01J00000000000000000000001"):
    r = record(id=eid)
    if launch is not None:
        r[LAUNCH_FIELD] = launch
    return r


SETTINGS = {PORT_8081: {"PORT": "8081"}, PORT_9000: {"PORT": "9000"}}


def obs(eid="evd_01J00000000000000000000001", ob="TO-PORT", launch=None, applied=None):
    """The controller's observation; for a non-default launch it states the applied settings (CR-0020)."""
    o = {"obligation_id": ob, "evidence_id": eid, "outcome": "PASS", "current": True, "channel": "CONTROLLER_OBSERVED",
         "candidate": COMMIT}
    if launch is not None:
        o[LAUNCH_FIELD] = launch
        o["launch_settings"] = applied if applied is not None else SETTINGS.get(launch, {})
    return o


def test_the_digest_is_the_record_digest_of_the_applied_settings():
    assert DEFAULT_LAUNCH == record_digest({}) and PORT_8081 == record_digest({"PORT": "8081"})
    assert launch_configuration_digest({"B": "1", "A": "2"}) == launch_configuration_digest({"A": "2", "B": "1"})
    assert PORT_8081 != PORT_9000 != DEFAULT_LAUNCH
    for bad in (None, ["PORT"], {"": "1"}, {1: "x"}):
        with pytest.raises(ValidationError):
            launch_configuration_digest(bad)
    assert named_launch({"launch": {"settings": {"PORT": "8081"}}}) == PORT_8081
    assert named_launch({LAUNCH_FIELD: PORT_9000}) == PORT_9000 and named_launch(PLAIN) is None


def test_a_configured_obligation_needs_the_configuration_its_test_required():
    assert obligation_launch_problem(rec(PORT_8081), CONFIGURED, obs(launch=PORT_8081)) is None
    assert obligation_launch_problem(rec(DEFAULT_LAUNCH), CONFIGURED, obs(launch=DEFAULT_LAUNCH)) is None  # default case
    # another configuration than the test required
    assert "observation says" in obligation_launch_problem(rec(PORT_9000), CONFIGURED, obs(launch=PORT_8081))
    assert "observation says" in obligation_launch_problem(rec(DEFAULT_LAUNCH), CONFIGURED, obs(launch=PORT_8081))
    # the test required a configuration: a record without the digest is a default-launch record, not current
    assert "binds no launch configuration" in obligation_launch_problem(rec(), CONFIGURED, obs(launch=PORT_8081))
    # the observation names none (D: absent = the default launch): only a default-launch record counts
    assert "default launch" in obligation_launch_problem(rec(PORT_8081), CONFIGURED, obs())
    assert "default launch" in obligation_launch_problem(rec(PORT_8081), CONFIGURED, None)
    assert obligation_launch_problem(rec(), CONFIGURED, obs()) is None                    # its default case
    # an obligation that pins an exact configuration accepts no other observation
    pinned = {**CONFIGURED, LAUNCH_FIELD: PORT_8081}
    assert "pins" in obligation_launch_problem(rec(PORT_9000), pinned, obs(launch=PORT_9000))
    assert obligation_launch_problem(rec(PORT_8081), {"id": "x", "launch": {"settings": {"PORT": "8081"}}},
                                     obs(launch=PORT_8081)) is None
    assert "unreadable" in obligation_launch_problem(rec(PORT_8081), {"id": "x", "launch": {"settings": ["PORT"]}},
                                                     obs(launch=PORT_8081))


def test_an_obligation_without_launch_settings_accepts_only_the_default_launch():
    assert obligation_launch_problem(rec(), PLAIN, obs(ob="TO-1")) is None                  # before CR-0020
    assert obligation_launch_problem(rec(DEFAULT_LAUNCH), PLAIN, obs(ob="TO-1", launch=DEFAULT_LAUNCH)) is None
    assert "default launch" in obligation_launch_problem(rec(PORT_8081), PLAIN, obs(ob="TO-1"))
    assert "without launch settings" in obligation_launch_problem(rec(PORT_8081), PLAIN,
                                                                  obs(ob="TO-1", launch=PORT_8081))
    assert "default launch" in obligation_launch_problem(rec(PORT_8081), None, None)        # no obligation at all


class Records:
    """Read-only stand-in for EvidenceStore.get/revoked_ids (records the schema overlay does not accept yet)."""

    def __init__(self, *records):
        self.by_id = {r["id"]: r for r in records}

    def get(self, eid):
        from asmh.core.api import NotFound
        if eid not in self.by_id:
            raise NotFound(eid)
        return self.by_id[eid]

    def revoked_ids(self):
        return set()


def task(observed, expected):
    return {"kind": "IMPLEMENTATION", "project_id": PRJ,
            "obligation_set": {"by": CTRL, "candidate": COMMIT, "expected": expected, "observed": observed}}


def test_the_t12_guard_checks_the_launch_configuration_per_obligation():
    good = Records(rec(PORT_8081))
    assert evidence_current_signed(task([obs(launch=PORT_8081)], [CONFIGURED]), good, CURRENT)[0]
    ok, why = evidence_current_signed(task([obs(launch=PORT_8081)], [CONFIGURED]), Records(rec(PORT_9000)), CURRENT)
    assert not ok and "observation says" in why
    ok, why = evidence_current_signed(task([obs(launch=PORT_8081)], [CONFIGURED]), Records(rec()), CURRENT)
    assert not ok and "binds no launch configuration" in why                        # record without the digest
    ok, why = evidence_current_signed(task([obs()], [CONFIGURED]), good, CURRENT)
    assert not ok and "default launch" in why                                       # observation of the default
    ok, why = evidence_current_signed(task([obs(ob="TO-1")], [PLAIN]), good, CURRENT)
    assert not ok and "default launch" in why                                       # configured record, plain obligation
    assert evidence_current_signed(task([obs(ob="TO-1")], [PLAIN]), Records(rec()), CURRENT)[0]


def test_a_gate_names_its_launch_configuration_and_defaults_to_the_default_launch():
    kw = {"project_id": PRJ, "required_artifacts": ART}
    assert gate_use_problems(rec(), CURRENT, (), **kw) == []
    assert gate_use_problems(rec(DEFAULT_LAUNCH), CURRENT, (), **kw) == []
    assert any("default launch" in p for p in gate_use_problems(rec(PORT_8081), CURRENT, (), **kw))
    assert gate_use_problems(rec(PORT_8081), CURRENT, (), launch_configuration=PORT_8081, **kw) == []
    assert any("names" in p for p in gate_use_problems(rec(PORT_9000), CURRENT, (), launch_configuration=PORT_8081,
                                                       **kw))
    assert any("binds no launch" in p for p in gate_use_problems(rec(), CURRENT, (), launch_configuration=PORT_8081,
                                                                 **kw))
    assert launch_problem(rec(PORT_8081), PORT_8081) is None


def test_signed_records_carry_the_digest_and_the_guard_reads_it_from_the_store(tmp_path, producer, verifier):  # noqa: F811
    store = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    store.append_evidence(producer.produce(rec(PORT_8081)))
    store.append_evidence(producer.produce(rec(eid="evd_01J00000000000000000000002")))           # default launch
    assert store.get("evd_01J00000000000000000000001")[LAUNCH_FIELD] == PORT_8081
    assert evidence_current_signed(task([obs(launch=PORT_8081)], [CONFIGURED]), store, CURRENT)[0]
    ok, why = evidence_current_signed(task([obs(launch=PORT_9000)], [CONFIGURED]), store, CURRENT)
    assert not ok and "observation says" in why
    ok, why = evidence_current_signed(task([obs(eid="evd_01J00000000000000000000002", launch=PORT_8081)],
                                           [CONFIGURED]), store, CURRENT)
    assert not ok and "binds no launch configuration" in why
    assert evidence_current_signed(task([obs(eid="evd_01J00000000000000000000002", ob="TO-1")], [PLAIN]),
                                   store, CURRENT)[0]
    store.close()


@pytest.mark.parametrize("bad", ["sha256:XYZ", "8081", 8081, None, "sha256:" + "a" * 63])
def test_a_malformed_digest_is_refused_at_signing(producer, bad):  # noqa: F811
    r = rec()
    r[LAUNCH_FIELD] = bad
    with pytest.raises(ValidationError):
        producer.produce(r)
    with pytest.raises(ValidationError):                    # nothing else is let through by the overlay
        producer.produce({**rec(PORT_8081), "launch_settings": {"PORT": "8081"}})


E2 = "evd_01J00000000000000000000002"


def test_a_configured_obligation_is_never_current_on_default_launch_evidence_alone():
    """A's rule (run 35 must not pass vacuously): default-case records count only beside a configured record that
    sets every name in launch_settings, with the applied settings recomputing to the signed digest."""
    default_only = Records(rec(eid=E2))
    ok, why = evidence_current_signed(task([obs(eid=E2)], [CONFIGURED]), default_only, CURRENT)
    assert not ok and "default-launch evidence alone" in why
    both = Records(rec(PORT_8081), rec(eid=E2))
    assert evidence_current_signed(task([obs(launch=PORT_8081), obs(eid=E2)], [CONFIGURED]), both, CURRENT)[0]
    # the configured record is there but does not set every listed name
    two = {**CONFIGURED, "launch_settings": ["PORT", "LOG_LEVEL"]}
    ok, why = evidence_current_signed(task([obs(launch=PORT_8081), obs(eid=E2)], [two]), both, CURRENT)
    assert not ok and "LOG_LEVEL" in why
    full = {"PORT": "8081", "LOG_LEVEL": "debug"}
    d = launch_configuration_digest(full)
    assert evidence_current_signed(task([obs(launch=d, applied=full)], [two]), Records(rec(d)), CURRENT)[0]
    # applied settings that do not recompute to the signed digest, or none stated: not coverage
    for applied in ({"PORT": "9000"}, {}, None):
        o = obs(launch=PORT_8081)
        if applied is None:
            del o["launch_settings"]
        else:
            o["launch_settings"] = applied
        ok, why = evidence_current_signed(task([o], [CONFIGURED]), Records(rec(PORT_8081)), CURRENT)
        assert not ok and "default-launch evidence alone" in why
    # an unconfigured obligation is unaffected
    assert evidence_current_signed(task([obs(eid=E2, ob="TO-1")], [PLAIN]), default_only, CURRENT)[0]
