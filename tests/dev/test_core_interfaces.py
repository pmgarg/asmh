"""LLD-0.2 identifiers and digests, LLD-0.3 error model (used by the S0.1.2 validator)."""
import hashlib

import pytest
from hypothesis import given, strategies as st

from asmh.core.interfaces import (PREFIXES, Conflict, PolicyDenied, PreconditionFailed, Unavailable, ValidationError,
                                  NotFound, bytes_digest, canonical_json, is_digest, is_id, new_id, prefix_of,
                                  record_digest)
from asmh.schemas import k5


def test_error_statuses():
    assert [c("x").status for c in (ValidationError, PolicyDenied, NotFound, Conflict, PreconditionFailed, Unavailable)] == \
        [400, 403, 404, 409, 412, 503]


def test_problem_extension_cannot_override_status():
    with pytest.raises(ValueError):
        ValidationError("x", status=200).problem()


@pytest.mark.parametrize("prefix", sorted(PREFIXES))
def test_new_id_matches_k5_id_pattern(prefix):
    i = new_id(prefix)
    assert is_id(i, prefix) and prefix_of(i) == prefix
    from jsonschema import Draft202012Validator
    Draft202012Validator(k5().schema("common.schema.json")["$defs"]["id"]).validate(i)


def test_unknown_prefix_rejected():
    with pytest.raises(ValueError):
        new_id("xyz")
    assert not is_id("xyz_01J00000000000000000000000")


def test_ulid_is_time_ordered():
    a = new_id("evt", ms=1000, rand=bytes(10))
    b = new_id("evt", ms=1001, rand=bytes(10))
    assert a < b


def test_canonical_json_is_rfc8785():
    assert canonical_json({"b": 1, "a": [1.0, "é"]}) == '{"a":[1,"é"],"b":1}'.encode()
    assert record_digest({"a": 1}) == "sha256:" + hashlib.sha256(b'{"a":1}').hexdigest()
    with pytest.raises(Exception):
        canonical_json({"x": float("nan")})


@given(st.dictionaries(st.text(), st.integers(-(2**53) + 1, 2**53 - 1) | st.text() | st.booleans()))
def test_record_digest_independent_of_key_order(d):
    rev = dict(reversed(list(d.items())))
    assert record_digest(d) == record_digest(rev)
    assert is_digest(record_digest(d))


def test_bytes_digest_requires_bytes():
    assert bytes_digest(b"x") == "sha256:" + hashlib.sha256(b"x").hexdigest()
    with pytest.raises(TypeError):
        bytes_digest("x")


def test_integers_outside_i_json_range_rejected():
    with pytest.raises(Exception):
        canonical_json({"n": 2**53})
