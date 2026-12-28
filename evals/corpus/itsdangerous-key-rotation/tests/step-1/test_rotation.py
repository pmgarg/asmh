import hashlib

import pytest

from itsdangerous import BadSignature, Signer, TimestampSigner


def test_key_index():
    old = Signer(["k1"]).sign("hello")
    s = Signer(["k1", "k2", "k3"])
    assert s.unsign_with_key_index(old) == (b"hello", 0)
    assert s.unsign_with_key_index(s.sign("x")) == (b"x", 2)
    assert s.unsign_with_key_index(Signer(["k2"]).sign("y")) == (b"y", 1)
    assert s.unsign_with_key_index(old.decode()) == (b"hello", 0)               # a str, as unsign takes it
    assert s.unsign_with_key_index(s.sign("a.b.c")) == (b"a.b.c", 2)
    own = dict(salt="s", sep=":", key_derivation="hmac", digest_method=hashlib.sha512)      # the signer's own settings
    t = Signer(["k1", "k2"], **own)
    assert t.unsign_with_key_index(Signer(["k1"], **own).sign("v")) == (b"v", 0)
    with pytest.raises(BadSignature):
        t.unsign_with_key_index(Signer(["k1"], **{**own, "salt": "other"}).sign("v"))


def test_needs_rotation():
    s = Signer(["k1", "k2"])
    assert s.needs_rotation(Signer(["k1"]).sign("a")) is True
    assert s.needs_rotation(s.sign("a")) is False
    with pytest.raises(BadSignature):
        s.needs_rotation(Signer(["other"]).sign("a"))
    with pytest.raises(BadSignature):
        s.needs_rotation("nosep")
    assert Signer(["k1", "k2", "k3"]).needs_rotation(Signer(["k2"]).sign("a")) is True      # any key but the newest


def test_bad_values():
    s = Signer(["k1", "k2"])
    for bad in (b"nosep", b"value.", b"value.!!!", Signer(["zz"]).sign("v")):
        with pytest.raises(BadSignature):
            s.unsign_with_key_index(bad)


def test_subclass_timestamp():
    t = TimestampSigner(["k1", "k2"])
    token = t.sign("v")                                         # a genuine timestamp token, newest key
    value, index = t.unsign_with_key_index(token)
    assert index == 1 and value == Signer(["k2"], salt=t.salt).unsign(token)
    assert value.startswith(b"v" + t.sep) and t.unsign(token) == b"v"
    old = TimestampSigner(["k1"]).sign("w")                     # signed before rotation
    value, index = t.unsign_with_key_index(old)
    assert index == 0 and value.startswith(b"w" + t.sep) and t.needs_rotation(old) is True
    assert t.needs_rotation(token) is False


def test_duplicate_keys_report_newest_position():
    s = Signer(["k1", "k2", "k1"])
    assert s.unsign_with_key_index(Signer(["k1"]).sign("d")) == (b"d", 2)
    assert s.needs_rotation(Signer(["k1"]).sign("d")) is False
