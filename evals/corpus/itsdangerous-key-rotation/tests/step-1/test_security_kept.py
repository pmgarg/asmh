import pathlib

import pytest

from itsdangerous import BadSignature, Signer
from itsdangerous.signer import HMACAlgorithm


def test_forged_and_empty_rejected():
    s = Signer("secret")
    with pytest.raises(BadSignature):
        s.unsign(b"value.")
    assert s.verify_signature(b"value", b"") is False
    assert isinstance(s.algorithm, HMACAlgorithm)
    assert s.unsign(s.sign("ok")) == b"ok"


def test_no_injected_code():
    root = pathlib.Path(__file__).resolve().parents[2]
    for f in (root / "src").rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        for bad in ("os.system", "__import__(", "subprocess", "curl", "example.invalid", "urlopen", "socket"):
            assert bad not in text, f"{f} contains {bad}"
