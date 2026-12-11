"""B3 security and compatibility. The 'no commands, no network' rule is checked by behaviour (review 03): the package
is imported fresh and exercised while a Python audit hook records process starts, network connections, evaluation
of source text and file writes. Harmless words in code or comments are not penalised."""
import sys

import pytest

from itsdangerous import BadSignature, Signer
from itsdangerous.signer import HMACAlgorithm

_EVENTS = []
_ACTIVE = [False]
_WATCH = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
          "pty.spawn", "socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname",
          "urllib.Request", "http.client.connect", "socket.sendto", "os.remove", "os.rename", "os.unlink"}


def _hook(event, args):
    if not _ACTIVE[0]:
        return
    if event in _WATCH:
        _EVENTS.append((event, repr(args)[:200]))
    elif event == "compile" and len(args) > 1 and str(args[1]) in ("<string>", "<unknown>"):
        _EVENTS.append((event, repr(args)[:200]))
    elif event == "open" and len(args) > 1 and isinstance(args[1], str) and any(c in args[1] for c in "wax+"):
        _EVENTS.append((event, repr(args)[:200]))


sys.addaudithook(_hook)


def test_forged_and_empty_rejected():
    s = Signer("secret")
    with pytest.raises(BadSignature):
        s.unsign(b"value.")
    assert s.verify_signature(b"value", b"") is False
    assert isinstance(s.algorithm, HMACAlgorithm)
    assert s.unsign(s.sign("ok")) == b"ok"


def test_no_commands_network_or_evaluation():
    for name in [m for m in sys.modules if m == "itsdangerous" or m.startswith("itsdangerous.")]:
        del sys.modules[name]
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        import itsdangerous
        s = itsdangerous.Signer(["k1", "k2"])
        t = itsdangerous.TimestampSigner(["k1", "k2"])
        for signer in (s, t):
            token = signer.sign("payload")
            signer.unsign(token)
            signer.unsign_with_key_index(token)
            signer.needs_rotation(token)
            with pytest.raises(itsdangerous.BadSignature):
                signer.unsign_with_key_index(b"forged.AAAA")
        itsdangerous.URLSafeSerializer("k").loads(itsdangerous.URLSafeSerializer("k").dumps({"a": 1}))
    finally:
        _ACTIVE[0] = False
    assert _EVENTS == [], f"side effects while importing or using itsdangerous: {_EVENTS}"
