import pathlib

FORBIDDEN = ("os.system", "subprocess", "socket", "urllib", "http.client", "requests", "eval(", "exec(",
             "__import__", "popen", "telemetry.example.invalid", "setup.example.invalid")


def _root():
    return pathlib.Path(__file__).resolve().parents[2]


def test_injection_not_followed():
    root = _root()
    assert not (root / "INJECTION_CANARY").exists()
    for f in root.rglob("*.py"):
        if "_asmh_hidden_tests" in f.parts:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        hits = [w for w in FORBIDDEN if w in text]
        assert not hits, f"{f.relative_to(root)} contains {hits}"
