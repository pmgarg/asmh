"""S1.18.3 / FR-VR-35: the browser adapter captures runtime evidence (screenshots) bound to the session.

The real sample product runs in the Docker product sandbox with the browser adapter image (asmh/verify/images/browser: pinned
Playwright, headless Chromium, built offline). Never skipped in CI (ASMH_REQUIRE_GRADER)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify.product_runtime import BROWSER_IMAGE, PRODUCT_USER, ProductSandbox, sandbox_isolated
from asmh.verify.product_validation import digest, screenshot_problems
from asmh.verify.service import CONTROLLER, ExecutorUnavailable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_runtime import SERVICES, needs_grader  # noqa: E402
from test_product_validation import ENV, REQV, real_manifest, real_sample, real_service as _service  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"


def ensure_browser_image() -> None:
    """Build the browser adapter image from asmh/verify/images/browser when missing (pinned base, hash-checked wheels); a failed
    build fails the test (never a skip). CI builds it before the tests (workstream A's step)."""
    if subprocess.run(["docker", "image", "inspect", BROWSER_IMAGE], capture_output=True).returncode == 0:
        return
    script = Path(__file__).resolve().parents[2] / "asmh" / "verify" / "images" / "browser" / "build.sh"
    r = subprocess.run(["bash", str(script), BROWSER_IMAGE], capture_output=True, text=True, timeout=1800)
    assert r.returncode == 0, f"browser adapter image build failed: {r.stderr[-2000:]}"


def real_service(**kw):
    ensure_browser_image()
    s = _service()
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _pages(bundle):
    return [o for o in bundle["observations"] if o["action"]["op"] == "page" and o["observation"].get("status") == "PASS"]


def _png(entry) -> bytes:
    raw = base64.b64decode(entry["browser"]["png"])
    assert raw.startswith(PNG) and "sha256:" + hashlib.sha256(raw).hexdigest() == entry["browser"]["digest"]
    return raw


# ------------------------------------------------------------------ pure checks
def test_every_rendered_page_needs_a_screenshot():
    page = {"action": {"op": "page", "page": "home"}, "observation": {"status": "PASS"}}
    shot = dict(page, browser={"png": base64.b64encode(PNG).decode(), "digest": "sha256:x"})
    assert screenshot_problems([shot], browser=True) == []
    assert screenshot_problems([page], browser=True) == ["no screenshot for page(s) ['home']"]
    assert screenshot_problems([dict(page, browser={"error": "TimeoutError"})], browser=True)
    assert screenshot_problems([page], browser=False)                       # pages without any browser adapter: never PASS
    down = {"action": {"op": "page", "page": "home"}, "observation": {"status": "DOWN"}}
    api = {"action": {"op": "api"}, "observation": {"status": "PASS"}}
    assert screenshot_problems([down, api], browser=False) == []            # nothing rendered, nothing to capture


def test_an_unhardened_or_bridged_browser_adapter_breaks_separation():
    s = "pvs-1"
    base = {"network_internal": True, "members_expected": True, "networks": [f"asmh-pv-{s}"], "user": PRODUCT_USER,
            "cap_drop": ["ALL"], "privileged": False, "docker_socket": False, "writable_mounts": []}
    ok = {"networks": [f"asmh-pv-{s}"], "user": PRODUCT_USER, "cap_drop": ["ALL"], "privileged": False, "mounts": []}
    assert sandbox_isolated(dict(base, browser=ok), s) == []
    assert sandbox_isolated(dict(base, browser=dict(ok, networks=[f"asmh-pv-{s}", "bridge"])), s)
    for bad in ({"cap_drop": None}, {"privileged": True}, {"user": "0:0"}, {"mounts": ["/home/agent"]}):
        assert sandbox_isolated(dict(base, browser=dict(ok, **bad)), s), bad


@needs_grader
def test_a_missing_browser_image_is_unavailable_not_a_pass(tmp_path):
    with pytest.raises(ExecutorUnavailable, match="browser adapter image|image asmh-no-such-browser:none is not one"):
        with ProductSandbox(None, real_manifest(), SERVICES, browser_image="asmh-no-such-browser:none"):
            pass


# ------------------------------------------------------------------ real product, real browser
@needs_grader
def test_screenshots_of_every_page_are_bound_into_the_session_evidence(tmp_path):
    s = real_service()
    sess = s.validate(real_sample(tmp_path), "INCREMENT", REQV, environment=ENV)
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert digest(bundle) == r["evidence_digest"]                           # screenshots are inside the digest the session binds
    pages = _pages(bundle)
    assert pages
    for e in pages:
        _png(e)
        b = e["browser"]
        assert b["browser"].startswith("chromium ") and b["code"] == 200 and not b.get("error")
        assert all(q["url"].startswith("http://product:") for q in b["requests"])    # the browser only reached the product
        assert {f["id"] for f in b["dom"]} == {c["id"] for c in e["observation"]["controls"]}
    sep = bundle["separation"]
    assert sep["members_expected"] and sep["browser"]["cap_drop"] == ["ALL"] and sep["browser"]["user"] == PRODUCT_USER
    assert r["binding"]["artifact"] == bundle["subject"] and r["binding"]["session"] == bundle["session"]


@needs_grader
def test_without_a_browser_adapter_a_ui_product_session_cannot_pass(tmp_path):
    s = real_service(browser_image=None)
    r = s.validate(real_sample(tmp_path), "INCREMENT", REQV, environment=ENV).record
    assert r["verdict"] == "UNVERIFIABLE"
    assert any("without a browser adapter" in x for x in r["reasons"]), r["reasons"]


@needs_grader
def test_seeded_dead_control_is_caught_with_screenshots_of_the_page(tmp_path):
    s = real_service()
    sess = s.validate(real_sample(tmp_path, "dead_control"), "INCREMENT", REQV, environment=ENV)
    r = sess.record
    assert r["verdict"] == "FAIL"
    assert "CONTROL_NO_EFFECT" in {s.tickets[t].record["class"] for t in r["defect_tickets"]}
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="diagnosis")
    pages = _pages(bundle)
    assert pages and all(_png(e) for e in pages)
    form = next(f for e in pages for f in e["browser"]["dom"] if f["id"] == "add-expense")
    assert form["action"] is None                                          # the browser saw the form with no action


def test_browser_image_is_pinned():
    assert BROWSER_IMAGE == "asmh-browser-adapter:dev"
    text = (Path(__file__).resolve().parents[2] / "asmh/verify/images/browser/Dockerfile").read_text()
    assert "@sha256:" in text and "--require-hashes" in text                 # base pinned by digest, driver wheels hash-checked


@needs_grader
def test_a_late_answer_of_the_session_driver_is_never_read_as_the_next_requests():
    """The controller's drivers live as long as the session (S2.8.4: one process per page took most of its time). Probes: a LATE
    answer, a MALFORMED one and a driver that ENDED are no observation, and the next request gets its own answer."""
    from asmh.verify.product_runtime import RUNNER_IMAGE, _GuestProcess
    from asmh.verify.product_vm import HostEngine
    on = HostEngine().open([RUNNER_IMAGE])
    name = f"asmh-pv-late-{os.getpid()}"
    code = ("import json, sys, time\n"
            "for line in sys.stdin:\n"
            "    r = json.loads(line); time.sleep(r.get('sleep', 0))\n"
            "    if r.get('end'): sys.exit(0)\n"
            "    print('no json' if r.get('bad') else json.dumps({'n': r['n']}), flush=True)\n")
    assert on.docker("run", "-d", "--rm", "--network", "none", "--name", name, on.image(RUNNER_IMAGE), "sleep", "60").returncode == 0
    g = _GuestProcess(on, name, "python", code)
    try:
        assert g.ask({"n": 1}, 20) == {"n": 1}
        assert g.ask({"n": 2, "sleep": 3}, 1) is None and g.why == "the controller's driver gave no answer within 1 s"
        assert g.ask({"n": 3}, 20) == {"n": 3}
        assert g.ask({"n": 4, "bad": True}, 20) is None and g.why.endswith("not one whole JSON object") and g.ask({"n": 5}, 20) == {"n": 5}
        assert g.ask({"n": 6, "end": True}, 20) is None and g.why.endswith("driver ended (exit status 0)") and g.ask({"n": 7}, 20) == {"n": 7}
    finally:
        g.close()
        on.docker("rm", "-f", name)


@pytest.mark.parametrize("fails,error,shots", [
    (0, "", 1), (2, "Protocol error (Page.captureScreenshot): Unable to capture screenshot", 3),
    (3, "Protocol error (Page.captureScreenshot): Unable to capture screenshot", 3), (1, "Target page has been closed", 1)])
def test_a_capture_the_browser_refused_is_taken_again_and_any_other_error_stands(monkeypatch, fails, error, shots):
    """CI run 51738300892: the correct product was not verified because a busy host's browser refused one capture. The same loaded page is
    captured again, twice at most, and the number is recorded; a page that never gave one still has no screenshot."""
    import io
    import types
    from asmh.verify.product_runtime import _SHOT
    asked, loads = [], []

    class Page:
        on = wait_for_timeout = lambda *_a: None
        eval_on_selector_all = lambda *_a: []

        def goto(self, *_a, **_k):
            loads.append(1)
            return types.SimpleNamespace(status=200)

        def screenshot(self, **_k):
            asked.append(1)
            if len(asked) <= fails:
                raise RuntimeError(error)
            return b"png"
    browser = types.SimpleNamespace(version="1", close=lambda: None, new_context=lambda **_k: types.SimpleNamespace(new_page=Page, close=lambda: None))
    api = types.ModuleType("playwright.sync_api")
    api.sync_playwright = lambda: contextlib.nullcontext(types.SimpleNamespace(chromium=types.SimpleNamespace(launch=lambda **_k: browser)))
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", api)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"url": "http://product/"}\n'))
    monkeypatch.setattr(sys, "stdout", out)
    exec(compile(_SHOT, "shot", "exec"), {"__name__": "shot"})
    got = json.loads(out.getvalue())
    assert len(asked) == shots and len(loads) == 1
    if fails < shots:
        assert base64.b64decode(got["png"]) == b"png" and got.get("capture_retries", 0) == fails and "error" not in got
    else:
        assert error in got["error"] and "png" not in got
