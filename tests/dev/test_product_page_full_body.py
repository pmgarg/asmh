"""W4-D1 (found by phase 2 workstream w4): the product sandbox parsed only the first 4,000 characters of a page, so on any
longer page rows and controls silently disappeared (false NOT_PERSISTED, VIEW_MISMATCH, CONTROL_NO_EFFECT). The page is
now parsed whole; only the excerpt STORED in an API observation stays short. Real sample product in the real sandbox."""
from __future__ import annotations

from asmh.verify.product_runtime import EXCERPT, MAX_BODY, ProductSandbox, _stored
from tests.dev.test_product_runtime import SERVICES, manifest, needs_grader, sample

N = 150          # ~60 characters per row: the page is far over 4 KB


@needs_grader
def test_a_page_over_4kb_keeps_every_row_and_control(tmp_path):
    with ProductSandbox(sample(tmp_path), manifest(), SERVICES) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"
        assert sb.act({"op": "start"})["status"] == "PASS"
        sb.act({"op": "sitemap"})
        ids = []
        for i in range(N):
            o = sb.act({"op": "api", "method": "POST", "path": "/api/expenses",
                        "body": {"amount": i + 1, "payer": f"payer-{i:03d}-" + "x" * 20}})
            assert o.get("code") in (200, 201), o
            ids.append(str(o["body"]["id"]))
        home = sb.act({"op": "api", "method": "GET", "path": "/"})
        assert home["code"] == 200 and home["text_chars"] > 4000            # the page itself is long
        assert len(home["text"]) == EXCERPT                                   # what is stored stays an excerpt
        page = sb.act({"op": "page", "page": "expenses"})
        assert page["status"] == "PASS", page
        assert sorted(page["rows"], key=int) == sorted(ids, key=int) and len(page["rows"]) == N
        assert [c["id"] for c in page["controls"]] == ["add-expense"]
        # the last control of a long page is not lost either: the list view of the last record matches the API
        listed = sb.act({"op": "api", "method": "GET", "path": "/api/expenses"})
        assert {str(r["id"]) for r in listed["body"]["items"]} == set(page["rows"])


def test_stored_observations_keep_only_an_excerpt_and_the_full_length():
    long = "a" * (EXCERPT + 10)
    assert _stored({"code": 200, "text": long}) == {"code": 200, "text": "a" * EXCERPT, "text_chars": EXCERPT + 10}
    assert _stored({"code": 200, "text": "short"}) == {"code": 200, "text": "short"}
    assert _stored({"code": 200, "body": {"k": long}}) == {"code": 200, "body": {"k": long}}     # JSON bodies are data
    assert MAX_BODY >= 1024 * 1024
