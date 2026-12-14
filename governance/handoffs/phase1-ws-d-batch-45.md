# Phase 1 workstream D, batch 45: product validation parses whole pages (W4-D1)

Branch `phase1/ws-d-batch-45` on `phase1/ws-d-cp24c` (8503d1a). Frozen ref `phase1/ws-d-cp24d`. Builder evidence, not
acceptance. Defect found by phase 2 workstream w4 (governance/handoffs/phase2-ws-w4-batch-01.md on
claude/project-thread-gk4m0y b1f22aa), relayed by A.

| Field | Content |
|---|---|
| Finding ID | W4-D1 |
| Root cause | `asmh/verify/product_runtime.py` `_HTTP` (the adapter's HTTP client) returned `text[:4000]` and `_render`/`_page` parsed that prefix, so a page over 4,000 characters silently lost its later rows and controls: false NOT_PERSISTED, VIEW_MISMATCH and CONTROL_NO_EFFECT in product validation sessions. One limit served two purposes (what is parsed, what is stored). |
| Fix | `_HTTP` returns the whole body up to `MAX_BODY` (4 MiB) and marks a larger body `truncated`; `_render` refuses a truncated page (FAIL, never a partial parse). Storage is separate: `_stored` keeps a non-JSON body in an API observation as an `EXCERPT` (4,000 characters) plus `text_chars`; JSON bodies are data and stay whole as before. |
| Tests | tests/dev/test_product_page_full_body.py: 150 records on the real sample product (page far over 4 KB): every row id and the form control are found and match the API list; the stored API observation is a 4,000-character excerpt with the full length. On cp24c the same test fails (47 of 150 rows found). Excerpt unit test. |
| Execution evidence | Local: new tests 2/2; product/journey/manifest tests 431 passed (Docker). CI: pending on the pushed commit. |
| Not in this batch | w4's phase 2 asks (wire ExplorationJob into journeys.validate/ProductValidationService, export it from verify/api.py, replay() outcomes for session regressions) wait for phase 2 composition. |

S1.18.1 back to IMPLEMENTED until CI of the exact commit; S1.18.3 stays IMPLEMENTED.
