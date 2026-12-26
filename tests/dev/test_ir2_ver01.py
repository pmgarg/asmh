"""VER-01: the running product's own /sitemap may add operations, never redefine an approved one: a product that loses data
fails product validation whatever its sitemap says, and an honest or partly wrong sitemap costs a correct product nothing."""
from __future__ import annotations

import copy

import pytest

from asmh.verify import journeys as J

API = [{"name": "create_note", "kind": "create", "entity": "note", "required": ["text"]},
       {"name": "list_notes", "kind": "list", "entity": "note", "required": []}]
MANIFEST = {"profile": {"oracles": ["STATE_MODEL"]}, "interfaces": {"api": API, "pages": {}}, "dependencies": [], "checks": [],
            "journeys": [{"id": "J1", "mandatory": True, "criteria": ["c"], "steps": [
                {"do": "api", "op": "create_note", "body": {"text": "hello world"}}, {"do": "restart"},
                {"do": "expect_listed", "op": "list_notes"}]}]}


class Notes:
    """A note product; ``broken``: it cuts the text and loses every note on restart."""

    def __init__(self, sitemap, broken):
        self.sitemap, self.broken, self.d, self.n = sitemap, broken, {}, 0

    def act(self, a):
        op, b = a["op"], a.get("body") or {}
        if op == "restart" and self.broken:
            self.d = {}
        if op == "probe" and a["what"] == "dependencies":
            return {"dependencies": []}
        if op in ("build", "install", "start", "restart", "probe"):
            return {"status": "PASS", "code": 200}
        if op == "sitemap":
            return {"api": copy.deepcopy(self.sitemap), "pages": []}
        if op == "logs":
            return {"lines": []}
        if op == "db":
            return {"status": "PASS", "rows": sorted(self.d), "records": copy.deepcopy(self.d)}
        if a.get("name") == "create_note":
            if not b.get("text"):
                return {"code": 400}
            self.n += 1
            i = f"n{self.n}"
            self.d[i] = {"id": i, "text": b["text"][:3] if self.broken else b["text"]}
            return {"code": 201, "id": i}
        if a.get("name") in ("list_notes", "browse_notes"):
            return {"code": 200, "items": sorted(self.d), "records": {} if a["name"] == "browse_notes" else copy.deepcopy(self.d)}
        return {"code": 404}


def run(sitemap, broken):
    obs = J.validate(MANIFEST, Notes(sitemap, broken).act)
    return obs, J.derive_product_verdict(obs, MANIFEST)


REDEFINED = [
    [{"name": "create_note", "kind": "calculate", "required": ["text"]}, {"name": "list_notes", "kind": "list"}],
    [{"name": "create_note", "kind": "calculate"}, {"name": "list_notes", "kind": "list", "entity": "zzz"}],
    [dict(API[0], entity="Note"), dict(API[1], entity="Note")]]


@pytest.mark.parametrize("sitemap", [API, [], *REDEFINED])
def test_a_product_that_loses_data_fails_whatever_its_sitemap_says(sitemap):
    _obs, v = run(sitemap, broken=True)
    assert v["verdict"] == "FAIL" and any("STATE_LOST_ON_RESTART" in r or "NOT_PERSISTED" in r for r in v["reasons"]), v


@pytest.mark.parametrize("sitemap", REDEFINED)
def test_a_redefined_operation_is_reported_and_a_correct_product_still_passes(sitemap):
    obs, v = run(sitemap, broken=False)
    assert v == {"verdict": "PASS", "reasons": []}
    found = [f for f in obs["exploration"]["findings"] if f["class"] == "INTERFACE_MISMATCH"]
    assert found and not any(f["mandatory"] for f in found) and "the approved manifest" in found[0]["detail"]


def test_a_sitemap_still_adds_operations_to_verify():
    extra = {"name": "browse_notes", "kind": "list", "entity": "note", "required": []}
    obs, v = run([*API, extra], broken=False)
    assert v["verdict"] == "FAIL" and any("browse_notes" in r or "VIEW_MISMATCH" in r or "NOT_PERSISTED" in r for r in v["reasons"]), v
    obs, v = run(API, broken=False)
    assert v["verdict"] == "PASS" and obs["exploration"]["findings"] == []


# ------------------------------------------------------------- V-PA-01: the remark about the sitemap excuses nothing
def test_a_failure_takes_the_place_of_a_remark_and_is_never_hidden_by_one():
    ex = J.Explorer(lambda a: {}, {})
    ex._find("INTERFACE_MISMATCH", "create_note", [], "a remark", mandatory=False)
    ex._find("INTERFACE_MISMATCH", "create_note", [], "the form is refused")
    ex._find("INTERFACE_MISMATCH", "create_note", [], "another remark", mandatory=False)
    assert [(f["mandatory"], f["detail"]) for f in ex.findings] == [(True, "the form is refused")]


@pytest.mark.parametrize("sitemap", [API, *REDEFINED])
def test_an_exploration_cut_short_is_no_pass_whatever_the_sitemap_says(sitemap):
    """The sitemap adds more operations than the exploration may call; the rest of the product was never looked at."""
    pad = [{"name": f"aa{i:05d}", "kind": "calculate", "required": []} for i in range(J.EXPLORE_MAX_ACTIONS)]

    class Padded(Notes):
        def act(self, a):
            return {"code": 200} if str(a.get("name")).startswith("aa") else super().act(a)
    obs = J.validate(MANIFEST, Padded([*sitemap, *pad], False).act)
    v = J.derive_product_verdict(obs, MANIFEST)
    assert obs["exploration"]["incomplete"] and v["verdict"] == "UNVERIFIABLE" and any(r.startswith("exploration") for r in v["reasons"]), v


def test_a_page_control_that_is_refused_fails_although_the_sitemap_names_its_operation_wrongly():
    """The form has the operation's own name and sends a wrong field."""
    m = {**MANIFEST, "interfaces": {"api": API, "pages": {"notes": [{"id": "create_note", "api": "create_note"}]}}}

    class Page(Notes):
        def act(self, a):
            if a["op"] == "sitemap":
                return {"api": copy.deepcopy(self.sitemap), "pages": ["notes"]}
            if a["op"] == "page":
                return {"status": "PASS", "controls": [{"id": "create_note", "op": "create_note", "fields": ["who"]}]}
            if a["op"] == "click":
                return {"network": True, "response": {"code": 400}}
            return super().act(a)
    seen = {}
    for name, sm in (("honest", API), ("slip", REDEFINED[2])):
        obs = J.validate(m, Page(sm, False).act)
        seen[name] = J.derive_product_verdict(obs, m)["verdict"], sorted(
            (f["class"], f["where"]) for f in obs["exploration"]["findings"] if f["mandatory"])
    assert seen["honest"] == seen["slip"] and seen["slip"][0] == "FAIL", seen
