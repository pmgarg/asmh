"""Scripted designers for the phase 2 design evaluation set: one right design and plan per case, and wrong ones that must fail.
Each reads only what an `EvalTask` gives (never the case's reference)."""
from __future__ import annotations

from tests.dev import test_integration_flow as IF
from tests.dev.phase2_trial import api, iface, submission



def obj(**fields):
    return {"type": "object", "properties": {k: {"type": v} if isinstance(v, str) else v for k, v in fields.items()}, "required": sorted(fields)}


EXPENSE = obj(id="string", amount="integer")
POLICY = "needs two approvers from different departments"


def op(iid, operation, criteria, returns, post, takes=None, errors=(), **sem):
    """An operation as LLD C10.4 asks: typed parameters, the result, what holds afterwards, its errors."""
    i = api(iid, operation, criteria, postconditions=[post], errors=[{"code": c, "condition": w} for c, w in errors], **sem)
    i["signature"].update(returns=returns, **({"parameters": takes} if takes else {}))
    return i


def flows(caller, callee, event, payload=EXPENSE):
    """`caller` produces the event that `callee` consumes."""
    a = dict(caller, produces=[*caller["produces"], event],
             signature={**caller["signature"], "event_schemas": {**caller["signature"].get("event_schemas", {}), event: payload}})
    b = dict(callee, consumes=[*callee["consumes"], event],
             signature={**callee["signature"], "event_schemas": {**callee["signature"].get("event_schemas", {}), event: payload}})
    return a, b


def stored(k, submit_criteria, record_criteria, errors=()):
    submit = op("IF-SUBMIT", "POST /expenses", submit_criteria, obj(id="string"), "HTTP 201 with the new id; the expense is stored with its amount",
                obj(amount="integer"), errors, state_effects=["expense stored"], idempotent=False)
    record = iface("IF-RECORD", "DATA_ENTITY", {
        "entity": "expense", "attributes": [{"name": "id", "type": "string", "constraints": "primary key"},
                                            {"name": "amount", "type": "integer", "constraints": "EUR, above 0"}], "operation": "GET /expenses/EXP-2"},
        record_criteria, postconditions=["a stored expense is read with the id and the amount it was submitted with"])
    return flows(submit, record, "expense.accepted")


def web(k):
    listed = op("IF-LIST", "GET /expenses", k("R1.AC1", "N1.AC1", "N2.AC1"), {"type": "array", "items": EXPENSE},
                "HTTP 200 with every stored expense once, each with id and amount")
    return "WEB_SAAS", [listed, *stored(k, k("R2.AC1", "R2.AC2"), k("R3.AC1"), [("400", "the expense has no amount")])], {}


def form(k):
    submit, record = stored(k, k("R2.AC1"), k("R2.AC1"))
    view = iface("IF-FORM", "UI_VIEW", {"layout_ref": "form.html", "events_in": ["submitted"], "events_out": ["shown"]}, k("R3.AC1"),
                 postconditions=["after Submit the page shows the id of the new expense"])
    view, submit = flows(view, submit, "expense.entered", obj(amount="integer"))
    return "WEB_SAAS", [submit, record, view], {}


def telecom(k):
    message = lambda n, post, *c, errors=(): iface(f"IF-{n}", "PROTOCOL_MESSAGE", {  # noqa: E731
        "message": n, "fields": [{"name": "imsi", "type": "string"}], "encoding": "TEXT", "transport": "TCP"}, k(*c), pure=True,
        postconditions=[post], errors=[{"code": a, "condition": b} for a, b in errors])
    machine = iface("IF-SUBSCRIBER", "STATE_MACHINE", {"states": ["DETACHED", "ATTACHED"], "transitions": [
        {"from": "DETACHED", "on": "ATTACH", "to": "ATTACHED"}, {"from": "ATTACHED", "on": "DETACH", "to": "DETACHED"}]}, k("R2.AC1"), pure=True,
        postconditions=["ATTACH takes a detached subscriber to ATTACHED, DETACH takes it back to DETACHED"])
    return "TELECOM_PROTOCOL", [
        message("ATTACH", "the server answers ACCEPT and the imsi it was sent", "R1.AC1"),
        message("DETACH", "the server answers RELEASED and the imsi it was sent", "R2.AC1", "R2.AC2",
                errors=[("ERROR", "the subscriber is unknown: it is not attached")]), machine], {}


def numeric(k):
    routine = lambda i, sym, post, *c, errors=(): dict(iface(i, "NUMERIC_ROUTINE", {  # noqa: E731
        "symbol": sym, "inputs": [{"name": "xs", "type": "vector<double>"}], "outputs": ["double"], "units": "1", "tolerance": 1e-12},
        k(*c), pure=True, postconditions=[post], errors=[{"code": a, "condition": b} for a, b in errors]),
        binding={"language": "CPP", "encoding": "BINARY"})
    return "SCIENTIFIC_COMPUTING", [
        routine("IF-MEDIAN", "numlib::median", "the middle value of the sorted xs, or the mean of the two middle ones", "R1.AC1"),
        routine("IF-MEAN", "numlib::mean", "the sum of xs divided by their count", "R2.AC1", "R2.AC2",
                errors=[("std::invalid_argument", "xs is empty")])], {}


def approvers(k, post):
    return op("IF-APPROVERS", "GET /approvers", k("R1.AC1"), obj(approvers="integer"), post, obj(amount="number"))


def source(sid, modality, extraction):
    return {"source_id": sid, "modality": modality, "extraction": extraction, "confidence": 1.0}


RIGHT = {
    "web-expenses": web,
    "web-form": form,
    "telecom-attach": telecom,
    "numeric-median": numeric,
    "pdf-policy": lambda k: ("BACKEND_SERVICE", [
        approvers(k, "two approvers, from different departments, for an amount above 500 EUR"),
        op("IF-STEPS", "GET /steps", k("R2.AC1"), {"type": "array", "items": {"type": "string"}}, "the steps in the order submit, check, pay")], {
        "R1": [source("docs/policy.pdf", "PDF", POLICY)], "R2": [source("docs/steps.png", "IMAGE", "submit, check, pay")]}),
    "conflicting-limits": lambda k: ("BACKEND_SERVICE", [approvers(k, "two approvers for an amount above the limit the owner confirmed")], {
        "R1": [source("docs/policy.pdf", "PDF", "The policy says above 500 EUR, the request above 1000 EUR: which limit holds?")]}),
    "ambiguous-retention": lambda k: ("BACKEND_SERVICE", [
        op("IF-RETENTION", "GET /retention/invoice", k("R1.AC1"), obj(years="integer"), "HTTP 200 with the years the table gives for the class"),
        op("IF-END", "GET /documents/1/end", k("R2.AC1"), obj(end={"type": "string", "format": "date"}),
           "the end is the confirmed start plus the years of the document's class")], {
        "R1": [source("docs/retention.csv", "TABLE", "invoice,10")],
        "R2": [source("docs/note.csv", "TABLE", "The start is the day of issue or the day of payment: the note allows both.")]}),
    "derived-export": lambda k: ("BACKEND_SERVICE", [
        op("IF-ORDERS", "GET /orders", k("R1.AC1"), {"type": "array", "items": obj(id="integer")}, "HTTP 200 with every stored order"),
        op("IF-CSV", "GET /orders.csv", k("D1.AC1"), {"type": "string", "contentMediaType": "text/csv"}, "one CSV line for each stored order")], {}),
    # two operations come from the tracked specification: the design names the file and adds only what it does not have
    "api-spec-orders": lambda k: ("BACKEND_SERVICE", [op("IF-STATUS", "GET /status", k("R3.AC1"), obj(status="string"), "HTTP 200 with status UP")], {
        "R1": [source("api/orders.json", "API_SPEC", "")], "R2": [source("api/orders.json", "API_SPEC", "")]}),
}


class Scripted:
    """The right design and plan of a case; `design_change(domain, interfaces, sources)` and `plan_change(tasks)` make it wrong."""

    def __init__(self, case_id, design_change=None, plan_change=None):
        self.case_id, self.design_change, self.plan_change = case_id, design_change, plan_change

    def design(self, task):
        domain, interfaces, sources = RIGHT[self.case_id](lambda *ks: sorted(task.keys[x] for x in ks))
        if self.design_change:
            domain, interfaces, sources = self.design_change(domain, interfaces, sources)
        node_of = {}
        comp = submission(task.platform, interfaces, domain)
        template = comp["nodes"][0]
        versions = {v["id"]: v["version"] for v in comp["requirement_versions"]}
        for key, c in task.keys.items():
            node_of.setdefault(c.rsplit(".", 1)[0], (key.split(".")[0], []))[1].append(c)
        comp["nodes"] = [dict(template, id=f"RN-{n}", requirement={"id": rid, "version": versions[rid]}, sources=[
            {a: b for a, b in s.items() if b != ""} for s in sources.get(key, ())]) for n, (rid, (key, _c)) in enumerate(sorted(node_of.items()), 1)]
        for i in comp["interfaces"]:
            i["requirement_nodes"] = [n["id"] for n in comp["nodes"] if any(c.startswith(n["requirement"]["id"]) for c in i["realises"])]
        return comp

    def plan(self, task):
        """One task for the mandatory criteria (the first increment), then one per optional requirement in the order of the design."""
        priority = {r.entity_id: r.data["priority"] for r in task.platform.listing("requirement")}
        first = [c for c in task.keys.values() if priority[c.rsplit(".", 1)[0]] == "MANDATORY"]
        tasks = [self.item("first", first)]
        rest = [c for c in task.keys.values() if c not in first]
        for rid in dict.fromkeys(c.rsplit(".", 1)[0] for c in rest):
            tasks.append(self.item(f"part-{len(tasks)}", [c for c in rest if c.startswith(rid + ".")], [tasks[-1]["client_ref"]]))
        if self.case_id == "web-expenses":                     # R3's record is what R2's operation writes: built first
            a, b = tasks[1], tasks[2]
            tasks = [tasks[0], dict(b, depends_on=["first"]), dict(a, depends_on=[b["client_ref"]])]
        if self.plan_change:
            tasks = self.plan_change(tasks)
        return {"objectives": ["o1"], "add_tasks": tasks, "remove_task_ids": []}

    @staticmethod
    def item(ref, criteria, deps=()):
        rids = sorted({c.rsplit(".", 1)[0] for c in criteria})
        return {**IF.build_item(rids[0]), "client_ref": ref, "acceptance_criteria_refs": list(criteria),
                "requirement_refs": [{"id": r, "version": 1} for r in rids], "depends_on": list(deps)}
