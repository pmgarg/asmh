"""S2.5.1, S2.5.2: a design interface finds its implementation in every language of the C08 index, and a contradicting
signature is never a match. Trusts only the text of the tree; probed with overloads, prototypes, unknown mounts, two
handlers of one name and a wrong type."""
from __future__ import annotations

import pytest

from asmh.repo.api import language_symbols
from asmh.thread.trace_signature import match

ADD = {"kind": "LIBRARY_API", "signature": {"symbol": "calc.add", "parameters": {"a": "integer", "b": "integer"}, "returns": "integer"}}
SCALE = {"kind": "LIBRARY_API", "signature": {"symbol": "calc.add", "parameters": {"a": "string", "b": "integer"}, "returns": "integer"}}
POST = {"kind": "API_OPERATION", "signature": {"operation": "POST /orders/{id}/pay"}}
ORDER = {"kind": "DATA_ENTITY", "signature": {"entity": "Order", "attributes": {"id": "string", "total": "number"}}}

LIBRARIES = {
    "calc.js": "module.exports.add = function (a, b) { return a + b; };\n",
    "src/calc/index.ts": "export const add = (a: number, b: number): number => a + b;\n",
    "calc.tsx": "export function add(a: number, b?: number): number { return a + (b ?? 0) }\n",
    "calc/sum.go": "package calc\n\nfunc Sub(a int) int { return a }\nfunc add(a, b int) (int, error) { return a + b, nil }\n",
    "src/calc.rs": "pub fn add(a: i64, b: i64) -> Result<i64, Error> { Ok(a + b) }\n",
    "src/main/java/calc.java": "class Other { }\nclass calc { static int add(final int a, int b) { return a + b; } }\n",
    "src/sum.cpp": "#include \"calc.hpp\"\nnamespace calc {\nint add(const int& a, int b) { return a + b; }\n}\n",
    "src/calc.c": "int add(int a, int b) { return a + b; }\n",
}
INTEGER = {"calc.js", "calc/sum.go", "src/calc.rs", "src/main/java/calc.java", "src/sum.cpp", "src/calc.c"}


@pytest.mark.parametrize("path", sorted(LIBRARIES))
def test_a_library_function_is_found_by_name_parameters_and_types(path):
    rows = language_symbols({path: LIBRARIES[path]})
    want = ADD if path in INTEGER else {**ADD, "signature": {**ADD["signature"], "parameters": {"a": "number", "b": "number"},
                                                              "returns": "number"}}
    hits = [r["id"] for r in rows if match(want, r) is True]
    assert len(hits) == 1 and hits[0].startswith(path + "::"), rows
    three = {**want, "signature": {**want["signature"], "parameters": {**want["signature"]["parameters"], "c": "integer"}}}
    assert not [r for r in rows if match(three, r) is True]
    if path != "calc.js":                                                     # JavaScript states no type to contradict
        assert not [r for r in rows if match(SCALE, r) is True], rows


SERVERS = {
    "app.js": "const app = require('express')();\nfunction pay(req, res) { res.end(); }\napp.post('/orders/:id/pay', check, pay);\n",
    "inline.ts": "const r = Router();\napp.use('/orders', r);\nr.post('/:id/pay', async (req, res) => { res.end(); });\n",
    "main.go": "package main\n\nfunc pay(w http.ResponseWriter, r *http.Request) {}\nfunc main() {\n"
               "\tmux.HandleFunc(\"POST /orders/{id}/pay\", pay)\n}\n",
    "gin.go": "package main\n\nfunc pay(c *gin.Context) {}\nfunc main() {\n\tg := e.Group(\"/orders\")\n\tg.POST(\"/:id/pay\", pay)\n}\n",
    "Orders.java": "@RestController\n@RequestMapping(\"/orders\")\nclass Orders {\n  @PostMapping(\"/{id}/pay\")\n"
                   "  public String pay(@PathVariable String id) { return id; }\n}\n",
    "axum.rs": "async fn pay() {}\nfn app() -> Router { Router::new().route(\"/orders/:id/pay\", get(show).post(pay)) }\nasync fn show() {}\n",
    "actix.rs": "#[post(\"/orders/{id}/pay\")]\nasync fn pay(id: web::Path<String>) -> impl Responder { id }\n",
    "server.cpp": "void run(Server& svr) {\n  svr.Post(\"/orders/:id/pay\", [](const Request& q, Response& s) { s.ok(); });\n}\n",
}


@pytest.mark.parametrize("path", sorted(SERVERS))
def test_an_operation_is_found_at_its_registered_handler(path):
    rows = language_symbols({path: SERVERS[path]})
    hits = [r["id"] for r in rows if match(POST, r) is True]
    assert len(hits) == 1, rows
    assert not [r for r in rows if match({**POST, "signature": {"operation": "POST /orders/{id}/refund"}}, r) is True]


def test_entities_are_compared_by_their_fields():
    files = {"a.go": "package x\ntype Order struct {\n\tid string\n\ttotal float64\n}\n",
             "b.ts": "interface Order { id: string; total: number }\n",
             "C.java": "class Order { private String id; double total; void f() {} }\n",
             "d.rs": "pub struct Order { pub id: String, pub total: f64 }\n",
             "e.hpp": "struct Order {\n  std::string id;\n  double total;\n  int pay(int x);\n};\n"}
    for path, text in files.items():
        rows = language_symbols({path: text})
        assert [r["name"] for r in rows if match(ORDER, r) is True] == ["Order"], rows
        wrong = text.replace("total", "amount")
        assert not [r for r in language_symbols({path: wrong}) if match(ORDER, r) is True], path


def test_what_cannot_be_read_is_no_implementation():
    none = lambda files, i: not [r for r in language_symbols(files) if match(i, r) is True]                 # noqa: E731
    assert none({"calc.h": "int add(int a, int b);\n"}, ADD)                                                 # a prototype
    assert none({"app.js": "app.use(base, r);\nr.post('/orders/:id/pay', (q, s) => s.end());\n"}, POST)      # unknown mount
    assert none({"app.js": "function pay(){}\nclass B { pay(){} }\napp.post('/orders/:id/pay', x.pay);\n"}, POST)
    assert none({"node_modules/calc.js": LIBRARIES["calc.js"]}, ADD)
    assert language_symbols({"a.js": "", "b.bin": "\x00", "calc": "int add(int a, int b) {}"}) == []
    two = language_symbols({"src/calc.cpp": "int add(int a, int b) { return 1; }\ndouble add(double a, double b) { return 1; }\n"})
    assert [r["id"] for r in two] == ["src/calc.cpp::add", "src/calc.cpp::add~2"]
    assert [match(ADD, r) for r in two] == [True, False]
