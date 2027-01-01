"""Function signatures, routes and record attributes of the C08 languages other than Python (S2.5.1; LLD C18.3 "AST symbol
mapping"): JavaScript, TypeScript, Go, Rust, Java, C and C++.

``symbols(files)`` gives the rows ``asmh.thread.trace_builder.python_symbols`` gives for Python: {id "path::qualname",
name, qualname, file, signature {params, returns, types} or {attributes}, routes, line, end_line, version (digest of the
symbol's own source)}. Only definitions with a body are rows: a prototype, an abstract method or an interface method
implements nothing. Types are written in the words the signature comparison knows (integer, number, string, boolean, array,
object, null); a type it does not know keeps its own name.

Routes: ``x.post("/p", handler)`` (Express, gin, chi, cpp-httplib), Go's ``HandleFunc("POST /p", handler)``, Spring's
``@PostMapping("/p")`` below a class ``@RequestMapping("/base")``, Rust's ``#[post("/p")]`` and axum's
``.route("/p", post(handler))``. A handler written in place is a row of its own ("POST /p"). A prefix the same file puts on
a router (``app.use("/api", r)``, ``r := g.Group("/api")``) is applied; a prefix computed or given in another file is not
followed, so such a handler is reported as not implementing its operation rather than guessed.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Mapping

from asmh.core.api import record_digest
from asmh.thread.api import canonical_route
from asmh.repo.langs import DEFS, EXTENSIONS, _decorators, _def_name, _owner, _string_value, _text, _walk, parser

if TYPE_CHECKING:
    import tree_sitter as ts

LANGUAGES = ("javascript", "typescript", "tsx", "go", "rust", "java", "c", "cpp")
VERBS = ("get", "put", "post", "delete", "patch", "head", "options")
_JS = ("javascript", "typescript", "tsx")
_INLINE = {"arrow_function", "function_expression", "function", "func_literal", "lambda_expression", "closure_expression"}
_WORDS = {
    "integer": r"u?int(?:8|16|32|64|ptr|max)?(?:_t)?|[iu](?:8|16|32|64|128|size)|uint|byte|rune|short|long|longlong|size_t|"
               r"ssize_t|ptrdiff_t|unsigned(?:int|long|longlong|short|char)?|signed(?:int|long)?|Integer|Long|Short|Byte|BigInteger|"
               r"bigint|longint|shortint|unsignedlonglong|unsignedlongint",
    "number": r"number|double|float|longdouble|f32|f64|float32|float64|Double|Float|BigDecimal|Number",
    "string": r"string|str|String|String_view|string_view|wstring|char\*|constchar\*|CharSequence",
    "boolean": r"bool|boolean|Boolean|_Bool",
    "null": r"void|undefined|null|never|\(\)|Void|",
    "array": r"(?:Array|ReadonlyArray|List|ArrayList|Vec|vector|array|span|Set|HashSet|set|unordered_set|Collection|Iterable|"
             r"Sequence|deque|list)(?:<.*>)|.*\[\d*\]|\[\].*|\[\d+\].*|\[.*\]",
    "object": r"object|Object|(?:Record|Map|HashMap|BTreeMap|map|unordered_map)(?:<.*>)|map\[.*\].*|\{.*\}|interface\{\}|json|Value",
}


def canonical_type(text: str | None, lang: str) -> str | None:
    """One type as written, in the comparison's words; None when it is not stated (or says nothing: any, auto)."""
    if text is None:
        return None
    t = re.sub(r"\s+", " ", text.strip().lstrip(":").strip())
    if lang in ("c", "cpp"):
        t = re.sub(r"\b(?:const|volatile|inline|static|extern|constexpr|virtual|struct|enum|typename|std::)\b ?", "", t.replace("std::", ""))
        t = t.replace("&", "").strip()
    if lang == "rust":
        t = re.sub(r"^&(?:'\w+ )?(?:mut )?", "", t)
    if lang == "go":
        t = t.lstrip("*")
        if m := re.fullmatch(r"\((.*)\)", t):                      # (T, error): the value a caller gets
            parts = [p.strip() for p in m[1].split(",")]
            t = parts[0].split(" ")[-1] if len(parts) == 2 and parts[1].split(" ")[-1] == "error" else t
    for wrap in ("Promise", "Result", "Option", "Optional", "optional", "unique_ptr", "shared_ptr", "Box", "Arc", "Rc", "ResponseEntity"):
        if m := re.fullmatch(rf"(?:\w+(?:::|\.))*{wrap}<(.*)>", t):
            depth, cut = 0, len(m[1])
            for n, ch in enumerate(m[1]):
                depth += (ch in "<([") - (ch in ">)]")
                if ch == "," and depth == 0:
                    cut = n
                    break
            return canonical_type(m[1][:cut], lang)
    if t in ("any", "unknown", "auto", "var", "interface{}", "_"):
        return None
    if lang in _JS and "|" in t:
        rest = [p.strip() for p in t.split("|") if p.strip() not in ("null", "undefined")]
        return canonical_type(rest[0], lang) if len(rest) == 1 else None
    if lang in ("c", "cpp") and t.replace(" ", "") != "char*":
        t = t.rstrip("*").strip()
    bare = t.replace(" ", "")
    for word, pat in _WORDS.items():
        if re.fullmatch(pat, bare):
            return word
    return re.split(r"<", re.split(r"::|\.", re.sub(r"<.*", "", bare))[-1])[0] or None


def _declared(n: ts.Node | None) -> ts.Node | None:
    """The name node of a C declarator."""
    while n is not None and n.type not in ("identifier", "field_identifier", "qualified_identifier", "destructor_name",
                                           "operator_name"):
        n = n.child_by_field_name("declarator") or next((c for c in n.named_children if c.type not in ("type_qualifier",)), None)
    return n


def _function_declarator(n: ts.Node | None) -> ts.Node | None:
    while n is not None and n.type != "function_declarator":
        n = n.child_by_field_name("declarator") or (n.named_children[0] if n.type in (
            "reference_declarator", "parenthesized_declarator") and n.named_children else None)
    return n


def _stars(n: ts.Node | None) -> str:
    out = ""
    while n is not None and n.type in ("pointer_declarator", "array_declarator", "reference_declarator", "abstract_pointer_declarator"):
        out += {"pointer_declarator": "*", "abstract_pointer_declarator": "*", "array_declarator": "[]"}.get(n.type, "")
        n = n.child_by_field_name("declarator")
    return out


def _signature(n: ts.Node, lang: str) -> dict[str, Any]:
    params: list[str] = []
    types: dict[str, str] = {}

    def add(name: str, typ: str | None) -> None:
        params.append(name)
        if (t := canonical_type(typ, lang)) is not None:
            types[name] = t
    if lang in ("c", "cpp"):
        d = _function_declarator(n.child_by_field_name("declarator"))
        plist = d.child_by_field_name("parameters") if d is not None else None
        returns = _text(n.child_by_field_name("type")) + _stars(n.child_by_field_name("declarator"))
        trail = next((c for c in (d.named_children if d is not None else []) if c.type == "trailing_return_type"), None)
        returns = _text(trail).lstrip("->").strip() if trail is not None else returns
        for p in plist.named_children if plist is not None else ():
            if p.type not in ("parameter_declaration", "optional_parameter_declaration", "variadic_parameter_declaration"):
                continue
            dec = p.child_by_field_name("declarator")
            typ = _text(p.child_by_field_name("type")) + _stars(dec)
            if dec is None and typ == "void":
                continue
            add(_text(_declared(dec)) or f"#{len(params)}", typ)
        return {"params": params, "types": types, "returns": canonical_type(returns or None, lang)}
    plist = n.child_by_field_name("parameters")
    returns_n = n.child_by_field_name({"go": "result", "java": "type"}.get(lang, "return_type"))
    single = n.child_by_field_name("parameter")                                       # x => ...
    for p in ([single] if single is not None else plist.named_children if plist is not None else ()):
        if p.type in ("comment", "self_parameter", "receiver_parameter", "attribute_item"):
            continue
        typ = p.child_by_field_name("type")
        if lang == "go":
            names = p.children_by_field_name("name") or [None]
            for x in names:
                add(_text(x) or f"#{len(params)}", _text(typ))
        elif lang == "java":
            add(_text(p.child_by_field_name("name")) or _text(p), _text(typ) or None)
        elif lang == "rust":
            pat = p.child_by_field_name("pattern")
            add(re.sub(r"^mut ", "", _text(pat)) or f"#{len(params)}", _text(typ))
        else:
            pat = p.child_by_field_name("pattern") or p.child_by_field_name("left") or p
            if pat.type == "this":
                continue
            if pat.type in ("rest_pattern", "assignment_pattern") and pat.named_children:
                pat = pat.named_children[0]
            add(_text(pat) if pat.type == "identifier" else f"#{len(params)}", _text(typ) if typ is not None else None)
    returns = _text(returns_n) if returns_n is not None else "()" if lang in ("go", "rust") else None
    return {"params": params, "types": types, "returns": canonical_type(returns, lang)}


def _attributes(n: ts.Node, lang: str) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    body = n if n.type == "struct_type" else n.child_by_field_name("body")                 # a Go struct holds its list itself
    if lang == "java" and n.type == "record_declaration":
        for p in (n.child_by_field_name("parameters") or n).named_children:
            if p.child_by_field_name("name") is not None:
                out[_text(p.child_by_field_name("name"))] = canonical_type(_text(p.child_by_field_name("type")), lang)
    stack = list(body.named_children) if body is not None else []
    while stack:
        x = stack.pop(0)
        if x.type == "field_declaration_list":
            stack = list(x.named_children) + stack
            continue
        if x.type not in ("field_declaration", "property_signature", "public_field_definition", "field_definition"):
            continue
        typ = x.child_by_field_name("type")
        t = canonical_type(_text(typ), lang) if typ is not None else None
        if lang in ("c", "cpp", "java"):
            for d in x.children_by_field_name("declarator"):
                if _function_declarator(d) is None:
                    out[_text(d.child_by_field_name("name") or _declared(d))] = t
        else:
            for name in x.children_by_field_name("name") or x.children_by_field_name("property"):
                out[_text(name)] = t
    return {k: v for k, v in out.items() if k}


# --------------------------------------------------------------------------------------------- routes
def _call(n: ts.Node) -> tuple[str, str, list[ts.Node]] | None:
    """(receiver text, member name, positional arguments) of a member call."""
    if n.type == "method_invocation":
        obj, name = n.child_by_field_name("object"), n.child_by_field_name("name")
    elif n.type == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is None or fn.type not in ("member_expression", "selector_expression", "field_expression"):
            return None
        obj = fn.child_by_field_name("object") or fn.child_by_field_name("operand") or fn.child_by_field_name("argument") \
            or fn.child_by_field_name("value")
        name = fn.child_by_field_name("property") or fn.child_by_field_name("field")
    else:
        return None
    args = n.child_by_field_name("arguments")
    return _text(obj), _text(name), [a for a in (args.named_children if args is not None else []) if a.type != "comment"]


def _join(prefix: str, path: str) -> str:
    return re.sub(r"/+", "/", f"{prefix}/{path}") if prefix else path


def _mounts(root: ts.Node, lang: str) -> dict[str, str | None]:
    """{router name: prefix} the same file states; None: a prefix that is no literal."""
    out: dict[str, str | None] = {}
    for n in _walk(root):
        c = _call(n)
        if c is None:
            continue
        _recv, name, args = c
        if lang in _JS and name == "use" and len(args) >= 2 and args[-1].type == "identifier":
            out[_text(args[-1])] = _string_value(args[0])
        elif lang == "go" and name == "Group" and args and n.parent is not None:
            p = n.parent if n.parent.type != "expression_list" else n.parent.parent
            left = p.child_by_field_name("left") if p is not None else None
            if left is not None:
                own, base = _string_value(args[0]), out.get(_recv, "")
                out[_text(left)] = None if own is None or base is None else _join(base, own)
    return out


def _registrations(root: ts.Node, lang: str) -> list[tuple[str, ts.Node]]:
    """[("POST /p", handler node)] of the route registrations written as calls."""
    out, mounts = [], _mounts(root, lang)
    for n in _walk(root):
        c = _call(n)
        if c is None:
            continue
        recv, name, args = c
        if len(args) < 2 or (path := _string_value(args[0])) is None:
            continue
        prefix = mounts.get(recv, "")
        if prefix is None:
            continue
        if name.lower() in VERBS and path.startswith("/"):
            out.append((f"{name.upper()} {_join(prefix, path)}", args[-1]))
        elif lang == "go" and name in ("HandleFunc", "Handle") and (m := re.fullmatch(r"([A-Z]+) +(/\S*)", path)):
            if m[1].lower() in VERBS:
                out.append((f"{m[1]} {_join(prefix, m[2])}", args[-1]))
        elif lang == "rust" and name == "route" and path.startswith("/"):
            for x in _walk(args[1]):
                fn = x.child_by_field_name("function") if x.type == "call_expression" else None
                verb = _text(fn.child_by_field_name("field") or fn).split("::")[-1] if fn is not None else ""
                a = x.child_by_field_name("arguments") if fn is not None else None
                if verb in VERBS and a is not None and a.named_children:
                    out.append((f"{verb.upper()} {path}", a.named_children[0]))
    return out


def _annotated(texts: list[str], base: str) -> list[str]:
    """Routes of Spring annotations and actix attributes."""
    out = []
    for t in texts:
        lit = re.search(r'"([^"]*)"', t)
        path = _join(base, lit[1]) if lit else base or "/"
        if m := re.match(r"@(Get|Post|Put|Delete|Patch)Mapping\b", t):
            out.append(f"{m[1].upper()} {path}")
        elif re.match(r"@RequestMapping\b", t):
            out += [f"{v} {path}" for v in re.findall(r"RequestMethod\.([A-Z]+)", t)]
        elif lit and (m := re.match(r"#\[(?:\w+::)*(get|put|post|delete|patch|head|options)\(", t)):
            out.append(f"{m[1].upper()} {path}")
    return out


def _attributes_before(n: ts.Node) -> list[str]:
    out, p = [], n.prev_named_sibling
    while p is not None and p.type in ("attribute_item", "line_comment"):
        if p.type == "attribute_item":
            out.append(_text(p))
        p = p.prev_named_sibling
    return out


def _canonical(route: str) -> str:
    verb, _, path = route.partition(" ")
    return f"{verb} {canonical_route(re.sub(r'(?<=/)[*]([A-Za-z_]\\w*)', r':\\1', path))}"


# --------------------------------------------------------------------------------------------- the rows
def file_symbols(path: str, text: str, lang: str) -> list[dict[str, Any]]:
    src = text.encode("utf-8")
    root = parser(lang).parse(src).root_node
    rows: list[dict[str, Any]] = []
    ids: dict[str, int] = {}

    def row(n: ts.Node, name: str, qual: str, sig: dict, **more: Any) -> dict:
        k = ids[qual] = ids.get(qual, 0) + 1
        qual = qual if k == 1 else f"{qual}~{k}"                       # overloads and repeated definitions stay apart
        return {"id": f"{path}::{qual}", "name": name, "qualname": qual.split("~")[0], "file": path, "signature": sig,
                "line": n.start_point[0] + 1, "end_line": n.end_point[0] + 1,
                "version": record_digest({"source": _text(n)}), **more}

    def visit(n: ts.Node, scope: list[str], base: str) -> None:
        kind = DEFS[lang].get(n.type)
        name = _def_name(n, lang) if kind else None
        if lang in _JS and n.type in ("variable_declarator", "assignment_expression", "public_field_definition", "field_definition"):
            value = n.child_by_field_name("value") or n.child_by_field_name("right")
            left = n.child_by_field_name("name") or n.child_by_field_name("left") or n.child_by_field_name("property")
            if value is not None and left is not None and value.type in _INLINE:
                own = _text(left).split(".")[-1]
                if re.fullmatch(r"[A-Za-z_$#][\w$]*", own):
                    rows.append(row(n, own, ".".join([*scope, own]), _signature(value, lang), routes=[]))
                    for c in value.children:
                        visit(c, [*scope, own], base)
                    return
        if n.type == "impl_item":
            scope = [*scope, _text(n.child_by_field_name("type")).split("<")[0]]
        elif kind and name:
            owner = _owner(n, lang)
            here = [*scope, *([owner] if owner else [])]
            qual = ".".join([*here, name])
            has_body = n.child_by_field_name("body") is not None
            if kind in ("FUNCTION", "METHOD"):
                if has_body:
                    marks = _attributes_before(n) if lang == "rust" else _decorators(n)
                    rows.append(row(n, name, qual, _signature(n, lang), routes=_annotated(marks, base)))
            elif kind in ("CLASS", "TYPE") and n.type not in ("mod_item", "namespace_definition"):
                if has_body or n.child_by_field_name("type") is not None:
                    inner = n.child_by_field_name("type") if lang == "go" else None
                    rows.append(row(n, name, qual, {"attributes": _attributes(inner if inner is not None else n, lang)}))
                if lang == "java":
                    top = next((t for t in _decorators(n) if re.match(r"@RequestMapping\b", t)), "")
                    lit = re.search(r'"([^"]*)"', top)
                    base = _join(base, lit[1]) if lit else base
            scope = [*here, name]
        for c in n.children:
            visit(c, scope, base)

    visit(root, [], "")
    functions: dict[str, list[dict]] = {}
    for r in rows:
        if "params" in r["signature"]:
            functions.setdefault(r["name"], []).append(r)
    for route, handler in _registrations(root, lang):
        inline = handler if handler.type in _INLINE else None
        if inline is not None:
            rows.append(row(inline, route, route, _signature(inline, lang) if lang not in ("c", "cpp") else
                            {"params": [], "types": {}, "returns": None}, routes=[route]))
            continue
        named = functions.get(re.split(r"\.|::|->", _text(handler).lstrip("&"))[-1], [])
        if len(named) == 1:                                          # two functions of that name: not guessed
            named[0]["routes"].append(route)
    for r in rows:
        if "routes" in r:
            r["routes"] = sorted({_canonical(x) for x in r["routes"]})
    return rows


def symbols(files: Mapping[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in sorted(files):
        lang = EXTENSIONS.get("." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else "")
        if lang in LANGUAGES and "/node_modules/" not in f"/{path}":
            try:
                out += file_symbols(path, files[path], lang)
            except RecursionError:                    # a generated table nested deeper than this reader follows: no row, so nothing is implemented there
                continue
    return out


__all__ = ["LANGUAGES", "canonical_type", "file_symbols", "symbols"]
