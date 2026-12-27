"""Per-language extraction for the C08 symbol graph (LLD C08.1: Tree-sitter definitions, references, imports, call
edges and inheritance).

Extraction is deterministic and conservative. A name that is referenced is linked later, by name, to every symbol
that could be meant (C08.3 expands dynamic dispatch to all implementers); nothing here guesses a single target.
Constructs the graph cannot follow are returned as `dynamic` sites so impact analysis can report them as
uncertainty (REFLECTION, DYNAMIC_DISPATCH, FUNCTION_POINTER, MACRO_OR_TEMPLATE) instead of silently missing callers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING, Callable, Mapping

from asmh.repo import cmacros

if TYPE_CHECKING:                     # loaded by parser() only: the owner's signing tools import this package and parse no source
    import tree_sitter as ts

# extension -> language id. Files with these extensions are "supported source" and must be parsed (AT-FR-RU-01).
EXTENSIONS: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".go": "go", ".rs": "rust", ".java": "java",
    ".c": "c", ".h": "cpp",          # a header may be C or C++; the C++ grammar accepts both
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".ipp": "cpp",
    ".proto": "proto",                # interface definition language, read by a small exact grammar below
}
# Source files of languages without a registered grammar: tracked, counted, and recorded as unparsed (C08.1).
UNSUPPORTED_SOURCE = (".rb", ".php", ".kt", ".kts", ".scala", ".swift", ".cs", ".m", ".mm", ".lua", ".pl", ".r",
                      ".ex", ".exs", ".erl", ".hs", ".ml", ".fs", ".dart", ".vue", ".svelte", ".zig", ".jl")


@lru_cache(maxsize=None)
def parser(lang: str) -> ts.Parser:
    import tree_sitter as ts
    if lang == "python":
        import tree_sitter_python as m
        cap = m.language()
    elif lang == "javascript":
        import tree_sitter_javascript as m
        cap = m.language()
    elif lang == "typescript":
        import tree_sitter_typescript as m
        cap = m.language_typescript()
    elif lang == "tsx":
        import tree_sitter_typescript as m
        cap = m.language_tsx()
    elif lang == "go":
        import tree_sitter_go as m
        cap = m.language()
    elif lang == "rust":
        import tree_sitter_rust as m
        cap = m.language()
    elif lang == "java":
        import tree_sitter_java as m
        cap = m.language()
    elif lang == "c":
        import tree_sitter_c as m
        cap = m.language()
    elif lang == "cpp":
        import tree_sitter_cpp as m
        cap = m.language()
    else:
        raise KeyError(lang)
    return ts.Parser(ts.Language(cap))


def grammar_versions() -> dict[str, str]:
    """Distribution versions of the parser runtime and every grammar; part of the index digest."""
    from importlib.metadata import version
    names = ["tree-sitter", "tree-sitter-python", "tree-sitter-javascript", "tree-sitter-typescript", "tree-sitter-go",
             "tree-sitter-rust", "tree-sitter-java", "tree-sitter-c", "tree-sitter-cpp"]
    return {n: version(n) for n in names}


@dataclass
class Def:
    name: str
    qualname: str
    kind: str                       # FUNCTION | METHOD | CLASS | TYPE | MACRO | MESSAGE | SERVICE | CONSTANT
    start: int                      # 1-based inclusive lines
    end: int
    bases: list[str] = field(default_factory=list)
    exported: bool = False
    decorators: list[str] = field(default_factory=list)   # decorator / annotation source text (route detection)


@dataclass
class Use:
    scope: str | None               # qualname of the innermost enclosing definition, None for module scope
    name: str
    kind: str                       # CALL | REF | STRING
    line: int
    member: bool = False            # attribute / field / method access: resolved to every symbol of that name
    args: tuple[str, ...] = ()      # literal string arguments of a call (routes, topics, keys)
    receiver: str | None = None     # a member access's object when it is a plain name (self, this, a module alias)
    handler_arg: bool = False       # a call with a further argument that is a callable or a name (route registration)


@dataclass
class Extract:
    defs: list[Def] = field(default_factory=list)
    uses: list[Use] = field(default_factory=list)
    imports: list[tuple[str, int, int]] = field(default_factory=list)   # (target text, relative level, line)
    dynamic: list[tuple[str | None, str, int, str]] = field(default_factory=list)  # (scope, kind, line, detail)
    errors: list[int] = field(default_factory=list)                       # lines of syntax errors
    exports: list[str] = field(default_factory=list)                      # explicit export lists (__all__)
    bindings: dict[str, tuple[str, int]] = field(default_factory=dict)    # local name -> (import target, level)
    outside_macros: set[str] = field(default_factory=set)                 # C, C++: names read as macros the repository does not define
    repaired: list[tuple[str, int]] = field(default_factory=list)         # C, C++: (step that may have hidden an error, line)


def _text(n: ts.Node | None) -> str:
    return n.text.decode("utf-8", "replace") if n is not None and n.text is not None else ""


def _string_value(n: ts.Node) -> str | None:
    """The literal value of a plain string node (no interpolation), else None."""
    if n.type in ("string", "string_literal", "interpreted_string_literal", "raw_string_literal", "template_string"):
        if any(c.type in ("interpolation", "template_substitution", "escape_sequence") for c in n.named_children):
            if any(c.type in ("interpolation", "template_substitution") for c in n.named_children):
                return None
        t = _text(n)
        m = re.fullmatch(r'(?s)[rRbBuUfF]{0,2}("""|\'\'\'|"|\'|`)(.*)\1', t)
        if m:
            if "f" in t[:2].lower() and "{" in m.group(2):
                return None
            return m.group(2)
        if n.type == "raw_string_literal":
            m = re.fullmatch(r'(?s)r#*"(.*)"#*', t) or re.fullmatch(r"(?s)`(.*)`", t)
            return m.group(1) if m else None
    return None


# ---------------------------------------------------------------- language tables
# def node type -> (kind, how to read the name)
_PY_DEFS = {"function_definition": "FUNCTION", "class_definition": "CLASS"}
_JS_DEFS = {"function_declaration": "FUNCTION", "generator_function_declaration": "FUNCTION",
            "class_declaration": "CLASS", "method_definition": "METHOD", "abstract_class_declaration": "CLASS",
            "interface_declaration": "TYPE", "type_alias_declaration": "TYPE", "enum_declaration": "TYPE",
            "function_signature": "FUNCTION", "abstract_method_signature": "METHOD", "method_signature": "METHOD"}
_GO_DEFS = {"function_declaration": "FUNCTION", "method_declaration": "METHOD", "type_spec": "TYPE"}
_RS_DEFS = {"function_item": "FUNCTION", "function_signature_item": "FUNCTION", "struct_item": "TYPE",
            "enum_item": "TYPE", "trait_item": "TYPE", "union_item": "TYPE", "type_item": "TYPE",
            "macro_definition": "MACRO", "mod_item": "TYPE", "const_item": "CONSTANT", "static_item": "CONSTANT"}
_JAVA_DEFS = {"class_declaration": "CLASS", "interface_declaration": "TYPE", "enum_declaration": "TYPE",
              "record_declaration": "CLASS", "annotation_type_declaration": "TYPE",
              "method_declaration": "METHOD", "constructor_declaration": "METHOD"}
_C_DEFS = {"function_definition": "FUNCTION", "struct_specifier": "TYPE", "class_specifier": "CLASS",
           "union_specifier": "TYPE", "enum_specifier": "TYPE", "preproc_function_def": "MACRO", "preproc_def": "MACRO",
           "type_definition": "TYPE", "alias_declaration": "TYPE", "namespace_definition": "TYPE"}
_C_STATEMENTS = ("compound_statement", "case_statement", "labeled_statement", "if_statement", "else_clause", "for_statement", "for_range_loop",
                 "while_statement", "do_statement", "switch_statement")
DEFS = {"python": _PY_DEFS, "javascript": _JS_DEFS, "typescript": _JS_DEFS, "tsx": _JS_DEFS, "go": _GO_DEFS,
        "rust": _RS_DEFS, "java": _JAVA_DEFS, "c": _C_DEFS, "cpp": _C_DEFS}
CALLS = {"call", "call_expression", "method_invocation", "object_creation_expression", "new_expression",
         "macro_invocation", "composite_literal"}
IDENT = {"identifier", "type_identifier", "field_identifier", "property_identifier", "shorthand_property_identifier",
         "namespace_identifier", "scoped_type_identifier", "constant", "statement_identifier",
         "shorthand_property_identifier_pattern", "private_property_identifier"}
MEMBER = {"attribute", "member_expression", "field_expression", "selector_expression", "scoped_identifier",
          "qualified_identifier", "field_access", "method_invocation", "scoped_call_expression"}
HANDLER_ARGS = {"identifier", "arrow_function", "function_expression", "function", "lambda", "attribute",
                "member_expression", "selector_expression", "func_literal", "field_expression", "scoped_identifier",
                "closure_expression", "method_reference", "lambda_expression"}
ATTR_REFLECTION = {"getattr", "setattr", "hasattr", "delattr"}
IMPORT_NODES = {"import_statement", "import_from_statement", "future_import_statement", "import_declaration",
                "use_declaration", "import_spec", "import_spec_list", "preproc_include", "package_clause",
                "package_declaration"}
REFLECTION_CALLS = {
    "python": {"getattr", "setattr", "hasattr", "delattr", "__import__", "import_module", "eval", "exec", "globals",
               "locals", "vars", "attrgetter", "methodcaller"},
    "javascript": {"eval", "Function", "require", "import", "Reflect"},
    "java": {"forName", "getMethod", "getDeclaredMethod", "invoke", "newInstance", "getField", "getDeclaredField"},
    "go": {"ValueOf", "TypeOf", "MethodByName", "FieldByName", "Call"},
    "rust": {"downcast_ref", "downcast"},
    "c": {"dlsym", "GetProcAddress"},
}
REFLECTION_CALLS["typescript"] = REFLECTION_CALLS["tsx"] = REFLECTION_CALLS["javascript"]
REFLECTION_CALLS["cpp"] = REFLECTION_CALLS["c"]


def _def_name(n: ts.Node, lang: str) -> str | None:
    f = n.child_by_field_name("name")
    if f is not None:
        if f.type in ("qualified_identifier", "scoped_identifier"):
            return _text(f.child_by_field_name("name")) or _text(f).split("::")[-1]
        return _text(f)
    if lang in ("c", "cpp"):
        if n.type == "function_definition":
            d = n.child_by_field_name("declarator")
            while d is not None and d.type not in ("identifier", "field_identifier", "qualified_identifier",
                                                   "destructor_name", "operator_name"):
                d = d.child_by_field_name("declarator") or (d.named_children[0] if d.named_children else None)
            if d is None:
                return None
            if d.type == "qualified_identifier":
                return _text(d).split("::")[-1]
            return _text(d)
        if n.type == "type_definition":
            d = n.child_by_field_name("declarator")
            while d is not None and d.type not in ("type_identifier", "identifier"):
                d = d.child_by_field_name("declarator") or (d.named_children[0] if d.named_children else None)
            return _text(d) or None
    if n.type == "type_spec":
        return _text(n.child_by_field_name("name"))
    return None


def _bases(n: ts.Node, lang: str) -> list[str]:
    out: list[str] = []
    for fld in ("superclasses", "superclass", "interfaces", "super_interfaces", "trait"):
        b = n.child_by_field_name(fld)
        if b is not None:
            out += [_text(x).split(".")[-1].split("::")[-1].split("<")[0] for x in _walk(b) if x.type in IDENT]
    for c in n.named_children:
        if c.type in ("class_heritage", "base_class_clause", "extends_clause", "implements_clause",
                      "extends_interfaces", "super_interfaces"):
            out += [_text(x).split("<")[0] for x in _walk(c) if x.type in IDENT]
    return [b for b in dict.fromkeys(out) if b]


def _walk(n: ts.Node):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.named_children))


def _receiver(m: ts.Node | None) -> str | None:
    """The object of a member access when it is a plain name: `self.f` -> self, `mod.f` -> mod."""
    if m is None or not m.named_children:
        return None
    o = m.child_by_field_name("object") or m.child_by_field_name("operand") or m.child_by_field_name("argument") \
        or m.named_children[0]
    if o.type in ("identifier", "this", "self", "super", "field_identifier", "package_identifier"):
        return _text(o)
    return None


def _callee(fn: ts.Node | None, lang: str) -> tuple[str | None, bool, str | None]:
    """(name, member access?, dynamic kind) of a call's function expression."""
    if fn is None:
        return None, False, None
    t = fn.type
    if t in IDENT:
        return _text(fn), False, None
    if t in ("attribute", "member_expression", "field_expression", "selector_expression"):
        last = (fn.child_by_field_name("attribute") or fn.child_by_field_name("property")
                or fn.child_by_field_name("field"))
        return (_text(last) or None), True, None
    if t in ("scoped_identifier", "qualified_identifier", "scoped_type_identifier"):
        return _text(fn.child_by_field_name("name")) or _text(fn).split("::")[-1], True, None
    if t in ("generic_function", "template_function"):
        return _callee(fn.child_by_field_name("function") or fn.child_by_field_name("name")
                       or (fn.named_children[0] if fn.named_children else None), lang)
    if t in ("subscript", "subscript_expression", "index_expression", "element_reference"):
        return None, False, "DYNAMIC_DISPATCH"
    if t in ("parenthesized_expression", "pointer_expression", "unary_expression"):
        return None, False, "FUNCTION_POINTER" if lang in ("c", "cpp") else "DYNAMIC_DISPATCH"
    if t in ("call", "call_expression"):
        return None, False, "DYNAMIC_DISPATCH"
    return None, False, None


def extract(lang: str, src: bytes, macros: Mapping[bytes, set[str]] | None = None) -> Extract:
    """`macros` (C and C++): the repository's own macro names (asmh.repo.cmacros). A file with syntax errors is read again with
    its preprocessor text set aside; only when every view of it is clean does that reading count, and the steps that may have hidden an error are named (`repaired`)."""
    if lang == "proto":
        return _extract_proto(src)
    ex = _extract(lang, src)
    if ex.errors and lang in ("c", "cpp"):
        texts, aside, types, foreign, repaired = cmacros.views(src, macros or {})
        seen: list[Extract] = []
        for t in texts:
            seen.append(_extract(lang, t))
            if seen[-1].errors:                   # one view that does not parse is enough: the file stays unparsed
                break
        if seen and not seen[-1].errors:
            for part in ("defs", "uses", "imports", "dynamic", "exports"):
                merged = {repr(v): v for x in seen for v in getattr(x, part)}
                setattr(ex, part, list(merged.values()))
            ex.bindings = {k: v for x in seen for k, v in x.bindings.items()}
            ex.uses += [Use(None, name, "REF", line) for name, line in dict.fromkeys(aside + types)]
            ex.dynamic += [(None, "MACRO_OR_TEMPLATE", line, f"macro {name}") for name, line in dict.fromkeys(aside)]
            ex.errors, ex.outside_macros, ex.repaired = [], foreign, repaired
    return ex


def _extract(lang: str, src: bytes) -> Extract:
    tree = parser(lang).parse(src)
    ex = Extract()
    defs_t = DEFS[lang]
    reflect = REFLECTION_CALLS.get(lang, set())

    def visit(n: ts.Node, scope: list[str], in_class: bool) -> None:
        if n.type == "ERROR" or n.is_missing:
            ex.errors.append(n.start_point[0] + 1)
        if n.type == "function_definition" and lang in ("c", "cpp") and n.child_by_field_name("type") is None and n.parent is not None \
                and n.parent.type in _C_STATEMENTS:
            ex.errors.append(n.start_point[0] + 1)      # `name(x) { .. }` as a statement: the grammar's constructor, no C++ (cmacros)
        kind = defs_t.get(n.type)
        name = _def_name(n, lang) if kind else None
        if kind == "TYPE" and n.type in ("struct_specifier", "class_specifier", "union_specifier", "enum_specifier") \
                and n.child_by_field_name("body") is None:
            name = None             # a forward declaration or a use of the type, not a definition
        if n.type == "mod_item" and n.child_by_field_name("body") is None:
            name = None             # `mod x;` declares a module file: an import, not a definition
        if n.type == "impl_item" and lang == "rust":
            ty = _text(n.child_by_field_name("type")).split("<")[0]
            tr = n.child_by_field_name("trait")
            if ty:
                ex.defs.append(Def(ty, ".".join(scope + [ty]) + f"@impl{n.start_point[0] + 1}", "IMPL",
                                   n.start_point[0] + 1, n.end_point[0] + 1,
                                   [_text(tr).split("<")[0].split("::")[-1]] if tr is not None else []))
                for c in n.children:
                    visit(c, scope + [ty], True)
                return
        if kind and name:
            k = "METHOD" if kind == "FUNCTION" and in_class else kind
            owner = _owner(n, lang)
            q = ".".join(scope + ([owner] if owner else []) + [name])
            if owner and k == "FUNCTION":
                k = "METHOD"
            d = Def(name, q, k, n.start_point[0] + 1, n.end_point[0] + 1, _bases(n, lang),
                    _exported(n, lang, name, scope), _decorators(n))
            ex.defs.append(d)
            if lang in ("c", "cpp") and n.type in ("preproc_function_def",):
                ex.dynamic.append((q, "MACRO_OR_TEMPLATE", d.start, f"macro {name}"))
            if n.type == "template_declaration":
                ex.dynamic.append((q, "MACRO_OR_TEMPLATE", d.start, f"template {name}"))
            inner_class = k in ("CLASS", "TYPE")
            for c in n.children:
                if c.type in ("identifier", "type_identifier") and c == n.child_by_field_name("name"):
                    continue
                visit(c, scope + [name], inner_class)
            return
        if n.type == "template_declaration":
            ex.dynamic.append((".".join(scope) or None, "MACRO_OR_TEMPLATE", n.start_point[0] + 1, "template"))
        cur = ".".join(scope) or None
        if n.type in IMPORT_NODES:
            for x in _walk(n):          # an import binds a name; its uses are recorded where the name is used
                _imports(x, lang, ex)
            return
        if n.type in CALLS:
            fn = (n.child_by_field_name("function") or n.child_by_field_name("macro")
                  or n.child_by_field_name("constructor") or n.child_by_field_name("type"))
            if n.type == "method_invocation":
                nm = _text(n.child_by_field_name("name"))
                obj = n.child_by_field_name("object")
                callee, member, dyn = nm, obj is not None, None
                recv = _text(obj) if obj is not None and obj.type in ("identifier", "this", "super") else None
            else:
                callee, member, dyn = _callee(fn, lang)
                recv = _receiver(fn) if member else None
            args = n.child_by_field_name("arguments")
            lits = tuple(v for v in (_string_value(a) for a in (args.named_children if args is not None else []))
                         if v is not None)
            if dyn:
                ex.dynamic.append((cur, dyn, n.start_point[0] + 1, _text(fn)[:80]))
            if callee:
                pos = [a for a in (args.named_children if args is not None else [])
                       if a.type not in ("keyword_argument", "comment")]
                handler = len(pos) >= 2 and any(a.type in HANDLER_ARGS for a in pos[1:])
                ex.uses.append(Use(cur, callee, "CALL", n.start_point[0] + 1, member, lits, recv, handler))
                argn = args.named_children if args is not None else []
                attr = _string_value(argn[1]) if callee in ATTR_REFLECTION and len(argn) >= 2 else None
                if attr is not None:            # getattr(obj, "name"): an ordinary member access by literal name
                    ex.uses.append(Use(cur, attr, "REF", n.start_point[0] + 1, True))
                elif callee in reflect and not (lits and callee in ("require", "import_module", "__import__")):
                    ex.dynamic.append((cur, "REFLECTION", n.start_point[0] + 1, callee))
                if callee in ("require", "import_module", "__import__") and lits:
                    ex.imports.append((lits[0], 0, n.start_point[0] + 1))
        elif n.type in IDENT:
            parent = n.parent
            member = parent is not None and parent.type in MEMBER and n != parent.named_children[0]
            recv = _receiver(parent) if member else None
            ex.uses.append(Use(cur, _text(n), "REF", n.start_point[0] + 1, member, (), recv))
        else:
            v = _string_value(n)
            if v is not None and 0 < len(v) <= 200:
                ex.uses.append(Use(cur, v, "STRING", n.start_point[0] + 1))
        _imports(n, lang, ex)
        if lang == "python" and n.type == "assignment" and _text(n.child_by_field_name("left")) == "__all__":
            ex.exports += [v for v in (_string_value(x) for x in _walk(n.child_by_field_name("right"))) if v]
        if lang in ("c", "cpp") and n.type in ("function_declarator",) and n.parent is not None \
                and n.child_by_field_name("declarator") is not None \
                and n.child_by_field_name("declarator").type == "parenthesized_declarator":
            ex.dynamic.append((cur, "FUNCTION_POINTER", n.start_point[0] + 1, "function pointer declaration"))
        for c in n.children:
            visit(c, scope, in_class)

    visit(tree.root_node, [], False)
    return ex


def _owner(n: ts.Node, lang: str) -> str | None:
    """The type a method is defined on outside its type body: a Go receiver or a C++ qualified name (A::f)."""
    if lang == "go" and n.type == "method_declaration":
        r = n.child_by_field_name("receiver")
        ids = [x for x in _walk(r) if x.type == "type_identifier"] if r is not None else []
        return _text(ids[0]) if ids else None
    if lang == "cpp" and n.type == "function_definition":
        d = n.child_by_field_name("declarator")
        while d is not None and d.type != "qualified_identifier":
            d = d.child_by_field_name("declarator") or (d.named_children[0] if d.named_children else None)
            if d is not None and d.type in ("identifier", "field_identifier"):
                return None
        if d is not None:
            parts = _text(d).replace(" ", "").split("::")
            return ".".join(p.split("<")[0] for p in parts[:-1]) or None
    return None


def _decorators(n: ts.Node) -> list[str]:
    out = []
    p = n.parent
    if p is not None and p.type == "decorated_definition":
        out += [_text(c) for c in p.named_children if c.type == "decorator"]
    for c in n.named_children:
        if c.type in ("modifiers",):
            out += [_text(a) for a in c.named_children if a.type in ("annotation", "marker_annotation")]
        if c.type == "decorator":
            out.append(_text(c))
    return out


def _exported(n: ts.Node, lang: str, name: str, scope: list[str]) -> bool:
    if lang == "python":
        return not scope and not name.startswith("_")
    if lang in ("javascript", "typescript", "tsx"):
        p = n.parent
        return p is not None and p.type == "export_statement"
    if lang == "go":
        return name[:1].isupper()
    if lang == "rust":
        return any(c.type == "visibility_modifier" for c in n.children)
    if lang == "java":
        return any(c.type == "modifiers" and "public" in _text(c).split() for c in n.children)
    if lang in ("c", "cpp"):
        return not any(c.type == "storage_class_specifier" and _text(c) == "static" for c in n.children)
    return False


def _imports(n: ts.Node, lang: str, ex: Extract) -> None:
    line = n.start_point[0] + 1
    t = n.type
    if lang == "python":
        if t == "import_statement":
            for c in n.named_children:
                if c.type == "dotted_name":
                    ex.imports.append((_text(c), 0, line))
                    ex.bindings[_text(c).split(".")[0]] = (_text(c).split(".")[0], 0)
                elif c.type == "aliased_import":
                    ex.imports.append((_text(c.child_by_field_name("name")), 0, line))
                    ex.bindings[_text(c.child_by_field_name("alias"))] = (_text(c.child_by_field_name("name")), 0)
        elif t == "import_from_statement":
            mod = n.child_by_field_name("module_name")
            mt = _text(mod)
            level = len(mt) - len(mt.lstrip("."))
            base = mt.lstrip(".")
            ex.imports.append((base, level, line))
            for c in n.children_by_field_name("name"):
                nm = _text(c.child_by_field_name("name") if c.type == "aliased_import" else c)
                ex.imports.append(((base + "." + nm) if base else nm, level, line))
                local = _text(c.child_by_field_name("alias")) if c.type == "aliased_import" else nm
                ex.bindings[local] = ((base + "." + nm) if base else nm, level)
    elif lang in ("javascript", "typescript", "tsx"):
        if t in ("import_statement", "export_statement"):
            s = n.child_by_field_name("source")
            if s is not None and _string_value(s) is not None:
                ex.imports.append((_string_value(s), 0, line))
                for x in _walk(n):
                    if x.type == "identifier" and x.parent is not None and x.parent.type in (
                            "import_clause", "namespace_import", "import_specifier"):
                        ex.bindings[_text(x)] = (_string_value(s), 0)
    elif lang == "go":
        if t == "import_spec":
            p = n.child_by_field_name("path")
            if p is not None and _string_value(p) is not None:
                ex.imports.append((_string_value(p), 0, line))
                alias = n.child_by_field_name("name")
                ex.bindings[_text(alias) if alias is not None else _string_value(p).rsplit("/", 1)[-1]] = \
                    (_string_value(p), 0)
    elif lang == "rust":
        if t == "use_declaration":
            ex.imports.append((_text(n.child_by_field_name("argument")), 0, line))
        elif t == "mod_item" and n.child_by_field_name("body") is None:
            ex.imports.append(("mod:" + _text(n.child_by_field_name("name")), 0, line))
    elif lang == "java":
        if t == "import_declaration":
            tgt = _text(n).removeprefix("import").removesuffix(";").replace("static ", "").strip()
            ex.imports.append((tgt, 0, line))
            if not tgt.endswith("*"):
                ex.bindings[tgt.rsplit(".", 1)[-1]] = (tgt, 0)
    elif lang in ("c", "cpp"):
        if t == "preproc_include":
            p = n.child_by_field_name("path")
            if p is not None and p.type == "string_literal":
                ex.imports.append((_text(p).strip('"'), 0, line))


_PROTO_TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|[A-Za-z_][\w.]*|\d[\w.+-]*|'
                          r'[{}()\[\];=<>,:-]|\s+|(.)', re.S)


def _extract_proto(src: bytes) -> Extract:
    """Protocol Buffers (proto2/proto3): message, enum and service definitions, rpc signatures, field type references
    and imports. Exact lexing; a character outside the token grammar or unbalanced braces is a syntax error."""
    text = src.decode("utf-8", "replace")
    ex = Extract()
    toks: list[tuple[str, int]] = []
    for m in _PROTO_TOKEN.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        if m.group(1) is not None:
            ex.errors.append(line)
            continue
        v = m.group(0)
        if v.isspace() or v.startswith("//") or v.startswith("/*"):
            continue
        toks.append((v, line))
    stack: list[tuple[str, Def | None]] = []
    i = 0
    while i < len(toks):
        v, line = toks[i]
        if v in ("message", "enum", "service") and i + 2 < len(toks) and toks[i + 2][0] == "{":
            name = toks[i + 1][0]
            q = ".".join([s for s, _ in stack if s] + [name])
            d = Def(name, q, {"message": "MESSAGE", "enum": "TYPE", "service": "SERVICE"}[v], line, line, [], True)
            ex.defs.append(d)
            stack.append((name, d))
            i += 3
            continue
        if v == "{":
            stack.append(("", None))
        elif v == "}":
            if not stack:
                ex.errors.append(line)
            else:
                _, d = stack.pop()
                if d is not None:
                    d.end = line
        elif v == "import" and i + 1 < len(toks):
            j = i + 1 + (toks[i + 1][0] in ("public", "weak"))
            if j < len(toks) and toks[j][0][:1] in "\"'":
                ex.imports.append((toks[j][0][1:-1], 0, line))
        elif v == "rpc" and i + 1 < len(toks):
            scope = ".".join(s for s, _ in stack if s) or None
            ex.defs.append(Def(toks[i + 1][0], (scope + "." if scope else "") + toks[i + 1][0], "METHOD", line, line,
                               [], True))
        elif re.fullmatch(r"[A-Za-z_][\w.]*", v) and v not in _PROTO_KEYWORDS:
            scope = ".".join(s for s, _ in stack if s) or None
            ex.uses.append(Use(scope, v.split(".")[-1], "REF", line, "." in v))
        i += 1
    if stack:
        ex.errors.append(toks[-1][1] if toks else 1)
    return ex


_PROTO_KEYWORDS = {"syntax", "package", "option", "import", "public", "weak", "message", "enum", "service", "rpc",
                   "returns", "stream", "repeated", "optional", "required", "oneof", "map", "reserved", "extensions",
                   "extend", "to", "max", "true", "false", "double", "float", "int32", "int64", "uint32", "uint64",
                   "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes",
                   "edition", "group", "default"}

Extractor = Callable[[str, bytes], Extract]
__all__ = ["EXTENSIONS", "UNSUPPORTED_SOURCE", "Def", "Use", "Extract", "extract", "grammar_versions"]
