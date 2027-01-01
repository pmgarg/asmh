"""What a tracked API specification declares: OpenAPI 3 (JSON or YAML) and Protocol Buffers, without a model (S2.4.1, C10.2, C10.4).

One rule: whatever the specification states of an operation or message and the interfaces made here do not hold is a DOUBT, and an
extraction from a specification with a doubt is never certain. The readers therefore know what they read; an element they do not know
is a doubt, never skipped.

* ``parse_document`` JSON or YAML as plain JSON values. YAML scalars are read by the YAML 1.2 core rules (``no`` and ``2024-01-01`` are
  text, as in JSON); a key given twice, an alias that contains itself or a document that expands to more than MAX_NODES values
  ("alias bomb") is found on the unexpanded document, before anything is built.
* ``openapi`` gives one entry per operation, named by its method and the server's path before its own: path, query, header and cookie parameters (those of the path item too), the JSON body, the
  first JSON success answer and the error answers with their JSON bodies, with every reference inside the file replaced by what it names. Doubts: references to
  other files, to nothing or to themselves, other media types, several success answers, response headers, callbacks, links, webhooks...
* ``proto`` gives the messages (nested ones as ``Outer.Inner``, with oneof, map, enum values, labels, options) and the calls of every
  service. Doubts: other files, types nobody declares, extensions, groups, custom options, enums nothing uses.

NOT looked at, so a certain reading rests on it: ``x-`` extensions, examples and the descriptions of an operation (its prose may state a
limit; the designer sees the whole file), and what the server really does."""
from __future__ import annotations

import json
import math
import re
import urllib.parse
from typing import Any, Iterator, Mapping

import yaml

MAX_NODES = 200_000                       # values of the document, and values of all its interfaces with the references replaced
METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
OTHER_FILES = "the specification uses other files, which are not read"
TWICE = "the specification gives a key twice, and only one of the values is read"


class SpecError(ValueError):
    """The file is not a specification this reader understands; the text says why."""


# ------------------------------------------------------------------------------------------------ JSON and YAML
class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):             # type: ignore[misc]
    yaml_implicit_resolvers: dict = {}


for _tag, _rx, _first in (
        ("bool", r"(?:true|True|TRUE|false|False|FALSE)\Z", "tTfF"), ("null", r"(?:~|null|Null|NULL|)\Z", ["~", "n", "N", ""]),
        ("int", r"[-+]?[0-9]+\Z", "-+0123456789"),
        ("float", r"[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*(?:[eE][-+]?[0-9]+)?|[0-9]+[eE][-+]?[0-9]+|\.[0-9]+[eE][-+]?[0-9]+)\Z", "-+0123456789."),
        ("merge", r"<<\Z", "<")):
    _Loader.add_implicit_resolver(f"tag:yaml.org,2002:{_tag}", re.compile(_rx), list(_first))
_Loader.add_constructor("tag:yaml.org,2002:int", lambda ld, n: int(ld.construct_scalar(n)))      # 010 is ten, as in YAML 1.2


def _nodes(root: Any) -> tuple[bool, bool]:
    """(a mapping names a key twice, a key is no plain text), from the unexpanded YAML document; SpecError when it expands too far.
    Every node is visited once, however many aliases name it; its expanded size is the sum of its children's."""
    size: dict[int, int] = {}
    twice, odd, stack = False, False, [(root, False)]
    open_: set[int] = set()
    while stack:
        n, done = stack.pop()
        k = id(n)
        if not done and k in size:
            continue
        kids = [x for pair in n.value for x in pair] if isinstance(n, yaml.MappingNode) else n.value if isinstance(n, yaml.SequenceNode) else []
        if done:
            open_.discard(k)
            size[k] = 1 + sum(size[id(x)] for x in kids)
            if size[k] > MAX_NODES:
                raise SpecError("the file expands to more values than the controller reads")
            continue
        if isinstance(n, yaml.MappingNode):
            names = [x.value if isinstance(x, yaml.ScalarNode) else None for x, _v in n.value]
            twice, odd = twice or len(names) != len(set(names)), odd or None in names
        open_.add(k)
        stack.append((n, True))
        for x in kids:
            if id(x) in open_:
                raise SpecError("a part of the file contains itself")
            if id(x) not in size:
                stack.append((x, False))
    return twice, odd


def _plain(v: Any, doubts: set[str], left: list[int]) -> Any:
    """The value as JSON can hold it: text keys, finite numbers, at most ``left[0]`` values."""
    left[0] -= 1
    if left[0] < 0:
        raise SpecError("the file has more values than the controller reads")
    if isinstance(v, Mapping):
        out = {}
        for k, x in v.items():
            if not isinstance(k, str):
                if type(k) is not int:
                    doubts.add("the file has a key that is not text")
                k = str(k)
            if k in out:
                doubts.add(TWICE)
            out[k] = _plain(x, doubts, left)
        return out
    if isinstance(v, (list, tuple)):
        return [_plain(x, doubts, left) for x in v]
    if v is None or isinstance(v, (str, bool)) or isinstance(v, int) and abs(v) < 1 << 63:
        return v
    if isinstance(v, float) and math.isfinite(v):
        return v
    doubts.add("the file holds a value JSON cannot state")
    return str(v)


def parse_document(text: str, is_json: bool) -> tuple[Any, tuple[str, ...]]:
    """(the document as plain JSON values, doubts); SpecError when it is not well-formed, too large or contains itself."""
    doubts: set[str] = set()
    try:
        if is_json:
            def pairs(items: list[tuple[str, Any]]) -> dict:
                out = dict(items)
                if len(out) != len(items):
                    doubts.add(TWICE)
                return out
            doc = json.loads(text, object_pairs_hook=pairs)
        else:
            loader = _Loader(text)
            try:
                root = loader.get_single_node()
                twice, odd = _nodes(root) if root is not None else (False, False)
                doubts |= {TWICE} if twice else set()
                doubts |= {"the file has a key that is not text"} if odd else set()
                doc = loader.construct_document(root) if root is not None else None
            finally:
                loader.dispose()
        doc = _plain(doc, doubts, [MAX_NODES])
        return doc, tuple(sorted(doubts))
    except SpecError:
        raise
    except (ValueError, TypeError, RecursionError, yaml.YAMLError):
        raise SpecError("the file is not well-formed") from None


def names_twice(text: str, is_json: bool) -> bool:
    """Whether any document of the file gives a key twice; SpecError when it is not well-formed. Several YAML documents are fine here."""
    if is_json:
        return TWICE in parse_document(text, True)[1]
    loader, twice = _Loader(text), False
    try:
        while loader.check_node():
            twice = _nodes(loader.get_node())[0] or twice
    except (ValueError, RecursionError, yaml.YAMLError) as e:
        raise e if isinstance(e, SpecError) else SpecError("the file is not well-formed") from None
    finally:
        loader.dispose()
    return twice


# ------------------------------------------------------------------------------------------------ OpenAPI
_VERBATIM = {"example", "examples", "default", "enum", "const"}           # their values are data, not schemas
_NAMED = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}       # name -> schema
_SCHEMAS = {"items", "additionalProperties", "not", "allOf", "anyOf", "oneOf", "prefixItems", "contains", "propertyNames", "if", "then",
            "else", "unevaluatedItems", "unevaluatedProperties", "additionalItems", "contentSchema"}
_OPERATION = {"operationId", "summary", "description", "tags", "parameters", "requestBody", "responses", "security", "deprecated", "externalDocs"}
_JSON = re.compile(r"application/(?:[\w.+-]+\+)?json(?:\s*;.*)?\Z", re.I)


class _Large(Exception):
    pass


def server_paths(owner: Mapping[str, Any]) -> dict[str, bool]:
    """{the path a server of the document, path or operation puts before every path of it: whether that is certain}: `/api/v1` of
    `https://x.example/api/v1`, "" when there is none. The one reading for the interfaces made here and for an ADR's contract check."""
    servers = owner.get("servers") or []
    if "swagger" in owner and not servers:                               # Swagger 2 names it itself
        servers = [{"url": owner.get("basePath")}]
    out: dict[str, bool] = {}
    for s in servers if isinstance(servers, list) else [None]:
        url = str(s.get("url") or "") if isinstance(s, Mapping) else ""
        given = s.get("variables") if isinstance(s, Mapping) and isinstance(s.get("variables"), Mapping) else {}
        said = re.sub(r"\{([^{}]*)\}", lambda m: str(v["default"]) if isinstance(v := given.get(m[1]), Mapping) and "default" in v else m[0], url)
        try:
            path, raw = (urllib.parse.urlsplit(u).path.rstrip("/") for u in (said, url))
        except ValueError:
            path = raw = "?"
        fixed = isinstance(s, Mapping) and path == raw and "{" not in path and path[:1] in ("", "/")
        path = "" if path == "?" else "/" + path.lstrip("./") if path.strip("./") else ""       # a relative one stands beside the file
        out[path] = out.get(path, True) and fixed
    return out or {"": True}


class _OpenApi:
    def __init__(self, doc: Mapping[str, Any]) -> None:
        self.doc, self.doubts, self.left = doc, set(), MAX_NODES
        self.newer = not str(doc.get("openapi")).startswith("3.0")       # 3.1: what stands beside a $ref holds too

    def doubt(self, why: str, where: str = "") -> None:
        self.doubts.add(f"the specification {why}" + (f" ({where})" if where else ""))

    def find(self, ref: str) -> Any:
        """What a reference names inside the document, or None with a doubt."""
        if not ref.startswith("#"):
            self.doubts.add(OTHER_FILES)
            return None
        at: Any = self.doc
        for part in urllib.parse.unquote(ref[1:]).split("/")[1:] if ref != "#" else ():
            part = part.replace("~1", "/").replace("~0", "~")
            at = at.get(part) if isinstance(at, Mapping) else at[int(part)] if isinstance(at, list) and part.isdigit() and int(part) < len(at) else None
        if at is None or ref != "#" and not ref.startswith("#/"):
            self.doubt("refers to a part it does not have", ref[:80])
            return None
        return at

    def part(self, x: Any, where: str) -> Mapping[str, Any]:
        """A parameter, body, answer or path item, behind any chain of references."""
        for _ in range(20):
            if not isinstance(x, Mapping):
                self.doubt("has a part that is not readable", where)
                return {}
            if not isinstance(x.get("$ref"), str):
                return x
            if set(x) - {"$ref", "summary", "description"}:
                self.doubt("states something beside a reference", where)
            x = self.find(x["$ref"])
            if x is None:
                return {}
        self.doubt("has references in a loop", where)
        return {}

    def schema(self, x: Any, inside: tuple[str, ...] = ()) -> Any:
        """A copy of the schema with every reference replaced. One that contains itself keeps the inner reference, with a doubt."""
        self.left -= 1
        if self.left < 0 or len(inside) > 100:
            raise _Large()
        if isinstance(x, list):
            return [self.schema(v, inside) for v in x]
        if not isinstance(x, Mapping):
            return x
        out = {}
        for k, v in x.items():
            if k == "$ref" and isinstance(v, str):
                continue
            if k in ("$id", "$anchor", "$dynamicRef", "$dynamicAnchor", "$recursiveRef") or k == "discriminator" and isinstance(v, Mapping) and v.get("mapping"):
                self.doubt(f"uses {k}, which is not read")
            if k in _NAMED and isinstance(v, Mapping):
                out[k] = {n: self.schema(s, inside) for n, s in v.items()}
            elif k in _SCHEMAS:
                out[k] = self.schema(v, inside)
            else:                                                # data and plain keywords; a large value counts for what it is
                self.left -= len(json.dumps(v)) // 8 if k in _VERBATIM or isinstance(v, (Mapping, list)) else 0
                out[k] = v
        ref = x.get("$ref")
        if not isinstance(ref, str):
            return out
        if ref in inside:
            self.doubt("has a schema that contains itself", ref[:80])
            return {"$ref": ref, **out}
        target = self.find(ref)
        if target is None:
            return {"$ref": ref, **out}
        got = self.schema(target, (*inside, ref))
        more = {k: v for k, v in out.items() if k not in ("description", "title", "summary")}
        if not more:
            return {**got, **out} if isinstance(got, dict) and self.newer else got
        if not self.newer:
            self.doubt("states something beside a reference", ref[:80])
            return got
        return {**out, "allOf": [got, *(out["allOf"] if isinstance(out.get("allOf"), list) else [])]}

    def content(self, x: Mapping[str, Any], where: str) -> Any:
        """The JSON schema of a body or an answer; None when it has none."""
        media = x.get("content")
        if media is None:
            return None
        if not isinstance(media, Mapping):
            self.doubt("has a part that is not readable", where)
            return None
        got = [m for m in media if _JSON.match(str(m))]
        if len(got) > 1 or len(got) != len(media):
            self.doubt("has bodies that are not JSON, which are not read", f"{where}: {', '.join(m for m in media if m not in got[:1])}"[:120])
        if not got:
            return None
        one = media[got[0]]
        if not isinstance(one, Mapping) or "schema" not in one:
            self.doubt("has a JSON body without a schema", where)
            return None
        if one.get("encoding"):
            self.doubt("has a body encoding, which is not read", where)
        return self.schema(one["schema"])

    def parameters(self, item: Mapping[str, Any], op: Mapping[str, Any], where: str) -> dict[str, dict[str, Any]]:
        """{place: object schema} of the parameters of the operation, those of its path included."""
        found: dict[tuple[str, str], Mapping[str, Any]] = {}
        for src in (item, op):
            listed = src.get("parameters") or []
            if not isinstance(listed, list):
                self.doubt("has a part that is not readable", where)
                continue
            for p in listed:
                p = self.part(p, where)
                if p.get("in") not in ("path", "query", "header", "cookie") or not isinstance(p.get("name"), str):
                    if p:
                        self.doubt("has a parameter that is not readable", where)
                    continue
                found[p["in"], p["name"]] = p
        out: dict[str, dict[str, Any]] = {}
        usual = {"path": "simple", "header": "simple", "query": "form", "cookie": "form"}
        for (place, name), p in sorted(found.items()):
            if "schema" not in p or set(p) - {"name", "in", "required", "schema", "description", "example", "examples", "deprecated", "style", "explode"} \
                    - {k for k in p if str(k).startswith("x-")} or p.get("style", usual[place]) != usual[place] \
                    or p.get("explode", usual[place] == "form") != (usual[place] == "form"):
                self.doubt("has a parameter whose form is not read", f"{where}: {name}"[:120])
            at = out.setdefault(place, {"type": "object", "properties": {}})
            at["properties"][name] = self.schema(p.get("schema", {}))
            if p.get("required") is True or place == "path":
                at.setdefault("required", []).append(name)
        named = set(re.findall(r"\{([^{}/]*)\}", where))
        if set((out.get("path") or {}).get("properties", ())) - named:       # one the path names and nothing describes is in the operation
            self.doubt("describes a path parameter its path does not name", where)
        return out

    def security(self, op: Mapping[str, Any], where: str) -> list[str]:
        """What the caller must present, as a precondition."""
        need = op.get("security", self.doc.get("security"))
        if not need:
            return []
        if not isinstance(need, list) or not all(isinstance(x, Mapping) and all(isinstance(v, list) for v in x.values()) for x in need):
            self.doubt("has a part that is not readable", where)
            return []
        ways = [" and ".join(f"{k}{' with ' + ', '.join(map(str, v)) if v else ''}" for k, v in sorted(x.items())) or "nobody in particular" for x in need]
        return [f"the caller is authorised by {' or '.join(ways)}"]

    def operations(self) -> Iterator[dict[str, Any]]:
        if not re.match(r"3\.[012](?:\.|\Z)", str(self.doc.get("openapi"))):
            self.doubt("is of a version that is not read", str(self.doc.get("openapi"))[:20])
        if self.doc.get("webhooks"):
            self.doubt("has webhooks, which are not read")
        bases = server_paths(self.doc)
        if len(bases) > 1 or not all(bases.values()):
            self.doubt("has servers with different paths, which are not read")
        base = next(iter(bases)) if len(bases) == 1 else ""
        seen: set[str] = set()
        paths = self.doc.get("paths")
        for path, item in sorted(paths.items()) if isinstance(paths, Mapping) else ():
            if not path.startswith("/"):
                if not path.startswith("x-"):
                    self.doubt("has a path that is not readable", path[:80])
                continue
            item = self.part(item, path)
            if odd := sorted(k for k in item if k not in METHODS and k not in ("parameters", "summary", "description") and not k.startswith("x-")):
                self.doubt(f"has {', '.join(odd)[:60]}, which is not read", path)
            for method in METHODS:
                if method not in item:
                    continue
                op, where = item[method], f"{method.upper()} {path}"
                if not isinstance(op, Mapping):
                    self.doubt("has a part that is not readable", where)
                    continue
                if odd := sorted(k for k in op if k not in _OPERATION and not k.startswith("x-")):
                    self.doubt(f"has {', '.join(odd)[:60]}, which is not read", where)
                opid = str(op.get("operationId") or f"{method}_{path}")
                if opid in seen:
                    self.doubt("names two operations alike", opid[:80])
                seen.add(opid)
                try:
                    yield self.operation(path, method, opid, item, op, where, base)
                except _Large:
                    self.doubt("has operations too large to be read", where)

    def operation(self, path: str, method: str, opid: str, item: Mapping, op: Mapping, where: str, base: str) -> dict[str, Any]:
        params, pre = self.parameters(item, op, where), self.security(op, where)
        body = self.part(op["requestBody"], where) if op.get("requestBody") is not None else {}
        accepts = self.content(body, where)
        if accepts is not None and not params:
            params_schema = accepts
        elif params or accepts is not None:
            parts = {**params, **({"body": accepts} if accepts is not None else {})}
            params_schema = {"type": "object", "properties": parts, "required": sorted(
                k for k, v in parts.items() if (body.get("required") is True if k == "body" else v.get("required")))}
        else:
            params_schema = None
        if accepts is not None:
            pre.append("a request body is " + ("required" if body.get("required") is True else "optional"))
        answers = op.get("responses")
        if not isinstance(answers, Mapping):
            if answers is not None:
                self.doubt("has a part that is not readable", where)
            answers = {}
        good, errors, returns, bodies = [], [], None, {}
        for code, r in sorted((str(c), r) for c, r in answers.items() if not str(c).startswith("x-")):
            r = self.part(r, where)
            if r.get("headers") or r.get("links"):
                self.doubt("has response headers or links, which are not read", where)
            if re.fullmatch(r"2(?:\d\d|XX)", code):
                good.append(code)
                schema = self.content(r, where)
                returns = schema if len(good) == 1 else returns
            elif re.fullmatch(r"[45](?:\d\d|XX)", code) or code == "default":
                errors.append({"code": code, "condition": str(r.get("description") or f"HTTP {code}")})
                if (schema := self.content(r, where)) is not None:
                    bodies[code] = schema
            else:
                self.doubt("has other answers, which are not read", f"{where}: {code}"[:120])
        if len(good) > 1:
            self.doubt("has several success answers, of which only the first is read", where)
        if not good and answers:
            self.doubt("does not say what success is", where)
        if op.get("deprecated") is True:
            pre.append("the operation is deprecated")
        sig: dict[str, Any] = {"event_in": f"{opid}.requested", "operation": f"{method.upper()} {base}{path}", "event_out": f"{opid}.completed"}
        if isinstance(params_schema, (dict, bool)):
            sig["parameters"] = params_schema
        if isinstance(returns, (dict, bool)):
            sig["returns"] = returns
        if bodies:
            sig["error_bodies"] = bodies
        return {"name": opid, "named": bool(op.get("operationId")), "path": path, "base": base, "method": method, "location": f"api:{base}{path}", "signature": sig, "preconditions": pre, "errors": errors,
                "summary": str(op.get("summary") or f"{opid} completed")}


def openapi(doc: Mapping[str, Any]) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """(the operations, everything the document states that they do not hold)."""
    r = _OpenApi(doc)
    try:
        ops = list(r.operations())
    except RecursionError:
        raise SpecError("the file is nested too deep") from None
    return ops, tuple(sorted(r.doubts))


# ------------------------------------------------------------------------------------------------ Protocol Buffers
_PROTO = re.compile(r"""\s+|//[^\n]*|/\*.*?\*/|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\.?[A-Za-z_][\w.]*|[-+]?(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)|[-+{}()\[\]<>=;,:/.])""", re.S)
_SCALARS = frozenset("double float int32 int64 uint32 uint64 sint32 sint64 fixed32 fixed64 sfixed32 sfixed64 bool string bytes".split())
_NAMES_ONLY = re.compile(r"(?:java_\w+|go_package|csharp_namespace|objc_class_prefix|php_\w+|ruby_package|swift_prefix|py_generic_services|cc_\w+|optimize_for)\Z")
_ID = re.compile(r"[A-Za-z_]\w*\Z")


class _Proto:
    """A recursive reader of the .proto grammar. What it meets and does not know raises SpecError: nothing is skipped in silence."""

    def __init__(self, text: str) -> None:
        self.t, self.i, at = [], 0, 0
        while at < len(text):
            m = _PROTO.match(text, at)
            if m is None:
                raise SpecError("the file is not a well-formed .proto file")
            if m.group(1):
                self.t.append(m.group(1))
            at = m.end()
        self.doubts: set[str] = set()
        self.package, self.messages, self.enums, self.calls = "", [], {}, []

    def next(self, *want: str) -> str:
        if self.i >= len(self.t) or want and self.t[self.i] not in want:
            raise SpecError("the file is not a well-formed .proto file")
        self.i += 1
        return self.t[self.i - 1]

    def peek(self, k: int = 0) -> str:
        return self.t[self.i + k] if self.i + k < len(self.t) else ""

    def ident(self) -> str:
        if not _ID.match(w := self.next()):
            raise SpecError("the file is not a well-formed .proto file")
        return w

    def number(self) -> int:
        try:
            return int(self.next(), 0)
        except ValueError:
            raise SpecError("the file is not a well-formed .proto file") from None

    def value(self) -> Any:
        w = self.next()
        if w[:1] in "\"'":
            while self.peek()[:1] in ("\"", "'"):
                w = w[:-1] + self.next()[1:]
            return w[1:-1]
        if w in "-+":
            return w + self.next()
        if w in "{[":                                            # an aggregate: kept as its words
            depth, out = 1, [w]
            while depth:
                out.append(self.next())
                depth += (out[-1] in "{[") - (out[-1] in "}]")
            return " ".join(out)
        return {"true": True, "false": False}.get(w, w)

    def option(self) -> tuple[str, Any]:
        name = ""
        while self.peek() != "=":
            name += self.next()
        self.next("=")
        return name, self.value()

    def options(self) -> dict[str, Any]:
        """The bracketed options of a field or an enum value."""
        out: dict[str, Any] = {}
        if self.peek() == "[":
            self.next()
            while True:
                k, v = self.option()
                out[k] = v
                if self.next(",", "]") == "]":
                    break
        return out

    def statement(self, where: str) -> None:
        """An ``option`` statement: those that only name generated code mean nothing for the interface."""
        name, _v = self.option()
        self.next(";")
        if not _NAMES_ONLY.match(name):
            self.doubts.add(f"the specification has options that are not read ({where or 'file'}: {name})"[:200])

    def file(self) -> None:
        while self.i < len(self.t):
            w = self.next()
            if w == "syntax" or w == "edition":
                self.next("=")
                if self.value() not in ("proto2", "proto3"):
                    self.doubts.add("the specification is of a version that is not read")
                self.next(";")
            elif w == "package":
                self.package = self.next()
                self.next(";")
            elif w == "import":
                if self.peek() in ("public", "weak"):
                    self.next()
                self.value()
                self.next(";")
                self.doubts.add(OTHER_FILES)
            elif w == "option":
                self.statement("")
            elif w == "message":
                self.message("")
            elif w == "enum":
                self.enum("")
            elif w == "service":
                self.service()
            elif w == "extend":
                raise SpecError("the file extends messages of other files")
            elif w != ";":
                raise SpecError("the file is not a well-formed .proto file")

    def message(self, outer: str, depth: int = 0) -> None:
        if depth > 50:
            raise SpecError("the file is nested too deep")
        name = outer + self.ident()
        out: dict[str, Any] = {"name": name, "fields": [], "reserved": []}
        self.messages.append(out)
        self.next("{")
        while (w := self.peek()) != "}":
            if w == ";":
                self.next()
            elif w == "message":
                self.next()
                self.message(name + ".", depth + 1)
            elif w == "enum":
                self.next()
                self.enum(name + ".")
            elif w == "option":
                self.next()
                self.statement(name)
            elif w == "oneof":
                self.next()
                one = self.ident()
                self.next("{")
                while self.peek() != "}":
                    if self.peek() == "option":
                        self.next()
                        self.statement(name)
                    else:
                        out["fields"].append({**self.field(name), "oneof": one})
                self.next("}")
            elif w == "reserved":
                self.next()
                words = []
                while (x := self.next()) != ";":
                    words.append(x)
                out["reserved"].append(" ".join(words).replace(" ,", ","))
            elif w in ("extensions", "extend"):
                raise SpecError("the file has extensions, which are not read")
            else:
                out["fields"].append(self.field(name))
        self.next("}")
        numbers = [f["number"] for f in out["fields"]]
        names = [f["name"] for f in out["fields"]]
        if len(set(numbers)) != len(numbers) or len(set(names)) != len(names):
            self.doubts.add(f"the specification gives two fields one number or name ({name})")

    def field(self, scope: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        label = self.next() if self.peek() in ("repeated", "optional", "required") and self.peek(2) != "=" else ""
        if self.peek() == "map" and self.peek(1) == "<":
            self.i += 2
            key = self.next()
            self.next(",")
            kind, value = "map", self.next()
            self.next(">")
            text = f"map<{key}, {value}>"
        else:
            kind, value = "", self.next()
            text = value
        if value == "group" or not re.match(r"\.?[A-Za-z_][\w.]*\Z", value):
            raise SpecError("the file has fields that are not read")
        name = self.ident()
        self.next("=")
        out.update(name=name, type=text, number=self.number(), repeated=label == "repeated")
        if label in ("optional", "required"):
            out[label] = True
        if opts := self.options():
            out["options"] = opts
        self.next(";")
        out["_"] = (scope, value, kind)
        return out

    def enum(self, outer: str) -> None:
        name, values = outer + self.ident(), {}
        self.next("{")
        while self.peek() != "}":
            w = self.next()
            if w == "option":
                self.statement(name)
            elif w == "reserved":
                while self.next() != ";":
                    pass
            elif w != ";":
                self.next("=")
                if w in values:
                    self.doubts.add(f"the specification gives two enum values one name ({name})")
                values[w] = self.number()
                self.options()
                self.next(";")
        self.next("}")
        self.enums[name] = values

    def service(self) -> None:
        name = self.ident()
        self.next("{")
        while self.peek() != "}":
            w = self.next("rpc", "option", ";")
            if w == "option":
                self.statement(name)
            elif w == "rpc":
                call: dict[str, Any] = {"service": name, "name": self.ident()}
                for side in ("request", "response"):
                    self.next("(")
                    if self.peek() == "stream" and self.peek(1) != ")":
                        self.next()
                        call[side + "_stream"] = True
                    call[side] = self.next()
                    self.next(")")
                    if side == "request":
                        self.next("returns")
                if self.next(";", "{") == "{":
                    while (x := self.next("option", "}", ";")) != "}":
                        if x == "option":
                            self.statement(f"{name}.{call['name']}")
                self.calls.append(call)
        self.next("}")

    def resolve(self, scope: str, name: str, known: set[str]) -> str | None:
        """The full name inside this file of the type ``name`` used in ``scope``: the innermost declaration first."""
        if name.startswith("."):
            name, scope = name[1:], ""
        for full in (name, name[len(self.package) + 1:] if self.package and name.startswith(self.package + ".") else name):
            parts = scope.split(".") if scope else []
            for k in range(len(parts), -1, -1):
                if (got := ".".join([*parts[:k], full])) in known:
                    return got
        return None


def proto(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], tuple[str, ...]]:
    """(the messages, the calls of the services, everything the file states that they do not hold); SpecError when it is not readable."""
    p = _Proto(text)
    p.file()
    known = {m["name"] for m in p.messages} | set(p.enums)
    cache: dict[tuple[str, str], str | None] = {}

    def of(scope: str, name: str) -> str | None:
        if (scope, name) not in cache:
            cache[scope, name] = p.resolve(scope, name, known)
        return cache[scope, name]
    used, left = set(), MAX_NODES
    for m in p.messages:
        for f in m["fields"]:
            scope, value, _kind = f.pop("_")
            full = None if value in _SCALARS else of(scope, value)
            if full in p.enums:
                f["enum"] = p.enums[full]
                left -= len(p.enums[full])
                used.add(full)
            elif full is None and value not in _SCALARS:
                p.doubts.add(f"the specification uses a type it does not declare ({m['name']}: {value})"[:200])
    if set(p.enums) - used:
        p.doubts.add(f"the specification has enums no message uses ({', '.join(sorted(set(p.enums) - used))})"[:200])
    fields = {m["name"]: m["fields"] for m in p.messages}
    for c in p.calls:
        c["package"] = p.package
        for side in ("request", "response"):
            full = of("", c[side])
            if full not in fields:
                p.doubts.add(f"the specification uses a type it does not declare ({c['service']}.{c['name']}: {c[side]})"[:200])
            c[side + "_fields"] = fields.get(full, [])
            left -= sum(1 + len(f.get("enum", ())) for f in c[side + "_fields"])
    if left < 0:
        raise SpecError("the file declares more than the controller reads")
    seen = [m["name"] for m in p.messages] + list(p.enums) + [f"{c['service']}/{c['name']}" for c in p.calls]
    if len(seen) != len(set(seen)):
        p.doubts.add("the specification declares a name twice")
    return p.messages, p.calls, tuple(sorted(p.doubts))


def proto_text(text: str) -> str:
    """A Protocol Buffers source without its comments: a message or a field in one is not declared."""
    return re.sub(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*.*?(?:\*/|\Z)|//[^\n]*""", lambda m: m.group() if m.group()[0] in "\"'" else " ", text, flags=re.S)


def parse_spec(path: str, body: bytes) -> tuple[Any, tuple[str, ...]]:
    """(a tracked API specification as the compiler reads it, doubts about its parsing): an OpenAPI 3 mapping, or Protocol Buffers text
    without its comments; (None, why) when it is neither."""
    try:
        text = body.decode("utf-8-sig")
        if path.lower().endswith(".proto"):
            text = proto_text(text)
            messages, calls, _d = proto(text)
            return (text, ()) if messages or calls else (None, ("the file declares no message and no service",))
        doc, doubts = parse_document(text, path.lower().endswith(".json"))
    except UnicodeDecodeError:
        return None, ("the file holds bytes that are not text",)
    except SpecError as e:
        return None, (str(e),)
    if not isinstance(doc, Mapping) or "openapi" not in doc or not isinstance(doc.get("paths", {} if doc.get("webhooks") else None), Mapping):
        return None, ("the file is no OpenAPI 3 document",)
    return doc, doubts


def spec_doubts(doc: Any) -> tuple[str, ...]:
    """What the specification `parse_spec` gave states and the interfaces made from it do not hold."""
    try:
        return openapi(doc)[1] if isinstance(doc, Mapping) else proto(doc)[2]
    except SpecError as e:
        return (str(e),)


__all__ = ["METHODS", "OTHER_FILES", "SpecError", "TWICE", "names_twice", "openapi", "parse_document", "parse_spec", "proto", "proto_text", "server_paths", "spec_doubts"]
