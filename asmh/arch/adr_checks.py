"""ADR rule compilation into executable checks and the ARCHITECTURE gate items (S2.2.2; FR-AC-01, FR-AC-02; LLD C10.8;
gates.yaml ARC-1, ARC-3; SR-04).

An accepted ADR (K5 `architecture-decision`) lists `checks[] {kind, ref}`; `ref` names a rule spec in the product's
architecture package. `compile_checks` turns each into a `Check` registered with the verifier, linked to its ADR
(id, version) and carrying a level (1 static, 2 executed), the spec and its digest. Kinds:

* LAYERING (level 1, executed here, deterministically): spec `{root?, layers: [{name, modules: [prefix]}],
  forbidden?: [{from, to}], independent?: [[prefix, ...]]}`. Layers are ordered top to bottom: a module may import
  only its own layer or a layer below it; `forbidden` pairs never import each other in the stated direction;
  `independent` groups never import one another. The import graph comes from the Python AST of the repository
  files (static and dynamic imports with a readable target, relative imports resolved, imports from a source folder such as src/
  resolved to its modules). An unparsable file is UNKNOWN for the whole check (it might hide an import), never PASS. So is a file of
  another language (or of none that is known) that lies in a layer, a forbidden "from" or an independent group, and a Python file
  there with an import whose target its text does not name (:func:`unread_imports`): the rule is UNVERIFIABLE over it.
* CONTRACT_TEST (level 1 + level 2): level 1 compares the repository's OpenAPI operations with the compilation's
  API_OPERATION interfaces (every compiled method/path present); level 2 runs the spec's command (for example
  Schemathesis against the running product) through the verifier's sandbox runner port.
* MIGRATION_TEST (level 2): the spec's command through the runner port (apply, roll back, re-apply).
* FITNESS_FUNCTION (level 2): a measurement (from the runner port, or the controller's metrics) compared with the
  spec's bound `{metric, max?|min?}`.

Nothing checked is never PASS (phase 2 review R3): no Python module, a layer without any module of the repository, no
compiled operation, a bound or measurement that is not a finite number and an ADR set without any compiled check are
UNVERIFIABLE (a layer that no module belongs to is most often a renamed package, and the rule would guard nothing).

Results feed ARC-1 (mandatory: every LAYERING / CONTRACT_TEST / MIGRATION_TEST check of an accepted ADR PASS;
UNVERIFIABLE counts as FAIL) and ARC-3 (non-mandatory score: fitness functions within target). `suite_problems`
is the AT-FR-AC-01 inspection: every accepted ADR with a checkable rule has an executable check in the suite.
`adr_problems` is SR-04 (two or more options, choice among them, ACCEPTED cites evidence and supported claims).
"""
from __future__ import annotations

import json
import math
import posixpath
import re
import sys
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.arch.api_spec import TWICE, SpecError, names_twice, parse_document, server_paths
from asmh.core.api import record_digest, thaw

KINDS = ("LAYERING", "CONTRACT_TEST", "MIGRATION_TEST", "FITNESS_FUNCTION")
LEVEL = {"LAYERING": 1, "CONTRACT_TEST": 2, "MIGRATION_TEST": 2, "FITNESS_FUNCTION": 2}
ARC1_KINDS = ("LAYERING", "CONTRACT_TEST", "MIGRATION_TEST")

Runner = Callable[[Sequence[str], Mapping[str, Any]], Mapping[str, Any]]   # argv, spec -> {exit_code, output, metrics}


@dataclass(frozen=True)
class Check:
    check_id: str
    adr: Mapping[str, Any]                 # {id, version}
    kind: str
    level: int
    spec: Mapping[str, Any]
    spec_digest: str


def _finite(v: Any) -> bool:
    try:
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    except OverflowError:                                    # an integer no float holds is no bound a measurement is compared with
        return False


def _text(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _texts(v: Any, least: int = 1) -> bool:
    return isinstance(v, list) and len(v) >= least and all(_text(x) for x in v)


def adr_problems(adr: Mapping[str, Any], claims: Mapping[str, str] | None = None) -> list[str]:
    """SR-04 over an ADR record."""
    E = []
    names = [o.get("name") for o in adr.get("options") or []]
    if len(names) < 2:
        E.append("SR-04: fewer than two options")
    if len(set(names)) != len(names):
        E.append("SR-04: duplicate option names")
    if adr.get("choice") not in names:
        E.append(f"SR-04: choice {adr.get('choice')!r} is not one of the options")
    if adr.get("status") == "ACCEPTED":
        if not adr.get("evidence_refs"):
            E.append("SR-04: ACCEPTED without evidence_refs")
        cited = [c for o in adr.get("options") or [] for c in o.get("evidence_claims") or []]
        if not cited:
            E.append("SR-04: ACCEPTED but no option cites a claim")
        if claims is not None:
            bad = [c for c in cited if claims.get(c) not in ("SUPPORTED", "CONTESTED")]
            if bad:
                E.append(f"SR-04: cited claims not SUPPORTED: {bad}")
    for c in adr.get("checks") or []:
        if c.get("kind") not in KINDS:
            E.append(f"unknown check kind {c.get('kind')!r}")
    return E


MAX_RULE = 64 * 1024                        # characters of an inline rule, and of a command: more than a program can be started with is no rule


def inline_rule(ref: str) -> tuple[dict[str, Any] | None, str]:
    """(the rule, "") of a check's ``json:{...}`` reference, or (None, why it is none). A rule holds only what a record can hold (no NaN, no
    broken text): the gate signs the digest of the rules it applied."""
    if len(ref) > MAX_RULE:
        return None, f"it is longer than {MAX_RULE} characters"
    try:
        spec = json.loads(ref[5:])
        if not isinstance(spec, dict):
            return None, "not an object"
        record_digest(spec)
        if names_twice(ref[5:], True):
            return None, "it gives a key twice, and only one of the values would be read"
    except (ValueError, RecursionError) as e:
        return None, str(e)[:200] or type(e).__name__
    return spec, ""


def rule_problems(checks: Iterable[Mapping[str, Any]]) -> list[str]:
    """What is wrong with the rules an ADR carries itself (inline ones: a named rule is recorded, and checked, on its own)."""
    E = []
    for i, c in enumerate(checks):
        kind, ref = c.get("kind"), str(c.get("ref"))
        if ref.startswith("json:"):
            spec, why = inline_rule(ref)
            E += [f"checks[{i}] ({kind}): {x}" for x in ([f"the inline rule is not usable JSON ({why})"] if spec is None else spec_problems(kind, spec))]
    return E


def spec_problems(kind: str, spec: Mapping[str, Any]) -> list[str]:
    """Every field a check of this kind reads, with its type: a rule is an agent's text, and one of the wrong shape is named to its author
    and never executed (P2C-03)."""
    if not isinstance(spec, Mapping):
        return ["a rule spec is an object"]
    E = []
    if spec.get("command") is not None and kind != "LAYERING":
        argv = spec["command"]
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\0" not in a for a in argv) \
                or sum(map(len, argv)) > MAX_RULE:
            E.append(f"{kind} needs command: [argv, ...], a list of non-empty texts")
    if kind == "LAYERING":
        layers = spec.get("layers")
        if not isinstance(layers, list) or not layers or not all(
                isinstance(x, Mapping) and _text(x.get("name")) and _texts(x.get("modules")) for x in layers):
            E.append("LAYERING needs layers [{name, modules: [prefix, ...]}]: name a text, modules a list of texts")
        if not isinstance(spec.get("root", ""), str):
            E.append("root is the path of the source folder as a text")
        forbidden, groups = spec.get("forbidden") or [], spec.get("independent") or []
        if not isinstance(forbidden, list) or not all(isinstance(f, Mapping) and _text(f.get("from")) and _text(f.get("to")) for f in forbidden):
            E.append("forbidden entries are {from, to}, each the prefix of a module as a text")
        if not isinstance(groups, list) or not all(_texts(g, 2) for g in groups):
            E.append("independent groups list at least two prefixes, each a text")
    elif kind == "CONTRACT_TEST":
        if spec.get("openapi") is not None and not _text(spec["openapi"]):
            E.append("openapi is the path of one file of the repository as a text")
        if spec.get("openapi") is None and spec.get("command") is None:
            E.append("CONTRACT_TEST needs an openapi path, a command, or both")
    elif kind == "MIGRATION_TEST":
        if spec.get("command") is None:
            E.append("MIGRATION_TEST needs command: [argv, ...]")
    elif kind == "FITNESS_FUNCTION":
        if not _text(spec.get("metric")) or (spec.get("max") is None and spec.get("min") is None):
            E.append("FITNESS_FUNCTION needs metric (one name as a text) and max or min")
        for k in ("max", "min"):
            if spec.get(k) is not None and not _finite(spec[k]):
                E.append(f"{k} must be a finite number")
    else:
        E.append(f"unknown check kind {kind!r}")
    return E


def compile_checks(adrs: Iterable[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]]) -> tuple[list[Check], list[str]]:
    """Checks of every ACCEPTED ADR. Returns (checks, problems); a check whose spec is missing or malformed is a
    problem (the suite is incomplete), never silently dropped."""
    out, problems = [], []
    for a in adrs:
        a = thaw(a)
        if a.get("status") != "ACCEPTED":
            continue
        for i, c in enumerate(a.get("checks") or []):
            kind, ref = c.get("kind"), c.get("ref")
            spec = specs.get(ref)
            if spec is None:
                problems.append(f"{a['id']}: check {ref!r} has no rule spec")
                continue
            if (p := spec_problems(kind, spec)):
                problems += [f"{a['id']} {ref}: {x}" for x in p]
                continue
            out.append(Check(check_id=f"{a['id']}@{a['version']}#{i}:{kind}", adr={"id": a["id"], "version": a["version"]},
                             kind=kind, level=LEVEL[kind], spec=thaw(spec), spec_digest=record_digest(thaw(spec))))
    return out, problems


def suite_problems(adrs: Iterable[Mapping[str, Any]], suite: Iterable[Check]) -> list[str]:
    """AT-FR-AC-01: every accepted ADR with a checkable rule has an executable check in the verifier's suite."""
    have = {(c.adr["id"], c.adr["version"], c.kind) for c in suite}
    out = []
    for a in adrs:
        if a.get("status") != "ACCEPTED":
            continue
        for c in a.get("checks") or []:
            if (a["id"], a["version"], c.get("kind")) not in have:
                out.append(f"{a['id']} v{a['version']}: {c.get('kind')} {c.get('ref')} is not in the verifier suite")
    return out


# --------------------------------------------------------------------------------------------- layering
def _module_of(path: str, root: str) -> str | None:
    p = path[len(root):] if root and path.startswith(root) else path
    parts = p.strip("/").split("/")
    parts[-1] = parts[-1].rsplit(".", 1)[0] or parts[-1]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else None


def unread_source(files: Mapping[str, str]) -> dict[str, str]:
    """{path: language} of the files :func:`import_graph` does not read although they hold source or may (language "unknown")."""
    from asmh.repo.api import source_language
    return {p: lang for p, t in sorted(files.items()) if (lang := source_language(p, t)) not in (None, "python")}


# folders whose content is imported without their name also when they are a package themselves (src/__init__.py)
SOURCE_FOLDERS = ("src", "lib", "source", "python")


def import_graph(files: Mapping[str, str], root: str = "") -> tuple[dict[str, set[str]], list[str]]:
    """{module: imported modules} of the Python files (also those a "#!" line makes Python) and the unparsable ones. Relative imports are
    resolved against the package; an absolute import that names no module as such also stands for the modules it names from a folder
    that is no package itself (src/shop/a.py is "src.shop.a" here and imported as "shop.a"), or from a top folder of SOURCE_FOLDERS that is one."""
    return _imports(files, root)[:2]


def unread_imports(files: Mapping[str, str], root: str = "") -> dict[str, list[str]]:
    """{path: the places} of the Python files that can import a module their text does not name (asmh.repo.pyimports): the graph lacks those."""
    return _imports(files, root)[2]


def _imports(files: Mapping[str, str], root: str) -> tuple[dict[str, set[str]], list[str], dict[str, list[str]]]:
    from asmh.repo.api import python_imports, source_language
    g: dict[str, set[str]] = {}
    bad, packages, unread = [], set(), {}
    for path in sorted(files):
        mod = _module_of(path, root) if source_language(path, files[path]) == "python" else None
        if mod is None:
            continue
        package = path.endswith("__init__.py")
        try:
            deps, hidden = python_imports(files[path], mod, mod if package else mod.rpartition(".")[0])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            bad.append(path)
            continue
        if package:
            packages.add(mod)
        if hidden:
            unread[path] = hidden
        g.setdefault(mod, set()).update(deps)              # a.py and a/__init__.py, or a.pyi, are one module: no import is dropped
    alias: dict[str, set[str]] = {}
    for m in g:
        parts = m.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[:i]) not in packages or i == 1 and parts[0] in SOURCE_FOLDERS and parts[1] not in sys.stdlib_module_names:
                alias.setdefault(".".join(parts[i:]), set()).add(m)
    for deps in g.values():
        deps.update(*(alias[d] for d in list(deps) if d not in g and d in alias))
    return g, bad, unread


_SCRIPTS = frozenset({"javascript", "typescript", "jsx", "tsx", "vue", "svelte"})
_PAGES = re.compile(r"\.(?:x?html?|jinja2?|j2|tmpl|mustache|hbs|vue|svelte|svg)$", re.I)
_SCRIPT_END = re.compile(r"(?:\.d)?\.(?:[cm]?[jt]sx?|vue|svelte|json)$")


def page_scripts(files: Mapping[str, str]) -> dict[str, str]:
    """{path: language} of the scripts and pages: their loads are read (asmh.repo.script_loads), their other content is no import."""
    from asmh.repo.api import source_language
    return {p: lang if lang in _SCRIPTS else "page" for p, t in sorted(files.items())
            if (lang := source_language(p, t)) in _SCRIPTS or lang is None and _PAGES.search(p)}


def _script_strays(path: str, files: Mapping[str, str], prefix: str, root: str, lang: str) -> list[str]:
    """Why a page or its script is not the business of its own package alone (V-WD-03, V-YB-02), one line for each place: it takes a file of
    another part of the product, or one the text does not name. Empty: it loads nothing, or only what stands inside that package, web addresses
    and packages the product does not hold. No such script can import a Python module."""
    from asmh.repo.api import ADDRESS, FOLDER, OPEN_MODULES, page_loads, script_loads
    got = page_loads(files[path]) if _PAGES.search(path) else script_loads(files[path], "tsx" if lang in ("tsx", "jsx") else lang)
    inside = {p for p in files if _under(_module_of(p, root) or "", prefix)}

    def named(s: str) -> list[str]:
        """The product's files a name can stand for: those whose path ends with it, with or without the ending, or that lie in such a folder."""
        want = _SCRIPT_END.sub("", s).split("/")
        out = []
        for p in files:
            have = _SCRIPT_END.sub("", p).split("/")
            if have[-len(want):] == want or any(have[i:i + len(want)] == want for i in range(len(have) - len(want))):
                out.append(p)
        return out

    def stray(kind: str, s: str) -> str | None:
        s = re.sub(r"[?#].*", "", s) if not s.startswith("#") else s
        if re.match(r"(?:https?:)?//|data:|blob:", s) or not s:
            return None
        if s.removeprefix("node:") in OPEN_MODULES:
            return f"{s} can start any program or load any file"
        if kind == FOLDER:                                         # an import map: every file of that folder can be loaded by it
            out = [p for p in (named(s.strip("./")) if s.strip("./") else files) if p not in inside]
            return f"the folder {s} can hold {min(out)}" if out else None
        if kind == ADDRESS or s.startswith("/"):                  # where the server answers is not known: every file it can be is of this package
            want = [x for x in s.split("/") if x not in ("", ".", "..")]
            same = [p for p in files if want and p.endswith("/" + want[-1]) or p == "/".join(want)]
            near = [p for p in same if len(want) > 1 and p.split("/")[-2:] == want[-2:]]
            return None if all(p in inside for p in near or same) else f"{s} can be {min(p for p in near or same if p not in inside)}"
        if s.startswith("."):
            at = posixpath.normpath(posixpath.join(posixpath.dirname(path), s))
            return None if not at.startswith("..") and _under(_module_of(at, root) or "", prefix) else f"{s} is outside {prefix}"
        alias = re.match(r"[@~#$]/|[~#$](?=\w)", s)
        can = named(s[alias.end():] if alias else s)
        if not alias and "/" not in s.rstrip("/"):                 # "vue": a package, also beside a file vue.js; not one that is a folder of the product
            can = [p for p in can if s in p.split("/")[:-1]]
        out = [p for p in can if p not in inside]
        return f"{s} can be {min(out)}" if out else f"{s} is an alias that no file of {prefix} answers" if alias and not can else None
    return got.unread + [f"line {n}: {why}" for kind, s, n in got.named if (why := stray(kind, s))]


def _under(m: str, prefix: str) -> bool:
    return m == prefix or m.startswith(prefix + ".")


def check_layering(spec: Mapping[str, Any], files: Mapping[str, str]) -> dict[str, Any]:
    g, bad, hidden = _imports(files, spec.get("root", ""))
    layers = spec["layers"]

    def layer(m: str) -> int | None:
        for i, L in enumerate(layers):
            if any(_under(m, p) for p in L["modules"]):
                return i
        return None
    viol = []
    for m, deps in sorted(g.items()):
        lm = layer(m)
        for d in sorted(deps):
            ld = layer(d)                       # by its own name: a parent the parser holds says less than the import does
            if lm is not None and ld is not None and ld < lm:
                viol.append(f"{m} ({layers[lm]['name']}) imports {d} ({layers[ld]['name']}): upward dependency")
            for f in spec.get("forbidden") or []:
                if _under(m, f["from"]) and _under(d, f["to"]):
                    viol.append(f"{m} imports {d}: forbidden {f['from']} -> {f['to']}")
            for grp in spec.get("independent") or []:
                a = next((p for p in grp if _under(m, p)), None)
                b = next((p for p in grp if _under(d, p)), None)
                if a and b and a != b:
                    viol.append(f"{m} imports {d}: {a} and {b} must be independent")
    viol = sorted(set(viol))
    named = [(f"layer {L['name']}", L["modules"]) for L in layers] + \
        [(f"forbidden {f['from']} -> {f['to']}", [f["from"]]) for f in spec.get("forbidden") or []] + \
        [(f"independent {p}", [p]) for grp in spec.get("independent") or [] for p in grp]
    broken = [f"unparsable: {b}" for b in bad]
    root = spec.get("root", "")
    inside = [(p, lang, n, x) for p, lang in {**unread_source(files), **page_scripts(files)}.items() if (m := _module_of(p, root))
              for n, ps in named if (x := next((x for x in ps if _under(m, x)), None))]
    foreign = [f"{n}: {p} ({lang}) is not read" for p, lang, n, x in inside if lang not in _SCRIPTS and lang != "page"]
    stray = {(p, x): _script_strays(p, files, x, root, lang) for p, lang, _n, x in inside if lang in _SCRIPTS or lang == "page"}
    loads = [f"{n}: {p} {why}" for p, _lang, n, x in inside for why in stray.get((p, x), ())]
    unnamed = [f"{n}: {p} {h}" for p, hs in sorted(hidden.items()) for n, ps in named if any(_under(_module_of(p, spec.get("root", "")), x) for x in ps)
               for h in hs]
    blind = {"blind": every} if (every := [*broken, *foreign, *loads, *unnamed]) else {}        # all this rule cannot see, also beside a violation it sees
    if viol:
        return {"verdict": "FAIL", "evidence": viol, **blind}
    if broken:
        return {"verdict": "UNVERIFIABLE", "evidence": broken, **blind}
    if foreign:
        return {"verdict": "UNVERIFIABLE", "evidence": ["this rule reads the imports of Python files only: a script or program in another language stands outside the folders the rule "
                                                     "names", *foreign[:50]], **blind}
    if loads:
        return {"verdict": "UNVERIFIABLE", "evidence": ["a page or its script inside the folders the rule names loads only files inside the same one of these folders, web addresses "
                                                     "and packages from outside the product, each by a name that the text states; a library that loads "
                                                     "its parts by names made at run time stands outside these folders", *loads[:50]], **blind}
    if unnamed:
        return {"verdict": "UNVERIFIABLE", "evidence": ["an import whose target the text does not name can be one this rule forbids", *unnamed[:50]], **blind}
    if not g:
        return {"verdict": "UNVERIFIABLE", "evidence": ["the repository has no Python module: nothing was checked"]}
    if empty := [n for n, ps in named if not any(_under(m, p) for m in g for p in ps)]:
        return {"verdict": "UNVERIFIABLE", "evidence": [f"{n}: no module of the repository belongs to it" for n in empty]}
    return {"verdict": "PASS", "evidence": [f"{len(g)} modules, no layering violation"]}


# --------------------------------------------------------------------------------------------- contracts
_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")


def openapi_operations(doc: Mapping[str, Any]) -> set[tuple[str, str]]:
    """(METHOD, path) of every operation, with the path of the server nearest to it before its own."""
    return {(str(m).upper(), f"{base}{p}") for p, ops in (doc.get("paths") or {}).items() if isinstance(ops, Mapping)
            for m, op in ops.items() if str(m).lower() in _METHODS
            for base in server_paths(next((o for o in (op, ops) if isinstance(o, Mapping) and o.get("servers")), doc))}


def canonical_path(path: str) -> str:
    """`/x/{id}/`, `/x/<int:id>` and `/x/:id` are one route."""
    p = re.sub(r"\{[^}/]*\}|<[^>/]*>|(?<=/):[A-Za-z_][^/]*", "{}", str(path).split("?", 1)[0].strip())
    return p.rstrip("/") or "/"


def operation_of(signature: Mapping[str, Any]) -> tuple[str, str] | None:
    """(METHOD, path) stated by a design signature: SR-08 `operation: "POST /x"` or {method, path}."""
    m, p = signature.get("method"), signature.get("path")
    if not (m and p):
        got = re.fullmatch(r"\s*([A-Za-z]+)\s+(/\S*)\s*", str(signature.get("operation") or ""))
        if got is None:
            return None
        m, p = got.groups()
    return (str(m).upper(), str(p)) if str(m).lower() in _METHODS and str(p).startswith("/") else None


def check_contract_static(openapi: Mapping[str, Any], compilation: Mapping[str, Any]) -> dict[str, Any]:
    """Every compiled API_OPERATION is an operation of the repository's OpenAPI. The signature is the design's SR-08
    shape `{operation: "POST /x", event_in, event_out}` (or the older {method, path}); path parameter names do not
    matter. No compiled operation is UNVERIFIABLE: the check compared nothing."""
    ops = {(m, canonical_path(p)) for m, p in openapi_operations(openapi)}
    want = []
    for i in compilation.get("interfaces") or []:
        if i.get("kind") == "API_OPERATION":
            op = operation_of(i.get("signature") or {})
            if op is None:
                return {"verdict": "UNVERIFIABLE", "evidence": [f"{i['id']}: signature states no HTTP operation"]}
            want.append((i["id"], *op))
    if not want:
        return {"verdict": "UNVERIFIABLE", "evidence": ["the design has no API operation: nothing was compared"]}
    missing = [f"{iid}: {m} {p} not in the OpenAPI document" for iid, m, p in want if (m, canonical_path(p)) not in ops]
    if missing:
        return {"verdict": "FAIL", "evidence": missing}
    return {"verdict": "PASS", "evidence": [f"{len(want)} compiled operations present"]}


# --------------------------------------------------------------------------------------------- execution
def run_check(c: Check, *, files: Mapping[str, str] | None = None, compilation: Mapping[str, Any] | None = None,
              runner: Runner | None = None, metrics: Mapping[str, float] | None = None,
              unmeasured: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Execute one compiled check. Missing inputs or no runner give UNVERIFIABLE (never PASS). ``unmeasured``: why a metric the
    controller knows is not in ``metrics`` for this tree."""
    s = c.spec
    out: dict[str, Any]
    if c.kind == "LAYERING":
        out = check_layering(s, files) if files is not None else {"verdict": "UNVERIFIABLE", "evidence": ["no repository files"]}
    elif c.kind == "CONTRACT_TEST":
        parts = []
        if s.get("openapi"):
            text = (files or {}).get(s["openapi"])
            if text is None or compilation is None:
                parts.append({"verdict": "UNVERIFIABLE", "evidence": [f"no {s['openapi']} or no compilation"]})
            else:
                doc, doubts = None, ()
                for is_json in (True, False):
                    try:
                        doc, doubts = parse_document(text, is_json)
                        break
                    except SpecError:                        # not well-formed, or it expands without end
                        continue
                parts.append({"verdict": "UNVERIFIABLE", "evidence": [f"{s['openapi']}: {TWICE}"]} if TWICE in doubts else
                             check_contract_static(doc, compilation) if isinstance(doc, Mapping) and isinstance(doc.get("paths"), Mapping) else
                             {"verdict": "UNVERIFIABLE", "evidence": [f"{s['openapi']} is no OpenAPI document with paths"]})
        if s.get("command"):
            parts.append(_run_command(s["command"], s, runner))
        out = _combine(parts)
    elif c.kind == "MIGRATION_TEST":
        out = _run_command(s["command"], s, runner)
    else:
        val = (metrics or {}).get(s["metric"])
        if val is None and s.get("command"):
            r = _run_command(s["command"], s, runner)
            val = (r.get("metrics") or {}).get(s["metric"]) if r["verdict"] == "PASS" else None
        if not _finite(val):
            out = {"verdict": "UNVERIFIABLE", "evidence": [f"no measurement of {s['metric']}" + (
                f": {why}" if (why := (unmeasured or {}).get(s["metric"])) else "")]}
        else:
            ok = (s.get("max") is None or val <= s["max"]) and (s.get("min") is None or val >= s["min"])
            out = {"verdict": "PASS" if ok else "FAIL",
                   "evidence": [f"{s['metric']} = {val} (min {s.get('min')}, max {s.get('max')})"], "value": val}
    return {"check_id": c.check_id, "adr": dict(c.adr), "kind": c.kind, "level": c.level, "spec_digest": c.spec_digest} | out


def _run_command(argv: Sequence[str], spec: Mapping[str, Any], runner: Runner | None) -> dict[str, Any]:
    if runner is None:
        return {"verdict": "UNVERIFIABLE", "evidence": ["no verifier sandbox runner composed"]}
    r = runner(list(argv), spec)
    code = r.get("exit_code")
    if not isinstance(code, int) or isinstance(code, bool):
        return {"verdict": "UNVERIFIABLE", "evidence": ["runner returned no exit code"]}
    return {"verdict": "PASS" if code == 0 else "FAIL", "evidence": [f"{' '.join(argv)} -> exit {code}"],
            "metrics": r.get("metrics") or {}}


def _combine(parts: list[dict[str, Any]]) -> dict[str, Any]:
    if not parts:
        return {"verdict": "UNVERIFIABLE", "evidence": ["nothing to check"]}
    ev = [e for p in parts for e in p["evidence"]]
    vs = [p["verdict"] for p in parts]
    v = "FAIL" if "FAIL" in vs else "UNVERIFIABLE" if "UNVERIFIABLE" in vs else "PASS"
    return {"verdict": v, "evidence": ev}


def architecture_items(results: Iterable[Mapping[str, Any]], suite_gaps: Sequence[str] = ()) -> dict[str, dict[str, Any]]:
    """Gate item results for the ARCHITECTURE gate: ARC-1 (mandatory) and ARC-3 (score). UNVERIFIABLE is FAIL for a
    mandatory item (gates.yaml pass rule); a suite gap (an accepted ADR rule without a check) fails ARC-1."""
    rs = list(results)
    arc1 = [r for r in rs if r["kind"] in ARC1_KINDS]
    bad = [f"{r['check_id']}: {r['verdict']}" for r in arc1 if r["verdict"] != "PASS"] + list(suite_gaps)
    ff = [r for r in rs if r["kind"] == "FITNESS_FUNCTION"]
    score = round(sum(r["verdict"] == "PASS" for r in ff) / len(ff), 4) if ff else None
    return {"ARC-1": {"verdict": "FAIL" if bad else "PASS" if arc1 else "UNVERIFIABLE",
                      "evidence": bad or ([f"{len(arc1)} compiled ADR checks PASS"] if arc1 else
                                          ["no accepted ADR has a compiled check: nothing was checked"])},
            "ARC-3": {"verdict": "UNVERIFIABLE" if score is None else "PASS" if score == 1.0 else "FAIL", "score": score,
                      "evidence": [f"{r['check_id']}: {r['verdict']}" for r in ff] or ["no fitness function is defined"]}}


__all__ = ["KINDS", "Check", "adr_problems", "architecture_items", "canonical_path", "check_contract_static", "check_layering",
           "compile_checks", "import_graph", "inline_rule", "openapi_operations", "operation_of", "rule_problems", "run_check", "spec_problems", "suite_problems", "unread_imports", "unread_source"]
