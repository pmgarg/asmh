"""What a harness candidate may change, decided from the two built harnesses themselves (FR-EV-08, AT-FR-EV-08; LLD C17.6; S8.1.1).

A harness is its files and one configuration file. `check_candidate` compares the base and the candidate byte for byte; nothing the optimiser
says about its change is read. The rule is closed: a path, a key or a constant that contracts/harness-optimiser.yaml does not name is
a mandatory control. Two kinds of change pass, and only one of them in a candidate:

* one applied optimisable key of the configuration, with a permitted value;
* one listed numeric constant of a listed file, within its bounds. The file is otherwise identical byte for byte, so no logic, import or text
  changes. A change of logic goes the ordinary way: a reviewed pull request by people.

Trusted: the two trees, which the evaluation service reads from the repository itself, and the contract file of the installed harness."""
from __future__ import annotations

import ast
import hashlib
import json
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

import yaml

from asmh.core.api import PolicyDenied, ValidationError, config_model, record_digest, thaw, validate_config

REGULAR = "100644"
MODES = (REGULAR, "100755")


@lru_cache(maxsize=1)
def contract() -> dict[str, Any]:
    return yaml.safe_load(resources.files("asmh.evals").joinpath("contracts/harness-optimiser.yaml").read_text(encoding="utf-8"))


CONFIG_FILE = contract()["config_file"]


@dataclass(frozen=True)
class Harness:
    """One built harness: path -> (git mode, content). The configuration is the file CONFIG_FILE."""
    files: Mapping[str, tuple[str, bytes]]

    def digest(self) -> str:
        return record_digest({p: [m, hashlib.sha256(b).hexdigest()] for p, (m, b) in self.files.items()})

    def source_digest(self) -> str:
        """Of the files alone: what the repository holds, without the configuration."""
        return Harness({p: f for p, f in self.files.items() if p != CONFIG_FILE}).digest()

    def config(self) -> dict[str, Any]:
        if CONFIG_FILE not in self.files:
            raise ValidationError(f"the harness has no {CONFIG_FILE}")
        return read_config(self.files[CONFIG_FILE][1])

    def with_config(self, cfg: Mapping[str, Any]) -> "Harness":
        return self.with_file(CONFIG_FILE, config_bytes(cfg))

    def with_file(self, path: str, content: bytes) -> "Harness":
        mode = self.files.get(path, (REGULAR, b""))[0]
        return Harness({**self.files, path: (mode, content)})

    def with_constant(self, path: str, name: str, value: Any) -> "Harness":
        src = self.files[path][1]
        start, end, _ = _constant(src, name)
        return self.with_file(path, src[:start] + repr(value).encode() + src[end:])

    def setting(self, unit: str) -> Any:
        """The value of a changeable unit, "<file>#<key or constant>"."""
        path, _, name = unit.partition("#")
        return self.config().get(name) if path == CONFIG_FILE else _constant(self.files[path][1], name)[2]


def build(base: Harness, unit: str, value: Any) -> Harness:
    """The candidate the evaluation service builds: the base harness with one unit changed. Whether it may be is `check_candidate`'s."""
    path, _, name = unit.partition("#")
    if path == CONFIG_FILE:
        return base.with_config({**base.config(), name: value})
    if path not in base.files:
        raise ValidationError(f"the harness has no file {path}")
    return base.with_constant(path, name, value)


def config_bytes(cfg: Mapping[str, Any]) -> bytes:
    return (json.dumps(thaw(cfg), sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode()


def read_config(raw: bytes) -> dict[str, Any]:
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValidationError(f"{CONFIG_FILE} names a key twice")
        return dict(pairs)

    def no_constant(name: str) -> Any:
        raise ValidationError(f"{CONFIG_FILE} holds {name}")
    try:
        cfg = json.loads(raw, object_pairs_hook=once, parse_constant=no_constant)
    except ValueError as e:
        raise ValidationError(f"{CONFIG_FILE} is not JSON: {e}") from None
    if not isinstance(cfg, dict):
        raise ValidationError(f"{CONFIG_FILE} is not a mapping")
    return cfg


def harness_of(repo: Path, commit: str, config: Mapping[str, Any]) -> Harness:
    """The harness of one commit, read from Git's own objects (not from a work tree, which anybody may have touched), with `config`."""
    def git(*args: str, data: bytes | None = None) -> bytes:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, input=data).stdout
    found = []
    for line in filter(None, git("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")):
        meta, _, path = line.partition(b"\t")
        mode, _, oid = meta.decode().split(" ")
        found.append((path.decode("utf-8", "surrogateescape"), mode, oid))
    blobs = [f for f in found if f[1] in MODES]
    raw = git("cat-file", "--batch", data="".join(f"{o}\n" for _, _, o in blobs).encode())
    files: dict[str, tuple[str, bytes]] = {p: (m, o.encode()) for p, m, o in found if m not in MODES}      # a link or a submodule: by its id
    at = 0
    for path, mode, oid in blobs:
        end = raw.index(b"\n", at)
        size = int(raw[at:end].rsplit(b" ", 1)[1])
        files[path] = (mode, raw[end + 1:end + 1 + size])
        at = end + size + 2
    if CONFIG_FILE in files:
        raise ValidationError(f"{CONFIG_FILE} belongs to the installed harness, not to the repository")
    return Harness(files).with_config(config)


def _constant(src: bytes, name: str) -> tuple[int, int, int | float]:
    """(start, end, value) of the number assigned to the top-level constant `name`, exactly once, in the file's own bytes."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError) as e:
        raise ValidationError(f"the changed file cannot be read: {type(e).__name__}") from None
    found = []
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target, value = node.targets[0], node.value
        pairs = [(target, value)] if isinstance(target, ast.Name) else \
            list(zip(target.elts, value.elts)) if isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple) else []
        found += [v for t, v in pairs if isinstance(t, ast.Name) and t.id == name]
    if len(found) != 1 or not isinstance(found[0], ast.Constant) or type(found[0].value) not in (int, float):
        raise ValidationError(f"{name} is not one number at the top of the file")
    v = found[0]
    lines = src.split(b"\n")
    offset = lambda line, col: sum(len(x) + 1 for x in lines[:line - 1]) + col          # noqa: E731
    return offset(v.lineno, v.col_offset), offset(v.end_lineno, v.end_col_offset), v.value


@dataclass(frozen=True)
class Verdict:
    """What the evaluation service saw: the changed files, the changed units and every reason to refuse."""
    files: tuple[str, ...]
    units: tuple[str, ...]
    problems: tuple[str, ...]

    def refuse(self) -> "Verdict":
        if self.problems:
            raise PolicyDenied("the harness candidate is refused (FR-EV-08)", issues=list(self.problems))
        return self


def control_of(path: str) -> str:
    """The name of the control a path belongs to, for the refusal's words."""
    rows = [(p, n) for p, n in contract()["controls"].items() if path.startswith(p)]
    return max(rows, key=lambda r: len(r[0]))[1] if rows else "not listed as changeable, so it counts as a mandatory control"


def observed_diff(base: Harness, candidate: Harness) -> list[str]:
    return sorted(p for p in {*base.files, *candidate.files} if base.files.get(p) != candidate.files.get(p))


def _permitted(key: str, value: Any, spec: Mapping[str, Any]) -> bool:
    allowed = spec["values"]
    ok = lambda v: any(type(v) is type(a) and v == a for a in allowed)                   # noqa: E731
    if key == "context.strategy" and isinstance(value, Mapping):
        rows = [value.get(k, {}) for k in ("per_model", "per_task_kind")]
        return set(value) <= {"default", "per_model", "per_task_kind"} and ok(value.get("default")) \
            and all(isinstance(r, Mapping) and all(ok(v) for v in r.values()) for r in rows)
    return ok(value)


def _config_units(base: Harness, candidate: Harness) -> tuple[list[str], list[str]]:
    try:
        old, new = base.config(), candidate.config()
        validate_config(new)
    except (ValidationError, PolicyDenied) as e:
        why = "; ".join((getattr(e, "extensions", None) or {}).get("issues", [])[:3]) or str(e)
        return [], [f"{CONFIG_FILE}: refused by the configuration rules: {why}"]
    m, c = config_model(), contract()
    optimisable = {k for keys in m.optimisable.values() for k in keys}
    units, problems = [], []
    for key in sorted(k for k in {*old, *new} if record_digest([k in old, old.get(k)]) != record_digest([k in new, new.get(k)])):
        units.append(f"{CONFIG_FILE}#{key}")
        if key in m.mandatory:
            problems.append(f"{key} is a mandatory control; mandatory controls are never optimised")
        elif key not in optimisable:
            problems.append(f"{key} is not in the registry of optimisable capabilities")
        elif key in c["other_route"]:
            problems.append(f"{key} is changed by its own route ({c['other_route'][key]}), not inside a harness candidate")
        elif key not in c["applied_keys"]:
            problems.append(f"no part of the product reads {key} yet, so a change of it would show nothing; first connect it by a reviewed change")
        elif key in new and not _permitted(key, new[key], c["applied_keys"][key]):
            problems.append(f"{key}: the value is not one of {c['applied_keys'][key]['values']}")
    if not units:
        problems.append(f"{CONFIG_FILE} differs in its writing, not in any setting")
    return units, problems


def _is_on(harness: Harness, key: str) -> bool:
    try:
        return harness.config().get(key) is True
    except ValidationError:
        return False


def _constant_units(path: str, base: Harness, candidate: Harness) -> tuple[list[str], list[str]]:
    rows = contract()["tunable_constants"][path]
    (mode, old), (new_mode, new) = base.files[path], candidate.files[path]
    if mode != new_mode:
        return [], [f"{path}: its file mode changed"]
    units, problems, rebuilt = [], [], base
    for name, spec in rows.items():
        try:
            before, after = _constant(old, name)[2], _constant(new, name)[2]
        except ValidationError as e:
            return units, [f"{path}: {e}"]
        if type(before) is type(after) and before == after:
            continue
        units.append(f"{path}#{name}")
        if type(before) is not type(after) or not spec["min"] <= after <= spec["max"]:
            problems.append(f"{path}#{name}: {after!r} is not a {type(before).__name__} from {spec['min']} to {spec['max']}")
        if not _is_on(candidate, spec["needs"]):
            problems.append(f"{path}#{name} has an effect only when {spec['needs']} is on")
        rebuilt = rebuilt.with_constant(path, name, after)
    if rebuilt.files[path][1] != new:
        problems.append(f"{path}: more changed than the listed constants {sorted(rows)}; a change of logic is a reviewed pull request by people")
    return units, problems


def check_candidate(base: Harness, candidate: Harness) -> Verdict:
    """The diff the evaluation service observes, and every reason why the candidate may not be evaluated."""
    files = observed_diff(base, candidate)
    units: list[str] = []
    problems: list[str] = [] if files else ["the candidate is the same as the installed harness"]
    for path in files:
        present = path in base.files and path in candidate.files
        if path == CONFIG_FILE and present and base.files[path][0] == candidate.files[path][0]:
            u, p = _config_units(base, candidate)
        elif path in contract()["tunable_constants"] and present:
            u, p = _constant_units(path, base, candidate)
        else:
            what = "changed" if present else "added" if path in candidate.files else "removed"
            u, p = [], [f"{path} {what}: {control_of(path)}"]
        units += u
        problems += p
    if len(units) > 1:
        problems.append(f"a candidate changes one thing, this one {len(units)}: {units}")
    return Verdict(tuple(files), tuple(units), tuple(problems))


def declared_problems(declared: Any, verdict: Verdict) -> list[str]:
    """The optimiser's own list must equal what was observed (A-R3-7)."""
    if not isinstance(declared, (list, tuple)) or sorted(map(str, declared)) != sorted(verdict.files):
        return [f"the declared changed files {declared!r} are not the observed ones {list(verdict.files)}"]
    return []


def seen_as(unit: str) -> str:
    """How a run shows that this unit was in force (`asmh.evals.optimiser.rounds.units_seen`)."""
    path, _, name = unit.partition("#")
    return contract()["applied_keys"][name]["seen_as"] if path == CONFIG_FILE else contract()["tunable_constants"][path][name]["seen_as"]
