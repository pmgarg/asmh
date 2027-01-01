"""Development projects of non-web domains (S2.4.4, FR-AC-07, AT-FR-AC-07): what a project of a domain profile brings to the plane.

A set is a folder: ``set.json`` {id, version, purpose, note, projects {project id: digest}} and one folder per project:

  project.json      the request; the requirements, one criterion each, named by ``key``; the domain profile; the interfaces of the
                    reference design (``realises`` holds keys); the product configuration; ``wrong``, the variants of the solution that
                    must fail: {name: {file, old, new, breaks: the keys whose protected test sees the defect}}
  qa-manifest.json  the QA manifest of the product, its checks without criteria (they get their ids on the plane)
  protected/        one protected test body per requirement: ``<key>.<suffix>``
  solution/         the files of the reference solution

`load_set` refuses a project that could pass without showing anything: a requirement without a protected test, without an interface or
without a wrong variant that its test must see, an interface of a kind the profile does not have, a variant that changes nothing.
It names no domain: a project says which profile it needs, and the profile definitions (asmh.arch.profiles) are the only source of one.

TRUST: the folder is repository text, written and reviewed like code. The digests tie a result to the exact text of a project; they
are no protection from someone who changes both. That a project is right is shown on the plane, not here. A set here is a DEVELOPMENT
set: a sealed or held-out project has no place in this repository and is refused.

``python -m asmh.arch.domain_projects <set>`` prints the digest of every project folder, for its manifest."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Mapping

from asmh.arch.design_eval import PURPOSE, case_digest
from asmh.arch.profiles import PROFILES
from asmh.core.api import ValidationError, record_digest


def project_problems(pr: Mapping[str, Any]) -> list[str]:
    """What keeps a loaded project from showing anything about its profile."""
    keys, ifaces, wrong = [r["key"] for r in pr["requirements"]], pr["interfaces"], pr.get("wrong") or {}
    prof, out = PROFILES.get(pr.get("profile")), []
    if not keys or len(set(keys)) != len(keys) or not str(pr.get("request") or "").strip():
        out.append("needs a request and requirements with keys of their own")
    if prof is None:
        return [*out, f"unknown domain profile {pr.get('profile')!r}"]
    out += [f"interface {i['id']}: {i['kind']} is no interface kind of {prof.domain}" for i in ifaces if i["kind"] not in prof.interface_kinds]
    out += [f"interface {i['id']}: unknown requirement {k}" for i in ifaces for k in i["realises"] if k not in keys]
    out += [f"variant {n}: breaks {w.get('breaks')!r}, not requirements of the project" for n, w in wrong.items()
            if not w.get("breaks") or set(w["breaks"]) - set(keys)]
    for n, w in wrong.items():
        if pr["solution"].get(w["file"], "").count(w["old"] or "\0") != 1 or w["old"] == w["new"]:
            out.append(f"variant {n}: does not change exactly one place of {w['file']}")
    for k in keys:
        if not str(pr["protected"].get(k, (None, ""))[1]).strip():
            out.append(f"requirement {k}: no protected test")
        if not any(k in i["realises"] for i in ifaces):
            out.append(f"requirement {k}: no interface realises it")
        if not any(k in (w.get("breaks") or ()) for w in wrong.values()):
            out.append(f"requirement {k}: no wrong variant shows that its test can fail")
    out += [f"protected test {k}: no requirement of that key" for k in pr["protected"] if k not in keys]
    return out


def load_project(folder: Path) -> dict[str, Any]:
    """project.json with ``manifest``, ``protected`` {key: (file name, text)} and ``solution`` {path: text}."""
    read = lambda d: {p.relative_to(folder / d).as_posix(): p.read_text()  # noqa: E731
                      for p in sorted((folder / d).rglob("*")) if p.is_file()}
    tests = read("protected")
    if len({Path(f).stem for f in tests}) != len(tests):
        raise ValidationError(f"{folder.name}: two protected tests of one requirement")
    return {**json.loads((folder / "project.json").read_text()), "manifest": json.loads((folder / "qa-manifest.json").read_text()),
            "protected": {Path(f).stem: (f, text) for f, text in tests.items()}, "solution": read("solution")}


def load_set(root: str | Path) -> dict[str, Any]:
    """{id, version, digest, projects {id: project}}; refuses an empty set, a project that is not listed, missing, altered or not
    marked as a development project, and one with `project_problems`."""
    root = Path(root)
    man = json.loads((root / "set.json").read_text())
    if man.get("purpose") != PURPOSE:
        raise ValidationError(f"{root}: a set of domain projects of this repository is a {PURPOSE} set, not {man.get('purpose')!r}")
    listed, found = man.get("projects") or {}, sorted(p.name for p in root.iterdir() if p.is_dir() or p.is_symlink())
    if not listed or sorted(listed) != found:
        raise ValidationError(f"{root}: the manifest lists {sorted(listed)}, the folder holds {found}")
    projects = {}
    for pid, digest in listed.items():
        if (root / pid).is_symlink() or case_digest(root / pid) != digest:
            raise ValidationError(f"{pid}: the project is not the one version {man['version']} lists")
        pr = load_project(root / pid)
        if pr.get("id") != pid or pr.get("set") != PURPOSE:
            raise ValidationError(f"{pid}: not marked as a {PURPOSE} project of this id")
        if why := project_problems(pr):
            raise ValidationError(f"{pid}: {'; '.join(why)}")
        projects[pid] = {**pr, "digest": digest}
    return {"id": man["id"], "version": man["version"], "digest": record_digest(man), "projects": projects}


def variant(pr: Mapping[str, Any], name: str | None = None) -> dict[str, str]:
    """The files of the reference solution, or of one of its wrong variants."""
    files = dict(pr["solution"])
    if name is not None:
        w = pr["wrong"][name]
        files[w["file"]] = files[w["file"]].replace(w["old"], w["new"])
    return files


if __name__ == "__main__":
    print(json.dumps({p.name: case_digest(p) for p in sorted(Path(sys.argv[1]).iterdir()) if p.is_dir()}, indent=1))
