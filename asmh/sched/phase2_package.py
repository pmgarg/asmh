"""The generated product repository package on the plane (S2.7.7; FR-DT-08; LLD C18.7).

One controller step per round generates the package (asmh.thread.product_package) from committed thread entities:
APPROVED requirements, accepted ADRs, the current design's interfaces, ACCEPTED constraints, the layering rules in force
and the product's build configuration, at the latest integrated commit. It is committed on top of that commit to the
controller's own branch `asmh/product-package`; nothing here changes the protected branch (a package reaches it only by
the normal reviewed merge).

Hand edits: package files at the integrated commit, and files on the package branch if somebody else moved it, are
compared by the digest in their header. An edit becomes one `package_change_proposal` record (path, commit, content,
the source entities) and an ask to the owner; it is never accepted as a source and never lost.

Protected: the protected store's handles, references and body digests must not appear (the generator refuses). No
protected store, or no integrated commit: no package.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from asmh.core.api import workdirs
from asmh.arch.api import current_design_record, rule_spec_problems
from asmh.core.api import PolicyDenied, ReadView, bytes_digest, record_digest, thaw
from asmh.sched.design_stage import compilation_of
from asmh.sched.phase2_constraints import VERIFIER, derived
from asmh.thread.api import product_package

BRANCH = "asmh/product-package"
RECORD, PROPOSAL = "product_package", "package_change_proposal"
MAX_CONTENT = 65536


class PackageControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.ports: dict[str, dict[str, Any]] = {}

    def attach(self, project_id: str, **ports: Any) -> None:
        self.ports[project_id] = ports

    # ------------------------------------------------------------------------------------------- sources
    def sources(self, view: Any, project_id: str) -> product_package.Sources:
        prj = view.projection("project", project_id)
        reqs = [thaw(p.data) for p in view.projections("requirement") if p.data.get("project_id") == project_id
                and p.state == "APPROVED" and not p.data.get("stale")]
        reqs = [{**{k: r[k] for k in ("id", "title", "statement", "priority", "data_class") if k in r},
                 "version": r.get("version", 1),
                 "criteria": [{"id": c["id"], "text": c.get("text") or " ".join(
                     f"{k} {c[k]}" for k in ("given", "when", "then") if c.get(k))} for c in r.get("acceptance_criteria") or []]}
                for r in reqs]
        adrs, specs, _ = self.cp.phase2.gates.rules(view, project_id)
        for a in adrs:                                        # K5: the chosen option's pros and cons say why and at what cost
            opt = next((o for o in a.get("options") or [] if o.get("name") == a.get("choice")), {})
            a.update(decision="\n".join([str(a.get("choice")), *(f"- {x}" for x in opt.get("pros") or [])]),
                     consequences="\n".join(f"- {x}" for x in [*(opt.get("cons") or []),
                                                               *(a.get("unresolved_limitations") or [])]) or "(none recorded)")
        rec = current_design_record(view, project_id)
        comp, _ = compilation_of(rec)
        cons = []
        for p in view.projections("record:constraint"):
            if p.data.get("project_id") == project_id:
                cons += [e["constraint"] for e in thaw(p.data).get("versions", {}).values() if e["status"] == "ACCEPTED"]
        bounds = []
        for a in adrs:
            for c in a.get("checks") or []:
                rule = specs.get(str(c.get("ref"))) if c.get("kind") == "LAYERING" else None
                layers = None if rule is None or rule_spec_problems("LAYERING", rule) else rule["layers"]    # a malformed one: ARC-1 names it
                for i, lay in enumerate(layers or []):
                    bounds.append({"id": f"{a['id']}:{lay['name']}", "version": a["version"],
                                   "module": ", ".join(lay["modules"]),
                                   "may_import": sorted({m for x in layers[i:] for m in x["modules"]})})
        product = (self.ports[project_id].get("product_of") or (lambda _p: None))(project_id) or {}
        cmds = {k.removesuffix("_command"): " ".join(map(str, product[k])) for k in ("build_command", "service_command")
                if product.get(k)}
        return product_package.Sources(
            project={"id": project_id, "name": prj.data.get("name") or project_id,
                     "purpose": prj.data.get("goal") or prj.data.get("purpose") or ""},
            requirements=reqs, decisions=adrs, contracts=list((comp or {}).get("interfaces") or []),
            boundaries=bounds, constraints=cons,
            build_and_test={"id": "product-configuration", "version": 1, "commands": cmds} if cmds else {},
            protected_paths=self.cp.phase2.protected_paths)

    def protected(self, project_id: str) -> product_package.ProtectedSet | None:
        store = self.cp.protected_store_of(project_id) if self.cp.protected_store_of else None
        if store is None:
            return None
        inv = store.inventory(VERIFIER, purpose="product package export scan")
        return product_package.ProtectedSet(
            ids=frozenset({i["handle"] for i in inv} | {store.reference(i["handle"]) for i in inv}),
            digests=frozenset(i["file_digest"] for i in inv))

    # ------------------------------------------------------------------------------------------- one round
    def step(self, project_id: str) -> list[dict]:
        ports = self.ports.get(project_id)
        if ports is None or (host := ports.get("host")) is None:
            return []
        rid = derived("art", RECORD, project_id)
        with self.cp.store.read() as u:
            view = ReadView(u)
            base = self.cp.phase2.trace._baseline(view, project_id)
            prior = view.projection(f"record:{RECORD}", rid)
            src = self.sources(view, project_id) if base is not None else None
        if base is None or (prot := self.protected(project_id)) is None:
            return []
        out: list[dict] = []
        head = host.head(BRANCH)
        disk = self.cp.phase2.files(host, base["tree"])
        try:
            own = product_package.own_files(disk)                      # the product's own README stays in the package branch too
            files = {p: t for p, t in product_package.generate(src, prot).items() if p not in own}
            state = product_package.check({p: t for p, t in disk.items()}, src, prot)
        except PolicyDenied as e:                                   # protected material in an authoritative entity
            return self._refused(project_id, "product-package", str(e)[:300])
        self.cp.waits.settle(project_id, "product-package")
        for x in state["proposals"]:
            out += self._propose(project_id, base["commit"], x, disk[x["path"]])
        recorded = prior.data.get("commit") if prior is not None else None
        if head is not None and head != recorded:                       # somebody else committed to the package branch
            theirs = self._read(host, head)
            for x in product_package.check(theirs, src, prot, own=())["proposals"]:       # an own README as on the base is no difference below
                if disk.get(x["path"]) != theirs[x["path"]]:
                    out += self._propose(project_id, head, x, theirs[x["path"]])
        digest = record_digest({"files": {p: bytes_digest(t.encode()) for p, t in files.items()}, "base": base["commit"]})
        if head is not None and head == recorded and prior.data.get("digest") == digest:
            return out
        if clash := self._clashes(host, base["tree"], files):       # the product's own files are never replaced (V-P2-04)
            return [*out, *self._refused(project_id, "product-package-paths", (
                f"the generated product package cannot be written: the product has {', '.join(clash)[:200]} where the package needs "
                "a folder or a file of that name. Rename it in the product; until then this project has no current package"))]
        self.cp.waits.settle(project_id, "product-package-paths")
        commit = self._commit(host, base["commit"], files)
        host.update_branch(BRANCH, commit, head or "0" * 40)
        v = prior.version if prior is not None else 0
        self.cp.engine.put_record(RECORD, rid, {
            "project_id": project_id, "commit": commit, "base": base["commit"], "digest": digest, "branch": BRANCH,
            "files": {p: bytes_digest(t.encode()) for p, t in files.items()},
            "stale": state["stale"], "missing": state["missing"], "extra": state["extra"]},
            project_id=project_id, actor=VERIFIER, idempotency_key=f"package:{v + 1}:{commit}", expected_version=v)
        return [*out, {"action": "PACKAGE", "commit": commit, "files": len(files)}]

    def _refused(self, project_id: str, key: str, reason: str) -> list[dict]:
        """The owner is told once why there is no package; the same standing reason is no new action of a later round."""
        asked = self.cp.waits.escalate(project_id, key, reason, hold=False)["action"]
        return [{"action": "PACKAGE_REFUSED", "reason": reason}] if asked in ("WAIT_ESCALATED", "ESCALATION_REASKED") else []

    @staticmethod
    def _clashes(host: Any, tree: str, files: Mapping[str, str]) -> list[str]:
        """The product's entries that stand in the way: something other than a folder where a package path has a folder, or a folder
        where it has a file."""
        folders = {str(d) for p in files for d in PurePosixPath(p).parents} - {"."}
        found = []
        for row in host._git("ls-tree", "-r", "-t", "-z", tree).stdout.split("\0"):
            meta, _, path = row.partition("\t")
            kind = meta.split(" ")[1] if path else ""
            if (path in folders and kind != "tree") or (path in files and kind != "blob"):
                found.append(f"{'a folder' if kind == 'tree' else 'a file'} {path!r}")
        return found

    def _propose(self, project_id: str, commit: str, x: Mapping[str, Any], text: str) -> list[dict]:
        rid = derived("art", PROPOSAL, project_id, x["path"], x["content_digest"])
        with self.cp.store.read() as u:
            if u.projections.get(f"record:{PROPOSAL}", rid) is not None:
                return []
        self.cp.engine.put_record(PROPOSAL, rid, {
            "project_id": project_id, "path": x["path"], "kind": x["kind"], "commit": commit, "status": "PROPOSED",
            "content_digest": x["content_digest"], "content": text[:MAX_CONTENT], "truncated": len(text) > MAX_CONTENT,
            "sources": x["sources"]}, project_id=project_id, actor=VERIFIER,
            idempotency_key=f"package-edit:{rid}", expected_version=0)
        self.cp.waits.escalate(project_id, f"package-edit:{rid}", f"{x['path']} of the generated package was edited by "
                               "hand: change its source entities or drop the edit",
                               details={"proposal": rid, "path": x["path"], "commit": commit}, hold=False)
        return [{"action": "PACKAGE_HAND_EDIT", "path": x["path"], "proposal": rid}]

    def _read(self, host: Any, commit: str) -> dict[str, str]:
        return self.cp.phase2.files(host, host.tree_of(commit))

    @staticmethod
    def _commit(host: Any, base: str, files: Mapping[str, str]) -> str:
        """The base tree with the package files, through a private index (no work tree, no hooks)."""
        with workdirs.held("pkg") as d:
            env = {"GIT_INDEX_FILE": os.path.join(d, "index")}
            host._git("read-tree", host.tree_of(base), env=env)
            for p, t in sorted(files.items()):
                (Path(d) / "blob").write_text(t, encoding="utf-8")
                blob = host._git("hash-object", "-w", "--no-filters", "--", str(Path(d) / "blob")).stdout.strip()
                host._git("update-index", "--add", "--cacheinfo", f"100644,{blob},{p}", env=env)
            tree = host._git("write-tree", env=env).stdout.strip()
        return host.commit_tree(tree, [base], f"Generated product package of {base[:12]}")


__all__ = ["BRANCH", "PROPOSAL", "PackageControl", "RECORD"]
