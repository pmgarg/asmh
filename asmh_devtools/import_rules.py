"""LLD-0.1 import rule as an import-linter contract (S0.1.1, NFR-MT-01).

Rule (LLD-0.1): a module may import only `schemas`, `core` interfaces, and the public interface
(`<module>/api.py`) of another module.  This contract applies the rule to every top-level subpackage of the
root package, so a module added later is covered without editing the configuration.

Interpretation recorded for review (no design change):
  * "core interfaces" = `<root>.core.api` and the leaf package `<root>.core.interfaces` (typed errors,
    identifiers, digests of LLD-0.2/0.3) that every module needs and that imports nothing else from the root.
  * Importing a sibling package itself (`<root>.sched`, i.e. its __init__) is not importing its api.py and is
    forbidden, as is importing the root package.
  * The leaf modules (`<root>.core.interfaces`, `<root>.schemas`) may import only `<root>.core.interfaces`,
    so the shared layer cannot depend on any component (prevents cycles through the common layer).
"""
from __future__ import annotations

import grimp
from importlinter import Contract, ContractCheck, fields, output


class ApiOnlyContract(Contract):
    type_name = "api_only"

    root = fields.StringField()
    shared = fields.ListField(subfield=fields.StringField())          # e.g. schemas: whole package importable
    core_interfaces = fields.ListField(subfield=fields.StringField())  # e.g. core.api, core.interfaces
    leaves = fields.ListField(subfield=fields.StringField())           # e.g. core.interfaces, schemas

    def _top(self, module: str) -> str | None:
        parts = module.split(".")
        return parts[1] if len(parts) > 1 and parts[0] == self.root else None

    @staticmethod
    def _within(module: str, prefix: str) -> bool:
        return module == prefix or module.startswith(prefix + ".")

    def violations(self, graph: grimp.ImportGraph) -> list[tuple[str, str, int, str]]:
        root = self.root
        shared = [f"{root}.{s}" for s in self.shared]
        core_if = [f"{root}.{s}" for s in self.core_interfaces]
        leaves = [f"{root}.{s}" for s in self.leaves]
        found = []
        for importer in sorted(graph.modules):
            if not self._within(importer, root):
                continue
            for imported in sorted(graph.find_modules_directly_imported_by(importer)):
                if not self._within(imported, root):
                    continue
                details = graph.get_import_details(importer=importer, imported=imported)
                line = details[0]["line_number"] if details else 0
                leaf = next((l for l in leaves if self._within(importer, l)), None)
                if leaf is not None:
                    if not (self._within(imported, leaf) or any(self._within(imported, c) for c in core_if if c.endswith(".interfaces"))):
                        found.append((importer, imported, line, f"shared leaf {leaf} may import only core interfaces"))
                    continue
                if importer == root:
                    continue  # the root package __init__ only names the package
                src, dst = self._top(importer), self._top(imported)
                if dst is None:
                    found.append((importer, imported, line, "imports the root package instead of a module api"))
                    continue
                if src == dst:
                    continue
                if any(self._within(imported, s) for s in shared):
                    continue
                if any(self._within(imported, c) for c in core_if):
                    continue
                if imported == f"{root}.{dst}.api":
                    continue
                found.append((importer, imported, line, f"may import only {root}.{dst}.api, not {imported}"))
        return found

    def check(self, graph: grimp.ImportGraph, verbose: bool) -> ContractCheck:
        v = self.violations(graph)
        return ContractCheck(kept=not v, metadata={"violations": v})

    def render_broken_contract(self, check: ContractCheck) -> None:
        for importer, imported, line, why in check.metadata["violations"]:
            output.print_error(f"{importer} -> {imported} (l.{line}): {why}", bold=False)
        output.new_line()
