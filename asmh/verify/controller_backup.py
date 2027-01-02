"""What a copy of the verification controller's directory holds, by opening it with the service's own code (NFR-PR-07; the owner's try-out of
the backup away from the computer, asmh.evals.service_backup). `state` is a copy: periods and orders that the ledger names as unfinished
are finished in it."""
from __future__ import annotations

import os
from pathlib import Path


def kept_tests(state: Path, seal_key: Path) -> dict[str, int]:
    from asmh.core.api import Unavailable
    from asmh.verify import controller_orders as orders
    from asmh.verify import controller_retention as retention
    from asmh.verify.controller_service import ControllerService, now_iso
    from asmh.verify.protected_persist import persistent_protected_store, store_path
    service = ControllerService({"state": os.fspath(state), "seal_key_file": os.fspath(seal_key)}, uid=os.geteuid(), open_signer=None, executor=None,
                                serve=False)
    out = {"projects": 0, "protected_tests": 0, "records": 0, "withheld": 0}
    named = {p.name.split(".")[0] for d in ("stores", "ledger", "log", "qa") for p in (state / d).iterdir()}
    for project in sorted(named):
        out["projects"] += 1
        if orders.prepare(service, project) is not None:             # revoked or shredded: nothing of it may be opened
            out["withheld"] += 1
            continue
        retention.prepare(service, project)
        if not service.entries(project):
            raise Unavailable(f"files of {project} are there, but no ledger")
        service.begin(project)
        if store_path(service.stores, project).exists():
            store = persistent_protected_store(service.stores, project, now_iso, seal_key=service.seal_key, cipher=service.cipher,
                                               operator_allowed=lambda _p: False)
            out["protected_tests"] += len(store._tests)
        out["records"] += sum(1 for log in (service.details, service.qa) for _ in log.read(project))
    return out


__all__ = ["kept_tests"]
