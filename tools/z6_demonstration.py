#!/usr/bin/env python3
"""Review 05 IR21: a reproducible demonstration of the private Z6 ingestion path with NON-SECRET synthetic fixtures,
for the independent reviewer or the owner to run themselves (no real sealed package, no network, fresh random keys).

It builds a synthetic held-out package signed by a synthetic author outside any git work tree, then checks, and
prints as JSON, each control: positive ingest by the evaluation service; refusal of the builder, of another service
and of a forged token; refusal of a store inside a git work tree; refusal of a tampered package and of an unlisted
file; refusal of a package that copies public-corpus content; the public loader refusing the ingested SEALED tasks;
and an intact hash chain in the access log that records granted and refused attempts. Exit status 0 only if every
check holds. It demonstrates the code path, not runtime zone isolation (C19.2, later phase)."""
from __future__ import annotations

import copy
import io
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, ValidationError  # noqa: E402
from asmh.evals.corpus import load_task  # noqa: E402
from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, HmacAuthenticator, SetRegistry  # noqa: E402
from asmh.evals.z6 import HoldoutAuthor, Z6Ingestor, build_package  # noqa: E402

SET = "SEALED-DEMO"


def synthetic_task(root: Path, name: str, salt: str) -> None:
    mod = f"synth_{name.replace('-', '_')}"
    t = root / name
    for d in ("instructions", "solution/step-1", "tests/step-1", "start"):
        (t / d).mkdir(parents=True)
    (t / "instructions/step-1.md").write_text(f"Create `{mod}.value()` returning 7 [B1]. {salt}\n")
    (t / "solution/step-1" / f"{mod}.py").write_text(f"def value():\n    return 7  # {salt}\n")
    (t / "tests/step-1/test_v.py").write_text(f"from {mod} import value\n\n\ndef test_v():\n    assert value() == 7\n")
    (t / "tests/tests.toml").write_text('[[test]]\nid = "step-1/test_v.py::test_v"\nstep = 1\nkind = "f2p"\n'
                                        f'behaviours = ["B1"]\n[[expected_missing]]\nstep = 1\nsymbols = ["{mod}"]\n')
    (t / "start/README.md").write_text(f"synthetic {name} {salt}\n")
    (t / "task.toml").write_text(
        f'id = "{name}"\ntitle = "synthetic"\nsetting = "SINGLE_STEP"\nset = "SEALED"\n'
        'scenario_tags = ["GREENFIELD_SAAS"]\nbrownfield = false\nsteps = 1\nproject_metrics = ["BUILD_SUCCESS"]\n'
        '[start]\nkind = "dir"\n[run]\ntimeout_s = 60\npythonpath = ["."]\n')


def _refused(fn) -> str | None:
    try:
        fn()
    except (PolicyDenied, ValidationError) as e:
        return type(e).__name__
    return None


def main() -> int:
    checks: list[dict] = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "holds": bool(ok), "detail": detail})

    with tempfile.TemporaryDirectory(prefix="asmh-z6-demo-") as td:
        tmp = Path(td)
        auth = HmacAuthenticator(os.urandom(32))
        author_key = os.urandom(32)
        store = tmp / "z6-store"
        store.mkdir()
        log = AccessLog(tmp / "z6-access.jsonl")
        reg = SetRegistry(tmp / "sets.sqlite", auth)
        ing = Z6Ingestor(store, log, auth, reg, {"holdout-author": author_key}, ROOT / "evals/corpus")
        src = tmp / "authoring"
        synthetic_task(src, "synth-alpha", os.urandom(4).hex())
        synthetic_task(src, "synth-beta", os.urandom(4).hex())
        author = HoldoutAuthor("holdout-author", author_key)
        pkg = build_package(author, SET, "demo-pkg", src)
        cred = auth.issue(EVALUATION_SERVICE)

        check("builder credential refused", _refused(lambda: ing.ingest(auth.issue("builder"), pkg)))
        check("other service refused", _refused(lambda: ing.ingest(auth.issue("other-service"), pkg)))
        check("forged evaluation-service token refused",
              _refused(lambda: ing.ingest(HmacAuthenticator(os.urandom(32)).issue(EVALUATION_SERVICE), pkg)))
        git_store = ROOT / ".z6-demo-store-inside-repo"
        try:
            git_store.mkdir(exist_ok=True)
            bad = Z6Ingestor(git_store, AccessLog(tmp / "log2.jsonl"), auth, SetRegistry(tmp / "s2.sqlite", auth),
                             {"holdout-author": author_key}, ROOT / "evals/corpus")
            check("store inside a git work tree refused", _refused(lambda: bad.ingest(cred, pkg)))
        finally:
            try:
                git_store.rmdir()
            except OSError:
                pass
        raw = io.BytesIO(pkg)
        with tarfile.open(fileobj=raw) as tf:
            members = [(m, tf.extractfile(m).read() if m.isfile() else None) for m in tf.getmembers()]
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tf:
            tampered = False
            for m, data in members:
                if data is not None and not tampered and m.name.endswith(".py"):
                    data, tampered = data + b"\n# tampered\n", True
                    m = copy.copy(m)
                    m.size = len(data)
                tf.addfile(m, io.BytesIO(data) if data is not None else None)
            extra = tarfile.TarInfo("tasks/synth-alpha/unlisted.txt")
            extra.size = 1
        check("tampered package refused", _refused(lambda: ing.ingest(cred, out.getvalue())))
        out2 = io.BytesIO()
        with tarfile.open(fileobj=out2, mode="w") as tf:
            for m, data in members:
                tf.addfile(m, io.BytesIO(data) if data is not None else None)
            tf.addfile(extra, io.BytesIO(b"x"))
        check("unlisted file refused", _refused(lambda: ing.ingest(cred, out2.getvalue())))
        pub = tmp / "contaminated"
        synthetic_task(pub, "synth-gamma", "c3")
        (pub / "synth-gamma/start/README.md").write_bytes(
            (ROOT / "evals/corpus/rate-limiter/start/README.md").read_bytes())
        check("public-corpus contamination refused",
              _refused(lambda: ing.ingest(cred, build_package(author, "SEALED-DEMO2", "demo-pkg-2", pub))))
        r = ing.ingest(cred, pkg)
        check("evaluation service ingests the signed package",
              r.tasks == ("synth-alpha", "synth-beta") and reg.get(SET).state == "AVAILABLE", f"tasks {r.tasks}")
        check("public loader refuses an ingested SEALED task",
              _refused(lambda: load_task(r.store_dir / "tasks" / "synth-alpha")))
        entries = log.entries()
        check("access log hash chain intact and records refusals",
              log.verify() == [] and any(not e["granted"] for e in entries) and any(e["granted"] for e in entries),
              f"{len(entries)} entries")
    ok = all(c["holds"] for c in checks)
    print(json.dumps({"demonstration": "Z6 ingestion, synthetic fixtures", "all_hold": ok, "checks": checks}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
