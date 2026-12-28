"""AT-FR-RL-06, CR-0133 and CR-0137 (both PROPOSED): the very product, runtime manifest and design of the whole-release test (tests/dev/path_world.py) go through
the checks that begin after staging, in one minute. The long test meets them only after eight. Real: the build, the containers and the rehearsal. STAND-INS: the
design is that of the scripted agents and is taken as approved; the owner's data statement is named and not signed; who signs is not looked at here."""
from __future__ import annotations

import json
from types import SimpleNamespace


from asmh.core.api import record_digest
from asmh.release.api import DATA_CHECKS, Revision, StagingController
from asmh.release.staging import BACKUP_RESTORE
from asmh.release.targets import ContainerTarget
from tests.dev import path_world as PW
from tests.dev import release_world as W
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as TPC
from tests.dev.release_run import BUNDLE, RULE, stamp

CRITERIA = {"req_01J00000000000000000000000.AC1": "/add", "req_01J00000000000000000000000.AC2": "/health", "req_01J00000000000000000000000.AC3": None}


def interfaces():
    """As IF._by_operation and path_world.design make them, for a sum, a health answer and the installer."""
    base = json.loads((IF.ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    store = SimpleNamespace(read=lambda: _Read({"requirement": [SimpleNamespace(state="APPROVED", data={"acceptance_criteria": [
        {"id": c, "when": f"a client sends GET {path}" if path else "install.sh is run"} for c, path in CRITERIA.items()]})]}))
    base["interfaces"][0] |= {"id": "IF-ADD", "kind": "API_OPERATION", "realises": list(CRITERIA), "signature": {"operation": "GET /add"}}
    found = IF._by_operation(SimpleNamespace(store=store, cp=SimpleNamespace(design_compiler=object())), base)["interfaces"]
    assert [(i["id"], i["kind"]) for i in found] == [("IF-ADD", "API_OPERATION"), ("IF-HEALTH", "API_OPERATION"), ("IF-SCRIPTS", "CLI_COMMAND")]
    return found


class _Read:
    def __init__(self, rows):
        self.projections = SimpleNamespace(list=lambda kind: rows[kind])

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


@W.needs_build
def test_the_product_of_the_whole_release_passes_what_begins_after_staging(tmp_path):
    world = W.Zones(tmp_path / "zones", W.Product(tmp_path / "zones"))
    runtime = PW.bound(IF.trial_manifest(CRITERIA))
    parts = {**TPC.FIRST, **PW.BY_HAND, **PW.SECURITY}
    for part in TPC.GOOD.values():
        parts |= part
    commit = world.product.commit("whole", files=parts)
    got = world.service.build(world.product.composition(commit, 1), runtime)
    (a,) = got.artifacts
    m = {"release_id": "rel_whole", "project_id": W.PROJECT, "source_commit": got.source_commit, "source_tree": got.source_tree, "changes_data": True,
         "requirement_versions": [], "artifacts": [{"name": a.name, "digest": a.digest}]}
    file = world.service.file(a.digest)
    target = ContainerTarget(tmp_path / "target", W.PROJECT, file=lambda _d: file)
    design = {"digest": record_digest({"interfaces": interfaces()}), "interfaces": interfaces()}
    try:
        target.apply("STAGING", Revision("int_whole", "rel_whole", (a.digest,), 100))
        producer = SimpleNamespace(produce=lambda r: r)
        said = {r["test_suite"]["suite_id"].removeprefix("asmh-staging/"): r["result"] for r in StagingController(
            target, producer=producer, policy_bundle=BUNDLE, clock=stamp, rule=RULE, admitted=lambda: "stand-in", design=lambda: design).run(m, file)}
        assert set(DATA_CHECKS) <= set(said) and {r["outcome"] for r in said.values()} == {"PASS"}, said
        assert '"previous_file":null' in said["rollback_rehearsal"]["details"] and design["digest"] in said[BACKUP_RESTORE]["details"]
    finally:
        target.remove()
        world.close()
