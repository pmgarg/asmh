"""CR-0137 (PROPOSED, not approved): the data with which a migration, a backup and a way back are rehearsed (FR-RL-06, FR-RL-07; LLD C15 step 5).

It is made here and now. The release that keeps the data runs in the environment of the rehearsal, and is asked for each operation that writes, with the
examples of its own journeys and with variations of them. So the data has the tables and the shape that this release really makes, and no record of a person: nothing
is read from production, whose data the harness never gets. The examples are the project's own test data, and those are admitted by the owner's signed
data statement (`admitted`; CR-0029, CR-0135). Without a statement that holds now, nothing is rehearsed.

Limit: a store that grew over years in production can hold what no example shows. The backup that is made there before each change is for that."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, Unavailable, phase_profile_digest, record_digest, verify_data_statement
from asmh.release import stored_data
from asmh.release.operations import Operation, operations, sitemap, sitemap_path

ROUNDS = 5                                     # each operation that writes is asked for this often
LONG = 300                                     # characters of a text that is long, unlike an example


def admitted(signed: Any, trust: Any, *, project_id: str) -> str:
    """The digest of the owner's signed data statement and what it says of this project's data, in words; refused unless it holds for this project, the phase
    that this code runs as and the profile in force now. Its provenance is public or synthetic: the profile admits nothing else. `trust`: the register of the owner's keys as it is now."""
    body = verify_data_statement(signed, trust, expect={"project_id": project_id, "phase": RUNTIME_PHASE, "phase_profile_digest": phase_profile_digest()})
    return f"{body['provenance']} by the owner's data statement {record_digest(dict(signed))}"


def fill(target: Any, environment: str, release_id: str, runtime: Mapping[str, Any], *, image: str) -> int | None:
    """Has the release store what is made up here; how many records it keeps then. None: it declares no store. A release that declares one and kept nothing was
    not shown with data, so nothing can be rehearsed: Unavailable."""
    if stored_data.store_of(runtime) is None:
        return None
    served = sitemap(target.ask(environment, release_id, [{"path": sitemap_path(runtime)}])["answers"])
    writes = [o for o in operations(runtime, served) if not o.reads and "{" not in o.path]
    if writes:
        target.ask(environment, release_id, [_varied(o, n) for n in range(ROUNDS) for o in writes])
    store = target.export(environment, runtime)
    kept = 0 if store is None else sum(stored_data.rows(store, image=image).values())
    if not kept:
        raise Unavailable(f"{release_id} declares a store, and none of its {len(writes)} operations that write kept a record of the test data: nothing can be rehearsed")
    return kept


def _varied(o: Operation, n: int) -> dict[str, Any]:
    """The first time as the journey has it; then each text a little different, because a product may refuse the same record twice; then the first one
    again and one with long texts, because customers store both, and a migration that drops equal records or cuts a text shows it only there. What the
    product refuses is not stored, and that is its right."""
    def text(v: str) -> str:
        return {0: v, 3: v, 4: (f"{v} " * LONG)[:LONG]}.get(n, f"{v} {n}")
    body = {k: text(v) if isinstance(v, str) else v for k, v in (o.body or {}).items()}
    return {**o.request, **({"body": body} if o.body is not None else {})}


def nobody() -> str:
    """Stands where no data statement was handed over."""
    raise PolicyDenied("no signed data statement of the owner was handed over, so no data is admitted to a rehearsal")


__all__ = ["admitted", "fill", "nobody"]
