"""S4.2.1: level 5 checks of a release in staging: smoke, recovery, rollback rehearsal, and with data the migration (FR-RL-06, FR-RL-07).

`StagingController` is the part that runs in the verification controller: it runs the checks and signs what it saw itself. The caller names
the release and hands over its file and that of the release that serves production; the file must have the digest, and its own description
names the commit, so a caller cannot have a check of one thing signed as a check of another.

* smoke: exactly this file runs behind the staging door, alone, and answers every health question;
* recovery: its processes are killed; it must answer again by itself, with everything it had stored;
* rollback_rehearsal: in an environment made for it, the serving release runs, the new one takes over as in production (5, 25, 100 percent),
  and the serving one is brought back: it must be healthy, alone, the same file, and the stored data complete;
* migration, backup_restore, reconciliation (a release that changes stored data): the same run, over test data that the serving release stored in that
  environment (asmh.release.rehearsal_data): the new release starts on it, every old row is still there with its old values, and a backup taken
  afterwards can be restored and read. Production's stored data is not read: no record of a customer comes here (CR-0137);
* privacy (the same releases): every column that is in the store after that run is stated to hold personal data or not, and personal data
  has its rules and a deletion test that passed (asmh.release.data_checks).

A release that is said to change no stored data and does change its tables or columns fails its rehearsal.

What a check could not establish is UNVERIFIABLE and what it saw go wrong is FAIL; neither passes. The data of a rehearsal ends with its environment, which has
REHEARSAL_LIMIT_S to live; that nothing of it is left is looked up, and what a killed process left goes before the next one begins."""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, ValidationError, bytes_digest, canonical_json, new_id, record_digest, workdirs
from asmh.release import bundle, cleanup, data_checks, health, operations, rehearsal_data, router, stateless, stored_data, targets
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS, LEVEL5_SUITE, level5_records
from asmh.release.health import HEALTHY, UNKNOWN, HealthRule, HealthWatch
from asmh.release.model import PRODUCTION, STAGING, manifest_record, signer
from asmh.release.targets import CANARY_PERCENT, FULL_STAGES, ContainerTarget, Revision

SMOKE, RECOVERY, ROLLBACK_REHEARSAL = LEVEL5_CHECKS
MIGRATION, BACKUP_RESTORE, RECONCILIATION, PRIVACY = DATA_CHECKS
VERIFIER = "asmh-verification-controller"
RECOVERY_LIMIT_S = 60
REHEARSAL_LIMIT_S = 1800


class CheckFailed(AsmhError):
    """The check ran and the release did not pass it."""


@dataclass(frozen=True)
class Checked:
    check: str
    outcome: str                               # PASS | FAIL | UNVERIFIABLE
    said: str
    measured: Mapping[str, Any] = field(default_factory=dict)


def level5_suites() -> dict[str, str]:
    """{suite id: digest} of the checks as this code runs them, for the versions in force (CurrentVersions.suites)."""
    code = {Path(m.__file__).name: bytes_digest(Path(m.__file__).read_bytes())
            for m in (targets, router, health, operations, stored_data, stateless, rehearsal_data, cleanup, data_checks)}
    code |= {f: bytes_digest(Path(__file__).with_name(f).read_bytes()) for f in (Path(__file__).name, "staging_access.py", "staging_data.py", "staging_look.py")}
    return {LEVEL5_SUITE + c: record_digest({"check": c, "code": code}) for c in (*LEVEL5_CHECKS, *DATA_CHECKS)}


def staging_environment(target: ContainerTarget) -> str:
    """The digest of the environment in force for those suites (CurrentVersions.suite_environments)."""
    return record_digest(target.identity())


class StagingController:
    """`producer`: the controller's own signing session (asmh.thread.api.EvidenceProducer). `policy_bundle`: {"version", "digest"} in force.
    `records`: the controller's own evidence verifier (asmh.release.statements.BuildRecords), for the evidence of deletion tests.
    `admitted()`: by which signed data statement test data may be used now, in words; it refuses where there is none."""

    def __init__(self, target: ContainerTarget, *, producer: Any, policy_bundle: Mapping[str, str], clock: Callable[[], str], records: Any = None, version: str = "1",
                 rule: HealthRule = HealthRule(), admitted: Callable[[], str] = rehearsal_data.nobody, design: Callable[[], Mapping[str, Any] | None] = lambda: None):
        """`design()`: {"digest", "interfaces"} of the approved design in force; without it a product that declares no store passes no backup check."""
        self.records, self.admitted, self.design = records, admitted, design
        self.target, self.producer, self.policy_bundle, self.clock, self.version, self.rule = target, producer, dict(policy_bundle), clock, version, rule

    def run(self, manifest: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None = None,
            stated: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        """Runs every due check and signs one level 5 record of each, whatever its outcome. `stated`: {"datasets": what persons state,
        "evidence": the signed envelopes of the deletion tests they name}."""
        sign = signer(self.producer).produce                    # before anything is tried
        self._about(manifest, file)
        if previous is not None:
            self._about(*previous)
        return [sign(self._record(manifest, c)) for c in self.checks(manifest, file, previous, stated)]

    def checks(self, manifest: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None = None,
               stated: Mapping[str, Any] | None = None) -> list[Checked]:
        return [self._checked(SMOKE, lambda: self._smoke(manifest)), self._checked(RECOVERY, lambda: self._recovery(manifest)),
                *self._rehearsal_of(manifest, file, previous, stated or {})]

    def _rehearsal_of(self, manifest: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None, stated: Mapping[str, Any]) -> list[Checked]:
        """The way back and what is due of the data, all of one run."""
        out, found = [], dict[str, Any]()
        due = [ROLLBACK_REHEARSAL, *(DATA_CHECKS if manifest["changes_data"] is not False else ())]
        whole = self._checked(ROLLBACK_REHEARSAL, lambda: self._rehearsal(manifest, file, previous, found, stated))
        for c in due:
            seen = found.get(c)
            out.append(whole if c == ROLLBACK_REHEARSAL else seen if isinstance(seen, Checked) else
                       Checked(c, "UNVERIFIABLE", f"the rehearsal did not get this far: {whole.said}"[:900]))
        return out

    # ------------------------------------------------------------------------------------------------ the checks
    def _smoke(self, m: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        now = self.target.running(STAGING)
        if [(r.release_id, list(r.digests), r.percent) for r in now] != [(m["release_id"], [a["digest"] for a in m["artifacts"]], 100)]:
            raise CheckFailed(f"staging does not run exactly this release file: {[(r.release_id, r.digests, r.percent) for r in now]}")
        return self._healthy(self.target, m["release_id"], STAGING)

    def _recovery(self, m: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        rid, runtime = m["release_id"], self.target.runtime(m["artifacts"][0]["digest"])
        before, restarts, t0 = self.target.export(STAGING, runtime), self.target.restarts(STAGING, rid), time.monotonic()
        self.target.crash(STAGING, rid)
        ready = (runtime.get("readiness") or {}).get("ready_path", "/ready")
        while True:
            again = self.target.restarts(STAGING, rid) > restarts
            if again and self.target.ask(STAGING, rid, [{"path": ready, "timeout": 2}])["answers"][0]["code"] == 200:
                break
            if time.monotonic() - t0 > RECOVERY_LIMIT_S:
                raise CheckFailed(f"it does not answer {RECOVERY_LIMIT_S} s after its processes were killed")
            time.sleep(0.2)
        took = round(time.monotonic() - t0, 1)
        measured: dict[str, Any] = {"seconds": took}
        if before is not None:
            measured["stored"] = self._same(before, self.target.export(STAGING, runtime), "the crash")
        said, more = self._healthy(self.target, rid, STAGING)
        return f"answered again after {took} s; {said}", {**measured, **more}

    def _rehearsal(self, m: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None, found: dict[str, Any],
                   stated: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        files = {m["artifacts"][0]["digest"]: file, **({previous[0]["artifacts"][0]["digest"]: previous[1]} if previous else {})}
        runtime = json.loads(_member(file, bundle.RUNTIME))
        if previous is not None:
            was, now = (stored_data.store_of(r) for r in (json.loads(_member(previous[1], bundle.RUNTIME)), runtime))
            if was is not None and (now is None or os.path.basename(was) != os.path.basename(now)):                                   # it would start empty beside the customers' data, and every check of the data would pass
                raise CheckFailed(f"the release before stores its data in {was} and this one in {now or 'no file'}: what is stored would be left behind")
        said = self.admitted()                                                   # before anything is made
        cleanup.killed_ones()
        with workdirs.held("release-rehearsal") as d:
            place = ContainerTarget(Path(d) / "target", m["project_id"], file=files.__getitem__, image=self.target.image, passing=True)
            try:
                with cleanup.gone_after(place, REHEARSAL_LIMIT_S):
                    return self._rehearsed(place, m, previous, runtime, found, stated, said)
            except cleanup.NotKept:
                found.clear()
                raise

    def _rehearsed(self, place: ContainerTarget, m: Mapping[str, Any], previous: tuple[Mapping[str, Any], bytes] | None, runtime: Mapping[str, Any], found: dict[str, Any],
                   stated: Mapping[str, Any], admitted: str) -> tuple[str, dict[str, Any]]:
        def rev(of: Mapping[str, Any], key: str, percent: int) -> Revision:
            return Revision(key, of["release_id"], tuple(a["digest"] for a in of["artifacts"]), percent)

        def filled(of: Mapping[str, Any], how: Mapping[str, Any]) -> int | None:
            return rehearsal_data.fill(place, PRODUCTION, of["release_id"], how, image=self.target.image)
        old, start, kept = None if previous is None else previous[0], None, None
        if previous is not None:
            place.apply(PRODUCTION, rev(previous[0], "before", 100))
            before = json.loads(_member(previous[1], bundle.RUNTIME))
            kept, start = filled(previous[0], before), place.export(PRODUCTION, before)
        for percent in (CANARY_PERCENT, *FULL_STAGES):
            place.apply(PRODUCTION, rev(m, f"new-{percent}", percent))
        self._healthy(place, m["release_id"], PRODUCTION)
        whence = f"{kept} records of test data, stored by {previous[0]['release_id']}; {admitted}" if previous is not None and kept else _no_data(runtime)
        said, was = f"the release started on {whence}", {"previous": old and old["release_id"], "previous_file": old and old["artifacts"][0]["digest"]}
        found[MIGRATION] = Checked(MIGRATION, "PASS", said, was)
        found[RECONCILIATION] = self._checked(RECONCILIATION, lambda: self._reconciled(start, place.export(PRODUCTION, runtime), runtime))
        if m["changes_data"] is not False:
            found[BACKUP_RESTORE] = self._checked(BACKUP_RESTORE, lambda: self._restored(place, m["release_id"], runtime, lambda: kept or filled(m, runtime)))
        found[PRIVACY] = self._checked(PRIVACY, lambda: self._privacy(m, place.export(PRODUCTION, runtime), stated))
        if m["changes_data"] is False:
            self._unchanged(start, place.export(PRODUCTION, runtime))
        t0 = time.monotonic()
        if old is None:
            place.clear(PRODUCTION, "back")
            if place.running(PRODUCTION):
                raise CheckFailed("something still runs after the first release was taken back")
            return "there is no release before this one: it was taken back and nothing serves, as before", was
        place.apply(PRODUCTION, rev(old, "back", 100))
        took = round(time.monotonic() - t0, 1)
        now = [(r.release_id, list(r.digests), r.percent) for r in place.running(PRODUCTION)]
        if now != [(old["release_id"], [a["digest"] for a in old["artifacts"]], 100)]:
            raise CheckFailed(f"after the rollback this runs: {now}")
        said, measured = self._healthy(place, old["release_id"], PRODUCTION)
        if start is not None:
            measured["stored"] = self._same(start, place.export(PRODUCTION, runtime), "the rollback")
        return f"{old['release_id']} served again after {took} s; {said}", {**measured, "seconds": took, **was}

    def _reconciled(self, before: bytes | None, after: bytes | None, runtime: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        if before is None:
            return f"before this release there was {_no_data(runtime)}", {"tables": {}}
        got = self._same(before, after, "the new release started")
        return "every row that was stored is there with its values", got

    def _privacy(self, m: Mapping[str, Any], store: bytes | None, stated: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        columns = {} if store is None else stored_data.columns(store, image=self.target.image)
        shown = [self.records.verify_evidence(e) for e in stated.get("evidence") or ()]
        mine = [v.record for v in shown if v.key_project == m["project_id"] and v.record["project_id"] == m["project_id"]]
        why = data_checks.privacy_refusal(columns, stated.get("datasets") or [], data_checks.deletion_tested(mine, m))
        if why is not None:
            raise CheckFailed(why)
        return f"{sum(map(len, columns.values()))} columns are stated, and personal data has its rules and deletion tests", {
            "columns": record_digest(columns), "datasets": record_digest({"datasets": stated.get("datasets") or []})}

    def _unchanged(self, before: bytes | None, after: bytes | None) -> None:
        was, now = ({} if x is None else stored_data.columns(x, image=self.target.image) for x in (before, after))
        if was != now and before is not None:
            raise CheckFailed(f"the release is said to change no stored data, and its tables change from {was} to {now}"[:600])

    def _restored(self, place: ContainerTarget, release_id: str, runtime: Mapping[str, Any], fill: Callable[[], Any]) -> tuple[str, dict[str, Any]]:
        if stored_data.store_of(runtime) is None:                                # the manifest alone shows nothing (CR-0133): the approved design and a look do, or it stays open
            seen = stateless.look(place, PRODUCTION, release_id, runtime, self.design())
            return f"there is nothing to back up: the approved design {seen['design']} says that the product keeps nothing, and that was seen", {"nothing": seen}
        fill()
        backup = place.export(PRODUCTION, runtime)
        if backup is None:
            raise ValidationError("nothing was stored, so no backup was looked at")
        place.load(STAGING, runtime, backup)                                     # an empty environment beside the rehearsed one
        got = self._same(backup, place.export(STAGING, runtime), "the restore")
        return f"a backup of {len(backup)} bytes was restored and is complete", {"backup": bytes_digest(backup), **got}

    def _same(self, before: bytes, after: bytes | None, what: str) -> dict[str, Any]:
        if after is None:
            raise CheckFailed(f"after {what} nothing is stored any more")
        got = stored_data.compared(before, after, image=self.target.image)
        if got["why"]:
            raise CheckFailed(f"after {what}: {'; '.join(got['why'])}")
        return {"tables": got["tables"], "new_tables": got["new_tables"]}

    def _healthy(self, target: ContainerTarget, release_id: str, environment: str) -> tuple[str, dict[str, Any]]:
        r = HealthWatch(None, target, rule=self.rule).read(release_id, environment)
        if r.verdict == UNKNOWN:
            raise ValidationError(r.reason)
        if r.verdict != HEALTHY:
            raise CheckFailed(r.reason)
        return r.reason, {"slowest_ms": r.slowest_ms, "asked": r.asked}

    @staticmethod
    def _checked(check: str, run: Callable[[], tuple[str, dict[str, Any]]]) -> Checked:
        try:
            return Checked(check, "PASS", *run())
        except (CheckFailed, targets.DeployFailed) as e:
            return Checked(check, "FAIL", str(e)[:900])
        except (AsmhError, OSError, ValueError, KeyError, StopIteration) as e:
            return Checked(check, "UNVERIFIABLE", f"it could not be established: {type(e).__name__}: {e}"[:900])

    # ------------------------------------------------------------------------------------------------ the record
    @staticmethod
    def _about(manifest: Mapping[str, Any], file: bytes) -> None:
        about = json.loads(_member(file, bundle.ABOUT))
        said = (manifest["project_id"], manifest["source_commit"], manifest["source_tree"], [a["digest"] for a in manifest["artifacts"]])
        if said != (about["project_id"], about["source_commit"], about["source_tree"], [bytes_digest(file)]):
            raise ValidationError("the release file is of another project, commit or digest than the manifest says")

    def _record(self, m: Mapping[str, Any], c: Checked) -> dict[str, Any]:
        log = canonical_json({"check": c.check, "outcome": c.outcome, "said": c.said, "measured": dict(c.measured)})
        return {"id": new_id("evd"), "version": 1, "project_id": m["project_id"], "data_class": "EVIDENCE_AUDIT", "created_at": self.clock(),
                "created_by": {"id": VERIFIER, "kind": "service"}, "scope": "STAGING_LEVEL5",
                "subject": {"source_commit": m["source_commit"], "artifact_digests": [a["digest"] for a in m["artifacts"]]},
                "test_suite": {"tier": 2, "suite_id": LEVEL5_SUITE + c.check, "digest": level5_suites()[LEVEL5_SUITE + c.check]},
                "environment_digest": staging_environment(self.target), "policy_bundle": self.policy_bundle,
                "verifier": {"kind": "service", "identity": VERIFIER, "version": self.version}, "execution_profile": "staging", "level": 5,
                "result": {"outcome": c.outcome, "details": log.decode()[:2000], "logs_digest": bytes_digest(log), "gaps": []},
                "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


class ServiceStaging:
    """Stands at `StagingChecks.controller` where the verification controller is a service of its own (CR-0137, proposed): it sees staging itself, signs what
    it saw and has it stored (asmh/verify/controller_release_data.py, controller_release_staging.py). `publish`: as for ServiceJudge; `envelope(ref)`: the
    plane's store of signed statements; `admission()`: the owner's signed data statement, which the service checks itself."""

    def __init__(self, publish: Callable[..., Mapping[str, Any]], *, envelope: Callable[[str], Mapping[str, Any]], admission: Callable[[], Mapping[str, Any]]):
        self.publish, self.envelope, self.admission = publish, envelope, admission

    def run(self, manifest: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None = None,
            stated: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        """The way back and the data first: OPS-2 rests on them too. Nothing is left for the plane to store."""
        def of(m: Mapping[str, Any], data: bytes) -> dict[str, Any]:
            return {"manifest": m, "file": data, "provenance": self.envelope(m["artifacts"][0]["provenance_ref"])}
        said, under = stated or {}, {"admission": self.admission()}
        for gate, about in (("RELEASE_DATA", {**of(manifest, file), **under, "previous": {} if previous is None else of(*previous), "datasets": list(said.get("datasets") or ()),
                                              "evidence": list(said.get("evidence") or ())}), ("RELEASE_STAGING", {**of(manifest, file), **under})):
            self.publish(gate=gate, commit=manifest["source_commit"], other=manifest["source_commit"], tree=manifest["source_tree"], task="", about=about)
        return []


class StagingChecks:
    """The control plane's side. `controller(manifest, file, previous) -> signed envelopes`: `StagingController.run`, in the verification
    controller's process. `file(digest)`: the plane's store. `serving(view, project id)`: the release that serves production, or None. `stated(view, project id)`:
    asmh.release.data_checks.DatasetBook.stated; none composed: nothing is stated, so a store with columns does not pass `privacy`."""

    def __init__(self, engine: Any, *, controller: Callable[..., Sequence[Mapping[str, Any]]], file: Callable[[str], bytes],
                 evidence: Callable[[str], Any], serving: Callable[[Any, str], str | None],
                 stated: Callable[[Any, str], list[dict[str, Any]]] = lambda view, project_id: []):
        self.engine, self.controller, self.file, self.evidence, self.serving, self.stated = engine, controller, file, evidence, serving, stated

    def run(self, release_id: str) -> tuple[str, ...]:
        """Runs every due check on the deployed release and has the verification controller sign one level 5 record each; their ids."""
        from asmh.core.api import ReadView
        with self.engine.store.read() as u:
            view = ReadView(u)
            m = manifest_record(view, release_id)
            before = self.serving(view, m["project_id"])
            old = None if before is None else manifest_record(view, before)
            datasets = self.stated(view, m["project_id"])
        store = self.evidence(m["project_id"])
        tests = {f["deletion_test"] for d in datasets for f in d["fields"].values() if f.get("personal")}
        revoked = store.revoked_ids()
        shown = [store.envelope(r["id"]) for r in store.all_evidence() if r.get("obligation_id") in tests and r["id"] not in revoked] if tests else []
        envelopes = self.controller(m, self._file(m), None if old is None else (old, self._file(old)), {"datasets": datasets, "evidence": shown})
        return tuple(store.append_evidence(e) for e in envelopes)

    def _file(self, m: Mapping[str, Any]) -> bytes:
        return self.file(m["artifacts"][0]["digest"])


def _no_data(runtime: Mapping[str, Any]) -> str:
    """Why there is no stored data to look at: what the manifest says, never that the product keeps nothing (CR-0133: the restore drill decides that)."""
    where = stored_data.store_of(runtime)
    if where is None:
        return "no store that the manifest declares (whether the product keeps nothing is decided by the backup check and by the restore drill before production)"
    return f"nothing in {where} yet"


def _member(file: bytes, name: str) -> bytes:
    """One of the two descriptions at the top of a release file."""
    import io
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(file)) as t:
        m = t.getmember(name)
        if not m.isreg() or m.size > 4 << 20:
            raise ValidationError(f"{name} of the release file cannot be read")
        return t.extractfile(m).read()


__all__ = ["BACKUP_RESTORE", "Checked", "MIGRATION", "RECONCILIATION", "RECOVERY", "ROLLBACK_REHEARSAL", "SMOKE", "ServiceStaging", "StagingChecks", "StagingController",
           "level5_records", "level5_suites", "staging_environment"]
