"""What the release path does when a project retires: its archive, its credentials, its infrastructure and what its product had stored
(LLD C16.5; FR-OP-05, S6.1.5). The plane's own stores are the other part (asmh.ops.disposal.PlaneDisposal); asmh.sched composes both to the
`RetirementTarget` of asmh.ops.retirement, which looks at every step again after it was asked for.

ARCHIVE: one tar file for the owner: the repository, every release file with its signed records, the signed evidence, and the records of the
classes that are kept. What is deleted by class (prompts, memory, test and customer data) is not in it, and its index says so. A part that
cannot be read stops the archive: the owner may then decline one.

CREDENTIALS are those that work now, by the word of whoever would accept them: the signer's public register for the project's signing keys, the
event log for the runs that hold a lease, and each `Credential` the plane was composed with for a service elsewhere. A service that the project
uses elsewhere and for which no `Credential` was given counts as one that still accepts it. The plane cannot destroy a signing key, by design: it
names the command of the signer's operator and waits.

INFRASTRUCTURE: containers, networks, deployment files and whatever else is outside go only through recorded ROLLBACK intents of the project itself
that restore nothing, also when no application runs (CR-0134; without that rule the intent is refused and the step waits). Each names exactly what
it takes away, and the step is over when nothing is left and every one of them has a reconciled outcome. What is there is asked of the container
engine by the project's label, not of our own notes.

STORED DATA of the product is CUSTOMER_DATA and no infrastructure: it goes only in the data step, never under a legal hold, with a signed
proof. What was there is noted before it goes, so a deletion that broke off still gets its proof."""
from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from asmh.core.api import NotFound, PolicyDenied, ReadView, Unavailable, ValidationError, canonical_json, documents, k2, new_id, submit_intent, thaw
from asmh.release.build import REPORT
from asmh.release.model import CONTROLLER, ENVIRONMENTS, MANIFEST
from asmh.release.targets import replace_file
from asmh.security.api import MACHINE_CLASSES, RECORD_CLASSES, classify_write

KEPT, DATA, PLACE = ("SPEC", "EVIDENCE_AUDIT"), "CUSTOMER_DATA", "product"
LEFT_OUT = "prompts, project memory, test data and customer data: they are deleted with the project, each class with a proof"
NOTE = "deletion.json"
OVER = ("CONFIRMED", "ABORTED")               # the states of an intent whose outcome is reconciled


@dataclass(frozen=True)
class Credential:
    """Something a service elsewhere accepts for this project. `works` asks that service now; `revoke` None: a person ends it, `how` says it.
    `service`: which of the project's services (`ProjectEnd.services`) accepts it."""
    name: str
    works: Callable[[], bool]
    revoke: Callable[[], None] | None
    how: str = ""
    service: str = ""


def end_refusal(view: Any, intent: Mapping[str, Any]) -> str | None:
    """CR-0134, for `fencing_current` and `intent_authorization_current` of an intent that no release asked for: why it may not take down what
    serves of a project; None: it may. The project is RETIRING, which only its owner's decision makes it, and nothing takes the place."""
    project_id = str(intent.get("origin") or "").partition("project:")[2]
    project = view.projection("project", project_id) if project_id else None
    if project is None or intent.get("project_id") != project_id:
        return "it was asked for by no release and by no project of its own"
    if intent["kind"] != "ROLLBACK" or (intent.get("params") or {}).get("restores", "") is not None:
        return "for a project, and not for a release, an intent may only take down what serves"
    if not all(isinstance(x, (list, tuple)) and all(isinstance(n, str) for n in x) for x in (intent["params"].get("ends"), intent["params"].get("removes"))):
        return "it does not name what it takes away"
    if intent["target"] not in {f"{e.lower()}/{project_id}" for e in ENVIRONMENTS}:
        return f"{intent['target']} is no place of project {project_id}"
    return None if project.state == "RETIRING" else f"project {project_id} is {project.state}, not RETIRING"


class ProjectEnd:
    """`archives`: the folder for the archive; `repository`: the project's host repository; `envelope(ref)`, `file(digest)`: the plane's stores;
    `evidence`: the project's evidence store; `keys()`: the public register of the signer; `holds(project)`: its legal holds in force;
    `proofs`: asmh.security ProtectedStore, `signer`: the lifecycle manager's; `state`: a folder of the plane outside the target;
    `services()`: the names of the services elsewhere that the project uses now."""

    def __init__(self, engine: Any, project_id: str, *, target: Any, archives: Path, repository: Path, file: Callable[[str], bytes],
                 envelope: Callable[[str], bytes], evidence: Any, keys: Callable[[], Sequence[Mapping[str, Any]]], holds: Callable[[str], Sequence[str]],
                 proofs: Any, signer: Any, state: Path, credentials: Sequence[Credential] = (),
                 services: Callable[[], Sequence[str]] = tuple):
        self.engine, self.project_id, self.target, self.archives, self.repository = engine, project_id, target, Path(archives), Path(repository)
        self.file, self.envelope, self.evidence, self.keys, self.holds, self.proofs, self.signer = file, envelope, evidence, keys, holds, proofs, signer
        self.others, self.state, self.services = tuple(credentials), Path(state), services
        self._rounds: dict[str, int] = {}                  # since the last order to take a place down

    def _mine(self, project_id: str) -> None:
        if project_id != self.project_id:
            raise ValidationError(f"this is the end of {self.project_id}, not of {project_id}")

    # ------------------------------------------------------------------------------------------------ archive
    def export(self, project_id: str) -> dict[str, str]:
        self._mine(project_id)
        self.archives.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.archives / f".{project_id}.partial"
        index: dict[str, Any] = {}
        try:
            with open(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "wb") as out:
                with tarfile.open(fileobj=out, mode="w") as tar:
                    for name, data in self._parts():
                        index[name] = f"sha256:{hashlib.sha256(data).hexdigest()}"
                        _add(tar, name, data)
                    _add(tar, "index.json", canonical_json({"project_id": project_id, "files": index, "left_out": LEFT_OUT}))
                out.flush()
                os.fsync(out.fileno())
            digest = _digest(tmp)
            at = self._archive(digest)
            tmp.replace(at)
        finally:
            tmp.unlink(missing_ok=True)                         # half an archive holds the project's source, and nobody would look for it
        return {"reference": str(at), "digest": digest}

    def archived(self, project_id: str, digest: str) -> bool:
        self._mine(project_id)
        at = self._archive(digest)
        return at.is_file() and _digest(at) == digest

    def _archive(self, digest: str) -> Path:
        algorithm, _, value = digest.partition(":")
        if algorithm != "sha256" or len(value) != 64 or set(value) - set("0123456789abcdef"):
            raise ValidationError("an archive is named by its sha256 digest")
        return self.archives / f"{self.project_id}-{value}.tar"

    def _parts(self) -> Iterator[tuple[str, bytes]]:
        r = subprocess.run(["git", "-C", str(self.repository), "bundle", "create", "-q", "-", "--all"], capture_output=True, timeout=600, check=False)
        if r.returncode:
            raise Unavailable(f"the repository cannot be archived: {r.stderr.decode(errors='replace')[-300:]}")
        yield "repository.bundle", r.stdout
        releases, records = [], []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for kind in sorted({*MACHINE_CLASSES, *(f"record:{n}" for n in RECORD_CLASSES)}):
                for p in view.projections(kind):
                    data = thaw(p.data)
                    if self.project_id not in (data.get("project_id"), p.entity_id):
                        continue
                    if classify_write(kind, data) in KEPT:
                        records.append(canonical_json({"type": kind, "id": p.entity_id, "version": p.version, "state": p.state, "data": data}))
                    if kind == f"record:{MANIFEST}":
                        newest = view.projection(f"record:{REPORT}", p.entity_id)
                        releases.append((data, thaw(newest.data).get("reports", {}) if newest is not None else {}))
        yield "records.jsonl", b"\n".join(records)
        for m, reports in releases:
            for a in m["artifacts"]:
                at = f"releases/{m['release_id']}"
                yield f"{at}/{a['digest'].partition(':')[2]}.release", self._whole(self.file, a["digest"])
                for kind, ref in (("provenance", a["provenance_ref"]), ("sbom", a["sbom_ref"]), ("vulnerabilities", reports.get(a["digest"]) or a.get("vuln_ref"))):
                    if ref is not None:
                        yield f"{at}/{kind}.dsse.json", self._whole(self.envelope, ref)
        for e in sorted(self.evidence.all_evidence(), key=lambda e: e["id"]):
            yield f"evidence/{e['id']}.dsse.json", canonical_json(self.evidence.envelope(e["id"]))
        yield "evidence/revocations.json", canonical_json(list(self.evidence.revocation_envelopes()))
        yield "keys.json", canonical_json([dict(k) for k in self.keys() if k.get("project_id") == self.project_id])

    @staticmethod
    def _whole(read: Callable[[str], bytes], ref: str) -> bytes:
        try:
            return read(ref)
        except NotFound as e:
            raise Unavailable(f"{ref} of a release is not there any more, so the archive would not be complete: {e.detail}") from None

    # ------------------------------------------------------------------------------------------------ credentials
    def credentials(self, project_id: str) -> list[str]:
        self._mine(project_id)
        known = [k for k in self.keys() if k.get("project_id") == project_id]
        ended = k2().machines["execution_run"].terminal
        with self.engine.store.read() as u:
            view = ReadView(u)
            released = any(p.data.get("project_id") == project_id for p in view.projections(f"record:{MANIFEST}"))
            runs = [p.entity_id for p in view.projections("execution_run") if p.data.get("project_id") == project_id and p.state not in ended]
        if released and not known:
            raise Unavailable("the key register names no key of the project, which signed its releases: it is not the register in use")
        out = [f"signing key {k['identity']} v{k['version']} (the signer's operator: signer_deploy retire-project)" for k in known if k["status"] == "ACTIVE"]
        out += [f"token of run {r}" for r in runs]
        asked = {c.service for c in self.others}
        out += [f"access to the {s}: this plane was given no way to ask whether it still works" for s in self.services() if s not in asked]
        for c in self.others:
            try:
                if c.works():
                    out.append(c.name + (f" ({c.how})" if c.how else ""))
            except Exception as e:  # noqa: BLE001 - not asked is not revoked
                out.append(f"{c.name}: nobody could tell whether it still works ({type(e).__name__})")
        return out

    def revoke(self, project_id: str) -> None:
        self._mine(project_id)
        for c in self.others:
            if c.revoke is not None:
                c.revoke()

    # ------------------------------------------------------------------------------------------------ infrastructure
    def resources(self, project_id: str) -> list[str]:
        self._mine(project_id)
        return [x for e in ENVIRONMENTS for x in [*(f"{e}: release {r.release_id}" for r in self.target.running(e)), *self.target.left(e), *self._why(e)]]

    def decommission(self, project_id: str) -> None:
        """One recorded intent for each environment in which something is left. Nothing outside is ever removed without one."""
        self._mine(project_id)
        for environment in ENVIRONMENTS:
            ends, removes, mine = sorted(r.key for r in self.target.running(environment)), self.target.left(environment), self._intents(environment)
            if not ends and not removes or any(p.state not in OVER for p in mine):          # nothing to do, or one is still under way
                continue
            refused = next((n for n, p in enumerate(reversed(mine)) if p.state == "CONFIRMED"), len(mine))      # since the last one that was carried out
            self._rounds[environment] = self._rounds.get(environment, 0) + 1
            if refused and self._rounds[environment] < min(2 ** refused, 256):              # a refused one is asked anew after 2, 4, 8 rounds and so on
                continue
            self._rounds[environment] = 0
            submit_intent(self.engine, "ROLLBACK", self._place(environment),
                          {"restores": None, "ends": ends, "removes": removes, "order": len(mine) + 1, "reason": "the project is retired"},
                          project_id=project_id, actor=CONTROLLER, origin=f"project:{project_id}", idempotency_key=f"end:{environment}:{len(mine) + 1}")

    def _place(self, environment: str) -> str:
        return f"{environment.lower()}/{self.project_id}"

    def _intents(self, environment: str) -> list[Any]:
        with self.engine.store.read() as u:
            return sorted((p for p in ReadView(u).projections("side_effect_intent") if p.data.get("origin") == f"project:{self.project_id}"
                           and p.data.get("target") == self._place(environment)), key=lambda p: (p.data["params"].get("order", 0), p.entity_id))

    def _why(self, environment: str) -> list[str]:
        """What became of taking it down. An order without a reconciled outcome keeps the step open, also when nothing is left; the last refusal with
        its reason stays said while something is left."""
        mine, place = self._intents(environment), self._place(environment)
        out = [f"{place}: intent {p.entity_id} is {p.state}, its outcome is not reconciled yet" for p in mine if p.state not in OVER]
        if mine and mine[-1].state != "CONFIRMED" and (self.target.running(environment) or self.target.left(environment)):
            with self.engine.store.read() as u:
                view = ReadView(u)
                out += [f"{place}: intent {p.entity_id} to take it down " + ("broke off, and a look at the place shows that not all of it was done" if p.data.get("receipts") else
                        f"was refused: {end_refusal(view, p.data) or 'no rule allows it, see CR-0134'}") for p in mine if p.state == "ABORTED"][-1:]
        return out

    # ------------------------------------------------------------------------------------------------ what the product had stored
    def data_left(self, project_id: str) -> list[str]:
        self._mine(project_id)
        return self.target.data_left() + ([f"a deletion without its proof ({NOTE})"] if (self.state / NOTE).exists() else [])

    def _noted(self) -> list[str]:
        """What a deletion that broke off had found. A note that does not read is a person's to look at: its proof is owed."""
        note = self.state / NOTE
        said = documents.read(note, "the note of a deletion", refuse=Unavailable).get("places") if note.exists() else []
        if not isinstance(said, list) or not all(isinstance(x, str) for x in said):
            raise Unavailable(f"the note of a deletion {note} names no places")
        return said

    def delete_data(self, project_id: str) -> None:
        self._mine(project_id)
        if held := [h for h in self.holds(project_id) if h == f"class:{DATA}" or not h.startswith("class:")]:
            raise PolicyDenied(f"what the product stored is under legal hold ({', '.join(held)})")
        note = self.state / NOTE
        if places := sorted({*self._noted(), *self.target.data_left()}):
            self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
            replace_file(note, {"places": places})
            self.target.delete_data()
            if left := self.target.data_left():
                raise Unavailable(f"what the product stored is still there: {', '.join(left[:5])}")
            proof = new_id("evd", ms=0, rand=hashlib.sha256(canonical_json([project_id, places])).digest()[:10])     # one proof, also of a second try
            self.proofs.place_proof(proof, project_id, DATA, PLACE, "the project is retired", {"places": places}, self.signer)
            note.unlink()


def _add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    about = tarfile.TarInfo(name)
    about.size, about.mode = len(data), 0o600
    tar.addfile(about, io.BytesIO(data))


def _digest(path: Path) -> str:
    with open(path, "rb") as f:
        return f"sha256:{hashlib.file_digest(f, 'sha256').hexdigest()}"


__all__ = ["Credential", "ProjectEnd", "end_refusal"]
