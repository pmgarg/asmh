"""S4.1.1: the build service as a process of its own (FR-RL-02; LLD C15 step 1; trust-zones.yaml build_service, zone Z5).

  python -m asmh.release.build_service --config FILE --until-stdin-closes
  python -m asmh.release.build_service --deployment /etc/asmh/zones.json          under the builder's own user (CR-0130, PROPOSED: this way counts
                                                                                  for no acceptance before the owner's yes)

The control plane says WHAT is released: project, commit, registered runtime manifest. Everything the signed records claim is established
here: the commit is the head of the release branch in the host repository this service reads itself (under its own user it cannot read that repository:
the commit is handed over, its id says what is in it, and the signed words of the owner and of the verification controller must show that it is the
authorised baseline or the newest settled merge at the moment of the signature, asmh.release.source_proof); the dependencies are the bytes whose
sha256 that commit lists; the build runs in a container without network, credentials or a way to this process; the digests are taken from the
bytes that were written. No call signs a record or a digest that the caller sends.

What it trusts, and who can write it: its configuration file and the host repository (the operator; merges only through the integration
controller), the vulnerability database (its date is in the report), the build image (its id is in the provenance). The runtime manifest is
the caller's: its digest is in the provenance, and the deployment verifier compares it with the one registered for the project."""
from __future__ import annotations

import argparse
import base64
import binascii
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import Conflict, PolicyDenied, Unavailable, ValidationError, bounded, bytes_digest, canonical_json, documents, record_digest, workdirs
from asmh.release import bundle, licensing, scanners
from asmh.release.source_proof import SourceProof
from asmh.thread.api import register_file
from asmh.release.statements import BUILD_IDENTITY, INVOCATION, PROVENANCE, SBOM, VULNERABILITIES, BuildRecords, statement
from asmh.security.api import CallServer, Credential, RemoteSigner, ServiceSession, SessionDesk, SignerCa, code_facts, deployment, own_state, place_wheels
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, TRUST_FILE, LiveKeyRegister, register_now, verified_trust_policy, withdrawn
from asmh.verify.api import ProductSandbox, declared_closures, freeze

CLIENT = "asmh-control-plane"
SOURCE = Path(__file__).resolve().parents[2]
WORKFLOW = "asmh/release/workflows/product-build-v1.json"
BUILDS_AT_ONCE = 2
UNSIGNED_AT_ONCE = 4                         # builds that wait for the answer about the newest merge; the oldest goes
START_WAIT_S = 60.0
KINDS = {"provenance": PROVENANCE, "sbom": SBOM, "vulnerabilities": VULNERABILITIES}


def workflow() -> tuple[dict[str, Any], str]:
    """The build workflow of this checkout and its digest, which the owner's trust record approves."""
    data = (SOURCE / WORKFLOW).read_bytes()
    return json.loads(data), bytes_digest(data)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _code() -> str:
    return record_digest({p.name: bytes_digest(p.read_bytes()) for p in sorted(Path(__file__).parent.glob("*.py"))})


def _head(repository: Path, branch: str) -> str | None:
    r = subprocess.run(["git", "-C", str(repository), "rev-parse", "--verify", "-q", f"refs/heads/{branch}^{{commit}}"], capture_output=True, text=True,
                       timeout=60, env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    if r.returncode not in (0, 1):
        raise Unavailable(f"the host repository cannot be read: {r.stderr[:200]}")
    return r.stdout.strip() or None


def _tree(repository: Path, commit: str) -> str:
    r = subprocess.run(["git", "-C", str(repository), "rev-parse", "--verify", "-q", f"{commit}^{{tree}}"], capture_output=True, text=True, timeout=60,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    if r.returncode:
        raise ValidationError(f"{commit} names no commit with a tree")
    return r.stdout.strip()


def _history(repository: Path, commit: str) -> frozenset[str]:
    """The commit and all that it stands on."""
    r = subprocess.run(["git", "-C", str(repository), "rev-list", commit], capture_output=True, text=True, timeout=600,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    if r.returncode:
        raise ValidationError(f"the history of {commit} cannot be read")
    return frozenset(r.stdout.split())


def _unpacked_commits(pack: str, commit: str, branch: str, to: Path) -> str:
    """A pack that was handed over, as a bare repository with git's own settings in which `branch` is `commit`."""
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}
    if len(commit) != 40 or set(commit) - set("0123456789abcdef"):
        raise ValidationError("a release is built from a full commit id")
    try:
        data = base64.b64decode(pack, validate=True)
    except binascii.Error:
        raise ValidationError("the pack of the commit is not base64") from None
    to.mkdir()
    for argv, said in ((["init", "-q", "--bare", "."], b""), (["index-pack", "--strict", "--stdin"], data), (["update-ref", f"refs/heads/{branch}", commit], b"")):
        r = subprocess.run(["git", *argv], cwd=to, env=env, input=said, capture_output=True, timeout=600)
        if r.returncode:
            raise ValidationError(f"the pack of the commit is refused: {r.stderr.decode(errors='replace')[:300]}")
    return str(to)


def _name(purl: str) -> tuple[str, str]:
    """(ecosystem, package name) of a package URL."""
    kind, _, rest = purl.removeprefix("pkg:").partition("/")
    name = rest.split("?")[0].split("#")[0].rsplit("@", 1)[0]
    return kind, name.lower().replace("_", "-").replace(".", "-") if kind == "pypi" else name


class Builder:
    """What the service does, for the projects of its configuration. `source` (SourceProof): asked before anything is built from a commit that was handed over, and
    again before it is signed."""

    def __init__(self, config: Mapping[str, Any], signer: Any, *, engine: Any = None, source: Any = None):
        self.config, self.signer, self.engine, self.source = config, signer, engine, source
        self.state = Path(config["state"])
        (self.state / "sboms").mkdir(parents=True, exist_ok=True)
        self._slots = threading.BoundedSemaphore(BUILDS_AT_ONCE)
        self._unsigned: dict[str, tuple[str, dict[str, Any], frozenset[str]]] = {}      # {number of the question: (project, what was built, its history)}
        self.workflow, self.workflow_digest = workflow()
        if self.workflow["scanners"] != {n: scanners.PINS["linux-amd64"][n].version for n in (scanners.SYFT, scanners.TRIVY)}:
            raise ValidationError("the workflow names other scanners than this checkout pins")

    def call(self, name: str, body: bytes) -> bytes:
        ask = {"build": self.build, "sign": self.sign, "rescan": self.rescan}.get(name)
        if ask is None:
            raise ValidationError(f"no call {name!r}")
        try:
            args = json.loads(body)
            return json.dumps(ask(**args)).encode()
        except (TypeError, ValueError, KeyError) as e:
            raise ValidationError(f"the call {name} is malformed: {type(e).__name__}: {e}"[:300]) from None

    def _project(self, project_id: str) -> Mapping[str, Any]:
        entry = self.config["projects"].get(project_id)
        if entry is None:
            raise PolicyDenied(f"this build service builds nothing for {project_id}")
        return entry

    def _signed(self, project_id: str, name: str, digest: str, kind: str, predicate: Mapping[str, Any]) -> dict[str, Any]:
        return self.signer(project_id).sign(BUILD_IDENTITY, statement(name, digest, kind, predicate), IN_TOTO_PAYLOAD_TYPE)

    # ------------------------------------------------------------------------------------------------ build
    def build(self, *, project_id: str, commit: str, runtime_manifest: Mapping[str, Any], wheels: Mapping[str, str], pack: str | None = None,
              copied: Sequence[Mapping[str, Any]] = (), proof: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """`wheels`: admission id -> the wheels as a tar, base64. `pack`: the commit and all it stands on (git's pack, base64), where and only where
        the configuration names no repository of the project; `proof` with it: what shows that it is merged (asmh.release.source_proof). `copied`: the
        licensed code in the source that the control plane knows of (asmh.release.merge_licences), for the NOTICE; what the release itself shows is
        found here. Returns the release file and its three signed records; where the commit was handed over, {"question"}: nothing is signed before `sign` brings
        the verification controller's answer to it."""
        entry = self._project(project_id)
        if ("repository" in entry) is (pack is not None):
            raise ValidationError("this build service reads the repository itself" if pack is not None else "this build service cannot read the repository: the commit is handed over")
        with self._slots, workdirs.held("build") as work:
            if pack is not None:
                entry = {**entry, "repository": _unpacked_commits(pack, commit, entry["branch"], Path(work) / "commits")}
                if self.source is None:
                    raise PolicyDenied("this build service cannot see whether a commit that is handed over was merged, so it builds none of them")
                about = {"project_id": project_id, "repository": entry["source"], "branch": entry["branch"], "commit": commit, "tree": _tree(Path(entry["repository"]), commit),
                         "proof": proof}
                question = self.source.asks(**about)
            built = self._build(project_id, entry, commit, dict(runtime_manifest), wheels, Path(work), [licensing.Copy.of(c) for c in copied])
            if pack is None:
                return self._released(project_id, built)
            history = _history(Path(entry["repository"]), commit)
            if question is None:
                self.source.shown(None, None, contains=history.__contains__, about=about)
                return self._released(project_id, built)
            self.source.renewed(question["operation"])
            self._unsigned = dict([*self._unsigned.items(), (question["operation"], (project_id, built, history))][-UNSIGNED_AT_ONCE:])
            return {"question": question}

    def sign(self, *, project_id: str, operation: str, latest: Mapping[str, Any]) -> dict[str, Any]:
        """The verification controller's answer to the question of a build. What was built is signed only when it is the newest source now, or never."""
        whose, built, history = self._unsigned.pop(operation, (None, {}, frozenset()))
        if whose != project_id or self.source is None:
            raise PolicyDenied("no build of the project waits for this answer: the release is built again")
        self.source.shown(operation, latest, contains=history.__contains__)
        return self._released(project_id, built)

    def _released(self, project_id: str, built: Mapping[str, Any]) -> dict[str, Any]:
        """The three signatures, and the SBOM that later reports are made over."""
        name, digest, statements = built["name"], built["digest"], built["statements"]
        records = {kind: self._signed(project_id, name, digest, KINDS[kind], statements[kind]) for kind in KINDS}
        kept = self.state / "sboms" / f"{digest.removeprefix('sha256:')}.json"
        part = kept.with_name(f".{built['invocation_id']}")
        part.write_bytes(canonical_json({"project_id": project_id, "name": name, "sbom": statements["sbom"]}))
        os.replace(part, kept)
        return {**{k: v for k, v in built.items() if k != "statements"}, "records": records}

    def _build(self, project_id: str, entry: Mapping[str, Any], commit: str, runtime: dict[str, Any], wheels: Mapping[str, str],
               work: Path, copied: Sequence[licensing.Copy]) -> dict[str, Any]:
        started, invocation = _now(), "bld_" + uuid.uuid4().hex
        repository = Path(entry["repository"])
        head = _head(repository, entry["branch"])
        if commit != head:
            raise Conflict(f"{commit} is not the head of {entry['branch']} ({head}): the release is composed again")
        tree = work / "release"
        source = freeze(repository, commit, tree / bundle.SOURCE)
        declared = declared_closures(source.root)
        if set(wheels) != set(declared):
            raise ValidationError(f"the commit lists the admissions {sorted(declared)}, the call carries {sorted(wheels)}")
        for n, admission in enumerate(declared):
            self._place(wheels[admission], declared[admission], work / f"wheels-{n}", tree / bundle.DEPENDENCIES / str(n))
        artifact, image = self._run(source, runtime, tree / bundle.ARTIFACT)
        packages = sorted({p for listed in declared.values() for p in listed})
        about = {"project_id": project_id, "source_commit": commit, "source_tree": source.tree,
                 "artifact": {"name": artifact.name, "digest": "sha256:" + bounded.sha256(artifact).hexdigest()},
                 "dependencies": [{"name": n, "version": v, "sha256": h} for n, v, h in packages]}
        bundle.described(tree, about, runtime)
        (tree / bundle.NOTICE).write_bytes(licensing.notice(tree / bundle.DEPENDENCIES, licensing.all_copies(tree / bundle.SOURCE, tree / bundle.DEPENDENCIES, copied)))
        file = work / "release.tar"
        digest = bundle.pack(tree, file)
        name = f"{project_id}-{commit[:12]}.tar"
        sbom = self._sbom(tree, work, name, digest, packages, invocation)
        provenance = {
            "buildDefinition": {
                "buildType": self.workflow["build_type"],
                "externalParameters": {"workflow": {"repository": entry["source"], "path": WORKFLOW, "digest": self.workflow_digest}},
                "resolvedDependencies": [
                    {"uri": f"git+{entry['source']}@refs/heads/{entry['branch']}", "digest": {"gitCommit": commit, "gitTree": source.tree, "asmhCandidate": source.digest}},
                    {"uri": "urn:asmh:runtime-manifest", "digest": {"sha256": record_digest(runtime).removeprefix("sha256:")}},
                    {"uri": "urn:asmh:build-image", "digest": {"sha256": image.removeprefix("sha256:")}},
                    *({"uri": f"pkg:pypi/{n}@{v}", "digest": {"sha256": h.removeprefix("sha256:")}} for n, v, h in packages)]},
            "runDetails": {"builder": {"id": self.config["builder_id"], "version": {"asmh": _code()}},
                           "metadata": {"invocationId": invocation, "startedOn": started, "finishedOn": _now()}}}
        return {"invocation_id": invocation, "source_commit": commit, "source_tree": source.tree, "source_digest": source.digest, "name": name, "digest": digest,
                "file": base64.b64encode(file.read_bytes()).decode(), "statements": {"provenance": provenance, "sbom": sbom, "vulnerabilities": self._report(sbom)}, "dependencies": {n: v for n, v, _h in packages}}

    @staticmethod
    def _place(wheels: str, listed: Sequence[tuple[str, str, str]], work: Path, target: Path) -> None:
        try:
            files = base64.b64decode(wheels, validate=True)
        except binascii.Error:
            raise ValidationError("the wheels are not base64") from None
        bundle.unpack(io.BytesIO(files), work)
        place_wheels(work, listed, target)

    def _run(self, source: Any, runtime: Mapping[str, Any], to: Path) -> tuple[Path, str]:
        """The product's build command, isolated as in product validation; what it wrote, and the id of the image it ran in."""
        with ProductSandbox(source, runtime, {}, image=self.workflow["image"], **({"engine": self.engine} if self.engine else {})) as box:
            got = box.act({"op": "build"})
            if got["status"] != "PASS":
                raise ValidationError(f"the build command failed: {got.get('error') or got.get('tail')}"[:1200])
            to.mkdir()
            data = bounded.read_file(box.artifact_path, bundle.MAX_FILE)
            if data is None or bytes_digest(data) != got["artifact"]:
                raise ValidationError(f"the build result is larger than {bundle.MAX_FILE} bytes")
            (to / box.artifact_path.name).write_bytes(data)
            return to / box.artifact_path.name, str(box.image)

    # ------------------------------------------------------------------------------------------------ SBOM and report
    def _sbom(self, tree: Path, work: Path, name: str, digest: str, declared: Sequence[tuple[str, str, str]], invocation: str) -> dict[str, Any]:
        unpacked = work / "unpacked"
        self._unpacked(next((tree / bundle.ARTIFACT).iterdir()), unpacked)
        found: dict[str, dict[str, Any]] = {}
        version = ""
        own = _own_name(tree / bundle.SOURCE)
        names = {("pypi", n) for n, _v, _h in declared}
        for part in (tree / bundle.SOURCE, unpacked, *([tree / bundle.DEPENDENCIES] if declared else [])):
            packages, version = scanners.packages(part)
            for c in packages:
                if part.name != bundle.SOURCE and _name(c["purl"]) not in names | {("pypi", own)}:
                    raise ValidationError(f"the release contains {c['purl']}, which the commit does not declare in asmh.deps.json")
                found.setdefault(c["purl"], {k: c[k] for k in ("type", "name", "version", "purl", "licenses") if c.get(k)} | {"bom-ref": c["purl"]})
        for n, v, h in declared:
            purl = next((p for p in found if _name(p) == ("pypi", n)), f"pkg:pypi/{n}@{v}")
            found.setdefault(purl, {"type": "library", "name": n, "version": v, "purl": purl, "bom-ref": purl})
            found[purl]["hashes"] = [{"alg": "SHA-256", "content": h.removeprefix("sha256:")}]
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": f"urn:uuid:{uuid.UUID(invocation[4:])}",
                "metadata": {"timestamp": _now(), "tools": {"components": [{"type": "application", "name": "syft", "version": version}]},
                             "component": {"type": "application", "name": name, "bom-ref": digest,
                                           "hashes": [{"alg": "SHA-256", "content": digest.removeprefix("sha256:")}]},
                             "properties": [{"name": INVOCATION, "value": invocation}]},
                "components": [found[p] for p in sorted(found)]}

    @staticmethod
    def _unpacked(artifact: Path, to: Path) -> None:
        """The build result for the scanner, which does not look into every kind of archive itself."""
        if zipfile.is_zipfile(artifact):
            with zipfile.ZipFile(artifact) as z:
                if len(z.infolist()) > bundle.MAX_MEMBERS or sum(i.file_size for i in z.infolist()) > bundle.MAX_UNPACKED:
                    raise ValidationError("the build result unpacks to too much")
                z.extractall(to)
        elif tarfile.is_tarfile(artifact):
            with open(artifact, "rb") as f:
                bundle.unpack(f, to)
        else:
            to.mkdir()
            shutil.copyfile(artifact, to / artifact.name)

    def _report(self, sbom: Mapping[str, Any]) -> dict[str, Any]:
        with workdirs.held("scan") as work:
            file = Path(work) / "sbom.cdx.json"
            file.write_bytes(canonical_json(dict(sbom)))
            db, started = scanners.database(Path(self.config["database"])), _now()
            findings, version = scanners.findings(file, db)
        return {
            "invocation": {"builder.id": self.config["builder_id"], "event_id": "scan_" + uuid.uuid4().hex},
            "scanner": {"uri": f"pkg:github/aquasecurity/trivy@{version}", "version": version,
                        "db": {"uri": scanners.DATABASE[0], "version": db.updated_at, "digest": db.digest}, "result": {"findings": findings}},
            "metadata": {"scanStartedOn": started, "scanFinishedOn": _now()}}

    def rescan(self, *, project_id: str, digest: str) -> dict[str, Any]:
        """A new report for a release file this service built, over the SBOM it kept of it."""
        self._project(project_id)
        file = self.state / "sboms" / f"{digest.removeprefix('sha256:')}.json" if is_digest(digest) else None
        doc = documents.read(file, "the SBOM this service kept", refuse=Unavailable) if file is not None and file.exists() else {}
        if doc.get("project_id") != project_id:
            raise ValidationError(f"this service built no {digest} for {project_id}")
        return {"vulnerabilities": self._signed(project_id, doc["name"], digest, VULNERABILITIES, self._report(doc["sbom"]))}


def is_digest(x: Any) -> bool:
    return isinstance(x, str) and len(x) == 71 and x.startswith("sha256:") and all(c in "0123456789abcdef" for c in x[7:])


def _own_name(source: Path) -> str:
    """The product's own package name: it is in the build result and nobody admitted it as a dependency."""
    import tomllib
    text = bounded.read_text(source / "pyproject.toml") if (source / "pyproject.toml").is_file() else None
    try:
        named = tomllib.loads(text or "").get("project", {}).get("name")
    except (tomllib.TOMLDecodeError, AttributeError):
        named = None
    return _name(f"pkg:pypi/{named}")[1] if isinstance(named, str) else ""


# ---------------------------------------------------------------------------------------------------- the process
class BuildZone:
    """The build service as a process that this one starts, uses and ends (it ends too when this process is killed). It runs as the
    operating system user `command` starts it as; as this process's own user it is separate, but not a zone of its own (CR-0130)."""

    def __init__(self, config: Mapping[str, Any], *, command: Any = None):
        state = Path(config["state"])
        state.mkdir(parents=True, exist_ok=True)
        state.chmod(0o700)
        file, ready = state / "config.json", state / "ready.json"
        file.write_text(json.dumps(dict(config)))
        ready.unlink(missing_ok=True)
        start = command or (lambda module, *a: [sys.executable, "-B", "-m", module, *a])
        with open(state / "build-service.log", "ab") as log:
            self.proc = subprocess.Popen(start("asmh.release.build_service", "--config", str(file), "--until-stdin-closes"), cwd=SOURCE,
                                         stdin=subprocess.PIPE, stdout=log, stderr=log, start_new_session=True)
        try:
            until = time.monotonic() + START_WAIT_S
            while not ready.exists():
                if self.proc.poll() is not None or time.monotonic() > until:
                    raise Unavailable(f"the build service did not start; its log is {state / 'build-service.log'}")
                time.sleep(0.05)
            self.answer = json.loads(ready.read_text())
        except BaseException:
            self.close()
            raise
        self.service = "build"

    def close(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=30)


class SessionSigner:
    """The signer for this service under its own user: a session for each signature, which the signer gives to the builder's user alone (the
    kernel names it). No key and no certificate of it lies in a file."""

    def __init__(self, deployment: Callable[[], Mapping[str, Any]], project_id: str, turn: threading.Lock):
        self._deployment, self.project_id, self._turn = deployment, project_id, turn

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        with self._turn:                                         # the signer has one session of a project and an identity at a time
            session = ServiceSession("signer", {"build": self.project_id}, doc=self._deployment())
            try:
                a, c = session.answer, session.answer["clients"][BUILD_IDENTITY]
                return RemoteSigner(tuple(a["address"]), credential=Credential(a["ca_pem"], c["cert"], c["key"]), server_name=a["server_name"],
                                    identity=BUILD_IDENTITY, project_id=self.project_id).sign(identity, payload, payload_type)
            finally:
                session.close()


def source_proof(doc: Callable[[], Mapping[str, Any]], state: Path) -> SourceProof:
    """By root's file as it is now: the owners, whom a revocation on this computer reaches at once, and the keys that the signer publishes."""
    from asmh.evals.api import ReviewerRegister, ReviewerTrust
    policy = verified_trust_policy(documents.read(TRUST_FILE, "the trust policy"))
    records = BuildRecords(policy, LiveKeyRegister(register_file(Path(doc()["signer"]["register"]))), require_project_keys=True)
    return SourceProof(state, owner=lambda: ReviewerTrust(ReviewerRegister(register_now(doc(), "controller"))), policy=policy, records=records,
                       revoked=lambda: withdrawn(doc())["evidence"])


class BuilderDesk:
    """The build service under its own user, for sessions of the control plane's user: {"project": P}. A session's certificate works while the session is
    open and for its project alone. `deployment()`: root's file as it is now, whose `builder` part is the configuration of :class:`Builder`."""

    def __init__(self, deployment: Callable[[], Mapping[str, Any]], *, engine: Any = None, builder: Any = None):
        doc = deployment()
        mine = doc["builder"]
        state = own_state(Path(mine["state"]))
        turns: dict[str, threading.Lock] = {p: threading.Lock() for p in mine["projects"]}
        if any("repository" in e for e in mine["projects"].values()):
            raise ValidationError("the builder's own user reads no repository of the control plane: the commit is handed over")
        self.builder = builder or Builder({**mine, "state": str(state / "builder")}, lambda p: SessionSigner(deployment, p, turns[p]), engine=engine,
                                          source=source_proof(deployment, state / "sources.json"))
        self.ca, self._live, self._lock = SignerCa(state / "ca", clients=[CLIENT]), {}, threading.Lock()
        self.server = CallServer(self.ca, self._call, name="build-service")
        self._projects, self._code = frozenset(mine["projects"]), code_facts()
        self.desk = SessionDesk(mine["socket"], uids=(doc["runner_uid"],), open_=self._open)

    def _open(self, request: dict, pid: int, _uid: int) -> tuple[dict, Any, Any]:
        project = request.get("project")
        if set(request) != {"project"} or not isinstance(project, str):
            raise ValidationError("a session with the build service names its project")
        if project not in self._projects:
            raise PolicyDenied(f"this build service builds nothing for {project}")
        self.server.renew()
        client, mark = self.ca.credential(f"session-{pid}-{uuid.uuid4().hex[:12]}", identity=CLIENT, projects=[project])
        with self._lock:
            self._live[mark] = project

        def end() -> None:
            with self._lock:
                self._live.pop(mark, None)
        return {**self.server.where(), "client": client, "code": self._code}, lambda: {"project": project}, end

    def _call(self, who: str, name: str, body: bytes) -> bytes:
        with self._lock:
            project = self._live.get(who)
        try:
            named = json.loads(body)["project_id"]
        except (ValueError, KeyError, TypeError):
            raise ValidationError(f"the call {name} names no project") from None
        if project is None or named != project:
            raise PolicyDenied("this certificate belongs to no open session of that project")
        return self.builder.call(name, body)

    def close(self) -> None:
        self.desk.close()
        self.server.close()


def _until_stopped(*, stdin: bool = False) -> None:
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    if stdin:
        def watch() -> None:
            while os.read(0, 4096):
                pass
            stop.set()
        threading.Thread(target=watch, daemon=True).start()
    stop.wait()


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ASMH build service: builds, scans and signs releases")
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--config", type=Path)
    how.add_argument("--deployment", type=Path, help="root's file of the zones: the service runs under the builder's own user (CR-0130)")
    ap.add_argument("--until-stdin-closes", action="store_true", help="end when standard input closes (the starter ended)")
    a = ap.parse_args(argv)
    if a.deployment is not None:
        desk = BuilderDesk(lambda: deployment(a.deployment))
        print(json.dumps({"ready": "BuilderDesk", "pid": os.getpid()}), flush=True)
        _until_stopped()
        desk.close()
        return 0
    config = json.loads(a.config.read_text())
    about = config["signer"]

    def signer(project_id: str) -> RemoteSigner:
        return RemoteSigner(tuple(about["address"]), client_dir=Path(about["client_dir"]), server_name=about["server_name"],
                            identity=BUILD_IDENTITY, project_id=project_id)
    builder = Builder(config, signer)
    ca = SignerCa(Path(config["state"]) / "ca", clients=[CLIENT])
    client, mark = ca.credential("control-plane", identity=CLIENT, projects=sorted(config["projects"]))

    def call(who: str, name: str, body: bytes) -> bytes:
        if who != mark:
            raise PolicyDenied("this certificate is not the control plane's")
        return builder.call(name, body)
    server = CallServer(ca, call, name="build-service")
    ready = Path(config["state"]) / "ready.json"
    part = ready.with_suffix(".part")
    part.touch(mode=0o600)
    part.write_text(json.dumps({**server.where(), "client": client}))
    os.replace(part, ready)
    _until_stopped(stdin=a.until_stdin_closes)
    server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
