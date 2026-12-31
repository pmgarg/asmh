"""S4.2.1: the deployment targets behind the DEPLOY_* and ROLLBACK intents (K2 section 9; external-operations.yaml; FR-RL-06).

`ContainerTarget` is a LOCAL environment: a staging and a production side of one project on this machine's Docker engine. What it does is
real (containers that outlive the control plane, a door that splits the traffic by percent, the product's own answers); it is not a hosted
production and nothing here calls it one.

* A revision runs one release file. Its key is the id of the intent that made it: a key that is done changes nothing when it comes again.
* The door changes over only once the new revision answers its readiness question, so a revision that does not start gets no traffic.
* Which file a revision runs is measured, not remembered: `running` packs the folder its container has mounted again and gives that digest.
  The folder is mounted read-only; what the install script wrote into the container's own disk is not measured.
* What has to go is written down (`leaving`) before the door is touched, and stays written down until the door no longer names it and the engine has no
  such container (CR-0112 point 5). Every later call goes on with it: after an error, after a crash between any two steps, and when nothing serves here.
* Stored data (`environment.store` of the runtime manifest) lies in one volume per environment, which every release of it uses. A rollback
  changes the program and never the data."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence

from asmh.core.api import AsmhError, PolicyDenied, ReadView, Unavailable, ValidationError, documents, workdirs
from asmh.release import bundle, router
from asmh.release import stored_data
from asmh.release.model import ENVIRONMENTS, PRODUCTION, STAGING, STAGE_OF_INTENT, manifest_record
from asmh.verify.api import (DEPS_DIR, HARDENING, INSTALL_ROOT, PRODUCT_DEPS_ROOT, PRODUCT_USER, RUNNER_IMAGE, InstalledDependencies,
                             owner_labels, with_dependencies)

LABEL = "asmh.target"
FULL_STAGES = (25, 100)                        # LLD C15 step 7; the canary before them has CANARY_PERCENT
ADDRESS = "127.0.0.2"                          # of this computer alone, and not the one address that the verification controller may speak with (CR-0137)
CANARY_PERCENT = 5
INSTALL_LIMIT_S = 600
CONFIRM_S = 5.0                                # how long the door may take to say that it sends nothing to what must go
BACKUPS = 3                                    # of the production store, one before each change of what runs there
_ENV = {k: os.environ[k] for k in ("PATH", "HOME", "DOCKER_HOST") if k in os.environ}


class DeployFailed(AsmhError):
    """The target was reached and this revision does not run there: recorded under its key."""


@dataclass(frozen=True)
class Revision:
    key: str                                   # the id of the intent that made it (NATIVE idempotency)
    release_id: str
    digests: tuple[str, ...]
    percent: int


class DeployTarget(Protocol):
    """One place with a staging and a production environment. A key that is done changes nothing."""

    def apply(self, environment: str, revision: Revision) -> Mapping[str, Any]: ...
    def clear(self, environment: str, key: str) -> Mapping[str, Any]: ...          # nothing serves here any more
    def keep(self, environment: str, key: str, release_id: str, digest: str) -> Mapping[str, Any]: ...    # only this one, which runs already; nothing is started
    def fail(self, environment: str, key: str, reason: str) -> None: ...            # its traffic goes back; the key is spent
    def take_away(self, environment: str, key: str, stays: str, reason: str) -> None: ...    # every release but this one is out; nothing is started, the key is spent
    def outcome(self, environment: str, key: str) -> Mapping[str, Any] | None: ...
    def running(self, environment: str) -> tuple[Revision, ...]: ...
    def ask(self, environment: str, release_id: str, requests: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]: ...
    def left(self, environment: str) -> list[str]: ...                              # everything of the project here but its stored data
    def retire(self, environment: str, key: str, ends: Sequence[str], removes: Sequence[str]) -> Mapping[str, Any]: ...    # the project's end, by one order


# by name; `docker volume ls` and `network ls` name them by default
LAST_WORDS = "last-words.log"                   # of a release that did not start in production
LISTINGS = {"container": ("ps", "-a", "--format", "{{.Names}}"), "network": ("network", "ls", "--format", "{{.Name}}"), "volume": ("volume", "ls", "--format", "{{.Name}}")}


def _file(runtime: Mapping[str, Any]) -> str | None:
    """The name of the file in which a product stores its data; the volume of an environment keeps it from release to release."""
    store = stored_data.store_of(runtime)
    return None if store is None else os.path.basename(store)


class ContainerTarget:
    """`file(digest)`: the bytes of a release file from the plane's store. `ports`: {environment: the port on ADDRESS its door has}; none
    given: a free one, kept as long as the door exists. `passing`: the place of one check, which ends with its process; what a killed process
    left of it is then removed by the next product session on this machine (asmh.verify.leftovers), never what serves customers."""

    def __init__(self, root: Path, project_id: str, *, file: Callable[[str], bytes], image: str = RUNNER_IMAGE, ports: Mapping[str, int] | None = None,
                 passing: bool = False):
        self.root, self.project_id, self.file, self.image, self.ports = Path(root), project_id, file, image, dict(ports or {})
        self.root.mkdir(parents=True, exist_ok=True)
        self._owner = tuple(owner_labels()) if passing else ()
        self.closed = False                                      # asmh.release.cleanup: its time is over
        self.id = hashlib.sha256(f"{self.root.resolve()}\0{project_id}".encode()).hexdigest()[:12]

    # -------------------------------------------------------------------------------------------------- what changes it
    def apply(self, environment: str, revision: Revision) -> dict[str, Any]:
        """This release at this share; the rest stays with the release that serves. Alone at the target it gets everything."""
        with self._held(environment) as state:
            done = state["keys"].get(revision.key, {})
            if done.get("state") == "FAILED":
                self._settle(environment, state)
                raise DeployFailed(f"{revision.key} failed here: {done['reason']}")
            mine = next((r for r in state["active"] if r["key"] == revision.key), None)
            if done.get("state") == "DONE" and (mine is None or mine["percent"] >= revision.percent):
                self._settle(environment, state)
                return {"revision": revision.key, "replayed": True}
            if len(revision.digests) != 1:
                raise ValidationError("a revision runs exactly one release file")
            state["keys"][revision.key] = {"state": "BEGUN", "release_id": revision.release_id}
            same = next((r for r in state["active"] if (r["release_id"], r["digest"]) == (revision.release_id, revision.digests[0])), None)
            entry = same if same and self._inspect(same["container"]).get("Running") else None
            if entry is None:                                    # until it serves it is something that must not stay
                self._leave(state, {"key": revision.key, "release_id": revision.release_id, "digest": revision.digests[0], "container": self._name(environment, revision.key)})
            self._save(environment, state)
            try:
                entry = entry or self._start(environment, revision, state)
                self._ready(environment, entry)
            except DeployFailed as e:
                self._failed(environment, state, revision.key, str(e))
                raise
            others = [r for r in state["active"] if r["container"] != entry["container"]]
            left, kept = 100 - (revision.percent if others else 100), []
            for r in others:
                share = min(left, r["percent"]) if r is not others[-1] else left
                left -= share
                kept += [{**r, "percent": share}] if share else []
            self._change_over(environment, state, [*kept, {**entry, "key": revision.key, "percent": revision.percent if others else 100}])
            state["keys"][revision.key].update(state="DONE", digest=revision.digests[0], percent=state["active"][-1]["percent"])
            if kept_in := _file(self.runtime(revision.digests[0])):
                state["store"] = kept_in
            self._save(environment, state)
            return {"revision": revision.key, "release_id": revision.release_id, "percent": state["active"][-1]["percent"], "digest": revision.digests[0]}

    def clear(self, environment: str, key: str) -> dict[str, Any]:
        with self._held(environment) as state:
            if state["keys"].get(key, {}).get("state") != "DONE":
                self._change_over(environment, state, [])
                state["keys"][key] = {"state": "DONE", "release_id": None}
                self._save(environment, state)
            self._settle(environment, state)
            return {"revision": key, "release_id": None}

    def keep(self, environment: str, key: str, release_id: str, digest: str) -> dict[str, Any]:
        """Takes away everything but this release, which must be running here now from exactly this file (CR-0112 point 5). It starts, restarts and deploys
        nothing: when the release is not running, nothing changes, and `kept` says so."""
        with self._held(environment) as state:
            if state["keys"].get(key, {}).get("state") not in ("DONE", "FAILED"):
                entry = next((r for r in state["active"] if (r["release_id"], r["digest"]) == (release_id, digest) and self._up(r) == (digest,)), None)
                if entry is None:
                    return {"kept": False}
                self._change_over(environment, state, [{**entry, "key": key, "percent": 100}])
                state["keys"][key] = {"state": "DONE", "release_id": release_id, "digest": digest, "percent": 100}
                self._save(environment, state)
            self._settle(environment, state)
            return {"kept": state["keys"][key]["state"] == "DONE", "revision": key, "release_id": release_id, "percent": 100, "digest": digest}

    def fail(self, environment: str, key: str, reason: str) -> None:
        with self._held(environment) as state:
            self._failed(environment, state, key, reason)

    def take_away(self, environment: str, key: str, stays: str, reason: str) -> None:
        """A rollback whose earlier release `stays` may not or cannot come back: every other release leaves the traffic and is ended, and nothing is started.
        What the environment has of `stays` is left as it is found, for a person. The key is spent only when the door and the engine confirm it."""
        with self._held(environment) as state:
            left = [r for r in state["active"] if r["release_id"] == stays][:1]
            self._change_over(environment, state, [{**r, "percent": 100} for r in left])
            state["keys"].setdefault(key, {}).update(state="FAILED", reason=reason[:600])
            self._save(environment, state)

    def _failed(self, environment: str, state: dict[str, Any], key: str, reason: str) -> None:
        """The verdict is written down with what must go, before anything is tried: whoever comes again finds a spent key and never starts this release."""
        stay = [r for r in state["active"] if r["key"] != key]
        state["keys"].setdefault(key, {}).update(state="FAILED", reason=reason[:600])
        if stay and len(stay) != len(state["active"]):           # one that serves everybody is not taken away without another
            stay[0] = {**stay[0], "percent": 100 - sum(r["percent"] for r in stay[1:])}
            self._change_over(environment, state, stay)
        else:
            self._save(environment, state)
            self._settle(environment, state)

    def _change_over(self, environment: str, state: dict[str, Any], active: list[dict[str, Any]]) -> None:
        """Writes down what serves and what must go, then the door, then the containers nobody is sent to any more."""
        stays = {r["container"] for r in active}
        for r in state["active"]:
            if r["container"] not in stays:
                self._leave(state, r)
        state["active"], state["leaving"] = active, [r for r in state.get("leaving", ()) if r["container"] not in stays]
        self._save(environment, state)
        self._route(environment, active)
        self._settle(environment, state)

    @staticmethod
    def _leave(state: dict[str, Any], entry: Mapping[str, Any]) -> None:
        if all(entry["container"] != r["container"] for r in state.get("leaving", ())):
            state["leaving"] = [*state.get("leaving", ()), dict(entry)]

    def _settle(self, environment: str, state: dict[str, Any]) -> None:
        """Ends what must go, and forgets it only when both say so: the door sends nothing there, and the engine has no such container. The engine is also
        asked for revisions that nobody wrote down here. Whatever is not confirmed stays written down for the next call."""
        serves = {r["container"] for r in state["active"]}
        gone = [r for r in state.get("leaving", ()) if r["container"] not in serves]
        there = {*(r["container"] for r in gone), *self._revisions(environment)} - serves
        if self._strays(environment, state["active"], there):
            self._route(environment, state["active"])
            until = time.monotonic() + CONFIRM_S
            while stray := self._strays(environment, state["active"], there):
                if time.monotonic() > until:
                    raise Unavailable(f"the release of {', '.join(stray)} was not confirmed to be out of the traffic of {environment}")
                time.sleep(0.1)
        if there := sorted(c for c in there if self._inspect(c)):
            time.sleep(1.0)                                      # time to answer what they had
            for c in there:
                self._docker("stop", "-t", "10", c)
            self._discard(there)
            if still := [c for c in there if self._inspect(c)]:
                raise Unavailable(f"{', '.join(still)} was not confirmed to be out of {environment}")
        if state.get("leaving"):
            state["leaving"] = []
            self._save(environment, state)

    def _strays(self, environment: str, active: Sequence[Mapping[str, Any]], gone: Iterable[str]) -> list[str]:
        """To which revisions beside `active` the door sends requests now. A door that is not there sends none."""
        try:
            shown = self.traffic(environment)["revisions"] or ()
        except Unavailable:
            if self._inspect(self._door(environment)).get("Running"):
                raise
            return []
        return sorted(r["key"] for r in shown if r["key"] not in {a["key"] for a in active} or r.get("host") in gone)

    def _revisions(self, environment: str) -> set[str]:
        """Every container of a revision that the engine has of this environment, whatever is written down here."""
        said = self._ok("ps", "-a", "--format", "{{.Names}}", "--filter", f"label={LABEL}={self.id}", "--filter", f"label=asmh.environment={environment}",
                        "--filter", "label=asmh.revision")
        return {c for c in said.split() if c.startswith(self._name(environment, "")[:-12])}

    # -------------------------------------------------------------------------------------------------- what it says
    def outcome(self, environment: str, key: str) -> dict[str, Any] | None:
        """`pending`: something that must go was not confirmed to be gone yet, so nothing here is over."""
        state = self._state(environment)
        done = state["keys"].get(key)
        return {**done, "pending": True} if done and state.get("leaving") else done

    def running(self, environment: str) -> tuple[Revision, ...]:
        """What the door sends traffic to and what runs there, both asked now. A revision whose container is down has no digest. What must go is among
        them as long as the door or the engine still has it, also when nothing else serves."""
        state = self._state(environment)
        serves = {r["container"] for r in state["active"]}
        going = [r for r in state.get("leaving", ()) if r["container"] not in serves]
        if not state["active"] and not going:
            return ()
        try:
            shown = self.traffic(environment)["revisions"] or ()
        except Unavailable:
            if state["active"] or self._inspect(self._door(environment)).get("Running"):
                raise
            shown = ()
        shares = {r["key"]: r["percent"] for r in shown}
        mine = {r["key"] for r in state["active"]}
        going = [r for r in going if r["key"] in shares and r["key"] not in mine or self._inspect(r["container"])]
        return (*(Revision(r["key"], r["release_id"], self._up(r), shares.get(r["key"], 0)) for r in state["active"]),
                *(Revision(r["key"], r["release_id"], self._up(r), 0 if r["key"] in mine else shares.get(r["key"], 0)) for r in going))

    def _up(self, entry: Mapping[str, Any]) -> tuple[str, ...]:
        """The file that the container of this revision runs from, measured; nothing when it is down."""
        seen, tree = self._inspect(entry["container"]), self._tree(entry["digest"])
        up = seen.get("Running") and seen.get("sources") and seen["sources"] <= {str(tree / d) for d in (bundle.SOURCE, bundle.ARTIFACT, bundle.DEPENDENCIES)}
        return (_measured(tree),) if up else ()

    def traffic(self, environment: str) -> dict[str, Any]:
        """The door's own word: the routes it uses, and what the real requests to each revision came to since it started."""
        return json.loads(self._ok("exec", self._door(environment), "python", "-I", "/router/router.py", "state"))

    def ask(self, environment: str, release_id: str, requests: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Puts these requests to the revision of this release, whatever its share: {"revision", "percent", "answers"}."""
        entry = next((r for r in self._state(environment)["active"] if r["release_id"] == release_id), None)
        if entry is None:
            return {"revision": None, "percent": 0, "answers": []}
        answers = self._asked(environment, entry, requests)
        if environment == PRODUCTION and not self._owner:        # what production answers can be a customer's record (CR-0137): how it answered is enough for its health
            answers = [{k: a[k] for k in ("code", "ms", "error") if k in a} for a in answers]
        return {"revision": entry["key"], "percent": entry["percent"], "answers": answers}

    def runtime(self, release_file: str) -> dict[str, Any]:
        """The runtime manifest inside a release file that was deployed here."""
        return json.loads((self._tree(release_file) / bundle.RUNTIME).read_text("utf-8"))

    def address(self, environment: str) -> str:
        """Where a browser on this machine finds the environment."""
        port = self._ok("port", self._door(environment), str(router.DOOR)).splitlines()[0].rpartition(":")[2]
        return f"http://{ADDRESS}:{port}/"

    def host(self, environment: str, release_id: str) -> str:
        """The address of the revision of this release on the environment's own network."""
        entry = next(r for r in self._state(environment)["active"] if r["release_id"] == release_id)
        return f"http://{entry['container']}:{entry['port']}"

    def beside(self, environment: str, image: str, command: Sequence[str], *, work: Path, to: str, timeout: float) -> subprocess.CompletedProcess:
        """Runs a tool on the environment's network, which has no way out, with the folder `work` at `to`; what it said. Never in production."""
        if environment == PRODUCTION:
            raise ValidationError("no tool runs beside production")
        name = f"asmh-{self.id}-tool"
        self._discard([name])
        try:
            return self._docker("run", "--name", name, "--network", self._net(environment), *self._labels(environment), "--cap-drop", "ALL",
                                "--security-opt", "no-new-privileges", "--memory", "4g", "--pids-limit", "2048", "--pull", "never",
                                "-v", f"{work}:{to}", image, *command, timeout=timeout)
        finally:
            self._discard([name])

    # -- for a copy that is thrown away (a drill, STAGING only): what production loses when something breaks
    def serve(self, environment: str, name: str, spec: Any) -> None:
        """A dependency service the harness provides (asmh.verify ServiceSpec), found by its name on the environment's network."""
        self._copy_only(environment)
        self._door_up(environment)
        files = ["-v", f"{spec.files}:/svc:ro"] if spec.files else []
        self._ok("run", "-d", "--name", self._service(environment, name), "--network", self._net(environment), "--network-alias", name,
                 *self._labels(environment), *HARDENING, *files, spec.image, *spec.command)

    def plug(self, environment: str, name: str, on: bool) -> None:
        self._copy_only(environment)
        there = self._net(environment) in self._ok("inspect", "--format", "{{json .NetworkSettings.Networks}}", self._service(environment, name))
        if on and not there:
            self._ok("network", "connect", "--alias", name, self._net(environment), self._service(environment, name))
        elif there and not on:
            self._ok("network", "disconnect", "-f", self._net(environment), self._service(environment, name))

    def cut_data(self, environment: str, store: str) -> None:
        """The product can use its stored data no more: neither open it, which the rights of the folder refuse, nor through a handle it
        already holds, because another program holds every lock SQLite needs for reading or writing."""
        self._copy_only(environment)
        volume, lock = self._data(environment), self._name(environment, "lock")
        self._discard([lock])
        self._ok("run", "-d", "--name", lock, "--network", "none", *self._labels(environment), *HARDENING, "--user", PRODUCT_USER, "-v",
                 f"{volume}:{stored_data.DATA}", self.image, "python", "-I", "-c", LOCKED, f"{stored_data.DATA}/{os.path.basename(store)}")
        until = time.monotonic() + 15
        while "locked" not in self._ok("logs", lock):
            if time.monotonic() > until or not self._inspect(lock).get("Running"):
                self._discard([lock])
                raise Unavailable("the stored data is in use without a pause, so it could not be taken away from the product")
            time.sleep(0.1)
        self._rights(volume, f"chown 0:0 {stored_data.DATA} && chmod 700 {stored_data.DATA}")

    def mend_data(self, environment: str) -> None:
        self._copy_only(environment)
        self._rights(self._data(environment), f"chmod 755 {stored_data.DATA} && chown {PRODUCT_USER} {stored_data.DATA}")
        self._discard([self._name(environment, "lock")])

    def data_locked(self, environment: str) -> bool:
        return bool(self._inspect(self._name(environment, "lock")).get("Running"))

    def _data(self, environment: str) -> str:
        return f"asmh-{self.id}-{environment.lower()}-data"

    def _rights(self, volume: str, command: str) -> None:
        self._ok("run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--user", "0", "-v",
                 f"{volume}:{stored_data.DATA}", self.image, "sh", "-c", command)

    def destroy_data(self, environment: str) -> None:
        """The disk with the stored data is gone, and with it the containers that used it."""
        self._copy_only(environment)
        for r in self._state(environment)["active"]:
            self._discard([r["container"]])
        self._discard([self._name(environment, "lock")])
        self._ok("volume", "rm", "-f", self._data(environment))

    def tried(self, environment: str, release_id: str, script: str, *args: str) -> bool:
        """Whether this Python script ends well as the product's user in the product's container."""
        return self._inside(environment, release_id, script, args).returncode == 0

    def said(self, environment: str, release_id: str, script: str) -> str:
        if (r := self._inside(environment, release_id, script, ())).returncode:
            raise Unavailable(f"a look into the product's container failed: {r.stderr.decode(errors='replace')[-300:]}")
        return r.stdout.decode()

    def command(self, environment: str, release_id: str, argv: Sequence[str], *, cwd: str, limit_s: int) -> int:
        """How this command of the product ended, run by the product's user in the product's container; only in the place of one check. {artifact},
        {source} and {target} as in asmh.verify's product validation; {new} is an empty folder that is gone afterwards, as is what a build puts out."""
        if not self._owner:
            raise ValidationError("a command of the product is only run in the place of one check")
        entry = next((r for r in self._state(environment)["active"] if r["release_id"] == release_id), None)
        if entry is None:
            raise Unavailable("the release does not run here")
        tree = self._tree(entry["digest"])
        name, own = json.loads((tree / bundle.ABOUT).read_text("utf-8"))["artifact"]["name"], "/tmp/.asmh-look"
        known = {"{artifact}": f"/artifact/{name}", "{source}": "/src", "{target}": INSTALL_ROOT, "{new}": f"{own}/new"}

        def put(word: str) -> str:
            for k, v in known.items():
                word = word.replace(k, v)
            return word
        r = self._docker("exec", "--user", PRODUCT_USER, "-e", f"ASMH_BUILD_OUT={own}/out", entry["container"], "sh", "-c",
                         f'rm -rf {own}; mkdir -p {own}/out {own}/new; cd "$1" || exit 126; shift; timeout -s KILL {limit_s} "$@"; code=$?; rm -rf {own}; exit $code',
                         "sh", put(cwd), *_with_deps(tree, [put(x) for x in argv]), timeout=limit_s + 60)
        return r.returncode

    def _inside(self, environment: str, release_id: str, script: str, args: Sequence[str]) -> Any:
        entry = next((r for r in self._state(environment)["active"] if r["release_id"] == release_id), None)
        r = None if entry is None else self._docker("exec", "--user", PRODUCT_USER, entry["container"], "python", "-I", "-c", script, *args)
        if r is None or r.returncode not in (0, 1):
            raise Unavailable(f"nothing could be tried in the product's container: {'it is not there' if r is None else r.stderr.decode(errors='replace')[-300:]}")
        return r

    @staticmethod
    def _copy_only(environment: str) -> None:
        if environment == PRODUCTION:
            raise ValidationError("nothing is broken in production")

    def _service(self, environment: str, name: str) -> str:
        return f"asmh-{self.id}-{environment.lower()}-svc-{hashlib.sha256(name.encode()).hexdigest()[:12]}"

    def crash(self, environment: str, release_id: str) -> None:
        """Kills the product's processes as a fault would (recovery check, STAGING only); the engine starts the container again."""
        if environment == PRODUCTION:
            raise ValidationError("nothing is crashed in production")
        entry = next(r for r in self._state(environment)["active"] if r["release_id"] == release_id)
        self._docker("exec", "--user", PRODUCT_USER, entry["container"], "sh", "-c", "kill -9 -1")

    def restarts(self, environment: str, release_id: str) -> int:
        entry = next(r for r in self._state(environment)["active"] if r["release_id"] == release_id)
        return int(self._inspect(entry["container"]).get("RestartCount", 0))

    def export(self, environment: str, runtime: Mapping[str, Any]) -> bytes | None:
        """A consistent copy of what the product stored here; None: nothing yet, or a product that stores nothing."""
        store = stored_data.store_of(runtime)
        return None if store is None else stored_data.exported(self._volume(environment), os.path.basename(store), image=self.image)

    def load(self, environment: str, runtime: Mapping[str, Any], data: bytes) -> None:
        """Gives an environment in which nothing runs yet this stored data."""
        store = stored_data.store_of(runtime)
        if store is None or self._state(environment)["active"]:
            raise ValidationError("stored data is only put where the product stores some and nothing runs")
        stored_data.loaded(self._volume(environment), os.path.basename(store), data, image=self.image)

    def identity(self) -> dict[str, str]:
        """What evidence of a check here binds as its environment."""
        return {"target": "containers on one machine", "image": self._ok("image", "inspect", "--format", "{{.Id}}", self.image).strip(),
                "engine": self._ok("version", "--format", "{{.Server.Version}}").strip()}

    def here(self) -> list[str]:
        """What the engine and the disk have of this one target now."""
        return [f"{kind} {n}" for kind, listing in LISTINGS.items() for n in self._ok(*listing, "--filter", f"label={LABEL}={self.id}").split()] + (
            [f"folder {self.root}"] if self.root.exists() else [])

    def remove(self) -> None:
        """Ends both environments with their data: for a test, and for an isolated copy of a drill. A project's end goes through `retire`."""
        for kind, listing, end in (("container", ("ps", "-aq"), ("rm", "-f")), ("volume", ("volume", "ls", "-q"), ("volume", "rm", "-f")),
                                   ("network", ("network", "ls", "-q"), ("network", "rm"))):
            for name in self._ok(*listing, "--filter", f"label={LABEL}={self.id}").split():
                self._ok(*end, name)
        shutil.rmtree(self.root, ignore_errors=True)

    # -- the end of the project. What the product stored is data, not infrastructure: it goes in its own step, after the legal holds
    def left(self, environment: str) -> list[str]:
        """Everything of the project that the engine and this folder still have in one environment, asked now, whatever made it (also the copies of
        drills). What belongs to no environment, such as the release files, is staging's: something is always named by exactly one of the two."""
        out = [f"{kind} {n}" for kind, listing in LISTINGS.items() if kind != "volume" for n in self._listed(listing, environment)]
        return sorted(out + [f"files {p.relative_to(self.root)}" for p in self._folders(environment)])

    def _folders(self, environment: str) -> list[Path]:
        """The folders and files to take away as a whole; the copies of stored data under `backups` are never among them."""
        places = {self._at(e): e for e in ENVIRONMENTS}
        out: list[Path] = []
        for p in sorted(self.root.iterdir()) if self.root.is_dir() else ():
            inside = sorted(p.iterdir()) if p.is_dir() and not p.is_symlink() else []
            if p in places:
                out += [p] if places[p] == environment and any(q.name != "backups" for q in inside) else []
            elif environment == STAGING:
                out += inside or [p]
        return out

    def data_left(self) -> list[str]:
        """The volumes with stored data, and the copies made before a change of production."""
        return sorted([f"volume {n}" for n in self._listed(LISTINGS["volume"])] + [f"backup {p.relative_to(self.root)}" for p in self.root.glob("*/backups/*")])

    def retire(self, environment: str, key: str, ends: Sequence[str], removes: Sequence[str]) -> dict[str, Any]:
        """One recorded order of the project's end (CR-0134): `ends` are the only revisions that may serve here still, and of what `left` names now
        only what the order names too is removed. Asked for again it finds nothing to do."""
        if others := {r["key"] for r in self._state(environment)["active"]} - set(ends):
            raise ValidationError(f"{environment.lower()} serves what this order does not name: {', '.join(sorted(others))}")
        state = self._state(environment)
        if state["active"] or state.get("leaving"):
            self.clear(environment, key)
        named = set(removes) & set(self.left(environment))
        for kind, end in (("container", ("rm", "-f", "-v")), ("network", ("network", "rm"))):
            for item in sorted(named):
                if item.startswith(f"{kind} "):
                    self._ok(*end, item.partition(" ")[2])
        for p in self._folders(environment):
            if f"files {p.relative_to(self.root)}" in named:
                for q in [q for q in p.iterdir() if q.name != "backups"] if p == self._at(environment) else [p]:
                    shutil.rmtree(q) if q.is_dir() and not q.is_symlink() else q.unlink()
                for empty in (p, p.parent):
                    if empty != self.root and empty.is_dir() and not any(empty.iterdir()):
                        empty.rmdir()
        return {"ended": sorted(ends), "removed": sorted(named)}

    def delete_data(self) -> None:
        for name in self._listed(LISTINGS["volume"]):
            self._ok("volume", "rm", name)
        for at in self.root.glob("*/backups"):
            shutil.rmtree(at)

    def _listed(self, listing: Sequence[str], environment: str | None = None) -> list[str]:
        mine = ("--filter", f"label=asmh.project={self.project_id}")
        if environment is None:
            return self._ok(*listing, *mine).split()
        production = self._ok(*listing, *mine, "--filter", f"label=asmh.environment={PRODUCTION}").split()
        return production if environment == PRODUCTION else sorted(set(self._ok(*listing, *mine).split()) - set(production))

    # -------------------------------------------------------------------------------------------------- containers
    def _start(self, environment: str, revision: Revision, state: Mapping[str, Any]) -> dict[str, Any]:
        digest, name = revision.digests[0], self._name(environment, revision.key)
        tree = self._tree(digest)
        if not tree.is_dir() or _measured(tree) != digest:
            shutil.rmtree(tree.parent, ignore_errors=True)
            tree.parent.mkdir(parents=True)
            with tempfile.TemporaryDirectory(dir=tree.parent) as part:
                bundle.opened(self.file(digest), digest, Path(part) / "tree")
                os.rename(Path(part) / "tree", tree)
        about, runtime = (json.loads((tree / n).read_text("utf-8")) for n in (bundle.ABOUT, bundle.RUNTIME))
        ready = runtime.get("readiness") or {}
        if ready.get("transport") == "TCP":
            raise DeployFailed("the door of this target speaks HTTP and the product a protocol of its own")
        self._door_up(environment)
        deps = (tree / bundle.DEPENDENCIES).is_dir()
        command = _with_deps(tree, [str(x) for x in (runtime.get("startup") or {}).get("command") or []])
        mounts = ["-v", f"{tree / bundle.SOURCE}:/src:ro", "-v", f"{tree / bundle.ARTIFACT}:/artifact:ro"]
        mounts += ["-v", f"{tree / bundle.DEPENDENCIES}:{PRODUCT_DEPS_ROOT}/{DEPS_DIR}:ro"] if deps else []
        store = stored_data.store_of(runtime)
        if environment == PRODUCTION and (known := state.get("store") or next(filter(None, (_file(self.runtime(r["digest"])) for r in state["active"])), None)):
            if _file(runtime) != known:                         # a canary, a full deployment and a rollback all start here
                raise DeployFailed(f"what production stores is in {known} and this release uses {_file(runtime) or 'no file'}: the customers' data would be left behind")
        if store:
            mounts += ["-v", f"{self._volume(environment)}:{stored_data.DATA}"]
            self._back_up(environment, revision.key, os.path.basename(store))
        env = {"PYTHONDONTWRITEBYTECODE": "1", **{str(k): str(v) for k, v in ((runtime.get("startup") or {}).get("env") or {}).items()}}
        self._discard([name])
        self._ok("run", "-d", "--init", "--name", name, "--restart", "unless-stopped", "--network", self._net(environment), *self._labels(environment),
                 "--label", f"asmh.release={revision.release_id}", "--label", f"asmh.revision={revision.key}", "--label", f"asmh.digest={digest}",
                 *HARDENING, *mounts, *(x for k, v in env.items() for x in ("-e", f"{k}={v}")), self.image, "sh", "-c",
                 _start_script(runtime, about["artifact"]["name"], command, store))
        return {"release_id": revision.release_id, "digest": digest, "container": name, "port": int(ready.get("port", 8080)),
                "ready_path": ready.get("ready_path", "/ready"), "timeout_s": float(ready.get("timeout_s", 20))}

    def _ready(self, environment: str, entry: Mapping[str, Any]) -> None:
        begun, up = time.monotonic(), None
        while True:
            if self._asked(environment, entry, [{"path": entry["ready_path"], "timeout": 2}])[0]["code"] == 200:
                return
            seen = self._inspect(entry["container"])
            if up is None and self._docker("exec", entry["container"], "test", "-e", "/tmp/.installed").returncode == 0:
                up = time.monotonic()
            if not seen.get("Running") or seen["RestartCount"] or time.monotonic() - (up or begun) > (entry["timeout_s"] if up else INSTALL_LIMIT_S + 30):
                tail = self._docker("logs", "--tail", "20", entry["container"])
                said = tail.stdout + tail.stderr
                if environment == PRODUCTION:                    # it can hold a customer's record: it stays with who runs production, and is not in the message
                    kept = self._at(environment) / LAST_WORDS
                    kept.unlink(missing_ok=True)
                    with open(os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                        f.write(said[-20_000:])
                    said = f"(what it wrote itself is in {kept} on the computer of production)".encode()
                raise DeployFailed(f"the product does not answer {entry['ready_path']}: {said.decode(errors='replace')[-400:]}")
            time.sleep(0.2)

    def _asked(self, environment: str, entry: Mapping[str, Any], requests: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        put = [{**r, "host": entry["container"], "port": entry["port"]} for r in requests]
        return json.loads(self._ok("exec", self._door(environment), "python", "-I", "/router/router.py", "ask", json.dumps(put),
                                   timeout=60 + sum(int(r.get("timeout", 5)) for r in requests)))

    def _inspect(self, container: str) -> dict[str, Any]:
        r = self._docker("inspect", container)
        if r.returncode:
            if b"o such" not in r.stderr:                        # "No such object": it is gone, which is an answer
                raise Unavailable(f"the container engine does not answer: {r.stderr.decode(errors='replace')[-300:]}")
            return {}
        d = json.loads(r.stdout)[0]
        return {"Running": d["State"]["Running"] and not d["State"]["Restarting"], "RestartCount": d["RestartCount"],
                "sources": {m["Source"] for m in d["Mounts"] if m["Type"] == "bind"}}

    def _door_up(self, environment: str) -> None:
        door, net = self._door(environment), self._net(environment)
        if self._inspect(door).get("Running"):
            return
        self._discard([door])
        if self._docker("network", "inspect", net).returncode:
            self._ok("network", "create", "--internal", *self._labels(environment), net)       # a product reaches nothing outside
        code, routes = self._at(environment) / "router", self._at(environment) / "route"
        code.mkdir(parents=True, exist_ok=True)
        routes.mkdir(exist_ok=True)
        shutil.copyfile(router.__file__, code / "router.py")
        (code / "router.py").chmod(0o644)
        self._ok("create", "--name", door, "--restart", "unless-stopped", *self._labels(environment), "-p", f"{ADDRESS}:{self.ports.get(environment, '')}:{router.DOOR}",
                 *HARDENING, "-v", f"{code}:/router:ro", "-v", f"{routes}:/route:ro", self.image, "python", "-I", "/router/router.py", "serve")
        self._ok("network", "connect", net, door)
        self._ok("start", door)
        until = time.monotonic() + 20
        while self._docker("exec", door, "python", "-I", "/router/router.py", "state").returncode:
            if time.monotonic() > until:
                raise Unavailable("the door of the environment did not start")
            time.sleep(0.1)

    def _back_up(self, environment: str, key: str, store: str) -> None:
        """Before anything else gets at the stored data of production. A rollback never uses it: that is a person's decision."""
        if environment != PRODUCTION or not (data := stored_data.exported(self._volume(environment), store, image=self.image)):
            return
        at = self._at(environment) / "backups"
        at.mkdir(mode=0o700, exist_ok=True)
        kept = sorted(at.iterdir())                                                # numbered, not dated: a clock set back must not make the newest the oldest
        number = int(kept[-1].name.split("-")[0]) + 1 if kept else 1
        (at / f"{number:012d}-{key}.sqlite").write_bytes(data)
        for old in sorted(at.iterdir())[:-BACKUPS]:
            old.unlink()

    def _volume(self, environment: str) -> str:
        self._open()
        name = f"asmh-{self.id}-{environment.lower()}-data"
        if self._docker("volume", "inspect", name).returncode:
            self._ok("volume", "create", *self._labels(environment), name)
        self._ok("run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--user", "0", "-v", f"{name}:{stored_data.DATA}", self.image,
                 "chown", PRODUCT_USER, stored_data.DATA)
        return name

    # -------------------------------------------------------------------------------------------------- names, state, engine
    def _name(self, environment: str, key: str) -> str:
        return f"asmh-{self.id}-{environment.lower()}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"

    def _door(self, environment: str) -> str:
        return f"asmh-{self.id}-{environment.lower()}-door"

    def _net(self, environment: str) -> str:
        return f"asmh-{self.id}-{environment.lower()}"

    def _labels(self, environment: str) -> tuple[str, ...]:
        return ("--label", f"{LABEL}={self.id}", "--label", f"asmh.project={self.project_id}", "--label", f"asmh.environment={environment}", *self._owner)

    def _tree(self, digest: str) -> Path:
        return self.root / "releases" / digest.removeprefix("sha256:") / "tree"

    def _at(self, environment: str) -> Path:
        if environment not in ENVIRONMENTS:
            raise ValidationError(f"no environment {environment!r}")
        return self.root / environment.lower()

    @contextmanager
    def _held(self, environment: str) -> Iterator[dict[str, Any]]:
        """One change of an environment at a time, across processes."""
        self._open()
        at = self._at(environment)
        (at / "route").mkdir(parents=True, exist_ok=True)
        with open(at / "lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield self._state(environment)

    def _open(self) -> None:
        if self.closed:
            raise Unavailable("the time of this environment is over")

    def _state(self, environment: str) -> dict[str, Any]:
        file = self._at(environment) / "state.json"
        if not file.exists():
            return {"active": [], "keys": {}}
        state = documents.read(file, "the state of the environment", refuse=Unavailable)
        if not isinstance(state.get("active"), list) or not isinstance(state.get("keys"), dict) or not isinstance(state.get("leaving", []), list):
            raise Unavailable(f"the state of the environment {file} lacks what is active in it")
        return state

    def _save(self, environment: str, state: Mapping[str, Any]) -> None:
        replace_file(self._at(environment) / "state.json", state)

    def _route(self, environment: str, active: Sequence[Mapping[str, Any]]) -> None:
        replace_file(self._at(environment) / "route" / "route.json",
                 {"revisions": [{"key": r["key"], "host": r["container"], "port": r["port"], "percent": r["percent"]} for r in active]})

    def _discard(self, containers: Sequence[str]) -> None:
        for c in containers:
            if self._inspect(c):
                self._ok("rm", "-f", c)

    def _docker(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(["docker", *args], capture_output=True, env=_ENV, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Unavailable(f"the container engine did not answer docker {args[0]}: {type(e).__name__}") from None

    def _ok(self, *args: str, timeout: float = 120) -> str:
        r = self._docker(*args, timeout=timeout)
        if r.returncode:
            raise Unavailable(f"docker {args[0]} failed: {r.stderr.decode(errors='replace')[-400:]}")
        return r.stdout.decode(errors="replace")


def replace_file(file: Path, content: Mapping[str, Any]) -> None:
    part = file.with_name(f".{file.name}.part")
    with open(part, "w", encoding="utf-8") as f:
        json.dump(content, f)
        f.flush()
        os.fsync(f.fileno())
    part.chmod(0o644)
    os.replace(part, file)


def _with_deps(tree: Path, argv: Sequence[str]) -> list[str]:
    """The command with the release's own packages importable."""
    deps = sorted((d.name for d in (tree / bundle.DEPENDENCIES).iterdir()), key=int) if (tree / bundle.DEPENDENCIES).is_dir() else []
    return with_dependencies(list(argv), InstalledDependencies(tree / bundle.DEPENDENCIES, tuple(deps), ()), root=PRODUCT_DEPS_ROOT)


def _measured(tree: Path) -> str:
    with workdirs.held("release-digest") as work:
        try:
            return bundle.pack(tree, Path(work) / "again.tar")
        except (OSError, ValidationError):
            return "sha256:" + "0" * 64                          # changed so far that it is no release file any more


def _start_script(runtime: Mapping[str, Any], artifact: str, command: Sequence[str], store: str | None) -> str:
    """Installs once, puts the stored data where the volume is, and becomes the product. A container the engine starts again only does the
    last step: its disk is kept."""
    script = (runtime.get("install") or {}).get("script")
    if not isinstance(script, str) or not command:
        raise DeployFailed("the runtime manifest names no install script or no startup command")
    q = shlex.quote
    keep = "" if not store else (
        f'mkdir -p {q(os.path.dirname(store))}; at={stored_data.DATA}/{q(os.path.basename(store))}; '
        f'if [ -e {q(store)} ] && [ ! -e "$at" ]; then mv {q(store)} "$at"; fi; rm -f {q(store)}; ln -s "$at" {q(store)}; ')
    return (f"set -e; if [ ! -e /tmp/.installed ]; then timeout -s KILL {INSTALL_LIMIT_S} sh /src/{q(script)} /artifact/{q(artifact)} {INSTALL_ROOT}; "
            f"{keep}touch /tmp/.installed; fi; cd {INSTALL_ROOT}; exec {shlex.join(command)}")


# Holds the lock bytes of SQLite's file format (from 1 GiB, 512 bytes), or of its WAL index
# (bytes 120 to 127) where one exists: a connection in WAL mode keeps a shared lock on the file itself all the time.
LOCKED = """
import fcntl, os, sys, time
held = []
wal = (sys.argv[1] + "-shm", 120, 8)
for path, start, length in [wal] if os.path.exists(wal[0]) else [(sys.argv[1], 0x40000000, 512)] if os.path.exists(sys.argv[1]) else []:
    f = open(path, "r+b"); held.append(f)
    until = time.monotonic() + 10
    while True:
        try: fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB, length, start); break
        except OSError:
            if time.monotonic() > until: sys.exit(1)
            time.sleep(0.01)
print("locked", flush=True)
time.sleep(3600)
"""


# ---------------------------------------------------------------------------------------------------- the adapters
class ReleaseAdapter:
    """perform and observe of one intent kind (asmh.core.intents.TargetAdapter). The verifier is asked again here, right before the target
    is touched, and what is deployed is the file it named (FR-RL-03): what the intent says is only compared with it."""

    def __init__(self, kind: str, engine: Any, target: DeployTarget, verifier: Any, health: Any):
        self.kind, self.engine, self.target, self.verifier, self.health = kind, engine, target, verifier, health

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> dict[str, Any]:
        params, environment, key = intent["params"], self._environment(intent), intent["idempotency_key"]
        if (done := self.target.outcome(environment, key) or {}).get("state") == "FAILED":         # decided: only what must go is still to do, nothing is tried again
            if self.kind == "ROLLBACK" and params.get("remains") is not None:
                self.target.take_away(environment, key, params["restores"], done["reason"])
            else:
                self.target.fail(environment, key, done["reason"])
            raise DeployFailed(done["reason"])
        if self.kind == "ROLLBACK" and "removes" in params:
            return dict(self.target.retire(environment, key, params["ends"], params["removes"]))
        if self.kind == "ROLLBACK" and params.get("remains") is not None:                # CR-0112 point 5: first only taken away, nothing is started
            done = dict(self.target.keep(environment, key, params["restores"], params["remains"]))
            if done["kept"]:
                return done
        if self.kind == "ROLLBACK" and params["restores"] is not None:
            try:
                if (intent.get("permission") or {}).get("may_start") is not True:
                    raise DeployFailed(f"{params['restores']} does not run in {environment} from its file, and it does not pass the release decision: it is not started")
                return dict(self.target.apply(environment, self._revision(key, params["restores"], 100)))
            except (DeployFailed, PolicyDenied) as e:
                if params.get("remains") is None:                # the failed release serves everybody: only a release that can replace it ends that
                    if isinstance(e, PolicyDenied):
                        raise
                    self.target.fail(environment, key, e.detail)
                else:
                    self.target.take_away(environment, key, params["restores"], e.detail)
                raise DeployFailed(e.detail) from None
        if self.kind == "ROLLBACK":
            return dict(self.target.clear(environment, key))
        with self.engine.store.read() as u:
            why = self.verifier.claim_refusal(ReadView(u), {**intent, "kind": self.kind})
        if why is not None:
            raise DeployFailed(f"the deployment verifier refuses: {why}")
        wanted = self._revision(key, params["release_id"], 100)
        if self.kind != "DEPLOY_FULL":
            return dict(self.target.apply(environment, replace(wanted, percent=CANARY_PERCENT if self.kind == "DEPLOY_CANARY" else 100)))
        for percent in FULL_STAGES:
            done = self.target.apply(environment, replace(wanted, percent=percent))
            if percent < 100:
                seen = self.health.read(params["release_id"], environment)
                if seen.verdict == "FAILED":
                    self.target.fail(environment, key, f"at {percent} percent: {seen.reason}")
                    raise DeployFailed(f"unhealthy at {percent} percent: {seen.reason}")
                if seen.verdict != "HEALTHY":
                    raise Unavailable(f"the health at {percent} percent could not be read: {seen.reason}")
        return dict(done)

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        """external-operations.yaml: asked of the target, never of what `perform` said."""
        params, environment, key = intent["params"], self._environment(intent), intent["idempotency_key"]
        done = self.target.outcome(environment, key) or {}
        now = self.target.running(environment)
        detail = {"running": [vars(r) | {"digests": list(r.digests)} for r in now], "outcome": dict(done)}
        if done.get("state") == "FAILED":
            back = self.kind == "ROLLBACK" and params.get("remains") is not None         # not over while the failed release is still there (CR-0112)
            return ("ABSENT" if done.get("pending") or back and any(r.release_id != params["restores"] for r in now) else "DIFFERENT"), detail
        if self.kind == "ROLLBACK" and "removes" in params:      # the end of the project: done is when nothing serves and nothing it names is there
            there = sorted(set(params["removes"]) & set(self.target.left(environment)))
            return ("ABSENT" if now or there else "PRESENT"), {**detail, "left": there}
        if self.kind == "ROLLBACK" and params["restores"] is None:
            return ("PRESENT" if not now else "ABSENT"), detail
        mine = next((r for r in now if r.key == key), None)
        if mine is None or done.get("state") != "DONE" or self.kind == "DEPLOY_FULL" and mine.percent < 100:
            return "ABSENT", detail                             # not or not wholly done: the same key goes on where it stopped
        wanted = self._revision(key, params["restores"] if self.kind == "ROLLBACK" else params["release_id"], 100)
        same = (mine.release_id, mine.digests) == (wanted.release_id, wanted.digests)
        alone = self.kind in ("DEPLOY_CANARY",) or len(now) == 1
        return ("PRESENT" if same and alone else "DIFFERENT"), detail

    def _environment(self, intent: Mapping[str, Any]) -> str:
        if self.kind in STAGE_OF_INTENT:
            return STAGE_OF_INTENT[self.kind]
        side = str(intent["target"]).partition("/")[0].upper()   # a rollback is of the environment its release was in
        if side not in ENVIRONMENTS:
            raise ValidationError(f"the target {intent['target']!r} names no environment")
        return side

    def _revision(self, key: str, release_id: str, percent: int) -> Revision:
        with self.engine.store.read() as u:
            m = manifest_record(ReadView(u), release_id)
        return Revision(key, release_id, tuple(a["digest"] for a in m["artifacts"]), percent)


def release_adapters(engine: Any, target: DeployTarget, verifier: Any, health: Any) -> dict[str, ReleaseAdapter]:
    """{intent kind: TargetAdapter} for the executor and the reconciler. PUBLISH has none: nothing is published to a registry here, and the
    executor treats a kind without an adapter as an unknown outcome."""
    return {k: ReleaseAdapter(k, engine, target, verifier, health) for k in ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK")}
