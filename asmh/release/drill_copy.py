"""One isolated copy of a release for the drills of the operations part (asmh.ops.drills.DrillTarget; FR-OP-06, S6.2.2).

A `ContainerTarget` in a folder of its own: its network leads nowhere, its stored data begins empty and holds nothing but what the drill wrote,
and all of it is taken away afterwards. The copy runs the release file itself, opened by its digest.

What a drill sees is asked of the product now. A marker is written through an operation the product declares (or its sitemap names) and read
back through another. A product with no such pair is one of two: it stores nothing (`stores` is False), which needs three (asmh.release.stateless):
the approved design says so, its manifest and sitemap say nothing else, and no file in its container changed while everything that design and
manifest name was asked and answered. Or it stores something nobody can see come back, or the look was not complete, and then the drill breaks
off with that reason: it is no PASS.
A backup is a consistent copy of the store that the harness keeps outside the place; the restore puts it into a new place and starts the
release there, which is what the harness would do for production.

Dependencies: the product's own store is cut by taking the rights to its folder and SQLite's locks away. A service is a container the harness provides
(`services`, trusted configuration), cut by taking it off the network. Any other declared dependency cannot be cut here, and says so."""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import Unavailable, ValidationError, new_id, workdirs
from asmh.release import bundle, stateless, stored_data
from asmh.release.model import STAGING
from asmh.release.operations import Operation, asked_for, operations, sitemap, sitemap_path
from asmh.release.targets import ContainerTarget, Revision

WORKS, REFUSES, DEAD = "WORKS", "REFUSES", "DEAD"
MARKER = re.compile(r"drill-[0-9A-Za-z_]+")
SECURITY_TXT, SECURITY_MD = "/.well-known/security.txt", ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
OPENED = """
import sqlite3, sys
try:
    c = sqlite3.connect("file:" + sys.argv[1] + "?mode=rw", uri=True, timeout=2)
    c.execute("BEGIN IMMEDIATE"); c.execute("SELECT count(*) FROM sqlite_master").fetchone(); c.rollback()
except sqlite3.Error: sys.exit(1)
"""
# every file and folder the product's user made or may write to, wherever it is, by content; what of it cannot be read is named and not passed over
FILES = """
import hashlib, json, os, stat
out, unread, me = {}, [], os.getuid()
def closed(e):
    try:
        if os.lstat(e.filename).st_uid == me or os.access(e.filename, os.W_OK): unread.append(e.filename)
    except FileNotFoundError: pass
for top in sorted(os.listdir("/")):
    if top in ("proc", "sys", "src", "artifact"): continue
    for at, dirs, files in os.walk("/" + top, onerror=closed):
        for n in files + dirs:
            p = os.path.join(at, n)
            try:
                s = os.lstat(p)
                if s.st_uid != me and (stat.S_ISLNK(s.st_mode) or not os.access(p, os.W_OK)): continue
                if stat.S_ISREG(s.st_mode): out[p] = hashlib.sha256(open(p, "rb").read()).hexdigest()
                else: out[p] = os.readlink(p) if stat.S_ISLNK(s.st_mode) else str(s.st_mode)
            except FileNotFoundError: pass
            except OSError: unread.append(p)
print(json.dumps({"files": out, "unread": unread}))
"""
SETTLE_S = 2                                   # what a product writes after it answered is written by then
PATIENCE_S = 12                                # SQLite itself tries for ten seconds to read a store in WAL mode it cannot lock
KEEP = 2_000_000                               # of an answer that lists what is stored


class DrillCopy:
    """`manifest(release id)`: the release manifest; `file(digest)`: the bytes of a release file; `services`: {name: asmh.verify ServiceSpec}.
    `design()`: {"digest", "interfaces"} of the approved design in force, None where there is none; only a product that stores nothing needs it."""

    def __init__(self, project_id: str, *, manifest: Callable[[str], Mapping[str, Any]], file: Callable[[str], bytes],
                 services: Mapping[str, Any] | None = None, design: Callable[[], Mapping[str, Any] | None] = lambda: None, **target: Any):
        self.project_id, self.manifest, self.file, self.services, self.how = project_id, manifest, file, dict(services or {}), target
        self.design = design
        self._nothing: dict[str, Any] = {}
        self._work: Path | None = None
        self._place: ContainerTarget | None = None
        self._stores: bytes | None = None
        self._pair: tuple[Operation, str, Operation] | None = None
        self._n, self._cut = 0, False
        self._release: tuple[str, str] = ("", "")
        self._wanted: list[dict[str, Any]] = []
        self._usual: list[Any] = []

    # ------------------------------------------------------------------------------------------------ the place
    def start(self, release_id: str) -> None:
        self.stop()
        m = self.manifest(release_id)
        if m["project_id"] != self.project_id or len(m["artifacts"]) != 1:
            raise ValidationError(f"{release_id} is not a release of this project with one file")
        self._release = (release_id, m["artifacts"][0]["digest"])
        self._work = workdirs.make("release-drill")
        self._begin(None)
        self._pair = None
        said = sitemap(self._asked({"path": sitemap_path(self._runtime())}))
        self._wanted = asked_for(self._runtime(), said)
        self._pair = self._operations(said)
        if self._pair is None:
            self._stores_nothing(said)

    def stores(self) -> bool:
        """False: this product stores nothing, so a drill has no data to lose and to restore, only the place itself."""
        self._here()
        return self._pair is not None

    def nothing(self) -> dict[str, Any]:
        """What it rests on that this product stores nothing, for the record of the drill."""
        return dict(self._nothing)

    def _stores_nothing(self, served: Mapping[str, Any]) -> None:
        """Everything is asked twice, and what it leaves behind the second time is data (the first time may also fill caches)."""
        design, runtime = self.design(), self._runtime()
        if design is None or (why := stateless.kept(design, runtime, served)) is not None:
            raise ValidationError(f"{'no approved design says that the product keeps nothing' if design is None else why}, and no operation of it stores a text that another one shows, "
                                  "so nobody can see whether a restore worked")
        self._wanted = [*self._wanted, *stateless.also_asked(design, self._wanted)]
        self._usual = [a["code"] for a in self._asked(*self._wanted)]
        if missed := stateless.unseen(design, runtime, served, list(zip(self._wanted, self._usual, strict=True))):
            raise ValidationError(f"that the product keeps nothing was not seen, because these did not work when they were asked: {', '.join(missed[:5])}")
        before = self._files()
        self._asked(*self._wanted)
        time.sleep(SETTLE_S)
        after = self._files()
        if changed := sorted(k for k in after.keys() | before.keys() if after.get(k) != before.get(k)):
            raise ValidationError(f"the product declares no store and yet it keeps something in {', '.join(changed[:5])}, so a restore would lose it unseen")
        self._nothing = {"design": design["digest"], "asked": len(self._wanted), "files_seen": len(after)}

    def _files(self) -> dict[str, str]:
        got = json.loads(self._here().said(STAGING, self._release[0], FILES))
        if got["unread"]:
            raise ValidationError(f"the product has files that the harness cannot read, so nobody can see whether it keeps something: {', '.join(got['unread'][:5])}")
        return dict(got["files"])

    def _begin(self, stores: bytes | None) -> None:
        """A new place with this stored data and the release in it."""
        self._n, self._cut = self._n + 1, False
        assert self._work is not None
        place = self._place = ContainerTarget(self._work / f"place-{self._n}", self.project_id, file=self.file, passing=True, **self.how)
        for name, spec in self.services.items():
            place.serve(STAGING, name, spec)
        runtime = self._runtime()
        if stores is not None:
            place.load(STAGING, runtime, stores)
        place.apply(STAGING, Revision(f"drill-{self._n}", self._release[0], (self._release[1],), 100))

    def _runtime(self) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(dir=self._work) as at:
            return dict(bundle.opened(self.file(self._release[1]), self._release[1], Path(at) / "file").runtime)

    def _here(self) -> ContainerTarget:
        if self._place is None:
            raise Unavailable("the copy of the release does not run")
        return self._place

    def stop(self) -> None:
        if self._place is not None:
            self._place.remove()
        if self._work is not None:
            workdirs.release(self._work)
        self._place = self._work = self._stores = self._pair = None

    def describe(self) -> Mapping[str, Any]:
        """Also of a copy that is stopped: the drill's record is written then."""
        place = self._place or ContainerTarget(Path(tempfile.gettempdir()) / "asmh-no-place", self.project_id, file=self.file, passing=True, **self.how)
        return {**place.identity(), "copy": "isolated, thrown away after the drill", "services": {n: s.image for n, s in sorted(self.services.items())}}

    # ------------------------------------------------------------------------------------------------ the product's own word
    def _asked(self, *requests: Mapping[str, Any]) -> list[dict[str, Any]]:
        return self._here().ask(STAGING, self._release[0], [{"timeout": PATIENCE_S, "keep": KEEP, **r} for r in requests])["answers"] or [{"code": None}] * len(requests)

    def _operations(self, said: Mapping[str, Any]) -> tuple[Operation, str, Operation] | None:
        """(what writes, the field for the marker, what shows it), found by trying: only a pair that works is taken."""
        known = operations(self._runtime(), said)
        shows = [o for o in known if o.reads and "{" not in o.path]
        for w in known:
            for name in [k for k, v in (w.body or {}).items() if isinstance(v, str)] if not w.reads and "{" not in w.path else []:
                marker = f"drill-{new_id('evt')}"
                if not self._ok(self._asked(self._written(w, name, marker))[0]):
                    continue
                for r in shows:
                    if marker in (self._asked(r.request)[0].get("text") or ""):
                        return w, name, r
        return None

    @staticmethod
    def _written(op: Operation, name: str, marker: str) -> dict[str, Any]:
        return {**op.request, "body": {**(op.body or {}), name: marker}}

    @staticmethod
    def _ok(answer: Mapping[str, Any]) -> bool:
        return answer["code"] is not None and 200 <= answer["code"] < 300

    @staticmethod
    def _refusal(code: int) -> bool:
        return 400 <= code < 500 or code == 503

    def _known(self) -> tuple[Operation, str, Operation]:
        if self._pair is None:
            raise ValidationError("the product stores nothing, so nothing can be written to it")
        return self._pair

    def ask(self) -> str:
        """Storing and showing, both now; for a product that stores nothing every page and operation, which must answer as they did at the start.
        A refusal is an answer of 4xx or 503; 500 and the like, silence and a late answer are none."""
        self._here()
        if self._pair is None:
            now = [a["code"] for a in self._asked(*self._wanted)]
            return WORKS if now == self._usual else REFUSES if all(n == u or n is not None and self._refusal(n) for n, u in zip(now, self._usual, strict=True)) else DEAD
        w, name, r = self._pair
        marker = f"drill-{new_id('evt')}"
        wrote, shown = self._asked(self._written(w, name, marker), r.request)
        if self._ok(wrote) and self._ok(shown):
            return WORKS if marker in (shown.get("text") or "") else DEAD
        return REFUSES if all(self._ok(a) or a["code"] is not None and self._refusal(a["code"]) for a in (wrote, shown)) else DEAD

    def write(self, marker: str) -> None:
        w, name, _ = self._known()
        if not MARKER.fullmatch(marker):
            raise ValidationError(f"{marker!r} is no marker of a drill")
        got = self._asked(self._written(w, name, marker))[0]
        if not self._ok(got):
            raise Unavailable(f"the product did not store the marker: it answered {got['code']}")

    def markers(self) -> set[str]:
        got = self._asked(self._known()[2].request)[0]
        return set(MARKER.findall(got.get("text") or "")) if self._ok(got) else set()

    def published(self) -> str:
        """Its security.txt and its SECURITY.md: where the ones who found something look."""
        got = self._asked({"path": SECURITY_TXT})[0]
        out = [got["text"]] if self._ok(got) else []
        with tempfile.TemporaryDirectory(dir=self._work) as at:
            source = bundle.opened(self.file(self._release[1]), self._release[1], Path(at) / "file").root / bundle.SOURCE
            out += [f.read_text("utf-8", "replace")[:20_000] for f in (source / n for n in SECURITY_MD) if f.is_file() and not f.is_symlink()]
        return "\n".join(out)

    # ------------------------------------------------------------------------------------------------ what a drill does to it
    def backup(self) -> None:
        got = self._here().export(STAGING, self._runtime())
        if got is None:
            raise ValidationError("the product declares no store or has none yet, so there is nothing to back up")
        self._stores = got

    def lose(self, everything: bool) -> None:
        place = self._here()
        if everything:
            place.remove()                                      # containers, network, stored data and files of the place; not the backup
        elif self._pair is None:
            raise ValidationError("the product stores nothing, so there is no stored data to lose")
        else:
            place.destroy_data(STAGING)

    def restore(self) -> None:
        if self._stores is None and self._pair is not None:
            raise ValidationError("there is no backup to restore from")
        self._here().remove()
        self._begin(self._stores)

    def _kind(self, dependency: str) -> str:
        if dependency in self.services:
            return "service"
        declared = [d for d in self._runtime().get("dependencies") or [] if d.get("name") == dependency]
        if dependency == "store" or declared and declared[0].get("kind") == "sqlite":
            if stored_data.store_of(self._runtime()) is not None:
                return "store"
        raise ValidationError(f"the harness provides no {dependency!r} to this copy, so it cannot be cut")

    def cut(self, dependency: str) -> None:
        self._switch(dependency, False)

    def mend(self, dependency: str) -> None:
        self._switch(dependency, True)

    def _switch(self, dependency: str, on: bool) -> None:
        if self._kind(dependency) == "store":
            if on:
                self._here().mend_data(STAGING)
            else:
                self._here().cut_data(STAGING, str(stored_data.store_of(self._runtime())))
            self._cut = not on
        else:
            self._here().plug(STAGING, dependency, on)

    def reaches(self, dependency: str) -> bool:
        """Tried now by the product's own user in the product's own container."""
        if self._kind(dependency) == "store":
            return self._here().tried(STAGING, self._release[0], OPENED, str(stored_data.store_of(self._runtime()))) or \
                self._cut and not self._here().data_locked(STAGING)     # a handle from before the cut works again without the locks
        return self._here().tried(STAGING, self._release[0], "import socket, sys\nsocket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()",
                                  dependency, str(self.services[dependency].port))


def keeps_nothing(project_id: str, m: Mapping[str, Any], file: bytes, design: Callable[[], Mapping[str, Any] | None]) -> dict[str, Any]:
    """What shows that the product of this release keeps nothing (CR-0133); refused where the approved design or the look at a copy does not show it."""
    copy = DrillCopy(project_id, manifest=lambda _rid: m, file=lambda _digest: file, design=design)
    try:
        copy.start(m["release_id"])
        if copy.stores():
            raise ValidationError("the manifest declares no store and the product stores what it is told")
        return copy.nothing()
    finally:
        copy.stop()


__all__ = ["DrillCopy", "keeps_nothing"]
