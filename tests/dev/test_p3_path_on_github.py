"""The path of phases 3 to 6 with the host that waits (tests/dev/path_host.py: RealHost), S3.1.1 and S3.1.2.

`test_on_the_real_repository` runs only from its start command (tests/dev/path_on_github.py) on the owner's computer. The others use the stand-in of
GitHub with the App's own endpoints and a main that has a history of its own, as the real one: they show that the waiting host finds its way, and
nothing about GitHub."""
from __future__ import annotations

import contextlib
import functools
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterator

import pytest

from asmh.core.api import Unavailable
from tests.dev import path_on_github as START
from tests.dev import release_world as W
from tests.dev.fake_github import REPO
from tests.dev.path_host import BODY, TITLE, RealHost
from tests.dev.path_world import BY_HAND, TPC, PathWorld
from tests.dev.test_p36_path import STAND_INS, walk
from tests.dev.test_p3_connection_check import GitHub
from tests.dev.test_verify_service import needs_grader
from tools.repository_host_check import FILE, TEXT, Setup

CHECK = "product-tests"
KIT = Path(__file__).resolve().parents[2] / "candidates/phase3/demo-repository/github"


def app_key(at: Path) -> Path:
    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric import rsa
    at.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL,
                                                                                                S.NoEncryption()))
    at.chmod(0o600)
    return at


class Town:
    """The stand-in's GitHub with its people. They act only while the host waits: one deed for each pause, and time goes by."""

    def __init__(self, at: Path, *, more: dict[str, str] | None = None):
        at.mkdir()
        seed, bare = at / "seed", at / "github.git"
        seed.mkdir()
        W.git(at, "init", "-q", "-b", "main", str(seed))
        for says, files in (("Initial commit", {"README.md": "# The test repository\n"}),
                            ("Code owners and the check", {".github/CODEOWNERS": "* @olivia\n",
                                                           ".github/workflows/product-tests.yml": (KIT / "workflows/product-tests.yml").read_text()}),
                            ("A test that every file has an owner", {FILE: TEXT, **(more or {})})):
            for name, text in files.items():
                (seed / name).parent.mkdir(parents=True, exist_ok=True)
                (seed / name).write_text(text)
            W.git(seed, "add", "-A")
            W.git(seed, "-c", "user.name=o", "-c", "user.email=o@x", "commit", "-q", "-m", says)
        W.git(at, "clone", "-q", "--bare", str(seed), str(bare))
        self.gh, self.key, self.said, self.pauses, self.world = GitHub(bare), app_key(at / "app.pem"), [], 0, None
        self.gh.protection["required_status_checks"].update(contexts=[CHECK], checks=[{"context": CHECK, "app_id": 15368}])
        self.gh.issue(2, "An older one", "It was never closed.", label_by="olivia", author="olivia")
        self.start = self.gh.head("main")

    def setup(self, state: Path, **kw) -> Setup:
        return Setup(REPO, "1", self.key, state, check=CHECK, api=self.gh.url, git_url=str(self.gh.repo), **{"wait_s": 3600.0, "pause_s": 0.0, **kw})

    def pause(self, _s: float) -> None:
        self.pauses += 1
        if self.world is not None:
            self.world.clock.advance(minutes=3)              # the list of known security holes counts for 24 hours and is published once a day: late in that day only hours are left
        if self.gh.issues[2]["state"] == "open":
            self.gh.issues[2]["state"] = "closed"
        elif not any(i["title"].startswith(TITLE) for i in self.gh.issues.values()):
            assert "issues/new?" in self.said[-1]
            self.gh.issue(9, TITLE + ".", BODY.replace("\n", "\r\n") + "\r\n", label_by="olivia", author="olivia")
        else:
            heads = [self.gh._pull(n)["head"]["sha"] for n, p in self.gh.pulls.items() if p["state"] == "open"]
            for sha in {h for h in heads if h not in {r["head_sha"] for r in self.gh.runs}}:
                self.gh.check(sha, name=CHECK)
            if said := re.match(r"WAITING FOR YOU: approve pull request (\d+) ", self.said[-1]):
                self.gh.says(int(said[1]), "olivia")                  # the person does what the host asks for, and nothing else


@pytest.fixture
def town(tmp_path):
    t = Town(tmp_path / "town")
    yield t
    t.gh.close()


@contextlib.contextmanager
def world(at: Path, registry, s: Setup, **host) -> Iterator[PathWorld]:
    """Hours pass while people are asked: the limits of a run that nobody waits in do not fit. Nothing of the product stays on the computer."""
    w = PathWorld(at, policy_registry=registry, on_github=lambda at: RealHost(at, s, **host))
    w.product = functools.partial(w.product, conductor_opts={**TPC.WAIT, "wall_limit_s": 40 * s.wait_s})        # type: ignore[method-assign]
    try:
        yield w
    finally:
        w.close()
        if (target := getattr(w, "target", None)) is not None:
            target.remove()


@needs_grader
@pytest.mark.usefixtures("phase6_data")
def test_the_whole_path_with_a_host_that_waits(phase4_registry, tmp_path, town):
    """All 15 steps on a main with a history of its own; the people and the check answer only while the host waits, 3 minutes for each answer."""
    s = town.setup(tmp_path / "connection")
    with world(tmp_path / "w", phase4_registry, s, say=town.said.append, sleep=town.pause) as w:
        town.world = w
        rows = walk(w, town.said.append)
    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=asmh.project={w.pid}"], capture_output=True, text=True, check=True).stdout
    assert left == ""
    assert all(r["works"] for r in rows) and len(rows) == 15, next(r for r in rows if not r["works"])
    merged = [n for n, p in town.gh.pulls.items() if p["merged"]]
    assert len(merged) == 5 and w.host.intake == town.start and town.gh.git("merge-base", town.start, "main") == town.start
    asked = [x for x in town.said if x.startswith("WAITING FOR YOU: approve")]
    assert all(any(f"pull request {n} " in x for x in asked) for n in merged)


def test_the_issue_is_asked_for_and_only_the_exact_one_is_taken(tmp_path, town):
    h = RealHost(tmp_path, town.setup(tmp_path / "c"), say=town.said.append, sleep=town.pause)
    town.gh.issue(3, TITLE + ".", BODY + " And user accounts.", label_by="olivia", author="olivia")
    assert h._marked() is None and "issues/2" in town.said[-1] and "issues/3" in town.said[-1]
    town.gh.issues.pop(3)
    h.written()
    assert h.issue == 9 and town.pauses == 2


def test_an_outage_is_waited_out_and_a_wait_ends(tmp_path, town):
    h = RealHost(tmp_path, town.setup(tmp_path / "c"), say=town.said.append, sleep=lambda _s: setattr(town.gh, "down", False))
    town.gh.issues[2]["state"] = "closed"
    town.gh.issue(9, TITLE + ".", BODY, label_by="olivia", author="olivia")
    town.gh.down = True
    h.written()
    assert h.issue == 9 and "does not answer" in town.said[0]
    town.gh.issues.pop(9)
    h.setup.wait_s = -1.0
    with pytest.raises(Unavailable, match="stopped waiting"):
        h.written()


def test_main_with_an_earlier_product_is_refused_until_started_over(tmp_path):
    town = Town(tmp_path / "town", more={"server.py": "print(1)\n", "tests/test_calc.py": "", "calc/__init__.py": ""})
    try:
        s = town.setup(tmp_path / "state")
        s.state.mkdir(mode=0o700)
        go = functools.partial(START.ready, say=town.said.append)
        assert not go(s, start_over=False, sleep=town.pause) and "--start-over" in town.said[-1] and not town.gh.pulls
        town.gh.issues[2]["state"] = "closed"
        town.gh.issue(9, TITLE, BODY)

        def person(_s: float) -> None:
            (n,) = town.gh.pulls
            town.gh.says(n, "olivia", sha=town.gh._pull(n)["head"]["sha"])
        create, sha_of = town.gh.answer, town.gh._pull

        def checked(m, path, q, b):                       # the check runs as soon as there is a pull request
            out = create(m, path, q, b)
            if m == "POST" and path.endswith("/pulls"):
                town.gh.check(sha_of(out[1]["number"])["head"]["sha"], name=CHECK)
            return out
        town.gh.answer = checked
        assert go(s, start_over=True, sleep=person)
        left = town.gh.git("ls-tree", "-r", "--name-only", "main").split("\n")
        assert START.product_files(left) == [] and FILE in left and ".github/CODEOWNERS" in left
        (p,) = town.gh.pulls.values()
        assert p["merged"] and "takes the product of its last run off main" in p["body"]
        assert go(s, start_over=False, sleep=person)
    finally:
        town.gh.close()


def test_the_first_product_builds_where_nobody_names_the_output_folder(tmp_path):
    """GitHub's check runs build.sh as a person does, without ASMH_BUILD_OUT."""
    for name, text in {**TPC.FIRST, **BY_HAND}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    subprocess.run(["sh", "build.sh"], cwd=tmp_path, env={"PATH": "/usr/bin:/bin"}, check=True, timeout=30)
    assert (tmp_path / "dist/product.tar.gz").is_file()


def test_settings_of_other_programs_on_the_computer_do_not_reach_the_run(monkeypatch):
    monkeypatch.setenv("ASMH_DATA_ROOT", "/somewhere/of/phase1")
    monkeypatch.setenv("ASMH_VULN_DB", "/db")
    START.settings_of_its_own()
    assert "ASMH_DATA_ROOT" not in os.environ and os.environ["ASMH_VULN_DB"] == "/db"


def test_a_computer_that_is_not_linux_is_refused_by_name(monkeypatch):
    monkeypatch.setattr(START.sys, "platform", "darwin")
    assert "Linux" in START.computer_lacks()[0]


@pytest.mark.skipif(START.RUN not in os.environ, reason="the owner starts it: python -m tests.dev.path_on_github")
@pytest.mark.usefixtures("phase6_data")
def test_on_the_real_repository(phase4_registry, tmp_path):
    s, table = START.setup_of(os.environ[START.RUN], tmp_path)
    with world(tmp_path / "w", phase4_registry, s) as w:
        rows = walk(w, lambda text: print(f"\n== {text}", flush=True))
    table.write_text(json.dumps({"working": sum(r["works"] for r in rows), "of": len(rows), "steps": rows, "repository": s.repository,
                                 "stand_ins": [x for x in STAND_INS if not x.startswith("GitHub")]}, indent=1, default=str))
    assert all(r["works"] for r in rows), next(r for r in rows if not r["works"])
