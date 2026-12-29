"""The owner's setup of signer, broker and verification controller (tools/setup_zones.py): what it writes is what the services and the trials
read. Its privileged steps run only on the owner's computer; here they are printed. tests/dev/test_zones_users.py starts the services under
its units' settings, and the controller's Docker with its unit's command."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import pwd
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import ValidationError
from asmh.security import zones
from asmh.security.gateway import Price, price_table_digest
from tests.dev.as_root import needs_root

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "setup_zones.py"
spec = importlib.util.spec_from_file_location("setup_zones", SCRIPT)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
DRY = ["install", "--runner", "nobody", "--total-usd", "20", "--dry-run"]


def test_the_brokers_prices_are_the_trials_own():
    from tests.dev import kvm_real_model_trial as K
    got = S.prices()
    assert set(got) == set(K.PRICES)
    for m, p in got.items():
        mine = Price(*K.PRICES[m], **({"cache_read_factor": K.CACHE_READ[m]} if m in K.CACHE_READ else {}))
        assert price_table_digest(m, Price(**p)) == price_table_digest(m, mine)


def document(**kw):
    return S.document(1000, Path("/srv/asmh/custody"), Path("/srv/asmh/data"), total_usd=20.0, max_run_usd=5.0, **{"owners": [], "reviewers": [], "commit": "c" * 40, **kw})


def test_the_document_is_what_the_services_read(tmp_path):
    path = tmp_path / "zones.json"
    path.write_text(json.dumps(document()))
    doc = zones.deployment(path)
    from tests.dev.zone_services import deployment
    fake = zones.deployment(deployment(tmp_path / "x"))
    assert {s: set(doc[s]) for s in zones.SERVICES} == {s: set(fake[s]) for s in zones.SERVICES} and set(doc) == set(fake)
    assert S.ETC / "zones.json" == zones.DEPLOYMENT and [doc[s]["user"] for s in zones.SERVICES] == list(zones.SERVICES.values())


@pytest.mark.parametrize("microvm", [True, False])
def test_the_controller_gets_what_its_executor_takes_and_no_more_devices(microvm):
    """microvm.verification_executor: both paths or none; the product sessions' root file system comes by the unit."""
    from asmh.verify.product_vm import ROOTFS_ENV
    doc = document(microvm=microvm)
    c, text = doc["controller"], S.unit("controller", doc)
    assert (c["artefacts"] is None) == (c["rootfs"] is None) == (not microvm)
    assert (f"Environment={ROOTFS_ENV}={c['artefacts']}/product-vm-rootfs.ext4" in text) == ("DeviceAllow=/dev/kvm rw" in text) == microvm
    assert ("PrivateDevices=yes" in text) != microvm and "{" not in text
    # its Docker mounts what the service writes, and the socket is in /run/user: neither may be hidden from the service
    assert f"Environment=TMPDIR={c['state']}/tmp" in text and "ProtectHome" not in text and "NoNewPrivileges=yes" in text
    for other in ("signer", "broker"):
        assert "ProtectHome=yes" in S.unit(other, doc) and "PrivateDevices=yes" in S.unit(other, doc) and "UMask=0077" in S.unit(other, doc)


def test_every_unit_names_a_module_that_starts(tmp_path):
    for service in zones.SERVICES:
        argv = re.search(r"^ExecStart=(.*)$", S.unit(service, document()), re.M)[1].split()
        where = argv[argv.index("-m") + 1]
        said = subprocess.run([sys.executable, "-B", "-m", where, "--help"], capture_output=True, text=True, cwd=ROOT, timeout=60)
        assert said.returncode == 0, (where, said.stderr[-500:])


def test_the_images_are_built_by_the_controllers_user_from_the_commit(capsys):
    """Never by the runner, never from its Docker, and all that the sessions of the service need."""
    from asmh.verify.abi_analyzer import ABI_IMAGE
    from asmh.verify.discovery_toolchains import PYTHON_DISCOVERY_IMAGE, ROOTFS_ENV as DISCOVERY
    from asmh.verify.native_verify import NATIVE_IMAGE
    from asmh.verify.product_runtime import BROWSER_IMAGE
    from asmh.verify.service import RUNNER_IMAGE
    S.build_images(document(), S.Steps(dry=True))
    lines = [line.removeprefix("[dry-run] ") for line in capsys.readouterr().out.splitlines()]
    assert {line.split()[0] for line in lines if not line.startswith(f"as {S.CONTROLLER}: ")} == {"git", "chmod", "rm"}
    built = [line.split("images/", 1)[1].split()[0] for line in lines if ": bash " in line]
    images = "asmh/verify/images"
    assert built == ["tools/build_runner_image.sh", f"{images}/browser/build.sh", f"{images}/cxx-verifier/build.sh", f"{images}/abi/build.sh",
                     "tools/build_trial_rootfs.sh", f"{images}/product-vm/build.sh", f"{images}/repo-python/rootfs.sh", f"{images}/cxx-verifier/rootfs.sh"]
    text = "".join((ROOT / f).read_text() for f in built)
    assert all(f'"${{1:-{image}}}"' in text for image in (RUNNER_IMAGE, BROWSER_IMAGE, NATIVE_IMAGE, ABI_IMAGE))
    shipped = subprocess.run(["git", "-C", ROOT, "archive", "HEAD", *S.IMAGE_SOURCES], capture_output=True, check=True).stdout
    assert all(f.encode() in shipped for f in built)
    vm = f"{document()['controller']['state']}/vm"
    named = {n: v for n, _, v in (w.partition("=") for w in re.findall(r"ASMH_\w+=\S+", S.unit("controller", document())))}
    assert all(recipe in built and named[env] in {f"{vm}/{f}" for f in re.findall(r"/out/([\w-]+\.ext4)", (ROOT / recipe).read_text())}
               for env, recipe in DISCOVERY.values())
    S.build_images(document(microvm=False), S.Steps(dry=True))
    said = capsys.readouterr().out.split()
    assert "vm" not in {w.rsplit("/", 1)[-1] for w in said}
    (repo,) = [w.split("images/", 1)[1] for w in said if w.endswith("repo-python/build.sh")]
    assert f'"${{1:-{PYTHON_DISCOVERY_IMAGE}}}"' in (ROOT / repo).read_text()


def test_subordinate_ids_are_nobody_elses():
    assert S.free_ids("") == 100000
    assert S.free_ids("a:100000:65536\nb:300000:10\n\nbroken line\n") == 300010


@pytest.mark.parametrize("said, why", [
    ("[name=seccomp name=rootless]|/s/docker|true|true|true", None),
    ("[name=seccomp]|/s/docker|true|true|true", "root rights"),
    ("[name=rootless]|/home/runner/.local/share/docker|true|true|true", "another daemon answers"),
    ("[name=rootless]|/s/docker|true|false|true", "limits of processes"),
    ("[name=rootless]|/s/docker", "limits of")])
def test_the_check_reads_what_the_controllers_docker_says(said, why):
    got = S.engine_problems(said + "\n", "/s")
    assert got == [] if why is None else len(got) == 1 and why in got[0], got


# ------------------------------------------------------------------------------------------------ keys on the custody volume
ME = pwd.getpwuid(os.geteuid())


class Steps(S.Steps):
    """The step as the runner's user, `renew-keys`, is noted, not run; `dies`: that step fails."""

    def __init__(self, dies=False):
        super().__init__(dry=False)
        self.ran, self.dies = [], dies

    def run(self, *argv, **kw):
        self.ran.append([str(x) for x in argv])
        if self.dies:
            raise S.Refused("cut off")


@pytest.fixture
def custody(tmp_path, monkeypatch):
    """A deployment on a custody directory without a key. Where this runs as root the signer and the controller are other user ids."""
    signer = 64999 if ME.pw_uid == 0 else ME.pw_uid
    runner = 64998 if ME.pw_uid == 0 else ME.pw_uid
    users = {S.SERVICES["signer"]: signer, S.CONTROLLER: signer}
    monkeypatch.setattr(S, "pwd", SimpleNamespace(struct_passwd=pwd.struct_passwd, getpwnam=lambda n: pwd.struct_passwd((n, "x", users[n], users[n], "", "/", "")),
                                                  getpwuid=lambda u: pwd.struct_passwd(("runner", "x", u, u, "", "/home/runner", ""))))
    c = tmp_path / "custody"
    c.mkdir()
    doc = S.document(runner, c, tmp_path / "data", total_usd=20.0, max_run_usd=5.0, owners=[], reviewers=[], commit="c" * 40)
    monkeypatch.setattr(S, "ETC", tmp_path)
    monkeypatch.setattr(S, "installed", lambda: json.loads((tmp_path / "zones.json").read_text()))
    (tmp_path / "zones.json").write_text(json.dumps(doc))

    def runners(*names):
        for f in names or S.WRAPPING_KEYS.values():
            (c / f).write_bytes(os.urandom(32))
            (c / f).chmod(0o600)
            os.chown(c / f, runner, runner)
    return SimpleNamespace(dir=c, signer=signer, runner=runner, root=tmp_path, runners=runners, take=lambda do: S.make_wrapping_keys(SimpleNamespace(config=None), do),
                           keys=lambda: [(c / f).read_bytes() for f in S.WRAPPING_KEYS.values()],
                           named=lambda: json.loads((tmp_path / "zones.json").read_text())["signer"].get("key_files"))


def test_the_controller_gets_the_reviewers_of_the_governance_branch_and_the_commit(tmp_path, monkeypatch):
    """DEC28-01: whose signature the controller counts, and for which candidate, comes from root's file alone."""
    entry = {"identity": "a", "key_id": "k", "status": "ACTIVE"}
    register = {"entries": [{**entry, "role": r} for r in ("OWNER_APPROVER", "INDEPENDENT_VERIFIER", "SUITE_AUTHOR", "LABELLER", "EXPERT")]}
    monkeypatch.setattr(S, "governed", lambda file, source=None: json.dumps(register) if file == S.REGISTER else pytest.fail(file))
    got = S.reviewers()
    assert [e["role"] for e in got] == ["OWNER_APPROVER", "INDEPENDENT_VERIFIER", "LABELLER", "EXPERT"] and [e["role"] for e in S.owners()] == ["OWNER_APPROVER"]
    entry = S.document(1, tmp_path, tmp_path, total_usd=1, max_run_usd=1, owners=S.owners(), reviewers=got, commit="c" * 40)["controller"]
    assert (entry["reviewers"], entry["commit"]) == (got, "c" * 40)


def test_at_fr_vr_18_the_controller_reaches_the_register_through_a_unit_of_root_alone(monkeypatch):
    """CR-0170 point 6: the socket opens for the controller's user only, the program behind it knows the address of root's clone and the one branch, and the
    controller itself still has no way to the network."""
    said = lambda url: lambda argv, **kw: SimpleNamespace(stdout=url + "\n", returncode=0)  # noqa: E731
    wrote = {}
    do = SimpleNamespace(write=lambda path, text, *a, **kw: wrote.update({path.name: text}))
    monkeypatch.setattr(S, "child", said("https://github.com/pmgarg/asmh"))
    doc = document()
    S.register_units(doc, do)
    listens, answers = wrote["asmh-register.socket"], wrote["asmh-register@.service"]
    assert doc["controller"]["register_socket"] == "/run/asmh-register.sock" and "ListenStream=/run/asmh-register.sock\n" in listens
    assert f"SocketUser={S.CONTROLLER}\nSocketMode=0600\nAccept=yes\n" in listens
    assert f"ExecStart={doc['python']} -I -B -m asmh.security.register_source --url https://github.com/pmgarg/asmh --ref refs/heads/governance/phase1-controls\n" in answers
    assert "DynamicUser=yes\n" in answers and "StandardInput=socket\nStandardOutput=socket\n" in answers and "\nCapabilityBoundingSet=\n" in answers and "%" not in answers
    for url in ("", "git@github.com:pmgarg/asmh", "file:///srv/x", "https://github.com/a b"):
        wrote.clear()
        monkeypatch.setattr(S, "child", said(url))
        with pytest.raises(S.Refused, match="no https address"):
            S.register_units(doc, do)
        assert wrote == {}


def _the_signers(custody):
    for f in S.WRAPPING_KEYS.values():
        st = (custody.dir / f).stat()
        assert (st.st_uid, st.st_mode & 0o777, st.st_size, st.st_nlink) == (custody.signer, 0o600, 32, 1)
    assert len(set(custody.keys())) == 2 and S.signer_holds_the_keys(custody.dir) is True
    assert custody.named() == {n: str(custody.dir / f) for n, f in S.WRAPPING_KEYS.items()}
    assert {p.name for p in custody.dir.iterdir()} == {*S.WRAPPING_KEYS.values()} and not (custody.root / S.RENEWED).exists()


def test_the_wrapping_keys_are_made_for_the_signer_and_stay(custody):
    """V-RAA-03: nobody else ever had them."""
    assert S.signer_holds_the_keys(custody.dir) is False
    do = Steps()
    custody.take(do)
    _the_signers(custody)
    keys = custody.keys()
    custody.take(do)                                                                          # safe to repeat, also after `recover-keys`
    assert custody.keys() == keys and do.ran == []
    assert S.document(1, custody.dir, custody.root, total_usd=1, max_run_usd=1, owners=[], reviewers=[], commit="c" * 40, wrapping=True)["signer"]["key_files"] == custody.named()


@needs_root
@pytest.mark.parametrize("files", [(), ("kms-custodian.key",)], ids=["both", "from before the wrapping key"])
def test_keys_that_the_runners_user_owned_are_replaced_and_an_open_handle_writes_nothing(custody, files):
    custody.runners(*files)
    old = {p.name: p.read_bytes() for p in custody.dir.iterdir()}
    handle = os.open(custody.dir / "kms-custodian.key", os.O_RDWR)
    do = Steps()
    custody.take(do)
    (argv,) = do.ran
    assert argv[-3:] == ["renew-keys", "--config", "/home/runner/.config/asmh/data-protection.json"]
    _the_signers(custody)
    keys = custody.keys()
    assert not set(old.values()) & set(keys)
    os.write(handle, b"E" * 32)
    os.close(handle)
    assert custody.keys() == keys


@needs_root
def test_a_renewal_that_is_cut_off_goes_on_with_the_same_new_keys(custody, monkeypatch):
    custody.runners()
    old = custody.keys()
    with pytest.raises(S.Refused, match="cut off"):
        custody.take(Steps(dies=True))
    assert custody.keys() == old and custody.named() is None                                  # what is under them still opens
    staged = {p.name: p.read_bytes() for p in custody.dir.glob("*.next")}
    real, n = os.replace, []

    def once(a, b, **kw):
        if str(a).endswith(".next"):
            n.append(a)
            if len(n) == 2:
                raise KeyboardInterrupt
        return real(a, b, **kw)
    monkeypatch.setattr(S.os, "replace", once)
    with pytest.raises(KeyboardInterrupt):
        custody.take(Steps())
    do = Steps()
    custody.take(do)                                                                          # one file is new, one old: not renewed again
    _the_signers(custody)
    assert do.ran == [] and custody.keys() == [staged[f + ".next"] for f in S.WRAPPING_KEYS.values()]


@needs_root
def test_old_keys_that_came_back_after_a_loss_are_replaced_too(custody):
    """V-OAA-02: root's settings still name the two files as the signer's, and `renew-keys` takes no key of anybody else under that name."""
    custody.take(Steps())
    for f in S.WRAPPING_KEYS.values():
        (custody.dir / f).unlink()
    custody.runners()
    old, named = custody.keys(), []

    class Look(Steps):
        def run(self, *argv, **kw):
            named.append(custody.named())
            super().run(*argv, **kw)
    custody.take(Look())
    _the_signers(custody)
    assert named == [None] and not set(old) & set(custody.keys())


@needs_root
def test_new_keys_of_a_renewal_that_failed_never_replace_the_right_ones(custody, capsys):
    """V-OBB-04: the renewal failed, and the owner put the signer's keys back by hand."""
    custody.runners()
    with pytest.raises(S.Refused, match="cut off"):
        custody.take(Steps(dies=True))
    for f in S.WRAPPING_KEYS.values():
        os.chown(custody.dir / f, custody.signer, custody.signer)
    before, do = {p: p.read_bytes() for p in custody.dir.iterdir()}, Steps()
    assert len(before) == 4
    custody.take(do)
    assert {p: p.read_bytes() for p in custody.dir.iterdir()} == before and do.ran == [] and custody.named()
    said = capsys.readouterr().out
    assert "NOT USED" in said and all(f"{custody.dir / f}.next" in said for f in S.WRAPPING_KEYS.values())


@needs_root
def test_no_renewal_while_a_program_has_the_kms_file_open(custody):
    """V-OAA-03, by the kernel's word: any program, also one of an older version."""
    import subprocess
    custody.runners()
    kms = custody.root / "data/data/kms.sqlite"
    kms.parent.mkdir(parents=True)
    kms.write_bytes(b"x")
    before, do = custody.keys(), Steps()
    with subprocess.Popen(["sleep", "60"], stdin=open(kms, "rb")) as p:
        try:
            with pytest.raises(S.Refused, match=rf"process {p.pid} \(sleep\).*timer"):
                custody.take(do)
        finally:
            p.kill()
    assert custody.keys() == before and do.ran == [] and custody.named() is None
    custody.take(do)
    _the_signers(custody)
    assert len(do.ran) == 1 and S._users_of(custody.root / "nothing") == []


@needs_root
@pytest.mark.parametrize("again", [False, True], ids=["", "cut off a second time"])
def test_a_renewal_goes_on_after_the_old_keys_were_put_back(custody, again):
    """V-OBB-04: nobody can see which of the two pairs what is stored is under, so the new files take no place before the renewal ran to its end."""
    custody.runners()
    old = custody.keys()
    with pytest.raises(S.Refused, match="cut off"):
        custody.take(Steps(dies=True))
    staged = [(custody.dir / (f + ".next")).read_bytes() for f in S.WRAPPING_KEYS.values()]
    for f, key in zip(S.WRAPPING_KEYS.values(), old):                                         # what recover-keys leaves: the old keys, the runner's (V-OAA-02)
        (custody.dir / f).unlink()
        custody.runners(f)
        (custody.dir / f).write_bytes(key)
    if again:
        with pytest.raises(S.Refused, match="cut off"):
            custody.take(Steps(dies=True))
        assert custody.keys() == old and custody.named() is None
    do = Steps()
    custody.take(do)
    _the_signers(custody)
    assert len(do.ran) == 1 and do.ran[0][-3] == "renew-keys" and custody.keys() == staged


@needs_root
@pytest.mark.parametrize("gone", [2, 1])
def test_a_cut_off_renewal_whose_old_keys_were_moved_away_names_the_way_that_works(custody, tmp_path, gone):
    """V-RCA-03: the KMS file is under the new keys already, so neither a copy nor new keys help; the moved files, put back, do."""
    custody.runners()
    (custody.root / "data/data").mkdir(parents=True)
    (custody.root / "data/data/kms.sqlite").touch()
    with pytest.raises(S.Refused, match="cut off"):
        custody.take(Steps(dies=True))
    away = [(custody.dir / f, tmp_path / f) for f in list(S.WRAPPING_KEYS.values())[-gone:]]
    for f, to in away:
        f.rename(to)
    before, do = {p: p.read_bytes() for p in custody.dir.iterdir()}, Steps()
    with pytest.raises(S.Refused, match=r"\.next show that a renewal of the keys was cut off.*back as they were.*run this again"):
        custody.take(do)
    assert do.ran == [] and {p: p.read_bytes() for p in custody.dir.iterdir()} == before
    for f, to in away:
        to.rename(f)
    custody.take(do)
    _the_signers(custody)
    assert len(do.ran) == 1


@needs_root
def test_a_file_that_the_runner_puts_there_gives_it_no_key(custody, capsys):
    """V-OBB-04: the runner's user can make files on the custody volume, so a `.next` file never changes whose the keys are."""
    custody.take(Steps())
    keys, do = custody.keys(), Steps()
    custody.runners("kms-custodian.key.next")
    custody.take(do)
    assert {(custody.dir / f).stat().st_uid for f in S.WRAPPING_KEYS.values()} == {custody.signer} and custody.keys() == keys and do.ran == []
    assert "NOT USED" in capsys.readouterr().out


@needs_root
@pytest.mark.parametrize("how", ["lost", "the wrapping key alone", "one the signer's", "root's", "a new file that is not ours"])
def test_no_new_key_is_made_where_the_old_ones_may_be_needed(custody, how):
    first, second = S.WRAPPING_KEYS.values()                                                  # wrapping, custodian
    if how == "lost":
        (custody.root / "data/data").mkdir(parents=True)
        (custody.root / "data/data/kms.sqlite").touch()
    elif how == "the wrapping key alone":
        custody.runners(first)
    else:
        custody.runners()
        if how == "a new file that is not ours":
            custody.runners(first + ".next")
        for f in (first,) if how == "one the signer's" else (first, second) if how == "root's" else ():
            os.chown(custody.dir / f, *(custody.signer,) * 2 if how == "one the signer's" else (0, 0))
    before, do = {p: p.read_bytes() for p in custody.dir.iterdir()}, Steps()
    with pytest.raises(S.Refused, match="is not the signer's: look who made it" if "new file" in how else "put them back from your copy"):
        custody.take(do)
    assert do.ran == [] and {p: p.read_bytes() for p in custody.dir.iterdir()} == before and custody.named() is None


@pytest.mark.parametrize("how", ["a link", "a second name", "short", "a folder"])
def test_what_is_no_key_file_is_refused(custody, how):
    f, other = custody.dir / "kms-custodian.key", custody.root / "other"
    other.write_bytes(b"x" * 32)
    {"a link": lambda: f.symlink_to(other), "a second name": lambda: os.link(other, f), "short": lambda: f.write_bytes(b"x"), "a folder": f.mkdir}[how]()
    do = Steps()
    with pytest.raises(S.Refused, match="kms-custodian.key"):
        custody.take(do)
    assert do.ran == [] and other.read_bytes() == b"x" * 32 and custody.named() is None


def test_the_controllers_key_is_made_once_and_never_replaced(custody):
    at, state = custody.dir / "asmh-verification-controller/seal.key", custody.root / "state"
    at.parent.mkdir()
    S.make_seal_key(at, state, Steps())
    key = at.read_bytes()
    assert len(key) == 32 and at.stat().st_mode & 0o777 == 0o600 and at.stat().st_uid == custody.signer
    (state / "kms").mkdir(parents=True)
    (state / "kms/kms.sqlite").touch()
    S.make_seal_key(at, state, Steps())
    assert at.read_bytes() == key
    at.unlink()
    with pytest.raises(S.Refused, match="put it back from your backup"):
        S.make_seal_key(at, state, Steps())
    assert not at.exists()


def test_an_install_keeps_the_owners_retention_periods(custody, monkeypatch):
    """Also the install for another commit, for which `installed()` refuses."""
    monkeypatch.setattr(S, "installed", lambda: pytest.fail("compares the commits"))
    doc = json.loads((custody.root / "zones.json").read_text())
    S.keep_the_owners_words(doc)
    assert "retention_days" not in doc["controller"]
    (custody.root / "zones.json").write_text(json.dumps({**doc, "controller": {**doc["controller"], "retention_days": {"TEST_DATA": 730}}}))
    S.keep_the_owners_words(doc)
    assert doc["controller"]["retention_days"] == {"TEST_DATA": 730}
    (custody.root / "zones.json").write_text(json.dumps({"signer": {}}))
    S.keep_the_owners_words(fresh := document())
    assert "retention_days" not in fresh["controller"]
    for broken in ("", "[]", "{"):
        (custody.root / "zones.json").write_text(broken)
        with pytest.raises(S.Refused, match="retention periods and the revocations in it are not known"):
            S.keep_the_owners_words(document())
    (custody.root / "zones.json").unlink()
    S.keep_the_owners_words(fresh := document())
    assert "retention_days" not in fresh["controller"]


@pytest.fixture
def here(tmp_path, monkeypatch):
    """The owner's command on a computer whose deployment file is the one of tests/dev/zone_services.py."""
    from tests.dev import zone_services as Z
    path = Z.deployment(tmp_path)
    monkeypatch.setattr(S, "ETC", tmp_path)
    monkeypatch.setattr(S.os, "geteuid", lambda: 0)
    monkeypatch.setattr(S, "installed", lambda: pytest.fail("compares the commits"))
    return SimpleNamespace(path=path, owner=Z.owners()[0], doc=lambda: zones.deployment(path))


def test_the_procedure_of_a_revoked_key(here, capsys):
    """CR-0098, steps 1 and 3 of tools/setup_zones.md, "Revoke": the owner's word is in root's file at once; an install with an older register neither
    forgets it nor lets a call through; one with the updated register does. The broker's side: tests/dev/test_zones.py."""
    key, was = here.owner["key_id"], here.path.read_bytes()
    revoke = ["revoke", "--key-id", key, "--reason", "the drive was lost"]
    assert S.main([*revoke, "--dry-run"]) == 0 and here.path.read_bytes() == was
    assert S.main(["revoke", "--key-id", "ssh-ed25519:other", "--reason", "x"]) == 1 and here.path.read_bytes() == was      # a wrong id says so
    assert key in capsys.readouterr().err
    assert S.main(revoke) == 0 and f"REVOKED {key} of {here.owner['identity']}" in capsys.readouterr().out
    doc = here.doc()
    assert zones.open_revocations(doc) == S.still_in_use(doc) == [key] and doc["revocations"]["keys"][key]["reason"] == "the drive was lost"
    assert [e["status"] for whose in ("owners", "reviewers") for e in zones.register_now(doc, "controller", whose)] == ["REVOKED"] * 2
    assert {k: v for k, v in doc.items() if k != "revocations"} == json.loads(was)                                        # and nothing else changed
    for status, waits in (("ACTIVE", [key]), ("REVOKED", [])):
        entries = [{**here.owner, "status": status}]
        S.keep_the_owners_words(fresh := document(owners=entries, reviewers=entries))
        assert zones.open_revocations(fresh) == S.still_in_use(fresh) == waits
        assert [e["status"] for e in zones.register_now(fresh, "broker")] == ["REVOKED"]
    S.keep_the_owners_words(fresh := document())                                                                         # the key left the register
    assert zones.open_revocations(fresh) == [] and key in zones.revocations(fresh)["keys"]


def test_a_qa_key_is_revoked_the_same_way(here, capsys):
    """The controller's side: tests/dev/test_controller_service.py, test_with_a_register_only_a_signed_manifest_runs. The broker does not wait for it."""
    doc = here.doc()
    register = here.path.with_name("qa-signers.json")
    register.write_text(json.dumps({"entries": [{"key_id": "ssh-ed25519:qa", "identity": "quinn-qa"}]}))
    here.path.write_text(json.dumps({**doc, "controller": {**doc["controller"], "qa_signers": str(register)}}))
    assert S.main(["revoke", "--key-id", "ssh-ed25519:qa", "--reason", "lost"]) == 0
    said = capsys.readouterr().out
    assert "REVOKED ssh-ed25519:qa of quinn-qa" in said and "register of QA signers" in said and "for anybody" not in said
    assert set(here.doc()["revocations"]["keys"]) == {"ssh-ed25519:qa"} and zones.open_revocations(here.doc()) == []


def test_one_reservation_is_revoked_by_its_name(here, capsys):
    assert S.main(["revoke", "--reservation", "a b", "--reason", "x"]) == 1
    assert S.main(["revoke", "--reservation", "reservation:one", "--reason", "x"]) == 0
    assert set(here.doc()["revocations"]["reservations"]) == {"reservation:one"} and "do not know reservation:one" in capsys.readouterr().out
    assert zones.open_revocations(here.doc()) == []
    with pytest.raises(SystemExit):
        S.main(["revoke", "--reason", "neither a key nor a reservation"])


def test_an_approval_or_a_record_is_withdrawn_in_roots_file(here, capsys):
    """CR-0137 and CR-0130 (proposed): what the deployer and the build service read before each deployment and each signature. A later install keeps it. The deployer's side:
    tests/dev/test_deploy_service.py."""
    was, apr, evd = here.path.read_bytes(), "apr_01J00000000000000000000001", "evd_01J00000000000000000000001"
    assert zones.withdrawn(here.doc()) == {"approvals": {}, "evidence": {}}
    assert S.main(["withdraw", "--approval", apr, "--reason", "x", "--dry-run"]) == 0 and here.path.read_bytes() == was
    for wrong in (["--approval", evd], ["--evidence", apr], ["--approval", apr + " "], ["--approval", ""]):
        assert S.main(["withdraw", *wrong, "--reason", "x"]) == 1 and here.path.read_bytes() == was
    assert "nothing was withdrawn" in capsys.readouterr().err
    assert S.main(["withdraw", "--approval", apr, "--reason", "the wrong release"]) == S.main(["withdraw", "--evidence", evd, "--reason", "y"]) == 0
    said = zones.withdrawn(doc := here.doc())
    assert said["approvals"][apr]["reason"] == "the wrong release" and set(said["evidence"]) == {evd} and f"WITHDRAWN {apr}" in capsys.readouterr().out
    assert {k: v for k, v in doc.items() if k != "withdrawn"} == json.loads(was)
    S.keep_the_owners_words(fresh := document())
    assert zones.withdrawn(fresh) == said
    for bad in ("x", {}, {"approvals": {}}, {"approvals": [], "evidence": {}}):
        with pytest.raises(ValidationError, match="no approval and no evidence counts"):
            zones.withdrawn({**doc, "withdrawn": bad})
    with pytest.raises(SystemExit):
        S.main(["withdraw", "--reason", "neither"])


def test_the_controller_waits_for_both_volumes():
    text = S.unit("controller", document())
    assert "RequiresMountsFor=/srv/asmh/data/asmh-verification-controller /srv/asmh/custody/asmh-verification-controller\n" in text
    # it writes beside its key, the head of its record of deletions, and never the key; under a real systemd: tests/dev/test_setup_zones_systemd.py
    assert [x for x in text.splitlines() if x.startswith("Read")] == [
        "ReadWritePaths=/srv/asmh/data/asmh-verification-controller /srv/asmh/custody/asmh-verification-controller",
        "ReadOnlyPaths=/srv/asmh/custody/asmh-verification-controller/seal.key"]
    for other in ("signer", "broker"):
        assert "custody/asmh-verification-controller" not in S.unit(other, document())


def test_a_service_of_the_github_runner_is_named_by_its_own_file_only(tmp_path, monkeypatch):
    user, note = SimpleNamespace(pw_dir=str(tmp_path)), tmp_path / "actions-runner/.service"
    monkeypatch.setattr(S, "UNITS", tmp_path / "units")
    assert S.runner_unit(user) is None
    note.parent.mkdir()
    (tmp_path / "units").mkdir()
    for wrong in ("", "ssh.service", "../../x", "actions.runner.a b.service", "actions.runner.absent.service"):
        note.write_text(wrong)
        with pytest.raises(S.Refused, match="no service of a GitHub runner"):
            S.runner_unit(user)
    (tmp_path / "units/actions.runner.o-r.pc.service").write_text("")
    note.write_text("actions.runner.o-r.pc.service\n")
    assert S.runner_unit(user) == "actions.runner.o-r.pc.service"


def test_a_checkout_that_moved_on_is_not_started(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "ETC", tmp_path)
    monkeypatch.setattr(S, "STAMP", tmp_path / "commit")
    with pytest.raises(S.Refused, match="install first"):
        S.installed()
    (tmp_path / "zones.json").write_text('{"x": 1}')
    (tmp_path / "commit").write_text(S.head() + "\n")
    assert S.installed() == {"x": 1}
    (tmp_path / "commit").write_text("0" * 40)
    with pytest.raises(S.Refused, match="install it first"):
        S.installed()


def test_the_pinned_packages_are_the_locks():
    lock = {p["name"]: p for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    want, todo = set(), [d["name"] for d in lock["asmh"]["dependencies"]]
    while todo:
        name = todo.pop()
        if name not in want:
            want.add(name)
            todo += [d["name"] for d in lock[name].get("dependencies", ())]
    listed, name = {}, None
    for line in (ROOT / "tools/zones-requirements.txt").read_text().splitlines():
        if line and line[0] not in " #":
            name, version = line.split(" ")[0].split("==")
            listed[name] = (version, set())
        elif "--hash=" in line:
            listed[name][1].add(line.strip(" \\").removeprefix("--hash="))
    assert set(listed) == want
    for name, (version, hashes) in listed.items():
        files = [*lock[name].get("wheels", ()), *([lock[name]["sdist"]] if "sdist" in lock[name] else [])]
        assert version == lock[name]["version"] and hashes and hashes <= {f["hash"] for f in files}, name


def test_the_broker_gets_the_owners_of_the_governance_branch_only(tmp_path):
    def git(*a):
        subprocess.run(["git", "-C", tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)
    git("init", "-q")
    with pytest.raises(S.Refused, match="fetch origin"):
        S.owners(tmp_path)
    where = tmp_path / S.REGISTER
    where.parent.mkdir(parents=True)

    def governed(*entries):
        where.write_text(json.dumps({"entries": entries}))
        git("add", "-A")
        git("commit", "-qm", "x")
        git("update-ref", S.GOVERNANCE_REF, "HEAD")
    mine = {"role": "OWNER_APPROVER", "status": "ACTIVE", "identity": "o"}
    governed({**mine, "status": "REVOKED"}, {**mine, "role": "INDEPENDENT_VERIFIER"})
    with pytest.raises(S.Refused, match="no owner with a key in use"):
        S.owners(tmp_path)
    governed(mine, {**mine, "role": "INDEPENDENT_VERIFIER"})
    where.write_text(json.dumps({"entries": [{**mine, "identity": "of the checkout"}]}))
    assert S.owners(tmp_path) == [mine]


def test_a_dry_run_shows_every_step_and_changes_nothing():
    r = subprocess.run([sys.executable, SCRIPT, *DRY], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    for part in ("useradd --system", "--require-hashes", "chmod 1771", "-m 0700 -o asmh-signer", "User=asmh-broker", "NoNewPrivileges=yes", "daemon-reload",
                 "--home-dir /srv/asmh/data/asmh-verification-controller", "--add-subuids", "enable-linger asmh-verification-controller",
                 "ExecStart=/usr/bin/dockerd-rootless.sh --data-root /srv/asmh/data/", "write /etc/asmh/qa-signers.json", "enable --now asmh-no-windows.service", "write /etc/systemd/system/user@.service.d/20-no-windows.conf",
                 "write /opt/asmh-zones/installed-commit"):
        assert part in r.stdout, part
    assert all(line.startswith(("[dry-run]", "    ")) for line in r.stdout.splitlines()), r.stdout


@pytest.mark.parametrize("argv, why", [(["install", "--runner", "root", "--total-usd", "1", "--max-run-usd", "1", "--dry-run"], "not root"),
                                       (["install", "--runner", "nobody", "--total-usd", "1", "--dry-run"], "not above"),
                                       (["install", "--runner", "no-such-user", "--total-usd", "9", "--dry-run"], "no user")])
def test_wrong_arguments_are_refused(argv, why):
    r = subprocess.run([sys.executable, SCRIPT, *argv], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and why in r.stderr


def test_code_that_somebody_else_can_change_is_not_installed(tmp_path):
    (tmp_path / "a").write_text("x")
    (tmp_path / "a").chmod(0o666)
    assert str(tmp_path / "a") in S.foreign_paths(tmp_path)
    if os.geteuid() == 0:
        (tmp_path / "a").chmod(0o644)
        assert str(tmp_path / "a") not in S.foreign_paths(tmp_path)


def test_the_key_goes_into_a_new_file_of_the_broker_alone(tmp_path):
    me, victim = pwd.getpwuid(os.geteuid()), tmp_path / "victim"
    victim.write_text("untouched")
    (tmp_path / "k.new").symlink_to(victim)
    (tmp_path / "k").symlink_to(victim)
    S.store_key(tmp_path / "k", "test-provider-key-0123456789", me)
    assert victim.read_text() == "untouched" and not (tmp_path / "k").is_symlink() and (tmp_path / "k").stat().st_mode & 0o777 == 0o600
    from asmh.security.secrets import file_secret
    assert file_secret(tmp_path / "k")() == "test-provider-key-0123456789"
    r = subprocess.run([sys.executable, SCRIPT, "key"], capture_output=True, text=True, input="sk-abc\n", timeout=60)
    assert r.returncode == 1 and "sk-abc" not in r.stdout + r.stderr


def test_the_builds_give_their_files_to_the_user_of_a_rootless_daemon():
    """Shown for real on Dec 27 2026: Docker 29.10 without root, same ext4 bytes, owned by the invoking user."""
    builds = [f for top in ("tools", "asmh", "evals") for f in (ROOT / top).rglob("*.sh") if "HOST_UID" in f.read_text()]
    assert {f.relative_to(ROOT).as_posix() for f in builds} >= {
        "tools/build_trial_rootfs.sh", "tools/build_runner_image.sh", "asmh/verify/images/product-vm/build.sh", "asmh/verify/images/browser/build.sh"}
    for f in builds:
        text = f.read_text()
        given_to = {w.replace("\\", "") for w in re.findall(r"\bchown (?:-R )?(\S+)", re.sub(r"for x in [^;]+;", "", text))}      # not a list of tools
        assert "*name=rootless*) owner=0" in text and given_to == {'"$HOST_UID"'}, (f.name, given_to)


@pytest.mark.parametrize(("said", "code", "root"), [("[name=seccomp,profile=builtin]", 0, 0), ("[name=seccomp name=rootless]", 0, "own"),
                                                    ("[]", 1, None), ("", 0, None)])
def test_the_verifier_asks_the_engine_who_a_containers_root_is(tmp_path, monkeypatch, said, code, root):
    from asmh.verify import service as SVC
    tool = tmp_path / "docker"
    tool.write_text(f"#!/bin/sh\n[ \"$1\" = info ] || exit 9\necho '{said}'\nexit {code}\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    if root is None:
        with pytest.raises(SVC.ExecutorUnavailable):
            SVC.container_root({"PATH": f"{tmp_path}:/usr/bin:/bin"})
    else:
        assert SVC.container_root({"PATH": f"{tmp_path}:/usr/bin:/bin"}) == (os.getuid() if root == "own" else root)


def test_only_the_containers_root_writes_a_report_that_counts(tmp_path):
    """The candidate side is another uid in both kinds of engine, so its report never counts."""
    from asmh.verify.service import _trusted_report
    (tmp_path / "res").mkdir(mode=0o755)
    report, me = tmp_path / "res" / "junit.xml", os.getuid()
    report.write_text("<testsuite/>")
    report.chmod(0o644)
    assert _trusted_report(tmp_path, me) == "<testsuite/>"
    assert _trusted_report(tmp_path, me + 1) is None and _trusted_report(tmp_path, me + 10001) is None
    report.chmod(0o666)
    assert _trusted_report(tmp_path, me) is None
