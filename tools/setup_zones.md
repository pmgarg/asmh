# Signer and broker under users of their own (HLD section 8, owner decision 12)

You run this on the computer that runs the paid trials, **DESKTOP-OTPPC3L** (WSL2, Ubuntu 24.04), about 30 minutes; not on `pmgarg`, which
runs the free microVM jobs: `hostname` must print `DESKTOP-OTPPC3L`. The builder never runs it and never sees the key.
A protected trial (E05, E07) is refused, before anything is opened or spent, until the check at the end finds no problem.

| Service | User | Holds | Does |
|---|---|---|---|
| `asmh-signer` | `asmh-signer` | the projects' signing keys, encrypted, and their passwords' store | signs evidence for the one trial whose session is open |
| `asmh-broker` | `asmh-broker` | the provider's key, the books of what every trial spent | sends the trial's model calls to `api.anthropic.com`, within your limits |

The trial's process holds neither a signing key nor the provider's key. Your limits lie in `/etc/asmh/zones.json`, which only root changes.

## Before you start

* **No run may be open.** A paid run that began before this setup, a resume of it included, ends first: the setup moves the provider's key,
  makes Docker's image store new and changes the code's users.
* **One folder for files between Windows and Ubuntu.** `/mnt/c` goes away below. Make the folder now and open it once from Windows, while
  the old way still works:

  ```bash
  mkdir -p -m 700 ~/asmh-exchange
  ```

  In the Explorer's address bar: `\\wsl.localhost\Ubuntu\home\prateek\asmh-exchange` (`wsl -l` in Windows shows the name if yours is not
  `Ubuntu`). What you put there Ubuntu sees in `~/asmh-exchange`, and the other way round. It must still open after step 1; if it does
  not, stop and say so. Never put the provider's key or a signing key in it.

## 1. Close the ways to root

Section 1 does not depend on the trial's commit, so it can be done on an earlier day. First copy what you still need from Windows into your
home directory (the private suites in `~/asmh-private`): `/mnt/c` is gone afterwards.

Your runner's user can become root without a password as long as one of these is open, and then no user boundary holds.

**Windows interop.** In `/etc/wsl.conf` (with sudo), then `wsl --shutdown` in Windows:

```ini
[boot]
systemd=true

[interop]
enabled=false
appendWindowsPath=false

[automount]
enabled=false
```

Windows programs and `/mnt/c` are then not reachable from this Ubuntu; use `~/asmh-exchange`. Take `automount` out again if you need `/mnt/c`
for other work; the check names it as long as it is there. `wsl --shutdown` also stops the GitHub runner: start it again as you did the
first time.

**Docker without root.** The Docker daemon that Ubuntu installs runs as root, and whoever may use it can read every file.

```bash
sudo apt-get install -y uidmap slirp4netns docker-ce-rootless-extras   # the last one from Docker's own package source
sudo systemctl disable --now docker.service docker.socket
sudo gpasswd -d "$USER" docker                                         # then log in again
dockerd-rootless-setuptool.sh install                                  # as the runner's user, no sudo
sudo loginctl enable-linger "$USER"
```

Then `wsl --shutdown` in Windows once more: the runner's service keeps its old membership of the docker group until it starts again.
`docker context show` must then say `rootless`. The harness starts Docker with a small environment that keeps only the home directory, so the
context counts, not a `DOCKER_HOST` variable. If Docker came with Docker Desktop, switch its WSL integration for this Ubuntu off instead of
the second line. The new daemon has a store of its own, so the next run builds every image again, a few
minutes longer.

**Control groups.** Without them a Docker without root rights starts containers whose limits of memory, processes and processor time do not
hold. This must print `true true true cgroupfs` or `true true true systemd`:

```bash
docker info --format '{{.MemoryLimit}} {{.PidsLimit}} {{.CPUCfsQuota}} {{.CgroupDriver}}'
```

If it does not, put these two lines into `C:\Users\YOU\.wslconfig` in Windows, then `wsl --shutdown`, and ask again:

```ini
[wsl2]
kernelCommandLine = cgroup_no_v1=all
```

**sudo.** Only `/usr/local/sbin/asmh-bench-net` may run without a password: `sudo -n -l` shows it. Your user must not be in the groups
`disk`, `shadow`, `kmem`, `lxd`, `incus-admin` or `libvirt` (`id -nG` shows them; Ubuntu may add `lxd`: `sudo gpasswd -d "$USER" lxd`).

## 2. Install

Open the encrypted volumes, then take the code as root, at the commit of the trial:

```bash
sudo tools/setup_data_protection.sh open --user "$USER"
sudo apt-get install -y python3.12-venv
sudo git clone https://github.com/pmgarg/asmh /opt/asmh-zones/src
sudo git -C /opt/asmh-zones/src checkout --detach COMMIT
sudo chmod -R go-w /opt/asmh-zones
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M --dry-run
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M
```

`N` is the most the broker ever spends over all trials; `M` is the highest budget of one trial (5 when you leave it out; the E07 trial has a
budget of USD 10, so it needs `--max-run-usd 10`, and is refused before its first call without it). The broker counts from the day of its
first install and keeps its books: at the first install give what is still open of the approved amount, and at every later install the same
`N` again, not what is left of it. Raise `N` by what you approve in addition. A trial starts only if the whole rest of its budget is left.

The command also shows the owners whose signature opens a broker session, read from the protected governance branch: check that it is your
name and key. The broker makes a paid call only for a reservation for which you signed the evaluation protocol, so no other program of your
user can spend with it. After a change of your key, install again.

## 3. The provider's key

Make a **new** key in the provider's console, because every program of your user could read the old one. Then:

```bash
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py key      # paste it; it is not shown
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start
rm ~/.config/asmh/anthropic-api-key
```

Revoke the old key in the console. From now on every paid run on this computer uses the broker, also the ordinary development trials.
Tools that read the key file themselves (`tools/pi_smoke.py`, the benchmark tools) find none any more.

## 4. Check

As the runner's user, without sudo:

```bash
/opt/asmh-zones/venv/bin/python -I -B -m asmh.security.zones
```

`"problems": []` is what a protected trial asks for. Each problem says what is still open. `journalctl -u asmh-signer -u asmh-broker` has
the services' messages.

## Later

* **After a reboot:** `setup_data_protection.sh open`, then `setup_zones.py start`. Before `close`: `setup_zones.py stop`.
* **For another commit**, also when trials of two branches take turns on this computer: between the two trials, about two minutes, with the
  same `N` and `M` as before. Keys, books and logs stay. A trial whose code differs from the services' says so and does not start.

  ```bash
  sudo git -C /opt/asmh-zones/src fetch origin
  sudo git -C /opt/asmh-zones/src fetch origin COMMIT
  sudo git -C /opt/asmh-zones/src checkout --detach COMMIT
  sudo chmod -R go-w /opt/asmh-zones
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start
  ```
* **Also needed for a protected trial:** one passed run of the workflow `kvm-role-sandbox` for exactly that commit (no spend).
* **What each trial spent:** `sudo cat /srv/asmh/custody/asmh-broker/spend.json`; every call without its text: `calls.jsonl` beside it.
* **"The key register is gone" or "line N of the signature log cannot be read":** the signer stops rather than start again with new keys. Put
  the file back from the backup of `/srv/asmh/custody/asmh-signer`; do not delete anything there.
* **A signing key you no longer trust:** `sudo -u asmh-signer ... signer_deploy revoke-key` (see `asmh/security/signer_deploy.py`).
