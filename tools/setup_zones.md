# Signer, broker and verification controller under users of their own (HLD section 8, owner decisions 12 and I)

You run this on the computer that runs the paid trials, **DESKTOP-OTPPC3L** (WSL2, Ubuntu 24.04); not on `pmgarg`, which runs the free
microVM jobs: `hostname` must print `DESKTOP-OTPPC3L`. Plan **one hour**: about 35 minutes of work, half of it section 1, and up to 25
minutes in which the computer downloads (about 2 GB) and builds while you wait. The waiting is an estimate; it depends on your line. The builder never runs it and never sees the key.
A protected trial (E05, E07) is refused, before anything is opened or spent, until the check at the end finds no problem.

| Service | User | Holds | Does |
|---|---|---|---|
| `asmh-signer` | `asmh-signer` | the projects' signing keys, encrypted, and their passwords' store | signs evidence for the one trial whose session is open |
| `asmh-broker` | `asmh-broker` | the provider's key, the books of what every trial spent | sends the trial's model calls to `api.anthropic.com`, within your limits |
| `asmh-verification-controller` | `asmh-verification-controller` | the protected tests, the sandboxes that run candidates, its own log | verifies each candidate and has the signer sign what it found |

The trial's process holds no protected test and neither a signing key nor the provider's key. Your limits lie in `/etc/asmh/zones.json`, which only root changes.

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

WSL opens the way to Windows programs again at every start, whatever that file says. The setup below therefore installs `asmh-no-windows.service`,
which switches it off early at each start. The three services, the user managers and the GitHub runner's service need it: if it fails, none of them
starts. Look then at `systemctl status asmh-no-windows.service`. When you install the runner as a service later, run `install` again; `check` says so.

**Docker without root.** The Docker daemon that Ubuntu installs runs as root, and whoever may use it can read every file.

```bash
sudo apt-get install -y uidmap slirp4netns iproute2 iptables e2fsprogs dbus-user-session docker-ce-rootless-extras   # the last one from Docker's own package source
sudo systemctl disable --now docker.service docker.socket
sudo gpasswd -d "$USER" docker                                         # then log in again
dockerd-rootless-setuptool.sh install                                  # as the runner's user, no sudo
sudo loginctl enable-linger "$USER"
```

The verification controller gets a Docker of its own beside this one, which the setup below makes: the trial's user must not be able to
change the images that verify its work.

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

Take the code as root, at the commit of the trial, then open the encrypted volumes. Every command with `sudo` runs from this copy, never from
a checkout of your user: a program of your user could change a file there and would be root with your next command.

```bash
cd /
sudo apt-get install -y python3.12-venv
sudo git clone https://github.com/pmgarg/asmh /opt/asmh-zones/src        # not when tools/setup_data_protection.md made it; then: fetch origin COMMIT
sudo git -C /opt/asmh-zones/src checkout --detach COMMIT
sudo chmod -R go-w /opt/asmh-zones
```

Open the volumes in root's own terminal, because the runner's user could read a passphrase in any other. In Windows PowerShell:

```powershell
wsl -d Ubuntu -u root /opt/asmh-zones/src/tools/setup_data_protection.sh open --user prateek
```

Then in Ubuntu again:

```bash
cd /
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M --dry-run
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M
```

`N` is the most the broker ever spends over all trials; `M` is the highest budget of one trial (5 when you leave it out; the E07 trial has a
budget of USD 10, so it needs `--max-run-usd 10`, and is refused before its first call without it). The broker counts from the day of its
first install and keeps its books: at the first install give what is still open of the approved amount, and at every later install the same
`N` again, not what is left of it. Raise `N` by what you approve in addition. A trial starts only if the whole rest of its budget is left.

The command ends with the longest part: it starts the controller's own Docker and builds in it, from this commit, the images and the root
file systems that candidates run in. They lie on the data volume (`/srv/asmh/data/asmh-verification-controller`) and need 20 GB free there.
A build that breaks off for want of the network leaves nothing half used: run the same command again.

The command also shows the owners whose signature opens a broker session, read from the protected governance branch: check that it is your
name and key. The broker makes a paid call only for a reservation for which you signed the evaluation protocol, so no other program of your
user can spend with it. Beside them it writes the QA signers of the same branch, `/etc/asmh/qa-signers.json`: the controller runs a product
only under a manifest that one of them signed. After a change of your key, of a reviewer's or of a QA
key, fetch and install again; **a revocation too: until then the revoked key still counts there.**

It also shows the independent verifiers of that branch and the commit that it installs, and gives both to the verification controller.
A signed allowance to leave one named test of a library's own suite out, and a decision that a finding is no defect, count there only with your key
or one of theirs. The controller signs evidence only for a trial whose evaluation protocol you signed for exactly this commit, and counts a
person's review of a protected test or of the source only with that person's own signature, which it checks against these keys. The broker too takes your protocol for this commit only, and for the one
project that belongs to the reservation; your command shows it when you sign. So check out the commit that your
protocol names before you install, and install again whenever either changes. A setup from before December 28 names neither: the controller then
refuses every protected trial and asks for this command.

## 3. The provider's key

Make a **new** key in the provider's console, because every program of your user could read the old one. Then:

```bash
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py key      # paste it; it is not shown
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start
rm ~/.config/asmh/anthropic-api-key
```

Revoke the old key in the console. From now on every paid run on this computer uses the broker, also the ordinary development trials.
Tools that read the key file themselves (`tools/pi_smoke.py`, the benchmark tools) find none any more.

## 4. The keys of data protection

The two wrapping keys (`kms-wrapping.key`, `kms-custodian.key`) open every project key. They are made here, for the signer's user alone; the
runner's user never has them. No program may have the KMS file open meanwhile, because it would go on under the old keys. So first let no trial
run, stop the runner service, and as the runner's user stop the daily job with its timer (`tools/restore.md`, "The standing job"; if it is
installed):

```bash
systemctl --user stop asmh-data-protection.timer asmh-data-protection.service
```

Then:

```bash
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py wrapping-keys
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start
```

The first command makes the two files and names them in `/etc/asmh/zones.json`. When it finds keys that your user made (a setup from before
27 December 2026), it makes new ones, puts the project keys and the key copies under them (`renew-keys`, as your user) and replaces the
old files. It refuses while a program has the KMS file open, and names it. When it is cut off, run it again, also
after a `recover-keys` in between: it goes on where it stopped. Until then leave the two key files where they are; if you moved them away,
put them back first: `recover-keys` may refuse your copy, because the KMS file can be under the new keys (`.next`) already. If they are deleted,
run `wrapping-keys` again first: from a certain point on it needs only the new files. Only when it refuses, put the KMS file from the newest backup before the renewal back, then `recover-keys` takes the copy that belongs to it. If your data-protection file is not `~/.config/asmh/data-protection.json`, add `--config FILE`.
Later installs keep this. After a `recover-keys` run both commands again. When it names files that end in `.next` as not used, a renewal had
failed before, or a program of the runner's user put them there: delete them when all works.

**Now make the copy of the keys** on your drive or on your Mac (`tools/restore.md`, "Before a paid run: the copy of the keys", step 2 or "The Mac keeps them"). An older copy does
not open what is under the new keys. Take `--signer-zone ...` out of the timer's command (`tools/restore.md`, "The standing job"). Then
start the timer again (`systemctl --user daemon-reload && systemctl --user start asmh-data-protection.timer`), and the runner service.

## 5. The protected tests

The service keeps the acceptance suite and the QA person's decisions itself; give it each file once, as root:

```bash
cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_acceptance /home/prateek/asmh-private/FILE
rm ~/asmh-private/FILE
```

`FILE` is the suite, then the QA person's `decision.json`. A protected trial does not start while the suite still lies in `~/asmh-private`,
because the trial's user could read it there. Keep your own copy away from this computer.

## 6. Check

```bash
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py check
```

The last line must be `CHECK PASS`. The command asks whether the three services run, whether the controller's Docker is its own, has no root
rights and keeps a container's limits, and then, as the runner's user, what a protected trial asks before it starts: `"problems": []`, and
`{"candidates run": "MICROVM"}`. Each problem says what is still open. The part of the runner's user alone, without sudo:
`/opt/asmh-zones/venv/bin/python -I -B -m asmh.security.zones`. The services' messages:
`journalctl -u asmh-signer -u asmh-broker -u asmh-verification-controller`.

## 7. The accounts of releases (CR-0130 and CR-0137, both PROPOSED: only after you approved them)

Not needed for the trials of phases 1 and 2, and `install` makes none of it. After `install`, while no trial runs, once for each project that is released:

```bash
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py release-accounts --project prj_... --source https://github.com/OWNER/REPOSITORY
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py check
```

`--source` is the address of the project's repository, exactly as your signed trust record of the project names it. The first time takes long: two images are
built and the vulnerability database is about 2 GB.

It makes two users. Each has a folder that only it can read, and a Docker without root rights of its own:

* `asmh-builder` runs the build service. It builds, scans and signs releases. The signer gives the right to sign releases to this user and to no other. The
  vulnerability database is fetched anew every six hours, through a small program with a user of its own that leads to the three registries of the database
  and nowhere else. A release is built only from the source baseline in your signed trust record, or from the newest merge that the verification controller
  signed (this second way needs CR-0131).
* `asmh-deployer` holds the containers of staging and production. For each project two small programs run as this user. One takes deployments from the harness,
  and only of a file that the build service signed and that the verification controller's signed checks let through. The other answers the verification controller alone, and only about staging.

A later `install` keeps all of it, and `start` and `stop` take it along. `check` says when one of them does not run.

Your yes counts there only with your signature. Before the first release, and before each deployment to staging and to production, you sign a file with
`reviewer_cli.py owner-operation` and put it into the `inbox` of the project's folder for your operations. The whole command stands in the message that the release waits with,
and for an approval in `questions.json` of that folder too:

* `SOURCE_HISTORY`, `begin`: the build service has no record of what it built for the project, because it never built for it or because the record was lost. The refusal
  names the number to sign. It signs no release before that. After a loss, look first which release was the last one, and what the release branch holds now. When you
  put the folder of `asmh-builder` back from a backup, leave the file `sources.json` out: an older record is worse than none.
* `RELEASE_APPROVAL`, `approve`: exactly one release, one environment, one file and one set of checks. The deployer reads your signature itself. It is good for at
  most 24 hours; when the release is taken back, or anything in it changes, you are asked for a new one. The command names as `reviewers` everybody who reviewed a change of
  the release or asked for the approval. They may not approve it: if you are one of them, do not sign, the deployer refuses it. If you reviewed a change and your name is missing there, do not sign either.

**Withdraw** an approval or a record of evidence. On this computer, at once, without a restart, and for good:

```bash
cd /
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py withdraw --approval apr_... --reason "TEXT"
sudo python3 /opt/asmh-zones/src/tools/setup_zones.py withdraw --evidence evd_... --reason "TEXT"
```

It must say `WITHDRAWN`. From then on nothing is deployed on it, and no release is signed over a merge that rests on that evidence. What runs already goes on
running until it is taken back.

The automatic way back starts nothing without you having approved it once: the deployer keeps your signature of each deployment, and starts a release again only under the one that let
it serve there, as long as neither the approval nor its evidence was withdrawn, and the verification controller says freshly that all its checks stand. Keep the folder of
`asmh-deployer`: without the kept signatures a release that no longer runs is not started again by itself, and you approve a deployment instead.

What it does not do: a review that was never signed is known to the harness alone. That is why the names stand in what you sign.

## Later

* **The backup of what the services keep.** The backup that you take away (`tools/restore.md`, "Before a paid run") holds it: the controller's
  protected tests, ledger, QA manifests and keys with `seal.key`, the signer's log and registers, the broker's books. Make one as soon as this setup
  is done, and then as that guide says. Not in it: the signer's private keys, which never leave it, and the provider's key.
* **"Put it back from a backup".** Every such message below has the same way: `tools/restore.md`, "What the signer, the broker and the verification
  controller keep is lost". In short: stop the services, move the damaged service's whole directory away (do not delete it), `restore-services`, `install`,
  `start`. What follows says what else there is to know, and what remains when there is no backup.
* **The controller's key.** The install makes `/srv/asmh/custody/asmh-verification-controller/seal.key` once. The protected tests on the data
  volume open only with it. If it is lost, `install` says so; `restore-services` puts it back.
* **Your orders about a project's keys or its evidence** (`tools/reviewer_cli.py owner-operation`, as before) reach the controller too. It checks
  your signature itself, against the owners that the last `install` read from the protected branch: after a change of your key install again.
  While it does not run, a deletion stays open and is finished by the daily job; a revocation counts on the trial's side at once. An order to
  delete a project's keys that the controller has not carried out 30 days after your signature counts no more: the daily job then asks you for a
  new one, signed the same way.
* **How long the controller keeps its content.** 365 days for tests and product copies, 2555 days for records. The daily job
  (`tools/restore.md`) ends each day's content in the service too, so the service must run when the job does. To keep something longer, put
  `"retention_days": {"TEST_DATA": 730}` into the `controller` part of `/etc/asmh/zones.json` and start the services again; a later
  `install` keeps it. Until then the daily job leaves that content alone, the trial's own copies of the same day and class too. The longer of this
  period and the project's counts; what was ended before you wrote it stays ended.
* **"No execution scope that an owner signed", "for another candidate" or "run the setup again":** the trial's protocol is not signed by you for the
  commit that is installed. Sign it for this commit, or do "For another commit" below.
* **A question about a protected test.** Your yes counts only when you sign it: `questions.json` in the project's folder for your operations has the
  whole command under `tests`, for `tools/reviewer_cli.py owner-operation` (`PROTECTED_TEST`, `accept`). The request names the file with the test.
* **"The verification controller signs nothing more for this project: begin a new trial under a new reservation":** a context for a worker held text
  of a protected test, so its tests may be known. Nothing can be repaired in that trial. The answer to the trial does not say which text it was,
  because that would tell what a test holds; the controller's own sealed log names the item.
* **A protected test that has to leave the suite.** When you sign a new version of its requirement or withdraw it, that is enough. For any other
  reason the controller needs your signature, the same way as above: `PROTECTED_TEST`, `retire`. Without it the test stays mandatory.
* **After a reboot:** in Windows PowerShell `wsl -d Ubuntu -u root /opt/asmh-zones/src/tools/setup_data_protection.sh open --user prateek`, then in Ubuntu
  `sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start`. Before `close`: `setup_zones.py stop`.
* **For another commit**, also when trials of two branches take turns on this computer: between the two trials, about ten minutes, most of
  them waiting, with the same `N` and `M` as before. Keys, books, logs and protected tests stay. A trial whose code differs from the services' says so and does not start.

  ```bash
  cd /
  sudo git -C /opt/asmh-zones/src fetch origin
  sudo git -C /opt/asmh-zones/src fetch origin COMMIT
  sudo git -C /opt/asmh-zones/src checkout --detach COMMIT
  sudo chmod -R go-w /opt/asmh-zones
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner "$USER" --total-usd N --max-run-usd M
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py check
  ```
* **Your password** belongs only to the commands of this file, which run root's own copy in `/opt/asmh-zones`. `tools/owner_round.py` runs from a folder
  that your runner's user can change: it never asks for a password and never shows a command with sudo. If it seems to, stop and type nothing.
* **A signed runtime manifest** (the QA person's answer). Start `tools/owner_round.py deliver` as before. It says that it is your turn and waits; then,
  in another window, with the full path of the answers file:

  ```bash
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_acceptance /FULL/PATH/ANSWERS.json
  ```

  `deliver` goes on once the run has read it, and takes the private checks out of the answers file. Until then they lie in that file, where your runner's
  user can read them (agents and candidates run in microVMs and cannot): copy the file here only when you deliver, and delete every other copy.
  The suite itself, once: the same command with `SUITE.zip`, then delete it here.
* **Protected tests that wait for your review.** The first command lists them with their digests, the second shows one, the third gives the packet of
  the qualification test review for your own machine. Never copy one into a folder of your runner's user. The `body_digest` it shows has to be the one
  in what you sign:

  ```bash
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading t_0123456789ab
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading packet prj_...
  ```
* **Also needed for a protected trial:** one passed run of the workflow `kvm-role-sandbox` for exactly that commit (no spend).
* **Revoke** a key of yours, of a verifier or of a QA person, or your approval of one trial. Do step 1 at once, before anything else. When you cannot reach this
  computer, cancel the run on GitHub first, and do step 1 as soon as you can.

  1. On this computer. It works at any time, also while a trial runs, and needs no fetch, no install and no restart:

     ```bash
     cd /
     sudo python3 /opt/asmh-zones/src/tools/setup_zones.py revoke --key-id KEY --reason "TEXT"
     ```

     For one trial only: `--reservation RESERVATION` in place of `--key-id KEY`, and nothing else is to be done. The command must say `REVOKED`. The
     broker reads this before every call: it ends the trial's session and sends nothing more; a call that is already under way still ends and is
     counted. The controller reads it at every use: it takes no signature of that key any more and ends the session of a trial that you approved with
     it. `KEY` is the key's id as `install` showed it; a wrong one is refused and the right ones are shown.
  2. Have the key marked `REVOKED` in `governance/reviewers/register.json`, by a pull request to the protected branch that you merge
     (`tools/reviewer_cli.py revoke`); a QA key in the register of QA signers beside it. A new key is added in the same way.
  3. Install and start as in "For another commit" above, at the commit that is installed now or a newer one. Until this step the broker sends
     no call **for anybody**: the register installed here still names the revoked key as in use, and each refusal says so.
  4. What the revoked key had approved stays refused for good. Sign the protocol again with the new key, for a new reservation when the old
     one was revoked.

  A revocation is never taken back, and no later install forgets it, not even one with an older register.
* **"The register of keys cannot be read"** (CR-0170, proposed): there is nothing to run beforehand. Each time that a person's signed labels, your statement
  about a labeller or an expert's decision is used, the verification controller asks what the governance branch on GitHub says at that moment. It has no way to
  the network itself: `asmh-register.socket` starts a small program for each question, which reads this one file. A key that you mark REVOKED there, or a role
  that you take away, ends what rests on it with the next use. While GitHub cannot be reached, nothing is decided on such a signature and the signed files
  wait. `check` prints a NOTE then; the trials of phases 1 and 2 do not need it. To look yourself:

  ```bash
  systemctl status asmh-register.socket --no-pager; journalctl -t python3 -u 'asmh-register@*' -n 20 --no-pager
  ```
* **What each trial spent:** `sudo cat /srv/asmh/custody/asmh-broker/spend.json`; every call without its text: `calls.jsonl` beside it.
* **"The key register is gone", "names signatures, but ... holds no key", "the signature log cannot be counted" or "line N of the signature log cannot be read":** the signer stops
  rather than start again with new keys or forget what was signed. Do not delete anything in `/srv/asmh/custody/asmh-signer`. With a backup all its
  records come back and it gets new keys. When the signing keys are still good and only the log or the list is damaged, the next lines cost less.
  They are also the way without a backup: the list of retired projects
  (`retired-projects.json`) may be written again by hand, a JSON list of the ids of every project you retired, `[]` for none. The log may be
  accepted as it is now (first `sudo -u asmh-signer touch` it when it is gone); trials that were interrupted are then refused, new ones are not:

  ```bash
  cd / && sudo -u asmh-signer /opt/asmh-zones/venv/bin/python -I -B /opt/asmh-zones/src/tools/repair_line_log.py --recount /srv/asmh/custody/asmh-signer/signature-log.jsonl
  ```
* **"kms.sqlite, which opens the signing keys, is gone or empty" or "the key file ... is damaged":** no backup holds the signing keys. With one, `restore-services`
  brings the register and the log back and makes new keys; nothing else is to be done by hand. Without one the old signing keys are lost: stop the
  signer and move its whole directory away; do not delete it. Then, in this order: install and start again; `setup_zones.py stop`; write the projects you
  retired before into `retired-projects.json` in the new directory's `keys`, which the start has made; start again. (Written before the first start, the
  list stops the signer: it then looks like a lost key register.) New trials get new keys; one that was interrupted cannot be resumed.
* **"The verification controller's keys ... are gone or empty", "is not a key of 32 bytes", "the key file ... is damaged" or "the protected tests (log of its runs, QA manifests, ledger) of prj_... are gone", "not whole" or have
  "fewer lines":**
  the controller does not start, or opens no session for that project, rather than begin anew and forget what was tested, ended or revoked. With a
  backup move its directory `/srv/asmh/data/asmh-verification-controller` away and put everything back, for all projects. Without one: stop the services and move the whole directory away (all projects), or for
  one project every file with its id in `stores`, `ledger`, `log` and `qa`; do not delete them. Then install and start again and give the suite
  and the QA answers again (section 5). **What cannot be given again:** protected tests that a trial's agents wrote, what they printed, and the record of
  what was signed. So no trial that has begun can be finished or accepted after that; new trials can. The state and the evidence of earlier trials stay.
* **"This trial does not go on; nothing was spent":** a service was put back from a backup that is older than the trial's last work, or another
  program used the trial's project or reservation. The trial's evidence could not be accepted at its end. Put a newer backup back if there is one;
  otherwise begin a new trial under a new reservation. This is asked when a run starts, so end a running trial before you put a service back.
* **"The broker's books are gone", "cannot be counted" or "do not name" a reservation:** the broker opens no session, because it would count what was spent as nothing.
  `restore-services` puts the books back and asks what was spent since. Without a backup write it by hand, one entry for each reservation in
  `calls.jsonl` with what the provider's bill says: `{"RESERVATION": {"limit": 5.0, "spent": {"by hand": 1.25}, "held": {}}}`.
* **A signing key you no longer trust:** `cd / && sudo -u asmh-signer /opt/asmh-zones/venv/bin/python -I -B -m asmh.security.signer_deploy revoke-key
  --state /srv/asmh/custody/asmh-signer --project P --identity I --version N --reason TEXT` (in one line; `asmh/security/signer_deploy.py`).
  A key of a person (owner, reviewer, QA) is revoked in the registers of the governance branch; then fetch and run `install` again as in section 2,
  because the controller reads root's copies in `/etc/asmh`.
