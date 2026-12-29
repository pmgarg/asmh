# Deviation: two corrections to the installation of 59b25214 on the paid computer

Commit in use: `59b25214c0e2e0e57ac8d1f709496a68c3ca447c`. It stays frozen; no product code changes. The corrections are files of the operating system on DESKTOP-OTPPC3L, written by root with one script:

* `asmh-setup-fix.sh`, in this folder, SHA-256 `7354bea990f143722298e5e4c496f5385bd1487e14e90f3cb85c8ed5c96e836d`

It holds for the protected free run, FR-VR-19 and E07 on this commit. Another text of the script needs a new record and a new approval.

## What was wrong

Found by the owner's setup on 28 December 2026. Both controls refused; no protected material was there and nothing was spent.

1. **The verification controller could not write its deletion record.** `tools/setup_zones.py` gives its systemd unit one writable folder, on the data volume. Since the correction of DEC28-05 the service also writes `deletion-records.head` on the custody volume. The tests start the services without their units, so they did not see it.
2. **WSL opens the way from Linux to Windows programs at every start** for the whole virtual machine, although `/etc/wsl.conf` says `[interop] enabled=false`.

## What the script changes

1. A drop-in lets this one service write into its own folder on the custody volume. Its sealing key there stays read-only.
2. `asmh-no-windows.service` runs early at every start, turns the kernel's binfmt_misc off and removes the `WSLInterop` entries. It looks at the result while the file system is still mounted, and fails if anything is left.
3. The GitHub runner, the signer, the broker, the controller and every user manager (which holds the runner's and the controller's Docker and the timers) have `Requires=` and `After=` on it. If the closing fails, none of them starts.

## Start-up tests

The script holds them, and the owner runs them on the paid computer before any protected material is brought in:

* `break` and `broken`: a start in which the closing fails on purpose. None of these services may have started, and each must refuse to start on demand.
* `check`: a normal start. The runner's user tries Windows' own `hostname.exe`; the kernel must refuse it. Then the services start and the installation's own check must say `CHECK PASS`.

Tried on 28 December in a separate Linux with a real systemd and synthetic keys: both starts behaved as described. With the dependencies taken out, the test reported every service as started. With the removal or the switch taken out of the closing script, it failed. That machine is not WSL, and `CHECK PASS` could not be reached there because it has no control groups v2. The output of the paid computer is kept with the evidence of the free run.

## The independent reviewer's answer, 28 December 2026, 19:37 UTC

> YES, conditionally. Both can be handled as recorded installation deviations without modifying the frozen commit.

> The runner must depend on successful security initialization. [...] Add a mandatory Requires= and After= dependency. Verify that failure prevents runner startup.

> Move the check before umount, otherwise checking for the removed entry is ineffective.

> Also verify Windows execution refusal using a valid, harmless Windows executable, not solely a two-byte MZ file.

> NO. I do not require a new product commit. Preserve the existing CI and microVM evidence. Record the corrected installation script, its SHA-256 digest and the owner's approval on the governance branch before protected material is imported.

> Protected free run: GO after CHECK PASS and startup negative tests. FR-VR-19 hidden verification: Conditional GO. E07 — USD 10: After successful protected free run and remaining approvals.

> The builder must permanently correct the installer and add real systemd integration tests in the next development version.

The reviewer has read the source and the earlier script, not this corrected text, and has not run it on the paid computer.

## Owed

The next development version corrects the unit and closes this way in `tools/setup_zones.py`, and tests each service under its real unit.
