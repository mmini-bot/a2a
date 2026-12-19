# Native service lifecycle verification

This runbook records how to verify installation, startup, restart, upgrade and removal on
each supported OS, and what has actually been exercised. It complements
[`quickstart.md`](quickstart.md) and [`operations.md`](operations.md#5-run-it).

Use a dedicated test host and an explicit test `--data-dir`. On a machine that already
runs a production A2A service (`/Library/LaunchDaemons/org.a2a.daemon.plist`,
`/etc/systemd/system/a2a.service`, or the Windows service named `a2a`), stop and use a
clean host instead; do not overwrite the production unit or data directory.

## Linux (systemd)

Status: single-node and two-node runs completed on Ubuntu 24.04 with the main binary on
2026-12-19 (temporary VMs destroyed after).

Commands:

```sh
sudo a2a init --data-dir /var/lib/a2a ...
sudo a2a roster install --data-dir /var/lib/a2a roster-signed.json
sudo a2a service install --system --data-dir /var/lib/a2a
sudo a2a service install --system --data-dir /var/lib/a2a   # idempotent
sudo a2a service status
sudo a2a doctor --data-dir /var/lib/a2a

# upgrade: preserve identity/roster/queue
sudo systemctl stop a2a
sudo install -m 0755 /path/to/new/a2a /usr/local/bin/a2a
sudo systemctl start a2a
sudo a2a service status

# orderly removal keeps the data directory
sudo a2a service uninstall --system
```

Verified results: both installs returned `unit: installed`; `service status` showed the
installed PID, process and data directory; replacing the binary left `config.json`,
`a2a.marker`, `keys/node.ed25519` and `roster/current.json` hashes unchanged; tar
backup/restore preserved the same hashes; uninstall removed the unit and kept `keys/`,
`roster/` and `state/`; on a two-node pair a queued message survived both binaries being
replaced and reached `DONE`.

Foreground troubleshooting: `sudo systemctl stop a2a; sudo a2a daemon --data-dir /var/lib/a2a`.

## macOS (launchd)

Status: verified on a GitHub-hosted macOS runner (`macos-latest`) on 2026-12-19 by the
`service-lifecycle` workflow. That job builds the binary, creates a one-node v2 roster,
runs `service install --system` twice (idempotent while already loaded), checks `service
status` (loaded pid and process), runs `doctor --json` with zero failures, restarts with
`launchctl kickstart -k` and verifies config/marker/key/roster hashes, then uninstalls and
verifies `keys/`, `roster/` and `state/` remain. Still to verify on real Apple hardware:
a full reboot and the Local Network permission prompt/behavior; no production Mac was
touched.

Manual clean-Mac procedure (for the remaining hardware checks):

```sh
sudo a2a service install --system --data-dir /var/lib/a2a
sudo a2a service status
sudo launchctl print system/org.a2a.daemon
# reboot the host, then:
sudo a2a service status
```

Check: system LaunchDaemon at `/Library/LaunchDaemons/org.a2a.daemon.plist`; it starts at
boot; logs appear in the data directory under `log/a2a.out.log` and `log/a2a.err.log`;
Local Network permission is granted to the daemon (a launchd job cannot receive an
interactive prompt); stop/start via `launchctl` (or `a2a stop` for the daemon) is
orderly; replacing the binary preserves identity/roster; uninstall with
`sudo a2a service uninstall --system` removes the plist but preserves the data directory.

Foreground troubleshooting: `sudo launchctl bootout system/org.a2a.daemon` (or stop the
job), then `sudo a2a daemon --data-dir /var/lib/a2a`.

## Windows (Service Control Manager)

Status: verified on a GitHub-hosted Windows runner (`windows-latest`, amd64) on
2026-12-19 by the `service-lifecycle` workflow. That job builds `a2a.exe`, creates a
one-node v2 roster, runs `service install --system` twice (idempotent for the same data
directory), verifies `Get-Service a2a` is Running and `service status` shows the pid and
process, runs `doctor --json` with zero failures, restarts with `Restart-Service` and
verifies config/marker/key/roster hashes, then uninstalls and verifies `keys/`, `roster/`
and `state/` remain. Still to verify on real Windows hardware: a full reboot, crash
recovery actions, ACL/firewall diagnostics on a real network, and the Windows arm64
target; the Windows host used by other agents was not modified.

Manual clean-Windows procedure:

```powershell
a2a.exe service install --system --data-dir C:\a2a\data
Get-Service a2a
a2a.exe service status --data-dir C:\a2a\data
Restart-Service a2a
# reboot, then check:
Get-Service a2a
```

Check: the SCM service `a2a` is automatic and running as LocalSystem; its definition is at
`%ProgramData%\a2a\a2a.service`; the command line, definition and running executable agree;
logs exist under `C:\a2a\data\log\a2a.out.log` and `a2a.err.log`; recovery actions restart
after a crash; a configuration refusal exits cleanly with code 78, records
`run\config_refusal.json`, writes to the `a2a` Event Log source and disables the service;
after fixing configuration, a fresh `a2a.exe service install --system` re-enables/starts
it; `service uninstall` removes the SCM entry and preserves the data directory.

ACL/firewall check: the data directory and `run\` tokens are restricted to the service
account/administrators; `a2a doctor` reports firewall coverage for the listener port.
Use `a2a.exe daemon --data-dir C:\a2a\data` in a console (not `--service`) for
troubleshooting; it must not touch the SCM.

## Recording results

Record the OS build, binary version/commit, checksum, data directory, service path, and
the result of install, reboot, restart, upgrade, backup/restore, uninstall (with data
preservation) and foreground fallback. Update `docs/release-gate.md` and close the
platform matrix rows only after these runs are recorded.
