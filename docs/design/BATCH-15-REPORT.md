# Batch fifteen report

Two items: the service (so the cluster survives a reboot) and the manual (so the next
operator does not pay for what I already paid for). Both done; every check below was run,
not reasoned about.

## Surface changes (say exactly)

Signed-document (wire) changes: **none.** No roster field added, removed or renamed, so no
`prev` identity changes and no re-baseline is implied.

New local files/state:

- Unit files, written only by `a2a service install`: `~/.config/systemd/user/a2a.service` or
  `/etc/systemd/system/a2a.service` (Linux), `~/Library/LaunchAgents/org.a2a.daemon.plist` or
  `/Library/LaunchDaemons/org.a2a.daemon.plist` (macOS).
- `<data-dir>/log/a2a.out.log` and `a2a.err.log`, the launchd stdout/stderr targets.

Command line:

- `a2a service install | uninstall | status`, with `--system`, `--binary`, and `--prefix`
  (a staged install root: the same files, a different tree, no privilege; used by the tests
  and usable by packaging).
- Exit codes: `service status` is 0 only when installed, loaded, running, and at least one
  peer is reachable; 1 otherwise. `service install` fails (1) if the unit is written but the
  supervisor will not load it, and names the path it wrote. Windows is refused with a message.

Daemon:

- One new log line at start-up, at WARN, when the first probe of **every** peer fails; it
  names the macOS Local Network permission failure and the fix. Nothing else about probing
  changed.

## 1. `a2a service install | uninstall | status`

### Red before

The previous binary had the command wired to the stub. Built from a copy with the pre-batch
`internal/service` package restored:

```
$ a2a service install --data-dir /tmp/x
a2a service: not implemented yet          (exit 10)
$ a2a service status --data-dir /tmp/x
a2a service: not implemented yet          (exit 10)
```

There was no unit file, no path, no load, no PID and no reachability answer.

### Green after

```
$ a2a service status --prefix /tmp/svc-demo/root --data-dir /tmp/svc-demo/data
unit: not installed (/tmp/svc-demo/root/var/lib/agent/.config/systemd/user/a2a.service expected)
loaded: no
reachable: no: the service is not installed
a2a service: the service is not installed    (exit 1)

$ a2a service install --prefix /tmp/svc-demo/root --data-dir /tmp/svc-demo/data --binary /tmp/a2a-b15
a2a service: the unit is installed at .../a2a.service but could not be loaded:
  systemctl enable --now a2a.service: exit status 1: Failed to enable unit: Unit file a2a.service does not exist.
$ a2a service status --prefix /tmp/svc-demo/root --data-dir /tmp/svc-demo/data
unit: installed .../a2a.service (systemd user unit)
loaded: no
reachable: no: the service is not running
a2a service: the unit is installed but not loaded   (exit 1)
```

(The middle line is this host, which has no running systemd: the file was written at the
staged path and `systemctl --user` looked in the real home. That is the honest failure mode
and the status still classifies it correctly.)

### What it does

- **macOS user**: LaunchAgent at `~/Library/LaunchAgents/org.a2a.daemon.plist`, `RunAtLoad`
  and `KeepAlive`, `ThrottleInterval` 10, stdout/stderr into `<data-dir>/log/`, loaded with
  `launchctl bootstrap gui/<uid>`.
- **macOS `--system`**: LaunchDaemon at `/Library/LaunchDaemons/org.a2a.daemon.plist`,
  `UserName root` / `GroupName wheel`, owned root:wheel, loaded into `system`.
- **Linux user / `--system`**: systemd user or system unit, `Restart=on-failure`,
  `RestartSec=10`, `RestartPreventExitStatus=78` (exit 78 is not restarted in a loop),
  `TimeoutStopSec=10`, enabled with `systemctl [--user] enable --now`.
- **Refusals**: a second unit for the same data directory, in either domain (user or
  system), is refused and named; a `--system` install without root is refused; the OS has no
  adapter, it is refused (Windows).
- **`status`** prints installed/path, loaded/PID, and reachability from the daemon's own
  pair evidence (`GET /local/v1/peers`, verdict `UP` within three probe intervals). It never
  treats "process is up" as healthy: with the process up and no peer heard since it started
  it prints `reachable: no: no peer has been reachable since the last start` and exits 1. A
  node whose roster has no peers gets its own sentence instead of a fake network fault.

### macOS, as you asked

- The user LaunchAgent install prints a warning that names the exact failure
  (`dial tcp <peer>: connect: no route to host`), says why (launchd binary never gets the
  prompt), and says what to do (`sudo a2a service install --system`). `status` repeats it
  whenever the loaded unit is a LaunchAgent.
- `--system` is the documented node answer in `docs/operations.md` (5.2) and in the SPEC (9).
- The daemon logs one line when every peer's first probe fails. Real A/B on one data
  directory, one peer whose endpoint is dead:

```
old binary, 50 s:  grep -c 'every peer failed' log/a2a.log  ->  0
new binary, 50 s:  grep -c 'every peer failed' log/a2a.log  ->  1
{"level":"WARN","msg":"every peer failed its first probe after start-up: on macOS this is
 the signature of the local-network permission problem","peers":"b","detail":"... typically
 \"dial tcp <peer>: connect: no route to host\" ... Install the system LaunchDaemon
 (a2a service install --system) or grant the permission, then restart the service"}
```

### Tests

`internal/service` (contents, paths, refusals, status codes) and `internal/cli`
(exit codes through `Run`), plus `internal/daemon` for the probe tally:

- `TestLinuxUserUnitContents`, `TestLinuxSystemUnitContents`,
  `TestLinuxUnitQuotesAPathWithASpace`
- `TestDarwinUserAgentContents`, `TestDarwinSystemDaemonContents` (`//go:build darwin`)
- `TestRenderBothPlatformsAgreeOnTheContract` (runs on Linux; keeps the plist and the unit
  from drifting apart on CI that has no macOS)
- `TestStatusNotInstalled`, `TestStatusInstalledLoadedAndReachable`,
  `TestStatusInstalledLoadedButNoPeerReachable` (asserts the exact sentence),
  `TestStatusWithNoPeersSaysThereIsNothingToReach`, `TestStatusInstalledButNotLoaded`
- `TestInstallRefusesAnotherUnitForTheSameDataDirectory`,
  `TestInstallRefusesAUnitInTheOtherDomain`, `TestUninstallRemovesTheUnitFile`,
  `TestNamesDataDirMatchesAWholeArgument`, `TestUnsupportedOSIsRefused`,
  `TestReachFromPeersNeedsUpEvidence`
- `TestServiceStatusNotInstalledExitsNonZero`, `TestServiceInstallThenStatusExitCodes`,
  `TestServiceStatusRunningButUnreachableExitsNonZero`,
  `TestServiceUninstallRemovesAndThenReportsMissing`, `TestServiceStatusJSON`
- `TestProbeWatchDecidesAfterTheWholeFirstRound`,
  `TestFirstProbeFailureLogsTheLocalNetworkSignatureOnce`,
  `TestFirstProbeSuccessLogsNoDiagnosis`

Installs in tests go into a temporary `--prefix` with a fake supervisor; no LaunchAgent (or
systemd unit) is loaded anywhere in the suite.

## 2. The manual

### Red before

`scripts/check-docs.sh` is the regression test for the manual: it asserts the statements an
operator must find and the ones that must be gone. Before this batch:

```
FAIL docs/operations.md: missing a2a service install
FAIL docs/operations.md: missing --system
FAIL docs/operations.md: missing Local Network
FAIL docs/operations.md: missing no route to host
FAIL docs/operations.md: missing no peer has been reachable since the last start
FAIL docs/operations.md: still says is a stub (exit 10)
FAIL ../SPEC.md: still says Per-OS adapters, service units and operational scripts
FAIL ../SPEC.md: still says Per-OS units are written
FAIL docs/operations.md: missing rebuilding the node
FAIL docs/architecture.md: missing leaves no fork marker
FAIL docs/architecture.md: missing denial-of-service
FAIL docs/architecture.md: missing authenticate
FAIL ../SPEC.md: missing LaunchAgent
docs do not match the software        (exit 1)
```

### Green after

`scripts/check-docs.sh` -> all checks PASS, `docs match the software` (exit 0). It is now run
by `scripts/check.sh` before `go test`, so a manual that falls behind fails the build.

What changed:

- `docs/operations.md` section 1: the "service is a stub" sentence is gone; the binary
  installs the unit.
- Section 4: the two-machine signing flow now gives the exact commands with `--data-dir`
  (needed for the pinned keys and the default `--prev`), says where the partial files live
  (one per signer's machine, copyable because a signature is not a secret), says the
  prepared file must not be edited because the partial covers exactly those bytes, and says
  a `.sig` file is not a roster.
- Section 4b (rotation): rewritten as three steps - pin the successors and
  `key_rotation_start` on every node, sign through the two-step flow with the successor key,
  install and confirm `roster/rotation.json` (with the record's real shape). States the
  window is 24 hours and fails closed, that a routine rotation keeps the epoch, and plainly
  that **before this batch rotation meant rebuilding the node, so an older note is wrong**.
- Section 5: new 5.1 service install/status/uninstall (paths, restart policy, refusal on a
  duplicate unit, the honest "running is not healthy" sentence), 5.2 the macOS Local Network
  permission (symptom, why `--system` is the node answer, the daemon's log line), 5.3
  foreground.
- Section 9: after an upgrade, restart via the supervisor and re-check `service status`.
- Section 11: Windows unit added to what is not built.
- `docs/architecture.md` (new): the as-built description. It carries the **hard-stop ordering
  invariant** with its reason: authenticate, then the signer policy for the epoch, then the
  sequence relationship, then identity comparison; a candidate that fails any earlier step
  leaves no fork marker, *because otherwise a well-formed file with no key material behind it
  is a denial-of-service button*. The old `architecture.md` at the repo root is now a
  three-line pointer, so there is no second stale copy.

### SPEC corrections

False statements found and fixed (they were the service rows, not the three you named):

- Section 9 said units are "written by the cluster's agents", with dedicated accounts
  (`a2a`, `_a2a`) and a LaunchDaemon only. Now: installed by this binary, per-user by
  default, `--system` for a boot-time root unit, no dedicated account, plus the mandatory
  Local Network statement and `service status` semantics.
- "Out of scope" listed "Per-OS adapters, service units and operational scripts. The cluster
  agents write these." Replaced by: an unimplemented Windows unit, MCP, and other installers.
- Superseded gained item 36 recording the service-contract change.

The three you listed were already correct as of batch fourteen; I checked them against the
code rather than trusting the text:

- **v1 exception** - SPEC 126-139 matches `checkTransition` (`internal/roster/roster.go:894`):
  a fresh node refuses v1, a v2 node refuses v1, a v1 node keeps running until upgraded.
- **"one canonical form"** - no such claim remains. SPEC 341-357 says canonical form is
  enforced on input (one value, no duplicate members, its own parser, integers only), which
  is what `internal/jcs` does.
- **epoch rule for a resolution** - SPEC 119-122 and 152-158 match `checkTransition` reached
  through one function from `plan` (same rule for a resolution, epoch or epoch+1 when the
  offline key signed).

If you know of a specific sentence that still reads two batches old, name it and I will fix
that one; I could not find a remaining one.

## Verification on this host

- `gofmt -l .` clean; `go vet ./...` clean (also `GOOS=darwin` vet of `internal/service` and
  `internal/cli`, which type-checks the darwin test file).
- Six cross builds: linux/darwin/windows x amd64/arm64, all OK (`CGO_ENABLED=0`).
- Full suite with a real packet capture (`tcpdump -i lo`, `A2A_PCAP`): **340 test runs (290
  top-level + 50 subtests), 0 failures, 0 skips**, 20 packages `ok`. Baseline before this
  batch was 267 top-level tests; 23 new top-level tests run on this host (the two darwin-only
  ones compile here, run on macOS).
- Size: 153 Go files, 36,143 lines, or **220 Go files / 40,061 lines including `vendor/`**
  (the way your batch-fourteen numbers were counted: 214 / 38,359 then; this batch added 6
  files and ~1,700 lines).

## What I could not test from this host

- **No macOS host.** The plist was never loaded by launchd. Its contents and paths are
  asserted on Linux by the shared render test, and the `//go:build darwin` test that would run
  on a macOS builder type-checks under `GOOS=darwin` but did not execute. The Local Network
  permission itself is untestable here by nature; what is tested is that we print the
  diagnosis and the fix.
- **No running systemd.** This host is a container without systemd as PID 1, so the unit was
  never actually enabled: `systemctl enable` answered "Unit file a2a.service does not exist"
  for the staged prefix. Unit contents and the exact supervisor command sequence are asserted
  with a fake supervisor; `status` was exercised through the real HTTP local API, not a real
  daemon under systemd.
- **No Windows.** There is no adapter; the command refuses, and that refusal is tested.

## Files

- `internal/service/service.go` (rewritten from the stub contract to the real installers)
- `internal/service/service_test.go`, `unit_linux_test.go`, `unit_darwin_test.go`
- `internal/cli/service.go`, `internal/cli/service_test.go`, `internal/cli/cli.go`
- `internal/daemon/daemon.go` (probe tally + one line), `internal/daemon/net.go` (two hooks),
  `internal/daemon/probewatch_test.go`
- `docs/operations.md`, `docs/architecture.md` (new), `../architecture.md` (pointer),
  `../SPEC.md`
- `scripts/check-docs.sh` (new), `scripts/check.sh` (runs it)
