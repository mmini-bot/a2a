# BATCH THIRTY-TWO

A stop that works on every platform, and an endpoint check a NAT'd node can pass.
Both findings come from win-host-b (Windows 10.0.26300, real SCM, real daemon) and both
were product defects, not test artefacts.

## Finding 1: the ceremony killed its own daemons on Windows

`ceremony.stopDaemons` did `n.cmd.Process.Signal(syscall.SIGTERM)`. Go does not
implement SIGTERM on Windows: the call fails, the daemon never hears a stop, the
code fell through to `Kill()`, and the run correctly reported a forced kill as a
failure:

```
FAIL rotate-captain
a2a selftest: ceremony step rotate-captain failed: stopping the daemons before the
rotation: alpha (pid 18236) had to be killed with SIGKILL
```

The SCM path was fine (`net stop a2a`, 2.6 s, `Stopped`), so the daemon *could*
stop orderly on Windows; the ceremony just could not ask it to. The one piece of
evidence we require was impossible to produce on a platform we ship to.

### The channel

**`POST /local/v1/stop`** (`internal/daemon/local.go`, `apiStop`). No body. The
operator bearer only (`run/api.token`); a bearer scoped to another agent gets
`AGENT_SCOPE` (403), and no token gets 401 exactly as `send` does. It answers
`202` immediately and only then performs the stop, so the caller is never left
holding a connection that dies before its answer arrives: the `local()` wrapper
knows one new value type, `accepted{Body, After}`, writes the 202, flushes, and
runs `After` in a goroutine. `After` cancels the run loop's context - the same
cancel that a console SIGTERM and the SCM's Stop control take, so the stop path
is one path, not three. The `A2A-Pid` header every response already carries is
how the caller learns which process it just asked.

**`a2a stop [--data-dir] [--wait 10s]`** (`internal/cli/commands.go`, `runStop`).
Reads `run/api.addr` and `run/api.token` through the existing `localapi` client,
posts the stop, then waits, bounded, for the daemon to be gone: the pid from
`A2A-Pid` no longer exists (`service.ProcessStart` - the platform reader the rest
of the product uses), or the loopback address no longer accepts a connection.
One line on success:

```
asked the daemon (pid 1234) to stop; it exited after 120 ms
```

If it does not go, it exits non-zero and says what it saw
(`the daemon (pid 1234) accepted the stop request but is still running after 10s;
it was not killed`). It never escalates to a kill. A refusal from the daemon
(`AGENT_SCOPE`, no daemon, an older daemon that does not serve the endpoint) is
carried through in its own words; the endpoint missing is `ErrNotServed`, which
already has that sentence.

**The ceremony calls `a2a stop`, on every platform** (`internal/selftest`
`stopDaemons` -> `stopCommand`). No `Process.Signal`, no `Process.Kill`, anywhere
in the package, and a test greps the source to keep it that way. The rules it
keeps:

- a stop that is not orderly is a finding (unchanged);
- a daemon that cannot be asked - the command fails, the endpoint refuses, the
  token is unreadable - **fails the step with the daemon's own words** and is
  **not killed**; its handle is kept, so the workspace is not removed under it;
- a daemon that was asked and does not go is reported after `stopWait`, not
  killed, and its handle is kept for the same reason;
- a daemon that exited with its own error is still a finding.

**`service uninstall` on Windows asks first** (`internal/service/daemonstop.go`,
used by `uninstallWindows`). It asks through the same local API, waits for the
SCM to report the service stopped, and only then falls back to the old path -
`scm.Stop`, wait, `Kill` - with the kill still recorded as
`a forced stop is a finding, not a clean stop`. The escalation is kept for the
daemon that truly refuses; it is no longer the first thing tried.

## Finding 2: `endpoints` failed on a node that can never pass it

```
FAIL endpoints  4 of 10 advertised endpoint(s) not reachable: https://10.0.0.0:9410 (coding-host): dial tcp ...
```

win-host-b sits behind 10.0.0.x. It cannot reach the four 10.0.0.x nodes and
never will: they dial it, which is the designed path (`THEY_DIAL` / `I_DIAL`).
A check nobody can pass is a check nobody reads.

The rule now (`internal/doctor/doctor.go`, `checkEndpoints`):

- **FAIL** when a peer this node has **proved** it can reach is no longer
  reachable. Proof is this node's own success: the peer row's `LastDialOK`, or an
  endpoint's own `LastOK`. That is a regression.
- **WARN** when a peer has never been reachable from here, with the sentence that
  says why it may be fine: `never reachable from this node; if it dials us, that
  is the designed path (mode I_DIAL / THEY_DIAL)`. Every unreachable endpoint is
  still listed, with the count (`4 of 4 advertised endpoint(s)`), and the daemon's
  own last error for it.
- **PASS** when every advertised endpoint answers.
- Identity is unchanged: an endpoint that answers with a certificate the roster
  does not pin is a FAIL whatever the history is.

Doctor's exit status still follows FAIL only; a warning row counts nothing.

Two deliberate readings, stated because they are policy:

- **An inbound session is not proof.** `LastContact` (the peer dialled us) is not
  evidence that we can dial it; on a NAT'd node those are different facts, and
  counting it would make win-host-b's designed path a permanent FAIL. The test
  `TestEndpointsInboundContactIsNotProofOfReachability` pins it.
- **No daemon means no evidence, not a pass.** With nothing running to say what
  was reached, an unreachable endpoint is a WARN. The old "the daemon records
  these as failures already" excuse is gone with the `excusesTransport` rule it
  belonged to: severity is now decided by reachability history, not by whether a
  backoff happens to be on record.

## Tests

`go test` (batch32/green.txt, 26 tests):

- `internal/selftest`: a fake daemon that **ignores SIGTERM** is asked through the
  API and exits cleanly; a daemon that cannot be asked is a finding with its own
  words and is left alive; a daemon that does not go is reported after the bound,
  not killed, handle kept; a child that exits 17 is a finding; a grep-level test
  that no product file in the package names `Process.Signal` or `Process.Kill`.
- `internal/daemon`: the stop endpoint refuses no token (401) and another
  agent's token (`AGENT_SCOPE`, 403), refuses on a node with no run loop (409),
  and answers 202 with its pid and then exits 0 with the run record removed.
- `internal/cli`: `a2a stop` prints exactly one line matching
  `asked the daemon (pid N) to stop; it exited after N ms` and the node is gone;
  a daemon that answers 202 and stays makes it exit non-zero naming the pid and
  "was not killed"; a refused stop carries the daemon's sentence through.
- `internal/service`: the Windows uninstall asks the daemon through its API and
  wants no kill; a daemon that refuses still escalates, and the kill is recorded.
- `internal/cli` (doctor): PASS when everything answers; WARN with the designed-path
  sentence and `4 of 4` for four peers never reachable (the win-host-b shape, every
  endpoint listed); FAIL for a peer with a recorded successful dial that has gone
  dark; FAIL for an endpoint whose own `LastOK` is on record; WARN when the only
  contact was inbound; exit 0 for WARN and non-zero for FAIL.

Red evidence (batch32/item1..item7-red.txt, `scripts/batch32-red.py`): each rule is
reverted in its own copy and the item's tests fail - endpoint unregistered (404),
command removed (unknown command, exit 2), ceremony kills again (`signal: killed`
plus the grep test), uninstall never asks, every unreachable endpoint fails,
inbound contact counted as proof, per-endpoint success ignored.

## Evidence

- Gate: `A2A_PCAP=... sh ./scripts/check.sh` -> exit 0,
  gofmt, `go vet ./...`, six cross-builds (`linux/darwin/windows x amd64/arm64`),
  check-docs, `go test -count=1 ./...` including the acceptance suite (351 s,
  T5 green against a live capture, no `(cached)` line anywhere). Log:
  `batch32/check.txt`. The 786 MB full-run capture was deleted; `batch32/t5.pcap`
  (1.6 MB) is a T5-only capture, `batch32/t5.txt` is T5 passing against it, and
  `batch32/t5-negative.txt` is the control: `A2A_FAULT_THIRD_PARTY=1` makes T5
  FAIL naming the observer's 4-tuple (`observer accepted a connection from
  127.0.0.1:45342`), so the pass is not the test's silence.
- Red: `batch32/item1-red.txt` ... `item7-red.txt`; green: `batch32/green.txt`.
- Ceremony seal on the built binary (`batch32/ceremony.txt`): all seven steps PASS
  in 24.4 s, including `rotate-captain` - which now stops the daemons through
  `a2a stop`. `doctor` there reports `ceremony_selftest` pass, and `endpoints`
  pass ("no node advertises an endpoint (a pull-only fleet)": the seal's nodes
  declare no listen address).
- Smoke on the built binary (`batch32/smoke.txt`): `a2a stop` prints the line
  (`asked the daemon (pid 2850003) to stop; it exited after 2 ms`) and the process
  is gone; doctor on the same node with the daemon stopped prints
  `WARN endpoints ... never reachable from this node ... (mode I_DIAL / THEY_DIAL)`
  and exits 0; with the daemon up it prints `PASS endpoints`.
- Windows binaries for win-host-b, `batch32/a2a-windows-amd64.exe`:

  ```
  bytes   12377088
  sha256  35f6caf75364e5889a54691da3d866e6e8261a0ba82a2cd0ba15947f230775b4
  ```

  windows/arm64 for reference: 11537920 bytes,
  `45400356c83fb6579b1c2c4b3eda783ed07a9518b3074ac6022dcfaeda47f01e`.

## What this batch does not claim

Nothing here ran on Windows. The SCM adapter, the service-mode loop and the
`run/` ownership are the same code batch thirty delivered; the new Windows
behaviour is:

- the ceremony's `rotate-captain` and `serve-after-rotation` should now stop
  their console daemons through `a2a stop` and pass. This is the thing to watch:
  `a2a selftest --ceremony` on win-host-b must print `verdict: PASS` with no
  `had to be killed` anywhere.
- `a2a stop` against the win-host-b daemon: one line, exit 0, and
  `run/instance.json` gone.
- `service uninstall` asks the daemon first. On a node whose service runs as
  LocalSystem the admin's account may not be able to read
  `run/api.token` (the daemon only hands `run/` to the data directory's owner,
  and that is root-of-this-host, not the operator). In that case the ask fails
  with `ErrRunFilesUnreadable` and the uninstall uses the SCM path as before -
  correct, but it means the ask only helps where the operator can reach `run/`.
  Whether that is the case on win-host-b is for you to observe, not for me to assert.
- doctor's `endpoints` row on win-host-b should be `WARN ... never reachable from this
  node ...` for the four 10.0.0.x nodes, with `a2a doctor` exiting 0, and must
  be `FAIL` if one of them answered before and stops.

`GOOS=windows go vet ./...` still fails on one pre-existing test-only helper
(`internal/daemon/idemclaim_test.go`: `rowOnDisk`); batch thirty-one listed two,
and the selftest one is gone because the stop tests no longer use `syscall.Kill`.
Every non-test package and every test file this batch touched compiles for
windows/amd64, windows/arm64, darwin/amd64 and darwin/arm64
(`GOOS=... go vet ./internal/{selftest,cli,doctor,service,daemon}` clean except
that helper).

## Behaviour changes worth naming

- `doctor`'s `endpoints` row can now be a WARN where it used to FAIL. That is the
  point of the batch, and two old tests were restated against it rather than
  deleted: `TestDoctorFailsOnAnUnreachableEndpoint` now asserts the no-evidence
  WARN (the FAIL case lives in `TestEndpointsPreviouslyReachableGoingDarkIsAFailure`),
  and `TestStopDaemonsWaitsForTheProcess` / `TestStopReportsAForcedKill` became
  "the bound is honoured and nothing is killed" / "asked through the API and it
  exits cleanly".
- The ceremony no longer escalates, on any platform. A daemon that has to be
  killed is a failed ceremony, not a killed daemon.
- `a2a stop` is a new subcommand with exit code 1 on a failure to stop and 6 when
  no daemon answers; `POST /local/v1/stop` is a new endpoint and an older daemon
  answers it with 404 (`ErrNotServed`), which `a2a stop` reports as "restart it
  after installing this build".
