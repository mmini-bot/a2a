# BATCH THIRTY-TWO-B

The three tests that described the stop mechanism batch thirty-two replaced,
the fixture defect that made them pass on one host and fail on another, and the
one product change that makes "could not be asked" and "asked and did not go"
two different findings instead of one.

## What was actually wrong

The three tests named a host binary as the stand-in for `a2a stop`:

```go
c := &ceremony{opts: Options{Bin: "/bin/true"}, ...}
```

`/bin/true` does not exist on macOS; `true` is `/usr/bin/true` there. The
ceremony execs the binary it is given, so on your machine the exec failed before
the daemon was asked, `stopDaemons` took its "could not be asked" branch, and
the test failed with exactly the message you reported. On this Linux tree
`/bin/true` exists, so the same tests passed - the fixture was host-shaped, and
that is why the report read green here and red there.

Reproduced on this tree: `batch32b/red-host-shaped.txt` runs the pre-change test
with the stub path pointed at a binary that does not exist, and produces the
reported finding verbatim:

```
a process that did not go was not reported: [alpha (pid ...) could not be asked
to stop through `a2a stop`: `a2a stop --data-dir ...`: fork/exec
/nonexistent/true: no such file or directory; ...]
```

The same fixture had a second defect, which is the reason the message was
confusing: `/bin/true` "answered yes" without asking anything, so the test could
not tell "the daemon was asked and did not go" from "the daemon could not be
asked". With a fixture that asks the way the shipped command asks, the
pre-change ceremony reports the second for the first, because `a2a stop` waits
10 s by default and exits non-zero for a daemon that accepted the request and
did not go: one exit code for two different failures
(`batch32b/red-on-pre-change.txt`).

## The answer to "check what you ran against"

There was one tree - `<repo>`, no git, no second copy -
and the green in `BATCH-32-REPORT.md` was measured on it, on Linux. The three
tests were green here because this host has `/bin/true`; they were red on yours
because it does not. Nothing in the implementation was different between the
trees: `Options{Bin: "/bin/true"}` cannot ask a daemon on any platform, and on
macOS it cannot even start. The measured tree is the left tree: the manifest
below is identical before and after the gate run.

```
path      <repo>   (module a2a/, no git)
manifest  sha256 c3a4c546551e36fa0af39759ec3b7176eda3d5f0515b8f48819afe4f60daed19
          over 349 *.go plus go.mod, go.sum, *.sh and *.md (sorted, sha256sum | sha256sum)
```

## What changed

### 1. The fixture asks, it does not pretend (test-only)

`internal/selftest/batch32_test.go`: the daemon fixture (this test binary, run
through `TestMain` as `fake-daemon`) serves `POST /local/v1/stop` with the
operator bearer read from `run/api.token`, answers `202` with `A2A-Pid`, and
only writes `<dir>/via-api` when it was actually asked. Flags:

- `--stay` - answers 202 and keeps running: a daemon that was asked and did
  not go.
- `--status N` - answers HTTP N (404 = a daemon that does not serve the
  endpoint) and keeps running: a daemon that cannot be asked.
- `--no-api` - writes no run files and listens on nothing: the "no
  `run/api.addr`" case.

The stop side is the same binary's `stop` subcommand: it reads `run/api.addr`
and `run/api.token` through `internal/localapi` and posts the stop exactly as
the shipped command does. No test names `/bin/true`, `/bin/false` or `/bin/sh`
any more. `startFakeDaemon` now waits for both `run/api.token` and
`run/api.addr` before returning, so a helper that reads one and not the other
cannot fail for a reason the test never meant to test.

### 2. `a2a stop --no-wait` (product)

`internal/cli/commands.go`: `runStop` gained `--no-wait`, which posts the stop
and returns as soon as the daemon has accepted it. The default (wait 10 s, exit
non-zero naming the pid, never kill) is unchanged. Without this flag a faithful
`a2a stop` cannot be used by a caller with its own bound: the command's non-zero
exit for "still running" is indistinguishable from "could not be asked".

`internal/selftest/selftest.go`: `stopCommand` now runs
`a2a stop --data-dir <node> --no-wait`. The ceremony's own `stopWait` is the
bound; the command's exit status is only the answer to "was the daemon asked".
That is what makes the two findings distinct at the source instead of by
matching strings.

Docs kept in step: `docs/operations.md` (what `--no-wait` is for),
`SPEC.md` (the stop contract), `scripts/check-docs.sh` (`need ... --no-wait`).

### 3. The tests now pin the mechanism that exists

- `TestStopDaemonsWaitsForTheProcess` (batch22_test.go) - a daemon that answers
  202 and keeps running: exactly one finding, it says "still running" and not
  "could not be asked", `stopDaemons` returns only after `stopWait`, `via-api`
  exists (it was asked through the API), the process is alive, the handle is
  kept.
- `TestStopRetainsAnUnreapedChild` (batch29_test.go) - the same fixture: the
  handle is kept, the process is alive, `removeWork` refuses and the workspace
  survives.
- `TestCeremonyKeepsTheHandleOfADaemonThatDidNotExit` (batch32_test.go) - the
  ceremony-level wording: "was asked to stop", "still running", "it was not
  killed", no "could not be asked", `via-api` present, process alive, handle
  kept, workspace not removed.
- `TestCeremonyDoesNotKillADaemonItCouldNotAsk` - rewritten as a table over the
  two ways the mechanism fails to reach a daemon: no `run/api.addr`, and an
  endpoint answering 404. Each must produce exactly one finding that says
  "could not be asked" and carries the daemon's own words, must not say "still
  running", must not claim a kill, must leave the process alive and the handle
  held, and must keep the workspace.
- `TestStopFindingsTellCannotAskFromDidNotGo` - the new distinction, side by
  side: the same fixture in its two states, asserting the two findings differ in
  the right direction. This is the test the old pair of failures could not be.

No rule was weakened: no escalation to a kill anywhere, a stop that needs a kill
is still a finding, and the workspace is still not removed while a child is
unreaped.

## Evidence

- Red, host-shaped (the reported failure, reproduced on this tree):
  `batch32b/red-host-shaped.txt`.
- Red, pre-change product code with the honest fixture: all three rewritten
  tests and the "asked, did not go" half of the new test fail, each because the
  pre-change ceremony calls an asked daemon "could not be asked";
  `batch32b/red-on-pre-change.txt`. (Each takes 10 s: the old path runs
  `a2a stop`'s default wait.)
- Green: `batch32b/green-stop-tests.txt` (8 tests, all PASS).
- Gate: `A2A_PCAP=$PWD/../batch32b/acceptance.pcap sh ./scripts/check.sh` from
  `<repo>`, `GOCACHE=<design-workspace>/.gocache`
  -> exit 0. Log `batch32b/check.txt`: `gofmt -l` clean, `go vet ./...`,
  six cross-builds (`linux`/`darwin`/`windows` x `amd64`/`arm64`), check-docs,
  `go test -count=1 ./...` with acceptance 311.6 s, no `(cached)` line. The
  710 MB full-run capture was deleted; `batch32b/t5.pcap` (1.5 MB) is a T5-only
  capture, `batch32b/t5.txt` is T5 PASS against it, and
  `batch32b/t5-negative.txt` is the control: `A2A_FAULT_THIRD_PARTY=1` makes T5
  FAIL naming the observer 4-tuple (`observer accepted a connection from
  127.0.0.1:55436`), exit 1.
- Ceremony seal on the built binary (`batch32b/ceremony.txt`): seven of seven
  steps PASS in 27.8 s, bound to roster
  `sha256:c7501f5b64a0977b68b96ecebf23d052f29c87a6b0919484fc8b7a7a16aa5329`;
  `doctor` there reports `ceremony_selftest` PASS, `durability` PASS, and
  `endpoints` WARN ("never reachable from this node ... mode I_DIAL /
  THEY_DIAL", exit 0).
- Smoke on the built binary (`batch32b/smoke.txt`): `a2a stop` (default wait)
  prints `asked the daemon (pid ...) to stop; it exited after 0 ms`, the daemon
  exits 0, readiness is removed; doctor's `endpoints` WARN then PASS.
- Windows binaries for win-host-b rebuilt from this tree (the batch-32 pair predates
  `--no-wait` and must not be used for the win-host-b ceremony run):

  ```
  batch32b/a2a-windows-amd64.exe  bytes 12381696
                                  sha256 94f434872c0e25ca7cd00094f312a559904cb7813b312ba068003605edc098bf
  batch32b/a2a-windows-arm64.exe  bytes 11538432
  ```

## Note for the next gate

The lesson is the host-shaped fixture, not the tests' intent: a fixture that
names a host binary is a fixture about that host. Everything the ceremony needs
to stand in for now comes from this test binary, and the stop helper performs the
same HTTP call the shipped command performs.
