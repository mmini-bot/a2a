# Batch sixteen report

One defect, one design fault, one reason it survived: the status verdict was
tested through a fake that answered the supervisor's *words*, and those words
differ per platform. On macOS the fake was never asked the question it knew the
answer to, so the fabricated service was "loaded with no process" and
`service status` - correctly - exited 1.

Product behaviour changes: two, both operator-facing, neither on the wire.

1. `service status` on macOS now puts the Local Network possibility in the
   status `note` itself (text output and `--json`), not only in the install
   warning. An unreachable peer on macOS used to read
   `reachable: no: no peer has been reachable since the last start`; it now
   reads that sentence followed by `; on macOS the usual cause is the Local
   Network privacy permission: ...`. Linux output is byte-identical to before.
2. Nothing else. No new command, no flag, no field, no unit-format change,
   no doc change, no signed-document change.

Files: `internal/service/service.go` (the seam and the decision),
`internal/cli/service.go` (wiring the seam), and tests. No new files except
two renames (`unit_darwin_test.go` -> `unit_launchd_test.go`,
`unit_linux_test.go` -> `unit_systemd_test.go`, build tags removed - reason in
section 4).

## 1. The three facts, one decision

`service.Facts` is the input; `service.decide` is the only place the verdict is
computed; `Plan.observe` is the only place facts are taken from the host.

```go
type Facts struct {
        UnitPath  string // where the unit is installed ("" = the plan's path)
        Installed bool   // the unit file exists
        Loaded    bool   // the supervisor has the unit
        PID       int    // its main process, 0 = none
        Reach     Reach  // the freshest peer evidence the daemon holds
}
```

`StatusOf(p)` either takes `p.Facts` (test) or calls `p.observe(path)`
(production: stat the file, ask the supervisor, probe the local API), then hands
the facts to `decide`, which fills `Status` and its `Note`. There is no second
decision path: the observed and the stated fact both go through `decide`.

The CLI gets the same input without a flag: `cli.serviceFacts`, a package var a
test sets and a binary leaves nil, exactly the shape the existing
`serviceRunner` hook already had. `--prefix`, `--data-dir` and `--system` still
flow through the plan, so the test drives the real command surface and the real
exit code.

I also **removed** the old `Plan.Reach` hook: it injected the same fact at a
different layer, and two seams for one fact is how the two implementations drift
apart. `grep` showed no remaining user outside `service.go`.

Proof the seam is not a second implementation:
`TestStatedFactsAreTheSameInputAsObservedFacts` drives the real host path (unit
file written, fake supervisor, real local API over HTTP) and then states the same
state by hand, and requires `reflect.DeepEqual` on the two `Status` values - five
states, including one darwin plan. If `decide` ever drifts from what `observe`
+ `decide` produce, that test goes red.

## 2. The assertions (none weakened, one added)

`TestServiceStatusStates` on every platform, one subtest per state, each state
checked twice - text and `--json`:

| state | exit | text must contain | note |
|---|---|---|---|
| installed + running + reachable | 0 | `reachable: yes, peer lin-01 (evidence 7s old)` | empty |
| installed + running + unreachable | 1 | `reachable: no: no peer has been reachable since the last start` | `NoteNoPeer` + (darwin only) Local Network |
| installed + loaded + no process | 1 | `loaded: yes, no process`, `reachable: no: the service is not running` | `NoteNoProcess` |
| installed + not loaded | 1 | `loaded: no`, `reachable: no: the service is not running` | `NoteNotLoaded` |
| not installed | 1 | `unit: not installed (<path> expected)`, `reachable: no: the service is not installed` | empty |

Per row the test also requires: the `--json` exit code equals the process exit
code; `Healthy()` matches it; `Installed`, `Path` and a non-empty `Kind` match
the stated facts; `Note` is exactly what the row says (and *empty* where there is
no reason); `Problem()` equals the sentence printed on stderr. The Local Network
sentence is required on darwin and **forbidden** on any other platform, so a
darwin-only note cannot leak onto a Linux operator.

`TestVerdictDoesNotDependOnThePlatform` walks the same five states for
`OS: "linux"` and `OS: "darwin"` on whichever host runs it. That is what keeps
the two platforms honest from a Linux coding-host: the platform may change paths and
words, not the exit code.

## 3. The tests can fail

Two independent demonstrations, both in `batch16/`.

**(a) Flip the fact, in the suite.** Every row carries a `flip` that changes one
fact, and the *same assertion function* is re-run against the flipped state; the
row fails if it still passes. `batch16/states-flipped.txt` shows all five, with
the concrete assertion each flip breaks:

```
flipped facts break the assertions as they should: a reachable peer is a healthy
  service and exits 0: exit code 1, want 0
flipped facts break the assertions as they should: a running process with no peer
  reachable is not healthy and exits non-zero: exit code 0, want 1
... (five of five)
```

**(b) Break the product, not the harness.** Four mutations of `decide`, each in a
fresh copy of the tree (`batch16/mutation-*.txt`):

| mutation | rows that go red |
|---|---|
| `if !st.Installed` -> `if false` | `TestServiceStatusStates/not-installed` |
| `if !st.Loaded` -> `if false` | `installed-not-loaded` + `TestVerdictDoesNotDependOnThePlatform/not-loaded/{linux,darwin}` |
| `if st.PID <= 0` -> `if false` | `installed-loaded-no-process` + `.../no-process/{linux,darwin}` |
| reachability forced true | `installed-running-unreachable` + `.../running-and-unreachable/{linux,darwin}` |

The first version of this mutation set *survived* on the not-installed row,
because that row did not assert that `Note` is empty and the CLI's text branch
checks `!Installed` before `!Loaded`; I added the empty-note assertion and it
died. That hole is closed, not papered over.

Also `batch16/old-code-on-darwin-plan.txt`: the batch-fifteen code path, with the
plan's OS set to `darwin` and the old fake that answers only `show`, on Linux.
It reproduces the report exactly - `loaded: yes, no process`,
`reachable: no: the service is not running`, exit 1 - which is the proof that the
failure was the fake's key, not the product.

## 4. Platform matrix actually run

| what | how | result |
|---|---|---|
| full unit suite, linux/amd64 | `go test ./internal/... -count=1` | pass, 19 files, `batch16/green-internal.txt` |
| service + cli tests, linux/amd64 | `go test -v` (`states-flipped.txt`) | pass, 5 + 5 + 10 subtests |
| test binaries compile, darwin/amd64, darwin/arm64 | `GOOS/GOARCH go test -c ./internal/{service,cli}` | compile |
| test binaries compile, linux/amd64, linux/arm64, windows/amd64, windows/arm64 | same | compile |
| binary builds, all six targets above | `go build ./cmd/a2a` | ok |
| `gofmt -l`, `go vet ./...` | | clean |
| staged install + status + status --json, real binary | `/tmp/b16-a2a-linux-amd64` in a prefix | exits 1 with `the unit is installed but not loaded`, JSON parses |

**Which tests could not be written platform-neutrally: none.** That was not true
before this batch: `unit_darwin_test.go` and `unit_linux_test.go` carried
`//go:build` tags, so a macOS gate never ran the systemd assertions and a Linux
gate never ran the launchd ones - both files assert a *stated* `Plan.OS`, not the
host, so the tags bought nothing and hid half the unit contract from each gate.
The tags are gone (files renamed `unit_launchd_test.go` / `unit_systemd_test.go`);
all five unit-format tests now run on both hosts and pass on Linux here
(`TestDarwinUserAgentContents`, `TestDarwinSystemDaemonContents`,
`TestLinuxUserUnitContents`, `TestLinuxSystemUnitContents`,
`TestLinuxUnitQuotesAPathWithASpace`).

**What I could not run: darwin.** There is no macOS host in this environment, so
the darwin rows are proven by (i) the plan-OS parameterisation above, (ii)
cross-compiled test binaries for both darwin architectures, and (iii) the
`Plan.Facts` seam meaning no test in `internal/cli` reads a supervisor's words or
calls one. Your gate is the darwin run; if any of these three still fails there,
the failure is now a real one and the output will say which state and which fact.

Not run, deliberately: `test/acceptance` (needs tcpdump, ~2 min, ~700 MB
capture). The changed surface is the `service` command's decision and its tests;
no daemon, protocol, roster, store or wire code was touched, so that suite cannot
observe this change. Say the word if you want it run anyway.

## 5. Reproduce

```bash
cd <repo>
export GOCACHE=<design-workspace>/.gocache
go test ./internal/service ./internal/cli -count=1 -v \
    -run 'TestServiceStatusStates|TestStatedFactsAreTheSame|TestVerdictDoesNotDependOnThePlatform'
go test ./internal/... -count=1
```

Counts for this tree, measured not remembered: 296 `func Test` functions, 153
`.go` files, 36,566 lines, vendor excluded. Two files renamed, none added.
