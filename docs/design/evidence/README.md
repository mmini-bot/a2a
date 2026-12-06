# S8b evidence index

Every file here is a record of a run that happened, not a plan. Each row of an
A11 case is one fixture with its own verdict; there is no aggregate PASS. A case
that was not run is listed as BLOCKED with the reason, and a case that failed is
listed as FAIL.

| File | What it records |
|---|---|
| `S8B-SELFTEST.md` | the bench harness's own self-tests (16 tests) |
| `S8B-A11.md` | A11 cases 1-22, every named sub-case, 155 fixtures, per-fixture verdict |
| `a11-2026-12-07.jsonl` | the raw per-fixture result lines behind `S8B-A11.md` |
| `S8B-GO-CASE23.md` | A11 case 23, the Go invariants, with the test names |
| `S8B-E2E.md` | A1-A10 on two real daemons and the production binary |
| `S8B-LIVE-SMOKE.md` | A1 on the two live responder nodes (mmini2, mmega) |
| `S8B-MUTATION-G5.md` | the `TestCrashAfterSendUsesStatusPath` mutation |
| `S8B-BLOCKERS.md` | what is not done, and why, with the next step for each |

Tree under test: `impl/a2a-v0.2-s8b` at `cf35dbef86edbc7474f169958484e49dd4b7f250`
plus the fixes listed in `S8B-BLOCKERS.md` §1 (uncommitted at the time of the
runs; the commit that carries them is the one that adds this file).

Host: mmini2, macOS 27.0, arm64. Python 3.9.6, Go 1.27.4 (`~/sdk/go/bin/go`).

## A note on the Go toolchain

`/usr/local/go` is 1.22.2. A binary it builds aborts at start on this host with
`dyld: missing LC_UUID load command`, for any program that pulls in `net/http`
and friends; a hello-world links and runs. The same source builds and runs
under Go 1.27.4 (`~/sdk/go/bin/go`). All Go results here are Go 1.27.4. Nothing
in this repository is at fault, but a build from the 1.22.2 toolchain cannot be
used as the production binary on this host.
