# BATCH THIRTY-ONE

Windows can write, and says so honestly. On a real Windows node (win-host-b,
`C:\ProgramData\a2a\node`) `a2a init` died with

```
a2a init: write C:\ProgramData\a2a\node\a2a.marker: fsutil: this platform cannot sync a
directory: the file and its rename are in place, but a crash may undo the rename
```

and the node could not be created at all: every durable write returned
`fsutil.ErrDirSyncUnsupported` and every caller read it as a failed write, so
`init`, a roster install, a service install and anything else that writes was
unusable there. Batch thirty built a service that starts a daemon which cannot
have a data directory.

The rule now: a platform that cannot sync a directory **writes anyway, keeps the
file, and reports the promise it got** (`journal-only`: a crash may undo the last
rename, the bytes are on disk). Nothing fails because of the platform, and
nothing claims a durability it does not have.

## The vocabulary

`internal/fsutil` owns it, once:

```go
type Durability int
const (
        DurabilityFull Durability = iota      // bytes, rename, created directories synced
        DurabilityJournalOnly                 // bytes on disk; a crash may undo the rename
)
func (d Durability) String() string           // "full" / "journal-only"
func PlatformDurability() Durability
```

`WriteFileAtomic`, `CreateFileExclusive`, `WriteJSONAtomic` and `SyncDir` return
`(Durability, error)`. That is the "pick one and be consistent" branch of the
brief: the degradation is a **value**, not an error, so no caller can confuse
"written, degraded" with "failed" by comparing an error with nil. On a platform
without a directory sync they return `(DurabilityJournalOnly, nil)` after the
file is in place; a real failure (a failed file sync, a failed rename, a
directory that exists but could not be synced) returns an error as before.
`ErrDirSyncUnsupported` stays exported as the platform's own answer, but it no
longer reaches a caller of a write helper - the helpers translate it.

`fsutil.Landed` is gone with the error: callers check the error, and the verdict
says how well the write landed.

The seam is the one the durability work already had: a package variable in
`fsutil` (`dirSyncPlatform`, replacing the build-tagged `syncDir` function),
guarded by the existing `seamMu`, with `fsutil.InjectNoDirSync()` for tests.
One value carries both "can this platform sync a directory" and "the call that
does it", so a write and `PlatformDurability()` cannot disagree. The tests use
that seam; no second mechanism was built.

Consequences that follow from the same source:

- `store.journalOn()` is now `fsutil.PlatformDurability() == DurabilityJournalOnly`
  instead of `runtime.GOOS == "windows"`. Windows is unchanged (journal-only ->
  journal on); a host that fakes the platform now exercises the journaled store
  on Linux, through the same seam.
- `doctor.checkStoreIndex` asks the same question instead of `runtime.GOOS`, so a
  journaled store is described as a journal on any build.

## What the operator and the peers see

- **`a2a health`** prints `"durability": "full"` or `"journal-only"` - the store's
  word, which is the platform's word. Nothing else about health changed.
- **`a2a doctor`** prints one `durability` line: `pass` for `full`; for
  `journal-only` it is **warn**, with the sentence
  `a crash may undo the last rename; the bytes are on disk`. It is never `fail`.
  The previous check compared the store's word against a `runtime.GOOS`
  expectation and failed on a mismatch - a row that could only ever restate the
  platform is exactly the row operators learn to ignore, so it no longer has a
  fail branch. `rep.Fail == 0` and exit 0 on a journal-only node is asserted.
- **`a2a peers`** and **`a2a service status`** are untouched: `peers` already
  carried `durability`, `service status` gains nothing.

## Tests (every one red on the rule it pins, `batch31/itemN-red.txt`)

| item | test | what it pins |
|---|---|---|
| 1 | `TestAPlatformWithoutDirSyncReportsJournalOnly` (fsutil) | a fake platform with no directory sync: `PlatformDurability()` is journal-only, `WriteFileAtomic`/`WriteJSONAtomic`/`CreateFileExclusive`/`SyncDir` all return `(journal-only, nil)`, the files are there, exclusivity still refuses a second create, and no directory is tracked as "owed a sync" that nothing can ever settle |
| 1 | `TestAPlatformWithoutDirSyncWritesAndSaysJournalOnly` (cli) | the whole mapping end to end: a durable write reports the verdict, `init` succeeds (the fixture is init + a signed v2 roster install), doctor exits 0 with a `warn` row carrying the sentence, `rep.Fail == 0`, and a live daemon's `a2a health` says `journal-only` |
| 2 | same cli test | doctor's row: warn, not fail (§ above) |
| 3 | same cli test | `a2a health` carries the field (§ above) |
| 4 | `TestAFailedDirectorySyncOnASyncingPlatformIsStillAnError` (fsutil) | on a platform WITH a directory sync a failed sync is still an error (`errors.Is` the injected failure), the file stays, and it is not reported as the journal-only verdict - the tolerant wrapper is about the platform, not about failures |
| 5 | `TestInitOnAPlatformWithoutDirSyncLeavesAUsableNode` (cli) | `init` on the degraded platform leaves a usable node: marker/config/keys/roster/state/run exist, `a2a roster show` says `no roster is installed`, doctor runs and reports the warn row, and a second `init` refuses with `data directory already initialised` |

Nine assertions deep on item 1 and 5, four on item 4; the windows-only
`fsutil_windows_test.go` was updated to the new contract (it asserts
`(journal-only, nil)` from the write helpers and from `SyncDir`, and still
asserts that a second `CreateFileExclusive` gets `os.ErrExist`).

`scripts/batch31-red.py`: five items, each rule reverted in its own copy of the
tree, the item's tests must fail. 5 of 5 red
(`batch31/item1-red.txt` .. `item5-red.txt`). As in batch thirty, the "before"
side cannot be built on this host - a platform that cannot sync a directory does
not exist on Linux and the seam is part of the change - so each item's revert is
the rule itself: the old verdict (dir-sync-unsupported is a failed write), the
old doctor row (journal-only fails, no sentence), the missing health field, and a
tolerant wrapper that swallows every error.

One older test was deliberately restated, not weakened:
`TestDurabilityPassReportsWhatItSaw` (batch 22 item 3) asserted the old wording
("the store reports ... expected value"); batch thirty-one makes doctor report
the platform's verdict, so the test now asserts a pass naming `full` on a host
that syncs and refuses to see `journal-only` there.
`scripts/batch22-red.py` item 3 points at the new line, and its red was re-run
(`item 3: red shown`) rather than left to fail on a missing pattern.

## Gate

`batch31/check.txt` - `scripts/check.sh` with `A2A_PCAP` set (a 775 MB loopback
capture, deleted after the run): gofmt clean, `go vet ./...` clean, six
cross-builds (linux/darwin/windows x amd64/arm64), `check-docs.sh` (with a new
section 8: the verdict is the vocabulary, health and doctor report it once,
doctor's line is a warning, and the two obsolete sentences are gone), then
`go test -count=1 ./...` - every package, `a2a/test/acceptance` 296 s, no
`(cached)` anywhere, exit 0.

- `batch31/t5.txt` - T5 alone with its own capture: PASS (35 s).
- `batch31/t5-negative.txt` - `A2A_FAULT_THIRD_PARTY=1`: FAIL as required,
  naming the observer 4-tuple
  (`127.0.0.1:59666 -> 127.0.0.1:29324 ... the observer (port 29324, a third
  process running no A2A code) is an endpoint`).
- `go test -race ./internal/daemon ./internal/cli ./internal/roster
  ./internal/delegation ./internal/store ./internal/fsutil` - all ok (the seam is
  read under `seamMu`, and no test leaves a daemon running while it is armed).
- `batch31/ceremony.txt` - `a2a selftest --ceremony`: verdict PASS in 44.1 s;
  keys-and-nodes, two-machine-signing, install-and-agree, partial-refused,
  daemons-and-traffic (6 messages + 6 files each way), rotate-captain,
  serve-after-rotation all PASS.
- `batch31/smoke.txt` - the built binary, not only the tests: `init` (two keys),
  `roster sign` + `install` (v2, seq 1), daemon start, `a2a health` showing
  `"durability": "full"`, `doctor` exit 0 with
  `PASS durability full: ...`, a clean stop (exit 0) leaving `run/` without the
  record. A first attempt of this smoke signed with no `--data-dir` and therefore
  signed on top of the installed instance at `/var/lib/a2a` (seq 6) and was
  refused at install - the batch-twenty-four resolution, working as documented;
  the script now names the node's data directory to the signing subcommand.

## The Windows artifact

```
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o a2a-windows-amd64.exe ./cmd/a2a
go1.22.2 linux/amd64, PE32+ executable (console) x86-64, for MS Windows
```

- bytes: **12353536**
- sha256: **10466ca593388c8a83d4164727269fc2738d778073521b2ba2279f78b10aef55**
- copy in the coding-host: `<design-workspace>/batch31/a2a-windows-amd64.exe`
  (windows/arm64 for reference: 11514880 bytes,
  `a498b29af1086a02e8acb93526c750c6300d94e52138972cfdef5a0d259c7b58`)

What I expect on win-host-b, precisely - and what this report does **not** claim:

- `a2a init` succeeds instead of failing on the marker; the node is created.
- `a2a doctor` prints `WARN durability journal-only: a crash may undo the last
  rename; the bytes are on disk` and exits 0 (the rest of the rows decide the
  gate).
- `a2a health` (with the daemon running) prints `"durability": "journal-only"`.
- `a2a service install --system`, `service status`, and the ceremony seal are
  unverified here: nothing in this batch ran on Windows, no SCM exists on the
  build host, and the batch-thirty adapter is still the operator's test. Whether
  a configuration refusal really stops the restart loop is for you to observe,
  not for me to assert.

## Left as it is, on purpose

- **A roster publish does not repeat the verdict.** On a journal-only platform
  `roster install` reports `installed roster seq N` with no caveat. The promise
  is recorded once, at the node (`health`, `doctor`), as the brief asks; a
  per-command warning on a legal action is noise. The read-back-on-error path is
  unchanged and still applies to a real failure.
- **The nonce record** (`auth.Verifier.recordLocked`) writes and accepts: its
  rename may be lost in a crash on Windows, as before this batch; it is not
  journaled, and making it so is a replay-protection decision this batch was not
  asked to take.
- **`store.Durability()`** still returns "full"/"journal-only" from the store's
  own state; it now follows the platform through `journalOn()`, so the two
  cannot drift.
- **Windows test-only vet**: `GOOS=windows go vet ./...` still fails on
  `internal/daemon/idemclaim_test.go` (`rowOnDisk`) and
  `internal/selftest/batch29_test.go` (`syscall.Kill`) - both pre-existing,
  test-only, Linux/darwin helpers. `GOOS=windows go vet ./internal/fsutil`
  and every non-test package compile for windows.
