# Batch seventeen report

Four items: make the ceremony one command that checks itself, prove rotation at
the daemon level, prove the hard stop over the wire, and make the macOS system
unit real. Every check below was run, not reasoned about; the raw red/green
output is in `batch17/`.

## Surface changes (say exactly)

Signed-document (wire) changes: **none.** No roster field was added, removed or
renamed, so no `prev` identity changes and no re-baseline is implied. The daemon
tests and the self-test use the documents the previous build already signs.

New and changed:

- **New command** `a2a selftest --ceremony` (`--work DIR`, `--keep`, `--binary
  BIN`, `--json`). It runs the whole roster ceremony on loopback with throwaway
  data directories, the real `a2a roster sign` subcommands, three real daemons,
  and prints one PASS/FAIL line per step. Exit is non-zero at the first failing
  step. It writes `<data-dir>/state/selftest.json`.
- **New doctor check** `ceremony_selftest`: pass with the time and duration of
  the last good run, warn when none has run, fail when the last run failed.
- **Daemon start check**: a successor pinned more than 24 h after
  `key_rotation_start` is a refused start (exit 78), naming the key and how long
  it has been pending.
- **macOS `--system` unit**: the LaunchDaemon now names `UserName` as the
  invoking account (`SUDO_USER`, else the login name), not `root`; `GroupName`
  is set only for root. The root check moved ahead of every write.
- **Refusal text**: the two retirement refusals now name `roster/rotation.json`.
- **Docs**: `docs/operations.md` gains section 4c (the self-test), the
  refused-start sentence in 4b, and the macOS system-account wording in 5.1.

## 1. `a2a selftest --ceremony`: the ceremony, repeatable and self-checking

Steps, each with the evidence it prints:

1. `keys-and-nodes` - three key sets (captain, mate, recovery), three nodes
   initialised, each pinning all three public keys.
2. `two-machine-signing` - write the unsigned roster, `a2a roster sign
   --prepare`, then two shares from `captain.key` and `mate.key` in separate
   processes, then `a2a roster sign --combine` against node alpha's pinned keys.
   It checks the two shares cover the same `DocHash`.
3. `install-and-agree` - install everywhere; each node must report the same
   sequence, epoch and signer set.
4. `partial-refused` - a partial signature offered as a roster is refused by
   name and cannot be installed; the node stays at seq 1.
5. `daemons-and-traffic` - start three real daemons on loopback; send a message
   and a 4 KiB file from every node to every other node (6 + 6); every message
   must arrive with the expected text and every file with a matching sha256 in
   the receiver's verified blob store.
6. `rotate-captain` - pin a successor, sign the next roster with the successor
   captain, install on all three, then require that a roster signed by the old
   captain is refused and will not install.

### Red before

The command did not exist; the acceptance test that runs the shipped binary
fails with the usage list (exit 2). `batch17/item1-red.txt`.

### Green after

`batch17/selftest-run.txt` (the shipped binary, real run):

```
PASS keys-and-nodes       3 key sets generated (captain, mate, recovery); 3 nodes initialised ...
PASS two-machine-signing  prepared seq 1 once (a2a roster sign --prepare); 2 shares ...
PASS install-and-agree    roster seq 1 epoch 0 signed by captain+mate installed identically ...
PASS partial-refused      a partial signature offered as a roster is refused by name ...
PASS daemons-and-traffic  6 messages and 6 files across 3 nodes: every one arrived with a matching sha256
PASS rotate-captain       captain rotated to the successor on all three nodes (seq 2) ...
verdict: PASS in 22.0 s (record: /tmp/st-final-data/state/selftest.json)
```

Runs measured: 7.7 s, 9.7 s, 14.3 s, 21.4 s, 22.0 s, 22.8 s, 29.4 s across
repeated runs. No root, no tcpdump. The variance is the daemons' 0-30 s
first-contact jitter, not the test.

`test/acceptance/selftest_test.go` runs the shipped binary, asserts six PASS
lines, parses the recorded verdict, and requires `a2a doctor --json` to report
`ceremony_selftest` as `pass`. `batch17/item1-green.txt`.

`internal/doctor/selftest_test.go` pins the three records: missing -> warn,
passed -> pass, failed -> fail at the named step.

## 2. Rotation at the daemon level

`internal/daemon/rotation_daemon_test.go`. A real node, opened with both keys
pinned, receives rosters through the daemon's own install path
(`roster/incoming` -> `scanIncoming` -> `installRoster`), not the store API.

- **(a)** a successor-signed roster becomes current (seq 2);
- **(b)** `roster/rotation.json` records captain -> successor at seq 2;
- **(c)** a roster signed by the retired key is refused, the node stays at seq
  2, no fork is recorded, and the refusal names the retired key and
  `roster/rotation.json`;
- **(d)** a restart through `daemon.Run` loads `rotation.json` again and the
  same retired-key roster is still refused;
- the fail-closed end: a successor pinned 25 h ago is a refused start whose
  message names `captain` and `25h`.

### Red before

With the new start check disabled, the daemon does not refuse at the rotation; it
proceeds and fails later with `configuration error: no roster installed`, a
message that names neither the key nor the duration. `batch17/item2-red.txt`.

### Green after

`batch17/item2-green.txt`:

```
--- PASS: TestDaemonRotationInstallsAndRefusesTheRetiredKey (0.15s)
--- PASS: TestDaemonRotationRefusalSurvivesRestart (5.20s)
--- PASS: TestDaemonRefusesToStartWhenTheRotationWindowHasRunOut (0.11s)
```

## 3. The hard stop, over the wire

`internal/daemon/fork_wire_test.go`. Two in-process daemons A and B with real TLS
listeners and a shared v2 roster. A posts the **real signed `/v1/sync` request a
peer sends**, carrying each bad candidate in `RosterSegment`; the receiver's own
handler applies it through `applyRosterSegment` -> `InstallSegment`.

The three candidates, all at or against the current sequence:

1. a candidate whose signatures are stripped (signed by nothing);
2. a v1 one-signature document offered to a node that holds v2 ("one key where
   the roster is v2");
3. a fully signed version that skips from seq 1 to seq 5 ("an impossible
   sequence").

For each the exchange returns 200 (a bad segment is dropped, it does not fail the
sync), the receiver stays at seq 1, and `roster/fork.json` is **absent**. Then
the next legitimate roster is carried over the same wire and installs (seq 2).

### Red before

The ordering fix is batch fourteen's. To show what it prevents, `legalityLocked`
was temporarily made a no-op: the v1-on-v2 candidate then records a fork - the
exact hard stop that costs a live node every future install. `batch17/item3-red.txt`:

```
a fork was recorded: &{Seq:1 Hashes:[sha256:aa8a... sha256:f62c...] Epoch:0 ...}
```

### Green after

`batch17/item3-green.txt`:

```
--- PASS: TestInRosterPeerCannotRaiseAForkOverTheWire (0.33s)
```

## 4. `service install --system` on macOS

`internal/service/system_plist_test.go`.

- the system plist names `UserName` = the invoking account (`alice` in the
  test), not `root`, and sets no `GroupName` for a non-root account;
- `KeepAlive` is `<true/>` and both log paths are under the data directory;
- a `--system` install without root is refused before any write, with a message
  that says `sudo`, and creates neither the unit nor the data directory's `log/`;
- `uninstall --system` removes exactly the file install wrote, boots the daemon
  out of the `system` domain, and reports not-installed the second time;
- a staged install for both platforms and both domains writes nothing outside
  the prefix and the data directory.

### Red before

The system LaunchDaemon rendered `UserName root` / `GroupName wheel`.
`batch17/item4-red.txt`:

```
--- FAIL: TestDarwinSystemDaemonNamesTheInvokingUser
    LaunchDaemon does not name the invoking user as UserName
    LaunchDaemon still names root
```

### Green after

`batch17/item4-green.txt` - all 23 service tests pass, including the five
unit-format tests that run on both platforms.

## Platform matrix actually run

| what | how | result |
|---|---|---|
| full internal suite | `go test ./internal/... -count=1` | pass |
| ceremony acceptance | `go test ./test/acceptance -run TestCeremonySelftest` | pass |
| `gofmt -l`, `go vet ./...` | | clean |
| binary builds, linux/darwin/windows x amd64/arm64 | `CGO_ENABLED=0 go build ./cmd/a2a` | ok |
| shipped binary self-test | real run, real daemons, real files | PASS |

**What I could not run: a real Mac, and the packet-capture suite.** There is no
macOS host in this environment; item 4's darwin rows are asserted from Linux
against the plan's stated OS, and both darwin architectures cross-compile. Your
three machines are the gate; a failure there is now a real one and names the
unit. `test/acceptance` as a whole still needs `A2A_PCAP` and ~2 minutes of
capture; I ran only the new self-test test from that package.

## Decisions I made (name them, per the rules)

1. **The fail-closed start is unconditional on the successor pin.** A node with a
   successor pinned and `key_rotation_start` older than 24 h refuses to start
   **even if the successor already signed the current roster**. The safe way out
   is to finish the rotation and remove the pins, as 4b now says. If you want a
   completed rotation to be startable with stale pins, that is a one-line change
   to `SuccessorWindowProblem` and I would rather you choose it.
2. **"One key when the roster is v2" is the v1 document.** The dangerous case -
   the one that would raise a fork without the legality ordering - is a
   one-signature `roster_v` 0 document offered to a v2 node, so item 3's second
   candidate is that, not a v2 envelope with one `sigs` entry.
3. **"An impossible sequence" is a signed forward jump.** A fully signed seq 5
   offered while the node holds seq 1; it is refused as a broken chain, not as a
   fork, and the node still accepts seq 2 afterwards.

## Counts and reproduce

Measured in this tree, vendor excluded: **306** `func Test` functions, **160**
`.go` files, **38,457** lines.

```bash
cd <repo>
export GOCACHE=<design-workspace>/.gocache GOFLAGS=-mod=vendor

go build -o /tmp/a2a-b17 ./cmd/a2a
/tmp/a2a-b17 selftest --ceremony --data-dir /tmp/st-data
/tmp/a2a-b17 doctor --data-dir /tmp/st-data | grep ceremony_selftest

go test ./internal/daemon -run 'TestDaemonRotation|TestDaemonRefusesToStartWhenTheRotationWindowHasRunOut' -v
go test ./internal/daemon -run TestInRosterPeerCannotRaiseAForkOverTheWire -v
go test ./internal/service -run 'TestDarwinSystemDaemonNamesTheInvokingUser|TestSystemInstallRefusesNonRootBeforeWriting|TestUninstallSystemIsSymmetricWithInstall|TestNothingIsWrittenOutsideThePrefix' -v
go test ./test/acceptance -run TestCeremonySelftest -v
go test ./internal/... -count=1
```
