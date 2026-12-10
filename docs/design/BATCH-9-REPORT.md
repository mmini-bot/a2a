# Batch nine: the operator's tools, and the fork rule finished

Date: 2026-11-29 (PST). Four items in the order given: 1, 2, 3, then 4. Each was tested first;
the red output under each item is the new test failing on the code as it stood before the item,
and the green output is the same test passing. Raw logs are in `batch9/`
(`item1-red.txt` ... `item4-green.txt`, `unit-final.txt`, `race-final.txt`,
`crossbuilds.txt`, `acceptance-final.txt`, `t5-clean.txt` + `t5-clean.pcap`, the negative
control `t5-negative-control.txt`, and a real-binary smoke run `cli-smoke.txt`).

After the batch: 127 Go files and 29,251 lines of our own code (194 files and 33,169 lines
counting `a2a/vendor`), gofmt clean, `go vet ./...` clean, six cross builds, the unit tree
green, `-race` green on the five packages this batch touches, and the acceptance suite green:
26 tests, no skips.

---

## 1. `a2a keys retained`

### Red, then green

```
item1-red.txt:
    keys_test.go:95: keys retained --json: exit 2, stderr "a2a: unknown command \"keys\" ..."
```

```
item1-green.txt:
    CURRENT sha256:7e1be517ebded7c93faa23db5b327cfc (the key in use; no expiry)
    KEY_ID                                   STATE     RETIRED_AT            EXPIRES_AT            DAYS_LEFT  USABLE
    sha256:7e1be517ebded7c93faa23db5b327cfc  current   -                     -                     -          yes
    sha256:b0aad8adb99bf7c3dbf8628a06713958  retained  2026-11-02T17:30:33Z  2026-12-02T17:30:33Z  3.0        yes
    sha256:b3e9314ef3b01fe5066f1808622d1b06  retained  2026-11-19T17:30:33Z  2026-12-19T17:30:33Z  20.0       yes
    2 retained key(s)
    QUEUED CIPHERTEXT STILL WAITING ON A RETAINED KEY
    MSG_ID  SIDE    PEER  STATE     KEY_ID                                   EXPIRES_AT            DAYS_LEFT
    0190a   outbox  b     QUEUED    sha256:b3e9314ef3b01fe5066f1808622d1b06  2026-12-19T17:30:33Z  20.0
    0190b   inbox   b     ACCEPTED  sha256:b0aad8adb99bf7c3dbf8628a06713958  2026-12-02T17:30:33Z  3.0
    FLAG 0190b (inbox, peer b) is sealed to sha256:b0aad8adb99bf7c3dbf8628a06713958, which has 3.0 day(s) of life left (LESS THAN 7 DAYS)
```

### What it does

- Lists the key in use and every retained key, each with `retired_at`, `expires_at`
  (retirement + the same 30 days a dedupe claim lives) and `days_left`. A record whose key
  file is missing or unreadable is listed with `USABLE NO` and the reason, never hidden: the
  operator must see which ciphertext it can no longer open.
- `enckeys.Inspect` is a new reader that creates nothing: `Open` (the daemon's) makes the
  directory, `Inspect` only reads it.
- Flags any queued ciphertext whose stored envelope names a retained key with fewer than
  seven days left (`ShortKeyLife = 7 * 24h`). `--json` carries `current`, `keys`, `queued`
  and `short_lived_ciphertext`.

### What "queued ciphertext" means here, so you can correct it

A row this node still holds whose stored envelope names a key this node holds:

- outbox rows in `QUEUED`, `WAITING_PATH` or `IN_FLIGHT` (the sender's copy of a ciphertext
  nobody has accepted yet);
- inbox rows accepted and not yet completed (`ACCEPTED`, `AVAILABLE`, `TAKEN`,
  `BLOB_WAITING`) - the receiver decrypts on acceptance, so this copy is kept for redelivery
  and audit, and the flag is about the key's remaining life rather than about work waiting.

A queue on *another* node, sealed to a key *this* node retains, cannot be seen from here; the
roster carries no per-key retirement dates for peers, so a message in flight towards us is not
visible until it arrives. If you meant "warn me about the peer's queue too", that needs the
retirement date in the signed roster - say so and it is a small field plus one comparison.

---

## 2. `a2a delegation show <message-id>`

### Red, then green

```
item2-red.txt:
    delegation_test.go:169: delegation show: exit 2, stderr "a2a: unknown command \"delegation\" ..."
```

```
item2-green.txt:
    message 0190c (outbox, peer w2) moved under delegation record sha256:bc17c43f...
    requester: steward
    chain: steward -> w1 -> w2
    grant sha256:06bca1e1...: keeper=keeper purpose="quarterly audit" expires=... redelegate=true allow=w1,w2
    HOP  FROM     TO  RECORD    SLICE              PERSIST
    1    steward  w1  sha256:5f84eb32...  blobs=[sha256:aa]  false
    2    w1       w2  sha256:bc17c43f...  blobs=[sha256:aa]  true
    worker: w2
    slice may persist: YES (the last hop allows the worker to keep the slice)
```

### The link between a message and its chain, and a bug found on the way

Nothing in the data connected a message to a delegation record. The envelope gained one signed
field, `delegation` (the re-delegation record id; absent on the non-dispatch path, so old
envelopes verify unchanged), `a2a send --delegation <record-id>` sets it, and the daemon
refuses a value the ledger does not hold rather than letting a message claim a chain nobody
can show.

The test found a real bug: `delegation.Open` keyed grants and records by the file stem (the
hex alone), while every reference uses `sha256:<hex>`. In one process the in-memory map was
keyed by the full id, so it worked; after a restart, `ChainOf` and every ledger lookup missed.
Fixed with `idFromFile` in both `Open` and the new `OpenReadOnly`.

`ChainOfVerified` re-verifies before printing: the grant's signature and every hop's, each
record continuing the chain's grant, each slice inside the one before it. Errors name the
link - `no record "sha256:..."; `record sha256:... (hop 2, w1 -> w2): the signature does not
verify` - and the command prints nothing on stdout in that case. A message whose envelope names
no record is told so in those words (`names no delegation record`).

---

## 3. `a2a doctor`

### Red, then green

```
item3-red.txt:
    doctor_test.go:140: doctor on a healthy node: exit 2, stderr "a2a: unknown command \"doctor\" ..."
```

```
item3-green.txt:
    PASS    config         node a, data directory is the one it was initialised on
    PASS    pinned_keys    pinned captain+mate; roster seq 1 signed by captain+mate; every signer is a pinned key
    PASS    node_identity  signing key, TLS pin and encryption key match roster seq 1
    PASS    roster_chain   seq 1, epoch 0, roster_v 2, 1 authenticated version(s), prev chain intact
    PASS    endpoints      1 advertised endpoint(s) reachable, TLS pin matched
    PASS    durability     "full", which is what linux can provide
    PASS    store_index    index (rebuilt from the rows) consistent with 0 outbox and 0 inbox row(s)
    PASS    disk           free 72.7 GiB, queued and retained data 0 KiB
    PASS    binary_version 0.1.0-slice1, the version recorded at the last successful start (...)
```

### The checks

One line per check, `PASS`/`WARN`/`FAIL`/`UNKNOWN`, `--json` carries `{name, status, detail}`
and a `fail` count. Exit is non-zero only when a check fails; a warning or an unknown does not
close the gate.

- `config` - config.json loads and the init marker/volume still match.
- `pinned_keys` - the pinned keyring verifies `roster/current.json`; a v2 roster needs at least
  two pinned keys; the detail names what is pinned and who signed.
- `node_identity` - the loaded signing key, TLS SPKI and encryption key are the ones the roster
  gives this node. A roster naming a retained key is `WARN` (rotation not yet in the roster);
  a key this node neither holds nor retains is `FAIL`. **This one is beyond your list** and is
  there because "correctly configured" is exactly this question; say the word and it comes out.
- `roster_chain` - `VerifiedHistory` authenticates the chain; the epoch and v1-transition rules
  are re-derived over every consecutive pair with the installer's own function
  (`roster.TransitionProblem`). A v1 roster is `WARN`.
- `endpoints` - every advertised endpoint gets a TLS handshake with the SPKI the roster pins
  (3 s timeout). Unreachable with no explanation is `FAIL`; one the running daemon reports as
  backing off is `WARN` ("explainably backing off"). No daemon, no explanation.
- `durability` - the store's durability must be what the platform can provide (`full` off
  Windows, `journal-only` on it).
- `store_index` - the store opens read-only: unreadable state files are `FAIL`, journal
  warnings (torn tail, rows outside the journal) are `WARN`, otherwise the row counts.
- `disk` - free space against the bytes of outbox/inbox/idem/journal state and retained keys.
  `FAIL` when free is below what is already queued, `WARN` when it is below that plus a 64 MiB
  write headroom.
- `binary_version` - compared with `state/start.json`, which the daemon now writes on a
  successful start (version, time, pid, roster seq). Missing record is `UNKNOWN`, never `PASS`.

### A real-binary smoke found one bug

Running the built binary against a scratch data dir (`batch9/cli-smoke.txt`) showed the checks
on a live node - and, with `roster/current.json` removed, a nil-pointer panic: `checkPinnedKeys`
returned the store even when it held no roster, and `checkNodeIdentity` then dereferenced nil.
Fixed (a missing roster returns no store, and the identity check says `UNKNOWN`), and
`TestDoctorFailsWithoutACurrentRoster` keeps it fixed: a gate that panics tells an operator
nothing about what is wrong.

### Read-only, and what "the config expects" means

Nothing writes: `roster.OpenStoreReadOnly` and `delegation.OpenReadOnly` were added, store
`ReadOnly` no longer creates the journal directory on Windows, and `enckeys.Inspect` creates
nothing. The only network traffic is the TLS handshake to endpoints the roster already names.

Config carries no expected seq/epoch, so "what the config expects" is read as: the roster the
pinned keys authenticate, with the epoch rule the pinned key set allows (routine pair unchanged,
recovery key exactly one more). If you meant literal expected values in `config.json`, that is
a new pair of fields - tell me and it is ten lines.

---

## 4. The fork rule, finished

### Red, then green

Red is the same new test against a copy of the tree with the resolution rule removed (the
behaviour as it stood, where any newer version cleared the flag):

```
item4-red.txt:
    a-then-b continues a: a roster hiding the fork was accepted: ok=true err=<nil>
    a plain successor of the held branch was accepted while the fork stands
```

```
item4-green.txt:
    --- PASS: TestForkIsRefusedUntilARosterSupersedesBothTips
    --- PASS: TestForkRefusalNamesBothTips
    --- PASS: TestAForkFromABehindBranchIsStillResolvable
    --- PASS: TestInstallSegmentIsAllOrNothingAndNeverRaisesAFork/a_carried_version_does_not_clear_a_recorded_fork_by_hiding_it
```

### The rule now

- Two rosters at the same seq with different content raise the record as before, but the record
  is now made against the version this node holds (`Seq = cur.Seq`, both hashes), so a roster
  above it can still resolve it. A branch that is *behind* no longer parks the record below the
  current seq, where nothing could ever be above it.
- While the record stands, **any** roster is refused unless it is the resolution. That includes
  one that simply continues the held branch, one from either branch tip, and one carried as a
  segment: carriage is data and must not be a way around the rule.
- A resolution must (a) carry the epoch the fork was recorded at, (b) name exactly both tip
  hashes in the new signed field `supersedes`, (c) be the immediate successor of one of the two
  tips, and (d) be signed by two keys as usual (`Verify` already enforces it).
- Then: the tip this node held is archived under `roster/superseded/`, the resolution is
  recorded in `roster/fork-resolved.json`, and the history walk reports the jump as explained
  (`Explained` on `HistoryProblem`), not as damage - `a2a audit verify` labels it "not a fault".
- Refusals name both tips in the sentence, and the daemon logs `ROSTER_FORK` with `tips` and
  `epoch` as their own fields as well as in the text.

### Tests

Two descendants from one parent, fed in opposite orders to two nodes; both record the same two
tips. Then: a roster continuing each branch and hiding the fork is refused by both (and names
both tips); one tip alone is refused; the right tips at another epoch are refused; a roster on
neither tip is refused; a third node resolved by a *carried* roster; the resolution is accepted
by both nodes and by the carrier; seq 4 continues normally; and the node that jumped branches
walks its history with the jump explained and its old tip archived.

One existing test asserted the ruled-away behaviour ("a recorded fork is cleared only by a
newer version, as with Install"). It now asserts the opposite: a carried version that hides the
fork is refused. The old assertion was the bug, not a specification.

---

## Verification

```
gofmt -l internal cmd test                      nothing
go vet ./...                                    VET-OK
go test ./internal/... -count=1                 15 packages ok, 0 failed
go test -race ./internal/daemon ./internal/cli ./internal/roster ./internal/delegation ./internal/store
    daemon 33.013s  cli 3.216s  roster 4.577s  delegation 1.303s  store 1.535s - ok
./cmd/a2a cross builds: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 - all ok
```

Acceptance, one full run under a real root `tcpdump` capture (`batch9/acceptance-final.txt`):

```
26 tests, 0 failures.
T5 PASS: 5 A2A 4-tuples, each between one daemon's listener and the other daemon's recorded
client port on 127.0.0.1; every daemon-recorded connection found in the capture; no daemon
endpoint reached a third address or DNS; observer never an endpoint; 1059 unrelated flow(s).
T9 PUSH PASS: 1.173x frame bytes / 1.177x connection bytes; T9 PULL PASS.
```

The whole-suite capture is ~700 MB of mostly unrelated loopback traffic and was not kept. Kept
instead: a clean T5-only capture (`batch9/t5-clean.pcap`, 1.4 MiB, 5 tuples, PASS) and the
negative control (`A2A_FAULT_THIRD_PARTY=1`: FAIL, naming the observer 4-tuple).

One T5-only re-run initially failed with "client port that no daemon recorded". The cause was
two daemons leaked by an acceptance run from an earlier session (PIDs 2715200/2715218) still
probing a port the new run reused; killed, the clean run above passes and the negative control
still discriminates.

## Files touched

```
a2a/internal/enckeys/enckeys.go        Inspect: the retained keys, read-only, with expiry
a2a/internal/cli/keys.go               new: a2a keys retained (table and --json)
a2a/internal/envelope/envelope.go      signed field Delegation (omitempty)
a2a/internal/delegation/delegation.go  OpenReadOnly, RecordRaw/GrantRaw, ChainOfVerified,
                                       idFromFile (the reload bug)
a2a/internal/cli/delegation.go         new: a2a delegation show
a2a/internal/localapi/localapi.go      SendRequest.Delegation
a2a/internal/daemon/local.go           send refuses an unknown delegation record
a2a/internal/doctor/doctor.go          new: the checks
a2a/internal/doctor/disk_unix.go       free space (statfs)
a2a/internal/doctor/disk_windows.go    free space (GetDiskFreeSpaceExW via kernel32)
a2a/internal/cli/doctor.go             new: one line per check, non-zero on fail
a2a/internal/daemon/daemon.go          state/start.json on a successful start; ROSTER_FORK tips
a2a/internal/roster/roster.go          Supersedes; ForkInfo.Epoch; forkRefusal/resolvesFork;
                                       publishResolutionLocked; explained history breaks;
                                       OpenStoreReadOnly; TransitionProblem; InstallSegment rule
a2a/internal/store/store.go            read-only stores do not create the journal directory
a2a/internal/audit/audit.go            an explained resolution is labelled, not reported as a fault
a2a/internal/cli/cli.go                commands: keys, delegation, doctor
a2a/internal/cli/{keys,delegation,doctor}_test.go, internal/roster/fork_resolution_test.go  new tests
                                       (14 new test functions; the doctor ones are 6)
a2a/internal/roster/segment_test.go    the fork subtest now asserts the new rule
a2a/docs/operations.md                 sections 6, 9 and 11
SPEC.md                                2 (fork resolution), 5 (delegation field, keys retained),
                                       7 (delegation show), 9 (doctor as the gate)
```

## Not started, and stays not started

No rotation command (`a2a key rotate`) and no writer for the delegation ledger from the CLI;
`operations.md` section 11 says so. The deployment to the third node is yours to plan; `a2a
doctor` is meant to be the gate you run before and after it.


---

## Independent re-run by a reviewer (after the batch was reported)

Everything above was re-run from scratch on the same tree, not read off the batch's own logs.
New logs: `batch9/verify-acceptance.txt` (whole suite, one invocation error of mine explained
below), `batch9/verify-t5.txt` (T5 on a fresh capture of mine).

```
gofmt -l cmd internal test                  nothing
go vet ./...                                VET-OK
go test ./internal/... ./cmd/...            15 packages ok, 0 failed
go test -race ./internal/daemon ./internal/cli ./internal/roster ./internal/delegation ./internal/store
    daemon 32.995s  cli 3.426s  roster 4.771s  delegation 1.281s  store 1.531s - ok
cross builds linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 - 6/6 ok
non-vendor code: 127 files, 29,251 lines; with vendor 194 files, 33,169 lines (matches the count above)
```

Acceptance, my own run (`verify-acceptance.txt`): 29 subtests PASS, 0 SKIP, T9 PUSH 1.193x frame /
1.197x connection, T9 PULL PASS. The one FAIL in that file is T5, and it is my invocation, not the
tree: I started `tcpdump -iw /tmp/verify.pcap -C 400 -W 2`, which writes `/tmp/verify.pcap0`, so
T5 found no capture at the path it was given. `verify-t5.txt` is T5 alone against my own capture:
`T5 PASS: 4 A2A 4-tuples ... every daemon-recorded connection found in the capture; no daemon
endpoint reached a third address or DNS; observer never an endpoint`. Together: 30/30 with a
capture.

Teeth, re-broken by me in a throwaway copy (`/tmp/b9teeth`, deleted), each break independent:

```
fork resolution rule disabled (resolvesFork's refusal bypassed, so a newer roster continuing one
branch is accepted)          -> TestForkIsRefusedUntilARosterSupersedesBothTips FAIL
                                "a-then-b continues a: a roster hiding the fork was accepted: ok=true err=<nil>"
                             -> TestForkRefusalNamesBothTips FAIL
                                "a plain successor of the held branch was accepted while the fork stands"
doctor made to say PASS where it cannot know
                             -> TestDoctorSaysUnknownWhenItCannotKnow FAIL
                                "binary_version = \"pass\" ..., want unknown"
keys retained never flags short life  -> TestKeysRetained... FAIL
                                "short_lived_ciphertext = 0, want 1"
```

The fork line is the same sentence as `item4-red.txt`, which is what makes that red the
pre-change behaviour rather than a missing symbol.

Real binary against a healthy v2 node I built by hand (`init` + two `roster keygen` + `roster sign`
+ `roster install` + `daemon`):

```
before the first start   PASS x8, UNKNOWN binary_version (no state/start.json), exit 0
after the daemon started PASS x9, binary_version 0.1.0-slice1 matches the start record, exit 0
roster removed           FAIL pinned_keys "no roster is installed", exit 1
doctor, then sha256 of every file in the data directory before and after: identical (read-only)
keys retained            current key listed, "0 retained key(s)", the no-short-life sentence;
                         --json carries current, keys, queued, short_lived_ciphertext
delegation show <unknown id>  "no outbox or inbox row for message 0190deadbeef", exit 1, nothing on
                         stdout
```

One operational note, not a defect: this batch was delivered twice (a launcher on the cluster side
and the operator's own channel) and two copies of this work ran at the same time on the same tree.
Only one wrote; the second sat read-only and then verified. If a batch ever looks slow, check for a
second runner before starting a third.
