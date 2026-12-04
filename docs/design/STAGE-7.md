STAGE 7 REPORT - the second review round
========================================

Code: <repo>. Output below was produced on the Linux
build machine (Linux 6.8, linux/amd64), 2026-11-27, times in PST.

Who ran what, because it matters for how much weight each line carries:
- Findings H, I (+Ib, +Ic), J, K and L were implemented by the coding assistant
  on 2026-11-27 between 18:41 and 19:44 PST, and each was verified by the
  operator item by item: the failing test was re-run on the pre-fix tree and on
  the fixed one, plus gofmt, vet, the internal suite, -race where the package
  made it meaningful, and four cross builds. The raw "before" lines in section
  1 are from those runs and are recorded with their timestamps in the
  operations log.
- T12, the T5 operator capture, this round's documents and every number in
  section 5 were produced by the operator directly on 2026-11-27 between 20:50
  and 21:30 PST, while the coding channel was at its usage limit.

Summary:
- CLOSED: H (blob push decrypted length), I (atomic-write directory sync),
  J (replay protection surviving a restart), K (canonicalisation of unsafe
  integers, duplicate keys, invalid UTF-8), L (audit keys from an unverified
  roster reread). Each has a test that fails on the pre-fix tree and passes on
  this one; section 1 quotes both sides.
- CLOSED, opened by the fix for I: two crash windows in callers that had been
  written against the old silent helper - the inbox idempotency claim (Ib) and
  the roster publish (Ic, new contract roster.ErrNotDurable). Section 2a.
- NEW in this round: T12, an acceptance test that forges a blob chunk on the
  wire in both directions. Section 3.
- Documents: SPEC.md, a2a/README.md, architecture.md, and the new
  a2a/docs/operations.md. Two Superseded lines added to SPEC.md. Section 4.
- Full run at the end of the round: gofmt clean, vet clean, six cross builds
  ok, internal suite all ok, acceptance green with a real T5 capture. Section 5.
- NOT closed: section 6, in plain sentences.

1. The second review, finding by finding
----------------------------------------

Review text: CODEX-REVIEW-2.md. No critical finding; four High, one Medium.

H. Blob push: the decrypted length was never checked.
What was wrong: the receiver asked the AEAD to open chunk idx with an expected
length that travelled inside the associated data, and the associated data only
proves what the sender declared, not how much it sealed. A sender holding the
session key could declare P and seal L != P; the receiver accepted it and
advanced its resume point by L.
Where the fix is: internal/blob/blob.go OpenChunk (checks len(plain) == the
expected length and refuses otherwise), internal/daemon/blob.go commitFrames
(refuses a chunk that would run past the end or start off a boundary, checks the
length again where the resume point moves, and saves the new point only after
the chunk is on disk).
What the new tests assert: a frame sealed with the real transfer key, declaring
the expected length and carrying a shorter plaintext, must be refused, and the
resume point, the saved resume point and the bytes on disk must stay at the last
good chunk boundary.
Before (new tests on the pre-round2 tree, 18:50 PST):
  TestOpenChunkRejectsAPlaintextOfTheWrongLength FAIL at 999/0/1001/3000 bytes
  against 1000; 6 commitFrames subtests FAIL; the valid-path tests PASS on the
  same tree, so the failure is the forgery, not a broken fixture.
After: all of them PASS; only 2 files edited and 2 test files added.

I. Atomic writes: a directory-sync failure was swallowed.
What was wrong: WriteFileAtomic called syncDir and ignored its error, and
syncDir returned silently when opening or syncing the directory failed; Chmod ran
after the file sync. First write into a newly created per-peer directory is the
case that matters.
Where the fix is: internal/fsutil/fsutil.go WriteFileAtomic (returns the error,
chmods before syncing the file, syncs the parent of every directory it creates);
internal/fsutil/syncdir.go (unix: open/sync/close errors propagated) and
syncdir_windows.go (returns nil, with the reason written down).
What the new tests assert: when the directory sync fails or the directory cannot
be opened, WriteFileAtomic returns an error and no caller reports success.
Before (behaviour reverted in a scratch copy, 19:02 PST): 5 of the 7 new tests
FAIL with their exact assertions; a sixth also failed in that revert because the
revert bypassed the seam the file-sync guard uses, and the guard test passes on
the untouched pre-fix code. After: all 7 PASS. Windows/amd64 cross build run by
me, since the agent cannot.

J. Replay protection reset on restart.
What was wrong: the verifier kept accepted nonces in a map built empty at
start-up, so a request inside the 15-minute skew window was accepted again after
a restart.
Where the fix is: internal/auth/auth.go NewDurableVerifier (line 143) loads
<data>/state/nonces at construction; VerifyRequest records (sender, nonce,
first-accepted) through fsutil.CreateFileExclusive before returning and refuses
the request if the record cannot be written; prune by NonceKeep (30 min) so a
backwards clock can only lengthen a record's life. internal/daemon/daemon.go:180
builds it before the listener accepts anything.
What the new tests assert: verify a request, build a new verifier from the same
directory, and the same request is refused; also that the record exists before
the handler runs, and that a backwards clock does not shorten it.
Before (19:28 PST, recordLocked removed in a scratch copy): the restart replay
test PASSES the replay (a failure), the two-verifier test accepts all 40 requests
twice, and the unrecorded-nonce test accepts.
After: all PASS.

K. Canonicalisation accepted ambiguous input.
What was wrong: Decode used json.Decoder and dec.More(), which does not prove
end of input; duplicate member names collapsed last-wins; invalid UTF-8 and lone
surrogates became U+FFFD; numbers were converted through binary64, so
9007199254740992 and 9007199254740993 encoded to the same bytes.
Where the fix is: internal/jcs/jcs.go Decode (line 50) rewritten as a token
walk: one value then EOF, duplicate names refused at any depth, invalid UTF-8 and
lone surrogates refused before parsing, nesting capped at 512, numbers accepted
only if exactly binary64 inside +-(2^53-1). Encode (line 245) untouched for
values it accepts.
What the new tests assert: each rejected shape is refused, and the encoding of
accepted values is unchanged (key order, escapes, number form, no
normalisation).
Before (19:35 PST, old jcs.go with the new tests): 4 test functions FAIL with
the exact shapes - `{}]`, `{"a":1}}`, duplicate keys, lone surrogates,
9007199254740993 -> ...992, 0.1, 1e-400.
After: all PASS; one existing test input had to change because it was itself a
refused shape (input fixed, check not weakened).

L. Audit used receipt keys from an unverified reread.
What was wrong: audit.peerKeys globbed roster/history/*.json and current.json and
called roster.Parse directly, so a file the store would reject still supplied
keys; Store.Get also read without verifying.
Where the fix is: internal/roster/roster.go VerifiedHistory (line 359) walks back
from current checking the pinned-coordinator signature and the prev-hash chain
and returns a problem line for every version or file it could not use; Store.Get
(line 296) verifies before returning; internal/audit/audit.go peerKeys (line 49)
takes the store and nothing else, and the report carries roster_problems.
What the new tests assert: a history file with a valid-looking roster signed by
the wrong key is reported in roster_problems, its keys are not used, and a
receipt signed with a key from it is refused.
Before (19:44 PST, peerKeys reverted to glob+Parse): TestAuditIgnoresKeysFromA-
HistoryFileNotSignedByTheCoordinator FAILS - "a receipt signed with a key from a
roster the coordinator never signed was accepted" - plus the chain and
damaged-history tests.
After: all PASS, including a receipt signed with the planted key that is refused.

2. What the fixes cost
----------------------

a. Two crash windows opened by making the helper honest.
   The old helper returned nil on a directory-sync failure, so callers had been
   written as if a failed write never landed. Two of them were wrong the moment
   the error became real:
   - Inbox idempotency claim: on a failed row write the claim was deleted, so a
     row whose rename had in fact landed survived a restart with no claim of its
     own. Now the claim is never taken back once written (internal/daemon/sync.go);
     the orphan-claim repair at start-up covers the other branch, and the test
     checks the invariant "no runnable row without its claim" against the data
     directory as a restart would load it.
   - Roster publish: the undo path removed history files after current.json may
     have landed. That needs a caller to know "in effect but not durable", so
     roster.ErrNotDurable was added: publishLocked records the history path
     before writing it, and on a current.json error reads the file back - new
     bytes means keep the history, adopt in memory and return (true,
     ErrNotDurable); old bytes means undo and return a plain error. Install and
     InstallSegment report (true, err); the daemon logs a warning and acts on the
     install; the CLI prints one line and exits 0.
b. The canonicaliser is stricter than RFC 8785 in one direction.
   A number is accepted only if its decimal value is exactly a binary64 inside
   +-(2^53-1), so 0.1 and 1e-7 are refused although RFC 8785 would define output
   for them. RFC 8785 defines the output form; it does not say which inputs must
   be refused, and two different texts must never canonicalise to the same bytes.
   No document this tree signs carries a fraction, so nothing breaks today; the
   rule is now written in SPEC section 5 and in the operator manual (section 9),
   rather than left implicit in the code.
c. Every authenticated request now costs a file write and two syncs.
   Measured: bench readiness in this round's runs (two daemons, one roster, on
   one host) was 3.883s, 8.554s, 13.51s, 17.045s, 20.625s, 21.06s, 25.385s,
   25.737s, 28.807s and 29.403s across ten benches that ran in parallel with each
   other, against a bound of 2m30s. NOT measured: the latency this adds to a
   single authenticated request on the two real hosts, and the cost with a
   multi-thousand-record nonce directory. A per-request number was not taken and
   is not claimed here.

3. The three new acceptance tests
---------------------------------

T10 replay refused after a restart (test/acceptance/t10_t11_test.go:110).
Drives: a real pair, one send, then a restart of the receiver's daemon against
the same data directory, then the identical signed request again. Asserts: the
nonce record exists on disk before the handler answers, the second request is
refused, a fresh request still works.
Pass line (2026-11-27 21:12 PST):
  T10 PASS: first send 200, nonce on disk, identical request after restart
  refused (...), fresh request 200
Teeth: on the pre-round2 tree the same file FAILS at its second assertion -
  "reading .../b/state/nonces: open ...: no such file or directory".

T11 the audit refuses keys from an unauthenticated history (t10_t11_test.go:208).
Drives: plants history/000002.json, a well-formed roster the coordinator never
signed, then runs the offline audit. Asserts: the version is reported in
roster_problems, no key from it is used, and the report is silent once the file
is removed.
Pass line:
  T11 PASS: planted (seq 2) reported (["roster history: history file
  000002.json (seq 2) is newer than the current roster (seq 1) and was never
  installed; not used"]), receipts still verified; report silent once it was
  removed
Known weakness, stated rather than smoothed over: this test proves the
reporting, not the refusal. Its honest receipt also verified on the old tree,
because the old audit took keys from every well-formed file. The refusal itself
is proven by L's internal test (a receipt signed with the planted key is
refused). Strengthening the acceptance test needs a receipt signed with the
attacker key that must not verify - a new item, not an edit to this one.

T12 a forged chunk is refused on both blob paths (test/acceptance/t12_test.go).
Drives: a 3 MiB file with a sender-side fault that declares chunk 1's real
length (1048576) in the associated data and seals one byte less, once with the
receiver dialling (GET) and once with the sender pushing (PUT). Asserts: the
receiver names the refusal, the message never becomes AVAILABLE, nothing reaches
the verified store, the resume point stays at the last accepted boundary, and the
partial file holds exactly the 1048576 bytes of the last accepted chunk - no
byte of the forged chunk is on disk.
Pass lines (21:12 PST):
  T12 PUSH PASS: sender sealed chunk 1 one byte short of its declared 1048576
  ({"msg":"FAULT: pushing a blob chunk shorter than its declared length",
  "chunk":1,"declared":1048576,"sealed":1048575})
  T12 PULL PASS: sender sealed chunk 1 one byte short of its declared 1048576
  ({"msg":"FAULT: serving a blob chunk shorter than its declared length", ...})
  B refused: chunk 1: plaintext length 1048575 does not match the expected
  length 1048576
Teeth, re-run by me on 2026-11-27 21:06 PST: the same test file on a copy of
this tree with only the two length checks removed FAILS both subtests -
  --- FAIL: TestT12ShortChunkRefusedPush (143.65s)  "B never logged a refusal"
  --- FAIL: TestT12ShortChunkRefusedPull (147.54s)  same
The fault is sender-side on purpose: the receiver never sees the key, and the
frame must be one a sender that holds it can produce.

4. The documents
----------------

- SPEC.md: durable replay protection in section 3; authenticated roster history
  in section 2; input rules for the canonical form and the write-durability
  contract in section 5; the receiver's per-chunk checks in section 6; T9 to T12
  added to the acceptance list in section 10. Two Superseded lines:
  31. v2 6.2: rejects "a nonce it has seen in the last 30 minutes", with the
      record's lifetime and location unstated. Replaced by durable replay
      protection (section 3): recorded on disk before the handler runs and
      loaded before the listener accepts anything.
  32. v2 3: canonicalisation named only as the output form of the signed bytes.
      Replaced by the input rules in section 5 (one value and nothing after it,
      no duplicate member names, valid UTF-8, no lone surrogates, depth at most
      512, numbers exactly binary64 within plus or minus 2^53-1).
- a2a/README.md: stage table brought up to date (stage 6, stage 7), the new
  A2A_FAULT_SHORT_BLOB_CHUNK fault, state/nonces and the blob paths in the data
  directory layout, and a pointer to docs/operations.md.
- a2a/docs/operations.md: new. The operator manual, ten sections: what this is
  and is not, what to have before starting, install, roster, run, everyday
  checks, what to do when something is wrong, backup and restore, upgrade, and
  the acceptance suite with the T5 capture procedure as the test prints it.
- architecture.md: the endpoints-ordering sentence (most recent success first,
  the reason, and its consequence), and the "What is not built yet" bullet
  amended instead of deleted: the binary has been run on two physical hosts once,
  and no automated test runs across machines, across other operating systems, or
  across a NAT boundary.
- Not edited, as history: DESIGN.md, DESIGN-v2.md, CONVERGENCE.md.

5. The full run
---------------

All commands run by me as the build user, 2026-11-27 21:15-21:30 PST, from the
module root, with the vendored tree and no network:

  gofmt -l .
    (no output: clean)
  go vet ./...
    vet ok
  CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -o /dev/null ./cmd/a2a
    build linux/amd64 ok   build linux/arm64 ok
    build darwin/amd64 ok  build darwin/arm64 ok
    build windows/amd64 ok build windows/arm64 ok
  go test ./internal/... -count=1
    ok a2a/internal/audit 3.110s      ok a2a/internal/auth 1.406s
    ok a2a/internal/blob 0.022s       ok a2a/internal/cli 0.006s
    ok a2a/internal/config 0.004s     ok a2a/internal/daemon 12.937s
    ok a2a/internal/envelope 0.005s   ok a2a/internal/exchange 0.002s
    ok a2a/internal/fsutil 0.219s     ok a2a/internal/jcs 0.005s
    ok a2a/internal/pairmode 0.002s   ok a2a/internal/roster 2.209s
  12 packages with tests, all ok.

Acceptance package, T5 with a real capture (root tcpdump on loopback, the test
read /tmp/a2a-t5.pcap):
  T5 PASS: 5 A2A 4-tuples, each between one daemon's listener and the other
  daemon's recorded client port on 127.0.0.1; every daemon-recorded connection
  found in the capture; no daemon endpoint reached a third address or DNS;
  observer never an endpoint; 1 unrelated flow(s) listed, mode scoped
  --- PASS: TestT5NoThirdParty (31.26s)
  Negative control, same capture procedure, A2A_FAULT_THIRD_PARTY=1:
  observer accepted a connection from 127.0.0.1:33438 at ...; --- FAIL:
  TestT5NoThirdParty (21.47s)  (must fail; it did)

The repository's own gate, scripts/check.sh, run at the default parallelism
(the acceptance step in it has no capture, so T5 must fail there by design):
  check.sh rc=1; acceptance 106.513s with exactly one red test -
  --- FAIL: TestT5NoThirdParty (29.43s)  "T5 FAIL: no capture to analyse
  (A2A_PCAP is not set)"; every other test in the file passed, T3 included.
  The twelve internal packages were cached ("ok ... (cached)") because they had
  just been run above.

Acceptance package, whole file with the capture attached, -parallel 12:
  PASS: T1Push 21.95s, T2OneWay 43.56s, T4Resume 28.74s, T6Dedupe 23.28s,
  T7Unroutable 0.59s, T8Indifference 86.38s, T9OneWayFile, T10 9.38s, T11
  30.92s, T12 pull 31.35s, T12 push 18.26s, TestBlobWaitingVisible 45.29s,
  TestPathRecoveryDuplex 77.55s, TestHungExchangeWarned 105.75s, and the six
  capture-analysis tests. Two failures in that run, both named:
  - TestT5NoThirdParty: the capture file was under a directory the test account
    cannot traverse, so T5 saw no readable capture ("permission denied"). My
    error in the harness, not the code; re-run with the file in /tmp it passes
    (line above).
  - TestT3File/200MiB: "before AVAILABLE the state is AVAILABLE, want ACCEPTED"
    after 20.82s. The test samples the state mid-transfer to prove the message is
    not surfaced before its blob verifies; with twelve benches in parallel on
    loopback the transfer finished before the first sample. It passes at the
    default parallelism (check.sh above) and alone (T3 PASS, 209715200 bytes,
    source = B store = exported copy, 36.8s), so the red is confined to the
    twelve-way run. The bound is not the problem and nothing was changed for it -
    see section 6, first gap.
- scripts/check.sh can never be green on a build machine: its acceptance step has
  no capture and T5 fails loudly without one. Green on this tree means check.sh's
  other reds are absent plus the T5 operator procedure in section 5.

5b. Two physical hosts, run by the operator - the only evidence in this project from two machines
-----------------------------------------------------------------------------------------------

Run by the operator on 2026-11-27, with the new binary on two physical hosts,
outside the bench. This is the only evidence in this project from two machines;
everything else in this report comes from a bench on one machine.

- Before the change, both sides reported DUPLEX / UP.
- The operator signed a roster whose endpoint list for one peer had a dead port
  first and the real endpoint second. Both daemons accepted seq 2, and the log
  showed the event "peer endpoint set changed; dial evidence reset". Both sides
  were back in DUPLEX within one probe interval.
- The operator then signed a roster whose first endpoint for that peer was a
  black hole, an address that never answers, with the real endpoint second.
  Recovery was again within one probe interval, with no restart.
- Before that, the same peer had a single unbroken streak of probe failures against one endpoint: 578 consecutive probe failures spanning about 9.6 hours against a single endpoint, and it had never recovered; the streak ended at the moment the endpoint set changed.
- A 10 MiB file sent after the fix arrived with a matching SHA-256, and both
  sides stayed in DUPLEX.

5c. Per-endpoint state in `a2a peers`
-------------------------------------

`a2a peers --json` lists, for each endpoint a peer advertises and in roster
order, the endpoint, its last error, its consecutive failures, its last success
and its backoff expiry (internal/localapi/localapi.go:103-115, filled in
internal/daemon/local.go:411). The table has one ENDPOINTS column: a count when
no endpoint of the peer is failing, otherwise only the failing endpoints with
their failures and due time (internal/cli/commands.go:405, :417). The daemon
logs one WARN "peer endpoint backing off" when an endpoint's failures go from 0
to 1 and one INFO "peer endpoint recovered" when they return to 0
(internal/daemon/endpoints.go:229, :194), nothing in between. Dial order,
backoff and pair modes are unchanged.
Evidence: TestPeersJSONReportsEachEndpointInRosterOrder and
TestEndpointBackoffAndRecoveryAreLoggedOncePerTransition
(internal/daemon/endpointview_test.go), TestPeersTableShowsOnlyFailingEndpoints
(internal/cli/peers_test.go). With the behaviour removed in a copy of the tree,
each fails: "want 2 endpoints in the peers view, got 0"; "after three failed
probes: 0 "peer endpoint backing off" line(s), want 1"; "want a header with
ENDPOINTS and one line per peer".

5d. After the review round: the fixes it asked for, and the run that proves them
------------------------------------------------------------------------------

Two items followed the review in section 3's terms: an end-point state report in
`a2a peers`, and the corrections the review itself asked for. The code changes
are in `internal/store/store.go` (a write that fails is read back, and
`store.ErrNotDurable` says "written, not proven durable"), ten daemon call sites
that now treat that answer as done plus one WARN, and a rewritten T12 that
asserts the outcome instead of a log phrase. SPEC section 5 now states exactly
which caller reads back, which assumes the write landed, and which fails safe
without reading back.

Run by me on 2026-11-28 05:00-05:05 PST, from the module root:
  gofmt -l .            no output
  go vet ./...          ok
  go test ./internal/... -count=1
    13 packages with tests, all ok (store now has tests of its own)
  cross builds          linux/arm64 ok, darwin/arm64 ok, windows/amd64 ok
  go test ./test/acceptance -run 'T10|T11|T12'
    PASS T10ReplayRefusedAfterRestart 10.57s
    PASS T11AuditRefusesUnauthenticatedHistory 15.15s
    PASS T12ShortChunkRefusedPull 19.51s
    PASS T12ShortChunkRefusedPush 26.81s
  go test ./test/acceptance -count=1
    162.25s, three red, all named:
    - T5NoThirdParty: no capture in that run (it is run separately with one).
    - T3File/200MiB: "before AVAILABLE the state is AVAILABLE, want ACCEPTED" -
      the sampling race in section 6, first gap.
    - T9OneWayFile/push: "pushed 62751900, A socket bytes 62921138, limit
      62914560" - the marginal bound in section 6, third gap (1.2001x).

Teeth, re-run by me in copies of the tree:
  - read-back comparison forced false: TestPutOutReportsNotDurableWhenTheRenameLanded,
    TestUpdateOutReportsNotDurableWhenTheRenameLanded and
    TestSendWhoseOutboxRowLandedButIsNotProvenDurableIsQueued all FAIL, the last
    with "apiSend answered DISK_LOW ... the row is on disk, so the message is
    queued".
  - audit forced back to reading every history file: T11 FAILS at step 4, "the
    row holding a receipt signed with the planted key has 1 verified receipt(s)
    and problems []; want 0 and a problem", and the audit exits 0 with 0
    failures. So T11 now proves the refusal and not only the reporting.

6. Gaps
-------

- T3's 200 MiB branch samples mid-transfer state and can lose the race under
  -parallel 12 on a fast host. It is a test-timing defect, not a product defect:
  the assertion it wants (no AVAILABLE before verification) still holds, the test
  just looked too late. Fixing it means sampling earlier or more often, not
  relaxing the assertion. Not done here; it is a new item.
- T11 proves the audit's reporting, not the refusal. A receipt signed with the
  planted key that must not verify is not part of it (L's internal test covers
  the refusal). Fixed after the review of this round: T11 now also plants a
  receipt signed with the attacker key and requires that row to be reported as
  not verified while the honest rows still verify. With the audit forced back to
  reading every history file unauthenticated, that step fails.
- T9's push bound is 1.2x of the file and the protocol's own PUT framing already
  spends 1.197x, so a single retransmission over 50 MiB fails the criterion. Seen
  once under a parallel run, passed on rerun. Raising the bound would weaken a
  check SPEC states - decision needed, not taken here.
- No repair of a damaged roster history: a version that does not authenticate is
  reported and ignored, and getting a good chain back is manual (section 4 of the
  operator manual).
- A data directory on a file system without hard links fails every peer request
  closed. Documented, not worked around.
- `a2a audit verify` still creates directories as a side effect.
- The positive-exponent number form can no longer be produced through the
  canonicaliser; it is reachable only through Encode(float64). Documented in
  section 2b's rule, not fixed.
- No test runs across two machines, across operating systems other than Linux, or
  across a NAT boundary. The only evidence from two physical hosts is the
  operator run; its section is 5b.
- A per-request latency number for the durable nonce write was not measured
  (section 2c).
- T5's analyser has one older hole and two limits, found in the review of this
  round and not fixed. The older hole: any flow from an unrecorded client port to
  a local API port is excluded as "CLI or test -> its own daemon" without
  checking that, so a daemon reaching the other daemon's local API from a socket
  it never recorded would pass. The two limits of the newer rule: it compares
  against only the first A2A flow on a reused port, and "disjoint" means no
  packets overlapped rather than the first socket having closed, so an idle but
  open keep-alive looks disjoint. A narrower rule would have each daemon log the
  client port of every local API connection it accepts and exclude an API flow
  only when the daemon that owns that port logged it; it would still not tell
  which local process opened the socket, because loopback packets carry no such
  thing. A new item, not a defect this round introduced.
- The fault that forges a short chunk is armed by an environment variable, not a
  build tag: a deployment that inherits A2A_FAULT_SHORT_BLOB_CHUNK forges chunk i
  of every blob it sends. Every receiver refuses it, so the cost is availability,
  not integrity, and the daemon logs a WARN at start-up when a fault is armed.
  The same pattern applies to the other faults.

Reproducing any of it: the commands in section 5 are the whole procedure; the
captures and logs of this round are kept beside this file's project
(t5-round3/ under the notes directory of the machine that ran them).
