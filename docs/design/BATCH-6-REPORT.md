# Batch six: the parser, the atomic-write retry, and the harness that cried wolf

Three items, one at a time, test before code. Raw output is quoted from the runs of
2026-11-29; the full logs are in `batch6/` next to this file
(`acceptance-v-run3.txt` is the green acceptance run, `unit-all.txt` the unit tree).

Measurements after the batch: 101 Go files and 21,472 lines of our own code
(non-vendor; 165 files and 24,753 lines counting `a2a/vendor`, which is the number in
your batch-five message). gofmt clean, `go vet ./...` clean, six cross builds, unit tree
green, acceptance 25 top-level tests green with a real root `tcpdump` capture, T5's negative
control still fails and names the observer 4-tuple.

---

## 1. One parser, and the numeric rule made explicit

### The decision you asked me to make explicit

**The rule is: numbers are integers only.** The spec now says so in section 5, and the
refusal names the rule. Reasons: the canonical form of a number in a signed document is
now always the integer's decimal digits, so a second implementation can meet the rule
without reproducing binary64 to string; every accepted number still converts to binary64
exactly (integers up to 2^53-1 are exact); and "exactly representable" would have made
`0.5` legal and `0.1` illegal, which is a distinction another implementation can only get
right by carrying the same double converter.

What is accepted: any text that denotes an integer in the range, so `100`, `1.5e2` and
`100.0` are one number. What is refused: a fraction (`0.1`, `0.5`, `0.0625`, `2.5E-1` —
including fractions binary64 holds exactly), and anything outside plus or minus
(2^53 - 1). Every refusal repeats the number as written and names the rule:

    jcs: number "0.5" is not an integer; numbers are integers only, within plus or minus (2^53 - 1)
    jcs: number "1e21" is outside the range plus or minus (2^53 - 1); numbers are integers only, within plus or minus (2^53 - 1)

`internal/jcs/jcs.go:184` (`checkNumber`). `Decode`'s doc comment, `SPEC.md` section 5
(canonical form bullet) and superseded entry 32 were updated to match.

### Test first

New/updated tests: `internal/jcs/strict_test.go` (the numbers test now asserts the
integer rule and that the message names it), `internal/envelope/strictdoc_test.go`,
`internal/roster` (`TestParseRefusesAliasedMemberNames`). Red, before the code changed:

     --- FAIL: TestTransformAcceptsOnlyIntegersInTheSafeRange
        strict_test.go:108: 0.5: "{\"n\":0.5}" was accepted and canonicalised to "{\"n\":0.5}"; it must be refused
        strict_test.go:108: 0.0625: ... was accepted ...
        strict_test.go:108: 2.5E-1: ... canonicalised to "{\"n\":0.25}"; it must be refused
        strict_test.go:108: 9.5367431640625e-7: ... was accepted ...
        strict_test.go:113: 0.1 was refused without naming the rule (numbers are integers only): jcs: number "0.1" has no exact binary64 value and would be rounded
    --- FAIL: TestParseRefusesWhatTheCanonicaliserRefuses
        strictdoc_test.go:39: a member name in another case: {"v":1,"MSG_ID":"m1",...} was accepted as &{V:1 MsgID:m1 ...}
        strictdoc_test.go:43: a member name used twice: {..."from":"a","from":"a",...} was accepted ...
        strictdoc_test.go:48: invalid UTF-8: ... was accepted ...
    --- FAIL: TestParseRefusesAliasedMemberNames
        roster_test.go:69: a member name in another case: Parse returned <nil>, want "unknown field \"Schema\""

The typed-decoder failure is the finding itself: `encoding/json` matched `MSG_ID` to
`msg_id`, dropped the duplicate, and replaced the bad byte, while the canonical form (and
therefore the signature) saw a different document.

### The fix

- `jcs.Unmarshal` (`internal/jcs/jcs.go:46`) is the only door a signed document is
  decoded by: it runs `Decode` (exactly one value, no duplicate member names, valid
  UTF-8, no lone surrogates, depth 512, the number rule), then refuses any member name
  that is not exactly a field's name (`internal/jcs/fields.go:56`, `exactMembers`, which
  walks the decoded value beside the struct type and uses the same json tags the decoder
  uses), then decodes the canonical bytes into the struct with `DisallowUnknownFields` as
  a backstop.
- `envelope.Parse` (and so `VerifyRaw`), the receipt plaintext in
  `envelope.VerifyReceipt` and in `daemon.sync`, and `roster.Parse` all go through it.
- Why an alias is not merely an aesthetics question: case-folding made the typed reader
  and the signature disagree about what the document says; a document refused by the
  signature but accepted by the reader is a document two implementations can log and act
  on differently.

Green: `ok a2a/internal/jcs`, `ok a2a/internal/envelope`, `ok a2a/internal/roster`, and
the whole unit tree (`batch6/unit-all.txt`).

---

## 2. Atomic-write retry and Windows directory sync

### Test first (Unix)

`TestWriteFileAtomicRetrySyncsAnAncestorTheFailedAttemptCreated`
(`internal/fsutil/fsutil_test.go`): the first attempt creates `base/inbox/peer-a` and
fails while syncing the new directory's parent; the retry runs on a directory that now
exists. Red:

    --- FAIL: TestWriteFileAtomicRetrySyncsAnAncestorTheFailedAttemptCreated
        the retry never synced .../inbox, the parent of the directory the failed attempt created,
        so it reported a durable write for a directory a crash can still remove;
        synced: [.../inbox/peer-a]

The retry only synced the directory it renamed into; the directory the failed attempt
created was one `missingDirs` call away from being forgotten.

### The fix (Unix)

`makeDirsDurable` (`internal/fsutil/fsutil.go:131`) replaces the "list the missing
directories before `MkdirAll`" step. After creating, it records every directory this
process created in `unsettled` (absolute path -> not yet durable); afterwards it walks up
from the target and syncs the parent of each directory still in that set, deleting the
entry only when the parent's sync succeeded. Existence is never taken as proof of
durability; a failed attempt leaves its directories in the set, which is exactly what the
retry reads. Both `WriteFileAtomic` and `CreateFileExclusive` use it.

### Windows

`syncDir` on Windows now returns the exported sentinel `ErrDirSyncUnsupported` instead of
nil, and `WriteFileAtomic` / `CreateFileExclusive` return it (wrapped, naming the path)
after the file is in place. `syncdir_windows.go` documents what is guaranteed: bytes and
mode flushed, rename done, rename journaled by NTFS; what is not: the rename is not
forced, so a crash immediately after can undo it, and nothing in user space can close
that window. SPEC section 5, write durability contract, has the same paragraph.

`fsutil_windows_test.go` (build tag `windows`) asserts the documented result: both
helpers return `ErrDirSyncUnsupported`, the bytes are on disk, and a second
`CreateFileExclusive` still gets `os.ErrExist`; `SyncDir` itself reports unsupported.
It compiles and vets under `GOOS=windows` (`GOOS=windows go vet ./internal/fsutil/`,
`GOOS=windows go test -c`), and it is the one test in this batch I could not run: this
machine is Linux.

Consequence you should know before the Windows rollout: every write now reports
"written, not proven durable" there, so the store's readback turns outbox writes into
`ErrNotDurable` (treated as done, one WARN) while an inbox row is, per SPEC, not
acknowledged and keeps answering `retry`. Windows has never had a directory sync; what
changed is that the system now says so instead of silently pretending. Whether Windows
should (a) accept the NTFS journal as its durability story, (b) refuse to start without
one, or (c) keep the honest failure, is a policy decision, and it is yours.

Green: `ok a2a/internal/fsutil`, including the new retry test; the whole unit tree
including `a2a/internal/store` still green.

---

## 3. The capture harness: a flow counts only if it is provably the peer connection

### Test first

`TestCaptureAnalysisPortReuseIsNotAttributedToTheDaemon` builds a synthetic capture of
exactly what `full-suite-4.txt` recorded: another test's connection on port 40002 to a
port nobody listens on (SYN before T5's window, one packet inside it), then daemon a's
real peer connection on the same port number later. Red:

    --- FAIL: TestCaptureAnalysisPortReuseIsNotAttributedToTheDaemon
        the port number another test used was attributed to daemon a:
        [tcp 127.0.0.1:40002 -> 127.0.0.1:26900: daemon a's client port 40002 reached port 26900,
         which is not a peer listener]
        #  2  tcp 127.0.0.1:40002 -> 127.0.0.1:26900  2  1  FAIL  daemon a's client port 40002 reached port 26900, ...
        #  5  tcp 127.0.0.1:40002 -> 127.0.0.1:21002  2  2  A2A   a -> b: b's listener, a's recorded client port

### The fix

One predicate decides what counts, `isPeerConnection`
(`test/acceptance/capture.go:283`), with the comment you asked for, one paragraph per
condition:

1. **The whole 4-tuple must match the record, not just the client port.** The kernel hands
   a port number to another socket as soon as one closes, so a port number names no
   socket; matching on the number alone is what charged another test's flow to daemon a.
2. **The destination must be the peer's configured listen port** - a listener of another
   roster node, not a port nobody listens on and not the dialling daemon's own. Without
   it a flow from the recorded port to a third party would be read as our peer traffic,
   which is the very shape T5 must report and must never invent.
3. **The flow must have started inside the capture window.** A connection first seen
   before the window opened existed before this run began, so it cannot be something the
   daemons did during it; a flow that merely had packets in the window is not evidence
   that the daemon opened it.

A flow that fails any condition is listed as `unrelated` with a reason naming the
condition (`whyNotPeer`), never charged to the daemon; strict mode still fails it as
unexplained, keeping its reason. The "daemon dialled its own listener" failure is now
raised from the daemon's own record (a record whose remote port is the dialling node's
listener), which is proof that needs no capture, instead of being inferred from a port
number. Two old test expectations were therefore rewritten rather than kept: they
asserted the unsafe inference ("a recorded client port reaching the other listener is
always its own daemon") that this batch exists to remove.
`TestPeerConnectionAttributionNeedsAllThree` pins each condition alone.

### Which of the three flaky cases closed

- **T5 false positive from ephemeral-port reuse: closed.** It is the one this batch
  targets; the synthetic capture above is the regression test, and T5 with a real capture
  passed in every run this session (three of three).
- **T3 two-call sample: not touched, still open.** I made no change to T3/T9 harness code,
  as instructed. It did occur once today (`acceptance-v-run2.txt`:
  `blobs_test.go:192: before AVAILABLE the state is AVAILABLE, want ACCEPTED`); it passes
  alone (`batch6/t3-t9-alone.txt`, T3 200 MiB and control both PASS). The fix is to sample
  the state once per iteration, not list twice; say the word and it is a five-line change.
- **T9 `waitMode(70s)`: not touched, not seen today.** T9 passed alone and in the green
  parallel run.

---

## Verification

    gofmt -l internal cmd test          (nothing)
    go vet ./...                        VET-OK
    GOOS/CGO builds: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64   all ok
    go test ./...                        unit tree green; acceptance fails only T5, which is
                                         by design without A2A_PCAP (no capture to analyse)
    A2A_PCAP=<real tcpdump capture> go test ./test/acceptance -count=1 -v
                                         ok a2a/test/acceptance 121.893s, 25 top-level tests (22 from batch five plus the 3 harness tests added here), 0 skips, 0 failures
    T5 PASS: 4 A2A 4-tuples, each between one daemon's listener and the other daemon's recorded
             client port on 127.0.0.1; every daemon-recorded connection found in the capture;
             no daemon endpoint reached a third address or DNS; observer never an endpoint;
             1120 unrelated flow(s) listed, mode scoped

Two honest notes. Run 1 had `TestFaultThirdPartyConnects` fail with "observer did not
become ready" (a 5 s readiness bound on the third process under a 24-test parallel load)
and run 2 had the T3 sample race; neither is in code this batch touched, and run 3 -
the artifact above - was completely green. And the Windows test is compiled and vetted,
not executed: no Windows host here.

## Files touched

    a2a/internal/jcs/jcs.go                  Unmarshal; integer-only checkNumber with the rule in the message
    a2a/internal/jcs/fields.go               new: exactMembers, the exact-name walk
    a2a/internal/jcs/strict_test.go          numbers test rewritten for the integer rule
    a2a/internal/jcs/jcs_test.go             one canonicalisation case moved off fractions
    a2a/internal/envelope/envelope.go        Parse and the receipt go through jcs.Unmarshal
    a2a/internal/envelope/strictdoc_test.go  new: the typed decoder refuses what the canonicaliser refuses
    a2a/internal/roster/roster.go            Parse goes through jcs.Unmarshal
    a2a/internal/roster/roster_test.go       aliased member names refused
    a2a/internal/daemon/sync.go              receipt plaintext read through jcs.Unmarshal
    a2a/internal/fsutil/fsutil.go            ErrDirSyncUnsupported; makeDirsDurable with the unsettled set
    a2a/internal/fsutil/syncdir_windows.go   returns the sentinel, documents what is guaranteed
    a2a/internal/fsutil/fsutil_test.go       the retry test
    a2a/internal/fsutil/fsutil_windows_test.go  new: build-tagged, asserts the documented Windows result
    a2a/test/acceptance/capture.go           isPeerConnection / peerFlow / whyNotPeer; record-based own-listener
    a2a/test/acceptance/t5_test.go           the port-reuse regression, the three-condition table, two expectations rewritten
    SPEC.md                                  section 5: integer rule, one parser with exact member names, Windows durability; superseded 32

## Stopped

No further code. The design-level items and the real-hardware regression are yours; this
tree is where batch six left it, test-first and green.
