STAGE 3 REPORT - A2A slice 1, blobs: T3 file and T4 resume (SPEC 6, SPEC 10)
=============================================================================

Code: <repo>. Every output below was produced on this
build machine (Linux 6.8, linux/amd64, go1.22.2, 2026-11-26). None of it has
been run on macOS or Windows yet.

How a blob moves (SPEC 6)
- Sending a file:
  - `a2a send --to b --attach <file>` streams the file into A's store at
    blobs/sha256/<2>/<64>, hashing it as it copies.
  - The signed envelope (kind "file") carries the hash, size, type and name in
    payload_refs.
- Receiver states:
  - B commits the envelope and answers "accepted", but the message stays
    ACCEPTED.
  - It becomes AVAILABLE only after every referenced blob has been fetched and
    its SHA-256 checked.
- Transfer direction: B can dial A here, so B pulls with GET /v1/blob/<hash>
  and a Range header (see section 3 for the other direction).
- Session start: B opens a transfer session with a signed POST
  /v1/blob/session. A answers with a random 32-byte key, sealed to B's current
  X25519 key. The key is handed over per session and never stored in the
  envelope.
- Stream: one frame per 1 MiB chunk, each encrypted with ChaCha20-Poly1305
  (golang.org/x/crypto).
  - The nonce is the chunk index.
  - The additional data binds the blob hash, the chunk index and the plaintext
    length.
  - So a chunk cannot be altered, reordered or moved to another blob.
- Response length: one GET response runs for at most 10 s, then B continues
  with the next Range.
- After each chunk, B:
  - writes the plaintext to blobs/partial/<hex>.part and fsyncs it;
  - then atomically rewrites blobs/partial/<hex>.part.json with the new
    committed offset.
  - On restart B truncates .part back to that offset and resumes there.
- Completion: B streams the whole .part file through SHA-256.
  - On a match it is renamed into the store and the message becomes AVAILABLE.
  - On a mismatch the partial is deleted, the error is recorded on the inbox
    row (blob_error) and in the log and audit log, and the fetch retries from
    zero with backoff. The message stays ACCEPTED.
- Access: A serves a blob only to the node named as `to` in an unexpired
  outbox envelope that references it. A checks this at session start and on
  every GET.
- Memory: nothing is held whole. Hashing, copying, serving and receiving all
  stream in 1 MiB pieces. Peak RSS seen in the 200 MiB T3 run: A 16.3 MiB,
  B 14.7 MiB (getrusage ru_maxrss of each daemon, reported through its local
  API).
- Dependency: golang.org/x/crypto v0.31.0 (plus golang.org/x/sys v0.28.0,
  which it uses) is vendored under a2a/vendor/. The one-line justification is
  in README.md.


1. Which tests pass
-------------------

On this machine, in one `go test ./test/acceptance -count=1 -v` run
(section 2b):
- T3 file: PASS. This covers the 200 MiB transfer and the corruption control.
- T4 resume: PASS.
- T1 push: PASS (stage 1).
- T6 dedupe: PASS (stage 1).
- T7 unroutable: PASS (stage 1).
- T8 indifference: PASS (stage 1).
- T2 one-way: PASS (stage 2).
- T5 no third party: FAIL by design. It is the stage-4 placeholder and says
  "T5 not built yet (stage 4: packet capture)". It is why the package result
  reads FAIL and go test exits 1. No other test failed.

The build passes with CGO disabled, both by default and with -mod=vendor. The
cross-compiles build and vet for darwin/arm64, darwin/amd64, linux/amd64 and
windows/amd64. gofmt lists no files.

What T3 asserts (test/acceptance/blobs_test.go, TestT3File/200MiB)
- The test generates a 209,715,200-byte random file and hashes it itself, with
  its own SHA-256 code, independent of the code under test.
- While the message is not yet AVAILABLE:
  - every sample of `a2a inbox --all` shows it ACCEPTED;
  - `a2a inbox` (what agents see) never lists it;
  - the test counts samples taken while the partial file was between 0 and
    100% (76 in the final run) and fails if there are none.
- At the moment it first appears in `a2a inbox`, the verified file is already
  in B's store.
- Ordering, from B's own records:
  - the ACCEPTED time on the inbox row comes before the "blob verified" log
    line;
  - the AVAILABLE time is not before it.
  - Both are compared at millisecond precision, because the row stores
    milliseconds.
- The SHA-256 of B's stored copy, and of a copy exported with
  `a2a blob get`, both equal the source hash. Both are 209,715,200 bytes.

The T3 control: verification really fails (TestT3File/corrupt-control)
- Daemon A runs with the test-only fault A2A_FAULT_CORRUPT_BLOB_CHUNK=3. When
  serving, A flips one byte of chunk 3 BEFORE encrypting it.
- So every chunk passes ChaCha20-Poly1305 authentication, and only the
  end-to-end SHA-256 check can catch the change. A transfer with no hash check
  would deliver the corrupted file.
- The file is 16 MiB. It is the same code path as the 200 MiB run; the control
  only needs a transfer that completes.
- The test waits for B to log "blob hash mismatch", then checks twice: at once,
  and again 5 s later. Each time:
  - the message is NOT in `a2a inbox`;
  - `a2a inbox --all` shows state ACCEPTED, with a blob_error that names both
    hashes ("blob hash mismatch: got sha256:... want sha256:...");
  - nothing is in B's verified store;
  - B never logged "blob verified" or "message available";
  - A's copy is still ACCEPTED (never PROCESSED).
- In the final run B reported 2 mismatches, because the retry fetched again
  from zero.

What T4 asserts (TestT4Resume)
- Killing B:
  - the test reads B's blobs/partial/<hex>.part.json every 2 ms;
  - the moment the committed offset is at least 50% of the file, it kills B
    with SIGKILL;
  - this is real progress, not a timer: the offset was 104,857,600 of
    209,715,200, i.e. 50.0%.
- At the kill:
  - the committed offset is greater than 0 and less than the file size;
  - the .part file is at least that long;
  - the blob is not yet complete.
- B restarts and resumes at exactly the committed offset:
  - B logs "blob transfer resume" with offset 104857600;
  - the first GET that A began serving after the kill has
    range_start 104857600;
  - no later serve went below the committed offset.
- The hash of B's final stored file equals the source.

T4 byte counts. Every number is counted in the daemons' own code, none
estimated, and every number is from the final run:

  A's /v1/blob handler counts the frame bytes it wrote, per hash. The split
  comes from A's "blob served" log lines, selected by the time each response
  began. The test checks that the split adds up to A's counter.
    before the kill:     111,237,178
    after the restart:   104,859,600
    sum:                 216,096,778 = 1.030 x 209,715,200 (limit 1.2 x)

  B's committed frame bytes:
    first daemon run (from part.json):   104,859,600
    second daemon run (in-memory count): 104,859,600
    sum:                                 209,719,200

  All bytes on A's peer sockets (every connection, both directions, TLS
  included; counted by wrapping each net.Conn):
    216,425,096 over 8 connections = 1.032 x 209,715,200

  Why A's "before the kill" figure is about 6 MiB higher than B's: the data A
  had already written to the socket, which B had not committed when it was
  killed, is counted as sent and is sent again after the resume. That is the
  real cost of the kill, and it is inside the 1.2 x limit.

Test-only faults
These are active only when the environment variable is set in a daemon's
environment:
- A2A_FAULT_CORRUPT_BLOB_CHUNK (T3 control).
- A2A_FAULT_DROP_SYNC_RESPONSE (T6, from stage 1).


2. Raw command output
---------------------

2a. Build, CGO disabled

The default build (Go uses vendor/ automatically when it exists), and an
explicit -mod=vendor build:

$ CGO_ENABLED=0 go build ./... ; echo "go build exit status: $?"
go build exit status: 0

$ CGO_ENABLED=0 go build -mod=vendor ./... ; echo "exit status: $?"
exit status: 0

Where the dependency's source comes from (every non-local package resolves
inside a2a/vendor/):

$ CGO_ENABLED=0 go list -mod=vendor -deps -f '{{if .Module}}{{.ImportPath}} -> {{.Dir}}{{end}}' ./internal/blob
a2a/internal/fsutil -> <repo>/internal/fsutil
a2a/internal/ids -> <repo>/internal/ids
golang.org/x/crypto/internal/alias -> <repo>/vendor/golang.org/x/crypto/internal/alias
golang.org/x/crypto/chacha20 -> <repo>/vendor/golang.org/x/crypto/chacha20
golang.org/x/crypto/internal/poly1305 -> <repo>/vendor/golang.org/x/crypto/internal/poly1305
golang.org/x/sys/cpu -> <repo>/vendor/golang.org/x/sys/cpu
golang.org/x/crypto/chacha20poly1305 -> <repo>/vendor/golang.org/x/crypto/chacha20poly1305
a2a/internal/blob -> <repo>/internal/blob

What I could NOT run: a build with the module cache emptied and the network
turned off, i.e. the extra GOPROXY and GOMODCACHE settings. Commands with
those environment variables needed an approval this session did not have.
The output above shows the vendored source is what gets compiled, but the
truly offline case is unverified. The operator can check it on any machine:

  CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOMODCACHE=$(mktemp -d) go build ./...

2b. Acceptance tests, all of T1..T8 that exist (final run, unfiltered)

$ go test ./test/acceptance -count=1 -v ; echo "go test exit status: $?"
=== RUN   TestT1Push
=== PAUSE TestT1Push
=== RUN   TestT6Dedupe
=== PAUSE TestT6Dedupe
=== RUN   TestT7Unroutable
=== PAUSE TestT7Unroutable
=== RUN   TestT8Indifference
=== PAUSE TestT8Indifference
=== RUN   TestT2OneWay
=== PAUSE TestT2OneWay
=== RUN   TestT5NoThirdParty
    acceptance_test.go:421: T5 not built yet (stage 4: packet capture)
--- FAIL: TestT5NoThirdParty (0.00s)
=== RUN   TestT3File
=== PAUSE TestT3File
=== RUN   TestT4Resume
=== PAUSE TestT4Resume
=== CONT  TestT1Push
=== CONT  TestT2OneWay
=== CONT  TestT4Resume
=== CONT  TestT3File
=== RUN   TestT3File/200MiB
=== PAUSE TestT3File/200MiB
=== RUN   TestT3File/corrupt-control
=== CONT  TestT7Unroutable
=== PAUSE TestT3File/corrupt-control
=== CONT  TestT3File/200MiB
=== CONT  TestT8Indifference
=== CONT  TestT6Dedupe
=== CONT  TestT3File/corrupt-control
=== NAME  TestT2OneWay
    acceptance_test.go:314: seal: dial A 127.0.0.1:20502 -> dial tcp 127.0.0.1:20502: connect: connection refused; control: dial B 127.0.0.1:28023 -> connected
=== NAME  TestT7Unroutable
    acceptance_test.go:174: T7 PASS: send exit=3 in 4ms, outbox rows=0, stderr: a2a send: UNROUTABLE: no direct path between a and b: neither accepts inbound connections; this layer does not relay (SPEC 4, D1)
--- PASS: TestT7Unroutable (0.63s)
=== NAME  TestT3File/200MiB
    blobs_test.go:242: T3 PASS: 209715200 bytes, source sha256:1561efd34ea55025db4e813409dfda16214bede187a49f051ebed1b1a461da04 = B store = exported copy; ACCEPTED 16:28:21.376Z, blob verified 16:28:25.857Z, AVAILABLE 16:28:25.857Z (76 samples ACCEPTED mid-transfer, agent inbox never listed it before verify); send->AVAILABLE 5.003s; peak RSS A 16.3 MiB, B 14.7 MiB
=== NAME  TestT6Dedupe
    acceptance_test.go:148: T6 PASS: msg 01a218af-fb9b-78f6-a98b-baeafbe771a8 response dropped after commit, ACCEPTED in 1.029s; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)
--- PASS: TestT6Dedupe (27.40s)
=== NAME  TestT3File/corrupt-control
    blobs_test.go:294: log b {"time":"2026-11-26T08:28:33.359364372-08:00","level":"ERROR","msg":"blob hash mismatch; message stays ACCEPTED, partial deleted, will refetch from zero","msg_id":"01a218af-ef15-7b3a-9f6a-ad899bdde98e","peer":"a","err":"blob hash mismatch: got sha256:c82b1682e648005a6646e675502c73d7bd9966dbc12a34c06c7cb9e67effbe61 (16777216 bytes), want sha256:22bd66ddbf08c2661e1cafb9d79bbb4519ab554da1025718f5047857a62363d2 (16777216 bytes)"}
    blobs_test.go:295: T3 CONTROL PASS: chunk 3 corrupted at the sender before encryption (every chunk authenticates); B reported 2 hash mismatch(es), state stays ACCEPTED, not in agent inbox, nothing in verified store; blob_error: blob hash mismatch: got sha256:c82b1682e648005a6646e675502c73d7bd9966dbc12a34c06c7cb9e67effbe61 (16777216 bytes), want sha256:22bd66ddbf08c2661e1cafb9d79bbb4519ab554da1025718f5047857a62363d2 (16777216 bytes)
--- PASS: TestT3File (0.00s)
    --- PASS: TestT3File/200MiB (16.73s)
    --- PASS: TestT3File/corrupt-control (28.78s)
=== NAME  TestT1Push
    acceptance_test.go:104: T1 PASS: msg 01a218b0-06ae-7876-af11-6c723ee75ac6 ACCEPTED in 79ms, DONE 89ms after complete; audit verify (offline): node=a messages=1 receipts_verified=3 failures=0; tampered copy rejected
--- PASS: TestT1Push (29.53s)
=== NAME  TestT2OneWay
    acceptance_test.go:412: log a {"time":"2026-11-26T08:28:10.288269314-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:28:10.395448932-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:28:10.528004014-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:28:13.1560455-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"DUPLEX","to":"THEY_DIAL","reason":"my dials fail (last failure 0s ago); the peer dials me"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:28:13.155995611-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:20502/v1/probe\": dial tcp 127.0.0.1:20502: connect: connection refused"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:28:43.68056992-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
    acceptance_test.go:412: log a {"time":"2026-11-26T08:28:43.690540014-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a218af-a26c-7f91-95cc-913fc79012d0","peer":"b","kind":"msg.text","path":"pull","state":"AVAILABLE","blobs":0}
    acceptance_test.go:414: T2 PASS: seal dial A 127.0.0.1:20502 refused before and after (dial tcp 127.0.0.1:20502: connect: connection refused); A->B ACCEPTED in 64ms (push), DONE 253ms after B ack+complete; B->A in A's inbox 30.435s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE 131ms after A ack+complete
--- PASS: TestT2OneWay (34.21s)
=== NAME  TestT4Resume
    blobs_test.go:405: log b {"time":"2026-11-26T08:28:44.225564777-08:00","level":"INFO","msg":"blob transfer resume","msg_id":"01a218b0-0527-7d33-8c43-d876514c8459","peer":"a","hash":"sha256:21a5c1828169fdcc95675f2552c429db46acfda56adc8e0373a010fd8ad147a2","offset":104857600,"size":209715200,"wire_bytes_so_far":104859600}
    blobs_test.go:406: log a {"time":"2026-11-26T08:28:47.241961588-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:21a5c1828169fdcc95675f2552c429db46acfda56adc8e0373a010fd8ad147a2","began":"2026-11-26T16:28:44.240956122Z","range_start":104857600,"end_offset":209715200,"chunks":100,"wire_bytes":104859600,"served_total":216096778,"err":""}
    blobs_test.go:407: T4 PASS: B killed when committed offset reached 104857600 (50.0%); committed offset at kill 104857600, resumed at 104857600; A /v1/blob frame bytes: 111237178 before kill + 104859600 after restart = 216096778 (1.030x of 209715200); B committed frame bytes: 104859600 (incarnation 1, part.json) + 104859600 (incarnation 2) = 209719200; A all peer-connection bytes in+out over 8 conns: 216425096 (1.032x); final hash sha256:21a5c1828169fdcc95675f2552c429db46acfda56adc8e0373a010fd8ad147a2 matches
--- PASS: TestT4Resume (38.10s)
=== NAME  TestT8Indifference
    acceptance_test.go:251: T8 PASS: msg 01a218af-d68b-76a2-b51a-59a6e582b3ad ACCEPTED in 70ms, UNPROCESSED at 1m0.626s (deadline 60s); B state EXPIRED; in-process conns: a in=3 out=3 closed=5 longest=5.3s; b in=3 out=3 closed=5 longest=5.3s; OS cross-check: kernel /proc/net/tcp sampling every 200 ms: 6 conns, longest 5.006s
--- PASS: TestT8Indifference (77.60s)
FAIL
FAIL	a2a/test/acceptance	77.984s
FAIL
go test exit status: 1

2c. Cross-compiles, build and vet, plus gofmt

$ CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./... && echo "darwin/arm64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./... && echo "darwin/arm64 vet ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build ./... && echo "darwin/amd64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go vet ./... && echo "darwin/amd64 vet ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./... && echo "linux/amd64 build ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./... && echo "linux/amd64 vet ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./... && echo "windows/amd64 build ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./... && echo "windows/amd64 vet ok" && gofmt -l . && echo "gofmt -l: (no files listed)"
darwin/arm64 build ok
darwin/arm64 vet ok
darwin/amd64 build ok
darwin/amd64 vet ok
linux/amd64 build ok
linux/amd64 vet ok
windows/amd64 build ok
windows/amd64 vet ok
gofmt -l: (no files listed)

2d. Two failures found and fixed during this stage, both in test code

Both had to be fixed before the final run above could pass.

(1) The T4 test picked the wrong evidence line.
- Each "blob served" line is written when its response ends. The response
  that was cut off by the kill is therefore logged about 5 ms after the kill.
- The first version of T4 took that line (range_start 0) as "the first serve
  after the kill" and failed.
- The real resumed serve, the next line, had range_start 104857600.
- Fix: the serve log now records when each response began, and T4 selects
  serves by that time.
- Before the final run, T4 then passed 3 times in a row (go test -run T4
  -count=3).

(2) A harness port race, present since stage 1 and exposed by stage 3's
    extra parallel benches.
- One run failed with "listen tcp 127.0.0.1:41005: bind: address already in
  use".
- The harness took a port from the OS ephemeral range (port 0), closed it,
  and only later started the daemon on it. With 8 benches running in
  parallel, another socket took that port in between.
- Fix: test ports now come from 20000-29999. That is below the ephemeral
  ranges of Linux (32768 and up) and of macOS and Windows (49152 and up), so
  no outbound connection is ever given one. No port is handed out twice in one
  test process.
- Only the harness changed. No stage-1 or stage-2 assertion was altered.


3. What was not implemented
---------------------------

Stage 3:
- Sender-side PUT /v1/blob/<hash>?offset=n is NOT implemented. Blobs move only
  when the receiver can dial the sender (GET with Range).
  - If the receiver cannot dial the sender (for example A behind the T2 seal
    sending a file to B), the message stays ACCEPTED.
  - Its blob_error then says "waiting: this node cannot dial <peer> (mode X);
    sender-side PUT is not implemented".
  - At the deadline it expires, and the sender's copy turns UNPROCESSED.
  - Nothing is relayed, but the file never arrives.
- The offline build with an empty module cache and GOPROXY=off was not run
  here (see section 2a). The command for the operator is given there.
- The transfer key wrap (session start) uses the same scheme as envelope
  payloads: X25519 with HKDF-SHA256, sealed with AES-256-GCM. The chunks use
  ChaCha20-Poly1305 as SPEC 6 requires. SPEC 6 does not name the wrap
  algorithm.
- The GET response body carries no A2A-Auth signature, because a streamed body
  cannot be hashed up front.
  - The stream is authenticated chunk by chunk under a key that arrived in a
    signed session response.
  - The session id is honoured only for the peer that opened it, and the
    request itself is signed.
- The sender does not re-hash its own stored blob before serving it.
  Corruption on the sender's disk is caught by the receiver's SHA-256 check,
  which is exactly what the T3 control exercises.
- After a hash mismatch, the fetch retries from zero with backoff (capped at
  300 s) until the message deadline. There is no "give up after N attempts"
  rule and no human alert beyond the ERROR log line and the audit event.
- There is no blob retention sweeper (unreferenced blobs are never deleted)
  and no disk-space check before accepting a large blob. The 2 GiB per-blob
  maximum is hard-coded.
- Peak RSS is reported on Linux and macOS only (getrusage). On Windows it
  reports -1.

Carried from earlier stages:
- not built: mcp, service adapters, roster derive (SPEC open item 1), roster
  sign --failover and the encrypted Mate key
- not built: the fixed-local-disk check, log rotation, the merged multi-node
  fleet view, sync long-poll, roster carriage to peers without a reachable
  listener
- not built: the multi-host bench (A2A_BENCH), and the pf rule (mechanism (a)
  of stage 2)
- T5 (stage 4) is not built.
- T8 on Windows is a stub that fails on purpose.
- Nothing has been run on macOS or Windows by me.

Housekeeping: two scratch items from stage 2 are still in
<design-workspace>:
- the directory .asciicheck/
- the files .stage2-build.txt and .stage2-test.txt
I tried to delete them this stage and the delete command was denied. Please
remove them. Everything stage 3 created is inside the test temp directories,
which go test removes at the end; the only exceptions are the source changes
and a2a/vendor/.


4. The first thing that would break under real load
---------------------------------------------------

Blob transfers compete with messaging for the 4 outbound session slots
(SPEC 3).
- Every message that references a blob starts its own fetch. There is no
  separate limit on how many fetches run at once.
- Each GET holds one of the node's 4 outbound slots for up to 10 s per
  response.
- With 4 or more large transfers in flight, every sync push and every
  60-second probe waits behind them for a free slot.
- So a text message that normally leaves in milliseconds can wait up to about
  10 s, and probe timing drifts.
- This is from reading the code; no load test was run. The fix: give the blob
  mover its own small concurrency limit, kept below the session limit, so at
  least one slot always stays free for messaging.

Close behind: the receiver does three fsyncs per 1 MiB chunk (the data, the
part.json file and its directory). On macOS, Go's File.Sync uses
F_FULLFSYNC, which is much slower than Linux fsync, so throughput there will
be bounded by disk flushes rather than by the network. This has not been
measured on macOS.
