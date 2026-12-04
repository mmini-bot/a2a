STAGE 5 REPORT - one-way file transfer (sender push), T9, BLOB_WAITING
=======================================================================

Code: <repo>. All output below was produced by me on
the Linux build machine (Linux 6.8, linux/amd64, go1.22.2) on 2026-11-26.
Nothing in this stage has been run on macOS or Windows.

The field failure, confirmed in the code before any change

internal/daemon/net.go registered only the pull half:
- POST /v1/blob/session
- GET /v1/blob/{hash}
There was no PUT route.

Worse, the receiver's blob loop (internal/daemon/blob.go, old line 277) did
this when it could not dial the sender:
- it wrote "sender-side PUT is not implemented" into the inbox row's
  blob_error field;
- it logged nothing;
- it never changed state.
That is exactly the silent, permanent ACCEPTED seen on the two macOS hosts.

A note on wording. In the field run the receiver's probe of the sender
failed. That means the RECEIVER COULD NOT DIAL THE SENDER: the blocked
inbound was the sender's, and only a sender push could deliver the file. T9
reproduces that case, and also the opposite case (the sender cannot dial the
receiver; the receiver pulls).

What was built

Direction follows the pair mode, like envelopes. The side that can dial moves
the blob:
- if the receiver can dial the sender (its mode toward the sender is DUPLEX
  or I_DIAL), the receiver pulls (GET with Range, as before);
- if the sender's mode toward the receiver is I_DIAL, the sender pushes.

The push protocol:
- POST /v1/blob/push {hash, msg_id, size, wrap} returns {session, offset,
  done}.
  - The receiver accepts only if a message it accepted from that peer
    references the blob, and the message is not past its deadline.
  - wrap is a fresh random transfer key, sealed to the receiver's X25519 key,
    so the key is new for every push session.
  - offset is the receiver's committed offset from
    blobs/partial/<hash>.part.json, so a push resumes there.
- PUT /v1/blob/<hash>?offset=n carries a body of the same frames a GET
  returns: 1 MiB chunks, each ChaCha20-Poly1305 with the chunk index as nonce.
  - The receiver commits them with the same code as a pull: write, fsync,
    then part.json.
  - It answers with the committed offset.
  - One PUT body runs for at most 10 s; the sender then continues from that
    offset.
  - The request signature covers the headers. The streamed body is
    authenticated chunk by chunk by the session key, exactly as a GET
    response is.
- At the last byte, the receiver checks SHA-256 before the message may become
  AVAILABLE. On a mismatch the partial is deleted, the error is logged and
  audited, and the sender's push fails with the receiver's error.
- A per-blob lock on the receiver lets only one writer (pull or push) touch a
  partial at a time.

Decision S5-1 (recorded here; one line added to SPEC section 5): BLOB_WAITING.

The state:
- It is one new state name, used on both sides.
- An accepted file message whose blob has made no COMMITTED progress for 15 s
  moves from ACCEPTED to BLOB_WAITING.
- It moves back to ACCEPTED as soon as committed bytes move again. It never
  becomes AVAILABLE without SHA-256 verification.
- Entering BLOB_WAITING writes a WARN "blob waiting" log line with the reason
  and the age. While waiting, a "blob still waiting" line is written every
  60 s.

Where a human sees it:
- `a2a status` prints a "STUCK" line for each such message, outgoing and
  incoming (incoming ones are marked "(incoming)").
- The same reason and age are in the JSON of `a2a status --json`
  (blob_wait, blob_wait_age_s) and of `a2a inbox --all --json`.
- The reason says which side must move the blob and why, for example: "this
  node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes
  here; nothing received for 15s".

Why 15 s: it is short enough to be noticed, and long enough that the T3 and
T4 transfers, which commit a chunk every few milliseconds, never trip it.


1. Which tests pass
-------------------

All of the following were in one full-suite run (section 2c).

T9 one-way file, NEW: PASS. Both subtests:
- push-receiver-cannot-dial-sender (the field condition):
  - The receiver's probe of the sender failed at the socket level: "dial tcp
    127.0.0.1:24159: connect: connection refused".
  - Modes were a=I_DIAL and b=THEY_DIAL. The test's own dial to A's address
    was refused; its control dial to B's listener connected.
  - A 52,428,800-byte file was pushed by A.
  - B was killed when its committed offset reached 26,214,400 (50.0%), then
    restarted. The push resumed at exactly that offset, on both sides' logs.
  - The file was AVAILABLE 3.921 s after the restart, and its SHA-256
    matches.
  - Bytes, counted in A's HTTP layer (PUT body bytes handed to the
    transport): 30,343,728 before the kill + 26,214,900 after = 56,558,628,
    which is 1.079 x the file.
  - All bytes on A's peer sockets: 56,732,033, which is 1.082 x.
  - A served 0 GETs, and B opened 0 outbound connections.
  - In the first standalone T9 run (not pasted here), the same measurement
    gave 1.144 x (A socket bytes 1.147 x). It also passes, but the margin
    varies; see section 4.
- pull-sender-cannot-dial-receiver-200MiB (the opposite direction):
  - A could not dial B: "connection refused" on B's address. Modes were
    a=THEY_DIAL and b=I_DIAL.
  - B pulled a 209,715,200-byte file with GET; it was AVAILABLE 34.5 s after
    the send, and its SHA-256 matches.
  - A pushed nothing and opened 0 outbound connections.
  - This is T3's 200 MiB transfer with the receiver's inbound blocked, and it
    passes.

TestBlobWaitingVisible, NEW: PASS.
- The sender's push was disabled with the test-only fault
  A2A_FAULT_NO_BLOB_PUSH=1, and the receiver could not dial the sender.
- 15.5 s after the send, B left ACCEPTED for BLOB_WAITING, with this reason:
  "no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push
  it; 0 of 4194304 bytes here; nothing received for 15s".
- A showed BLOB_WAITING, with this reason: "b cannot dial this node (mode
  I_DIAL), so this node must push the blob; ...".
- Both sides logged "blob waiting", and `a2a status` printed STUCK on both.

Negative check, mandatory: T9 FAILS when no push path exists (section 2e).
- The PUT route was removed; that was the only change.
- T9's push case failed with "push never reached 50% (last committed 0)".
- `a2a status` on both sides showed STUCK / BLOB_WAITING for 120 s.
- The sender's reason names the cause: "last push error: PUT
  /v1/blob/sha256:...: HTTP 405: Method Not Allowed".
- The route was then restored. The full suite in section 2c ran on the
  restored code.

Stages 1 to 4, in the same run, all PASS:
- T1, T2, T3 (200 MiB and corrupt-control), T4, T6, T7, T8;
- TestFaultThirdPartyConnects;
- the four capture-analysis tests.

T5 fails, as designed, with "T5 FAIL: no capture to analyse (A2A_PCAP is not
set)". It is the only failing test. T5 with a capture was not re-run in this
stage, because only the operator can capture.

Unit tests: all packages pass (section 2b).

Builds (section 2a), all OK:
- `CGO_ENABLED=0 go build ./...` and `go vet ./...`; gofmt lists nothing;
- the four cross-compiles, build and vet.

Two existing tests were edited, and no assertion was removed or loosened:
- blobs_test.go gained two read-only fields in its JSON structs: blob_wait,
  and pushed_wire_bytes.
- The harness gained a SealB option: the same mechanism as stage 2's SealA,
  applied to B.
- The text of the T3 corrupt-control mismatch log line changed. T3 matches
  its unchanged prefix "blob hash mismatch".


2. Raw command output
---------------------

2a. Build, vet, gofmt, cross-compiles

$ CGO_ENABLED=0 go build ./... ; echo "go build exit status: $?" ; CGO_ENABLED=0 go vet ./... ; echo "go vet exit status: $?" ; gofmt -l . ; echo "gofmt -l exit status: $? (no files listed above means clean)"
go build exit status: 0
go vet exit status: 0
gofmt -l exit status: 0 (no files listed above means clean)

$ CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./... && echo "darwin/arm64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./... && echo "darwin/arm64 vet ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build ./... && echo "darwin/amd64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go vet ./... && echo "darwin/amd64 vet ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./... && echo "linux/amd64 build ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./... && echo "linux/amd64 vet ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./... && echo "windows/amd64 build ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./... && echo "windows/amd64 vet ok"
darwin/arm64 build ok
darwin/arm64 vet ok
darwin/amd64 build ok
darwin/amd64 vet ok
linux/amd64 build ok
linux/amd64 vet ok
windows/amd64 build ok
windows/amd64 vet ok

2b. Unit tests

$ go test ./internal/... -count=1 2>&1 | grep -v 'no test files'
ok  	a2a/internal/blob	0.019s
ok  	a2a/internal/cli	0.005s
ok  	a2a/internal/config	0.002s
ok  	a2a/internal/daemon	1.056s
ok  	a2a/internal/envelope	0.007s
ok  	a2a/internal/exchange	0.002s
ok  	a2a/internal/jcs	0.004s
ok  	a2a/internal/pairmode	0.002s
ok  	a2a/internal/roster	0.071s

2c. Full acceptance suite (A2A_PCAP unset), unfiltered

This run contains T9 with the 50 MiB push, its resume measurement (the
"T9 PUSH PASS" line), and T9's 200 MiB pull.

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
=== RUN   TestT3File
=== PAUSE TestT3File
=== RUN   TestT4Resume
=== PAUSE TestT4Resume
=== RUN   TestT5NoThirdParty
=== PAUSE TestT5NoThirdParty
=== RUN   TestFaultThirdPartyConnects
=== PAUSE TestFaultThirdPartyConnects
=== RUN   TestCaptureAnalysisFormatsClean
    t5_test.go:514: clean synthetic capture, every 4-tuple:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:16:14.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:16:25.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:16:26.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:16:27.000  A2A      a -> b: b's listener, a's recorded client port
--- PASS: TestCaptureAnalysisFormatsClean (0.00s)
=== RUN   TestCaptureAnalysisCatches
    t5_test.go:593: injected synthetic capture, every 4-tuple:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:16:14.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:16:25.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:16:26.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:16:27.000  A2A      a -> b: b's listener, a's recorded client port
        5   tcp   127.0.0.1:40050        -> 127.0.0.1:21099             1      1  02:16:29.000  FAIL     the observer (port 21099, a third process running no A2A code) is an endpoint
    t5_test.go:595: caught third-party connection to the observer (scoped) -> tcp 127.0.0.1:40050 -> 127.0.0.1:21099: the observer (port 21099, a third process running no A2A code) is an endpoint
    t5_test.go:595: caught third-party connection to the observer (strict) -> tcp 127.0.0.1:40050 -> 127.0.0.1:21099: the observer (port 21099, a third process running no A2A code) is an endpoint
    t5_test.go:595: caught unrelated loopback flow (strict only)         -> tcp 127.0.0.1:40051 -> 127.0.0.1:23456: strict (A2A_T5_STRICT=1): unclassified: not between the two daemons, not the local API, not a test control dial
    t5_test.go:595: caught unrelated DNS to a third address (strict only) -> udp 127.0.0.1:53000 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
    t5_test.go:595: caught daemon client port doing DNS to a third address -> udp 127.0.0.1:40002 <> 127.0.0.53:53: third address: only 127.0.0.1 may appear; DNS (port 53)
    t5_test.go:595: caught daemon listener talking to a non-loopback address -> tcp 192.0.2.7:41000 -> 127.0.0.1:21001: third address: only 127.0.0.1 may appear
    t5_test.go:595: caught listener reached by its own daemon (recorded port, wrong listener) -> tcp 127.0.0.1:40002 -> 127.0.0.1:21001: daemon a dialled its own listener
    t5_test.go:595: caught listener reached by its own daemon            -> tcp 127.0.0.1:40003 -> 127.0.0.1:21001: daemon a dialled its own listener
    t5_test.go:595: caught listener reached by an unrecorded client      -> tcp 127.0.0.1:41234 -> 127.0.0.1:21001: listener of a reached from client port 41234 that no daemon recorded
    t5_test.go:595: caught daemon client port used for a non-peer port   -> tcp 127.0.0.1:40002 -> 127.0.0.1:22222: daemon a's client port 40002 reached port 22222, which is not a peer listener
    t5_test.go:595: caught capture missed a recorded A2A connection      -> daemon a recorded connection 127.0.0.1:40002 -> 127.0.0.1:21002 at 02:16:27.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
    t5_test.go:595: caught empty capture                                 -> daemon b recorded connection 127.0.0.1:40001 -> 127.0.0.1:21001 at 02:16:26.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
--- PASS: TestCaptureAnalysisCatches (0.01s)
=== RUN   TestCaptureAnalysisScopedChatter
    t5_test.go:621: scoped mode, host chatter listed and not failed:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:16:14.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:16:25.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:16:26.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:16:27.000  A2A      a -> b: b's listener, a's recorded client port
        5   udp   127.0.0.1:5353         <> 127.0.0.1:5353              1      1  02:16:28.000  unrelated non-TCP traffic on loopback inside the window
        6   udp   127.0.0.1:52001        <> 127.0.0.53:53               1      1  02:16:28.000  unrelated third address: only 127.0.0.1 may appear; DNS (port 53)
        7   tcp   127.0.0.1:52002        -> 127.0.0.1:8080              1      1  02:16:28.000  unrelated unclassified: not between the two daemons, not the local API, not a test control dial
    t5_test.go:628: strict mode fails: udp 127.0.0.1:5353 <> 127.0.0.1:5353: strict (A2A_T5_STRICT=1): non-TCP traffic on loopback inside the window
    t5_test.go:628: strict mode fails: udp 127.0.0.1:52001 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
    t5_test.go:628: strict mode fails: tcp 127.0.0.1:52002 -> 127.0.0.1:8080: strict (A2A_T5_STRICT=1): unclassified: not between the two daemons, not the local API, not a test control dial
--- PASS: TestCaptureAnalysisScopedChatter (0.00s)
=== RUN   TestCaptureReaderTruncatedTail
--- PASS: TestCaptureReaderTruncatedTail (0.00s)
=== RUN   TestT9OneWayFile
=== PAUSE TestT9OneWayFile
=== RUN   TestBlobWaitingVisible
=== PAUSE TestBlobWaitingVisible
=== CONT  TestT1Push
=== CONT  TestT4Resume
=== CONT  TestT9OneWayFile
=== RUN   TestT9OneWayFile/push-receiver-cannot-dial-sender
=== CONT  TestBlobWaitingVisible
=== CONT  TestT3File
=== CONT  TestT7Unroutable
=== RUN   TestT3File/200MiB
=== PAUSE TestT3File/200MiB
=== RUN   TestT3File/corrupt-control
=== PAUSE TestT3File/corrupt-control
=== CONT  TestT8Indifference
=== CONT  TestT6Dedupe
=== CONT  TestFaultThirdPartyConnects
=== PAUSE TestT9OneWayFile/push-receiver-cannot-dial-sender
=== RUN   TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== PAUSE TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== CONT  TestT5NoThirdParty
=== NAME  TestT7Unroutable
    acceptance_test.go:177: T7 PASS: send exit=3 in 3ms, outbox rows=0, stderr: a2a send: UNROUTABLE: no direct path between a and b: neither accepts inbound connections; this layer does not relay (SPEC 4, D1)
--- PASS: TestT7Unroutable (0.61s)
=== CONT  TestT2OneWay
    acceptance_test.go:315: seal: dial A 127.0.0.1:26504 -> dial tcp 127.0.0.1:26504: connect: connection refused; control: dial B 127.0.0.1:21042 -> connected
=== NAME  TestT5NoThirdParty
    t5_test.go:250: scenario: window 02:16:24.570..02:16:38.047 (13.5s); listeners a=127.0.0.1:21418 b=127.0.0.1:21012; local API a=127.0.0.1:20266 b=127.0.0.1:22961; observer 127.0.0.1:21647; daemon-recorded outbound connections: 4; messages A->B 01a21aca-5170-7c9c-9bdc-c91211280c89, B->A 01a21aca-51c0-7d21-8350-b7afc57397b0 (both DONE), 1 MiB blob 01a21aca-5338-7396-8c53-b0800b0705a1 (AVAILABLE)
    t5_test.go:256: T5 FAIL: no capture to analyse (A2A_PCAP is not set). The build user cannot capture packets on this machine, so the operator captures as root and T5 analyses the file. The scenario above ran; observer accepted 0 connection(s). Run, ready to paste:
        # 1. Root shell. Capture all TCP and UDP on loopback and leave it running:
        sudo tcpdump -i lo -n -U -s 0 -Z root -w /tmp/a2a-t5.pcap 'tcp or udp'
        # 2. Build user, second shell. Clean run; must PASS:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap go test ./test/acceptance -run 'T5' -count=1 -v
        # 3. Negative control; must FAIL and name the observer 4-tuple:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap A2A_FAULT_THIRD_PARTY=1 go test ./test/acceptance -run 'T5' -count=1 -v
        # 4. Root shell: press Ctrl-C to stop tcpdump, then remove the capture:
        sudo rm -f /tmp/a2a-t5.pcap
    harness.go:287: a log:
          {"time":"2026-11-26T18:16:24.983874826-08:00","level":"INFO","msg":"daemon started","node":"a","version":"0.1.0-slice1","incarnation":"88c6fcf80c3eee78","listen":"127.0.0.1:21418","api":"127.0.0.1:20266","roster_seq":1,"first_contact_in":"10.667s"}
          {"time":"2026-11-26T18:16:25.055948614-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T18:16:35.65167619-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"outbound","local":"127.0.0.1:40662","remote":"127.0.0.1:21012"}
          {"time":"2026-11-26T18:16:35.651720402-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"outbound","local":"127.0.0.1:40676","remote":"127.0.0.1:21012"}
          {"time":"2026-11-26T18:16:35.653911588-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"outbound","local":"127.0.0.1:40662","remote":"127.0.0.1:21012","duration_s":0.002240137,"bytes_in":1280,"bytes_out":883}
          {"time":"2026-11-26T18:16:36.428924518-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"inbound","local":"127.0.0.1:21418","remote":"127.0.0.1:47444"}
          {"time":"2026-11-26T18:16:36.42901859-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"inbound","local":"127.0.0.1:21418","remote":"127.0.0.1:47460"}
          {"time":"2026-11-26T18:16:36.430472007-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T18:16:36.430485958-08:00","level":"INFO","msg":"first contact from peer","peer":"b"}
          {"time":"2026-11-26T18:16:36.43097409-08:00","level":"INFO","msg":"peer connection closed","conn":4,"dir":"inbound","local":"127.0.0.1:21418","remote":"127.0.0.1:47460","duration_s":0.00195656,"bytes_in":883,"bytes_out":1304}
          {"time":"2026-11-26T18:16:36.478570652-08:00","level":"INFO","msg":"message queued","msg_id":"01a21aca-5170-7c9c-9bdc-c91211280c89","peer":"b","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:16:36.508425657-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:16:36.57245216-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21aca-51c0-7d21-8350-b7afc57397b0","peer":"b","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T18:16:36.57247263-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:16:36.668437042-08:00","level":"INFO","msg":"receipt applied","for":"01a21aca-5170-7c9c-9bdc-c91211280c89","peer":"b","stage":"processed","outcome":""}
          {"time":"2026-11-26T18:16:36.684497653-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:16:36.764566578-08:00","level":"INFO","msg":"receipt applied","for":"01a21aca-5170-7c9c-9bdc-c91211280c89","peer":"b","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T18:16:36.814484058-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21aca-5222-7bae-99f6-7cc8d717b65d","peer":"b","attempts_seen":2}
          {"time":"2026-11-26T18:16:36.814501288-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":1}
          {"time":"2026-11-26T18:16:36.822422211-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":2}
          {"time":"2026-11-26T18:16:36.8944528-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":1,"received":0}
          {"time":"2026-11-26T18:16:36.912462312-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":0,"acks_received":2,"handed_out":0}
          {"time":"2026-11-26T18:16:36.920643652-08:00","level":"INFO","msg":"blob stored for send","hash":"sha256:2740729886b44a1e8a11f0fecdf074f5aef6929faa293270a0af63040560467b","size":1048576,"name":"t5-1MiB.bin"}
          {"time":"2026-11-26T18:16:36.930478174-08:00","level":"INFO","msg":"message queued","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","peer":"b","kind":"file","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:16:36.962562257-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:16:36.962752281-08:00","level":"INFO","msg":"blob session opened","peer":"b","hash":"sha256:2740729886b44a1e8a11f0fecdf074f5aef6929faa293270a0af63040560467b","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","size":1048576}
          {"time":"2026-11-26T18:16:36.97787313-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:2740729886b44a1e8a11f0fecdf074f5aef6929faa293270a0af63040560467b","began":"2026-11-27T02:16:36.974849442Z","range_start":0,"end_offset":1048576,"chunks":1,"wire_bytes":1048596,"served_total":1048596,"err":""}
          {"time":"2026-11-26T18:16:37.000631223-08:00","level":"INFO","msg":"peer connection closed","conn":3,"dir":"inbound","local":"127.0.0.1:21418","remote":"127.0.0.1:47444","duration_s":0.571706446,"bytes_in":7051,"bytes_out":1057792}
    harness.go:288: b log:
          {"time":"2026-11-26T18:16:25.096155184-08:00","level":"INFO","msg":"daemon started","node":"b","version":"0.1.0-slice1","incarnation":"c3d49858173f4c69","listen":"127.0.0.1:21012","api":"127.0.0.1:22961","roster_seq":1,"first_contact_in":"11.331s"}
          {"time":"2026-11-26T18:16:25.163250233-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T18:16:35.651714861-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"inbound","local":"127.0.0.1:21012","remote":"127.0.0.1:40662"}
          {"time":"2026-11-26T18:16:35.651797084-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"inbound","local":"127.0.0.1:21012","remote":"127.0.0.1:40676"}
          {"time":"2026-11-26T18:16:35.653084576-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T18:16:35.653113497-08:00","level":"INFO","msg":"first contact from peer","peer":"a"}
          {"time":"2026-11-26T18:16:35.653966709-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"inbound","local":"127.0.0.1:21012","remote":"127.0.0.1:40662","duration_s":0.002261268,"bytes_in":883,"bytes_out":1304}
          {"time":"2026-11-26T18:16:36.428971829-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"outbound","local":"127.0.0.1:47444","remote":"127.0.0.1:21418"}
          {"time":"2026-11-26T18:16:36.429031751-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"outbound","local":"127.0.0.1:47460","remote":"127.0.0.1:21418"}
          {"time":"2026-11-26T18:16:36.430913489-08:00","level":"INFO","msg":"peer connection closed","conn":4,"dir":"outbound","local":"127.0.0.1:47460","remote":"127.0.0.1:21418","duration_s":0.001890259,"bytes_in":1280,"bytes_out":883}
          {"time":"2026-11-26T18:16:36.498476752-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21aca-5170-7c9c-9bdc-c91211280c89","peer":"a","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T18:16:36.498498592-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:16:36.552489767-08:00","level":"INFO","msg":"message queued","msg_id":"01a21aca-51c0-7d21-8350-b7afc57397b0","peer":"a","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:16:36.582469757-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:16:36.70268159-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:16:36.75061667-08:00","level":"INFO","msg":"receipt applied","for":"01a21aca-51c0-7d21-8350-b7afc57397b0","peer":"a","stage":"processed","outcome":""}
          {"time":"2026-11-26T18:16:36.790567765-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":1}
          {"time":"2026-11-26T18:16:36.848543782-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21aca-524c-7d1a-9ab6-6edb1d5029df","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T18:16:36.86638822-08:00","level":"INFO","msg":"receipt applied","for":"01a21aca-51c0-7d21-8350-b7afc57397b0","peer":"a","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T18:16:36.87460321-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":2}
          {"time":"2026-11-26T18:16:36.882500423-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21aca-526d-7868-8ac8-363213bf7bb1","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T18:16:36.882525793-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":1,"handed_out":0}
          {"time":"2026-11-26T18:16:36.91278749-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":0,"acks_sent":2,"received":0}
          {"time":"2026-11-26T18:16:36.952445627-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","peer":"a","kind":"file","path":"pushed-by-peer","state":"ACCEPTED","blobs":1}
          {"time":"2026-11-26T18:16:36.952481148-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:16:36.952708124-08:00","level":"INFO","msg":"blob transfer start","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","peer":"a","hash":"sha256:2740729886b44a1e8a11f0fecdf074f5aef6929faa293270a0af63040560467b","offset":0,"size":1048576,"wire_bytes_so_far":0}
          {"time":"2026-11-26T18:16:37.000441169-08:00","level":"INFO","msg":"peer connection closed","conn":3,"dir":"outbound","local":"127.0.0.1:47444","remote":"127.0.0.1:21418","duration_s":0.571560601,"bytes_in":1057768,"bytes_out":7051}
          {"time":"2026-11-26T18:16:37.001616919-08:00","level":"INFO","msg":"blob verified","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","peer":"a","hash":"sha256:2740729886b44a1e8a11f0fecdf074f5aef6929faa293270a0af63040560467b","size":1048576,"wire_bytes":1048596,"sessions":1,"via":"pull"}
          {"time":"2026-11-26T18:16:37.010542848-08:00","level":"INFO","msg":"message available","msg_id":"01a21aca-5338-7396-8c53-b0800b0705a1","peer":"a"}
--- FAIL: TestT5NoThirdParty (13.50s)
=== CONT  TestT3File/200MiB
=== NAME  TestT6Dedupe
    acceptance_test.go:151: T6 PASS: msg 01a21aca-667c-7b57-9619-321f67df7c01 response dropped after commit, ACCEPTED in 920ms; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)
--- PASS: TestT6Dedupe (18.26s)
=== CONT  TestT3File/corrupt-control
=== NAME  TestFaultThirdPartyConnects
    t5_test.go:323: FAULT CONTROL PASS: A opened a real TCP connection 127.0.0.1:39130 -> 127.0.0.1:22078 inside the window; the observer accepted it from 127.0.0.1:39130 at 2026-11-27T02:16:35.01697014Z; A's tracked connections do not include it (only a capture or the far end can see it)
--- PASS: TestFaultThirdPartyConnects (21.22s)
=== CONT  TestT9OneWayFile/push-receiver-cannot-dial-sender
=== NAME  TestT1Push
    acceptance_test.go:107: T1 PASS: msg 01a21aca-951e-7f25-825b-e361eb84db86 ACCEPTED in 62ms, DONE 80ms after complete; audit verify (offline): node=a messages=1 receipts_verified=3 failures=0; tampered copy rejected
--- PASS: TestT1Push (29.52s)
=== CONT  TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== NAME  TestT4Resume
    blobs_test.go:407: log b {"time":"2026-11-26T18:16:56.024168973-08:00","level":"INFO","msg":"blob transfer resume","msg_id":"01a21aca-938c-7732-a90e-6df9c3fb6475","peer":"a","hash":"sha256:5e0bb1abf0796867eff8df443eb3e9f6bcabee3e1660ab76a119bb5be18f85bd","offset":104857600,"size":209715200,"wire_bytes_so_far":104859600}
    blobs_test.go:408: log a {"time":"2026-11-26T18:16:58.479027093-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:5e0bb1abf0796867eff8df443eb3e9f6bcabee3e1660ab76a119bb5be18f85bd","began":"2026-11-27T02:16:56.036421258Z","range_start":104857600,"end_offset":209715200,"chunks":100,"wire_bytes":104859600,"served_total":218898482,"err":""}
    blobs_test.go:409: T4 PASS: B killed when committed offset reached 104857600 (50.0%); committed offset at kill 104857600, resumed at 104857600; A /v1/blob frame bytes: 114038882 before kill + 104859600 after restart = 218898482 (1.044x of 209715200); B committed frame bytes: 104859600 (incarnation 1, part.json) + 104859600 (incarnation 2) = 209719200; A all peer-connection bytes in+out over 7 conns: 219231178 (1.045x); final hash sha256:5e0bb1abf0796867eff8df443eb3e9f6bcabee3e1660ab76a119bb5be18f85bd matches
--- PASS: TestT4Resume (34.55s)
=== NAME  TestT3File/corrupt-control
    blobs_test.go:296: log b {"time":"2026-11-26T18:16:58.180780858-08:00","level":"ERROR","msg":"blob hash mismatch; message not AVAILABLE, partial deleted, will transfer again from zero","msg_id":"01a21aca-a364-7a3c-b3f3-ab4ea99743d4","peer":"a","via":"pull","err":"blob hash mismatch: got sha256:3eddf6fa6e66ddf891c0a8e9e80cb63346a49af92daebc1ddced82ead9458b78 (16777216 bytes), want sha256:2e46a43916234a77f94dfc5412c904a662393ad2e8ce68c9eead45b2a382c789 (16777216 bytes)"}
    blobs_test.go:297: T3 CONTROL PASS: chunk 3 corrupted at the sender before encryption (every chunk authenticates); B reported 2 hash mismatch(es), state stays ACCEPTED, not in agent inbox, nothing in verified store; blob_error: blob hash mismatch: got sha256:3eddf6fa6e66ddf891c0a8e9e80cb63346a49af92daebc1ddced82ead9458b78 (16777216 bytes), want sha256:2e46a43916234a77f94dfc5412c904a662393ad2e8ce68c9eead45b2a382c789 (16777216 bytes)
=== NAME  TestBlobWaitingVisible
    t9_test.go:275: log a {"time":"2026-11-26T18:17:05.05623166-08:00","level":"WARN","msg":"blob waiting","side":"sender","msg_id":"01a21aca-82f2-72a9-8cbe-76e9cdbc7d2b","peer":"b","waiting_s":15,"reason":"b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH"}
    t9_test.go:276: log b {"time":"2026-11-26T18:17:04.448194417-08:00","level":"WARN","msg":"blob waiting","side":"receiver","msg_id":"01a21aca-82f2-72a9-8cbe-76e9cdbc7d2b","peer":"a","waiting_s":15,"reason":"no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s"}
    t9_test.go:277: a2a status on b:
        MSG_ID  PEER  KIND  STATE  ATTEMPTS  RECEIPTS  DEADLINE
        STUCK  01a21aca-82f2-72a9-8cbe-76e9cdbc7d2b from a (incoming): BLOB_WAITING for 15s: no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s
    t9_test.go:278: a2a status on a:
        MSG_ID                                PEER  KIND  STATE         ATTEMPTS  RECEIPTS  DEADLINE
        01a21aca-82f2-72a9-8cbe-76e9cdbc7d2b  b     file  BLOB_WAITING  1         accepted  2026-11-28T02:16:49.138Z
        STUCK  01a21aca-82f2-72a9-8cbe-76e9cdbc7d2b to b: BLOB_WAITING for 15s: b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH
    t9_test.go:279: BLOB_WAITING PASS: with the sender's push disabled and the receiver unable to dial it, B left ACCEPTED for BLOB_WAITING 15.465s after send (age 15s, reason "no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s"); A shows BLOB_WAITING ("b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH"); both logged it; a2a status prints STUCK on both sides
--- PASS: TestBlobWaitingVisible (40.59s)
=== NAME  TestT3File/200MiB
    blobs_test.go:244: T3 PASS: 209715200 bytes, source sha256:898073eaefbbff5ec9f63215ce8ea63b8daaf67af9b439429b474424dcf1fc6b = B store = exported copy; ACCEPTED 02:16:59.931Z, blob verified 02:17:06.916Z, AVAILABLE 02:17:06.916Z (74 samples ACCEPTED mid-transfer, agent inbox never listed it before verify); send->AVAILABLE 7.531s; peak RSS A 17.9 MiB, B 15.7 MiB
--- PASS: TestT3File (0.00s)
    --- PASS: TestT3File/corrupt-control (21.31s)
    --- PASS: TestT3File/200MiB (29.67s)
=== NAME  TestT9OneWayFile/push-receiver-cannot-dial-sender
    t9_test.go:162: log b {"time":"2026-11-26T18:17:09.838211395-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:24159/v1/probe\": dial tcp 127.0.0.1:24159: connect: connection refused"}
    t9_test.go:163: log b {"time":"2026-11-26T18:17:16.998744473-08:00","level":"INFO","msg":"blob push session opened","peer":"a","hash":"sha256:34df56972bafc097ee2c847702896951803ba632f311f2a0626e13855d994ea0","msg_id":"01a21aca-ddec-73b7-9d9f-a3c4d14686b1","committed_offset":26214400,"size":52428800}
    t9_test.go:164: log a {"time":"2026-11-26T18:17:17.573160887-08:00","level":"INFO","msg":"blob push window","peer":"b","hash":"sha256:34df56972bafc097ee2c847702896951803ba632f311f2a0626e13855d994ea0","range_start":26214400,"sent_to":52428800,"receiver_committed":52428800,"done":true}
    t9_test.go:165: T9 PUSH PASS: B cannot dial A (dial 127.0.0.1:24159 -> dial tcp 127.0.0.1:24159: connect: connection refused; B probe refused; modes a=I_DIAL b=THEY_DIAL); 52428800-byte file pushed by A; B killed at committed offset 26214400 (50.0%), resumed at 26214400; AVAILABLE 3.921s after restart; hash sha256:34df56972bafc097ee2c847702896951803ba632f311f2a0626e13855d994ea0 matches; A PUT frame bytes: 30343728 before kill + 26214900 after = 56558628 (1.079x of 52428800); B committed after restart 26214900 + before kill 26214900 (part.json); A all peer-connection bytes in+out over 3 conns: 56732033 (1.082x); A served 0 GETs, B opened 0 outbound connections
=== NAME  TestT2OneWay
    acceptance_test.go:413: log a {"time":"2026-11-26T18:16:25.456308035-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:16:25.561769557-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:16:42.051328918-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:16:50.19970344-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"DUPLEX","to":"THEY_DIAL","reason":"my dials fail (last failure 0s ago); the peer dials me"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:16:50.199637108-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:26504/v1/probe\": dial tcp 127.0.0.1:26504: connect: connection refused"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:17:21.061176027-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
    acceptance_test.go:413: log a {"time":"2026-11-26T18:17:21.071071462-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21aca-879d-77f4-b677-168011c0f190","peer":"b","kind":"msg.text","path":"pull","state":"AVAILABLE","blobs":0}
    acceptance_test.go:415: T2 PASS: seal dial A 127.0.0.1:26504 refused before and after (dial tcp 127.0.0.1:26504: connect: connection refused); A->B ACCEPTED in 64ms (push), DONE 251ms after B ack+complete; B->A in A's inbox 30.776s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE 127ms after A ack+complete
--- PASS: TestT2OneWay (56.21s)
=== NAME  TestT8Indifference
    acceptance_test.go:254: T8 PASS: msg 01a21aca-567c-71a8-9075-bdca6754bcf5 ACCEPTED in 61ms, UNPROCESSED at 1m0.23s (deadline 60s); B state EXPIRED; in-process conns: a in=3 out=4 closed=6 longest=5.0s; b in=4 out=3 closed=6 longest=5.0s; OS cross-check: kernel /proc/net/tcp sampling every 200 ms: 8 conns, longest 4.805s
--- PASS: TestT8Indifference (73.57s)
=== NAME  TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
    t9_test.go:206: T9 PULL PASS: A cannot dial B (dial 127.0.0.1:25081 -> dial tcp 127.0.0.1:25081: connect: connection refused; modes a=THEY_DIAL b=I_DIAL); 209715200-byte file pulled by B with GET; AVAILABLE 34.522s after send; hash sha256:c90fd6d0502f53af8b3a61d556c9b58ba5dc8e22793136a00e3dc2b269781353 matches; A pushed nothing, A opened 0 outbound connections
--- PASS: TestT9OneWayFile (0.00s)
    --- PASS: TestT9OneWayFile/push-receiver-cannot-dial-sender (31.89s)
    --- PASS: TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB (64.97s)
FAIL
FAIL	a2a/test/acceptance	95.066s
FAIL
go test exit status: 1

(The only failing test is TestT5NoThirdParty: no capture was given. The
"a log" and "b log" blocks are the harness printing daemon logs for a failed
test.)

2d. T9 with the 50 MiB push and the resume measurement

These are in 2c, in the "T9 PUSH PASS" line and the three log lines above it:
- B's probe of A refused at the socket;
- B's push session opened after the restart, at committed_offset 26214400;
- A's first push window after the restart started at range_start 26214400.

2e. Negative check: T9 with the PUT route removed

How it was done, the same way as T8's negative check in stage 1:
- In internal/daemon/net.go, the single line
      mux.HandleFunc("PUT /v1/blob/{hash}", n.admit(n.handleBlobPut))
  was replaced, in place, by
      _ = n.handleBlobPut // NEGATIVE CHECK: PUT route removed
- Nothing else changed.
- T9's push case was run, and then the line was restored.
- The grep below shows the route list during the check. The grep filter drops
  the harness's daemon-log dump (lines starting with {"time).

$ grep -n 'NEGATIVE CHECK' internal/daemon/net.go && go test ./test/acceptance -run 'T9/push' -count=1 -v 2>&1 | grep -vE '^\s+\{"time' | tail -25
36:	_ = n.handleBlobPut // NEGATIVE CHECK: PUT route removed
=== RUN   TestT9OneWayFile
=== PAUSE TestT9OneWayFile
=== CONT  TestT9OneWayFile
=== RUN   TestT9OneWayFile/push-receiver-cannot-dial-sender
=== PAUSE TestT9OneWayFile/push-receiver-cannot-dial-sender
=== CONT  TestT9OneWayFile/push-receiver-cannot-dial-sender
    t9_test.go:81: push never reached 50% (last committed 0)
        a2a status on a:
        MSG_ID                                PEER  KIND  STATE         ATTEMPTS  RECEIPTS  DEADLINE
        01a21ac7-8e95-7f41-ba62-90354ea1bf0a  b     file  BLOB_WAITING  1         accepted  2026-11-28T02:13:35.509Z
        STUCK  01a21ac7-8e95-7f41-ba62-90354ea1bf0a to b: BLOB_WAITING for 120s: b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 120s; last push error: PUT /v1/blob/sha256:c430ebc1d3e48248316541524f24cfbb9f140ec27fa572e7a749e292048c80bb: HTTP 405: Method Not Allowed
        a2a status on b:
        MSG_ID  PEER  KIND  STATE  ATTEMPTS  RECEIPTS  DEADLINE
        STUCK  01a21ac7-8e95-7f41-ba62-90354ea1bf0a from a (incoming): BLOB_WAITING for 120s: no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 52428800 bytes here; nothing received for 120s
    harness.go:287: a log:
    harness.go:288: b log:
--- FAIL: TestT9OneWayFile (0.00s)
    --- FAIL: TestT9OneWayFile/push-receiver-cannot-dial-sender (143.39s)
FAIL
FAIL	a2a/test/acceptance	144.374s
FAIL

After the check, the route was restored. This is the route list the full
suite in 2c ran against:

$ grep -n 'blob' internal/daemon/net.go | head -5 && grep -c 'NEGATIVE' internal/daemon/net.go
33:	mux.HandleFunc("POST /v1/blob/session", n.admit(n.handleBlobSession))
34:	mux.HandleFunc("GET /v1/blob/{hash}", n.admit(n.handleBlobGet))
35:	mux.HandleFunc("POST /v1/blob/push", n.admit(n.handleBlobPush))
36:	mux.HandleFunc("PUT /v1/blob/{hash}", n.admit(n.handleBlobPut))
0

A defect found and fixed during this check: an earlier negative run showed
"BLOB_WAITING for 120s" next to "nothing received for 42s". Each failed
attempt was resetting the idle clock:
- on the receiver, opening a push session rewrote part.json;
- on the sender, body bytes handed to the socket counted as movement.
Now only bytes the receiver has committed count as progress: a new
committed_at field in part.json, and the receiver-acknowledged offset on the
sender. The run above, after the fix, shows 120 s on both clocks.


3. What was not implemented
---------------------------

- Nothing has been run on macOS. The field failure has been reproduced and
  fixed on Linux loopback only. The two macOS hosts must be re-run with this
  build on BOTH hosts: the receiver needs the new PUT handler, and the sender
  needs the new push loop.
- Push is chosen only when the sender's mode toward the receiver is exactly
  I_DIAL.
  - In NO_PATH_MEASURED (for example, the sender's own probe of the receiver
    failed once), the sender waits for its next successful probe, which is up
    to 60 s, before it pushes again.
  - The message shows BLOB_WAITING with that reason meanwhile.
- No flow control inside a 10 s PUT window. On an interrupt, the bytes already
  handed to the socket but not yet committed are sent again. Here that was
  4-8 MiB per interruption (1.079 x and 1.144 x on a 50 MiB file).
- The push session key wrap uses the same scheme as the pull session:
  X25519 + HKDF-SHA256 + AES-256-GCM. SPEC 6 does not name the wrap
  algorithm.
- The PUT request signature covers the headers, not the streamed body. The
  body is authenticated chunk by chunk by the session key.
- BLOB_WAITING is detected by a 2-second scan with a fixed 15 s grace. It is
  not configurable, and it does not distinguish "slow but moving" from
  "stuck": a transfer that commits less than one 1 MiB chunk every 15 s will
  flap between ACCEPTED and BLOB_WAITING, logging each change.
- No alert or hook fires on BLOB_WAITING; it appears in logs and in
  `a2a status` only.
- Carried from stage 4 and earlier:
  - the scoped T5 gap (a non-observer third-party dial from an unrecorded
    port passes in scoped mode);
  - no Windows T5/T8 procedure;
  - no blob retention sweeper and no disk-space check;
  - not built: mcp, service adapters, roster derive and failover, log
    rotation, sync long-poll, the multi-host bench.


4. The first thing that would break under real load
---------------------------------------------------

The resume margin on small files over real links.
- On an interrupted push or pull, everything already handed to the socket is
  sent again. That amount is set by socket buffers and round-trip time, not by
  file size.
- On loopback it was 4-8 MiB, which is 8-14% of a 50 MiB file.
- On a LAN or WAN with larger buffers, or several interruptions, a file of a
  few tens of MiB can exceed the 1.2 x budget even though every committed byte
  is sent only once.
- The fix: have the receiver acknowledge commits inside the window (or use
  shorter windows), so the sender stops at a bounded distance ahead of the
  receiver.

Close behind, unchanged from stage 3, and now on both transfer paths: blob
transfers share the node's 4 outbound session slots with messaging, and each
GET or PUT window holds a slot for up to 10 s.
