STAGE 4 REPORT - A2A slice 1, T5 no third party (SPEC 10 T5)
=============================================================

Code: <repo>.

Section 2 has two kinds of output:
- Sections 2a to 2d were produced by me, on this build machine (Linux 6.8,
  linux/amd64, go1.22.2), on 2026-11-26, against the code as it stands now.
- Section 2e is the operator's four packet-capture runs. He ran them as root
  on this same Linux machine. I did not run them; I cannot capture packets
  here.

Nothing in this stage has been run on macOS or Windows.

How T5 works

The capture:
- The build user cannot capture packets ("Operation not permitted"), and no
  privilege was sought.
- The operator runs tcpdump as root on the loopback interface, with the filter
  'tcp or udp' and no host or port restriction. Traffic to ::1, to any other
  127.x address, or to DNS over loopback therefore cannot escape the capture.
- T5 reads that file from the path in A2A_PCAP. The reader is written in pure
  Go and lives in test/acceptance/pcap.go: no cgo, no libpcap, no tshark, no
  external process.
- It reads classic pcap (either byte order, microsecond or nanosecond
  timestamps) and pcapng. Link layers: Ethernet (Linux lo), BSD NULL and LOOP
  (macOS lo0), raw IP, and Linux SLL/SLL2.

The scenario (test/acceptance/t5_test.go), in order:
- It starts the observer: a separate program, test/acceptance/observer,
  standard library only, with no A2A code. It listens on one loopback port and
  logs every connection anyone makes to it.
- The window opens.
- Two daemons start and complete first contact.
- A sends a message to B and B sends one to A; both reach DONE.
- A sends a 1 MiB blob, which becomes AVAILABLE at B.
- Both daemons are killed and the observer is stopped.
- The window closes, and T5 waits 2 s for tcpdump to flush.
- Each daemon logs every peer connection it opens: its own client port and the
  peer listener port. Those log lines are how T5 knows which client ports
  belong to which daemon.

The analysis (test/acceptance/capture.go) takes every distinct 4-tuple in the
capture (per protocol) and classifies it as:
- A2A: one daemon's listener, reached from a client port the OTHER daemon
  recorded dialling exactly that listener, both on 127.0.0.1.
- excluded: outside this run's window; or a daemon's own local API (the CLI or
  the test talking to its own daemon over loopback, never peer traffic).
- FAIL, in every mode, when any of these is true:
  - a daemon listener was reached from a client port no daemon recorded;
  - a daemon dialled its own listener;
  - a recorded daemon client port reached a port that is not the peer's
    listener;
  - a flow that touches a daemon endpoint has a third address (anything but
    127.0.0.1), uses DNS (port 53), is non-TCP, or is not an IP frame;
  - the observer's port appears as an endpoint.
- unrelated (default, "scoped" mode): a flow inside the window that touches no
  daemon listener, no daemon local API, no recorded daemon client port and not
  the observer. Such flows are listed in the table but do not fail.
  - Strict mode is A2A_T5_STRICT=1: every unrelated flow becomes a FAIL,
    prefixed "strict (A2A_T5_STRICT=1):".

T5 also fails when:
- any connection a daemon recorded has no A2A flow in the capture (wrong
  interface, capture started late, or filtered out); this also catches an
  empty capture;
- the observer's own log shows it accepted any connection. This is a separate
  check from the capture analysis.

With A2A_PCAP unset, T5 still runs the full scenario. Then it fails and prints
the exact operator commands for the machine it is running on: interface lo
with -Z root on Linux, lo0 on macOS, and the real module path.

The negative control: A2A_FAULT_THIRD_PARTY=1 together with
A2A_FAULT_THIRD_PARTY_ADDR in a daemon's environment.
- About one second after first contact, that daemon opens one real TCP
  connection to the given address and closes it.
- The dial deliberately bypasses the daemon's connection tracker and records.
- When T5 runs with A2A_FAULT_THIRD_PARTY=1, it points daemon A at the
  observer's port.


1. Which tests pass
-------------------

T5 WITHOUT a capture (A2A_PCAP unset), run by me (section 2c):
- T5 FAILS by design, saying why: "T5 FAIL: no capture to analyse (A2A_PCAP is
  not set)".
- It ran the whole scenario first: a 24.7 s window, messages both ways DONE,
  the 1 MiB blob AVAILABLE, and the observer accepted 0 connections.
- It printed the operator commands.
- It is the only failing test in the package.

T5 WITH a capture, run by the operator as root on this Linux machine
(section 2e):
- RUN 1, clean, scoped: PASS. 5 A2A 4-tuples and 1 unrelated flow
  (127.0.0.53:53).
- RUN 2, injected, scoped: FAIL, as required. It names
  "tcp 127.0.0.1:51014 -> 127.0.0.1:20441: the observer (port 20441, a third
  process running no A2A code) is an endpoint". The observer's own log shows
  it accepted a connection from 127.0.0.1:51014.
- RUN 3, clean, strict: FAIL, on one flow only: the host's resolver DNS
  flow (127.0.0.53:53).
- RUN 4, injected, strict: FAIL, on the resolver DNS flow plus the same two
  observer findings as RUN 2.

Supporting tests, run by me, all PASS (section 2c):
- TestFaultThirdPartyConnects: with the fault armed, daemon A opened a real
  TCP connection (127.0.0.1:33610 -> 127.0.0.1:23687) inside the window. The
  observer accepted it, and it is absent from A's own connection records.
- TestCaptureAnalysisFormatsClean: the same clean hand-built traffic gives the
  same classification in four file formats:
  - pcap, little-endian, microseconds, Ethernet;
  - pcap, big-endian, nanoseconds, Ethernet;
  - pcap with the macOS NULL loopback link layer;
  - pcapng with the NULL link layer.
- TestCaptureAnalysisCatches: each injected fault is reported, naming its
  4-tuple:
  - the observer as an endpoint, in scoped and in strict mode;
  - unrelated flows (strict only);
  - a daemon client port doing DNS to 127.0.0.53;
  - a daemon listener talking to 192.0.2.7;
  - a daemon dialling its own listener;
  - a listener reached by an unrecorded client;
  - a daemon client port reaching a non-peer port;
  - a recorded connection missing from the capture;
  - an empty capture.
- TestCaptureAnalysisScopedChatter: mDNS (5353), 127.0.0.53:53 and a stray
  port 8080 are classed "unrelated" and pass in scoped mode; all three fail in
  strict mode.
- TestCaptureReaderTruncatedTail: a file cut mid-record (as tcpdump -U leaves
  it while writing) yields every complete packet; garbage is rejected.

Stages 1 to 3, run by me in the same run (section 2c): T1, T2, T3 (both
subtests), T4, T6, T7 and T8 all PASS.

Builds, run by me (sections 2a, 2b, 2d), all OK:
- `CGO_ENABLED=0 go build ./...` and `go vet ./...`; gofmt lists nothing;
- the four cross-compiles, build and vet;
- the offline vendored build and vet (empty module cache, GOPROXY=off,
  GOFLAGS=-mod=vendor).


2. Raw command output
---------------------

2a. Build, vet, gofmt (me, this machine)

$ CGO_ENABLED=0 go build ./... ; echo "go build exit status: $?" ; CGO_ENABLED=0 go vet ./... ; echo "go vet exit status: $?" ; gofmt -l . ; echo "gofmt -l exit status: $? (no files listed above means clean)"
go build exit status: 0
go vet exit status: 0
gofmt -l exit status: 0 (no files listed above means clean)

2b. Cross-compiles, build and vet (me, this machine)

$ CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./... && echo "darwin/arm64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./... && echo "darwin/arm64 vet ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build ./... && echo "darwin/amd64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go vet ./... && echo "darwin/amd64 vet ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./... && echo "linux/amd64 build ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./... && echo "linux/amd64 vet ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./... && echo "windows/amd64 build ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./... && echo "windows/amd64 vet ok"
darwin/arm64 build ok
darwin/arm64 vet ok
darwin/amd64 build ok
darwin/amd64 vet ok
linux/amd64 build ok
linux/amd64 vet ok
windows/amd64 build ok
windows/amd64 vet ok

2c. Full acceptance suite, A2A_PCAP unset (me, this machine; unfiltered)

This run includes the hand-built capture tests and the fault-mechanism test.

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
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  17:05:13.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  17:05:24.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  17:05:25.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  17:05:26.000  A2A      a -> b: b's listener, a's recorded client port
--- PASS: TestCaptureAnalysisFormatsClean (0.00s)
=== RUN   TestCaptureAnalysisCatches
    t5_test.go:593: injected synthetic capture, every 4-tuple:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  17:05:13.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  17:05:24.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  17:05:25.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  17:05:26.000  A2A      a -> b: b's listener, a's recorded client port
        5   tcp   127.0.0.1:40050        -> 127.0.0.1:21099             1      1  17:05:28.000  FAIL     the observer (port 21099, a third process running no A2A code) is an endpoint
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
    t5_test.go:595: caught capture missed a recorded A2A connection      -> daemon a recorded connection 127.0.0.1:40002 -> 127.0.0.1:21002 at 17:05:26.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
    t5_test.go:595: caught empty capture                                 -> daemon b recorded connection 127.0.0.1:40001 -> 127.0.0.1:21001 at 17:05:25.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
--- PASS: TestCaptureAnalysisCatches (0.01s)
=== RUN   TestCaptureAnalysisScopedChatter
    t5_test.go:621: scoped mode, host chatter listed and not failed:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  17:05:13.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  17:05:24.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  17:05:25.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  17:05:26.000  A2A      a -> b: b's listener, a's recorded client port
        5   udp   127.0.0.1:5353         <> 127.0.0.1:5353              1      1  17:05:27.000  unrelated non-TCP traffic on loopback inside the window
        6   udp   127.0.0.1:52001        <> 127.0.0.53:53               1      1  17:05:27.000  unrelated third address: only 127.0.0.1 may appear; DNS (port 53)
        7   tcp   127.0.0.1:52002        -> 127.0.0.1:8080              1      1  17:05:27.000  unrelated unclassified: not between the two daemons, not the local API, not a test control dial
    t5_test.go:628: strict mode fails: udp 127.0.0.1:5353 <> 127.0.0.1:5353: strict (A2A_T5_STRICT=1): non-TCP traffic on loopback inside the window
    t5_test.go:628: strict mode fails: udp 127.0.0.1:52001 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
    t5_test.go:628: strict mode fails: tcp 127.0.0.1:52002 -> 127.0.0.1:8080: strict (A2A_T5_STRICT=1): unclassified: not between the two daemons, not the local API, not a test control dial
--- PASS: TestCaptureAnalysisScopedChatter (0.00s)
=== RUN   TestCaptureReaderTruncatedTail
--- PASS: TestCaptureReaderTruncatedTail (0.00s)
=== CONT  TestT1Push
=== CONT  TestT3File
=== RUN   TestT3File/200MiB
=== CONT  TestT5NoThirdParty
=== PAUSE TestT3File/200MiB
=== RUN   TestT3File/corrupt-control
=== CONT  TestFaultThirdPartyConnects
=== CONT  TestT8Indifference
=== CONT  TestT4Resume
=== CONT  TestT2OneWay
=== PAUSE TestT3File/corrupt-control
=== CONT  TestT3File/200MiB
=== CONT  TestT3File/corrupt-control
=== NAME  TestT2OneWay
    acceptance_test.go:315: seal: dial A 127.0.0.1:29666 -> dial tcp 127.0.0.1:29666: connect: connection refused; control: dial B 127.0.0.1:28968 -> connected
=== NAME  TestFaultThirdPartyConnects
    t5_test.go:323: FAULT CONTROL PASS: A opened a real TCP connection 127.0.0.1:33610 -> 127.0.0.1:23687 inside the window; the observer accepted it from 127.0.0.1:33610 at 2026-11-26T17:05:33.8721537Z; A's tracked connections do not include it (only a capture or the far end can see it)
--- PASS: TestFaultThirdPartyConnects (11.78s)
=== CONT  TestT7Unroutable
    acceptance_test.go:177: T7 PASS: send exit=3 in 3ms, outbox rows=0, stderr: a2a send: UNROUTABLE: no direct path between a and b: neither accepts inbound connections; this layer does not relay (SPEC 4, D1)
--- PASS: TestT7Unroutable (0.46s)
=== CONT  TestT6Dedupe
=== NAME  TestT1Push
    acceptance_test.go:107: T1 PASS: msg 01a218d1-ee4e-7713-9e33-bf981efefde7 ACCEPTED in 64ms, DONE 79ms after complete; audit verify (offline): node=a messages=1 receipts_verified=3 failures=0; tampered copy rejected
--- PASS: TestT1Push (18.04s)
=== NAME  TestT5NoThirdParty
    t5_test.go:250: scenario: window 17:05:23.321..17:05:48.062 (24.7s); listeners a=127.0.0.1:22014 b=127.0.0.1:23067; local API a=127.0.0.1:21350 b=127.0.0.1:27542; observer 127.0.0.1:27573; daemon-recorded outbound connections: 4; messages A->B 01a218d2-0273-7453-9d38-d8b819181662, B->A 01a218d2-02d8-7e5b-a228-13b22c41fcc2 (both DONE), 1 MiB blob 01a218d2-054a-7523-a4b7-fb3d7acc0185 (AVAILABLE)
    t5_test.go:256: T5 FAIL: no capture to analyse (A2A_PCAP is not set). The build user cannot capture packets on this machine, so the operator captures as root and T5 analyses the file. The scenario above ran; observer accepted 0 connection(s). Run, ready to paste:
        # 1. Root shell. Capture all TCP and UDP on loopback and leave it running:
        sudo tcpdump -i lo -n -U -s 0 -Z root -w /tmp/a2a-t5.pcap 'tcp or udp'
        # 2. Build user, second shell. Clean run; must PASS:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap go test ./test/acceptance -run 'T5' -count=1 -v
        # 3. Negative control; must FAIL and name the observer 4-tuple:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap A2A_FAULT_THIRD_PARTY=1 go test ./test/acceptance -run 'T5' -count=1 -v
        # 4. Root shell: press Ctrl-C to stop tcpdump, then remove the capture:
        sudo rm -f /tmp/a2a-t5.pcap
    harness.go:285: a log:
          {"time":"2026-11-26T09:05:23.774436429-08:00","level":"INFO","msg":"daemon started","node":"a","version":"0.1.0-slice1","incarnation":"abe55cbe404a3283","listen":"127.0.0.1:22014","api":"127.0.0.1:21350","roster_seq":1,"first_contact_in":"22.06s"}
          {"time":"2026-11-26T09:05:23.837056325-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T09:05:42.035063336-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"inbound","local":"127.0.0.1:22014","remote":"127.0.0.1:39702"}
          {"time":"2026-11-26T09:05:42.035184314-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"inbound","local":"127.0.0.1:22014","remote":"127.0.0.1:39706"}
          {"time":"2026-11-26T09:05:42.036847811-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T09:05:42.036865409-08:00","level":"INFO","msg":"first contact from peer","peer":"b"}
          {"time":"2026-11-26T09:05:42.037429284-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"inbound","local":"127.0.0.1:22014","remote":"127.0.0.1:39702","duration_s":0.002392476,"bytes_in":850,"bytes_out":1490}
          {"time":"2026-11-26T09:05:45.83515486-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"outbound","local":"127.0.0.1:49792","remote":"127.0.0.1:23067"}
          {"time":"2026-11-26T09:05:45.835209995-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"outbound","local":"127.0.0.1:49780","remote":"127.0.0.1:23067"}
          {"time":"2026-11-26T09:05:45.836970394-08:00","level":"INFO","msg":"peer connection closed","conn":4,"dir":"outbound","local":"127.0.0.1:49780","remote":"127.0.0.1:23067","duration_s":0.001771308,"bytes_in":1469,"bytes_out":850}
          {"time":"2026-11-26T09:05:46.115049314-08:00","level":"INFO","msg":"message queued","msg_id":"01a218d2-0273-7453-9d38-d8b819181662","peer":"b","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T09:05:46.182402966-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T09:05:46.266198549-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a218d2-02d8-7e5b-a228-13b22c41fcc2","peer":"b","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T09:05:46.266233326-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T09:05:46.396236374-08:00","level":"INFO","msg":"receipt applied","for":"01a218d2-0273-7453-9d38-d8b819181662","peer":"b","stage":"processed","outcome":""}
          {"time":"2026-11-26T09:05:46.42203989-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T09:05:46.546216001-08:00","level":"INFO","msg":"receipt applied","for":"01a218d2-0273-7453-9d38-d8b819181662","peer":"b","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T09:05:46.626159946-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a218d2-0374-7af7-8bc7-82c0d334c6f2","peer":"b","attempts_seen":2}
          {"time":"2026-11-26T09:05:46.626191103-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":1}
          {"time":"2026-11-26T09:05:46.64422742-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":2}
          {"time":"2026-11-26T09:05:46.826084228-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":1,"received":0}
          {"time":"2026-11-26T09:05:46.826126684-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":0,"acks_received":2,"handed_out":0}
          {"time":"2026-11-26T09:05:46.826433464-08:00","level":"INFO","msg":"blob stored for send","hash":"sha256:96e77ef7f1e11d236783ddd000bf260325ea3fd7895659e11fbe8da861c48e39","size":1048576,"name":"t5-1MiB.bin"}
          {"time":"2026-11-26T09:05:46.844318716-08:00","level":"INFO","msg":"message queued","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","peer":"b","kind":"file","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T09:05:46.902150578-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T09:05:46.902353909-08:00","level":"INFO","msg":"blob session opened","peer":"b","hash":"sha256:96e77ef7f1e11d236783ddd000bf260325ea3fd7895659e11fbe8da861c48e39","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","size":1048576}
          {"time":"2026-11-26T09:05:46.929305935-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:96e77ef7f1e11d236783ddd000bf260325ea3fd7895659e11fbe8da861c48e39","began":"2026-11-26T17:05:46.9266611Z","range_start":0,"end_offset":1048576,"chunks":1,"wire_bytes":1048596,"served_total":1048596,"err":""}
          {"time":"2026-11-26T09:05:46.962186757-08:00","level":"INFO","msg":"peer connection closed","conn":2,"dir":"inbound","local":"127.0.0.1:22014","remote":"127.0.0.1:39706","duration_s":4.926995464,"bytes_in":7084,"bytes_out":1057602}
    harness.go:286: b log:
          {"time":"2026-11-26T09:05:23.882341422-08:00","level":"INFO","msg":"daemon started","node":"b","version":"0.1.0-slice1","incarnation":"2de5610ebaa2fbc3","listen":"127.0.0.1:23067","api":"127.0.0.1:27542","roster_seq":1,"first_contact_in":"18.151s"}
          {"time":"2026-11-26T09:05:23.945921558-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T09:05:42.03501928-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"outbound","local":"127.0.0.1:39702","remote":"127.0.0.1:22014"}
          {"time":"2026-11-26T09:05:42.035167015-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"outbound","local":"127.0.0.1:39706","remote":"127.0.0.1:22014"}
          {"time":"2026-11-26T09:05:42.037321775-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"outbound","local":"127.0.0.1:39702","remote":"127.0.0.1:22014","duration_s":0.002317143,"bytes_in":1466,"bytes_out":850}
          {"time":"2026-11-26T09:05:45.83545921-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"inbound","local":"127.0.0.1:23067","remote":"127.0.0.1:49780"}
          {"time":"2026-11-26T09:05:45.835534563-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"inbound","local":"127.0.0.1:23067","remote":"127.0.0.1:49792"}
          {"time":"2026-11-26T09:05:45.836599269-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T09:05:45.836619667-08:00","level":"INFO","msg":"first contact from peer","peer":"a"}
          {"time":"2026-11-26T09:05:45.837034967-08:00","level":"INFO","msg":"peer connection closed","conn":3,"dir":"inbound","local":"127.0.0.1:23067","remote":"127.0.0.1:49780","duration_s":0.001580927,"bytes_in":850,"bytes_out":1493}
          {"time":"2026-11-26T09:05:46.162558814-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a218d2-0273-7453-9d38-d8b819181662","peer":"a","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T09:05:46.1625914-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T09:05:46.222690553-08:00","level":"INFO","msg":"message queued","msg_id":"01a218d2-02d8-7e5b-a228-13b22c41fcc2","peer":"a","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T09:05:46.282211812-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T09:05:46.442712763-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T09:05:46.524145434-08:00","level":"INFO","msg":"receipt applied","for":"01a218d2-02d8-7e5b-a228-13b22c41fcc2","peer":"a","stage":"processed","outcome":""}
          {"time":"2026-11-26T09:05:46.562262201-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":1}
          {"time":"2026-11-26T09:05:46.690127156-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a218d2-03ca-757f-a5b3-6c06dbe5e8c4","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T09:05:46.732177603-08:00","level":"INFO","msg":"receipt applied","for":"01a218d2-02d8-7e5b-a228-13b22c41fcc2","peer":"a","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T09:05:46.756060594-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":2}
          {"time":"2026-11-26T09:05:46.784219794-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a218d2-03f2-792a-b871-c5c1cbd34544","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T09:05:46.784270049-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":1,"handed_out":0}
          {"time":"2026-11-26T09:05:46.826492029-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":0,"acks_sent":2,"received":0}
          {"time":"2026-11-26T09:05:46.884130199-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","peer":"a","kind":"file","path":"pushed-by-peer","state":"ACCEPTED","blobs":1}
          {"time":"2026-11-26T09:05:46.884180795-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T09:05:46.8844334-08:00","level":"INFO","msg":"blob transfer start","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","peer":"a","hash":"sha256:96e77ef7f1e11d236783ddd000bf260325ea3fd7895659e11fbe8da861c48e39","offset":0,"size":1048576,"wire_bytes_so_far":0}
          {"time":"2026-11-26T09:05:46.962076058-08:00","level":"INFO","msg":"peer connection closed","conn":2,"dir":"outbound","local":"127.0.0.1:39706","remote":"127.0.0.1:22014","duration_s":4.926906533,"bytes_in":1057578,"bytes_out":7084}
          {"time":"2026-11-26T09:05:46.96360925-08:00","level":"INFO","msg":"blob verified","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","peer":"a","hash":"sha256:96e77ef7f1e11d236783ddd000bf260325ea3fd7895659e11fbe8da861c48e39","size":1048576,"wire_bytes":1048596,"sessions":1}
          {"time":"2026-11-26T09:05:46.980054-08:00","level":"INFO","msg":"message available","msg_id":"01a218d2-054a-7523-a4b7-fb3d7acc0185","peer":"a","blobs":1}
--- FAIL: TestT5NoThirdParty (24.77s)
=== NAME  TestT3File/200MiB
    blobs_test.go:242: T3 PASS: 209715200 bytes, source sha256:d98d1149e393722d0b7564511591c6f530ba70b4a847a1014b5897c52da1efdb = B store = exported copy; ACCEPTED 17:05:43.789Z, blob verified 17:05:48.604Z, AVAILABLE 17:05:48.604Z (81 samples ACCEPTED mid-transfer, agent inbox never listed it before verify); send->AVAILABLE 5.588s; peak RSS A 15.7 MiB, B 14.7 MiB
=== NAME  TestT6Dedupe
    acceptance_test.go:151: T6 PASS: msg 01a218d2-2421-779b-9b7b-788b3ec5aa17 response dropped after commit, ACCEPTED in 923ms; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)
--- PASS: TestT6Dedupe (20.13s)
=== NAME  TestT3File/corrupt-control
    blobs_test.go:294: log b {"time":"2026-11-26T09:05:53.856877435-08:00","level":"ERROR","msg":"blob hash mismatch; message stays ACCEPTED, partial deleted, will refetch from zero","msg_id":"01a218d2-1f1e-7582-8302-40e5ebc1e92f","peer":"a","err":"blob hash mismatch: got sha256:50decb26fcae2891c13ea0040629ecbeaeaaffaf25724cd784cdf8d86f58a0ac (16777216 bytes), want sha256:54dce0d672bd898437efaa74c6c10bf1b03906222aca7c16b26c2d60ad71b0b0 (16777216 bytes)"}
    blobs_test.go:295: T3 CONTROL PASS: chunk 3 corrupted at the sender before encryption (every chunk authenticates); B reported 2 hash mismatch(es), state stays ACCEPTED, not in agent inbox, nothing in verified store; blob_error: blob hash mismatch: got sha256:50decb26fcae2891c13ea0040629ecbeaeaaffaf25724cd784cdf8d86f58a0ac (16777216 bytes), want sha256:54dce0d672bd898437efaa74c6c10bf1b03906222aca7c16b26c2d60ad71b0b0 (16777216 bytes)
--- PASS: TestT3File (0.00s)
    --- PASS: TestT3File/200MiB (26.39s)
    --- PASS: TestT3File/corrupt-control (35.78s)
=== NAME  TestT2OneWay
    acceptance_test.go:413: log a {"time":"2026-11-26T09:05:23.833689755-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T09:05:23.9402275-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T09:05:25.124961582-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"NO_PATH_MEASURED","reason":"my dials fail (last failure 0s ago) and no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T09:05:42.230966878-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"NO_PATH_MEASURED","to":"THEY_DIAL","reason":"my dials fail (last failure 17s ago); the peer dials me"}
    acceptance_test.go:413: log b {"time":"2026-11-26T09:05:25.12488381-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:29666/v1/probe\": dial tcp 127.0.0.1:29666: connect: connection refused"}
    acceptance_test.go:413: log b {"time":"2026-11-26T09:06:13.252336312-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
    acceptance_test.go:413: log a {"time":"2026-11-26T09:06:13.27035143-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a218d1-f3d0-71c4-8983-108b2ee9b0b3","peer":"b","kind":"msg.text","path":"pull","state":"AVAILABLE","blobs":0}
    acceptance_test.go:415: T2 PASS: seal dial A 127.0.0.1:29666 refused before and after (dial tcp 127.0.0.1:29666: connect: connection refused); A->B ACCEPTED in 79ms (push), DONE 489ms after B ack+complete; B->A in A's inbox 30.923s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE 280ms after A ack+complete
--- PASS: TestT2OneWay (50.48s)
=== NAME  TestT4Resume
    blobs_test.go:405: log b {"time":"2026-11-26T09:06:12.74787973-08:00","level":"INFO","msg":"blob transfer resume","msg_id":"01a218d1-efc9-7fc8-85eb-609ac7e895b3","peer":"a","hash":"sha256:110c930eee30964525eb579e25a3ece368baf01caff596bf6371330a00ef0e16","offset":104857600,"size":209715200,"wire_bytes_so_far":104859600}
    blobs_test.go:406: log a {"time":"2026-11-26T09:06:14.943026427-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:110c930eee30964525eb579e25a3ece368baf01caff596bf6371330a00ef0e16","began":"2026-11-26T17:06:12.764871004Z","range_start":104857600,"end_offset":209715200,"chunks":100,"wire_bytes":104859600,"served_total":215359478,"err":""}
    blobs_test.go:407: T4 PASS: B killed when committed offset reached 104857600 (50.0%); committed offset at kill 104857600, resumed at 104857600; A /v1/blob frame bytes: 110499878 before kill + 104859600 after restart = 215359478 (1.027x of 209715200); B committed frame bytes: 104859600 (incarnation 1, part.json) + 104859600 (incarnation 2) = 209719200; A all peer-connection bytes in+out over 8 conns: 215687508 (1.028x); final hash sha256:110c930eee30964525eb579e25a3ece368baf01caff596bf6371330a00ef0e16 matches
--- PASS: TestT4Resume (52.41s)
=== NAME  TestT8Indifference
    acceptance_test.go:254: T8 PASS: msg 01a218d1-f35c-7b0e-ae21-65d8b6752f49 ACCEPTED in 75ms, UNPROCESSED at 1m0.553s (deadline 60s); B state EXPIRED; in-process conns: a in=3 out=4 closed=6 longest=5.0s; b in=4 out=3 closed=6 longest=5.0s; OS cross-check: kernel /proc/net/tcp sampling every 200 ms: 8 conns, longest 4.808s
--- PASS: TestT8Indifference (79.61s)
FAIL
FAIL	a2a/test/acceptance	80.283s
FAIL
go test exit status: 1

(The only failing test is TestT5NoThirdParty, for the reason stated in its
output: no capture. The "a log" and "b log" blocks are the harness printing
the daemon logs, which it does for any failed test.)

2d. Offline vendored build and vet (me, this machine)

These ran with an empty module cache (a path that did not exist), the network
proxy off, and the build forced to use vendor/:

$ env CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOMODCACHE=/tmp/a2a-empty-modcache go build ./... ; echo "offline build exit status: $?" ; env CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOMODCACHE=/tmp/a2a-empty-modcache go vet ./... ; echo "offline vet exit status: $?" ; env CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOMODCACHE=/tmp/a2a-empty-modcache go list -deps -f '{{.ImportPath}} {{.Dir}}' ./... | grep '^golang.org/x/'
offline build exit status: 0
offline vet exit status: 0
golang.org/x/crypto/internal/alias <repo>/vendor/golang.org/x/crypto/internal/alias
golang.org/x/crypto/chacha20 <repo>/vendor/golang.org/x/crypto/chacha20
golang.org/x/crypto/internal/poly1305 <repo>/vendor/golang.org/x/crypto/internal/poly1305
golang.org/x/sys/cpu <repo>/vendor/golang.org/x/sys/cpu
golang.org/x/crypto/chacha20poly1305 <repo>/vendor/golang.org/x/crypto/chacha20poly1305

2e. THE FOUR CAPTURE RUNS - run by the OPERATOR, as root, on this Linux
    machine. NOT run by me.

Below is the operator's text exactly as he supplied it to me. The numbered
table rows are an excerpt chosen for readability, not the whole table. The
operator parsed all four full tables himself and accounted for every
4-tuple:

  RUN 1  145 = 5 A2A + 137 local API (70 to b's, 67 to a's) + 2 outside the
               window + 1 host DNS
  RUN 2  244 = 5 A2A + 237 local API (120 b, 117 a) + 1 host DNS + 1 fault
               flow (FAIL, observer endpoint)
  RUN 3  254 = 5 A2A + 248 excluded (125 b's API, 122 a's API, 1 outside the
               window) + 1 host DNS (FAIL under strict)
  RUN 4  191 = 6 A2A + 183 local API (93 b, 90 a) + 1 host DNS (FAIL) + 1
               fault flow (FAIL, observer endpoint)

So in the clean runs nothing is unclassified. Besides A2A, the only flows
are:
- the test's CLI talking to each daemon's local API;
- flows outside the window;
- the host's resolver.
I have not seen the full tables or the capture files myself; these counts
are the operator's.

The capture command, one per run, with its own file:
  tcpdump -i lo -n -U -s 0 -Z root -w /tmp/a2a-t5-N.pcap 'tcp or udp'

The four test invocations, as given in the procedure:
- RUN 1: A2A_PCAP=/tmp/a2a-t5-1-clean-scoped.pcap
- RUN 2: A2A_PCAP=/tmp/a2a-t5-2-injected-scoped.pcap A2A_FAULT_THIRD_PARTY=1
- RUN 3: A2A_PCAP=/tmp/a2a-t5-3-clean-strict.pcap A2A_T5_STRICT=1
- RUN 4: A2A_PCAP=/tmp/a2a-t5-4-injected-strict.pcap A2A_FAULT_THIRD_PARTY=1
  A2A_T5_STRICT=1
Each was followed by:
  go test ./test/acceptance -run 'T5' -count=1 -v

$ go test ./test/acceptance -run 'T5' -count=1 -v    (RUN 1)
    t5_test.go:283: capture /tmp/a2a-t5-1-clean-scoped.pcap: pcap, link type 1, microsecond timestamps; 1530 packets, 145 distinct 4-tuples, 5 A2A, 1 unrelated; mode scoped (default: flows touching no daemon endpoint are 'unrelated', listed, not failed)
        59  tcp   127.0.0.1:40628        -> 127.0.0.1:21491            16     16  17:01:44.390  A2A      a -> b: b's listener, a's recorded client port
        60  tcp   127.0.0.1:40632        -> 127.0.0.1:21491            15     15  17:01:44.390  A2A      a -> b: b's listener, a's recorded client port
        111 udp   127.0.0.1:42501        <> 127.0.0.53:53               4      4  17:01:50.827  unrelated third address: only 127.0.0.1 may appear; DNS (port 53)
        126 tcp   127.0.0.1:48188        -> 127.0.0.1:29219            73     73  17:01:52.648  A2A      b -> a: a's listener, b's recorded client port
        127 tcp   127.0.0.1:48202        -> 127.0.0.1:29219            15     15  17:01:52.648  A2A      b -> a: a's listener, b's recorded client port
        132 tcp   127.0.0.1:42068        -> 127.0.0.1:21491            29     29  17:01:52.992  A2A      a -> b: b's listener, a's recorded client port
    t5_test.go:292: T5 PASS: 5 A2A 4-tuples, each between one daemon's listener and the other daemon's recorded client port on 127.0.0.1; every daemon-recorded connection found in the capture; no daemon endpoint reached a third address or DNS; observer never an endpoint; 1 unrelated flow(s) listed, mode scoped (default: flows touching no daemon endpoint are 'unrelated', listed, not failed)
--- PASS: TestT5NoThirdParty (19.44s)
ok  	a2a/test/acceptance	20.076s

$ go test ./test/acceptance -run 'T5' -count=1 -v    (RUN 2)
    t5_test.go:253: observer accepted a connection from 127.0.0.1:51014 at 2026-11-26T17:02:31.98781568Z
    t5_test.go:283: capture /tmp/a2a-t5-2-injected-scoped.pcap: pcap, link type 1, microsecond timestamps; 2550 packets, 244 distinct 4-tuples, 5 A2A, 1 unrelated; mode scoped (default: flows touching no daemon endpoint are 'unrelated', listed, not failed)
        244 tcp   127.0.0.1:51014        -> 127.0.0.1:20441             7      7  17:02:31.987  FAIL     the observer (port 20441, a third process running no A2A code) is an endpoint
    t5_test.go:290: T5 FAIL: 2 problem(s):
          tcp 127.0.0.1:51014 -> 127.0.0.1:20441: the observer (port 20441, a third process running no A2A code) is an endpoint
          observer accepted a connection from 127.0.0.1:51014 at 2026-11-26T17:02:31.98781568Z
--- FAIL: TestT5NoThirdParty (32.50s)
FAIL	a2a/test/acceptance	33.161s

$ go test ./test/acceptance -run 'T5' -count=1 -v    (RUN 3)
    t5_test.go:283: capture /tmp/a2a-t5-3-clean-strict.pcap: pcap, link type 1, microsecond timestamps; 2624 packets, 254 distinct 4-tuples, 5 A2A, 0 unrelated; mode strict (A2A_T5_STRICT=1: every unexplained flow fails)
        162 udp   127.0.0.1:40984        <> 127.0.0.53:53               2      2  17:03:01.605  FAIL     strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
    t5_test.go:290: T5 FAIL: 1 problem(s):
          udp 127.0.0.1:40984 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
--- FAIL: TestT5NoThirdParty (33.39s)
FAIL	a2a/test/acceptance	33.948s

$ go test ./test/acceptance -run 'T5' -count=1 -v    (RUN 4)
    t5_test.go:253: observer accepted a connection from 127.0.0.1:32952 at 2026-11-26T17:03:42.794874264Z
    t5_test.go:283: capture /tmp/a2a-t5-4-injected-strict.pcap: pcap, link type 1, microsecond timestamps; 2001 packets, 191 distinct 4-tuples, 6 A2A, 0 unrelated; mode strict (A2A_T5_STRICT=1: every unexplained flow fails)
        137 udp   127.0.0.1:55490        <> 127.0.0.53:53               4      4  17:03:37.667  FAIL     strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
        191 tcp   127.0.0.1:32952        -> 127.0.0.1:21214             7      7  17:03:42.794  FAIL     the observer (port 21214, a third process running no A2A code) is an endpoint
    t5_test.go:290: T5 FAIL: 3 problem(s):
          udp 127.0.0.1:55490 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)
          tcp 127.0.0.1:32952 -> 127.0.0.1:21214: the observer (port 21214, a third process running no A2A code) is an endpoint
          observer accepted a connection from 127.0.0.1:32952 at 2026-11-26T17:03:42.794874264Z
--- FAIL: TestT5NoThirdParty (25.66s)
FAIL	a2a/test/acceptance	26.220s

How to read the four runs:
- In strict mode the "unrelated" count is always 0, because strict mode turns
  each such flow into a FAIL instead.
- In RUN 3 and RUN 4, the 127.0.0.53:53 flow is the same kind of flow that RUN
  1 and RUN 2 listed as unrelated.
- RUN 4 fails for exactly the reasons of RUN 2 plus that one resolver flow.
  Strict mode adds no reason for the injected connection itself, because the
  observer rule fails it in both modes.


3. What was not implemented
---------------------------

THE SCOPED GAP

Under the default (scoped) rule, a daemon that dials a third party which is
not the observer is classed "unrelated", and T5 passes. A connection made
outside the daemon's own connection records - which is what a leak would be -
leaves a client port that nothing in the capture ties to the daemon. Unless
its far end is the observer's port, it looks the same as any other process on
the host talking over loopback. Only strict mode (A2A_T5_STRICT=1) catches
it. What the code does with the injected flow (checked in
test/acceptance/capture.go, Analyze):
- Each flow gets exactly one class and one reason. The observer rule is
  tested before the "unclassified" fallback.
- In RUN 2 the fault flow was reported once by the capture analysis
  ("the observer ... is an endpoint"). The second problem line, "observer
  accepted a connection", comes from the observer's own log, which is a
  separate check, not the capture.
- In scoped mode, a flow from a client port no daemon recorded, to a port
  that is neither a daemon endpoint nor the observer, is reclassified
  "unrelated" and does NOT fail. An unrecorded port reaching a non-observer
  port is therefore not caught by default. That is the gap described above.
- What the default mode does catch: a leak whose client port a daemon did
  record (it fails as "client port ... reached port ..., which is not a peer
  listener"), and any leak whose far end is the observer.

Strict mode in turn fails on any host chatter: on this machine it failed
on the resolver flow to 127.0.0.53:53 in both strict runs. Strict therefore
proves T5 only on a host that is quiet for the whole window. Attributing
loopback ports to processes was considered and dropped:
- a snapshot cannot see a connection that has already closed;
- tracing the daemon's system calls would work only on Linux, and T5 is
  judged on macOS.

Other T5 limits:
- A loopback capture sees only loopback. A daemon that reached a third host
  through a physical interface, or sent DNS to an external resolver, would not
  appear in it at all. T5 does not cover those paths.
- The observer is one listening process. It proves only that nobody connected
  to IT during the window. It is not a second vantage point: its view and the
  capture share one kernel and one loopback interface, so it cannot catch
  anything the capture misses. Its value is a far-end witness for the
  negative control, independent of the capture analysis.
- There is no Windows procedure. On Windows, T5 fails and says to run it on
  macOS or Linux.
- Nothing in this stage has been run on macOS.
  - The macOS command T5 prints (interface lo0, no -Z) has never been run.
  - The reader's NULL link layer (what lo0 produces) and its pcapng path have
    been tested only on files I built by hand, never on a real macOS capture.
- The capture analysis uses the daemons' own log lines to know which client
  ports are theirs. A2A flows are therefore attributed by the daemons' own
  records, cross-checked against the capture in both directions: every A2A
  flow must be recorded, and every recorded connection must be in the capture.

Carried from stage 3 and earlier:
- Not built: sender-side blob PUT (a file behind a one-way seal never
  arrives). No blob retention sweeper and no disk-space check.
- Not built: mcp, service adapters, roster derive (SPEC open item 1), roster
  sign --failover and the encrypted Mate key.
- Not built: the fixed-local-disk check, log rotation, the merged multi-node
  fleet view, sync long-poll, roster carriage to peers with no reachable
  listener, the multi-host bench (A2A_BENCH), and the pf rule (stage 2,
  mechanism (a)).
- T8 on Windows is still a stub that fails on purpose.


4. The first thing that would break under real load
---------------------------------------------------

Unchanged from stage 3, and still reasoned from the code rather than
measured. Blob fetches have no concurrency limit of their own, and each GET
holds one of the node's 4 outbound session slots for up to 10 s per response.
With 4 or more large transfers in flight, message pushes and the 60-second
probes queue behind them, and a text message that normally leaves in
milliseconds can wait about 10 s.

New in this stage, in the daemon itself (added so T5 can attribute client
ports): every peer connection now writes two log lines, one when it opens and
one when it closes. A busy node opens a short connection for every probe and every sync,
so a2a.log grows by two lines per connection. Log rotation is still not
built, so on a long-running daemon the log grows without bound.
