STAGE 6 REPORT - the two field defects
======================================

Code: <repo>. All output below was produced by me on
the Linux build machine (Linux 6.8, linux/amd64, go1.22.2), 2026-11-26 local
time / 2026-11-27 UTC. Nothing was run on macOS.

Summary:
- DEFECT 2 (silent hung exchange) is CLOSED. The new test fails on the
  unfixed code with no WARN line at all, and passes on the fixed code. Both
  outputs are in section 2.
- DEFECT 1 (sticky probe failure) is NOT closed, and no code was changed for
  it. The new recovery test PASSES on the unfixed code: the pair returned to
  DUPLEX 51.7 s after the path came back, against a bound of 180 s. So the
  stickiness described is not in A2A's code; the reasons, from the code and
  the evidence, follow. A deliberately injected sticky rule makes the same
  test fail, so the test can detect stickiness.


Evidence lines relied on (EVIDENCE-realhost.txt, quoted verbatim)

  5  b  I_DIAL  UP       4s            0        my dials succeed; no contact from the peer for ever
  9  a  THEY_DIAL  UP       4s            0        my dials fail (last failure 43s ago); the peer dials me
 13  01a21ab4-e3a7-7a8f-a94d-ad4423033f78  b  file      ACCEPTED  1         accepted                    2026-11-28T01:53:12.103Z
 14  01a21ac0-3457-7b8f-b6fe-a75c37d83ac2  b  file      ACCEPTED  1         accepted                    2026-11-28T02:05:33.655Z
 15  01a21ac2-4112-76eb-ad54-76f49bb499de  b  file      ACCEPTED  1         accepted                    2026-11-28T02:07:47.986Z
 19  02:19:08 peer connection opened {'dir': 'outbound'}
 20  02:19:13 peer connection closed {'dir': 'outbound', 'duration_s': 5.002832208}
 21  02:19:39 peer connection opened {'dir': 'outbound'}
 23  02:19:48 peer connection opened {'dir': 'outbound'}
 25  02:20:10 peer connection opened {'dir': 'outbound'}
 27  02:20:41 peer connection opened {'dir': 'outbound'}
 29  02:20:48 peer connection opened {'dir': 'outbound'}
 31  02:21:12 peer connection opened {'dir': 'outbound'}
 35  {"time":"2026-11-27T02:00:08.006459Z","level":"WARN","msg":"sync failed","peer":"b","err":"Post \"https://192.0.2.12:9410/v1/sync\": dial tcp 192.0.2.12:9410: connect: connection refused","failures":7,"retry_in":"1m57.047s"}
 38  {"time":"2026-11-27T02:19:32.803730Z","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://192.0.2.11:9410/v1/probe\": dial tcp 192.0.2.11:9410: connect: no route to host"}
 39  {"time":"2026-11-27T02:20:32.804110Z","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://192.0.2.11:9410/v1/probe\": dial tcp 192.0.2.11:9410: connect: no route to host"}
 44  host-b -> host-a:9410 nc: Connection to 192.0.2.11 port 9410 [tcp/*] succeeded!


DEFECT 1, answered from the code (file:line in the code as it stands now)

Which address does the probe dial, and where does it come from?
- The roster's listen address, nothing else.
- probeLoop runs on a fixed 60 s ticker (internal/daemon/daemon.go:475-483)
  and calls probeOnce (internal/daemon/net.go:254).
- probeOnce calls call (net.go:190), which reads the current roster entry
  (net.go:191) and dials each rn.Listen URL (callOnce, net.go:211-214).
- There is no last-seen source address and no cached peer address.

Is a dial error cached and re-reported with a fresh timestamp?
- No.
- dialFailed (daemon.go:374-378) stamps lastDialFail only when a real dial
  has just failed.
- Every probe makes a new request through call. A success calls dialOK, and
  ICanDial (internal/pairmode/pairmode.go:44-51) is true again as soon as
  lastDialOK is newer than lastDialFail.
- The evidence agrees: host-b's two failures (lines 38-39) are separate
  attempts 60 s apart (02:19:32.80, 02:20:32.80), each with its own error. The
  "43s ago" on line 9 is the age of the latest real failure (02:20:32 seen at
  02:21:16).

Does anything pin the source address or interface, or reuse a stale
transport or pool keyed by an address that changed?
- No.
- The dialer is net.Dialer{Timeout: 5 s} with no LocalAddr and no interface
  binding (net.go:164).
- The http.Transport is cached per peer and rebuilt when the roster's TLS pin
  changes (net.go:155-186). It is keyed by the pin, not by an address.
- A failed dial puts nothing in the idle pool, and idle connections are closed
  after 5 s (IdleConnTimeout, net.go:167), so nothing from an earlier attempt
  survives to the next probe 60 s later.

Why does the daemon's dialer get EHOSTUNREACH while the OS path succeeds?
- The code cannot answer this, and the evidence does not support "a fresh Go
  dialer on the same host succeeds": the file contains nc checks only (lines
  42-45), no Go dialer test.
- "connect: no route to host" is the errno that connect(2) returned to the
  daemon process on a fresh socket, at each probe. nc on the same host, at the
  same moment, succeeded (line 44). The difference is per process, not per
  route.
- Hypothesis, not verified here: macOS Local Network privacy. It is a
  per-process permission on macOS 15 and later, and when it is denied a BSD
  socket connect to a LAN address fails with EHOSTUNREACH. nc started from a
  Terminal that has the permission would succeed. Whether the host-b daemon
  lacks the permission depends on how it was started, which the evidence does
  not show. Section 3 lists what the operator can check.

Why the 30 MiB files stalled
- With the modes shown (a=I_DIAL, b=THEY_DIAL), the stage-5 rule makes host-a
  push. Those modes match what host-b's process can actually do.
- But lines 13-15 show ACCEPTED, not BLOB_WAITING, and each row's deadline
  minus the default 24 h puts its send at 01:53, 02:05 and 02:07 UTC.
- That is before the stage-5 push code was first run here, at 02:09 UTC.
- So, most likely, the hosts were running a build without sender push. That
  build could not deliver a file when the receiver cannot dial the sender,
  which is stage 5's defect, not a wrong-path choice.


DEFECT 2, answered from the code

Which timeout produces the 5.0028 s close?
- exchange.IdleConnTimeout (5 s), on the client transport (net.go:167). It
  closes a keep-alive connection that has sat idle after a COMPLETED request.
- A hung exchange ends at exchange.SessionTimeout (20 s, the client timeout at
  net.go:184), not at 5 s.
- The open times in the evidence fit successful periodic exchanges:
  - 02:19:08, :39, 02:20:10, :41, 02:21:12, about 31 s apart, are host-a's
    I_DIAL sync schedule;
  - 02:19:48 and 02:20:48, 60 s apart, are its probes.
- Each request takes milliseconds; the connection then idles out 5 s later.
- Empty syncs are not logged by design (internal/daemon/sync.go:159 logs only
  when something was sent, acknowledged or received), and successful probes
  are not logged (net.go:254-277).
- So the 14 events are silent SUCCESSES, not hangs.

The real silent failure path (now fixed)
- When a peer accepts the connection and never answers, the exchange fails
  after 20 s with "context deadline exceeded (Client.Timeout exceeded while
  awaiting headers)".
- For a probe, the unfixed code logged that only at INFO ("probe failed",
  net.go:259 now), with no direction and no hang time, and there was no WARN
  at all.
- For a sync, it logged a WARN "sync failed" on EVERY retry (evidence line
  35 shows failures 6 and 7 repeated), with no direction and no hang time.

The fix (internal/daemon/exchangelog.go)
- Every outbound peer exchange is recorded: sync, probe, roster fetch, blob
  session, push session, blob GET stream and blob PUT. call (net.go:203-209),
  fetchBlob (blob.go) and blobPut (blobpush.go) report it.
- The first failure of a (peer, exchange) streak writes one WARN "peer
  exchange failed", with peer, direction, exchange, hung_s (time from the
  start of the exchange to giving up) and err.
- Repeats are counted. A WARN "peer exchange still failing" (failures,
  failing_for_s, last_err) is written at most every 5 minutes.
- The first success writes an INFO "peer exchange recovered" (failures,
  failed_for_s).
- The per-retry "sync failed", "blob fetch failed" and "blob push failed"
  lines are now INFO, with their text unchanged.
- The exact WARN line from the passing test:
  {"time":"2026-11-26T18:30:40.02386866-08:00","level":"WARN","msg":"peer exchange failed","peer":"a","direction":"outbound","exchange":"probe","hung_s":20.001,"err":"Post \"https://127.0.0.1:22895/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}


1. Which tests pass
-------------------

New tests (test/acceptance/stage6_test.go). Both use real daemon processes
over real sockets on 127.0.0.1:

TestPathRecoveryDuplex (defect 1): PASS. It passes on the unfixed code too.
- A's roster entry advertises a port the test controls; A really listens on
  another port.
- Phase 1: the advertised port refuses, B's probe fails with "connection
  refused", and the modes are a=I_DIAL, b=THEY_DIAL.
- Phase 2: the test starts a loopback TCP forwarder from the advertised port
  to A's listener, so the path is back. It then measures the time until both
  sides read DUPLEX.
- Bound: 3 x probe.IntervalSec = 3 x 60 s = 180 s, on the default probe
  schedule. No knob was added.
- Measured: 51.702 s (unfixed code), 59.975 s (fixed code), and 35.452 s
  (fixed code, full suite). All three are at most one probe interval, because
  B's next probe finds the path.
- The test also checks that neither daemon restarted.
- Teeth check: with ICanDial temporarily changed to "a dial failure is
  sticky", the test FAILED with "pair not DUPLEX 3m10s after the path returned
  (bound 3 probe intervals = 3m0s): a=DUPLEX b=THEY_DIAL" (section 2e).

TestHungExchangeWarned (defect 2): FAIL on the unfixed code, PASS on the
fixed code.
- A's advertised port is a "black hole": the test accepts TCP, completes TLS
  with A's own certificate (so B's pin matches), reads the request and never
  answers.
- The test waits for two hung probes from B. It then requires exactly one WARN
  "peer exchange failed" for the probe exchange, with peer=a,
  direction=outbound, hung_s >= 15 and an error naming the client timeout.
- Unfixed: "no WARN "peer exchange failed" for the hung probes on B; WARN
  lines on b:" followed by an empty list. There was no WARN line at all.
- Fixed: exactly 1 WARN for 2 hung probes, hung_s=20.001.

All earlier tests, in the same full run (section 2f), PASS:
- T1, T2, T3 (200 MiB and corrupt-control), T4, T6, T7, T8;
- T9, both subtests;
- TestBlobWaitingVisible, TestFaultThirdPartyConnects;
- the four capture-analysis tests.
T5 fails, as designed, with "no capture to analyse (A2A_PCAP is not set)". It
is the only failing test.

Builds: build, vet, gofmt and the four cross-compiles are all OK, and all unit
tests pass.

No existing assertion was changed. The harness gained one option, DetourA.


2. Raw command output
---------------------

2a. Build, vet, gofmt, cross-compiles (on the final code)

$ grep -c 'TEETH CHECK' internal/pairmode/pairmode.go ; gofmt -l . ; CGO_ENABLED=0 go build ./... ; echo "go build exit status: $?" ; CGO_ENABLED=0 go vet ./... ; echo "go vet exit status: $?" ; gofmt -l . ; echo "gofmt -l exit status: $? (no files listed above means clean)"
0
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
ok  	a2a/internal/blob	0.016s
ok  	a2a/internal/cli	0.007s
ok  	a2a/internal/config	0.005s
ok  	a2a/internal/daemon	1.056s
ok  	a2a/internal/envelope	0.006s
ok  	a2a/internal/exchange	0.006s
ok  	a2a/internal/jcs	0.002s
ok  	a2a/internal/pairmode	0.003s
ok  	a2a/internal/roster	0.065s

2c. Both new tests on the UNFIXED code

This is the code exactly as delivered at the end of stage 5, before
exchangelog.go existed. The grep filter drops the harness's dump of daemon
logs (lines starting with {"time); the empty list after "WARN lines on b:" is
the test's own output. The final "exit status" is grep's.

$ go test ./test/acceptance -run 'PathRecovery|HungExchange' -count=1 -v 2>&1 | grep -vE '^\s+\{"time' ; echo "go test exit status: $?"
=== RUN   TestPathRecoveryDuplex
=== PAUSE TestPathRecoveryDuplex
=== RUN   TestHungExchangeWarned
=== PAUSE TestHungExchangeWarned
=== CONT  TestPathRecoveryDuplex
=== CONT  TestHungExchangeWarned
=== NAME  TestPathRecoveryDuplex
    stage6_test.go:146: log b {"time":"2026-11-26T18:27:04.079896782-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:20657/v1/probe\": dial tcp 127.0.0.1:20657: connect: connection refused"}
    stage6_test.go:147: log b {"time":"2026-11-26T18:28:04.08240383-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"THEY_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:148: log a {"time":"2026-11-26T18:28:04.081924647-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:149: RECOVERY PASS: path to A restored at 02:27:12.554; b reached DUPLEX after 51.702s, a after 51.702s; bound 3 x 60s probe interval = 3m0s; no restart, no command (probe schedule: default 60s)
--- PASS: TestPathRecoveryDuplex (64.79s)
=== NAME  TestHungExchangeWarned
    stage6_test.go:180: no WARN "peer exchange failed" for the hung probes on B; WARN lines on b:
    harness.go:295: a log:
    harness.go:296: b log:
--- FAIL: TestHungExchangeWarned (105.65s)
FAIL
FAIL	a2a/test/acceptance	106.292s
FAIL
go test exit status: 0

2d. Both new tests on the FIXED code

$ go test ./test/acceptance -run 'PathRecovery|HungExchange' -count=1 -v 2>&1 | grep -vE '^\s+\{"time' ; echo "go test exit status: $?"
=== RUN   TestPathRecoveryDuplex
=== PAUSE TestPathRecoveryDuplex
=== RUN   TestHungExchangeWarned
=== PAUSE TestHungExchangeWarned
=== CONT  TestPathRecoveryDuplex
=== CONT  TestHungExchangeWarned
=== NAME  TestPathRecoveryDuplex
    stage6_test.go:146: log b {"time":"2026-11-26T18:30:21.092233287-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:22058/v1/probe\": dial tcp 127.0.0.1:22058: connect: connection refused"}
    stage6_test.go:147: log b {"time":"2026-11-26T18:31:21.09481875-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"THEY_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:148: log a {"time":"2026-11-26T18:31:21.094432309-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:149: RECOVERY PASS: path to A restored at 02:30:21.121; b reached DUPLEX after 59.975s, a after 59.975s; bound 3 x 60s probe interval = 3m0s; no restart, no command (probe schedule: default 60s)
--- PASS: TestPathRecoveryDuplex (88.49s)
=== NAME  TestHungExchangeWarned
    stage6_test.go:200: log b {"time":"2026-11-26T18:30:40.02386866-08:00","level":"WARN","msg":"peer exchange failed","peer":"a","direction":"outbound","exchange":"probe","hung_s":20.001,"err":"Post \"https://127.0.0.1:22895/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:202: log b {"time":"2026-11-26T18:30:40.023880071-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:22895/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:202: log b {"time":"2026-11-26T18:31:40.024833377-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:22895/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:204: HUNG EXCHANGE PASS: B's probe of A hung (TLS done, request never answered) 2 times; exactly 1 WARN for the probe exchange: peer=a direction=outbound hung_s=20.0 err="Post \"https://127.0.0.1:22895/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
--- PASS: TestHungExchangeWarned (107.63s)
PASS
ok  	a2a/test/acceptance	108.667s
go test exit status: 0

2e. Teeth check for the recovery test: a sticky rule injected, then removed

The last line of ICanDial (internal/pairmode/pairmode.go) was temporarily
replaced by
    return false // TEETH CHECK: a dial failure is sticky
and then restored. Section 2a shows grep -c 'TEETH CHECK' = 0 on the final
code.

Run 1 failed in phase 1, before the path was restored: under the sticky rule,
A also stayed failed after one early probe failure of its own. Run 2 failed
at the recovery bound, which is the assertion under test.

Run 1:
$ grep -n 'TEETH CHECK' internal/pairmode/pairmode.go && go test ./test/acceptance -run 'PathRecovery' -count=1 -v 2>&1 | grep -vE '^\s+\{"time' ; echo "go test exit status: $?"
51:	return false // TEETH CHECK: a dial failure is sticky
=== RUN   TestPathRecoveryDuplex
=== PAUSE TestPathRecoveryDuplex
=== CONT  TestPathRecoveryDuplex
    stage6_test.go:101: a: mode toward b = [{Peer:b Mode:NO_PATH_MEASURED LastDialOK:2026-11-27T02:32:49.202Z FirstContact:true}] after 1m10s, want I_DIAL
    harness.go:295: a log:
    harness.go:296: b log:
--- FAIL: TestPathRecoveryDuplex (70.56s)
FAIL
FAIL	a2a/test/acceptance	71.597s
FAIL
go test exit status: 0

Run 2:
$ go test ./test/acceptance -run 'PathRecovery' -count=1 -v 2>&1 | grep -E 'probe failed|stage6_test|--- |^ok|^FAIL' | head -20
    stage6_test.go:127: pair not DUPLEX 3m10s after the path returned (bound 3 probe intervals = 3m0s): a=DUPLEX b=THEY_DIAL
          {"time":"2026-11-26T18:33:43.276614284-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:22941/v1/probe\": dial tcp 127.0.0.1:22941: connect: connection refused"}
--- FAIL: TestPathRecoveryDuplex (212.59s)
FAIL
FAIL	a2a/test/acceptance	213.139s
FAIL

2f. Full acceptance suite on the final code (A2A_PCAP unset), unfiltered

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
=== RUN   TestPathRecoveryDuplex
=== PAUSE TestPathRecoveryDuplex
=== RUN   TestHungExchangeWarned
=== PAUSE TestHungExchangeWarned
=== RUN   TestT5NoThirdParty
=== PAUSE TestT5NoThirdParty
=== RUN   TestFaultThirdPartyConnects
=== PAUSE TestFaultThirdPartyConnects
=== RUN   TestCaptureAnalysisFormatsClean
    t5_test.go:514: clean synthetic capture, every 4-tuple:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:37:07.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:37:18.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:37:19.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:37:20.000  A2A      a -> b: b's listener, a's recorded client port
--- PASS: TestCaptureAnalysisFormatsClean (0.00s)
=== RUN   TestCaptureAnalysisCatches
    t5_test.go:593: injected synthetic capture, every 4-tuple:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:37:07.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:37:18.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:37:19.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:37:20.000  A2A      a -> b: b's listener, a's recorded client port
        5   tcp   127.0.0.1:40050        -> 127.0.0.1:21099             1      1  02:37:22.000  FAIL     the observer (port 21099, a third process running no A2A code) is an endpoint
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
    t5_test.go:595: caught capture missed a recorded A2A connection      -> daemon a recorded connection 127.0.0.1:40002 -> 127.0.0.1:21002 at 02:37:20.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
    t5_test.go:595: caught empty capture                                 -> daemon b recorded connection 127.0.0.1:40001 -> 127.0.0.1:21001 at 02:37:19.000, but the capture has no A2A flow for it (capture not on loopback, started late, or filtered)
--- PASS: TestCaptureAnalysisCatches (0.01s)
=== RUN   TestCaptureAnalysisScopedChatter
    t5_test.go:621: scoped mode, host chatter listed and not failed:
        #   proto client                    server                   pkts in-win  first         class    reason
        1   tcp   127.0.0.1:50000        -> 127.0.0.1:631               1      0  02:37:07.000  excluded outside this run's window
        2   tcp   127.0.0.1:45000        -> 127.0.0.1:21011             2      2  02:37:18.000  excluded local API of a (CLI or test -> its own daemon; never peer traffic)
        3   tcp   127.0.0.1:40001        -> 127.0.0.1:21001             3      3  02:37:19.000  A2A      b -> a: a's listener, b's recorded client port
        4   tcp   127.0.0.1:40002        -> 127.0.0.1:21002             2      2  02:37:20.000  A2A      a -> b: b's listener, a's recorded client port
        5   udp   127.0.0.1:5353         <> 127.0.0.1:5353              1      1  02:37:21.000  unrelated non-TCP traffic on loopback inside the window
        6   udp   127.0.0.1:52001        <> 127.0.0.53:53               1      1  02:37:21.000  unrelated third address: only 127.0.0.1 may appear; DNS (port 53)
        7   tcp   127.0.0.1:52002        -> 127.0.0.1:8080              1      1  02:37:21.000  unrelated unclassified: not between the two daemons, not the local API, not a test control dial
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
=== CONT  TestPathRecoveryDuplex
=== CONT  TestFaultThirdPartyConnects
=== CONT  TestT5NoThirdParty
=== CONT  TestHungExchangeWarned
=== CONT  TestT2OneWay
=== CONT  TestT4Resume
=== CONT  TestT3File
=== RUN   TestT3File/200MiB
=== PAUSE TestT3File/200MiB
=== RUN   TestT3File/corrupt-control
=== PAUSE TestT3File/corrupt-control
=== CONT  TestBlobWaitingVisible
=== NAME  TestT2OneWay
    acceptance_test.go:315: seal: dial A 127.0.0.1:21332 -> dial tcp 127.0.0.1:21332: connect: connection refused; control: dial B 127.0.0.1:28522 -> connected
=== NAME  TestT1Push
    acceptance_test.go:107: T1 PASS: msg 01a21add-7bc6-73cd-b546-809ce22fa399 ACCEPTED in 66ms, DONE 58ms after complete; audit verify (offline): node=a messages=1 receipts_verified=3 failures=0; tampered copy rejected
--- PASS: TestT1Push (14.76s)
=== CONT  TestT9OneWayFile
=== RUN   TestT9OneWayFile/push-receiver-cannot-dial-sender
=== PAUSE TestT9OneWayFile/push-receiver-cannot-dial-sender
=== RUN   TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== PAUSE TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== CONT  TestT7Unroutable
    acceptance_test.go:177: T7 PASS: send exit=3 in 4ms, outbox rows=0, stderr: a2a send: UNROUTABLE: no direct path between a and b: neither accepts inbound connections; this layer does not relay (SPEC 4, D1)
--- PASS: TestT7Unroutable (0.42s)
=== CONT  TestT8Indifference
=== NAME  TestFaultThirdPartyConnects
    t5_test.go:323: FAULT CONTROL PASS: A opened a real TCP connection 127.0.0.1:38216 -> 127.0.0.1:24138 inside the window; the observer accepted it from 127.0.0.1:38216 at 2026-11-27T02:37:34.062809604Z; A's tracked connections do not include it (only a capture or the far end can see it)
--- PASS: TestFaultThirdPartyConnects (19.88s)
=== CONT  TestT6Dedupe
=== NAME  TestT5NoThirdParty
    t5_test.go:250: scenario: window 02:37:17.983..02:37:43.650 (25.7s); listeners a=127.0.0.1:28805 b=127.0.0.1:24095; local API a=127.0.0.1:22066 b=127.0.0.1:24773; observer 127.0.0.1:20833; daemon-recorded outbound connections: 5; messages A->B 01a21add-9c0c-73ee-8ddb-60e3c4b17680, B->A 01a21add-9c59-7e9e-bcef-f258d9df0483 (both DONE), 1 MiB blob 01a21add-9e15-7cba-98e5-02d36d1f02b2 (AVAILABLE)
    t5_test.go:256: T5 FAIL: no capture to analyse (A2A_PCAP is not set). The build user cannot capture packets on this machine, so the operator captures as root and T5 analyses the file. The scenario above ran; observer accepted 0 connection(s). Run, ready to paste:
        # 1. Root shell. Capture all TCP and UDP on loopback and leave it running:
        sudo tcpdump -i lo -n -U -s 0 -Z root -w /tmp/a2a-t5.pcap 'tcp or udp'
        # 2. Build user, second shell. Clean run; must PASS:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap go test ./test/acceptance -run 'T5' -count=1 -v
        # 3. Negative control; must FAIL and name the observer 4-tuple:
        cd <repo> && A2A_PCAP=/tmp/a2a-t5.pcap A2A_FAULT_THIRD_PARTY=1 go test ./test/acceptance -run 'T5' -count=1 -v
        # 4. Root shell: press Ctrl-C to stop tcpdump, then remove the capture:
        sudo rm -f /tmp/a2a-t5.pcap
    harness.go:295: a log:
          {"time":"2026-11-26T18:37:18.433503133-08:00","level":"INFO","msg":"daemon started","node":"a","version":"0.1.0-slice1","incarnation":"79c30a59f5dc872a","listen":"127.0.0.1:28805","api":"127.0.0.1:22066","roster_seq":1,"first_contact_in":"22.277s"}
          {"time":"2026-11-26T18:37:18.479910749-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T18:37:22.548001669-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:35884"}
          {"time":"2026-11-26T18:37:22.548177174-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:35894"}
          {"time":"2026-11-26T18:37:22.549685084-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T18:37:22.549715994-08:00","level":"INFO","msg":"first contact from peer","peer":"b"}
          {"time":"2026-11-26T18:37:22.550505606-08:00","level":"INFO","msg":"peer connection closed","conn":2,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:35894","duration_s":0.002328472,"bytes_in":883,"bytes_out":1302}
          {"time":"2026-11-26T18:37:27.550085731-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:35884","duration_s":5.002107153,"bytes_in":826,"bytes_out":1490}
          {"time":"2026-11-26T18:37:40.7122703-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"outbound","local":"127.0.0.1:58736","remote":"127.0.0.1:24095"}
          {"time":"2026-11-26T18:37:40.71228426-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"outbound","local":"127.0.0.1:58746","remote":"127.0.0.1:24095"}
          {"time":"2026-11-26T18:37:40.713737648-08:00","level":"INFO","msg":"peer connection closed","conn":3,"dir":"outbound","local":"127.0.0.1:58736","remote":"127.0.0.1:24095","duration_s":0.001468019,"bytes_in":1468,"bytes_out":850}
          {"time":"2026-11-26T18:37:40.759493297-08:00","level":"INFO","msg":"message queued","msg_id":"01a21add-9c0c-73ee-8ddb-60e3c4b17680","peer":"b","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:37:40.790777971-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:37:40.858986739-08:00","level":"INFO","msg":"peer connection opened","conn":5,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:40580"}
          {"time":"2026-11-26T18:37:40.876198048-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21add-9c59-7e9e-bcef-f258d9df0483","peer":"b","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T18:37:40.876219948-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:37:40.994895531-08:00","level":"INFO","msg":"receipt applied","for":"01a21add-9c0c-73ee-8ddb-60e3c4b17680","peer":"b","stage":"processed","outcome":""}
          {"time":"2026-11-26T18:37:41.006829869-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:37:41.102872388-08:00","level":"INFO","msg":"receipt applied","for":"01a21add-9c0c-73ee-8ddb-60e3c4b17680","peer":"b","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T18:37:41.146899762-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":1,"acks_received":0,"handed_out":2}
          {"time":"2026-11-26T18:37:41.184841753-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21add-9cdf-7a06-b070-ed09baedc344","peer":"b","attempts_seen":2}
          {"time":"2026-11-26T18:37:41.184861504-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":1}
          {"time":"2026-11-26T18:37:41.269077318-08:00","level":"INFO","msg":"blob stored for send","hash":"sha256:6663bbd31cd92af5cb3cf0fa90bbe2985c51afb228978925e6aac097aa1df974","size":1048576,"name":"t5-1MiB.bin"}
          {"time":"2026-11-26T18:37:41.276743612-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":1,"received":0}
          {"time":"2026-11-26T18:37:41.276768233-08:00","level":"INFO","msg":"sync","peer":"b","role":"responder","received":0,"acks_received":2,"handed_out":0}
          {"time":"2026-11-26T18:37:41.284811717-08:00","level":"INFO","msg":"message queued","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","peer":"b","kind":"file","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:37:41.312825804-08:00","level":"INFO","msg":"sync","peer":"b","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:37:42.548492345-08:00","level":"INFO","msg":"blob session opened","peer":"b","hash":"sha256:6663bbd31cd92af5cb3cf0fa90bbe2985c51afb228978925e6aac097aa1df974","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","size":1048576}
          {"time":"2026-11-26T18:37:42.574529549-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:6663bbd31cd92af5cb3cf0fa90bbe2985c51afb228978925e6aac097aa1df974","began":"2026-11-27T02:37:42.570781069Z","range_start":0,"end_offset":1048576,"chunks":1,"wire_bytes":1048596,"served_total":1048596,"err":""}
          {"time":"2026-11-26T18:37:42.595194319-08:00","level":"INFO","msg":"peer connection closed","conn":5,"dir":"inbound","local":"127.0.0.1:28805","remote":"127.0.0.1:40580","duration_s":1.73620901,"bytes_in":6520,"bytes_out":1057047}
    harness.go:296: b log:
          {"time":"2026-11-26T18:37:18.524047155-08:00","level":"INFO","msg":"daemon started","node":"b","version":"0.1.0-slice1","incarnation":"0c6d3286fa7ec8ec","listen":"127.0.0.1:24095","api":"127.0.0.1:24773","roster_seq":1,"first_contact_in":"4.022s"}
          {"time":"2026-11-26T18:37:18.587381222-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
          {"time":"2026-11-26T18:37:22.547921337-08:00","level":"INFO","msg":"peer connection opened","conn":1,"dir":"outbound","local":"127.0.0.1:35884","remote":"127.0.0.1:28805"}
          {"time":"2026-11-26T18:37:22.54804357-08:00","level":"INFO","msg":"peer connection opened","conn":2,"dir":"outbound","local":"127.0.0.1:35894","remote":"127.0.0.1:28805"}
          {"time":"2026-11-26T18:37:22.550434714-08:00","level":"INFO","msg":"peer connection closed","conn":2,"dir":"outbound","local":"127.0.0.1:35894","remote":"127.0.0.1:28805","duration_s":0.002396564,"bytes_in":1278,"bytes_out":883}
          {"time":"2026-11-26T18:37:27.550203174-08:00","level":"INFO","msg":"peer connection closed","conn":1,"dir":"outbound","local":"127.0.0.1:35884","remote":"127.0.0.1:28805","duration_s":5.002286588,"bytes_in":1490,"bytes_out":850}
          {"time":"2026-11-26T18:37:40.71228801-08:00","level":"INFO","msg":"peer connection opened","conn":3,"dir":"inbound","local":"127.0.0.1:24095","remote":"127.0.0.1:58736"}
          {"time":"2026-11-26T18:37:40.712362792-08:00","level":"INFO","msg":"peer connection opened","conn":4,"dir":"inbound","local":"127.0.0.1:24095","remote":"127.0.0.1:58746"}
          {"time":"2026-11-26T18:37:40.71343244-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
          {"time":"2026-11-26T18:37:40.71344926-08:00","level":"INFO","msg":"first contact from peer","peer":"a"}
          {"time":"2026-11-26T18:37:40.71379663-08:00","level":"INFO","msg":"peer connection closed","conn":3,"dir":"inbound","local":"127.0.0.1:24095","remote":"127.0.0.1:58736","duration_s":0.00151615,"bytes_in":850,"bytes_out":1492}
          {"time":"2026-11-26T18:37:40.778842253-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21add-9c0c-73ee-8ddb-60e3c4b17680","peer":"a","kind":"msg.text","path":"pushed-by-peer","state":"AVAILABLE","blobs":0}
          {"time":"2026-11-26T18:37:40.778864594-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:37:40.84288236-08:00","level":"INFO","msg":"message queued","msg_id":"01a21add-9c59-7e9e-bcef-f258d9df0483","peer":"a","kind":"msg.text","state":"QUEUED","mode":"DUPLEX"}
          {"time":"2026-11-26T18:37:40.858982749-08:00","level":"INFO","msg":"peer connection opened","conn":5,"dir":"outbound","local":"127.0.0.1:40580","remote":"127.0.0.1:28805"}
          {"time":"2026-11-26T18:37:40.892822281-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:37:41.026977687-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":0}
          {"time":"2026-11-26T18:37:41.089124493-08:00","level":"INFO","msg":"receipt applied","for":"01a21add-9c59-7e9e-bcef-f258d9df0483","peer":"a","stage":"processed","outcome":""}
          {"time":"2026-11-26T18:37:41.128983984-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":1}
          {"time":"2026-11-26T18:37:41.190888604-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21add-9d1d-7c25-9ee1-11e463f446b5","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T18:37:41.212904721-08:00","level":"INFO","msg":"receipt applied","for":"01a21add-9c59-7e9e-bcef-f258d9df0483","peer":"a","stage":"outcome","outcome":"done"}
          {"time":"2026-11-26T18:37:41.22671796-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":1,"acks_sent":0,"received":2}
          {"time":"2026-11-26T18:37:41.248927291-08:00","level":"INFO","msg":"redelivery answered from dedupe","msg_id":"01a21add-9d3f-7b86-9541-69c364b7d285","peer":"a","attempts_seen":2}
          {"time":"2026-11-26T18:37:41.248952712-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":1,"handed_out":0}
          {"time":"2026-11-26T18:37:41.277136683-08:00","level":"INFO","msg":"sync","peer":"a","role":"initiator","sent":0,"acks_sent":2,"received":0}
          {"time":"2026-11-26T18:37:41.302748255-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","peer":"a","kind":"file","path":"pushed-by-peer","state":"ACCEPTED","blobs":1}
          {"time":"2026-11-26T18:37:41.302771116-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":1,"acks_received":0,"handed_out":0}
          {"time":"2026-11-26T18:37:42.547750086-08:00","level":"INFO","msg":"blob transfer start","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","peer":"a","hash":"sha256:6663bbd31cd92af5cb3cf0fa90bbe2985c51afb228978925e6aac097aa1df974","offset":0,"size":1048576,"wire_bytes_so_far":0}
          {"time":"2026-11-26T18:37:42.595140998-08:00","level":"INFO","msg":"peer connection closed","conn":5,"dir":"outbound","local":"127.0.0.1:40580","remote":"127.0.0.1:28805","duration_s":1.736154359,"bytes_in":1057023,"bytes_out":6520}
          {"time":"2026-11-26T18:37:42.596442573-08:00","level":"INFO","msg":"blob verified","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","peer":"a","hash":"sha256:6663bbd31cd92af5cb3cf0fa90bbe2985c51afb228978925e6aac097aa1df974","size":1048576,"wire_bytes":1048596,"sessions":1,"via":"pull"}
          {"time":"2026-11-26T18:37:42.605084943-08:00","level":"INFO","msg":"message available","msg_id":"01a21add-9e15-7cba-98e5-02d36d1f02b2","peer":"a"}
--- FAIL: TestT5NoThirdParty (25.69s)
=== CONT  TestT3File/200MiB
=== NAME  TestT2OneWay
    acceptance_test.go:413: log a {"time":"2026-11-26T18:37:18.465833014-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:37:18.574954781-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:37:20.667986043-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:37:23.259710114-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"DUPLEX","to":"THEY_DIAL","reason":"my dials fail (last failure 0s ago); the peer dials me"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:37:23.259700153-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:21332/v1/probe\": dial tcp 127.0.0.1:21332: connect: connection refused"}
    acceptance_test.go:413: log b {"time":"2026-11-26T18:37:53.681532537-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
    acceptance_test.go:413: log a {"time":"2026-11-26T18:37:53.699573418-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a21add-58af-7098-832a-919de7752f86","peer":"b","kind":"msg.text","path":"pull","state":"AVAILABLE","blobs":0}
    acceptance_test.go:415: T2 PASS: seal dial A 127.0.0.1:21332 refused before and after (dial tcp 127.0.0.1:21332: connect: connection refused); A->B ACCEPTED in 63ms (push), DONE 394ms after B ack+complete; B->A in A's inbox 30.233s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE 210ms after A ack+complete
--- PASS: TestT2OneWay (36.18s)
=== CONT  TestT3File/corrupt-control
=== NAME  TestT3File/200MiB
    blobs_test.go:244: T3 PASS: 209715200 bytes, source sha256:7249ef52ba6fecdfbb9513c287b24424e467e9406207d6986b729b64e2fd8569 = B store = exported copy; ACCEPTED 02:37:50.254Z, blob verified 02:37:55.057Z, AVAILABLE 02:37:55.057Z (77 samples ACCEPTED mid-transfer, agent inbox never listed it before verify); send->AVAILABLE 5.49s; peak RSS A 16.5 MiB, B 15.6 MiB
=== CONT  TestT9OneWayFile/push-receiver-cannot-dial-sender
=== NAME  TestBlobWaitingVisible
    t9_test.go:275: log a {"time":"2026-11-26T18:38:00.393293726-08:00","level":"WARN","msg":"blob waiting","side":"sender","msg_id":"01a21add-aaec-773b-9e75-dd09c331cf75","peer":"b","waiting_s":15,"reason":"b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH"}
    t9_test.go:276: log b {"time":"2026-11-26T18:37:59.768686587-08:00","level":"WARN","msg":"blob waiting","side":"receiver","msg_id":"01a21add-aaec-773b-9e75-dd09c331cf75","peer":"a","waiting_s":15,"reason":"no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s"}
    t9_test.go:277: a2a status on b:
        MSG_ID  PEER  KIND  STATE  ATTEMPTS  RECEIPTS  DEADLINE
        STUCK  01a21add-aaec-773b-9e75-dd09c331cf75 from a (incoming): BLOB_WAITING for 15s: no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s
    t9_test.go:278: a2a status on a:
        MSG_ID                                PEER  KIND  STATE         ATTEMPTS  RECEIPTS  DEADLINE
        01a21add-aaec-773b-9e75-dd09c331cf75  b     file  BLOB_WAITING  1         accepted  2026-11-28T02:37:44.555Z
        STUCK  01a21add-aaec-773b-9e75-dd09c331cf75 to b: BLOB_WAITING for 15s: b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH
    t9_test.go:279: BLOB_WAITING PASS: with the sender's push disabled and the receiver unable to dial it, B left ACCEPTED for BLOB_WAITING 15.422s after send (age 15s, reason "no blob here yet: this node cannot dial a (mode THEY_DIAL), so a must push it; 0 of 4194304 bytes here; nothing received for 15s"); A shows BLOB_WAITING ("b cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for 15s; pushing is disabled by test fault A2A_FAULT_NO_BLOB_PUSH"); both logged it; a2a status prints STUCK on both sides
--- PASS: TestBlobWaitingVisible (42.56s)
=== CONT  TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
=== NAME  TestT6Dedupe
    acceptance_test.go:151: T6 PASS: msg 01a21add-e73f-7868-8337-3cb8b799f29f response dropped after commit, ACCEPTED in 1.821s; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)
--- PASS: TestT6Dedupe (24.00s)
=== NAME  TestT9OneWayFile/push-receiver-cannot-dial-sender
    t9_test.go:162: log b {"time":"2026-11-26T18:38:00.183802221-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:20186/v1/probe\": dial tcp 127.0.0.1:20186: connect: connection refused"}
    t9_test.go:163: log b {"time":"2026-11-26T18:38:10.495833664-08:00","level":"INFO","msg":"blob push session opened","peer":"a","hash":"sha256:ae20ef0b9eba81b890a13f14b9486c85fe8f83d6a6f70faff3f6dfb00d9cd228","msg_id":"01a21add-fa88-78f7-b2ac-a55499063ad7","committed_offset":26214400,"size":52428800}
    t9_test.go:164: log a {"time":"2026-11-26T18:38:11.086419495-08:00","level":"INFO","msg":"blob push window","peer":"b","hash":"sha256:ae20ef0b9eba81b890a13f14b9486c85fe8f83d6a6f70faff3f6dfb00d9cd228","range_start":26214400,"sent_to":52428800,"receiver_committed":52428800,"done":true}
    t9_test.go:165: T9 PUSH PASS: B cannot dial A (dial 127.0.0.1:20186 -> dial tcp 127.0.0.1:20186: connect: connection refused; B probe refused; modes a=I_DIAL b=THEY_DIAL); 52428800-byte file pushed by A; B killed at committed offset 26214400 (50.0%), resumed at 26214400; AVAILABLE 3.912s after restart; hash sha256:ae20ef0b9eba81b890a13f14b9486c85fe8f83d6a6f70faff3f6dfb00d9cd228 matches; A PUT frame bytes: 36012712 before kill + 26214900 after = 62227612 (1.187x of 52428800); B committed after restart 26214900 + before kill 26214900 (part.json); A all peer-connection bytes in+out over 3 conns: 62421746 (1.191x); A served 0 GETs, B opened 0 outbound connections
=== NAME  TestT4Resume
    blobs_test.go:407: log b {"time":"2026-11-26T18:38:14.240811758-08:00","level":"INFO","msg":"blob transfer resume","msg_id":"01a21add-a616-78cd-8176-a12fa97aa683","peer":"a","hash":"sha256:61b2584902f7c43ac7e75ac3e4728c6aec346e51ecfdcd293b4b467de9220ab1","offset":104857600,"size":209715200,"wire_bytes_so_far":104859600}
    blobs_test.go:408: log a {"time":"2026-11-26T18:38:17.313506445-08:00","level":"INFO","msg":"blob served","peer":"b","hash":"sha256:61b2584902f7c43ac7e75ac3e4728c6aec346e51ecfdcd293b4b467de9220ab1","began":"2026-11-27T02:38:14.251149514Z","range_start":104857600,"end_offset":209715200,"chunks":100,"wire_bytes":104859600,"served_total":215375862,"err":""}
    blobs_test.go:409: T4 PASS: B killed when committed offset reached 104857600 (50.0%); committed offset at kill 104857600, resumed at 104857600; A /v1/blob frame bytes: 110516262 before kill + 104859600 after restart = 215375862 (1.027x of 209715200); B committed frame bytes: 104859600 (incarnation 1, part.json) + 104859600 (incarnation 2) = 209719200; A all peer-connection bytes in+out over 7 conns: 215707811 (1.029x); final hash sha256:61b2584902f7c43ac7e75ac3e4728c6aec346e51ecfdcd293b4b467de9220ab1 matches
--- PASS: TestT4Resume (60.01s)
=== NAME  TestT3File/corrupt-control
    blobs_test.go:296: log b {"time":"2026-11-26T18:38:13.584875523-08:00","level":"ERROR","msg":"blob hash mismatch; message not AVAILABLE, partial deleted, will transfer again from zero","msg_id":"01a21ade-13c9-7030-910c-69b17b1fda55","peer":"a","via":"pull","err":"blob hash mismatch: got sha256:cd2cc5230dd3c3d5351e8027d0cb71df226ae71b848f286194c3389e58a92705 (16777216 bytes), want sha256:aac2ddb4ee52aca51d348a3a015293eddb9689f08a33a41424925bb5bf941994 (16777216 bytes)"}
    blobs_test.go:297: T3 CONTROL PASS: chunk 3 corrupted at the sender before encryption (every chunk authenticates); B reported 2 hash mismatch(es), state stays ACCEPTED, not in agent inbox, nothing in verified store; blob_error: blob hash mismatch: got sha256:cd2cc5230dd3c3d5351e8027d0cb71df226ae71b848f286194c3389e58a92705 (16777216 bytes), want sha256:aac2ddb4ee52aca51d348a3a015293eddb9689f08a33a41424925bb5bf941994 (16777216 bytes)
--- PASS: TestT3File (0.00s)
    --- PASS: TestT3File/200MiB (12.10s)
    --- PASS: TestT3File/corrupt-control (24.61s)
=== NAME  TestPathRecoveryDuplex
    stage6_test.go:146: log b {"time":"2026-11-26T18:37:23.142716666-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:27388/v1/probe\": dial tcp 127.0.0.1:27388: connect: connection refused"}
    stage6_test.go:147: log b {"time":"2026-11-26T18:38:23.14446561-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"THEY_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:148: log a {"time":"2026-11-26T18:38:23.14408893-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    stage6_test.go:149: RECOVERY PASS: path to A restored at 02:37:47.804; b reached DUPLEX after 35.452s, a after 35.452s; bound 3 x 60s probe interval = 3m0s; no restart, no command (probe schedule: default 60s)
--- PASS: TestPathRecoveryDuplex (65.31s)
=== NAME  TestT8Indifference
    acceptance_test.go:254: T8 PASS: msg 01a21add-b02e-77fb-a03d-6da415c467f0 ACCEPTED in 84ms, UNPROCESSED at 1m0.511s (deadline 60s); B state EXPIRED; in-process conns: a in=3 out=3 closed=4 longest=5.4s; b in=3 out=3 closed=4 longest=5.4s; OS cross-check: kernel /proc/net/tcp sampling every 200 ms: 8 conns, longest 5.008s
--- PASS: TestT8Indifference (73.38s)
=== NAME  TestHungExchangeWarned
    stage6_test.go:200: log b {"time":"2026-11-26T18:37:49.710966813-08:00","level":"WARN","msg":"peer exchange failed","peer":"a","direction":"outbound","exchange":"probe","hung_s":20.001,"err":"Post \"https://127.0.0.1:21514/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:202: log b {"time":"2026-11-26T18:37:49.710977063-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:21514/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:202: log b {"time":"2026-11-26T18:38:49.711272682-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:21514/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}
    stage6_test.go:204: HUNG EXCHANGE PASS: B's probe of A hung (TLS done, request never answered) 2 times; exactly 1 WARN for the probe exchange: peer=a direction=outbound hung_s=20.0 err="Post \"https://127.0.0.1:21514/v1/probe\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
--- PASS: TestHungExchangeWarned (92.68s)
=== NAME  TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB
    t9_test.go:206: T9 PULL PASS: A cannot dial B (dial 127.0.0.1:29303 -> dial tcp 127.0.0.1:29303: connect: connection refused; modes a=THEY_DIAL b=I_DIAL); 209715200-byte file pulled by B with GET; AVAILABLE 34.812s after send; hash sha256:68487a2788af3aeeea94f8914eda3cec6c9e8e150a198da14a8024e9f48a377b matches; A pushed nothing, A opened 0 outbound connections
--- PASS: TestT9OneWayFile (0.00s)
    --- PASS: TestT9OneWayFile/push-receiver-cannot-dial-sender (15.42s)
    --- PASS: TestT9OneWayFile/pull-sender-cannot-dial-receiver-200MiB (66.74s)
FAIL
FAIL	a2a/test/acceptance	109.942s
FAIL
go test exit status: 1

(The only failing test is TestT5NoThirdParty: no capture was given. The
"a log" and "b log" blocks are the harness printing daemon logs for a failed
test.)


3. What was not implemented
---------------------------

- DEFECT 1 IS NOT FIXED, because no defect was found in the code.
  - Nothing in A2A caches the probe error, pins an address or interface, or
    reuses a stale pool. The recovery test passes on the code as it was.
  - The field symptom is the daemon process on host-b getting EHOSTUNREACH
    from the kernel on every probe, while nc succeeds.
  - Not verified, and not testable here (no macOS, no LAN). Checks the
    operator can make on host-b:
    a. System Settings > Privacy & Security > Local Network: is the a2a
       binary or its parent app listed and enabled?
    b. Run nc from the same context as the daemon (the same launchd job or the
       same parent process), not from Terminal.
    c. Run the daemon as a system LaunchDaemon, as SPEC 9 specifies, and see
       whether the EHOSTUNREACH stops.
  - A2A does not detect this case or hint at it. A useful addition would be a
    reason text that names "no route to host while the peer reaches us" as a
    likely per-process OS block; it is not built.
- Inbound-side give-ups are still silent. When this node's listener gives up
  on a peer that connected and then hung (ReadHeaderTimeout 10 s, ReadTimeout
  20 s), net/http closes the connection, and the server's ErrorLog is
  discarded (net.go:46). The new WARN covers outbound exchanges only. The
  peer's own side logs its failure, but this side does not.
- The INFO "probe failed" line is still written for every failed probe, once
  per minute, verbatim. T2, T9 and the new tests rely on it as socket-level
  evidence, so it was kept. Only the WARN is once per streak.
- Recovery depends on the probe. In THEY_DIAL a node does not sync, so it
  rediscovers a returned path only at its next probe, which is up to one
  probe interval (60 s). The bound of 3 intervals was met with about one
  interval to spare. There is no faster path, by design: no early retries.
- The 5-minute "peer exchange still failing" summary and the "peer exchange
  recovered" line are not exercised by a test.
- Nothing was run on macOS.


4. The first thing that would break under real load
---------------------------------------------------

T9's resume budget.
- In this run, the push resume measured 1.187 x the file (A socket bytes
  1.191 x), against a limit of 1.2 x.
- Earlier runs measured 1.079 x and 1.144 x.
- The overhead is the data already in the socket when the receiver dies,
  sent again after the resume. It depends on socket buffers and timing, not on
  file size.
- On a busy host or a LAN with larger buffers, a 50 MiB resume will exceed
  1.2 x, and T9 will fail.
- The fix is the one named in stage 5: the receiver acknowledges commits
  inside the push window, so the sender stays a bounded distance ahead.
- It is not built.

Behind it: blob transfers share the node's 4 outbound session slots with
messaging, unchanged from stage 5.
