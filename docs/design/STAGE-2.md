STAGE 2 REPORT - A2A slice 1, T2 one-way (SPEC 10)
=====================================================

Code: <repo>. All output below was produced on this
build machine: Linux 6.8, linux/amd64, go1.22.2, 2026-11-26. None of it has
been run on macOS or Windows yet.

How inbound to A is blocked: mechanism (b), and it needs no root.
- A's roster entry declares one listen address, https://127.0.0.1:<P>.
- P is a loopback port the test reserves and then closes at once, so nothing
  listens there. A dial to it is refused by the kernel (TCP RST on Linux and
  macOS).
- A's daemon does run a real listener, bound to 127.0.0.1:0. The OS picks the
  port, and it is never written to the roster, a config field or a log. No
  node, B included, holds an address that reaches A.
- The test makes a real TCP dial to A's declared address, before and after the
  traffic, and fails if it ever connects. The same dial to B's listener is the
  control and must connect.
- No configuration flag says "blocked". The pair modes come from B's real
  failed probes and from A never being dialled.


1. Which tests pass
-------------------

All five pass in one run: T2 (new), and T1, T6, T7, T8 from stage 1 (still
green). See section 2 for the raw output.

- T2 one-way: PASS. B to A arrived in A's inbox 30.117 s after B's send (limit
  35 s), as a pull.
- T1 push: PASS.
- T6 dedupe: PASS.
- T7 unroutable: PASS.
- T8 indifference: PASS.

The cross-compiles build and pass go vet for darwin/arm64, darwin/amd64,
linux/amd64 and windows/amd64 (section 2c).

What T2 asserts (test/acceptance/acceptance_test.go, TestT2OneWay):

The seal:
- A dial to A's declared address fails (connection refused), before and after
  the traffic.
- A dial to B's listener succeeds.

The pair modes:
- A reads I_DIAL toward B.
- B reads THEY_DIAL toward A.
- The test waits for both through `a2a peers`, and after the traffic it checks
  that the last "pair mode change" line in each daemon's log ends in exactly
  those modes.

A to B:
- A pushes, and B accepts it; A sees ACCEPTED within 5 s.
- After B acks and completes it, A's copy reaches DONE.

B to A:
- At send time the message is QUEUED, held in B's own outbox.
- It is in A's inbox within 35 s.
- After A acks and completes it, B's copy reaches DONE.

That B to A was a pull and never a push:
- B's audit row says path "pulled-by-peer".
- A's audit row says path "pull".
- B's log has zero sync lines with role "initiator".
- B's own connection record shows zero outbound connections, so B never
  completed a dial to anyone.
- B's log has a "probe failed ... connection refused" line for A.
- B's log has a responder sync line with handed_out 1, and A's log has
  "envelope accepted ... path pull" for that message.

Log evidence. The lines below are from the T2 run in section 2b. They are
copied verbatim from each daemon's log/a2a.log, as printed by the test.
- A is I_DIAL toward B from its first evaluation onwards, because B has never
  dialled A.
- B ends in THEY_DIAL toward A.
- B's earlier modes, I_DIAL and then DUPLEX, came before B's first probe of A.
  Until a node has dial evidence it trusts the roster's listen declaration;
  the first probe is delayed by the random 0-30 s start-up jitter (SPEC 3).
  B had nothing queued for A in that window, so it dialled nothing except
  that probe.

  a {"time":"2026-11-26T08:04:25.986858932-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
  b {"time":"2026-11-26T08:04:55.889263944-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"DUPLEX","to":"THEY_DIAL","reason":"my dials fail (last failure 0s ago); the peer dials me"}
  b {"time":"2026-11-26T08:04:55.889233184-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:42579/v1/probe\": dial tcp 127.0.0.1:42579: connect: connection refused"}
  b {"time":"2026-11-26T08:05:26.255878014-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
  a {"time":"2026-11-26T08:05:26.27002869-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a2189a-50f3-7e84-9134-9901f29485e4","peer":"b","kind":"msg.text","path":"pull"}


2. Raw command output
---------------------

2a. Build, CGO disabled (Linux build machine)

$ CGO_ENABLED=0 go build ./...
exit status: 0

(The command printed nothing. The exit status line was appended by the
wrapper that captured the output.)

2b. Acceptance tests

$ go test ./test/acceptance -run 'T1|T6|T7|T8|T2' -v -count=1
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
=== CONT  TestT1Push
=== CONT  TestT8Indifference
=== CONT  TestT2OneWay
=== CONT  TestT7Unroutable
=== CONT  TestT6Dedupe
=== NAME  TestT2OneWay
    acceptance_test.go:314: seal: dial A 127.0.0.1:42579 -> dial tcp 127.0.0.1:42579: connect: connection refused; control: dial B 127.0.0.1:39579 -> connected
=== NAME  TestT7Unroutable
    acceptance_test.go:174: T7 PASS: send exit=3 in 4ms, outbox rows=0, stderr: a2a send: UNROUTABLE: no direct path between a and b: neither accepts inbound connections; this layer does not relay (SPEC 4, D1)
--- PASS: TestT7Unroutable (0.72s)
=== NAME  TestT6Dedupe
    acceptance_test.go:148: T6 PASS: msg 01a2189a-3007-79f2-809f-e53dd3da772d response dropped after commit, ACCEPTED in 820ms; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)
--- PASS: TestT6Dedupe (23.21s)
=== NAME  TestT1Push
    acceptance_test.go:104: T1 PASS: msg 01a2189a-4f1a-7f6f-9a43-5ad911b2c316 ACCEPTED in 64ms, DONE 61ms after complete; audit verify (offline): node=a messages=1 receipts_verified=3 failures=0; tampered copy rejected
--- PASS: TestT1Push (30.56s)
=== NAME  TestT2OneWay
    acceptance_test.go:412: log a {"time":"2026-11-26T08:04:25.986858932-08:00","level":"INFO","msg":"pair mode change","peer":"b","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:04:26.095071711-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"","to":"I_DIAL","reason":"my dials succeed; no contact from the peer for ever"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:04:45.243375473-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"I_DIAL","to":"DUPLEX","reason":"my dials succeed and the peer dialled me recently"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:04:55.889263944-08:00","level":"INFO","msg":"pair mode change","peer":"a","from":"DUPLEX","to":"THEY_DIAL","reason":"my dials fail (last failure 0s ago); the peer dials me"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:04:55.889233184-08:00","level":"INFO","msg":"probe failed","peer":"a","err":"Post \"https://127.0.0.1:42579/v1/probe\": dial tcp 127.0.0.1:42579: connect: connection refused"}
    acceptance_test.go:412: log b {"time":"2026-11-26T08:05:26.255878014-08:00","level":"INFO","msg":"sync","peer":"a","role":"responder","received":0,"acks_received":0,"handed_out":1}
    acceptance_test.go:412: log a {"time":"2026-11-26T08:05:26.27002869-08:00","level":"INFO","msg":"envelope accepted","msg_id":"01a2189a-50f3-7e84-9134-9901f29485e4","peer":"b","kind":"msg.text","path":"pull"}
    acceptance_test.go:414: T2 PASS: seal dial A 127.0.0.1:42579 refused before and after (dial tcp 127.0.0.1:42579: connect: connection refused); A->B ACCEPTED in 68ms (push), DONE 466ms after B ack+complete; B->A in A's inbox 30.117s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE 130ms after A ack+complete
--- PASS: TestT2OneWay (61.38s)
=== NAME  TestT8Indifference
    acceptance_test.go:251: T8 PASS: msg 01a2189a-02d8-706b-83e3-58dbe8042e0b ACCEPTED in 64ms, UNPROCESSED at 1m0.773s (deadline 60s); B state EXPIRED; in-process conns: a in=3 out=3 closed=4 longest=7.3s; b in=3 out=3 closed=4 longest=7.3s; OS cross-check: kernel /proc/net/tcp sampling every 200 ms: 8 conns, longest 5.005s
--- PASS: TestT8Indifference (71.69s)
PASS
ok  	a2a/test/acceptance	72.140s
exit status: 0

(-count=1 disables Go's test-result cache, so every test really ran. The
final "exit status: 0" line was appended by the wrapper that captured the
output.)

2c. Cross-compiles, build and vet

$ CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./... && echo "darwin/arm64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./... && echo "darwin/arm64 vet ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build ./... && echo "darwin/amd64 build ok" && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go vet ./... && echo "darwin/amd64 vet ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./... && echo "linux/amd64 build ok" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./... && echo "linux/amd64 vet ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./... && echo "windows/amd64 build ok" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./... && echo "windows/amd64 vet ok"
darwin/arm64 build ok
darwin/arm64 vet ok
darwin/amd64 build ok
darwin/amd64 vet ok
linux/amd64 build ok
linux/amd64 vet ok
windows/amd64 build ok
windows/amd64 vet ok


3. What was not implemented
---------------------------

Stage 2:
- Mechanism (a), a pf or other OS firewall rule, is not implemented; T2 uses
  mechanism (b) only.
- There is no multi-host bench (A2A_BENCH). If that variable is set, the tests
  fail and say why.
- Optional long-poll on /v1/sync (DESIGN-v2 4.2) is not implemented. B to A
  therefore costs up to one 30 s sync interval plus up to 1 s of loop tick.
  That is inside the 35 s limit, with about 4 s to spare.
- A node with no dial evidence yet trusts the roster's listen declaration. So
  a peer whose inbound is sealed reads I_DIAL or DUPLEX until the first probe
  fails, which can take up to the 30 s start-up jitter.
  - If that node had queued messages for the sealed peer in that window, it
    would attempt pushes. Each would fail and back off (nothing is lost or
    relayed), and holding would start once the probe failed.
  - T2 sends after the modes have settled, so it does not exercise this
    window.
- Roster carriage through sync, for a peer that has no reachable listener, is
  not implemented. Rosters are fetched only from peers that can be dialled.

Carried from stage 1:
- not built: blobs (T3, T4; stage 3), mcp, service adapters, roster derive
  (SPEC open item 1), roster sign --failover and the encrypted Mate key
- not built: the fixed-local-disk check (only the marker and volume-ID checks
  exist), log rotation, the merged multi-node fleet view, packet capture (T5;
  stage 4)
- T8 on Windows: conntrack_windows.go is a stub that makes T8 fail with "not
  verified on windows". No Windows run has been seen.
- Nothing in this report has been run on macOS. The darwin builds compile and
  vet only. The operator's macOS run is the first execution of T2 there.


4. The first thing that would break under real load
---------------------------------------------------

Outbox scanning. Every per-peer loop runs once a second, and so does the
sweeper. Each of them calls store.ListOut, which copies every outbox row.

Stage 2 adds a second scan. A node in I_DIAL collects every 30 s from each
peer it can dial, and every collection makes the responder call pendingFor,
which scans and copies the whole outbox again.

With thousands of pending rows and tens of peers, that is O(rows x peers)
copying per second, and it fills up first.

Fix: keep a per-peer index of pending rows.

The second limit is the single acceptMu lock. It makes every inbound
envelope, pushed or pulled, commit one at a time.
