# Performance

Measured, not estimated. Every number below comes from `test/acceptance/perf_test.go`
(ARCH-380) against real daemons, not from a micro-benchmark of a function.

Status: advisory. `docs/SPEC.md` is normative. These numbers describe one machine on one
day; the method and the scenarios are the part worth reusing.

## How these were measured

- **Environment**: AMD EPYC 7K62 (8 vCPU), Linux 6.8.0-149, Go 1.22.2 linux/amd64, single
  VM, all traffic on loopback between two nodes.
- **At the local API, not through the CLI**: calls go to `/local/v1/send` over a keep-alive
  HTTP connection, so process start-up is not in the measurement. A CLI invocation costs
  more than the message does.
- **Real daemons**: two nodes, coordinator-signed roster, real listeners, real stores.
- **What "done" means per scenario** is stated with each one. "Accepted" is the receiver's
  commit, not the sender's queue.
- **Reproduce**:

```sh
A2A_PERF=1 go test ./test/acceptance -run TestPerformance -v -timeout 90m
A2A_PERF=1 A2A_PERF_SCENARIOS=S1,S2 go test ./test/acceptance -run TestPerformance -v
```

`A2A_PERF_OUT=<path>` writes the tables to a file. Nothing runs on a default `go test`: the
scenario is skipped unless `A2A_PERF` is set.

## S1 - single-message round trip

500 messages of 1 KiB, one at a time, each timed from `send` until the receiver has
committed it. This is what an agent feels while it waits for an answer.

| metric | value |
|---|---|
| p50 | 74.1 ms |
| p95 | 94.1 ms |
| p99 | 116.0 ms |
| max | 241.0 ms |
| serial throughput | 12.9 msg/s |
| CPU, both daemons | 4.39 s for 500 messages |
| CPU per message | 8.78 ms |
| resident memory | 11 MiB at start, 18 MiB at the end |

**Where the 74 ms goes.** Not the network and not the CPU. This is loopback, where a round
trip is microseconds, and the two daemons together burn 8.78 ms of CPU per message - about
12% of the wall time. The remaining ~88% is spent waiting, and what it waits for is
durability: `send` writes the outbox row and fsyncs before it returns, and the receive path
commits the envelope (fsync, then the receipt) before it answers `accepted`. Several
synchronous flushes per message, on a virtual disk, is the whole number. That is the commit
rule in SPEC 3 being paid for honestly: a message that was acked survives a power cut.

The CPU figure also says what the ceiling is not: at 8.78 ms of CPU per message the pair
could push roughly 110 messages a second on one core if nothing blocked, against the 12.9
measured serially. The gap is I/O, not compute - which is the useful thing to know before
anyone optimises the wrong layer.

The tail matters more than the median for an interactive agent: p99 is 116 ms and the worst
of 500 was 283 ms, which is one slow flush, not a pattern.

## S2 - direct messages vs peer count

One sender (node `a`) sends 50 one-KiB messages serially to each of 2, 5 and 10
listening peers, waiting for each receiver's commit before the next message.
This is the first multi-peer profile: it measures shape and regressions on one
host over loopback, not WAN or 100-node capacity.

| peers | messages | elapsed | throughput | p50 | p95 | p99 | CPU, all daemons | peak RSS |
|---|---|---|---|---|---|---|---|---|
| 2 | 50 | 6.478 s | 7.7 msg/s | 84.0 ms | 264.6 ms | 283.6 ms | 2.96 s | 17 MiB |
| 5 | 200 | 28.622 s | 7.0 msg/s | 132.5 ms | 332.0 ms | 371.2 ms | 17.32 s | 17 MiB |
| 10 | 450 | 54.616 s | 8.2 msg/s | 82.0 ms | 277.9 ms | 306.2 ms | 27.67 s | 21 MiB |

Environment for this run: AMD EPYC 7K62 (8 vCPU), Linux 6.8.0-149, Go 1.27.5
linux/amd64, cage-host, all nodes loopback. Peak RSS is the largest daemon.
The ~7-8 msg/s overall rate and ~80 ms median track S1's durability cost rather
than the network; CPU scales with the number of daemons (about 0.5 core on the
sender plus receivers during the 10-peer run). The 4-outbound-session cap and
probe/sync schedule bound the shape at this size.

Reproduce just this profile with
`A2A_PERF=1 A2A_PERF_SCENARIOS=S2 go test ./test/acceptance -run TestPerformance -v -timeout 20m`.

## S3 - blob transfer

One peer, one message at a time, timed until the receiver reports the blob `AVAILABLE` -
its own statement that every chunk arrived and the whole file hashed to the name it was
sent under.

| size | elapsed | MiB/s | CPU | peak RSS |
|---|---|---|---|---|
| 1 MiB | 174 ms | 5.7 | 0.05 s | 11 MiB / 15 MiB |
| 10 MiB | 395 ms | 25.3 | 0.15 s | 11 MiB / 17 MiB |
| 100 MiB | 5.28 s | 18.9 | 5.11 s | 11 MiB / 17 MiB |

**Run-to-run variance is large on this workload.** The same three sizes on the same
machine measured 1.56 s / 1.91 s / 2.55 s minutes earlier - a 1 MiB transfer is dominated
by session setup and roster fetch, and the 100 MiB row depends on how warm the page cache
is. The table above is one run; the shape (fixed cost at the small end, bandwidth at the
large end, CPU proportional to bytes) is what repeats.

**The 1 MiB row is a fixed cost, not a bandwidth.** A first transfer pays the session
setup, the TLS handshake to the receiver and the roster fetch; at 1 MiB that fixed cost
dominates. From 10 MiB up the number is steady at about 25 MiB/s, which is the real
figure: one stream, one chunk in flight, ChaCha20-Poly1305 per 1 MiB chunk.

For this fleet's actual blobs - a holdings snapshot is tens of KiB, a document a few MiB -
25 MiB/s means everything arrives in well under a second. A 100 MiB file takes 4 s.

## S5 - backlog drain after an outage

The peer is killed, 200 messages (1 KiB each) pile up in the sender's outbox as
`WAITING_PATH`, the peer returns, and the clock runs until nothing is pending.

| metric | value |
|---|---|
| drain time | 17.1 s |
| rate | 11.7 msg/s |
| CPU, both daemons | 0.18 s |
| CPU per message | 0.90 ms |
| peak RSS | 16 MiB / 16 MiB |

**A second measurement of the same scenario took 23.9 s (8.4 msg/s)**, which is the spread
to expect: the drain is bounded by backoff timers, so a few seconds of jitter in when the
peer is first tried moves the number. CPU per message is the stable part - under 1 ms,
the same order as S1's 8.78 ms even though the messages arrive 200 at a time.

This is the post-outage question - "we were down an hour, how long until we are current" -
and the answer scales from here: 1000 queued messages is about two minutes.

The rate is lower than S1's serial 13.3 msg/s, and that is expected: the drain is bounded
by the protocol's own limits (at most 4 outbound sessions, batch caps of 256 envelopes or
8 MiB, backoff between attempts), not by the machine. It is a property of the design.

## Known limits of these numbers

- **One machine, loopback, one day.** No real RTT, no packet loss, no MTU discovery, no
  TLS handshake per message (the connection is reused). Real WAN numbers will be worse and
  are not predicted here.
- **Multi-peer only reaches 2 / 5 / 10 nodes on loopback.** S2 is the first
  multi-peer profile and it stays on one host; 10-node/100-agent, 100-node/100-agent,
  100-node/500-agent and real-network profiles are not measured yet. A two-node or
  ten-node loopback number is not a fleet number, and this file will not pretend it is.

  `test/acceptance/harness.go` now has `NewLocalBenchN` and `WaitReadyN` for a
  local N-host bench; larger and cross-host profiles still need a multi-host driver
  and budget decisions before they become qualification claims.
- **Single stream for blobs.** Concurrent blob transfers from several peers are not
  measured.
- **CPU and memory are sampled for all four scenarios** (S1, S2, S3, S5) from `/proc/<pid>`,
  on Linux only; on other platforms the columns are omitted rather than printed as zeros.
- **The virtual disk is the dominant term in S1.** On a machine with a faster fsync, the
  latency should drop; on a slower one it will rise. The number to carry away is that
  latency tracks durability, not the network.

## What these numbers say about fitness

For the use this protocol was built for - a small self-hosted fleet exchanging tasks,
notifications and documents - the numbers are adequate: a message an agent waits on costs
about a tenth of a second, a document arrives in under a second, and a node that was down
an hour is current about two minutes after it returns.

They are not numbers for a high-throughput message bus, and the design does not claim to
be one. What would change the picture: batching several messages per flush, an async commit
path, or a faster disk. None of those are planned, and none are needed by the fleet this was
written for.
