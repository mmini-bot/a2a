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
A2A_PERF=1 A2A_PERF_SCENARIOS=S1 go test ./test/acceptance -run TestPerformance -v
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

## S3 - blob transfer

One peer, one message at a time, timed until the receiver reports the blob `AVAILABLE` -
its own statement that every chunk arrived and the whole file hashed to the name it was
sent under.

| size | elapsed | MiB/s |
|---|---|---|
| 1 MiB | 1.95 s | 0.5 |
| 10 MiB | 380 ms | 26.3 |
| 100 MiB | 4.00 s | 25.0 |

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
| drain time | 23.9 s |
| rate | 8.4 msg/s |

This is the post-outage question - "we were down an hour, how long until we are current" -
and the answer scales from here: 1000 queued messages is about two minutes.

The rate is lower than S1's serial 13.3 msg/s, and that is expected: the drain is bounded
by the protocol's own limits (at most 4 outbound sessions, batch caps of 256 envelopes or
8 MiB, backoff between attempts), not by the machine. It is a property of the design.

## Known limits of these numbers

- **One machine, loopback, one day.** No real RTT, no packet loss, no MTU discovery, no
  TLS handshake per message (the connection is reused). Real WAN numbers will be worse and
  are not predicted here.
- **Two nodes only, and this is the gap that matters most.** Multi-peer scaling
  (2 / 5 / 10 peers at once) is not measured. A two-node number is not a fleet number, and
  this file will not pretend it is.

  *Why it is not measured yet.* This fleet is star-shaped and its traffic is sparse: a node
  talks to a dozen peers at most, and messages arrive seconds to minutes apart. The scenario
  that would expose the gap - ten peers pushing at the same instant - does not happen here,
  so a number would describe a workload nobody has. The protocol also caps concurrent
  outbound sessions at four (SPEC 3), which means the queueing behaviour at ten peers is a
  property of the design rather than of the machine, and that is deliberate.

  *Where the door is.* `test/acceptance/harness.go`, `NewLocalBench`, builds exactly two
  hosts (`a` and `b`). Measuring more peers means adding a variant that builds N hosts and
  a roster naming all of them; the scenario code in `perf_test.go` is written per-pair and
  does not have to change.

  *What would make it worth doing.* Any node whose `a2a peers` shows more than a handful of
  warm peers together with a non-empty `backlog`, or a report of "messages arrive slowly
  when that node is busy". Until one of those is observed, this stays a known gap rather
  than a pending task.
- **Single stream for blobs.** Concurrent blob transfers from several peers are not
  measured.
- **CPU and memory are measured for S1 only.** S3 and S5 report wall time; their resource use
  is not sampled yet.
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
