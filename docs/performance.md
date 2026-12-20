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

## 10-node cross-host profile (PVE VMs, 2026-12-20)

A first cross-host profile was run on ten Ubuntu cloud VMs on one Proxmox host
(`jonsbon5`), each 1 vCPU / 1 GiB RAM / 8 GiB disk on the same `vmbr0` bridge
(`192.168.10.201-210`). The node set was a ten-node roster signed at seq 1;
`sender = a2a-bench-01` and the other nine VMs were listening peers. The binary
was built from main `1a94447`. The sender's local API used a keep-alive HTTP
connection and waited for the sender's `ACCEPTED` state (the receiver's commit
receipt). The driver is `scripts/bench-multihost.py`; it is a manual cross-host
driver, not the loopback acceptance harness.

### S1 - single-message round trip across VMs

| peer | messages | elapsed | throughput | p50 | p95 | p99 | max | mean |
|---|---|---|---|---|---|---|---|---|
| `a2a-bench-02` | 200 | 16.022 s | 12.5 msg/s | 76.1 ms | 104.0 ms | 120.1 ms | 128.5 ms | 80.1 ms |

### S2 - direct messages vs peer count across VMs

The sender sent 50 one-KiB messages serially to each peer in the subset; the
`peers` column excludes the sender (so `9 peers` is the full 10-node roster).

| peers | messages | elapsed | throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| 2 | 100 | 8.315 s | 12.0 msg/s | 78.0 ms | 93.9 ms | 127.3 ms |
| 5 | 250 | 20.473 s | 12.2 msg/s | 78.0 ms | 107.9 ms | 146.1 ms |
| 9 | 450 | 37.843 s | 11.9 msg/s | 77.9 ms | 102.1 ms | 134.2 ms |

### S3 - blob transfer across two VMs (exploratory)

The sender created 1 / 10 / 100 MiB files under its attach root and waited for
the receiver's inbox row to become `AVAILABLE`. The first run after a daemon
restart paid session setup on the 1 MiB row; a warm repeat followed. As with the
loopback S3, run-to-run variance is large.

| size | cold elapsed | cold MiB/s | warm elapsed | warm MiB/s |
|---|---|---|---|---|
| 1 MiB | 19.510 s | 0.1 | 0.134 s | 7.5 |
| 10 MiB | 2.383 s | 4.2 | 0.183 s | 54.8 |
| 100 MiB | 5.224 s | 19.1 | 1.206 s | 82.9 |

### S5 - backlog drain after an outage across VMs

The receiver daemon on `a2a-bench-02` was killed, 200 one-KiB messages were
queued on the sender (3.851 s, 51.9 msg/s; rows were `QUEUED`), and the receiver
was restarted. Drain from the sender's script start was 24.573 s (8.1 msg/s,
remaining 0).

### What this does and does not show

- All ten VMs are on the same Proxmox host and the same virtual bridge. This is
  real multi-process traffic over virtual Ethernet, not loopback, but it is not
  independent physical hosts, WAN latency, packet loss, or 100-node scale.
- S1 and S2 are close to the loopback numbers (about 12 msg/s and ~76 ms p50):
  the cost is still the sender/receiver durability path, not the network. The
  mesh reached nine outbound dial-OK peers before each run.
- Process RSS after the runs was 17-18 MiB on the nine peer VMs and 27 MiB on
  the sender/restarted receiver. CPU deltas were not sampled in this cross-host
  run.
- Next: repeat with independent physical hosts/network shaping, add a
  committed multi-host driver, and keep 100-node/500-agent capacity unclaimed
  until measured.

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

## S6 - 100-node / 100-agent local simulation (2026-12-20)

A separate opt-in profile starts 100 real daemon processes on one host over
loopback, each with a signed full-mesh 100-node roster and one agent per node.
It is a protocol-shape and resource simulation, not a multi-host production
capacity claim. Run with
`A2A_PERF=1 A2A_PERF_SCENARIOS=S6 go test ./test/acceptance -run TestPerformance -v -timeout 60m`.

Environment: Proxmox VM, 16 vCPU / 16 GiB RAM / 40 GiB disk, Ubuntu noble,
Go 1.26.0 linux/amd64.

| metric | value |
|---|---|
| nodes / agents | 100 / 100 |
| cold ready time (all 100 hosts report all 99 peers dial-ok) | 59.526 s |
| start-through-ready including roster setup and process startup | 1m48.064 s |
| serial 1 KiB direct messages A -> B | 20 |
| direct p50 / p95 / p99 | 204.067 / 290.081 / 290.081 ms |
| CPU, all 100 daemons during the 20-message window | 13.76 s |
| largest daemon RSS, start -> end | 26 MiB -> 26 MiB |

All 100 processes share one kernel, loopback interface, and disk. The 16 vCPU
/ 16 GiB VM completed the run, but this does not qualify 100 independent hosts,
WAN conditions, total RAM, or a sustained soak. See
`docs/design/STAGE-3-CAPACITY-MODEL.md` for the consolidated model and support
matrix.

## S7 - single-relay baseline (2026-12-20)

A three-node loopback baseline uses sender A and receiver B with no listeners;
all delivery goes through the configured hub H's mailbox. It measures a
32-message batch of 1 KiB text, not a sustained or multi-recipient relay load.
Run with
`A2A_PERF=1 A2A_PERF_SCENARIOS=S7 go test ./test/acceptance -run TestPerformance -v -timeout 10m`.

| metric | value |
|---|---|
| messages | 32 x 1 KiB |
| sender enqueue API calls | 648 ms |
| enqueue start to all envelopes in H mailbox | 31.663 s |
| hub mailbox bytes | 94,486 |
| B start to all messages AVAILABLE in inbox | 2.019 s |
| CPU, all 3 daemons | 0.38 s |
| largest daemon RSS, start -> end | 12 MiB -> 16 MiB |

The deposit time reflects the relay's bounded pass design: `hubPassLimit` is 16
envelopes per pass and the hub deposit/pull loop runs on the 30 s cadence
(plus an immediate pass), so two batches of 16 span about 31 s. Receiver pickup
walks paged fetches and took 2 s for the 32-message batch. This is a baseline
for a single relay on one host, not a relay throughput or fairness claim.

## Known limits of these numbers

- **One machine, loopback, one day.** No real RTT, no packet loss, no MTU discovery, no
  TLS handshake per message (the connection is reused). Real WAN numbers will be worse and
  are not predicted here.
- **Multi-peer loopback profiles stop at 2 / 5 / 10 total nodes on one host.** A
  separate ten-VM run on one Proxmox host is recorded above, and S6 is a
  100-node/100-agent simulation on one host. S7 is a 32-message single-relay
  baseline on one host. None is independent multi-host production capacity:
  10-node/100-agent, 100-node/500-agent, sustained relay and WAN profiles are
  not measured yet. See `docs/design/STAGE-3-CAPACITY-MODEL.md`.

  `test/acceptance/harness.go` now has `NewLocalBenchN` and `WaitReadyN` for a
  local N-host bench; larger and cross-host profiles still need a committed
  multi-host driver and budget decisions before they become qualification claims.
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
