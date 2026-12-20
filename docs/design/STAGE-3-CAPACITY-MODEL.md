# Stage 3 capacity model and measured range

Status: Stage 3.1 consolidation, 2026-12-20. This document records the measured
operating range, the direct deployment model, and the support matrix. It is a
description of what was measured, not a production capacity claim beyond the
listed profiles.

Related evidence: `docs/performance.md` (raw profiles and reproduction),
`docs/design/STAGE-3-CAPACITY-AUDIT.md` (initial gaps), `docs/support.md`
(public support matrix). Broadcast limits are in `SPEC.md` section 13.

## 1. Reference environments

| Label | Environment | Topology | Transport |
|---|---|---|---|
| Local-2 | AMD EPYC 7K62 VM, 8 vCPU, Linux, loopback | 2 daemons, 2 nodes | loopback |
| VMs-10 | Proxmox host, ten Ubuntu noble VMs, each 1 vCPU / 1 GiB / 8 GiB, one vmbr0 bridge (192.168.10.201-210) | 10 nodes, 10 agents, signed 10-node roster | virtual Ethernet, same hypervisor |
| Sim-100 | Proxmox VM, 16 vCPU / 16 GiB RAM / 40 GiB disk, Ubuntu noble, loopback | 100 daemons, 100 nodes, 100 agents, signed full-mesh 100-node roster | loopback, one host |

All runs used `a2a` built from `main` with `CGO_ENABLED=0`, Go 1.26.0 linux/amd64.
The VMs-10 run was at `1a94447`; the Sim-100 run used the same tree plus the S6
profile test in this change.

## 2. Measured results

### 2.1 Two-node loopback baseline (Local-2)

From `docs/performance.md`:

- S1: 500 x 1 KiB serial, 12.9 msg/s, p50 74.1 ms, p95 94.1 ms, p99 116.0 ms,
  max 241.0 ms; CPU 8.78 ms per message across both daemons; resident memory
  11 -> 18 MiB.
- S3: one blob at a time, roughly 5.7 / 25.3 / 18.9 MiB/s at 1 / 10 / 100 MiB
  with large run-to-run variance.
- S5: 200 queued 1 KiB messages drain in 17.1-23.9 s (8.4-11.7 msg/s).

### 2.2 Ten-VM cross-host baseline (VMs-10)

From `docs/performance.md` (S1/S2/S3/S5 over virtual Ethernet on one PVE
host):

- S1: 200 x 1 KiB serial to one peer, 12.5 msg/s, p50 76.1 ms, p95 104.0 ms,
  p99 120.1 ms, max 128.5 ms.
- S2: 50 messages per peer; 2 / 5 / 9 peers (3 / 6 / 10 total nodes) gave
  12.0 / 12.2 / 11.9 msg/s, p50 about 78 ms, p99 127.3 / 146.1 / 134.2 ms.
- S3: cold 1 / 10 / 100 MiB = 19.510 / 2.383 / 5.224 s; warm repeat =
  0.134 / 0.183 / 1.206 s. The first 1 MiB row paid session setup; variance is
  large as on loopback.
- S5: receiver killed, 200 messages queued in 3.851 s (51.9 msg/s); after
  restart drain took 24.573 s (8.1 msg/s, remaining 0).
- Process RSS after the run: peers 17-18 MiB, sender/restarted receiver about
  27 MiB. CPU deltas were not sampled in this run.

The near-identical S1/S2 rates to Local-2 show that serial delivery is bounded
by the sender/receiver durability path, not by this virtual network.

### 2.3 Single-relay baseline (S7)

A three-node loopback run with sender A and receiver B having no listeners and
one configured hub H (S7):

- 32 x 1 KiB messages: enqueue API calls 648 ms; enqueue start to all
  envelopes in H's mailbox 31.663 s; hub mailbox bytes 94,486; B start to all
  messages AVAILABLE in inbox 2.019 s; CPU all 3 daemons 0.38 s; largest
  daemon RSS 12 -> 16 MiB.
- The 31.7 s custody time is the protocol's bounded pass: `hubPassLimit = 16`
  envelopes per pass and the hub exchange loop runs on a 30 s cadence (plus
  an immediate pass), so 32 messages take two batches. Receiver pickup walks
  paged fetches and took 2 s.
- This is a single-host baseline with one relay and a small batch. Sustained
  relay throughput, per-recipient fairness, many-recipient mailboxes, and
  relay storage growth are still unmeasured.

### 2.4 100-node local simulation (Sim-100, S6)

Command on the Sim-100 VM:

`A2A_PERF=1 A2A_PERF_SCENARIOS=S6 go test ./test/acceptance -run TestPerformance -v -timeout 60m`

Result (100 real daemon processes, 100-node full-mesh signed roster, 100 agents,
one per node):

| Metric | Value |
|---|---|
| nodes / agents | 100 / 100 |
| cold ready time (`WaitReadyN`: all 100 hosts report all 99 peers dial-ok) | 59.526 s |
| start-through-ready including roster setup and process startup | 1m48.064 s |
| serial 1 KiB direct messages A -> B | 20 |
| direct p50 / p95 / p99 | 204.067 / 290.081 / 290.081 ms |
| CPU, all 100 daemons during the 20-message window | 13.76 s |
| largest daemon RSS, start -> end | 26 MiB -> 26 MiB |

Interpretation and limits:

- 100 full-mesh peers are reachable over loopback in about one minute of
  readiness wait, with one daemon peaking at 26 MiB RSS. The 16 vCPU / 16 GiB
  VM completed the run without resource exhaustion.
- The serial direct p50 rises to about 204 ms compared with 74-76 ms at 2-10
  nodes, while all 100 daemons are probing/synchronizing their 99 peers. This
  is a contention signal for a full-mesh simulation, not an isolated link
  measurement.
- All processes share one kernel, one loopback interface, and one disk. This
  profile is a protocol-shape/resource simulation only; it does not qualify
  100 independent hosts, WAN behavior, packet loss, or production capacity.
- Total RSS across the 100 daemons was not sampled; only the largest daemon
  was. The window was 20 messages, not a sustained soak.

## 3. Direct delivery capacity model

The working model for a self-hosted direct fleet is:

1. **Durability cost dominates serial delivery.** At 2 nodes, CPU is about
   8.8 ms per message and serial throughput is 12-13 msg/s even on loopback;
   10 VMs over virtual Ethernet give the same 12 msg/s and ~76 ms p50. Adding
   network distance changes latency, but the serial rate is set by durable
   outbox/receipt flushes.
2. **Backlog drain is bounded by protocol retry/session limits, not burst CPU.**
   Observed drain is 8-12 msg/s (200 messages in 17-25 s). A linear planning
   estimate is `drain_s ~= backlog / 8` (about 2 minutes for 1,000 messages,
   20 minutes for 10,000); this is a projection, not a measured 1k/10k result.
3. **Peer count impacts coordination, not per-message serial rate at 10 nodes.**
   S2 stays at ~12 msg/s from 2 to 9 peers; p99 stays under 150 ms on VMs-10.
   At 100 nodes the full-mesh readiness and probe/sync work raises serial p50
   to ~204 ms in the simulation.
4. **Session caps bound active pair connections.** A node has at most 4
   outbound and 8 inbound sessions, probes every 60 s, and safety-syncs every
   300 s. A fully connected 100-node deployment has 4,950 possible pairs, so
   steady-state pairwise evidence is multiplexed through those caps rather
   than maintained as 4,950 live connections.
5. **Broadcast is a bounded fan-out.** One broadcast is at most 64 destination
   nodes (not 64 agents); it creates up to 64 ordinary deliveries and is
   refused before enqueue above the cap. It does not change the single-message
   model except for amplification of storage, queue, and receipt work.
6. **Single-relay custody is pass-cadenced.** With default `hubPassLimit = 16`
   and a 30 s exchange loop (plus an immediate pass), a burst larger than 16
   messages waits for later passes; S7 measured 32 messages in 31.7 s to all
   custody and 2 s for receiver pickup. Plan relay throughput around that
   bounded pass design until a sustained profile is measured.
7. **Memory is modest per daemon in the measured range.** 17-27 MiB on 10 VMs;
   a 100-node simulation daemon peaked at 26 MiB. Disk growth per message and
   sustained-growth curves remain unmeasured.

## 4. Draft budgets and qualified range

These budgets are proposals for future qualification, not claims for every
deployment:

- Direct 1 KiB send to receiver commit on the reference host: p95 <= 250 ms,
  p99 <= 500 ms at baseline; no node above 2x baseline p99 at 10 peers.
- Peak RSS per daemon <= 64 MiB for the 100-agent profile, <= 128 MiB for the
  500-agent profile.
- Disk growth attributable to accepted messages/blobs plus documented
  retention; no unexplained growth in a 30-minute soak.
- Recovery time after restart reported separately from steady-state latency;
  all profiles record failure counts and raw environment fields.

Current status against the draft budgets:

- Local-2 and VMs-10 baseline direct latency/RSS are within the draft latency
  and memory budgets.
- Sim-100 behaves within the draft memory per daemon (26 MiB largest) and
  latency is under the draft p95/p99 ceiling, but it is a single-host
  simulation with a 20-message window, so it is not a qualified production
  profile.
- No sustained soak, disk-growth curve, relay capacity profile, or abuse
  profile has been measured. No profile above the baseline/10-VM single-host
  measurements is advertised as qualified.

## 5. Support matrix

| Deployment shape | Evidence | Status |
|---|---|---|
| Baseline: 2 nodes, 2 agents | Local-2 S1/S3/S5; VMs-10 cross-host baseline | Measured |
| 10 nodes, 10 agents | VMs-10 S1/S2/S3/S5, same PVE host/bridge | Measured (single hypervisor) |
| 10 nodes, 20 agents | none | Untested |
| 10 nodes, 100 agents | none | Untested |
| 100 nodes, 100 agents | Sim-100 S6, 100 daemon processes on one host/loopback | Simulated only |
| 100 nodes, 500 agents | none | Untested |
| Offline backlog 1k/10k | none (200-message result only) | Untested |
| Abuse/contention | none | Untested |
| Single relay capacity | S7 32-message single-host baseline (custody 31.663 s, pickup 2.019 s) | Baseline measured; sustained/large unmeasured |

## 6. Remaining gaps

1. Repeat VMs-10 across independent physical hosts and with network shaping
   (delay/loss/MTU) before any multi-host capacity claim.
2. Measure 10 nodes / 20 agents and 10 nodes / 100 agents; agent count and
   per-node mailbox isolation were not exercised by Sim-100 (one agent/node).
3. Measure 100 nodes / 100 agents on independent hosts or a multi-VM topology;
   keep the single-host result labeled simulation.
4. Add a sustained soak (30+ minutes), disk-growth accounting, and
   failure/reconnect counts.
5. Measure single-relay throughput/storage/fetch latency and offline backlog
   at 1k/10k.
6. Measure roster distribution and membership-change cost while traffic runs.
7. Re-run all profiles with CPU/RSS/disk sampling in the cross-host matrix.
