# Stage 3 capacity and bounds audit

Status: read-only audit for Stage 3 planning, 2026-12-20, based on `main` `1c9df15`.
Follow-up: measured results and the consolidated support matrix are in
`docs/design/STAGE-3-CAPACITY-MODEL.md`.
Source of truth: `docs/ROADMAP.md` section 9. This audit does not change protocol
behavior or claim capacity numbers.

## 1. Scope and method

The audit covers Stage 3.1 (capacity model) and Stage 3.2 (bounded storage and
scheduling) as written in the roadmap. It compares the roadmap requirements with
the current implementation evidence in `docs/SPEC.md`, `docs/performance.md`, and
the Go packages under `internal/`.

Findings are classified as:

- **covered** - behavior exists and has direct test or measured evidence;
- **partial** - behavior exists with a narrower scope or missing evidence;
- **gap** - behavior is absent or unverified;
- **deferred** - named in the roadmap but not part of the first Stage 3 slices.

## 2. Stage 3.1 capacity model

Current measured baseline is two nodes on loopback (`docs/performance.md`,
`test/acceptance/perf_test.go`, ARCH-380): S1 round trip p50 74.1 ms, p95 94.1 ms,
p99 116.0 ms, 12.9 msg/s serial; S3 blob 1/10/100 MiB at roughly 5.7/25.3/18.9
MiB/s; S5 200-message backlog drain in 17.1-23.9 s. CPU and RSS are sampled.
All traffic is loopback on one host and only two nodes participate.

| Measurement dimension | Current evidence | Gap | First measurement |
|---|---|---|---|
| Nodes, agents per node, active peer pairs | No model; harness `NewLocalBench` builds A and B only (`test/acceptance/harness.go`). | No 10-node or 100-node profile; node count and agent count are not separated. | Add an N-host local harness and run 2/5/10-node direct profiles. |
| Concurrent connections and synchronization frequency | Protocol caps: 4 outbound sessions, 8 inbound sessions, probes every 60 s, DUPLEX safety sync every 5 min (`docs/SPEC.md` section 3; `internal/exchange/exchange.go`). | Queueing, fairness, and reconnect bursts at many peers are unmeasured. | Record active sessions, sync attempts, queue delay, and failures per node. |
| Sustained and burst message rates | Serial 1 KiB throughput 12.9 msg/s; backlog drain 8-12 msg/s; one short run each. | No sustained soak, no burst profile, no per-state latency under contention. | Run fixed-duration sustained and burst profiles on the reference host. |
| Payload and attachment size distribution | S3 measures one blob at a time; `internal/blob/blob.go` caps one blob at 2 GiB. | No mixed payload run, concurrent blob transfers, or aggregate blob disk growth. | Add mixed inline/blob workload and concurrent blob profile. |
| Offline duration, backlog depth, expiry rate | S5 covers 200 one-KiB messages queued while the peer is down. | No 1k/10k backlog, no long offline run, no expiry-rate measurement. | Measure 200/1000/10000 backlog with drain time and peak RSS. |
| Receipt volume and retry amplification | Receipt stages and retry backoff are specified and tested; no volume metric. | No measurement of receipt bytes, retry attempts per delivered message, or amplification under outage. | Count receipts, attempts, retries, and dedupe hits per profile. |
| Roster distribution, verification, and membership-change cost | Roster carrying and sync/verification tests exist; no timing at scale. | No cost for larger roster histories or membership changes while traffic runs. | Measure roster fetch/verify and membership-change latency in the N-host profile. |
| Single relay capacity | Relay works and is qualified for correctness; mailbox shows counts in `a2a relay status` and `a2a health`. | No measured relay throughput, storage growth, fetch latency, or per-recipient fairness. | Run the same profiles with one explicitly configured relay and separate results. |

Stage 3.1 conclusion: **partial baseline only**. Two-node loopback direct numbers
exist; multi-peer direct capacity and all relay capacity numbers are missing.
ARCH-381 (multi-peer benchmark) remains the concrete harness gap, and Stage 3
requires reopening that work as part of the capacity model rather than treating
it as an optional trigger.

## 3. Stage 3.2 bounded storage and scheduling

### 3.2.1 Recipient, eligibility, and expiry indexing

- **Status:** partial.
- **Evidence:** the hub keeps per-recipient queues in memory
  (`internal/hub/hub.go` `Mailbox.recs`), sorted by sequence, and fetch touches
  only the requested recipient's queue (`internal/hub/page.go`). The store keeps
  outbox/inbox/idem maps in memory and rebuilds them by walking every state file
  at open (`internal/store/store.go` `openWith`). On-disk records are one JSON
  file per message, not an index.
- **Gap:** no persistent recipient/eligibility/expiry index. Startup cost is
  proportional to total state files; a large relay mailbox still loads all
  queues into memory at `Open` (`Mailbox.ensure`). Eligibility and expiry scans
  iterate live queues.
- **Next slice:** measure startup and memory at large mailbox/store depth; then
  add a persistent recipient/expiry index only if the measured cost justifies
  the migration risk. Keep the current per-recipient fetch fast path.

### 3.2.2 Pagination and bounded reads

- **Status:** partial.
- **Evidence:** hub pagination is bounded: `limit` capped at 16 records
  examined, 2 MiB raw envelope budget per page, cursor capped at 512 bytes, and
  ownership checked (`internal/hub/page.go`, SPEC section 12). Direct sync
  batches are capped at 64 envelopes/1 MiB on first contact and 256/8 MiB in
  steady state; request bodies are capped at 32 MiB (SPEC section 3).
- **Gap:** local read APIs (`/local/v1/status`, `/local/v1/inbox`,
  `/local/v1/backlog`, `/local/v1/peers`) scan the full in-memory maps and return
  unbounded result sets. `ListIn` and `ListOut` clone all matching rows before
  sorting. Operator views are not paginated.
- **Next slice:** add a bounded/paginated local read path for large inbox,
  outbox, and status queries without changing existing small-response behavior.

### 3.2.3 Scheduling and fairness

- **Status:** partial.
- **Evidence:** outbound sessions are bounded by a 4-slot semaphore and inbound
  sessions by an 8-slot semaphore (`internal/daemon/daemon.go`). Hub exchange
  runs in a single worker with at most one pending wake; blob scans run on a 2 s
  ticker. The once-per-second sweeper walks all non-final outbox rows and all
  live inbox rows each tick, and calls `Store.Purge` every minute.
- **Gap:** no bounded worker pool or fair per-recipient scheduling; sweeper work
  is O(total rows) per tick; a large backlog can monopolize that loop and delay
  deadline checks or expiry. Hub has one worker for all recipients.
- **Next slice:** benchmark sweeper tick latency at 1k/10k rows, then bound or
  page the sweeper's selection work and add fair per-recipient relay work.

### 3.2.4 Quotas and admission

- **Status:** partial.
- **Evidence:** per-sender request quota defaults to 50/s burst 200, optionally
  from the signed roster (`internal/quota/quota.go`, `applyRosterBudget`); hub
  enforces per-recipient caps of 64 envelopes and 8 MiB (`internal/hub/hub.go`).
  `Limiter.Prune` exists but is not called by the daemon.
- **Gap:** no global storage quota, no per-sender mailbox quota, no reserved
  recovery space, and no admission control for total disk use. Request quota is
  per node, not per agent, and its bucket map is unbounded unless pruned. Direct
  outbox/inbox storage has no count or byte budget.
- **Next slice:** call `Limiter.Prune` on a schedule, expose global/per-recipient
  usage, and define global count/byte and disk-reserve budgets before adding
  admission gates.

### 3.2.5 Invalid envelopes and poison handling

- **Status:** partial.
- **Evidence:** hub rejects malformed, oversize, missing-routing, and stale
  envelopes before storage (`hub.Inspect`); paginated fetch examines up to 16
  records even when entries fail verification, so one bad record cannot block
  later records (`internal/hub/page.go`). Recipients verify signatures before
  dedupe or ack (`internal/daemon/hubwire.go`).
- **Gap:** no explicit quarantine area, bounded poison-message accounting, or
  health counter for malformed deposits and unverifiable fetches. Admission
  rejection does not distinguish permanent invalid vs temporary resource
  failures in operator metrics.
- **Next slice:** add counters/health fields for rejected invalid deposits and
  skipped unverifiable entries, with a bounded test fixture; add quarantine only
  if real operators need to inspect rejected bytes.

### 3.2.6 Expiry and cleanup

- **Status:** partial.
- **Evidence:** hub `Sweep` removes expired or past-retention records
  (`internal/hub/hub.go`, called from hub loop and host sweeps); SPEC caps hub
  retention at the envelope deadline and at most 7 days. Store `Purge` removes
  inbox rows after deadline + 120 s + 1 day and idempotency records after 30
  days (`internal/store/store.go`).
- **Gap:** cleanup scans all recipients/records or all in-memory rows; there is
  no incremental/indexed expiry batch or explicit batch-size bound. Outbox rows
  are not purged by `Purge`; terminal outbox rows and audit log growth have no
  documented retention/cleanup path. Verified blobs are immutable and there is
  no garbage collection for unreferenced blobs or stale partial files.
- **Next slice:** define the retention matrix for outbox rows, audit log, blobs,
  partials, and receipts; implement bounded cleanup with tests and health
  visibility before changing default lifetimes.

### 3.2.7 Disk pressure, restart recovery, and retention

- **Status:** partial / gap.
- **Evidence:** `store` uses atomic file writes and fsync; `hub` has durable
  journal-on-journal-only-platforms and generation evidence; blob transfer
  resumes from committed `.part.json`; `a2a health` reports durability,
  rotation, and relay backlog. Individual blob max is 2 GiB and endpoint body
  limits exist.
- **Gap:** no `statfs`/free-space check, reserved recovery space, or disk-low
  admission control; ENOSPC is only surfaced when a write fails. Store recovery
  reads every state file into memory at startup and has no persisted index
  consistency check beyond parse errors. No documented retention matrix for
  outbox/audit/blob/partial data, so operators cannot estimate disk growth.
- **Next slice:** add a disk capacity report and low-space health signal, then
  define retention/GC and recovery budgets with fault-injection tests.

## 4. Stage 3.4 benchmark plan and draft budgets

The existing `test/acceptance/perf_test.go` is opt-in (`A2A_PERF=1`) and its
harness is limited to two hosts. Stage 3 needs a reusable N-host profile runner
and separate direct/relay runs.

Proposed profiles, to be run on the reference Linux host and at least one
cross-host pair:

| Profile | Topology | Workload | Primary measurements |
|---|---|---|---|
| Baseline | 2 nodes, 2 agents | Existing S1/S3/S5 | p50/p95/p99, CPU, RSS, disk growth |
| Small network | 10 nodes, 20 agents | Sparse send/reply and roster sync | delivery latency, sync attempts, failure count |
| Shared hosts | 10 nodes, 100 agents | Multiple agents per node | local API isolation, queue delay, fairness |
| Distributed | 100 nodes, 100 agents | Peer discovery/reconnects | sync frequency, CPU/RSS, failure recovery |
| Larger | 100 nodes, 500 agents | Advertised upper workload | throughput, latency, resource ceilings |
| Offline backlog | 2 nodes | 200/1k/10k queued messages | drain time, peak RSS, expiry/retry counts |
| Abuse/contention | 10 nodes | One saturated sender + normal traffic | quota refusal, fairness, healthy delivery |

Draft resource/latency budgets (to be calibrated and confirmed before a profile
can be called qualified, not current claims):

- Direct 1 KiB send to receiver commit on the reference host: p95 <= 250 ms and
  p99 <= 500 ms at baseline; no node should exceed 2x baseline p99 at 10 peers.
- Peak RSS per daemon <= 64 MiB for the 100-agent profile and <= 128 MiB for the
  500-agent profile, with no unbounded growth over a sustained run.
- Disk growth must be attributable to accepted messages/blobs plus documented
  retention; no unexplained growth in a 30-minute soak.
- Recovery time after restart must be bounded and reported separately from
  steady-state latency; all profiles record failure counts and raw environment
  fields (hardware, OS, Go version, topology, payload size, duration).

## 5. Recommended first slices

1. **This audit** (documentation only).
2. **Stage 3 observability fields**: queue counts/bytes by state, oldest pending
   age, delivery/receipt latency, retry/reject/expiry/dedupe counters, active
   workers/connections, storage and quota usage, relay backlog.
3. **N-host benchmark harness + direct multi-peer profile** (2/5/10 peers),
   opt-in and non-blocking in CI; record CPU/RSS/disk.
4. **Bounded cleanup and retention matrix**: call quota prune, bound sweeper
   work, define and implement outbox/audit/blob/partial cleanup.
5. **Disk pressure and admission**: free-space report/health and reserved-space
   policy before enabling any global cap.
6. **Relay capacity profile** (single relay) and **broadcast 64-peer** boundary
   tests, then **adapter examples/conformance** for Stage 3.6.

No code behavior changes are proposed in this audit; each following slice should
be a small PR with its own tests and operator documentation.
