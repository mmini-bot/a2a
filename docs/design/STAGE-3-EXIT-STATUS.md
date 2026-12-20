# Stage 3 exit status (2026-12-20)

Stage 3 is "Scale and ecosystem". This note records what was delivered, what
was measured, and what remains unqualified. It follows the Stage 2 exit-status
pattern: an exit is a published support matrix with explicit limits, not a
claim that every proposed qualification profile passed.

## Exit criteria

| Roadmap exit criterion | Evidence | Status |
|---|---|---|
| Published support matrix identifies tested deployment sizes and limits | `docs/support.md` "Measured deployment range"; details in `docs/design/STAGE-3-CAPACITY-MODEL.md` | Met |
| Contributors can reproduce the benchmarks | `docs/performance.md` S1-S7 profile recipes; opt-in `A2A_PERF=1` harness; `scripts/bench-multihost.py` for the ten-VM cross-host run | Met |
| Independently written adapters can complete the reference exchange | `examples/` CLI/local-API adapters + receipt/expiry/idempotency guidance; `examples/test_examples.py`; real-daemon `TestReferencePythonAdapterCompletesExchange` | Met |

## Delivered work

### 3.1 Capacity model
- `docs/design/STAGE-3-CAPACITY-MODEL.md` consolidates Local-2, VMs-10,
  Sim-100 and S7 relay baseline results, the direct delivery model, draft
  budgets, support matrix and remaining gaps.
- `docs/support.md` publishes the support matrix; untested rows are explicitly
  marked Untested / Simulated only.

### 3.2 Bounded storage and scheduling
- `docs/design/RETENTION-MATRIX.md` retention decisions; outbox final-row
  7-day purge and operator `cleanup`; audit log rotation/compression; manual
  blob GC and stale partial/temp cleanup; hub journal atomic compaction;
  quota bucket pruning; sweeper selection via lightweight IDs/refs.
- Health storage visibility (`storage_*` fields) and disk reserve visibility
  (`disk_free_bytes`/`disk_low`).

### 3.3 Operational visibility
- Health reports queue depth/bytes by state, oldest pending ages,
  retry/rejection/expiry/dedupe/quota counters, active connections, storage
  usage, disk free/low, and relay fields.

### 3.4 Reproducible benchmarks
- S1/S2/S3/S5 local profiles; ten-VM cross-host run (S1/S2/S3/S5);
  S6 100-node/100-agent single-host simulation; S7 single-relay baseline.
- `docs/performance.md` records environments, raw results, reproduction
  commands and limits.

### 3.5 Broadcast limits
- 64 destination-node cap (not agents) documented in SPEC 13 and support.md;
  success response includes `operation_id`, `resolved`, `limit`, per-recipient
  and skipped outcomes; over-cap refusal returns structured resolved/limit/
  guidance; 63/64/65-peer and kind/empty/unreachable tests added.

### 3.6 Integration ecosystem
- `examples/`: standalone CLI request/reply, long-running local-API worker,
  one-shot scheduled job, agent-scoped bearer client, sanitized systemd/cron
  configs, receipt/expiry/cancellation/idempotency guidance, and conformance
  tests including a real-daemon acceptance run.

## Qualified and unqualified range

Qualified as measured baselines only: two-node loopback, ten-VM single-hypervisor
direct traffic, 100-node/100-agent single-host simulation, and a 32-message
single-relay batch. Everything else is not qualified and must not be described
as production capacity: 10 nodes/20 agents, 10 nodes/100 agents, 100 nodes/500
agents, independent physical multi-host/WAN runs, sustained soak/disk growth,
and relay fairness/large-relay workloads. See the support matrix for the
authoritative row-by-row status.

## Residual risks and follow-ups

1. Repeat the ten-VM run across independent physical hosts with network
   shaping; keep the single-host simulation labeled as simulation.
2. Measure 10/20 and 10/100 agent profiles and agent-isolation fairness.
3. Add a 30+ minute soak with disk-growth accounting, failure/reconnect counts
   and CPU/RSS sampling in every cross-host row.
4. Measure sustained single-relay throughput, larger mailboxes, multiple
   recipients and storage growth; plan around the 16-envelope/30 s pass shape
   until shown otherwise.
5. Measure offline backlog at 1k/10k and roster membership-change cost under
   traffic.

## Parent ticket

`ARCH-398` can close with this exit status; the residual items above are
explicitly outside the Stage 3 qualified range and should become separate
follow-up tickets rather than silent claims.
