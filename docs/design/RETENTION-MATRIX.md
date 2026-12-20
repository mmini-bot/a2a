# Retention and cleanup matrix (Stage 3 draft)

Status: draft for operator decision, 2026-12-20. This document records what the
current code keeps and removes; it does not change default lifetimes. Deleting
durable records needs an explicit decision because the protocol promises
recovery and audit evidence.

## Current behavior

| Data | Location | Current cleanup | Code | Gap / risk |
|---|---|---|---|---|
| Inbox row | `state/inbox/<from>/<id>.json` | Removed after deadline + 120 s + 1 day (`inboxKeep`) by `Store.Purge` every minute; a claim is promoted to a retained idempotency record first | `internal/store/store.go` `inboxKeep`, `Store.Purge`; `internal/daemon/daemon.go` sweeper | Scan is in-memory over every inbox row each minute; no persisted expiry index. |
| Idempotency claim | `state/idem/<from>/<key>.json` | 30-day `DedupWindow`; removed by `Store.Purge` | `internal/store/store.go` `DedupWindow`, `Store.Purge` | Scan is over every claim; no persisted expiry index. |
| Outbox row and receipts | `state/outbox/<id>.json` | Final rows (`DONE`, `FAILED_*`, `REJECTED`) are removed after `OutboxRetention` (7 days from the final transition) by `Store.Purge` every minute; `a2a cleanup` / `POST /local/v1/cleanup` runs a pass immediately. Audit log lines stay | `internal/store/store.go` `OutboxRetention`, `outboxFinalAt`; `internal/daemon/cleanup.go`; `internal/cli/commands.go` | Pending rows are never removed; the scan is still in-memory. |
| Audit log | `log/audit.log` + `log/audit-*.jsonl.gz` | Rotated at 100 MiB or 30 days (first reached); at most 10 compressed archives retained, oldest pruned; readers (`audit verify`/`trace`) read archives plus current log | `internal/store/audit_rotate.go`, `internal/store/store.go` `Audit`, `EnqueuedIDs`, `AuditLines` | Trace older than the retained archives is outside retention; archive pruning is count-based (10 archives). |
| Verified blob | `blobs/sha256/<2>/<64>` | Content-addressed and immutable; **operator-only GC** (`a2a blob gc [--apply]` / `POST /local/v1/blob/gc`) removes only unreferenced blobs older than `BlobGCGrace` (24 h); dry run lists candidates first; no automatic deletion | `internal/daemon/blobgc.go`, `internal/blob/blob.go` | Per-blob max is 2 GiB but there is no total disk cap; GC must be run by an operator. |
| Blob resume state | `blobs/partial/<hash>.part`, `.part.json` | Removed by cleanup when its inbox owner is gone/terminal or past deadline + 24 h (`BlobGCGrace`); startup and minute cleanup pass; hash mismatch still drops path on retry | `internal/daemon/blobgc.go`, `internal/daemon/cleanup.go` | An old `.part` without a sidecar is removed after 7 days + grace. |
| Blob upload temp | `blobs/tmp/put-*` | Swept at daemon startup and during cleanup; runtime cleanup removes files older than 1 h | `internal/daemon/blobgc.go`, `internal/daemon/daemon.go` | Active uploads are untouched during runtime (age > 1 h). |
| Hub mailbox envelope | `state/hub/...` (per hub) | Swept when deadline passes or `MaxRetain` (7 days) exceeded; hidden mailbox is retained when relay is removed | `internal/hub/hub.go` `Sweep`, `MaxRetain`; SPEC 12 | Sweep scans recipients/records; no persisted expiry index; per-recipient cap is 64 envelopes / 8 MiB, no global cap. |
| Hub mailbox journal | `state/hub/journal.jsonl` on journal-only platforms | Compacted atomically when it reaches `JournalCompactBytes` (4 MiB) by rewriting live records and delete tombstones; replay at `Open` | `internal/hub/journal.go` | Compaction failure leaves the old journal intact; crash tests cover reopen, tombstone preservation, and rename failure. |
| Daemon log | `log/a2a.log` | Written by daemon logger; **no built-in rotation** | daemon logging setup | Operator rotation required today; candidate for documented policy rather than core change. |
| Retained encryption keys | key history | Pruned after `DedupWindow` by housekeeping; retained until no queued ciphertext needs them | `internal/daemon/daemon.go` housekeeping, `internal/enckeys` | Covered; cleanup failure is logged and stays resolvable until expired. |
| Per-sender quota buckets | in-memory | Now pruned during 5 s housekeeping when idle enough to be full again | `internal/daemon/quota_prune_test.go`, `pruneQuota` | Bucket map no longer grows with departed senders. |

## Decisions (Mark, 2026-12-20)

These decisions are recorded for implementation; no deletion behavior changes
until the corresponding slice lands with tests.

1. **Terminal outbox rows**: delete final rows after **7 days** while keeping
   audit records; provide an explicit cleanup command as part of this policy.
2. **`log/audit.log`**: rotate at **100 MiB or 30 days**, whichever comes first,
   with bounded compressed archives (10 archives); keep `audit verify`/`audit
   trace` working for the retained window and document that older trace is
   outside retention. **Implemented in `internal/store/audit_rotate.go`.**
   Outbox purge events are written to the audit log and excluded from
   `EnqueuedIDs`, so `audit verify` does not flag legally purged rows.
3. **Verified blobs**: **operator-only garbage collection command**; no automatic
   blob deletion. The command removes only unreferenced blobs after a grace
   period and reports what it would remove first.
4. **Blob partials and temp files**: delete a partial when its owning inbox row
   is gone or the partial is past its message deadline plus grace; sweep
   `blobs/tmp` at startup and on the cleanup pass.
5. **Hub mailbox journal**: compact by atomically rewriting live records once
   the journal exceeds a documented size threshold; require crash/durability
   tests before enabling. **Implemented at 4 MiB (`JournalCompactBytes`) in
   `internal/hub/journal.go` with compaction crash/rename-failure tests.**
6. **Disk pressure**: expose `disk_free_bytes` and a `disk_low` health signal
   using the existing **64 MiB** `doctor.DiskReserve` threshold; admission
   control remains a later decision.

## Safe next slices

- Add disk/storage visibility (`disk_free_bytes`, `disk_low = free < 64 MiB`)
  and queue/blob/audit usage summaries without changing deletion semantics.
- Implement terminal outbox cleanup (7 days) with an explicit cleanup command
  and audit retention tests.
- Implement `audit.log` rotation (100 MiB / 30 days) with bounded archives and
  trace/verify compatibility tests.
- Add operator blob GC + stale partial/temp cleanup (rules above).
- Compact the hub mailbox journal with crash tests.
- Keep `DedupWindow`, `inboxKeep`, hub `MaxRetain`, and existing receipt rules
  unchanged; they are protocol-tested invariants.
