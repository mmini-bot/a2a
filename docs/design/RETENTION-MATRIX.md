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
| Outbox row and receipts | `state/outbox/<id>.json` | **Not purged.** Final rows (`DONE`, `FAILED_*`, `REJECTED`) and their receipts stay indefinitely | `internal/store/store.go` (`Purge` only handles inbox/idem) | Unbounded disk growth on long-lived nodes. Retained receipts and audit history are operationally useful; a policy needs a decision. |
| Audit log | `log/audit.log` | Append-only, durable per line, **no rotation or retention** | `internal/store/store.go` `Audit` | Unbounded growth; operator has no built-in size/age limit. `audit verify`/trace reads this log, so rotation must preserve required evidence. |
| Verified blob | `blobs/sha256/<2>/<64>` | Content-addressed and immutable; **no garbage collection** | `internal/blob/blob.go` | An unreferenced blob remains forever after its message is completed or deleted; per-blob max is 2 GiB but there is no total budget. |
| Blob resume state | `blobs/partial/<hash>.part`, `.part.json` | Kept for resume; hash mismatch removes path on retry; **no stale-partial cleanup** | `internal/blob/blob.go`, `internal/daemon/blob.go` | A message that expires or is abandoned can leave a partial indefinitely. |
| Blob upload temp | `blobs/tmp/put-*` | Normal path removes on defer; no startup sweep found | `internal/blob/blob.go` `PutReader` | A crash can leave temp files; small but unbounded over time. |
| Hub mailbox envelope | `state/hub/...` (per hub) | Swept when deadline passes or `MaxRetain` (7 days) exceeded; hidden mailbox is retained when relay is removed | `internal/hub/hub.go` `Sweep`, `MaxRetain`; SPEC 12 | Sweep scans recipients/records; no persisted expiry index; per-recipient cap is 64 envelopes / 8 MiB, no global cap. |
| Hub mailbox journal | `state/hub/journal.jsonl` on journal-only platforms | Append-only; replay at `Open`; **no compaction/truncation path found** | `internal/hub/journal.go` | Journal grows with every deposit/delete; retention/compaction needs a decision and crash-safe rollout. |
| Daemon log | `log/a2a.log` | Written by daemon logger; **no built-in rotation** | daemon logging setup | Operator rotation required today; candidate for documented policy rather than core change. |
| Retained encryption keys | key history | Pruned after `DedupWindow` by housekeeping; retained until no queued ciphertext needs them | `internal/daemon/daemon.go` housekeeping, `internal/enckeys` | Covered; cleanup failure is logged and stays resolvable until expired. |
| Per-sender quota buckets | in-memory | Now pruned during 5 s housekeeping when idle enough to be full again | `internal/daemon/quota_prune_test.go`, `pruneQuota` | Bucket map no longer grows with departed senders. |

## Proposed decisions before any deletion (needs Mark)

1. **Terminal outbox rows**: keep all (audit-first), or delete final rows after
   N days while retaining receipts/audit lines? Candidate: retain 30 days, with
   an operator command for explicit cleanup. Deleting early could remove the
   only signed receipt evidence on the sender.
2. **`log/audit.log`**: rotate by size (for example 100 MiB) and/or age (for
   example 90 days), with bounded compressed archives? Must keep `audit verify`
   and `audit trace` working for the retained window; decide whether lost old
   trace is acceptable.
3. **Verified blobs**: delete only when no outbox/inbox row references the hash
   (plus a grace period), or keep an operator-only garbage-collection command?
   Blob content can be shared by several messages.
4. **Blob partials and temp files**: delete when the owning inbox row is gone or
   when the partial has no valid resume owner; startup sweep for `blobs/tmp`.
   This appears low-risk and can be a separate small slice after the rule is
   written.
5. **Hub journal**: compact on a size threshold by rewriting the live records
   atomically (same durability rules as mailbox writes), or accept append-only
   growth and document a rotation procedure. Needs a crash/durability test.
6. **Disk pressure**: expose free/total bytes and a low-space state before
   adding admission/global caps; define reserve space (for example 10% or one
   largest blob) so recovery and acknowledgements still work.

## Safe next slices before decisions

- Add storage/usage visibility (queue bytes, blob bytes, audit log size, free
  disk where available) and an operator-facing summary.
- Bound sweeper/Purge scanning after measuring tick latency at large in-memory
  row counts; avoid changing deletion semantics until this matrix is approved.
- Add startup cleanup for `blobs/tmp` and stale partials only after the owner
  rule in decision 4 is approved.
- Keep `DedupWindow`, `inboxKeep`, hub `MaxRetain`, and existing receipt rules
  unchanged; they are protocol-tested invariants.
