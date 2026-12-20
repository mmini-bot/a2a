# Diagnostics and recovery

This page maps the operator-visible failure conditions from the roadmap to the stable
identifiers and machine-readable outputs produced by A2A. Use it together with
[`operations.md`](operations.md) and the normative contract in [`SPEC.md`](SPEC.md).

Diagnostics never require exposing message contents or bearer tokens. Prefer `--json`
where available so a script can inspect the structured fields instead of parsing prose.

## Machine-readable entry points

| Command | What it gives you |
|---|---|
| `a2a doctor --data-dir DIR --json` | One JSON document with `node`, `checks[]` (`name`, `status`, `detail`), and `fail` count. Every check name is a stable identifier. |
| `a2a status --data-dir DIR <MSG_ID> --json` | Outbox row: `state`, `deadline`, `attempts`, `receipt_stages`, and any waiting/blob fields. |
| `a2a inbox --data-dir DIR --token-file FILE --json` | Inbox rows with `msg_id`, `from`, `from_agent`, `to_agent`, `state`, `deadline` and text for an authorized principal. |
| `a2a peers --data-dir DIR` | Per-peer mode, verdict, evidence age, endpoints and durability. |
| `a2a reach <peer> --data-dir DIR` | Last dial result and evidence age for one peer. |
| `a2a audit verify --data-dir DIR` | Offline verification of stored rows and receipts; exits 1 on a failed row. |

Exit codes are stable: `0` ok, `1` check failed or unhealthy, `2` usage, `3` unroutable,
`4` unknown peer, `5` disk low, `6` no daemon, `7` rejected, `10` not implemented,
`78` configuration/data-directory refusal (do not restart in a loop).

## Condition reference

### Roster missing, stale or invalid

- **Stable identifiers:** doctor checks `pinned_keys`, `roster_chain`,
  `deployment_roster`, and `config`; `a2a roster verify` exits `7` for a refused
  document; the daemon logs `roster refused` or `ROSTER_FORK`.
- **What it means:** the roster does not verify against the pinned coordinator/mate
  keys, its sequence/`prev` chain is broken, or the running daemon loaded a different
  roster hash than the one on disk.
- **Safe action:** obtain the next signed roster from the coordinator/signing authority
  and install it with `a2a roster install`; keep the old history file. Do not hand-edit
  `roster/current.json` or delete evidence. See [`operations.md`](operations.md#4-roster).

### Identity or key mismatch

- **Stable identifiers:** `DATA_DIR_LOST` (exit `78`), the refusal record at
  `run/config_refusal.json` (reason and exit code), doctor checks `config` and
  `node_identity`, daemon log `identity mismatch`.
- **What it means:** the data directory's marker/config/keys no longer describe one node,
  or the roster's identity for this node disagrees with the keys on disk.
- **Safe action:** restore the original data directory and its private keys from backup;
  never copy keys into a different node. If the old identity is intentionally gone, use a
  new data directory and onboard a new node identity. See
  [`operations.md`](operations.md#8-backup-and-restore).

### No declared communication path

- **Stable identifiers:** `UNROUTABLE` (HTTP/local API code; `send` exits `3`) and
  `NO_CURRENT_PATH` when `--require-path` rejects a currently unmeasured path.
- **What it means:** neither node declares a usable listen/advertise path, or the caller
  demanded a measured path and none exists. Nothing was queued.
- **Safe action:** fix the roster/listen/advertise addresses or the network route; retry
  the send after doctor's `endpoints` check passes. Do not loop-retry a usage error.

### Configured peer temporarily unreachable

- **Stable identifiers:** outbox state `WAITING_PATH`; `status --json` carries
  `deadline` and the last dial error, plus `hub_custody`, `hub_deposited_at` and
  `hub_next` when the optional relay is configured; `status` prints `HUB`/`RETRY`
  lines for custody and the next hub deposit attempt; `a2a health` reports
  `relay_pending_deposits`, `relay_in_custody`, `relay_retry_due`,
  `relay_oldest_pending_age_s` and `relay_next_deposit_at`; health also
  reports `outbox_by_state`/`outbox_bytes_by_state`,
  `inbox_by_state`/`inbox_bytes_by_state`, `disk_free_bytes` and `disk_low`
  (free below the 64 MiB reserve), storage size fields (`storage_blob_*`,
  `storage_partial_*`, `storage_tmp_*`, `storage_audit_*`), oldest pending ages, retry,
  rejection, expiry, duplicate and quota-refusal totals, open connections,
  session usage and stored state problems; `peers` shows
  `I_DIAL`/`SILENT` or `DUPLEX`; after the deadline the sender records
  `FAILED_UNDELIVERED` (no false receipts).
- **What it means:** the peer is configured but not currently reachable; the message is
  durably queued on the sender.
- **Safe action:** check firewall and the peer's service; watch `attempts` and `deadline`.
  If the deadline is too short for the outage, the message fails without delivery
  evidence; re-send intentionally after recovery. See
  [`operations.md`](operations.md#7-when-something-is-wrong).

### Authentication or authorization failure

- **Stable identifiers:** HTTP `401` for a missing/unknown bearer; `403` with
  `AGENT_SCOPE` for a valid bearer naming another principal or a scope the roster does
  not grant; `A2A-Auth: nonce replayed` for replay refusal; `credential list` shows
  revoked credentials.
- **What it means:** distinguish invalid credentials (unknown/expired bearer) from
  insufficient scope (bearer names a different agent/human/operator) and revoked
  authority (credential/grant revoked).
- **Peer transport denial:** a peer answering HTTP `401`/`403` or a response whose
  signature cannot be verified is treated as an authentication/trust denial, not a
  transient network fault. The sender marks that peer refused and pauses sync and probe
  retries; logs report `peer denied this node's requests; pausing retries until the
  roster changes`. Installing a newer roster clears the pause and retries once from a
  clean backoff; a daemon restart also clears it. A timeout or other transport error
  keeps normal exponential backoff.
- **Safe action:** run `a2a whoami --token-file FILE` and check the roster grants the
  principal. Remint a token only for a principal the installed roster names. Do not reuse
  another agent's token; rotate credentials via the documented commands. For a peer
  transport denial, compare pinned keys and roster sequence on both nodes and install the
  corrected signed roster; do not delete state or lower TLS checks to force a retry.

### Storage pressure or failed persistence

- **Stable identifiers:** `DISK_LOW` (exit `5`); doctor check `disk` reports free space
  and queued/retained bytes; a write failure leaves the row retryable rather than
  accepted, and the daemon logs the store error; `doctor durability` reports whether the
  filesystem offers full or journal-only sync.
- **What it means:** free space is below the safe threshold, or a durable write could not
  be confirmed. Nothing may be reported as accepted before its effect is durable.
- **Safe action:** free space on the data-directory volume or move/restore the node's
  data directory during a stopped maintenance window; keep `run/` and `keys/` protected.
  Do not delete `state/` rows to silence the warning. Check `doctor` after repair.

### Lost or replaced data directory

- **Stable identifiers:** `DATA_DIR_LOST` (exit `78`) on daemon start; doctor `config`
  fails if `config.json`/marker is missing or mismatched.
- **What it means:** the daemon refuses to create a fresh identity on top of a missing or
  replaced directory. A marker mismatch is also refused rather than silently adopting
  the replacement.
- **Safe action:** restore the full data directory (config, marker, keys, roster,
  `state/`) from backup on the same node identity, then start. If restoration is
  impossible, treat it as a new node with a new identity; never delete `a2a.marker` to
  force a start. See [`operations.md`](operations.md#8-backup-and-restore).

### Clock disagreement

- **Stable identifiers:** `A2A-Auth: nonce replayed` when a valid request falls outside
  the request-signature clock tolerance (15 minutes); nonce records live for 30 minutes;
  roster rotation refusal says `clock skew is not an extension of the signing window`.
- **What it means:** peers compare clocks for request freshness and deadlines. A skew can
  make fresh requests look replayed or make a rotation window appear in the future.
- **Safe action:** enable and verify NTP on both nodes, compare UTC clocks, then retry.
  Do not extend the signing window or edit nonce state to work around skew.

### Stalled attachment

- **Stable identifiers:** `BLOB_WAITING` on the sender or receiver row; `status --json`
  carries the wait reason/age and the side that must move the file; blobs resume from the
  last committed chunk.
- **What it means:** the signed envelope is accepted but some file bytes have not
  arrived. The reason names whether the receiver cannot dial (so the sender must push) or
  the sender has not pushed.
- **Safe action:** inspect the reason with `a2a status`, verify the blob path and free
  space on the receiving side, and let the documented retry push the remaining chunks.
  Do not delete the partial file unless you intend to restart that attachment transfer.

## Reading a refusal safely

A refusal is evidence. Keep the data directory, logs and roster as they are while you
collect the stable identifier and the `doctor --json` document. Redact token values and
message payloads before sharing diagnostics; the structured fields above are sufficient
for triage.
