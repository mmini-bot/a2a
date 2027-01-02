# Changelog

## 0.3.1 - 2027-01-02

### Fixes

- Outbox scans skip terminal legacy receipts, and the invalid stored receipt
  warning is emitted once per peer and message per process. This stops the
  receipt-withheld warning flood that grew daemon logs and syslog by gigabytes
  per day (#205).
- The quickstart checksum step formats the published bare-digest `.sha256`
  asset for `sha256sum -c -` and notes the short wait before service status
  (#204).

## 0.3.0 - 2026-12-30

### Highlights

- Protected delegation: receiver-verifiable delegation policy, credential v2,
  issuance, admission, recovery, operator CLI and deployment runbook, all
  default-off and enabled per role.
- Public gateway: default-off, locally bounded submission and audit surface
  with transport, auth, replay, authorization and qualification coverage
  (SPEC section 14).
- Stage 5: cloud-node delivery over the private overlay, L1/L2 destination
  path enforcement, and pure roster renewal acceptance for installed
  protected policies.
- Last-mile adapters: OpenClaw responder adapter, plus macOS and Windows OS
  clock readers for protected time checks.

### Added

- Credential document v2 codec in `internal/credential`: strict JSON parsing,
  JCS signing/verification, closed v1 operation vocabulary validation, canonical
  UUIDv7/key-id/digest/timestamp encoding checks, and 120-second validity window
  enforcement. Existing credential v1 behavior is unchanged.

- Stage 4.1 design and threat model for receiver-verifiable delegation credentials in
  `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md`: credential document v2
  extending the existing credential family, closed v1 operation vocabulary,
  caller proof of possession, fresh status and optional bounded offline
  snapshots, issuance/capability/admission endpoints, default-off protected
  envelope kind, replay and audit requirements, and conformance tests.

- Stage 3 exit status in `docs/design/STAGE-3-EXIT-STATUS.md` and a single-relay
  baseline profile (S7: 32 x 1 KiB A -> H -> B on one host; custody 31.663 s,
  receiver pickup 2.019 s, mailbox 94,486 bytes). The capacity model and
  support matrix now include the relay baseline and its pass-cadence limit.

- Stage 3.1 capacity model and support matrix in
  `docs/design/STAGE-3-CAPACITY-MODEL.md`, consolidating baseline, 10-VM
  cross-host, and S6 100-node/100-agent simulation results with draft budgets
  and unmeasured gaps. S6 is opt-in
  (`A2A_PERF=1 A2A_PERF_SCENARIOS=S6`) and explicitly a single-host
  simulation; `docs/support.md` carries the public matrix.

- Reference integration examples under `examples/`: a standalone CLI
  request/reply flow, a long-running local API worker, a one-shot scheduled
  job, sanitized systemd/cron configuration samples, and adapter conformance
  tests. They use an agent-scoped bearer and document receipt handling,
  expiry/cancellation expectations, and application-level idempotency.

- Cross-host performance profiles over ten PVE VMs (S1/S2/S3/S5) are recorded in
  `docs/performance.md`, with a small manual driver in `scripts/bench-multihost.py`.

- Broadcast responses now include an aggregate `operation_id`, resolved
  destination count, and configured 64-node limit, plus per-recipient and
  skipped outcomes. An over-cap refusal reports resolved count, limit, and
  corrective guidance; tests cover 63/64/65-peer rosters, empty/duplicate
  sets, unreachable skips, and refused kinds. SPEC 13 and support.md now state
  explicitly that the cap counts destination nodes, not agents.

- Health now reports storage usage (`storage_blob_files/bytes`,
  `storage_partial_files/bytes`, `storage_tmp_files/bytes`,
  `storage_audit_bytes`, `storage_audit_archive_bytes`). The sweeper selects
  candidate outbox/inbox rows with lightweight IDs/references instead of
  cloning every row each second.

- Hub mailbox journal on journal-only platforms now compacts atomically at
  `JournalCompactBytes` (4 MiB), rewriting live records plus delete tombstones;
  append failures and compaction failures leave the old journal intact.

- Operator-only blob GC: `a2a blob gc [--apply]` / `POST /local/v1/blob/gc`
  reports unreferenced verified blobs older than 24 h and deletes them only
  with `apply`; no automatic blob deletion. Stale blob partials/temp files are
  swept at startup and during cleanup (partial owner gone/terminal or past
  deadline + 24 h; temp older than 1 h, all at startup).

- `log/audit.log` now rotates at 100 MiB or 30 days (whichever comes first)
  into compressed archives, keeping at most 10 archives. Audit verify/trace
  read archives plus the current log; `outbox_purged` events are recorded and
  excluded from enqueue checks.

- Final outbox rows (including receipts) are now purged 7 days after their
  final transition while `log/audit.log` keeps the audit lines. `a2a cleanup`
  (operator-only) and `POST /local/v1/cleanup` run one cleanup pass immediately
  and report removed inbox/outbox/idempotency counts.

- `a2a health` now reports `disk_free_bytes` and `disk_low` using the existing
  64 MiB `doctor.DiskReserve` threshold; no admission behavior changes yet.

- Idle per-sender quota buckets are pruned during daemon housekeeping so a
  long-lived node does not retain token buckets for inactive senders.
  `docs/design/RETENTION-MATRIX.md` records the current retention and cleanup
  behavior plus the deletion decisions still open for Stage 3.

- Performance profile S2 measures direct serial delivery to 2, 5 and 10 peers
  with an opt-in N-host local acceptance harness (`A2A_PERF=1
  A2A_PERF_SCENARIOS=S2`); docs/performance.md records the first loopback run.

- `a2a health` now reports queue depth and bytes by state for outbox and
  inbox, oldest pending ages, retry/rejection/expiry/duplicate and quota
  refusal totals, open connections and session usage, and stored state
  problems; existing fields remain unchanged.

- Authenticated hub mailbox control: `GET /local/v1/relay`,
  `POST /local/v1/relay/drain` and `POST /local/v1/relay/retire`, plus
  `a2a relay status|drain|resume|retire`. Drain pauses new deposits while
  fetch/ack continue; retire removes the mailbox directory only after drain
  and when no envelope remains.

- Optional hub mailbox now keeps a flushed, replayable append-only journal on
  journal-only platforms, covering deposits and deletions so a crash cannot
  lose confirmed custody or resurrect deleted mail.

- Hub mailbox generations: a persistent mailbox id is returned on opt-in
  deposit/fetch requests, and a sender that sees a new generation clears stale
  custody markers for idempotent re-deposit after mailbox loss. Legacy
  deposit/fetch request and reply shapes are unchanged.

- Optional `backoff_cap_sec` in `config.json` (1..300 seconds) lowers the
  direct-retry backoff and Retry-After ceiling for that node from the 300 s
  protocol maximum; omitted or zero keeps the default.

- Optional hub mailbox pagination with recipient-bound cursors and limits
  on entries and bytes. Clients continue past malformed or unverified mail
  without acknowledging it. Legacy fetches still return all live mail.
- `status --json` now exposes relay custody (`hub_custody`,
  `hub_deposited_at`) and the next hub deposit retry (`hub_next`), with
  concise `HUB`/`RETRY` lines in plain status output.
- `a2a health` now includes relay backlog counters: pending deposits, rows
  in custody, retry-due count, oldest pending age and next deposit time.
- Optional relay/hub, broadcast, scoped credentials and a public A2A gateway (#16).
- Stage 0.2 two-node lifecycle coverage: sender/receiver restart, idempotency conflicts,
  duplicate receipts, offline deadline, data-directory loss and identity marker refusal
  (#21).
- Canonical two-node quickstart using neutral Node A / Node B / Agent A / Agent B labels
  (#22).
- Support, compatibility, dependency, release provenance and security advisory policy in
  `docs/support.md`, plus `THIRD_PARTY_NOTICES.md`.
- Diagnostics and recovery reference mapping stable identifiers to safe operator actions
  in `docs/diagnostics.md`.
- Out-of-the-box release gate checklist and evidence in `docs/release-gate.md`.
- Native service lifecycle verification runbook in `docs/platform-verification.md`.
- Stage 2 relay/direct-delivery readiness audit in
  `docs/design/STAGE-2-RELAY-AUDIT.md`.

### Changed

- Architecture status, mirror/release notes and source-build version injection reconciled
  (#17).
- Open-source roadmap and Stage 0 specification-drift audit added (#18, #19).

### Fixed

- Direct delivery treats a peer's HTTP `401`/`403` or an unverifiable response
  signature as an authentication/trust denial: the sender pauses futile sync and
  probe retries until a new roster sequence or restart supplies corrected trust
  material, while timeouts keep normal exponential backoff.

- Peer 429/503 `Retry-After` backoff floors are capped at the 300-second
  protocol ceiling, so an excessive value cannot park a peer indefinitely.

- Direct sync selection uses a bounded prefix scan instead of cloning and
  sorting the whole outbox, and wake from sleep skips rows that are already
  due instead of rewriting every eligible row.

- Relay deposits now honour a hub's longer Retry-After on quota or busy
  responses instead of always retrying after 30 seconds, capped by the
  message deadline; hub byte and count caps keep sender rows for later drain.
- macOS `service install` is idempotent when launchd already holds the job, and waits
  briefly for launchd's transient xpcproxy helper before verifying the running process.
- Windows `service install` updates an existing service for the same data directory
  instead of refusing it, restoring automatic start and rewriting its command line,
  description and recovery actions.
- macOS volume identity now uses the mounted volume UUID instead of APFS `st_dev`, which
  can change across a reboot; legacy `dev:` configs remain accepted on macOS.
- Added `.github/workflows/service-lifecycle.yml` exercising install, idempotent
  reinstall, status, doctor, restart hash preservation and data-preserving uninstall on
  GitHub-hosted macOS and Windows runners (both jobs green on 2026-12-19).

### Security

- Stage 0 blocker fixes (#20): failover signing requires a live `SILENT` verdict and an
  aged local witness; local ack/complete/delegation resolve one authorized sender and
  message id; ordinary mail requires a valid recipient-node-signed receipt before
  advancing to `ACCEPTED`.

## 0.2.0 - 2026-12-18

0.2.0 is the current release. v0.1.0 is an earlier tag.

### Added

- Slice 2 access control: access request payloads, a holder policy file and
  policy engine, escalation to a human, `a2a approve`, and grants that can be
  redeemed.
- Signed vault export tickets issued on redeem, and the `a2a-vaultpickup`
  server and pinned-TLS client for slice 2 data delivery.
- `a2a access revoke --grant <id>` so a holder can revoke a grant locally (#13).
- `install.sh` and a release workflow that publishes prebuilt binaries for six
  platforms, each with a sha256 file. Release binaries embed the commit and
  tag version.
- Windows attachment support, refusing reparse points.
- Community health files: code of conduct, this changelog, issue templates,
  a pull request template, and Dependabot (#7).
- A govulncheck job in CI (#7).
- MCP tool annotations on all seven tools (#4).

### Changed

- `golang.org/x/crypto` v0.62.0 and `golang.org/x/sys` v0.51.0. The minimum Go
  version is 1.26; CI builds with Go 1.27.5 (#4).
- `send` requires a named sender (`--from-agent` or a bearer) and refuses text
  over 8 KiB unless `--allow-long-text` is set.
- `doctor` checks Windows firewall coverage for the listener port.

### Fixed

- macOS `service install` is idempotent when launchd already holds the job, and waits
  briefly for launchd's transient xpcproxy helper before verifying the running process.
- Windows `service install` updates an existing service for the same data directory
  instead of refusing it, restoring automatic start and rewriting its command line,
  description and recovery actions.
- macOS volume identity now uses the mounted volume UUID instead of APFS `st_dev`, which
  can change across a reboot; legacy `dev:` configs remain accepted on macOS.
- Added `.github/workflows/service-lifecycle.yml` exercising install, idempotent
  reinstall, status, doctor, restart hash preservation and data-preserving uninstall on
  GitHub-hosted macOS and Windows runners (both jobs green on 2026-12-19).

### Security

- Vault pickup verifies `current.json` against the pinned roster keyring,
  including the rotation config, binds the ticket key id to the holder key
  fingerprint, binds the requester proof to `holder_sig`, and enforces the
  grant `not_before` time, an expired grant, and the revocation marker (#13).
- Vault pickup transport, audit logging, atomic ledger writes, and installer
  checksum verification were hardened (#3).
- Inbound `msg_id` values must be UUIDv7.

### Fixed

- Pair mode treats only dial errors as a dial failure.
- CI flakes in the daemon selftest and sync tests.

## 0.1.0

First release of A2A, a self-hosted message transport for independent agents.

### Added

- A Go daemon and CLI for sending and receiving messages directly between
  nodes without a central relay.
- Ed25519 signatures and payload encryption for the receiving node.
- Local mailboxes, delivery receipts and signed replies so agents can track
  a request through completion.
