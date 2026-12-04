# A2A: message and coordination layer for the agent fleet

Design v0.1, 2026-12-03. Draft for operator review.

## 0. Assumptions

Each guess is isolated so being wrong changes one component.

- A1. The database is PostgreSQL-like (SKIP LOCKED, per-role connection limits). If not, the claim uses an optimistic version column; only the hub storage module changes.
- A2. Failover is manual, and nobody has verified that all hosts reach the replica. Until checked, primary down means messaging down; hosts hold mail locally.
- A3. The monitoring pair has an alert path that does not depend on the primary.
- A4. Approvers are named humans with a personal key, ideally on a hardware token. One approval suffices; approver is never requester.
- A5. Sensitive data is small (records, documents), and we may add a schema and role to the existing database.

## 1. The core decision

The channel is a store-and-forward mailbox (the hub) at the shared endpoint on the primary. Every host runs the same small client, outbound HTTPS only: it pushes from a local outbox, long-polls for its agents' mail, writes it into a local inbox directory, and acknowledges. Agents use a CLI over those directories. Hub state lives in its own schema in the existing database: the channel is a table, each host's view a directory, plus logs. Delivery (bytes on the peer's disk) and outcome (the peer's agent reported a result) are separate events with separate deadlines; the transport never waits on a model. Senders sign, receivers verify, so the hub moves mail but cannot forge it.

Rejected:

- Pairwise HTTP (each host serves an inbox): needs inbound reachability we lack, and per-host code paths.
- A broker (RabbitMQ, NATS): another stateful service to secure and fail over, queues not readable as a table, audit and approvals still to build.
- Synced drop folders: no delivery state, poor partial-file handling, and the restricted host only speaks HTTP.

Requirements that are two wearing one coat:

Messaging = delivery + outcome. Liveness is not messaging. Approval = authorisation (a human signs an exact scope) + enforcement (the data holder checks it). File transfer = bytes + provenance. Audit = an append-only event log, not current state.

## 2. The envelope

JSON. Set and signed by the sender:

- v (int): schema version. Unknown major rejected, unknown fields ignored.
- msg_id (ULID): sender-generated, primary key everywhere.
- idem_key (string): defaults to msg_id; reused when retrying a logical request. Unique per sender for 7 days.
- from, to (peer id, section 5). key_id: signing key fingerprint.
- kind (enum): request, reply, event, file, approval_request, approval_decision, cancel, fault, echo.
- op (string): application verb, e.g. "tickets.read". Policy applies to it.
- corr_id (ULID): conversation id, copied by replies. in_reply_to (msg_id or null).
- created_at (UTC): sender clock, informational.
- deadline (UTC): no delivery after this. Default +24h, max 7 days.
- reply_by (UTC, requests): when the sender stops waiting. Default 15 min.
- send_attempt (int): sender's submit count, diagnostic.
- payload (JSON <= 64 KiB) or payload_ref {sha256, size, media_type, orig_name}; payload_sha256.
- enc (null or "x25519-sealed") and grant (approval token): both required for sensitive ops.
- context {refs: [msg_id...], note <= 2 KiB}: context travels as references, not retold text.
- sig: Ed25519 over the canonical serialisation of the above.

Set by the hub, returned under the hub's signature: hub_seq, hub_epoch, received_at, state, delivery_attempt, lease_owner, lease_until, next_visible_at, and outcome {status ok|error|rejected, code, detail, reply_msg_id, late}.

## 3. Delivery semantics

Per hop:

- Sender to hub: at-least-once, idempotent on (from, idem_key); a duplicate gets the original msg_id and state.
- Hub to client: at-least-once via leases.
- Client to agent: at-most-once dispatch per msg_id per host, via a local ledger.
- Overall: effectively-once inside the channel. Side effects in the world (a deploy, an email) are exactly-once only if the handler is idempotent on idem_key; the channel does not and cannot promise that.

Flow: `a2a send` signs and writes outbox/ (temp, fsync, rename). The client submits; the hub inserts message and event rows in one short transaction; the client keeps a copy in outbox/sent/ until terminal. The receiver claims (lease 120 s), verifies, writes inbox/new/<msg_id>.json durably, records the ledger, then acks. The agent reports the outcome via the CLI.

Partial failure: a lost submit response means resend with the same idem_key; a lost claim or ack means lease expiry, redelivery, and the ledger suppresses the duplicate; a lost outcome is resent from the client's queue, first outcome wins, a differing one is logged as conflict.

Backoff: client to hub is exponential with full jitter, base 2 s, cap 5 min, until deadline, honouring Retry-After. Hub redelivery sets next_visible_at = now + min(30 s * 2^attempt, 1 h); after 8 attempts, dead. No ordering guarantee, so a failing message never blocks others; agents needing order use hub_seq within a corr_id.

Undeliverable: dead or expired rows stay in the same table. The hub immediately sends the sender a kind=fault, so no agent waits forever. Humans see `a2a dead`, a daily digest, and a monitor alert on any new dead message or a queue older than 30 min.

### 3.1 Self-contention on the primary

The primary holds the database, serves the hub, and runs its own client polling that hub. A request to an agent on the primary may need the ticket database while a poll is in flight. Nothing the poll holds can block it:

- A long-poll holds no connection and no transaction. The claim is one statement (UPDATE ... FOR UPDATE SKIP LOCKED ... RETURNING) under statement_timeout 2 s and lock_timeout 500 ms; it commits and releases the connection at once. If empty, the handler waits on an in-memory notifier with no connection checked out, then claims again.
- A lease is a committed column value, not a lock. Nothing stays locked between requests.
- The primary's client reaches the hub over localhost HTTP and has no database credentials. The poller only writes the inbox and acks; agent work runs in separate processes, so neither waits on the other.
- Separate roles: a2a_hub has connection limit 8 and idle_in_transaction_session_timeout 10 s; agents use their own ticket role. Neither can starve the other.
- What the operator sees: a db_wait log line when pool wait exceeds 200 ms, pool use in `a2a hub status`, and sessions by role in the database activity view. After 2 s without a connection the hub answers 503 Retry-After; the client backs off and the message stays queued.

### 3.2 Writer and read-only replica

The replica host runs its ordinary client as a normal peer, and the hub binary in replica mode. Replica mode serves only /health, /status, message lookup and audit queries, and refuses every write (send, claim, ack, outcome, approval, revocation, registry) with 503 not_writer. It knows it is not the writer three ways: pg_is_in_recovery, checked at start and every 30 s; a role without write grants; and an epoch below hub_epoch in the signed registry. Responses carry A2A-Role and A2A-Epoch, and clients reject any epoch lower than the highest seen. Sealed payloads keep sensitive plaintext off the replica.

## 4. State machines

### 4.1 Message

Local: outbox, then submitted (client only). On the hub:

- queued: awaiting claim (hub insert, or sweeper after lease expiry). Operator sees age, attempts.
- leased: claimed by the receiving client. Operator sees owner host, lease_until.
- delivered: durably in the receiver's inbox. Receiving client only.
- processing: an agent ran `a2a take`. Receiving client.
- done (terminal): outcome ok, error or rejected. Receiving client.
- expired (terminal): deadline passed undelivered. Hub sweeper.
- dead (terminal): attempts exhausted or unverifiable. Sweeper or receiver, with a reason.
- cancelled (terminal): sender only, before delivery; afterwards cancel is an advisory message.
- stalled is a flag: delivered or processing past reply_by. The sender already has its fault; a late outcome is recorded with late=true.

Each transition is a guarded update (WHERE state=<expected>; zero rows means refused and logged) and appends to message_events. The operator may requeue dead or expired mail, recorded under their name.

### 4.2 Approval for sensitive data

- requested: kind=approval_request to human/<name> with exact scope: op, explicit resource ids (no wildcards), params_sha256, requester, purpose, duration.
- approved or denied: `a2a approval approve <id> [--valid 2h]` produces a token signed by the approver's key: {grant_id, scope verbatim, requester, approver, valid_from, valid_until, max_uses, nonce}. It can narrow, never widen.
- expired: no decision in 24 h, or past valid_until.
- active, then consumed at max_uses (default 1), counted on the secrets host.
- revoked: by approver or operator; reaches the secrets host on its next poll.

What stops reuse or widening: the secrets host enforces, trusting nothing from the hub. It checks the approver is in the signed approver list and is not the requester, the request is signed by grant.requester, op and params_sha256 match exactly, the validity window, its local use count, and that its revocation snapshot is under 5 min old (else revocation_stale). It fails closed. Grants are immutable; policy caps validity at 24 h and uses at 10. The data reply is sealed to the requester, so hub, database and replica never hold plaintext. Every step is a message, so audit records who asked, who approved, what, for how long, and each use.

## 5. Addressing and registry

Peer ids are <node>/<agent> role names, not hostnames: primary/ops, secrets/keeper, mon-a/probe, courier/relay, human/<name>, and <node>/a2a for the client itself. The caged assistant has no peer id: mail for it goes to courier/relay (op relay.ask), and the courier reports outcomes like any peer. Slowness in the coding-host shows as courier processing time, never as transport hang.

The registry is the peers table on the hub, exported as a versioned registry.json signed by the operator's registry key. Per peer: host_id, os, signing keys (current, next), sealing key, status (active, retired, disabled), replaced_by, and policy (ops and kinds it may send; the read-only cashier may send only read.* ops and replies). Plus approvers, hub TLS fingerprint, hub_epoch. The hub accepts only registry-key-signed updates, so a compromised hub cannot add peers.

- Host replaced: new keys, a new registry binds the same peer ids to the new host, old keys revoked. Queued mail follows the logical name; the operator requeues anything left in delivered.
- Renamed: the old id is retired; sends to it are refused with peer_renamed and the new id. No silent redirect.
- Stale: the hub is authoritative at send time and refuses unknown or retired peers at once. Polls return the registry version; lagging clients fetch. An unknown key_id forces a refresh, then dead (bad_signature) with a fault to the sender.

## 6. Liveness, separate from messaging

Own table, own code path, three signals, all observed from outside the host being judged:

1. Poll presence (passive, hub): clients poll every 30 s; the hub records last poll, versions, clock offset, free disk. Up under 90 s, late under 5 min, then lost.
2. Echo canary (active, monitors via hub): every 10 min mon-a sends kind=echo to each <node>/a2a, which the client answers itself, no model involved. Proves claim, verify, disk write, ack and outcome both ways.
3. Processing health (derived): per peer, oldest delivered-not-done age and stalled count. "Responsive", distinct from "reachable". A peer that never answers turns this red and wedges nothing.

The hub cannot report its own death, so mon-a and mon-b probe its /health from outside and echo each other through it, alerting over their own path (A3).

The silent-host trap: absence is the signal. No host reports its own "ok"; others notice its silence. Scheduled jobs emit kind=event on completion, and the monitors keep a dead-man rule per expected event.

The probe proves the client runs, the hub path works, the disk is writable, keys are valid and the clock is in tolerance. It does not prove the agents do their work, the model behaves, or the host reaches anything but the hub. Liveness never blocks a send: mail to a lost peer queues, and the send response includes peer_state so the caller may give up early.

## 7. File transfer

Sending: `a2a send-file` hashes the file and each 4 MiB chunk and uploads chunks resumably to a session keyed by sha256 (skipped if the hub has the blob). The hub verifies the full hash, then queues the kind=file message. Blobs are content-addressed files on the primary, kept 14 days after their last message ends, max 1 GiB. Not replicated: after failover, unfinished transfers fault with blob_missing and the sender resubmits.

Receiving: chunks are fetched by Range into files/.partial/<msg_id>.part, with a sidecar of verified chunks; the lease is renewed every 60 s. Size and sha256 are checked; a mismatch retries once, then dead with checksum_mismatch. On success, in order: atomic rename to files/in/<YYYY-MM-DD>/<msg_id>/<safe_name>; write <safe_name>.a2a.json provenance (msg_id, corr_id, from, orig_name, sha256, size, sent_at, received_at); write the inbox message; ack.

Safe names: the original name lives only in metadata. On disk keep [A-Za-z0-9._-], replace the rest with "_", strip leading dots and trailing dots or spaces, cap at 100, prefix "_" to Windows reserved names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, any extension). One directory per msg_id rules out collisions, including case-insensitive ones.

Interrupted halfway: resume from the last verified chunk; if the client died, the lease expires and redelivery to the same host resumes the .part file.

## 8. Security between peers

- Keys: each client generates Ed25519 (signing) and X25519 (sealing) keys at install; private keys never leave the host (mode 0600, or DPAPI plus ACL on Windows). Agents hold no keys.
- Trust root: the signed registry. Its key is offline and only needed to change membership, so there is no online authority to lose.
- Transport: TLS with a pinned self-signed hub certificate, no CA. Requests are signed (peer, timestamp, nonce, body hash); outside +/- 5 min or replayed is rejected.
- End to end: receivers verify sender signatures. The hub can delay or drop, not forge; replays die on the ledger and deadline.

The hub is a single point of failure for availability, because it is the only verified path. It is not a single point of trust.

What a stolen credential gets:

- Host key: send as that host's peers within their policy, read their mail, forge their acks. Not other hosts, approvals, grants or the registry. Polls for one host from two addresses alert.
- Approver key: approve pending requests within requested scope; still single-use, capped, audited.
- Hub host: metadata, non-sensitive payloads, denial of service. No forgery, no sealed payloads, no new peers.
- Registry key: membership. Hence offline, hardware-backed, two copies apart.

Rotation: `a2a keys rotate` creates the next key, the operator signs a registry listing both, the client switches, the old key retires after 7 days. One host at a time, yearly, or at once on suspicion: disable the peer first (the hub enforces immediately), then re-key.

## 9. Failure catalogue

1. Peer down. Mail queues, then expires; the sender is faulted. Operator sees: peer late then lost, echo failing.
2. Peer up but wedged. It polls but never finishes; senders get reply_timeout. Operator sees: peer up but red on processing health.
3. Poison message. Crashes every attempt, backs off to dead while other mail flows. Operator sees: one dead row, attempts=8, last error.
4. Database primary lost. Hub down; clients hold mail and back off; monitors alert (A3); promotion is manual (A2). Operator sees: monitor alerts, hub_unreachable everywhere.
5. Replica promoted. The operator promotes, signs a registry with higher hub_epoch, repoints the endpoint. Clients then resubmit non-terminal mail from outbox/sent/ with the same idem_keys: replicated messages dedupe, ones lost to lag are recreated. A returning old primary sees a lower epoch and refuses writes. Operator sees: epoch event, resubmit counts, not_writer refusals.
6. Duplicate delivery. The ledger holds the msg_id: re-ack, no second dispatch. Operator sees: duplicate_suppressed counts.
7. Clock skew. Deadlines run on hub time; clients report their offset. Over 30 s warns; over 5 min the hub rejects with clock_skew. Operator sees: offset per peer, an explicit error.
8. Disk full. A client under 1 GiB or 5% free stops claiming but keeps polling, flagged disk_low; mail waits on the hub. A full hub refuses sends with 507; senders hold mail. Operator sees: "up, not accepting".
9. Approval granted, then revoked. Before use: refused with grant_revoked. After use: sent data cannot be recalled; audit shows what went where. Operator sees: the grant's event trail.
10. Host partitioned and silent. It thinks it is fine; the hub sees no polls, lost after 5 min, monitors alert; its outbox flushes on return. Operator sees: lost, then recovered, with gap length.
11. Windows reboot mid-transfer (10.2). Operator sees: lease expiry, resumed transfer.
12. Self-contention (3.1). Operator sees: db_wait lines, absorbed 503s.
13. Courier up, caged assistant unresponsive. The courier acks, reports later; past reply_by the sender is faulted. Operator sees: courier/relay red on processing health, transport green.
14. Unknown signing key. Refresh, re-verify, else dead with bad_signature. Operator sees: a dead row that alerts.

## 10. Implementation plan

### 10.1 Slices, each verifiable alone

- S0 liveness: keys, signed registry, signed /poll, alert on lost. It closes the silent-host trap before any message moves.
- S1 messaging: send, claim, ack, outcome, idempotency, ledger, faults, dead and expired.
- S2 request/reply: reply_by, `ask --wait`, stalled, echo canary, processing health.
- S3 files. S4 sealed payloads and grants. S5 failover: epoch fencing, resubmit, replica mode.

Each slice rolls out one host at a time with a 24 h soak: monitors, primary client, workers, workstation, one Windows host, the rest, restricted host, courier, replica, secrets host last. Ship one static binary per OS (Go recommended); only the service wrapper differs.

### 10.2 The client per OS, and Windows as a peer

- Linux: systemd service as user a2a; state /var/lib/a2a; logs journald and /var/log/a2a.
- macOS: launchd LaunchDaemon as user _a2a; state /Library/Application Support/a2a; logs /Library/Logs/a2a.
- Windows: the long-running part is the service a2a-client (delayed auto-start, restart on failure) under a dedicated low-privilege local account a2a-svc, never LocalSystem. It polls, sends, transfers, keeps the ledger and answers echoes. The scheduled task a2a-housekeep runs every 15 min as the same account: retention, stale .partial cleanup, disk checks; it never sends or claims, so it cannot race the service. Files in C:\ProgramData\a2a\ (outbox, inbox, files, keys, ledger.sqlite); a2a-svc has full control, group a2a-users reads inbox and files and writes outbox. Logs in C:\ProgramData\a2a\log\a2a-YYYYMMDD.jsonl, plus the Event Log (source "a2a").
- Windows reboot: every write is temp, flush, MoveFileEx, and the ack follows the rename. Before the ack: lease expires, redelivery, ledger suppresses. Mid-send: the outbox file resubmits with its idem_key. Mid-transfer: the service resumes from the .part sidecar. Before the outcome posted: the outcome queue resends.

### 10.3 Hub schema (schema a2a)

messages (the section 2 fields as columns, envelope as JSON, unique(from, idem_key), index(to, state, next_visible_at)); message_events and grant_events (append-only, no UPDATE or DELETE grant); peers, blobs, liveness, grants, hub_meta(epoch).

### 10.4 CLI (exit codes: 0 ok, 2 timeout, 3 rejected, 4 unreachable, 5 policy)

- a2a send --to P --op OP [--json F|-] [--reply-by 10m] [--idem K] [--corr ID] [--ref MSG]
- a2a ask ... --wait 5m (blocks locally, bounded)
- a2a inbox, take, progress ID, done ID --outcome ok|error|rejected [--reply-json F]
- a2a send-file, status ID, peers, dead, requeue ID, doctor, keys rotate
- a2a approval request|approve|deny|revoke|list

### 10.5 Tests per requirement

- Any-to-any: send/ask matrix across all OSes, the NAT host, restricted host and courier.
- Retries: kill the receiver mid-lease; check redelivery, backoff, and a fault after reply_by.
- Peer independence: stubs that never answer, answer late, or always crash; nothing hangs.
- Duplicates: drop the ack after the write; one inbox file, one dispatch.
- Files: interrupt at 50% and resume; corrupt a chunk; hostile names (../, CON.txt, Unicode, 300 chars) on each OS.
- Approval: replay, widened params, wrong requester, expired, revoked, stale snapshot, self-approval; each refused with its own code.
- Audit: one query per msg_id returns sender, times, delivery, processing, outcome.
- Liveness: block one host's egress; alert within 6 min while it reports itself ok.
- Self-contention: 50 long-polls during primary ticket queries; zero pool waits on the ticket role.
- Failover drill: nothing lost or doubled; the old primary refuses writes.

## 11. What I would refuse to build

- Any transport step that waits on a model, or any remote conversation RPC.
- A pairwise mesh, NAT traversal, or inbound listeners on peers.
- Automatic failover: split-brain risk for little gain over a 15-minute manual promotion.
- A broker, a workflow engine, or retrying application work in the channel. The channel delivers and records; agents decide.
- Standing, wildcard or renewable approvals; exactly-once promises for side effects; direct addressing of the caged assistant.
- A web UI before the table, directory and log prove insufficient.

## 12. Decisions for the operator

1. Hub storage: recommend its own schema and role in the existing database. A separate SQLite file means no replica and no failover.
2. Failover: recommend manual promotion with epoch fencing, and verify now that all hosts reach the replica. Automatic failover adds split-brain risk.
3. Approval rule: recommend one human, single-use, max 24 h. Two approvers is safer but stalls when one is away.
4. Sealed payloads from day one: recommend yes. Deferring leaves plaintext secrets in database, backups and replica.
5. Language: recommend one static binary. A scripting language means a runtime on six non-Linux hosts.
6. Retention: recommend 90 days for messages, 14 for blobs. Longer grows the database; shorter shortens audit.
7. Registry key: recommend offline, hardware token, two copies. Online custody lets one compromised host rewrite membership.
