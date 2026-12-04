# A2A convergence sheet (round 3)

Builds on DESIGN-v2.md, which stands and is not restated. ASCII only.

## A. Reconciliation with four operational facts

### A1. Local disk only

A2A never reads or writes the fleet's relational database for its own
progress. All its state is in its own data directory on the host's internal
system disk. Holder queries are read-only SELECTs from named templates; the
single-use ledger lives in the holder's local `state.db`, not in the relational
database.

| Artifact | Lives on | Never on |
|----------|----------|----------|
| Keys, roster, `state.db` (outbox, inbox, dedupe, audit, access ledger), blobs, logs | Internal system disk (`/var/lib/a2a`, `/Library/Application Support/a2a`, `%ProgramData%\a2a` or `%LOCALAPPDATA%\a2a`) | Replicated volume, removable volume, network share |
| Files an agent saves with `fetch_blob` | Wherever the agent says | -- (copy only; the original stays in the blob store) |

Enforcement: at start-up and every 60 s, the daemon checks that its data
directory is on a fixed, local, writable volume, and that it holds the same
volume id and the same `node-id` marker file as at `init`. If the check fails,
it stops with `DATA_DIR_LOST`. It never re-creates an empty store, because an
empty store would mean an empty dedupe table, which means duplicates, and no
keys, which means a new identity.

If the external volume disappears, the first thing that breaks is agent work
on that volume. `fetch_blob` to a path on it returns `DEST_UNAVAILABLE`.
Messaging, receipts and liveness keep running. On the replica host, A2A is an
ordinary node and never serves sensitive data (D9).

### A2. Site-wide power event (11 hosts back within 2 minutes)

- **Steady state:** about 130 requests per minute across the fleet. That is
  roughly 70 probes (each host probes about 7 listeners every 60 s) plus 56
  polls (4 undialable hosts poll 7 listeners every 30 s).
- **Required at start-up:**
  - A random first-contact delay of 0 to 30 s.
  - On failure, exponential backoff with full jitter: the delay is a random
    value between 0 and min(300 s, 2 s x 2^n).
  - Probes stay on their fixed 60 s schedule. A failed probe never triggers
    an extra attempt.
- **Worst case:** 110 ordered pairs x about 6 attempts in the first 2 minutes
  is about 660 attempts, a peak of about 330 per minute. That is 0.5 per
  second per host, and almost all of them are instant "connection refused"
  replies.
- **Why the retry storm cannot be what keeps everyone down:**
  1. Each host opens at most 4 outbound peer connections at a time.
  2. Each listener admits at most 8 concurrent sessions. Above that it
     answers `503` with `Retry-After` set to a random 5 to 30 s, and clients
     treat that as a floor.
  3. The first sync after a restart is capped at 64 envelopes or 1 MiB, so a
     backlog drains in paced batches.
  4. Blob transfers start only after a peer has been `UP` for 2 consecutive
     probes.
  5. A success resets backoff for that peer only, and re-jitters it.

  Load is therefore bounded by these caps, not by how many hosts reboot
  together.

### A3. Coordinator handover

- **No shared or delegated keys.** Each coordinator signs only with its own
  key. A copied key would make it impossible to tell which host signed.
- **Recommendation:** make the reliably-up coordinator the standing roster
  signer. Handovers then become rare, planned events. When the signer expects
  to be away, it first signs a roster version that moves `roster_signer` to
  the other coordinator.
- **Sequence numbers nodes see:** one roster counter, hash-chained, whoever
  signs. For example: 41 (signed by A), 42 (signed by A, moves the signer to
  B), 43 (signed by B). Announcements use separate counters per issuer
  (`A:17`, `B:9`) and are never merged into one counter.
- **A roster from B that A never acknowledged.** No acknowledgement from A is
  needed. Validity means: signed by the signer named in the node's current
  roster, with `prev` matching that roster's hash.
  - If the node already holds 42, it accepts 43.
  - If the node missed 42, it fetches 42 from whoever offered 43 and verifies
    the chain (A then B). If it cannot get 42, it parks 43, logs `ROSTER_GAP`
    and retries on every sync.
  - If B signed without any handover version, every node rejects it with
    `SIGNER_NOT_AUTHORISED` at ALERT level. B's announcements are unaffected.
  - If A returns while B is the signer, A's roster signatures are rejected
    until a version moves signing back to it.
- **Unplanned loss of the signer:** root procedure P1 (DESIGN-v2 section 7.7).

### A4. Human approval action

- **Who and where:** the named human approver, on their own machine (any host
  with A2A installed), runs `a2a approve <request_id>` in an interactive
  terminal.
- **What blocks agents:**
  - The command refuses to run if stdin is not a terminal.
  - No agent adapter exposes it.
  - The approver key is an OpenSSH `ed25519-sk` hardware-token key. A
    physical touch is required, and signing uses `ssh-keygen -Y sign`
    (SSHSIG format), which is standard on all three operating systems.
- **What it produces:**
  1. An `access.decision` JSON document (DESIGN-v2 section 10.4) with an
     SSHSIG signature.
  2. A copy in `approvals/<grant_id>.json` on the approver's machine.
  3. The decision sent directly to the holder, with a copy to the requester.
  4. Audit rows on all three hosts.
- **How the holder verifies it without trusting the requester:**
  - The signature verifies against an approver key that is listed in the
    roster for that dataset and also confirmed locally on the holder.
  - `request_id`, `scope_hash` and `requester` match the request the holder
    stored itself. The hash is computed by the holder; nothing the requester
    supplies is used.
  - The time window is valid on the holder's clock.
  - `grant_id` has not been used.
  - The D17 rules pass.
  - The requester is at most a courier for the signed file. If it alters the
    file, the signature fails.

## B. Implementation posture

### B1. Language: Go

1. `CGO_ENABLED=0` builds static binaries for all six OS and architecture
   targets from one machine, with no runtime dependency.
2. The standard library and `x/crypto` / `x/sys` cover Ed25519, X25519,
   ChaCha20-Poly1305, TLS, HTTP and Windows services.
3. It is a small, deliberately plain language. A three-person team that did
   not write this document can read all of it, and `go mod vendor` puts every
   dependency in the repository for audit.
4. `-trimpath` builds are reproducible, so a released binary can be rebuilt
   and checked against its published checksum.
5. Known audit cost: pure-Go SQLite (`modernc.org/sqlite`) is
   machine-translated C. It is accepted on SQLite's own test record; the
   fallback is `CGO` SQLite on each target.

Second language: only one stdlib-only Python file (`a2a_client.py`, under 300
lines), because the two Python runtimes import tools in-process. The MCP
server is inside the Go binary, so there is no Node and no npm.

### B2. MCP tool surface (minimum set)

Every tool reads or writes only the local daemon and returns within 2 s. The
one exception is `a2a_fetch_messages` with `wait_s`, which waits up to 30 s on
the local inbox only. No tool contacts a peer's model or waits for it.

| Tool | Arguments | Returns |
|------|-----------|---------|
| `a2a_send_message` | `to` ("node" or "node/agent"), `text`, `kind`? (`msg.text`, `msg.task`, `msg.reply`, `knowledge`; default `msg.text`), `attach_paths`? [str], `correlation_id`?, `in_reply_to`?, `idempotency_key`?, `deadline_s`? (default 86400), `require_path`? (false) | `{msg_id, state: QUEUED or WAITING_PATH, deadline, path: {mode, evidence_age_s}}` or `{error: UNROUTABLE, NO_CURRENT_PATH, UNKNOWN_PEER, DISK_LOW or TOO_LARGE, detail}` |
| `a2a_message_status` | `msg_id` or `correlation_id` | `{items: [{msg_id, to, state, attempts, accepted_at, processed_at, outcome, outcome_detail, deadline}]}` |
| `a2a_fetch_messages` | `max`? (10), `kinds`? [str], `correlation_id`?, `wait_s`? (0 to 30) | `{messages: [{msg_id, from, from_agent, kind, text, correlation_id, in_reply_to, created_at, deadline, attachments: [{blob_id, name, size, content_type, ready}]}]}`. Fetched messages become TAKEN and the sender gets a "processed" receipt. |
| `a2a_complete_message` | `msg_id`, `outcome` (`done`, `failed` or `rejected`), `detail`? | `{ok: true}` and an outcome receipt to the sender |
| `a2a_list_peers` | none | `{peers: [{node, mode, runtime, verdict, evidence_age_s, expected_delivery_s: {to, from}}]}` |
| `a2a_fetch_blob` | `blob_id`, `dest_path` | `{path, size, sha256, verified: true}` or `{error: NOT_READY, NOT_ADDRESSED_TO_YOU or DEST_UNAVAILABLE}`. Copies from the local store only; the transfer itself was already done by the daemon. |

## C. Deliver

### C1. Operator decision sheet (9 decisions)

| # | Question | Options | Recommendation | Wrong choice, six months on |
|---|----------|---------|----------------|-----------------------------|
| 1 | Two machines that cannot reach each other: what happens? (D1) | A refuse; B fix the network; C declared relay via a third host | A, plus B for the pairs that matter | C: the relay becomes a hub whose outage silences those pairs. A alone: humans go back to copying text for those pairs. |
| 2 | Which coordinator signs the member list day to day? (A3) | A the one that is up most; B the "first" one, with master-key handovers | A | B: the master key leaves the safe every week and ends up stored on a laptop. |
| 3 | May one person release sensitive data to an agent alone? (D17) | A yes, recorded and reviewed later, with two people for the most sensitive data; B always two people; C never | A, naming a reviewer and at least one `dual_control` dataset | B or C: requests stall and people go back to manual copies. A without a reviewer: nobody ever reads the reviews. |
| 4 | When does gated access go live? (D16) | A slice 2, holder-only mode; B slice 4 | A | B: sensitive data keeps moving by hand, unaudited, for months. |
| 5 | Keep a second emergency key stored apart from the master key? (D14) | A yes; B no | A | B: a stolen master key means visiting all 11 hosts by hand. |
| 6 | Which machines run without a background service, and how often do they check in? (D15) | A workstation and treasury machine, every 5 min; B every 1 min; C a service everywhere | A | C: the service is uninstalled after a complaint and the host silently drops out. B: users notice the constant popups. |
| 7 | May machines pass the signed member list on to each other? (D2) | A yes; B only from a coordinator | A | B: revoking a stolen key takes days to reach NAT-only hosts. |
| 8 | Are stored messages readable on disk? (D8) | A readable, except access traffic; B everything encrypted | A | B: nobody can debug, so encryption gets switched off. A on travelling laptops: a stolen laptop leaks messages. Pair A with full-disk encryption. |
| 9 | Where does the approver's signing key live? (A4) | A hardware token; B passphrase-protected file | A | B: any process running as the approver's user, including an agent, can try the file; the approval step becomes theatre. |

### C2. Slice-1 build plan

Slice 1 now includes minimal blobs (whole files, with resume), because the
acceptance tests require a file.

```
a2a/                        Go module, vendored dependencies
  cmd/a2a/                  subcommand dispatch (daemon, poll, send, mcp, fleet, ...)
  internal/envelope/        RFC 8785 canonical form, sign, verify, payload encryption
  internal/roster/          load, verify chain, pin root
  internal/store/           SQLite schema and migrations: outbox, inbox, dedupe, audit, peers, witness
  internal/sync/            /v1/sync client and server, pair modes, backoff, admission caps
  internal/probe/           probes, heartbeats, verdicts
  internal/blob/            content-addressed store, chunked transfer, resume
  internal/localapi/  internal/mcp/  internal/service/
  clients/python/a2a_client.py
  test/bench/               firewall rules per OS, packet-capture checks, T1..T8 scripts
  docs/ENVELOPE.md  docs/LOCALAPI.md  docs/RUNBOOK.md
```

Acceptance tests. The bench has two hosts, A and B, each capturing packets on
its own interface. A third host C runs no A2A.

- **T1 Push.** A sends text to B and B fetches it. A's status reaches DONE,
  and `a2a audit verify` checks B's signed receipts offline.
- **T2 One-way.** Inbound to A is blocked. Messages flow both ways. B to A
  takes at most poll interval + 5 s.
- **T3 File.** A sends a 200 MiB file to B. The SHA-256 matches, and the
  message becomes AVAILABLE only after verification.
- **T4 Resume.** B is killed at 50% of the transfer. After restart the bytes
  transferred total less than 1.2 x the file size, and the hash is correct.
- **T5 No third party.** Across T1 to T4, every A2A packet in both captures
  has endpoints {A, B}. C's capture shows zero A2A packets.
- **T6 Dedupe.** B's reply is dropped after B has committed the message. A
  retries. B's inbox has one copy, and the audit shows `attempts=2`.
- **T7 Unroutable.** Neither host has a listener. `send` exits 3 within 1 s
  and leaves no outbox row.
- **T8 Indifference.** No agent runs on B. A's message is ACCEPTED within
  2 s and is UNPROCESSED at its 60 s deadline. No connection stays open
  longer than 30 s.

First day runbook (listener L, workstation W):

1. **Before the day:** build and checksum the release. Generate the root and
   recovery keys offline. Write `predictions.txt` with the expected mode for
   L to W and W to L.
2. On L: `a2a init --node lin-01`, `a2a service install`, and open TCP 7443
   to fleet networks only. On W: `a2a init`, then the service or
   `a2a schedule install --every 5m`.
3. Sign roster v1 offline. Copy it into `roster/incoming/` on both hosts and
   pin the root fingerprint.
4. Run `a2a fleet` on both hosts and compare the result with
   `predictions.txt`.
5. Run T1 to T8 and keep their output.
6. Send the first real hand-copied task through A2A instead.
7. **End of day:** check `a2a status`, `a2a audit trace --since today` and
   ERROR lines, then decide go or no-go for the NAT-only host tomorrow.
   Rollback is stopping one service; nothing else depends on it.

### C3. First-week logging, and the one number

For the first week, log at DEBUG level and keep everything (a few MB):

- Every sync attempt: peer, initiator, result, error class, latency, bytes.
- Every probe and heartbeat.
- Every pair-mode change, with the old mode, new mode and reason.
- Every message state transition, with timestamps.
- Dedupe hits, backoff state, clock offset, free disk, and no-daemon run
  start and end times.

`a2a report --day` summarises each day.

**The one number: pair-mode agreement.** It is the share of pair-minutes in
which the measured mode equals the mode predicted in `predictions.txt`.
- 99% or above: the network model is right.
- Below 95%: stop adding hosts and fix the model or the network first.

## Not covered here

Detailed approval UI wording and reviewer workflow belong in docs/RUNBOOK.md.
The full envelope and local API schemas belong in docs/ENVELOPE.md and
docs/LOCALAPI.md.
