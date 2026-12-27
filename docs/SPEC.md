# A2A SPEC (normative)

Status: normative. Where this file and DESIGN.md, DESIGN-v2.md or
CONVERGENCE.md differ, this file wins; each difference is listed under
"Superseded". MUST, MUST NOT and MAY carry their RFC 2119 meaning.
Precondition (D1): two hosts that exchange messages can reach each other in at
least one direction. Making that true is the network's job. Relay is optional
and off by default. While it is off, A2A has no relay and no queue that waits
for someone else to forward: an undeliverable message stays in the sender's
own outbox, and while that sender is asleep nobody delivers it. While it is
on, one configured node may store sealed envelopes for peers that are offline
and hand those same bytes back when they return (section 12). The no-relay
guarantees in this document apply only while relay is off.

## 1. Identity and keys

| Key | Type | Lives on | Use |
|-----|------|----------|-----|
| Node signing key | Ed25519 | That node only, made by `a2a init` | Signs envelopes, receipts, sync requests and responses |
| Node encryption key | X25519 | That node only | Payload and blob-key encryption to that node |
| Node TLS key | Self-signed, SPKI pinned in roster | That node only | Listener confidentiality |
| Coordinator key | Ed25519, one key | Captain (active); protected copy on Mate (failover only); offline backup (D5) | Signs the A2A roster and announcements |
| Approver key | Ed25519, passphrase-encrypted file (scrypt, XChaCha20-Poly1305) | Approver's own machine | Signs human approval artefacts (section 8) |

- Private node keys MUST NOT leave their host.
- The Mate copy of the coordinator key MUST be stored passphrase-encrypted and
  MUST be loaded only by `a2a roster sign --failover`.
- The offline backup is a copy of the same coordinator key (D5). It is not an
  SSH key and is used only if both the Captain and Mate copies are lost.
- A hardware token MAY replace the approver key file later without any
  protocol change.
- Every node pins the coordinator public key at install. The coordinator key
  is the only fleet-wide trust anchor; there is no separate root key.

## 2. Roster and its single source

- **Source of truth:** the cluster roster on the Captain host. Every A2A field
  (node id, role, keys, listen addresses, observers, Keeper, holders and
  datasets) MUST exist in the cluster roster. Nothing is authored only in A2A.
- **No derivation command:** there is no `a2a roster derive`. The cluster
  roster's file format is not defined in this specification, and the local
  store holds no peer public keys, TLS pins or listen addresses, so a roster
  entry cannot be derived from traffic. Assemble the unsigned roster
  (`{"nodes":[...]}`) from the entries `a2a init` prints, then sign it.
  Signing is deterministic: the same unsigned document gives the same bytes
  (RFC 8785).
- **Signing on the Captain:** `a2a roster sign` sets `seq = highest seq known
  on the fleet + 1` and `prev = sha256` of that version. It MUST refuse to
  sign if any reachable node holds a higher `seq` than the Captain.
- **Signing on the Mate:** only while the Captain is unavailable, using
  `a2a roster sign --failover` with the same coordinator key. The document
  MUST carry
  `"failover": {"signed_on": "<mate id>", "captain_last_seen": "<time>", "reason": "<text>"}`.
  It MUST refuse to sign while the active host is `UP` or `STALE` (STALE means
  heard from 180-600 s ago, which is not an absence); a note that does not rest
  on a measured silence MUST say so, by ending `reason` with
  ` [unverified: no daemon verdict]`. Failover becomes legitimate only after the
  Captain has been `SILENT` - not merely quiet - for 30 minutes as measured by the
  Mate's own witness; a shorter silence is not an absence and MUST NOT be signed
  as one.
  On return, the Captain MUST install the Mate's latest roster before it
  signs again.
- **Acceptance on every node:**
  - **Two signatures from distinct keys** of the roster key set (captain, mate,
    recovery), each valid over the canonical form. A v2 roster carries no single
    `sig` field, and signing refuses a set that names fewer than two keys, names
    one key twice, or names a key outside the set.
  - The one-signature path is v1 only, and it is a migration read rather than a
    policy: a v1 roster (no `roster_v`, or `1`) is accepted while the node itself
    still holds v1, and is refused outright by a node holding any v2 roster and by
    a fresh node. A v1 document that carries an `epoch` or a `recovery` flag is
    refused rather than read, so the exception cannot carry a v2 shape past the
    two-signature rule.
  - `seq` is greater than the current one.
  - The `prev` chain verifies. Missing intermediate versions are fetched from
    the peer that offered the new one.
  - It is accepted from either host.
- **Hard stop:** two rosters with the same `seq` and different content means
  the node MUST refuse both, keep its current roster, log `ROSTER_FORK` and
  report it in every probe response until a higher valid `seq` arrives.
- **Carriage:** any node MAY carry a signed roster file to any other node,
  through sync piggyback or `roster/incoming/`. Carrying is file transport,
  not authority.
- **Carriage limit:** one exchange piggybacks at most 8 consecutive roster
  versions totalling at most 32 KiB. A sender builds no larger segment; a
  receiver discards a larger one without reading it. A dropped segment is not
  an exchange failure: the envelopes in that exchange are unaffected, and the
  missing versions are fetched on a later exchange or with `/v1/roster/{seq}`.
- **Admission:** add the node's printed `a2a init` entry to the unsigned
  roster, then sign and carry. A new host is installed with the coordinator
  public key fingerprint.

### Principals: humans and agents

- **Two kinds.** A principal is either a `human` (id `mark`) or an `agent`
  (id `<node>/<name>`, bound to exactly one node). The kind is signed by the
  coordinator and is the only fact an authorship check may trust: a node
  cannot invent an agent or promote itself to a human.
- **`humans` is top level** and is signed with the rest of the roster:
  `"humans": [{"id": "...", "display": "...", "home": "...", "sign_key": "..."}]`.
  `id` MUST match `[a-z0-9][a-z0-9_-]{1,31}` and MUST be unique in the
  section. `home`, if present, MUST name a node of the roster; it is advisory
  and grants no authority. `sign_key` is an Ed25519 public key, in
  `ed25519:<hex>` or bare base64 form, and never a secret; absent means the
  person signs with the host key of the node they act from while unenrolled.
  An absent or empty section is legal, and a roster without it verifies
  exactly as before this section existed.
- **Agents stay per node.** `nodes[].agents` names the agent identities a node
  hosts and `nodes[].agent_keys` pins one own key per agent; an agent listed on
  no node, or on two, is refused.
- **What "person" means.** The loop guard and every authorship check MUST
  decide "is this a person?" from this section: a sender is a person if and
  only if its principal resolves to a `human` here. The id `operator` is not
  special.
- **Enrolment edits a draft.** `a2a roster human keygen`, `roster human add`
  and `roster agent add` edit the unsigned draft (`roster/draft.json`, or
  `--in FILE`); they never sign or install. `a2a roster agents --json` prints
  the installed roster's principals as one flat list of
  `{"kind": "human"|"agent", "id", "node", "key"}` objects, humans first.

## 3. The sync exchange

- **One endpoint:** `POST /v1/sync` on the listener of the side that can be
  dialled. One request and response carries both directions: envelopes,
  acks, receipts, and roster `seq`.
- **Peer surface:** the complete set of endpoints a peer may call is
  `POST /v1/sync`, `POST /v1/probe`, `GET /v1/roster/{seq}`,
  `POST /v1/blob/session`, `POST /v1/blob/push`, `GET /v1/blob/{hash}` and
  `PUT /v1/blob/{hash}`. A node that is the configured hub (section 12) also
  serves `POST /v1/hub/deposit`, `POST /v1/hub/fetch` and `POST /v1/hub/ack`.
  With relay left off, those three are not served. Every listed endpoint is
  authenticated as stated below. An unlisted endpoint is not part of this
  protocol. The local MCP server is not a peer endpoint and does not forward.
- **Authentication:** every request and response carries the `A2A-Auth`
  header (node, key, ts, nonce, body hash, target node, Ed25519 signature).
  The `ts` tolerance is 15 min, and nonces are remembered for 30 min.
- **Commit rule:** the receiver commits envelopes before it answers
  `accepted`. Redelivered `msg_id`s get their first answer again.
- **Load limits** (MUST):
  - First contact after start-up is delayed by a random 0 to 30 s.
  - Backoff is `random(0, min(backoff_cap_sec or 300 s, 2 s x 2^n))`, where
    optional `backoff_cap_sec` in `config.json` may lower the ceiling to
    1..300 seconds. A success resets it for that peer only.
  - At most 4 outbound peer sessions at a time.
  - A listener admits at most 8 concurrent sessions. Above that it answers
    `503` with `Retry-After` set to a random 5 to 30 s, which clients treat
    as a floor.
  - The first sync after a restart is capped at 64 envelopes or 1 MiB.
  - Every later (steady-state) batch is capped at 256 envelopes or 8 MiB,
    whichever comes first.
  - A sync request body is capped at 32 MiB. A larger body is refused with
    `400` before it is read.
- **Session timeouts:** a peer HTTP session is bounded by 20 s and an idle
  connection is closed after 5 s, so no connection stays open longer than
  30 s (T8).
- **Probes** (`POST /v1/probe`): every 60 s, fixed schedule, never retried
  early.

## 4. Pair modes and who initiates

| Mode | Condition | Initiator behaviour |
|------|-----------|---------------------|
| DUPLEX | Each side can dial the other | The sender pushes at once. Each side also runs a safety sync every 5 min. |
| I_DIAL | Only I can dial | I push at once, and I sync every 30 s to collect. |
| THEY_DIAL | Only they can dial | I hold my messages. They collect on their 30 s sync. |
| NO_PATH (declared) | Neither has a listen address | Precondition violated. `send` fails with `UNROUTABLE` (exit 3). Nothing is queued. |
| NO_PATH (measured) | Listen address exists, probes failing | `WAITING_PATH` in the sender's own outbox until the deadline (default 24 h, maximum 7 days). `a2a status` names this as waiting for the peer to come online, with the deadline and the last dial error. While relay is off the message is never handed to another host. While the sender process is asleep, nobody delivers it. |

The mode is computed from the roster's listen addresses together with the
node's own probe and contact history. `a2a peers`, `a2a reach` and
`a2a fleet` show it, with the age of the evidence.

Evidence ages (seconds, normative):

| Evidence | Fresh for | Why |
|---|---|---|
| Contact: the peer probed me | 150 | It probes every 60 s; two missed probes plus slack |
| Reach: my dial or sync succeeded | 180 | Three probe intervals; an answering host that never serves cannot hold DUPLEX |

A verdict comes from the age of the last signal from a peer: `UP` up to
180 s, `STALE` up to 600 s, `SILENT` beyond that. `health` counts a peer as
observed only within three probe intervals.

A wake from sleep in a process that did not exit retries unexpired `QUEUED`
and `WAITING_PATH` messages immediately, clearing the backoff that was armed
before the sleep. A restart is the separate path that returns an interrupted
`IN_FLIGHT` row to `QUEUED`. The wake path does not do that, because the
exchange may still be in progress in the same process. Neither path asks
another node to deliver on the sleeper's behalf while relay is off.

## 5. Envelope and states

- **Envelope fields** (signed, RFC 8785): `v`, `msg_id` (UUIDv7), `from`,
  `from_agent`, `to`, `to_agent`, `kind`, `correlation_id`, `in_reply_to`,
  `idempotency_key`, `created_at`, `deadline`, `roster_seq`, `payload`
  (encrypted to the receiver, inline up to 256 KiB), `payload_hash`,
  `payload_refs` (blob hash, size, type, name), `key_id`, `sig`.
- **Transport wrapper** (unsigned): `attempt`, `sent_at`.
- **Deadline:** `send` defaults to 24 h. A deadline outside 1 s to 7 days is
  refused at send time with `400`; it is never clamped silently.
- **Slice-1 kinds:** `msg.text`, `msg.task`, `msg.reply`, `knowledge`,
  `file`, `receipt`.
- **Slice-2 kinds** (section 7; implemented in the shipped slice-2 rollout):
  `access.request`, `access.redirect`,
  `access.decision`, `access.escalation`, `access.approval`, `access.redeem`,
  `access.result`, `access.status`.
- **Sender states:** `QUEUED`, `WAITING_PATH`, `IN_FLIGHT`, `ACCEPTED`,
  `PROCESSED`, `DONE`, `FAILED_OUTCOME`, `UNPROCESSED`,
  `FAILED_UNDELIVERED`, `REJECTED`. `UNROUTABLE` is returned at send time
  and never stored as an outbox state.
- **Receiver states:** `ACCEPTED`, `AVAILABLE` (all blobs verified), `TAKEN`,
  `COMPLETED`, `EXPIRED`.
- **Blob stall (both sides, decision S5-1):** `BLOB_WAITING`: an accepted file message whose blob made no committed progress for 15 s; it carries its age and reason, is logged, and returns to `ACCEPTED` when bytes move.
- **Dedupe:**
  - By (`from`, `msg_id`), kept until `deadline` + 120 s + 1 day.
  - By (`from`, `idempotency_key`), kept 30 days.
- **Sender-side idempotency:** a local `send` that names an `idempotency_key`
  binds the plaintext, the attached blobs, the recipient (node and agent) and
  the kind. A later send with the same key and the same binding returns the
  original `msg_id` and its state, and creates no second outbox row and no
  second envelope. A later send with the same key but a different binding is
  refused with `409` and the original message id: nothing is enqueued and the
  original row is unchanged. Without a key, every send is a new message.
- **Receipts:** stages `accepted`, `processed`, `outcome`, `rejected` and
  `expired`, each signed by the receiving node and stored verbatim in the
  sender's audit.
- **At rest (D8):** the requirement is on the deployment, not on this binary.
  - The application stores payloads in plaintext inside its data directory. It does
    not encrypt them, and slice 1 has no at-rest encryption of its own.
  - A node that must hold data encrypted at rest satisfies D8 by encrypting the
    **volume** its data directory lives on - FileVault, LUKS, BitLocker, or
    systemd-creds. That is the supported way to meet the requirement, and it is a
    deployment property: nothing in the binary needs to know.
  - A node the roster names as **Keeper** MUST run on such a volume. Being named
    Keeper confers authority to answer a grant; it is not a mode the node runs in
    and does not by itself encrypt anything. The Keeper's encryption obligation is
    therefore met by the volume, and an operator who gives a Keeper plaintext disks
    has not met D8.
  - `access.*` payloads MUST be encrypted at rest everywhere. The binary does not
    encrypt payloads itself; the volume requirement above therefore applies to every
    node that carries access traffic.
- **Location:** all state lives in the data directory on the internal system
  disk. The daemon MUST stop with `DATA_DIR_LOST` if that volume or its
  marker changes. It MUST NOT re-create an empty store.

## 6. Blobs

- **Store:** content-addressed, `blobs/sha256/<2>/<64>`, immutable, on local
  disk only.
- **Encryption in transit:** a random key per transfer, using
  ChaCha20-Poly1305 in 1 MiB chunks, each chunk authenticated. The key wrap
  to the receiver's current X25519 key is handed over at the start of the
  transfer session, not stored in the envelope.
- **Direction:** follows the pair mode. Either the receiver does
  `GET /v1/blob/<hash>` with `Range`, or the sender does
  `PUT /v1/blob/<hash>?offset=n`.
- **Resume:** from the committed offset in `blobs/partial/<hash>.part.json`.
- **Verification:** the SHA-256 is checked before the message becomes
  `AVAILABLE`.
- **Access:** a blob is served only to a node named as `to` in an unexpired
  envelope that references it.

## 7. Sensitive-data routing (D3; implemented in slice 2, holder-only mode, D4)

Definitions, all taken from the cluster roster:
- A **holder** is the single host holding a given sensitive dataset.
- The **Keeper** is the single L3 authority host.
- A **role** is assigned per node or agent.
- Every node MUST have a path to the Keeper and to every holder (D1).

Only a holder (for its own datasets) or the Keeper may grant. Any other node
that emits `access.decision` with `grant` is rejected by every holder.

**Purpose.** A policy cannot match free text, so `purpose` is a closed vocabulary
plus one escape hatch:

| Value | Means |
|---|---|
| `read` | the requester wants to see the data to answer a question |
| `export` | the requester wants a durable copy |
| `share` | the requester will pass the data to a named third party |
| `backup` | the requester is an archival process |
| `audit` | the requester is examining access history, not the data |
| `debug` | a bounded, short-lived inspection during an incident |
| `custom:<slug>` | anything else, lowercase ASCII slug |

A holder's policy file names the values it allows per role and per dataset. An
unrecognised value - including a malformed `custom:` - is refused with
`BAD_REQUEST`, not treated as `read`. `custom:` exists because a closed list that
nobody can extend gets bypassed by miscategorising a request as `read`, which is
the one outcome a policy is meant to prevent.


**The holder's policy file.** Section 7 says the local policy is evaluated first. Its
shape is part of the contract, because two implementations of the same fleet must read the
same decisions out of the same file:

```json
{
  "v": 1,
  "datasets": {
    "<dataset name>": {
      "default": "refuse",
      "rules": [
        {"role": "steward", "purpose": ["read", "export"], "decision": "grant"},
        {"role": "worker",  "purpose": ["read"],           "decision": "escalate"},
        {"agent": "node-b/helper", "purpose": ["debug"],   "decision": "grant",
         "max_window_s": 3600, "max_rows": 100}
      ]
    }
  }
}
```

- **First match wins**, in file order, and no later rule can widen an earlier one. Order
  dependence is deliberate: "most specific wins" invites two rules of equal specificity,
  and a policy whose answer depends on tie-breaking is not a policy.
- **`default`** applies when nothing matches, and MUST be written; a dataset entry without
  it is a bad policy file and the holder refuses every request for that dataset rather than
  guessing. `default: "grant"` is legal and is a decision the operator takes knowingly.
- **Matching keys**: `role` (a roster role) and `agent` (`node/agent`). The dataset is the
  key of the `datasets` object, not a field of a rule: a rule already lives inside one
  dataset's list, and repeating the name inside the rule would let the two disagree about
  which dataset it governs. A rule with neither key matches nothing, is written as a
  mistake, and is refused at load.
- **`role` matches case-insensitively; `agent` matches exactly.** Roles are labels an
  operator types; agents are identity strings from the roster, and folding their case
  would make `node-b/Helper` and `node-b/helper` the same agent, which is precisely the
  confusion per-agent keys exist to prevent.
- **`"*"` matches any value, and has to be typed**, for `role` and `agent` as much as for
  `purpose`. Omitting a key is not a wildcard - it means the rule places no constraint
  on that key, and at least one of the two keys must be present. Without the explicit
  `"*"`, a rule written for one role would silently cover every role the day someone
  deleted the value.
- **`decision`** is `grant`, `refuse` or `escalate`. Anything else is a bad policy file.
- **`recommendation`** is `grant` or `refuse`, and is only read when the rule escalates.
  Empty reads as `refuse`: an escalation that carries no opinion must not arrive looking
  like a request for approval. A rule escalated because the request exceeded a cap
  carries no recommendation - the rule said grant and its own cap says that is too much.
- **`approver`** at the top level names the node where the human sits. A policy that
  escalates without one has nobody to ask: the request is audited and no answer is
  expected. A policy naming this node as its own approver is refused, because a host
  escalating to itself is a loop rather than a question.
- **`purpose`** is a list from section 7's vocabulary, or `["*"]` for any. There is no
  implicit wildcard: a rule that omits `purpose` matches no request.
- **Caps** (`max_window_s`, `max_rows`, `max_blobs`) narrow what a `grant` may authorize. A
  request asking beyond a cap is escalated, never silently truncated: a truncated grant
  hands over a smaller answer that looks like the whole one.
- **The file is not signed by the protocol.** It is local configuration, owned by the
  holder's operator. It is read at start-up and on change; a malformed file disables grants
  for that node (fail closed) and is reported by `a2a doctor`.

**What the policy does not decide.** It answers "may this role, for this dataset, for this
purpose, be granted". It does not decide clearance (`delegation.Ledger` takes the data label
and the worker's clearance as arguments and refuses when either is unknown), does not move
data, and does not know whether a grant was already redeemed - that is the ledger's
business. Keeping those apart is why a policy bug cannot silently widen a live grant.

**Case A: the responder holds the data.**
1. The holder decides on its own, from the requester's role, the dataset and
   the stated purpose: `grant`, `refuse` or `escalate` (to the human
   operator, section 8).
2. Its local policy file is evaluated first. The holder's agent may decide
   only inside what the policy allows.
3. It MUST NOT forward the request.

**Case B: the responder does not hold the data.**
1. It MUST NOT refuse. It MUST send `access.redirect` to the Keeper, and in
   the same transaction send `access.status` (`REDIRECTED`) to the requester.
2. `access.redirect` carries the requester's original signed
   `access.request` envelope verbatim, plus `redirected_by` and
   `redirect_reason: "not_holder"`.
3. The Keeper verifies the inner signature, so it sees the real requester,
   the purpose and the `request_id`, not the intermediary.
4. The Keeper's agent decides `grant`, `refuse` or `escalate` (when unsure
   or out of policy).
5. The Keeper answers the requester directly. The redirector is not on the
   path of any later message.
6. A Keeper grant names the holder. The requester redeems it at that holder,
   which verifies the Keeper's signature.
7. Every grant is single-use, recorded in the holder's ledger and bound to
   `request_id`, the requester, the dataset, `scope_hash` and a time window.

**Redirect states**, on the redirector, mirrored to the requester through
`access.status`:

`REDIRECT_QUEUED` -> `REDIRECT_DELIVERED` (Keeper's receipt `accepted`) ->
`REDIRECT_CLOSED` (Keeper decision seen) | `REDIRECT_EXPIRED` (deadline)

**Requester states:**

`SENT` -> `REDIRECTED` (shown as "redirected to Keeper, pending") ->
`DECIDING` -> `ESCALATED` -> `GRANTED` | `REFUSED` | `EXPIRED`;
then `GRANTED` -> `REDEEMED` | `EXPIRED`.

Without a redirect the path is `SENT` -> `DECIDING` -> ... A redirect is never
reported to the requester as a failure.

## 8. Approval artefact (D9)

Escalation: the holder or the Keeper sends `access.escalation` (the full
request plus its own recommendation) to the operator's approver node. The
human runs `a2a approve <request_id>` there:
- in an interactive terminal (the command refuses if stdin is not a
  terminal),
- after entering the passphrase for the approver key file.

No agent adapter exposes this command. It produces an `access.approval`
document, signed Ed25519 by the approver key:

`approval_id, request_id, requester{node,agent}, dataset, scope_hash,
holder, decided_by_host (holder or Keeper that escalated), decision
(approve|deny), not_before, not_after, max_uses=1, narrowed?, approver,
reason, sig`

The document is stored in `approvals/<approval_id>.json` on the approver's
machine and sent directly to the escalating host. That host checks:
- the approver key is in the roster,
- the signature,
- `request_id` and `scope_hash` match its own stored request,
- the window.

It then issues its own grant. A requester carrying the file adds nothing: if
the file is altered, the signature fails.

## 9. Service installation per OS (D6)

Every host, including the human's workstation and the treasury machine, runs
`a2a daemon --data-dir <dir>` as a resident service. Per-OS units are written
by the cluster's agents to this contract:

| OS | Unit | Account | Data dir |
|----|------|---------|----------|
| Linux | systemd system unit, `Restart=on-failure`, `RestartSec=10` | `a2a` system user | `/var/lib/a2a` |
| macOS | LaunchDaemon `/Library/LaunchDaemons/org.a2a.daemon.plist`, `KeepAlive` | `_a2a` | `/Library/Application Support/a2a` |
| Windows | SCM service `a2a`, Automatic (Delayed Start), recovery: restart after 10 s | `NT SERVICE\a2a` virtual account | `%ProgramData%\a2a` |

Contract:
- The daemon holds a single-instance lock.
- It stops cleanly within 10 s on SIGTERM or a service stop.
- The local API listens on `127.0.0.1:7442` only. Its token file is readable
  by the group whose members run agents.
- An inbound firewall rule is opened only if the node has a listen address.
- With no `--data-dir` (or equivalent) the CLI uses the directory named for
  its OS in the table above. A flag overrides it; the installer MAY choose a
  different directory and pass it in the service unit.

Exit codes. Adapters branch on these numbers, so they are normative:

| Code | Meaning |
|---|---|
| 0 | Success, or a requested stop |
| 1 | Unspecified error |
| 2 | Usage error |
| 3 | `UNROUTABLE`: no direct path; nothing queued (section 4) |
| 4 | Unknown peer |
| 5 | `DISK_LOW`: an outbox commit failed; nothing queued |
| 6 | No daemon, or its local API is not answering |
| 7 | The peer rejected the message |
| 8 | `POLICY_REFUSED`: the message is refused by a local policy; nothing is queued. Carries both L3 codes (`L3_PAYLOAD_FORBIDDEN`, `L3_RECEIVER_UNVERIFIED`) |
| 10 | Not implemented in this slice |
| 78 | Configuration error; the unit MUST NOT restart the daemon |

## 10. Acceptance tests, slice 1

Run first on the two macOS hosts (operator rollout: macOS, macOS, Linux,
Windows, then the rest, one at a time). A third host runs no A2A and captures
packets.

- **T1 Push:** text from A to B reaches DONE. `a2a audit verify` checks B's
  signed receipts offline.
- **T2 One-way:** inbound to A is blocked. Messages flow both ways. B to A
  takes at most 30 s + 5 s.
- **T3 File:** 200 MiB. The SHA-256 matches, and the message becomes
  `AVAILABLE` only after verification.
- **T4 Resume:** B is killed at 50% of the transfer. Total bytes transferred
  are under 1.2 x the file size, and the hash is correct.
- **T5 No third party:** every A2A packet in the captures has endpoints
  {A, B}.
- **T6 Dedupe:** B's response is dropped after commit. A retries. B's inbox
  has one copy, and the audit shows `attempts=2`.
- **T7 Unroutable:** neither host has a listener. `send` exits 3 within 1 s
  and leaves no outbox row.
- **T8 Indifference:** no agent runs on B. A's message is `ACCEPTED` within
  2 s and `UNPROCESSED` at its 60 s deadline. No connection stays open
  longer than 30 s.

## 11. Out of scope

- A relay that is on unless the operator set `relay.enabled` (section 12). The default remains no relay.
- Forward secrecy. Key rotation that would make old ciphertext unreadable, and delete-after-read, are not part of this protocol and are not claimed.
- NAT traversal.
- Capability discovery.
- Discussions and convening.
- Coordinator announcements beyond roster carriage.
- `access.*` in slice 1.
- Auto-upgrade.
- A central audit store.
- No-daemon operation, except as Appendix A.
- Per-OS adapters, service units and operational scripts. The cluster agents
  write these.

## 12. Optional hub

Relay is a daemon role, selected by `relay.enabled` and `relay.hub` in
`config.json`. Both default to off and empty. The hub is not an MCP tool.
The MCP server stays the local stdio tools `send`, `inbox`, `ack`,
`complete`, `guard`, `peers`, and `whoami`.

While relay is off, section 4 is unchanged: `WAITING_PATH` lives only in the
sender's outbox, and a declared no-path pair still fails `send` with
`UNROUTABLE` and writes nothing.

While relay is on, the node named by `relay.hub` stores sealed envelopes and
returns those bytes to the recipient. It MUST NOT decrypt payloads. A
deposit that fails leaves the sender's outbox row in place; direct delivery
stays the primary path. `--require-path` still fails immediately and does
not deposit.

Choices that are not operator decisions yet are listed as proposed defaults
in `docs/design/agreed-requirements.md`. The code implements those defaults:
retention until the envelope deadline and at most 7 days, deposit only by
the authenticated sender, fetch and ack only by the authenticated recipient
(an ack names the sender and the message id; a deposit with a bad signature is
refused and is not stored; a fetch that fails the signature check does not
delete the stored copy),
the existing `A2A-Auth` header, pull rather than hub dial-out, one hub and
no replication, a mailbox cap of 64 envelopes or 8 MiB, and no blob bytes
on the hub.

### Mailbox retrieval

`POST /v1/hub/fetch` lists only the authenticated recipient's mailbox.
An empty body or `{}` requests the legacy signed reply with just
`envelopes_b64`, an array of all live deposits encoded with standard base64.

The fetch body is at most 1024 bytes. A request with `limit` or `cursor`
opts into pagination. For example, `{"limit":16}` starts a pass. The signed
reply adds `next_cursor`. Send that opaque string (at most 512 bytes) back
in `cursor` to continue, even if the array is empty or all entries fail
verification. An empty `next_cursor` ends the pass. Older hubs ignore
the request fields and omit `next_cursor`, which also ends the pass.

The positive integer limit defaults to 16 and is capped at 16 records
examined, including expired records. Each page carries at most 2 MiB of
envelope bytes before base64 encoding. A cursor resumes in deposit order
after the last examined record, even if that record was deleted. New
deposits may appear later in the pass. Begin each new poll without a
cursor to retry unacknowledged mail. Invalid requests or cursors return
HTTP 400. A cursor for another recipient returns HTTP 403.

`POST /v1/hub/ack` takes `{"acks":[{"from":"a","msg_id":"..."}]}`.
Only the authenticated recipient's matching sender and ID are deleted.
Unknown pairs are ignored. A recipient skips malformed or unverified
entries without acknowledging them. Both routes require `A2A-Auth`
and return HTTP 401 if authentication fails.

### Mailbox generation

On platforms that cannot sync a directory, the mailbox also keeps a flushed
append-only journal of deposits and deletions; Open replays it, so a crash
that undoes a file rename or unlink cannot lose a confirmed deposit or
resurrect a confirmed deletion.

A mailbox directory has a persistent opaque generation id created with it.
Senders may ask for this id on deposit (`want_generation`) or fetch
(`X-A2A-Want-Generation: 1`); replies include `mailbox_generation` when
requested. Older senders omit these requests and receive the legacy reply
unchanged; newer senders talking to older hubs receive no generation and keep
their prior custody records. A sender records the generation with each
confirmed custody. If a later fetch reports a different generation, the old
mailbox is gone: undelivered rows with stale custody are made eligible for a
fresh deposit, whose duplicate semantics keep redelivery idempotent.

### Capacity and retirement

A deposit past the recipient's count or byte cap returns HTTP 429 with
`Retry-After: 60`; the sender keeps its outbox copy and retries no earlier
than that wait, capped by the message deadline.

Removing relay configuration stops new deposits, pulls and automatic hub
sweeps. Pending outbox rows stay local, remain eligible for direct delivery
where a path exists, and expire or fail visibly at deadline. An existing
hub mailbox directory is retained on disk until relay is enabled again or
an operator removes it after confirming no sender still expects custody.

## 13. Broadcast

`send` with `broadcast` true, or `to` equal to `*`, queues one ordinary
signed and encrypted envelope per other roster node. Recipients do not
forward it. The initial cap is **64 destination nodes**, not 64 agents:
duplicate roster ids are removed first, the sender is excluded, and a roster
with more than 64 other nodes is refused before any delivery is created. A
node that hosts several agents is still one destination and receives one
copy; supporting hundreds of agents does not imply that one broadcast can
address every agent. The refusal returns the resolved node count, the
configured limit, and corrective guidance. A successful broadcast returns an
aggregate `operation_id`, the resolved count and limit, and per-recipient and
skipped outcomes. Receipts and `access.*` kinds cannot be broadcast. A
broadcast cannot set `in_reply_to`. A peer that is unroutable, or that fails
`--require-path`, is skipped and named. The sender's bearer is the sender
of every copy, and normal authorization, idempotency, quota, and deadline
rules apply to each copy. The loop guard is unchanged: a broadcast is not a
reply, and the daemon does not fan a received message out again.

## 14. Public A2A gateway

The optional public gateway is off by default. An absent `public_gateway`
block, or a block with `enabled: false`, opens no listener, creates no replay
or audit state, starts no registry reload loop, serves no Agent Card, and adds
no gateway audit events. The direct peer listener, local operator API, and
ordinary direct messaging are unchanged when the gateway is off, invalid,
failed, or overloaded.

When `public_gateway` is explicitly enabled and validation succeeds, the
daemon starts one separate HTTP(S) server composing the validated gateway
components: TLS loading in gateway TLS mode or trusted reverse-proxy policy,
transport/source and forwarded-header trust policy, the HTTP request contract,
per-caller Ed25519 signed-request authentication with a durable replay store,
the caller registry and its bounded reload loop, authorization against the
caller principal and destination allowlist, resource admission and queue-share
control, a narrow submission capability backed by the daemon's native send
path, the strict processor, bounded sanitized response writer, durable
redacted gateway audit stream, and metrics. Accepted sends fail closed when
the decision audit cannot be recorded. The gateway signs and submits only as
its own dedicated enrolled, non-operator gateway agent using that agent's own
key; it never falls back to the host key or another agent's key, and the
destination verifies the gateway agent identity from the roster, not an
external caller identity in baseline.

Per request the pipeline rejects cheaply before the body is read (connection
cap, TLS/source/trusted-proxy checks, exact Host/Origin, route/method/header
and declared-size contract), then authenticates the signed request and
consumes the bounded body, then strictly parses and validates the closed
JSON-RPC/message schema, then authorizes the caller/destination/kind/content
type/size/deadline tuple, then applies admission/rate/concurrency/pending and
gateway queue-share budgets, then durably records the authorization decision,
then submits through the narrow sink, and finally writes a bounded sanitized
response. No native side effect occurs before every gate passes; rejected,
unauthenticated, replayed, unauthorized, throttled, or malformed requests
create no outbox row. A failure of the pre-submission decision audit also
creates no outbox row. After the native row has been created, a failure of the
terminal submission-outcome audit returns a sanitized 503 with the accepted
row retained; the message may therefore still be delivered, and an idempotent
retry with the same message id and a new nonce resolves to the retained row
rather than creating a second one.

The listener serves only the public contract routes: authenticated `POST /rpc`
for `message/send`, `OPTIONS /rpc` CORS preflight only for an exact allowed
origin, and the optional minimal `GET /.well-known/agent-card.json` when
`card.enabled` is true. Query strings, aliases, legacy routes, local API
paths, operator routes, roster/credential/key/inbox/ack/complete/stop/blob/
relay/status/test routes, and all other methods or paths are refused with a
bounded sanitized error and are never routed to local management. A gateway
request never invokes the legacy `google_a2a` compatibility adapter, which
remains default-off, loopback-only, and deprecated for development
compatibility; non-loopback legacy use is refused with migration guidance to
`public_gateway`.

Configuration validation failures, TLS material failures, registry/replay/
audit storage failures, bind failures, or listener serve failures disable only
the gateway and record a safe local status and administrative audit event;
they do not stop the daemon, peer listener, local API, or direct message
delivery, and there is no plaintext fallback. Safe local status states are
`disabled`, `unavailable` with a stable field/code, or `listening`; status and
local health carry no configuration values, listener addresses, or internal
error text. Daemon context cancellation gracefully shuts down the gateway
server with a bounded timeout, stops the registry reload loop, closes the
audit stream, and releases admission state; shutdown is idempotent and safe
when the gateway never started. The deployment guide, operator checklist and
disablement/direct-messaging-continuity drill are in
`docs/public-gateway-deployment.md` and
`docs/public-gateway-operator-checklist.md`; acceptance evidence is mapped in
`docs/design/STAGE-4.2-QUALIFICATION-REPORT.md`.

## 15. Agent access credentials

An operator may issue a signed credential for an agent on another roster
node. It names a scope, a not-before, and a not-after (default one hour,
maximum 7 days), and it can be revoked. Check refuses a bad signature, a
wrong subject, a scope that was not granted, a time outside the window, and
a revoked id. A credential is not a vault grant: it does not spend, widen,
or stand in for the grant window, the single-use ledger, or the vault
revocation check. Vault pickup is unchanged.

## Appendix A. Polling fallback (not the plan)

Only for a host where a service genuinely cannot be installed:
- `a2a poll`, run by the OS scheduler, performs one bounded sync with every
  dialable peer and exits.
- The host has no listener, is never an observer, and adds up to one
  scheduler interval of latency.
- Nothing in sections 1 to 10 depends on this mode.

## Appendix B. Wire format

Normative. Sections 1 to 9 define behaviour; this appendix defines the bytes. Two
implementations that satisfy sections 1 to 9 and disagree here do not interoperate, and the
symptom is usually "the signature does not verify" - a message that points at nothing.
Everything below is stated as the reference implementation does it, and is checked against
it.

### B.1 Encoding

| Value | Form |
|---|---|
| Ed25519 public key | `ed25519:` then lowercase hex of the 32 raw bytes |
| X25519 public key | `x25519:` then lowercase hex of the 32 raw bytes |
| SHA-256 digest | `sha256:` then lowercase hex of all 32 bytes |
| Key id (fingerprint) | `sha256:` then lowercase hex of the **first 16 bytes** of SHA-256 over the raw public key (32 hex characters) |
| Certificate pin | `sha256:` then lowercase hex of all 32 bytes of SHA-256 over `RawSubjectPublicKeyInfo` |
| Signature | standard base64 with padding |
| Nonce | lowercase hex of 16 random bytes (32 characters) |
| Timestamp | RFC 3339 UTC with exactly three fractional digits: `2026-12-13T12:10:09.118Z` |

Every JSON document that is hashed or signed is encoded with RFC 8785 (JCS). Member names are
compared exactly: a document that repeats a member, or spells one in a different case, is
refused rather than decoded leniently (section 5 says why that matters).

JSON numbers are IEEE 754 double precision, as RFC 8785 requires. An integer that cannot be
represented exactly as a double cannot appear in a signed document: the counters this protocol
carries (`roster_seq`, `seq`, `size`, `chunk_size`) are far inside the exact range, but an
implementation that keeps arbitrary-precision integers will produce a different canonical form
and its signatures will not verify against anyone else's. This is a real way to fail rather
than a theoretical one - it was found by writing a conformance test.

### B.2 A2A-Auth

One header on every peer request and every peer response:

```
A2A-Auth: node=<node id>; key=<signing key>; ts=<timestamp>; nonce=<nonce>; body=<digest>; target=<node id>[; req=<nonce>][; sel=<selector>]; sig=<signature>
```

- `node` is the sender's node id. `key` is the sender's signing public key in full
  (`ed25519:<hex>`), not a key id.
- `target` is the node id the message is addressed to. A receiver refuses a header whose
  `target` is not itself.
- `body` is `sha256:<hex>` over the request body; an empty body hashes the empty string.
- `req` appears on responses only and carries the `nonce` of the request being answered.
- `sel` is the selector string of B.2.2, empty when the request has none.
- A reader splits the value on `;` and then each part on its first `=`. A missing required
  member is an error, not a default. An unrecognised member is ignored rather than refused:
  this header is extensible, and a member added later must not break a node that predates it.
  Whitespace around a member name is not significant.

#### B.2.1 Signing input

The signature covers twelve lines joined by a single `
`, with no trailing newline. All
twelve are always present; `req` and `sel` contribute an empty line when unused.

```
a2a-auth-v1
<kind>
<method>
<path>
<node>
<key>
<ts>
<nonce>
<body>
<target>
<req>
<sel>
```

- `kind` is `req` for a request and `resp` for a response.
- `method` is the HTTP method, uppercase: `GET`, `POST`, `PUT`.
- `path` is the URL path only, **without** the query string - `/v1/blob/abc`, never
  `/v1/blob/abc?offset=0`. Anything the query carries is bound through `sel` instead, so a
  captured request whose offset was edited fails.

#### B.2.2 Selector

`sel` binds values that change what the server does but do not appear in the path: a session
id, a resume offset, a byte range. It is built from ordered name/value pairs joined by `|`,
each pair written `name=value`:

```
offset=1048576|session=5f3c9d...
```

A request with no such values signs the empty string. The receiver rebuilds the selector from
the request it actually received and refuses the header if the two differ.

### B.3 Roster document

One JSON object. `schema` is always `1`. `roster_v` is absent or `1` for a v1 document, and
`2` for a v2 document; a v2 document carries no `sig` member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `schema` | integer | yes | always `1` |
| `roster_v` | integer | v2 only | `2`; absent means v1 |
| `seq` | integer | yes | 1 on the first roster, otherwise previous `seq` + 1 |
| `prev` | string | yes | see B.4; empty string on the first roster |
| `issued_at` | timestamp | yes | when this version was signed |
| `epoch` | integer | no | absent is 0; a recovery roster raises it |
| `recovery` | boolean | no | absent is false |
| `humans` | array of Human | no | |
| `nodes` | array of Node | yes | sorted by `id` ascending |
| `limits` | object | no | `sender_rps`, `sender_burst` |
| `failover` | object | no | `signed_on`, `captain_last_seen`, `reason` |
| `supersedes` | array of strings | no | both fork tips; v2 only |
| `sig` | string | v1 only | the single coordinator signature |
| `sigs` | array of Sig | v2 only | `{"key_id": <key id>, "sig": <signature>}`, sorted by `key_id` |

`Node`:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | the node id |
| `role` | string | no | free text, never interpreted by the protocol |
| `os` | string | no | free text |
| `sign_key` | string | yes | `ed25519:<hex>` |
| `enc_key` | string | yes | `x25519:<hex>` |
| `tls_spki` | string | yes | the certificate pin (B.1) |
| `listen` | array of strings | yes | `host:port`; an empty array means no listener |
| `observers` | array of strings | no | |
| `agents` | array of strings | no | the agent identities this node hosts |
| `agent_keys` | object | no | agent name to `ed25519:<hex>` |

`Human`: `id` (required), `display`, `home`, `sign_key`, all strings. `Limits`:
`sender_rps`, `sender_burst`. `Failover`: `signed_on`, `captain_last_seen`, `reason`.
`Sig`: `key_id`, `sig`.

**Derived while signing, and therefore inside the signature.** The signer MUST sort `nodes`
by `id` ascending and MUST write `listen` as `[]` - not `null`, not omitted - for a node with
no listener. A verifier compares bytes: a document differing only in those two respects is a
different document and will not verify.

### B.4 Roster signing and chaining

- **What a signature covers**: the document encoded with JCS, with the members `sig` and
  `sigs` removed. Nothing else is removed - a signature never covers a signature.
- **`prev`**: `sha256:<hex>` over the JCS encoding of the previous version **with `sig` and
  `sigs` removed**, which is the same byte string that version's own signatures covered. It
  is not a hash of the previous file as stored on disk: indentation and member order do not
  enter it. On the first roster `prev` is the empty string.
- **`seq`**: 1 on the first roster, otherwise the previous version's `seq` plus one.
- **`issued_at`**: stamped when signing. It is signed, but section 2 is what defines how a
  verifier may use it.
- **Signature value**: Ed25519 over the byte string of the first bullet, encoded as in B.1.
  A v2 roster carries one such signature per signing key in `sigs`; a v1 roster carries one
  in `sig`.

### B.5 Peer endpoints

Every request below carries the A2A-Auth header of B.2; a request without one is refused
before its body is read. Every one is on the peer listener, never on the local API. A body
that exceeds the cap in section 3 is refused with `400` before it is read.

#### B.5.1 POST /v1/sync

Request:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `from` | string | yes | the sender's node id |
| `to` | string | yes | the receiver's node id |
| `roster_seq` | integer | yes | the sender's current roster seq |
| `envelopes` | array of Wrapper | yes | may be empty |
| `acks` | array of Answer | yes | the sender's answers to what it received |
| `roster_segment` | object | no | see below |

Response adds `results` and may carry `roster_fork`:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `from`, `to`, `roster_seq` | as above | yes | the receiver's own values |
| `roster_fork` | boolean | no | true when the receiver holds a fork |
| `results` | array of Answer | yes | one per envelope in the request, same order |
| `envelopes` | array of Wrapper | yes | what the receiver offers back |
| `roster_segment` | object | no | |

`Wrapper`: `{"attempt": <integer>, "sent_at": <timestamp>, "envelope": <Envelope object>}`.
`attempt` counts how many times the sender has offered this envelope.

`Answer`: `{"msg_id": <string>, "status": <string>, "reason": <string>, "receipt": <Envelope object>}`.
`status` is normative and has exactly three values:

- `accepted` - committed and durable on the receiver. Terminal for the sender.
- `retry` - nothing was recorded; the same envelope must be offered again later. Never
  terminal.
- `rejected` - final refusal. The reason string is for the operator, not for branching.

`receipt` is present on the stages that produce one (section 5).

`RosterSegment`: `{"from_seq": <integer>, "versions": [<roster document>, ...]}`. At most 8
versions or 32 KiB; a segment over either cap is dropped on receipt and does **not** fail the
exchange.

#### B.5.2 POST /v1/probe

Request: `{"from": <node id>, "roster_seq": <integer>}`.

Response: `{"node", "incarnation", "version", "now", "uptime_s", "roster_seq", "roster_fork", "outbox_depth_by_peer", "oldest_pending_age_s", "seen_by"}`. `seen_by` maps a peer
id to the timestamp this node last heard from it; `outbox_depth_by_peer` maps a peer id to
how many envelopes this node still holds for it.

#### B.5.3 GET /v1/roster/{seq}

The roster document of exactly that seq (B.3), or `404` when this node does not hold it.

#### B.5.4 Blob endpoints

- `POST /v1/blob/session` - request `{"hash": <sha256:hex>, "msg_id": <string>}`; response
  `{"session", "hash", "size", "chunk_size", "wrap"}`, where `wrap` is a `Payload` (B.6)
  carrying the transfer key sealed to the receiver's X25519 key. Refused with `403` unless
  the blob is referenced by an unexpired envelope addressed to that peer.
- `GET /v1/blob/{hash}` - sent with `Range: bytes=<start>-`; the body is the frame stream of
  B.7 beginning at that offset.
- `POST /v1/blob/push` - request `{"hash", "msg_id", "size", "wrap"}`; response
  `{"session", "offset", "done"}`. The `wrap` is sealed to the receiver's key by the sender.
- `PUT /v1/blob/{hash}?offset=n` - body is the frame stream; response `{"offset", "done", "error"}`.

### B.6 Envelope

The signed document. Member order does not matter for verification, because the signature
covers the JCS encoding, but a reader must not add members: an unknown member is refused.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `v` | integer | yes | envelope version, `1` |
| `msg_id` | string | yes | UUIDv7 (section 5) |
| `from` | string | yes | sending node id |
| `from_agent` | string | no | sending agent within that node |
| `to` | string | yes | receiving node id |
| `to_agent` | string | no | receiving agent |
| `kind` | string | yes | `msg.text`, `msg.task`, `msg.reply`, `knowledge`, `file`, `receipt` |
| `correlation_id` | string | no | caller's own grouping id |
| `in_reply_to` | string | no | the `msg_id` this answers |
| `idempotency_key` | string | no | see section 5 |
| `created_at` | timestamp | yes | |
| `deadline` | timestamp | yes | |
| `roster_seq` | integer | yes | the roster the sender was using |
| `delegation` | string | no | re-delegation record, section 7 |
| `payload` | object | no | `Payload`, below |
| `payload_hash` | string | yes | `sha256:<hex>` over the payload plaintext |
| `payload_refs` | array of BlobRef | no | `{"hash", "size", "content_type", "name"}` |
| `key_id` | string | yes | the key id the signature was made with |
| `sig` | string | yes | base64 Ed25519 over B.6.1 |

`Payload`: `{"enc": "x25519-hkdf-sha256-aes256gcm", "rcpt_key": <key id>, "ct": <base64 ciphertext>, "size": <integer plaintext length>, "content_type": <string>}`.

#### B.6.1 Envelope signing input

The JCS encoding of the document **with `sig` removed**. Only `sig` is removed - unlike a
roster, an envelope has no `sigs`. The signature is Ed25519 over those bytes, base64, and
`key_id` names the key that made it.

### B.7 Blob transfer

The store is content-addressed: `blobs/sha256/<first two hex>/<64 hex>`. A transfer moves a
sequence of frames, each carrying one chunk of at most 1 MiB of plaintext.

#### B.7.1 Frame

```
+----------------+---------------------------+
| 4-byte BE len  |  ciphertext (len bytes)    |
+----------------+---------------------------+
```

`len` is the length of the ciphertext that follows, which is the plaintext length plus the
16-byte Poly1305 tag. A frame whose `len` exceeds `1 MiB + 16` is refused, not buffered.

#### B.7.2 Key, nonce, and associated data

- **Key**: 32 random bytes per transfer, generated by the side that serves the blob, and
  handed over sealed to the receiver's X25519 key in `wrap` (B.6's `Payload`).
- **Cipher**: ChaCha20-Poly1305.
- **Nonce**: 12 bytes. The first 4 are zero; the last 8 are the chunk index as an unsigned
  64-bit big-endian integer. The index starts at 0 and is not reset across a resume.
- **Associated data**: the bytes of `a2a-blob-v1|`, then the blob's hash **as the string it
  is written as** (`sha256:<hex>`, ASCII), then the chunk index as 8 bytes big-endian, then
  the plaintext length of this chunk as 4 bytes big-endian.

A chunk therefore cannot be moved to another blob, reordered, or truncated without failing
authentication. The receiver MUST verify the whole file's SHA-256 against the name before the
message becomes `AVAILABLE`.

#### B.7.3 Resume

The committed offset lives in `blobs/partial/<64 hex>.part.json` next to the partial
plaintext. A resume starts at that offset and continues the chunk numbering from there: the
index of the first frame after a resume is `offset / chunk_size`, not 0. The sidecar carries
no key material - a new session re-seals a new key - and it names the sender and the message
it belongs to, so two senders of the same blob can never share a partial.

### B.8 access.* payloads


### Version requirement for access.* (decided 2026-12-13)

`access.*` exists from slice 2 onward and is used **only in a fleet where every node runs a
build that knows these kinds**. There is no capability negotiation, no per-peer feature
flag, and no attempt to speak access to a node that does not understand it. Two nodes that
disagree about the kinds they support are a version skew, not a protocol feature.

This is a deliberate choice for a pre-1.0 protocol: a capability field in the roster would
have to be invented, versioned, and carried forever to save an operator the cost of one
coordinated upgrade. The upgrade is cheaper.

**What an operator must do.** Upgrade the whole fleet to one build before using any
`access.*` message. The failure mode when this is skipped is unhelpful in one direction:
a slice-2 node sending `access.request` to a slice-1 node receives a refusal with an
unknown-kind reason, which looks exactly like a typo. So:

- A node that receives a kind it does not know **names the kind in the refusal** (it already
  does), which is the one diagnostic available from the old build.
- `a2a doctor` MUST report a roster in which nodes report different builds, because that is
  the condition under which access traffic silently fails. Until doctor checks this, the
  check is an operator step, and the command to run is the same one that already prints
  per-node versions.
- A sender MUST NOT retry an unknown-kind refusal as if it were a transport failure. It is
  final: the peer will never accept that kind at that version.

**Why not negotiate.** Slice 1 and slice 2 nodes can still exchange every slice-1 kind, so a
mixed fleet is not broken - it simply has no access traffic. Given that, the useful thing is
not a protocol handshake but an operator signal, and `doctor` is where this project already
puts "your fleet is not in the state you think it is".

Slice 2 is implemented in this tree. Unlike B.1-B.7, the shapes below were written from
the procedures in sections 7 and 8 before the slice-2 implementation; where a field is
stated here and the implementation differs, the implementation is authoritative and the
drift is recorded in `docs/spec-drift.md`. Slice 2 does not deliver data (see below).

All eight kinds are ordinary envelopes (B.6) with `kind` set to the name below and the
access payload carried as the encrypted payload. Every one is signed by the node that sends
it; the approver exception is called out where it applies.

**Shared fields.** `request_id` (UUIDv7) names one access request and is created by the
requester; every later message carries it. `dataset` is the roster's dataset name.
`scope_hash` is `sha256:<hex>` over the JCS encoding of `scope`, so a decision binds the
exact scope it was made against and a widened scope is a different request.

#### access.request

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUIDv7 | new for this request |
| `dataset` | string | what is being asked for |
| `purpose` | string | section 7's vocabulary, or `custom:<slug>` |
| `scope` | object | the requested slice: `fields`, `rows`, `window` |
| `scope_hash` | string | hash of `scope` |
| `wanted_by` | timestamp | when the requester needs it, optional |
| `note` | string | free text for the human reviewer, optional |

#### access.redirect

The redirector must not re-sign the request, so it carries the original verbatim:

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUIDv7 | the original |
| `redirected_by` | node id | who is forwarding |
| `redirect_reason` | string | `not_holder` |
| `request` | object | the original `access.request` payload, as the forwarder parsed it |
| `request_envelope` | bytes | the original envelope, byte for byte (base64 in JSON) |
| `request_from` | string | the original sender's node id |
| `request_agent` | string | the original sender's agent, optional |

The Keeper verifies `request_envelope` against the roster entry for `request_from`, so it
sees the real requester rather than the intermediary. The **whole envelope** travels, not
its signature: a signature covers the envelope it was made over, so a redirect carrying
the signature alone carries nothing anyone can check.

**What a redirect cannot prove.** The original envelope is sealed to the forwarder, so the
Keeper can open neither it nor the request inside it. It therefore takes the request
*content* from the forwarder's plaintext `request`, and the request's *provenance* from the
signature. A forwarder that alters the content while forwarding a genuine envelope is not
detectable by any check available to the Keeper - the bytes that would prove it are
encrypted to somebody else.

This makes Case B rest on forwarders being honest members of the roster. That is a real
trust assumption, not a gap that a better message format closes, and it is recorded in
`docs/threat-model.md` as a residual risk. An operator who cannot accept it should ask
requesters to address the Keeper directly rather than rely on redirection.

#### access.decision

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUIDv7 | |
| `decision` | string | `grant`, `refuse` or `escalate` |
| `decided_by` | node id | holder or Keeper; anything else is rejected |
| `dataset`, `scope_hash` | | as in the request |
| `reason` | string | for the operator, not for branching |
| `grant` | object | present only when `decision` is `grant` |

`grant`:

| Field | Type | Meaning |
|---|---|---|
| `grant_id` | UUIDv7 | names this grant |
| `holder` | node id | where it must be redeemed |
| `requester` | object | `{node, agent}` it is bound to |
| `not_before`, `not_after` | timestamp | validity window |

A grant is single-use and is recorded in the holder's ledger keyed by `grant_id`.

#### access.escalation

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUIDv7 | |
| `escalated_by` | node id | holder or Keeper |
| `recommendation` | string | `grant` or `refuse` |
| `reason` | string | why this needs a human |
| `request` | object | the original request verbatim |

#### access.approval

Signed by the **approver key**, not a node key - this is the one kind whose signature does
not verify against a roster node entry.

| Field | Type | Meaning |
|---|---|---|
| `approval_id` | UUIDv7 | |
| `request_id` | UUIDv7 | |
| `requester` | object | `{node, agent}` |
| `dataset`, `scope_hash` | | as decided |
| `holder` | node id | |
| `decided_by_host` | node id | the holder or Keeper that escalated |
| `decision` | string | `grant` or `refuse` |
| `not_before`, `not_after` | timestamp | validity window when granted |
| `reason` | string | optional |

#### access.redeem, access.result, access.status

| Kind | Fields | Notes |
|---|---|---|
| `access.redeem` | `request_id`, `grant_id`, `redeemed_by{node,agent}` | sent to the holder named in the grant; refused if the ledger already holds that `grant_id` as redeemed |
| `access.result` | `request_id`, `outcome` (`granted`/`refused`/`expired`), `grant`, `data` (inline payload or `payload_refs`), `delivered`, `detail` | the last message in the exchange; `detail` explains a refusal the requester would otherwise have to guess at |
| `access.status` | `request_id`, `state`, `at`, `detail` | a progress notification; `state` uses section 7's names, and a redirect is never reported as a failure |

**Redeeming is where durable state changes.** The grant id in a redemption is checked
against the holder's own record of what it issued, the redemption must come from the node
the envelope names, only the node the grant names may spend it, and the ledger's record is
created with `O_EXCL` so that of two concurrent redemptions exactly one wins. A grant that
is refused is not marked spent; a grant whose redemption cannot be recorded is not
honoured.

**Slice 2 does not deliver data.** A successful redemption produces a result with
`delivered: false` and no `data`. The wire format allows inline data or `payload_refs`;
neither is designed yet - a ref needs a resolution mechanism and a lifetime, and inline
data needs the 256 KiB boundary enforced where it is written. A build that claimed
`delivered: true` without attaching anything would be worse than one that says plainly
that the authorisation was honoured and nothing was sent.

**What a slice-2 implementation must not do**: refuse to forward (Case B), grant outside
the local policy, forward without the original envelope, spend a grant twice, or accept a
`grant` from a node that is neither the holder nor the Keeper.

## Superseded

`DESIGN.md`, `DESIGN-v2.md` and `CONVERGENCE.md` are not part of this
repository. The list is kept so the numbered references stay traceable.

Each line: DESIGN-v2 (or CONVERGENCE) location, then what replaces it.

1. v2 0, 4.5, 15 D1-C: root-signed per-pair relay exception. Removed; no exception exists (D1).
2. v2 15 D1-B and D1-D: network fixes and hole punching as design options. Reachability is the network's problem, outside A2A (D1).
3. v2 6.1: separate offline root key. Removed; the coordinator key is the only anchor (sections 1 and 2).
4. v2 6.1, 7.2 rule 5, 15 D14: separate recovery key. Replaced by the offline backup copy of the coordinator key (D5).
5. v2 6.1, 7.1: one key per coordinator. One shared coordinator key, active on the Captain, failover copy on the Mate (D2, D7).
6. v2 7.1: `roster_signer` field and roster authored with `a2a roster add`. Roster assembled from each node's `a2a init` entry in the unsigned roster (section 2).
7. v2 6.5: admission via the signer's `a2a roster add`. Admission by adding the node's printed entry to the unsigned roster, then signing.
8. v2 7.2 rule 1: accept rosters signed by the roster signer or the root. Accept rosters signed by the coordinator key from either host (this merges signer and root into one key; acceptance still requires two signatures from the key set - section 2).
9. v2 7.2 rule 4: root-only roster fields. Removed.
10. v2 7.3: per-coordinator signing rights and per-issuer announcement keys. One key; the issuing host is a field, not a key.
11. v2 7.4: handover by moving `roster_signer`, or by root signature. The Mate signs with the same key, adding a `failover` note.
12. v2 7.7 P1 and P2: root procedures for signer loss and root compromise. Replaced by Mate failover and the offline backup key.
13. v2 15 D4 options A to D. Replaced by D2/D7.
14. v2 6.4: stolen-key table rows for root and coordinator. A stolen coordinator key now allows full roster control until every node re-pins.
15. CONVERGENCE A3: no shared or delegated keys, and a "reliably-up standing signer". Reversed: one shared key on Captain and Mate.
16. CONVERGENCE C1 decisions 2 and 5. Superseded by D2/D7 and D5.
17. v2 10.1, 10.3: a human approver must approve every grant, and the holder's ledger is the sole authority. The holder or the Keeper decides from role and purpose; a human is involved only on escalation (D3).
18. v2 10.2, 10.6, 10.7: requests always routed to the holder, with an approver notice. Non-holders redirect to the Keeper with the original signed request (D3).
19. v2 10.5, 10.8, 15 D10, D17: no-self-approval, same-operator and dual-control rules and the reviewer key. Removed; humans act only on escalation.
20. v2 7.2 rule 6: local approver confirmation on the holder. Removed with the root-authorised approver set.
21. v2 10.9, F21: the requester's `WAITING_FOR_HOLDER` state. Now part of the requester states in section 7, with `REDIRECTED` added.
22. CONVERGENCE A4, C1 decision 9: hardware-token `ed25519-sk` key with `ssh-keygen -Y sign`. Replaced by a passphrase-protected Ed25519 key file, with no SSH (D9).
23. v2 15 D8-A: payloads stored in clear on every host. The Keeper encrypts its entire store (D8).
24. v2 2.5, 15 D15, D18: no-daemon mode for the workstation and the treasury machine, `cadence_s` and `receive_only`. Every host runs a service; polling moved to Appendix A (D6).
25. v2 13.1: Windows no-daemon packaging row. Removed from the main design (D6).
26. v2 8.7, F22: liveness thresholds and observer exclusions for scheduled hosts. Main design assumes resident daemons only.
27. v2 13.3: rollout order (Linux listener, workstation, coordinator B, ...; system-of-record at step 5). Operator order: macOS, macOS, Linux, Windows, then the rest.
28. CONVERGENCE C2: first-day runbook on a Linux listener and the workstation. Now the two macOS hosts.
29. v1 14.1 versus v2 14.1, the flagged contradiction: approvals in slice 4 (accepted plan) against slice 2 (v2). Resolved: slice 2, holder-only mode (D4).
30. v2 14.1: blobs in slice 3. Blobs are in slice 1 (section 6, tests T3 and T4).

## Open items

Resolved since this list was written:
- *How a Keeper encrypts at rest.* By the volume (section 5), which also answers how
  the key is available at start-up: the OS unlocks the volume, not this binary. No
  application-level store key exists, so there is nothing to seal. This removes the
  former item 1 (sealing a Keeper store key) - the requirement moved to the
  deployment rather than being deferred.
- *When the Mate may treat the Captain as unavailable.* 30 minutes of `SILENT` as
  measured by the Mate's own witness (section 2).
- *Whether `purpose` is free text or a fixed list.* A closed vocabulary plus
  `custom:<slug>`, defined in section 7. Free text cannot be matched by a policy, and
  a list with no escape hatch gets bypassed by relabelling.

Still open:

1. Coordinator key rotation without a separate root. Today the answer is re-pinning on
   every host, one at a time. A separate root key would remove the per-host step and
   was deliberately rejected (section 1: one trust anchor, no root); the cost is that a
   rotation is an operator procedure rather than a protocol operation.
