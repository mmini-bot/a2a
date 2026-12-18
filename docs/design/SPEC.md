# A2A SPEC (normative)

Status: normative. Where this file and DESIGN.md, DESIGN-v2.md or
CONVERGENCE.md differ, this file wins; each difference is listed under
"Superseded". MUST, MUST NOT and MAY carry their RFC 2119 meaning.
Precondition (D1): two hosts that exchange messages can reach each other in at
least one direction. Making that true is the network's job. Relay is optional
and off by default. While it is off, A2A has no relay and no queue that waits
for someone else to forward. The normative text for the optional hub, broadcast,
the public A2A gateway, and agent credentials is `docs/SPEC.md`.

## 1. Identity and keys

| Key | Type | Lives on | Use |
|-----|------|----------|-----|
| Node signing key | Ed25519 | That node only, made by `a2a init` | Signs envelopes, receipts, sync requests and responses |
| Node encryption key | X25519 | That node only | Payload and blob-key encryption to that node |
| Node TLS key | Self-signed, SPKI pinned in roster | That node only | Listener confidentiality |
| Captain key (`captain`) | Ed25519 | The Captain host only | One of the two signatures every routine roster carries |
| Mate key (`mate`) | Ed25519 | The Mate host only | The other signature of a routine roster; with the recovery key, a recovery roster |
| Offline recovery key (`recovery`) | Ed25519, on no host | The operator's offline medium | The second signature of a recovery or an emergency roster; never a routine one |
| Approver key | Ed25519, passphrase-encrypted file (scrypt, XChaCha20-Poly1305) | Approver's own machine | Signs human approval artefacts (section 8) |

- Private node keys MUST NOT leave their host.
- **The roster key set is three keys: captain, mate, recovery.** No host holds
  more than one of them: the Captain holds the captain key, the Mate holds the
  mate key, and the recovery key is held by the operator offline and stored on
  no host.
- **A roster MUST carry at least two valid signatures from distinct keys of
  that set.** One signature is never enough, two signatures from one key are
  refused, and a signature naming a key a node does not pin is refused.
  Verifiers record which keys signed.
- **Fewer than two keys means nothing can change.** That is the intended
  failure: there is no fallback key, no "force" flag and no way to sign a
  roster with one key. Losing two of the three keys means the fleet is frozen
  until one is restored.
- The three key ids are the roster envelope's `key_id` values: `captain`,
  `mate`, `recovery`.
- A hardware token MAY replace the approver key file later without any
  protocol change.
- Every node pins the public keys of the set at install (the captain key is
  the one it cannot run without). The set is the fleet-wide trust anchor;
  there is no separate root key.

## 2. Roster and its single source

- **Source of truth:** the cluster roster on the Captain host. Every A2A field
  (node id, role, keys, listen addresses, observers, Keeper, holders and
  datasets) MUST exist in the cluster roster. Nothing is authored only in A2A.
- **Derivation:** `a2a roster derive --cluster <file>` turns the cluster
  roster into an unsigned A2A roster. It is deterministic: the same input
  gives the same bytes (RFC 8785).
- **Envelope version:** `roster_v: 2`. A v2 roster carries `epoch`,
  `recovery`, and `sigs` (a list of `{key_id, sig}`). The signatures cover the
  canonical document with both signature members removed.
- **Identity:** a version's identity is the SHA-256 of that same canonical
  document - the one the signatures cover, without `sig` and `sigs`. `prev`,
  the two tip hashes of a fork record and the hash a resolution records are all
  this value, so a roster's identity does not depend on how it was signed, nor
  on any field no signature covers: two copies of one membership are one
  version, not two branches.
- **Signed configuration in the roster:** two optional blocks travel in the
  signed document, so a budget or an agent list a sender is held to is a budget
  or a list the sender can verify. `limits` (`sender_rps`, `sender_burst`) is
  the node's per-sender request budget, absent meaning the default 50 requests
  per second with a burst of 200 (section 3). A node entry may carry `agents`:
  the agent identities that node hosts, and `agent_keys`: the signing key each of
  those agents uses for its own traffic (section 9, one key per agent). A
  verifier MUST refuse a roster whose
  `limits` block is not a usable budget (rate 1..100000, burst 1..1000000), whose
  agent name is not a short lowercase name, or that lists one agent twice or on
  two nodes - a document that says something unusable is refused, never clamped,
  because a node that silently used a different number than the one signed would
  be enforcing an agreement nobody made. The same rule covers `agent_keys`: a pin
  for an agent the node's `agents` list does not name, a pin that is not an
  Ed25519 key, or a pin equal to the node's own host key is refused, because the
  last would say "this agent is the host" - the thing per-agent keys exist to
  stop. Removing an agent from `agents` is the revocation: its key is no longer
  in the scope any peer can accept it from, and the other agents on that host are
  untouched.
- **Routine signing:** captain + mate, no human involvement. `a2a roster sign`
  sets `seq = highest seq known on the fleet + 1` and `prev = sha256` of that
  version, and MUST refuse to sign if any reachable node holds a higher `seq`
  than the Captain. A routine roster MUST carry the epoch the fleet already
  holds: it never changes the epoch and never sets `recovery`.
- **No silent downgrade; signing may be split.** `a2a roster sign` signs the
  envelope the document declares: a document carrying `roster_v: 2` is signed
  by two keys or refused, naming the second key it needs. Writing the older
  one-signature envelope takes `--downgrade-to v1`, and that is refused unless
  the node the data directory belongs to holds no roster. The signing keys need
  not meet on one machine: `--prepare` writes the document once (`seq`, `prev`,
  `issued_at`), `--partial` writes one key's signature over exactly those
  bytes, and `--combine` verifies every signature against the pinned key of its
  id and assembles the roster in key-id order. The combined bytes are what a
  single-machine sign would produce; a partial signature is never a roster and
  is never installed.
- **Key rotation is a two-stage transition.** A node's config MAY pin the
  successor of each key beside it (`coordinator_key_next`, `mate_key_next`,
  `recovery_key_next`) and the moment the pins were made (`key_rotation_start`,
  RFC 3339). While both are pinned, a roster signed by either is accepted. A
  roster the successor signed retires the old key: the node records
  `roster/rotation.json` - the retired key, the successor, the first sequence
  the successor signed, and the time - and from then on the old key signs
  nothing that becomes current, while it still verifies the stored history at
  and below the rotation; a rotation MUST NOT behave like a re-baseline. A
  roster under a key being rotated away from is accepted for at most 24 hours
  from `key_rotation_start`, the same window the encryption-key rotation uses;
  past it, or when that moment cannot be read, it is refused (fail closed). A
  `key_rotation_start` in the future is refused as well: clock skew is not an
  extension of the window. The window is measured again at the commit that
  publishes the roster, under the same lock, not only when the document was
  verified. Every version in a catch-up is run through the rotation accounting -
  a rotation that happened between the node's version and the offered one is
  recorded at the sequence it happened - and a version above a retirement signed
  by the key it retired is refused. The retirement record is made durable
  **before** the roster becomes current: a node that cannot write it publishes
  nothing, rather than becoming current with a rotation it never wrote down. A
  pin state the node cannot record (a successor pinned with no key it replaces)
  blocks the rotation instead of being skipped. A
  retirement record that cannot be read refuses the start. After the
  rotation completes, the operator makes the successor the pinned key and
  removes the successor pin at leisure: the record, not the config, decides
  which key signs new rosters.
- **Recovery signing:** mate + recovery, used when the Captain is lost. It MUST
  carry `epoch` exactly one greater than the epoch it supersedes and
  `recovery: true`, and it MAY carry the older narrative field
  `"failover": {"signed_on": "<mate id>", "captain_last_seen": "<time>", "reason": "<text>"}`.
  On return, the Captain MUST install that roster before it signs again.
- **Emergency signing:** captain + recovery, used when the Mate is lost. Same
  epoch rule and the same `recovery: true`.
- **A recovery roster is accepted once.** Every node records the epoch of the
  roster it holds; a roster with an epoch at or below the stored one is
  refused. The epoch only ever goes up, by exactly one, and only a roster the
  recovery key signed may raise it.
- **Acceptance on every node:**
  - Two valid signatures from distinct keys of the set (or, for a v1 roster,
    the transition exception below). Distinct **key material**, not distinct
    labels: two key ids pinned to one public key are one signer, and such a
    roster is refused naming both labels.
  - `seq` is greater than the current one.
  - The epoch rule: the epoch the node holds for a routine roster; exactly one
    more, with `recovery: true`, for a roster the recovery key signed. The rule
    applies to every roster, a fork resolution included (see the hard stop
    below): the same function decides both, so the two cannot drift apart.
  - The `prev` chain verifies. Missing intermediate versions are fetched from
    the peer that offered the new one.
  - It is accepted from either host.
- **Bootstrap.** A node that holds no roster names the sequence it bootstraps
  from: seq 1 (the genesis) unless the operator says otherwise. A document at
  any other sequence is refused, and a document at a sequence above 1 that names
  no predecessor is refused too - a node joining an existing chain joins a chain
  that already exists. The first install writes `roster/bootstrap.json` naming
  that sequence and the identity of the version it took, so where a node began
  is a fact on disk rather than an assumption.
- **A signature is not an acceptance.** `roster/current.json` is the version
  this node stands on only when the copy at its sequence is in
  `roster/history/` with the same identity. A signature-valid file with no such
  copy was never installed here, and both open paths refuse it as an orphan of
  a chain this node does not hold.
- **The v1 transition rule.** A v1 roster is the older envelope: no
  `roster_v`, one `sig`, no epoch, signed by the coordinator (captain) key
  alone. A v1 document carries **neither** an epoch nor a recovery flag: one
  that carries either is refused rather than read, so the single-signature
  exception can never be the way the epoch a later v2 roster inherits is raised.
  A node MAY accept one only while the roster it already holds is v1,
  so an existing deployment keeps running through the upgrade; it MUST log a
  deprecation warning naming the roster sequence. A node that holds **no**
  roster MUST refuse a v1 roster: the exception exists to keep a running
  deployment moving, and a fresh node has no such deployment, so accepting one
  signature there would let a single captain signature install membership -
  another node's signing key, TLS pin and endpoints included. There is no
  bootstrap flag: a new node is installed with a v2 roster. Once a node
  holds a v2 roster it MUST refuse a v1 roster, so the exception ends at the
  last node upgraded, one node at a time. A v1 node refuses a v2 roster
  outright (its decoder does not know the envelope), which is the same
  direction: nothing accepted on one signature once v2 is in force.
- **Hard stop, and the only way out of it:** two rosters with the same `seq`
  and different content - however each of them arrived, offered as a file or
  carried in a segment - means the node MUST refuse both, keep its current
  roster, record both branch tip hashes, log `ROSTER_FORK` naming both tips and
  the epoch, and report the fork in every probe response. If the record cannot
  be written the install is refused and nothing is published: a node that
  cannot record that it saw a fork must not install as if it saw nothing. A
  fork marker that cannot be read at start-up is a refused start naming the
  file, not a silent return to ordinary installs. While that record
  stands the node MUST refuse every roster whose chain it cannot trace to one
  ancestor - which, after a fork, includes any roster that simply continues one
  branch: accepting one would pick a side silently. The fork ends only when a
  roster arrives that (a) carries the epoch the fork was recorded at, or that
  epoch plus one if the offline recovery key signed it, (b) names exactly both
  branch tip hashes in `supersedes`, (c) is the immediate successor of one of
  those tips, and (d) is signed by two keys as usual and follows the epoch rule
  exactly as any other roster does: at the recorded epoch it is the routine
  pair's, and a resolution the offline recovery key signed raises the epoch by
  one and is thereby accepted once, like any recovery roster. Such a roster is
  recorded as a resolution (`roster/fork-resolved.json`) and the tip the node
  held is archived under `roster/superseded/`, so the history walk reports the
  jump as accounted for rather than as damage. A roster naming one tip, naming
  other hashes, or carrying an epoch the rule does not allow is refused, with
  both recorded tips in the refusal. The resolution record is written before
  the resolving roster becomes current, and the fork marker is removed last: a
  removal that fails leaves the resolution in effect and is finished at the
  next start, so a node never stays resolved and refusing. Only a candidate
  that authenticates and could legally be the next version is fork evidence:
  the order is authenticate, apply the signer policy for that epoch, check the
  sequence relationship, and only then compare identities. A v1 document
  offered to a node that holds v2, or a document whose signer set is wrong for
  the epoch it claims, is refused as that problem - as a file or carried in a
  segment - and leaves no fork marker: otherwise a well-formed file with no key
  material behind it could stop every future install. A candidate at or below
  the current `seq` is compared with the base **it names**: the authenticated
  version this node holds at its predecessor's sequence. A candidate that names
  a base this node does not hold, or holds without it authenticating, is
  refused as itself and records nothing. One function decides all of this, and
  every path that can make a document current calls it.
  The marker itself carries both branch tips by identity, the competing
  document's own sequence, and its signed bytes, so a later reader can
  adjudicate the fork without the file that raised it; a marker whose recorded
  bytes no longer authenticate is a refused start. A resolution clears the
  marker only when it binds to that fork - the same sequence, the same epoch,
  the same two tips - and explains a history break only when the resolving
  roster carries that epoch, supersedes exactly those tips and continues the tip
  the break sits on.
- **Carriage:** any node MAY carry a signed roster file to any other node,
  through sync piggyback or `roster/incoming/`. Carrying is file transport,
  not authority, and a carried roster is held to the same rules as one offered
  as a file, through the same functions: the version that becomes current
  passes every document rule (endpoints, limits, agents), a carried version at
  or below the current `seq` is compared with the one the node holds through
  the same fork comparison, and a carried resolution follows the epoch rule.
  Nothing is accepted or refused because of the road it arrived by.
- **History is authenticated before it is used:** the keys a receipt is
  checked with (offline `a2a audit verify`), the roster segments a node
  carries to a peer, and `GET /v1/roster/{seq}` all come only from versions
  the store verified against the pinned keys of the roster key set and chained by `prev`
  hash to the current roster. A history file that does not authenticate is
  reported and not used.
- **A re-baseline is authoritative only after its roster is read back:** the
  install reports success, then the record names the identity that was signed
  and the identity read back from the store, and the two must agree. A node that
  cannot confirm its baseline roster does not record a baseline, because a record
  that rests on "the install said yes" could explain a jump that never happened.
- **Admission:** add the node to the cluster roster, then derive, sign and
  carry. A new host is installed with the public key fingerprints of the
  roster key set (captain, mate and recovery).

## 3. The sync exchange

- **One endpoint:** `POST /v1/sync` on the listener of the side that can be
  dialled. One request and response carries both directions: envelopes,
  acks, receipts, and roster `seq`.
- **Authentication:** every request and response carries the `A2A-Auth`
  header (node, key, ts, nonce, body hash, target node, Ed25519 signature).
  The `ts` tolerance is 15 min. A request whose selectors change what the
  server does carries a signed `sel` field as well: for a blob GET the session,
  the message id and the Range header, for a blob PUT the session and the
  offset query. The receiver rebuilds the string from the request as it
  arrived; a request whose selectors were edited after signing does not verify,
  so a captured request cannot be re-pointed at other bytes.
- **Durable replay protection:** an accepted request's (`sender`, `nonce`,
  first-accepted time) is written to `<data>/state/nonces` and synced before
  the handler runs; a record that cannot be written refuses the request. The
  records are loaded at start-up before the listener accepts anything, so a
  restart does not reopen the window. Each record is kept for `NonceKeep`
  (30 min) from its first acceptance. A clock that moves backwards extends a
  record's life and never shortens it. Cost: one file write and two syncs per
  authenticated request. Consequence: a data directory on a file system
  without hard links fails every peer request closed (section 5).
- **Monotonic clock floor:** timestamps are checked against the later of the
  wall clock and the highest time this node has observed, kept in
  `<data>/state/nonces.floor`, persisted before it is relied on, and never
  moved back. A forward step raises the floor and prunes the nonce records the
  floor has made useless, so a nonce purged after a forward step cannot be
  replayed by stepping the clock back: the request's `ts` is then more than
  15 min behind the floor and is refused. What a clock jump costs: after one,
  the node fails closed. Requests signed by a peer whose clock has not caught
  up with a forward step, or whose timestamp is more than 15 min from the
  floor, are refused until the clocks agree again; a backward step of 15 min or
  less changes nothing. The operator clears a floor that a bad clock set too
  far ahead only while the daemon is stopped, by fixing the clock and deleting
  `<data>/state/nonces.floor`.
- **Commit rule:** the receiver commits envelopes before it answers
  `accepted`. Redelivered `msg_id`s get their first answer again.
- **Load limits** (MUST):
  - First contact after start-up is delayed by a random 0 to 30 s.
  - Backoff is `random(0, min(300 s, 2 s x 2^n))`. A success resets it for
    that peer only.
  - At most 4 outbound peer sessions at a time.
  - A listener admits at most 8 concurrent sessions. Above that it answers
    `503` with `Retry-After` set to a random 5 to 30 s, which clients treat
    as a floor.
  - **Admission order** (MUST): read the body within its size bound, then
    authenticate the sender, then spend one token of that sender's budget, and
    only then reserve one of the 8 sessions. A session is processing capacity;
    a connection that has not proved who it is MUST NOT hold any of it, and an
    unauthenticated connection can make the node read one bounded body and
    nothing more. The body read itself needs no session, which is what makes
    this order possible.
  - **Per-sender budget** (MUST): one token bucket per authenticated sender,
    never one for the listener, so one peer at its limit cannot slow another.
    The default is 50 requests per second with a burst of 200, overridden by the
    roster's signed `limits` block (section 2). Over budget the node answers
    `429` immediately with `A2A-Reason: SENDER_QUOTA`, a `Retry-After`, and a
    body naming the code; the request is refused, not queued, so a sender cannot
    make the node buffer. A sender MUST treat `429`/`SENDER_QUOTA` as "slow
    down": it backs off for the window it was given and MUST NOT record a
    failure against the peer's endpoint or path, because the peer is healthy.
    Anything else that is not a verified `200` stays what it was: a refusal or a
    failure, and the two are told apart by the code.
  - **Refusals are counted, not audited one per request** (MUST): the node keeps
    one refusal counter per authenticated sender since it started, exposed as
    `quota_refused` and `quota_last_refused` in the peers view (`a2a peers`, its
    `--json` form and `a2a reach`), so "is someone hammering us" is answered by
    one line an operator already reads. The audit trail MUST NOT take a line per
    refused request, because a sender who can make the node write durable audit
    lines can fill its disk at will. It MAY take at most one line per sender per
    minute, event `quota_refused`, carrying the sender, how many requests that
    sender had refused since the previous line (`refused_since_last`), its
    running total (`refused_total`) and the interval covered (`interval_s`). The
    first refusal after a quiet minute is the line that reports it; further
    refusals inside the minute only move the counter.
  - The first sync after a restart is capped at 64 envelopes or 1 MiB.
- **Probes** (`POST /v1/probe`): every 60 s, fixed schedule, never retried
  early.

## 4. Pair modes and who initiates

| Mode | Condition | Initiator behaviour |
|------|-----------|---------------------|
| DUPLEX | Each side can dial the other | The sender pushes at once. Each side also runs a safety sync every 5 min. |
| I_DIAL | Only I can dial | I push at once, and I sync every 30 s to collect. |
| THEY_DIAL | Only they can dial | I hold my messages. They collect on their 30 s sync. |
| NO_PATH (declared) | Neither has a listen address | Precondition violated. `send` fails with `UNROUTABLE` (exit 3). Nothing is queued. |
| NO_PATH (measured) | Listen address exists, probes failing | `WAITING_PATH` in the sender's own outbox until the deadline (default 24 h). While relay is off, the message is never handed to another host. |

The mode is computed from the roster's listen addresses together with the
node's own probe and contact history. `a2a peers`, `a2a reach` and
`a2a fleet` show it, with the age of the evidence.

## 5. Envelope and states

- **Envelope fields** (signed, RFC 8785): `v`, `msg_id` (UUIDv7), `from`,
  `from_agent`, `to`, `to_agent`, `kind`, `correlation_id`, `in_reply_to`,
  `idempotency_key`, `created_at`, `deadline`, `roster_seq`, `delegation`
  (the re-delegation record the data moves under, section 7; absent on the
  non-dispatch path), `payload`
  (encrypted to the receiver, inline up to 256 KiB), `payload_hash`,
  `payload_refs` (blob hash, size, type, name), `key_id`, `sig`.
- **Transport wrapper** (unsigned): `attempt`, `sent_at`.
- **Slice-1 kinds:** `msg.text`, `msg.task`, `msg.reply`, `knowledge`,
  `file`, `receipt`.
- **Reserved for slice 2** (section 7): `access.request`, `access.redirect`,
  `access.decision`, `access.escalation`, `access.approval`, `access.redeem`,
  `access.result`, `access.status`.
- **Sender states:** `QUEUED`, `WAITING_PATH`, `IN_FLIGHT`, `ACCEPTED`,
  `PROCESSED`, `DONE`, `FAILED_OUTCOME`, `UNPROCESSED`,
  `FAILED_UNDELIVERED`, `REJECTED`. `UNROUTABLE` is returned at send time
  and never stored as an outbox state.
- **Receiver states:** `ACCEPTED`, `AVAILABLE` (all blobs verified), `TAKEN`,
  `COMPLETED`, `EXPIRED`.
- **Blob stall (both sides, decision S5-1):** `BLOB_WAITING`: an accepted file message whose blob made no committed progress for 15 s; it carries its age and reason, is logged, and returns to `ACCEPTED` when bytes move.
- **Key id of queued ciphertext** (MUST): the encrypted payload carries
  `rcpt_key`, the key id (fingerprint) of the receiver's encryption key at the
  moment the message was sealed. The receiver MUST resolve that id against its
  retained key history - the current key plus the retired ones it still holds -
  and MUST NOT simply try the current key: a message queued before a rotation is
  sealed to the key of that moment and has to open after it. A retired key is
  kept for 30 days from its retirement, the same window as an idempotency claim,
  because a queued message is inside that window by construction. (The roster
  may keep naming a retired key for at most 24 hours from that retirement before
  a start is refused; section 9.) A payload
  whose key id is neither the current key nor a retained one can never be
  opened: it is answered `undeliverable` (the sender records
  `FAILED_UNDELIVERED`), the sender is given the key id in the reason, and the
  receiver writes an audit line carrying `key_id`. It is never dropped and
  never answered `rejected` as if the sender had done something wrong. (The
  envelope's own `key_id` names the sender's signing key; `payload.rcpt_key`
  names the receiver's encryption key. They are different keys and neither
  stands for the other.)
- **Which keys still open what is an operator command** (MUST): `a2a keys
  retained` lists every key this node can decrypt with, the date each stops
  being usable, and flags any queued ciphertext named against a key with fewer
  than seven days of life left (`--json` carries the same facts). The seven-day
  flag exists because a 30-day rule is worthless if the only way to know how much
  time is left is to read the store.

- **Dedupe:**
  - By (`from`, `msg_id`), kept until `deadline` + 120 s + 1 day.
  - By (`from`, `idempotency_key`), kept 30 days.
  - The acceptance commit is one durable write: the inbox row carries its
    idempotency claim inside it, so a task an agent can take always has its
    claim on disk, and the claim index is rebuilt from the rows at start-up.
    When the inbox retention ends the row is removed only after the claim has
    been written out on its own (`retained`), so the 30-day window is never
    shortened to the row's lifetime.
- **Canonical form (RFC 8785) is enforced on input, not only on output:** a
  document MUST be exactly one JSON value with nothing after it, MUST NOT
  repeat a member name at any depth, MUST be valid UTF-8, MUST NOT contain a
  lone surrogate escape, and MUST NOT nest deeper than 512 levels. A document
  is decoded by the same one parser that canonicalises it, and every member
  name MUST be a member of the document's schema exactly, letter case
  included: a differently-cased or unknown name is refused, never folded onto
  a field and never dropped. A number MUST be an integer, written in any form
  that denotes it (`100`, `1.5e2` and `100.0` are the same number), and its
  value MUST lie within plus or minus (2^53 - 1). A fraction is refused even
  where binary64 holds it exactly (`0.5`, `0.0625`) and so is a decimal that
  would be rounded (`0.1`), because "integers only" is the contract a second
  implementation can meet without reproducing binary64 formatting. Every
  refusal names the rule it broke and repeats the number as written. This is
  stricter than RFC 8785, which defines the output form and not which inputs
  are refused; the reason is that two different texts must never canonicalise
  to the same bytes, and two readers must never disagree about one text.
- **Write durability contract:** a write that returns an error MAY still have
  renamed its file into place, so no caller may treat such an error as
  "nothing happened". Each caller does one of three things:
  - *Reads back.* The outbox (`store.PutOut`, `store.UpdateOut`) compares
    the file with the bytes it meant to write. If they match, it returns
    `store.ErrNotDurable` ("written, not proven durable") and keeps the
    record in memory. Every daemon caller treats that as done and logs one
    WARN naming the message: a send answers exactly as a successful send does,
    and the same holds for attempt, requeue, answer, receipt, blob-stall,
    state and restart-requeue updates. Any other outbox error is unchanged: a
    send answers `DISK_LOW` and leaves no row. A roster publish also reads
    back. If the new version is in effect, it returns `roster.ErrNotDurable`,
    and install reports it as installed, not proven durable.
  - *Assumes it landed.* An inbox row and its idempotency claim are one file:
    a write that reports an error but left the file in place is not
    acknowledged, and the row keeps saying so (its answer is `retry`) until a
    write is durable. A claim of the older two-file form whose row never
    landed is an orphan, ignored when used and removed at the next start.
  - *Fails safe without reading back.* A failed inbox row write answers the
    sender with a retry, not a rejection. A failed nonce record refuses the
    request. A failed resume-point write (`blob.SavePartial`) fails the
    transfer attempt. These callers are not read back because a lost resume
    point costs bytes, not correctness: the content hash check alone gates
    AVAILABLE.
  - *Windows cannot sync a directory at all.* No call flushes a directory
    handle, so after `WriteFileAtomic` or `CreateFileExclusive` the bytes and
    the rename are in place and NTFS records the rename in its journal, but the
    rename is not forced: a crash immediately after the call can undo it. That
    is a property of the platform, not an error about the write, so the durable
    write helpers answer with a verdict instead: `DurabilityFull` where the
    bytes, the rename and every created directory were synced,
    `DurabilityJournalOnly` where the platform has no directory sync.
    `ErrDirSyncUnsupported` is that platform's own answer and never reaches a
    caller of a write helper. A command therefore writes and keeps its file
    there instead of failing, and says which promise it got; a record that has
    to survive a crash is made durable by the journal below, not by a claim
    this platform cannot make. `PlatformDurability()` answers the platform's
    half once: `a2a health` reports it as `durability`, and `a2a doctor` prints
    one `durability` line - pass for `full`, **warn** for `journal-only` with
    the sentence "a crash may undo the last rename; the bytes are on disk", and
    never fail, because a journal-only platform is a fact and a check that can
    never pass is a check people learn to ignore. Nothing in user space can
    close that window.
  - *The Windows journal.* Because the row write cannot be proven
    durable there, on Windows the records that matter are made durable by a
    mechanism the platform does support: a per-peer append-only journal,
    `state/journal/<peer>.jsonl`, one record per line, opened in append mode
    and flushed with `FlushFileBuffers` after every record. The journal is the
    authority for three records: the inbox acceptance, its idempotency claim,
    and the receipt this node owes. The acceptance is acknowledged only after
    its journal append returns; if the append fails the receiver answers
    `retry` and records nothing, exactly as a failed row write does. The JSON
    row remains, as a rebuildable view: at start-up the index is rebuilt from
    the journal, an acceptance whose row file never landed is re-created from
    it, and a row file that is newer than the journal keeps its later state.
    A torn tail line - a crash between a write and its flush - is discarded
    with a warning instead of aborting start-up. What this guarantees: nothing
    that has been acknowledged is lost, by construction, because nothing is
    acknowledged before its record is in a flushed journal append. What it
    cannot protect: a torn tail line is dropped, so a message whose append was
    cut short was never acknowledged and needs re-delivery; and the journal
    file's own creation is covered only by the NTFS metadata journal, because
    no directory sync exists there. The guarantee is reported as a
    `durability` field - `full` where a directory can be synced, `journal-only`
    on Windows - in `a2a health`, in `a2a doctor`'s one line, in `a2a peers`
    and in the audit record of every acceptance.
    The Unix path is unchanged: no journal is created and the row write alone
    carries the guarantee. The journal is append-only and no compaction pass
    is built; it grows with the acceptances and receipts it records.
- **Receipts:** stages `accepted`, `processed`, `outcome`, `rejected` and
  `expired`, each signed by the receiving node and stored verbatim in the
  sender's audit.
  - A receipt is never acknowledged before its effect on the sender's outbox
    is durable; if the effect cannot be proven durable the receipt is answered
    with a retry and no dedupe row is recorded as `accepted`.
  - A local transition that owes a receipt (ack, completion, expiry) records
    the signed receipt bytes in the same durable write as the state change.
    Promoting the recorded receipt into the outbox is idempotent by its message
    ID and runs at start-up, on every housekeeping tick, and after the
    transition, so a crash between the two costs a repeated promotion, not a
    receipt.
- **At rest (D8):**
  - Plaintext on every host, except `access.*` payloads, which MUST be
    encrypted at rest everywhere.
  - The Keeper MUST encrypt its entire data directory.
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
  `GET /v1/blob/<hash>?msg_id=<id>` with `Range`, or the sender does
  `PUT /v1/blob/<hash>?offset=n`. The GET signs its session, message id and
  Range; the PUT signs its session and offset (section 3).
- **Resume:** from the committed offset in `blobs/partial/<hash>.part.json`.
  A transfer with no committed progress is a failed attempt, not a reason to
  ask again; replacing a session the sender has forgotten is bounded.
- **Receiver checks on every chunk:** the decrypted length MUST equal the
  length the receiver's own resume point and the declared size imply; a chunk
  that would run past the declared end, or that starts off a chunk boundary,
  MUST be refused. The associated data proves which length the sender declared,
  not how much it sealed, so the length is checked after decryption. The resume
  point is advanced and saved only after the chunk is on disk and the new point
  is durable. A refused chunk fails the transfer, and the partial is kept for
  the retry.
- **Verification:** the SHA-256 is checked before the message becomes
  `AVAILABLE`, and so is the size: a stored file under the right content
  address whose length differs from the signed `payload_refs` entry does not
  make the message available.
- **Access:** a blob is served only to a node named as `to` in an unexpired
  envelope that references it, for the message the session was opened for: a
  session is bound to one message id, and a second message with the same hash
  cannot ride it.
- **While streaming:** every write carries a deadline, so a peer that stops
  reading cannot hold the handler; and the grant is re-checked at least once a
  second inside a response, so a message that expires or a node removed from
  the roster stops being served before the response ends.

## 7. Sensitive-data routing (D3; implemented in slice 2, holder-only mode, D4)

Definitions, all taken from the cluster roster:
- A **holder** is the single host holding a given sensitive dataset.
- The **Keeper** is the single L3 authority host.
- A **role** is assigned per node or agent.
- Every node MUST have a path to the Keeper and to every holder (D1).

Only a holder (for its own datasets) or the Keeper may grant. Any other node
that emits `access.decision` with `grant` is rejected by every holder.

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

### Delegation accounting (dispatch mode)

The non-dispatch path is direct: a request goes to the Keeper. In dispatch
mode a steward may ask the Keeper and then hand the data to a worker. This
subsection fixes the accounting of that hand-off, not its policy: nothing here
decides whether a request should be granted, and nothing here moves data.

- **A Keeper grant** is a signed document naming the requester, the purpose,
  the dataset it authorizes and the slice of that dataset a delegation may move,
  an expiry, and whether re-delegation is allowed and to which node ids
  (`allow`). It is signed by the Keeper's own roster key. Keeper authority is
  resolved from the roster, never from the caller or from the document's own
  claim: the sequence the grant names has to designate a Keeper (the node whose
  roster `role` is `keeper`), the grant has to name that node, and the signature
  has to verify against the key that sequence pinned for it. Anything else is
  refused, and a grant making the Keeper its own requester is refused too. A
  grant signed by any other node is refused and audited.
- **A delegation record** is signed by the delegator's own key and names: the
  grant (by the hash of its signed form), the record it continues (`parent`, or
  nothing when its signer holds the grant), the worker, and the exact slice -
  content hashes and named row ranges, never a description. A record inherits
  the grant's purpose exactly (it may not rewrite it) and carries how long it
  lasts: no longer than the tighter of the grant and the record it continues, and
  an omitted expiry inherits that minimum, never the grant's later deadline.
- **The chain is reconstructible without message bodies.** Walking parent
  links from a worker's record back to its grant yields requester -> steward(s)
  -> worker, each hop with its signer and its slice. That is what an auditor
  reads; no envelope is opened to do it.
- **A re-delegation is refused, with the reason in the audit, when** the grant
  does not allow it, the worker is not on the grant's list, the grant or the
  parent record has expired, the signer is not the holder (the requester, or the
  worker of the parent record), the signature does not verify, the purpose is not
  the grant's, the slice is empty or is not inside the slice it continues (the
  first hop is bounded by the grant's own slice), a row names a dataset the grant
  does not authorize, or the grant, parent or worker cannot be resolved. Refusal
  reasons are stable tokens (`redelegation_not_allowed`, `worker_not_allowed`,
  `grant_expired`, `parent_expired`, `not_the_holder`, `purpose_changed`,
  `slice_widened`, ...).
- **The chain is readable by an operator.** `a2a delegation show <message-id>`
  resolves the record the message's signed envelope names (`delegation`), walks
  the parent links back to the grant, verifies the grant's signature and every
  hop's, and prints requester, grant, each hop (delegator, worker, the exact
  slice, and that hop's own persist decision) and the worker. A link
  that is missing, unverifiable or does not continue the grant is named, and no
  partial chain is printed as if it were whole. `--json` carries the same
  facts. A message whose envelope names no record is told so in those words: the
  audit trail exists in the data, but a message with no link to it has no chain
  to show.
- **Persistence is off by default and is the worker's own decision.** A worker
  does not keep the data unless its own delegation record says `persist: true`;
  an earlier hop asking to persist does not make the worker allowed to. A
  persisting delegation is audited in its own event. An audit line that cannot be
  made durable fails the grant or the delegation and leaves nothing recorded.
- **Clearance is carried by the delegation and not decided here.** The fleet
  carries no clearance level yet, and whether clearance is an ordered ladder, a
  set of compartments or a signed rank is a policy decision. What the accounting
  does require is that a delegation names both the label the data carries
  (`data_label`) and the clearance the worker is given (`worker_clearance`), and
  that both are inside its signature: an empty or default value is refused
  (`clearance_unbound`), never read as "no restriction". A caller that disagrees
  with either - the message's label, or a clearance the roster knows - is
  refused rather than believed. Until the comparison function is supplied, every
  delegation is refused with `clearance_undecided` (fail closed) rather than
  guessed at.

#### An authorisation, proved (batch nineteen)

An authorisation (a Keeper grant) is not merely a signed document that verifies.
Five rules make it an authority a node can act on, and every one is enforced in
the daemon's path, not only in a library:

- **Bound to the roster it was issued under** (MUST): the grant names
  `roster_seq`, the sequence whose roster gave the Keeper its place. A sequence
  this node never installed is refused as `roster_seq_unknown` - not as an
  unknown grant, because the two need different answers - and a grant whose
  Keeper is not a member of that sequence is `keeper_not_in_roster`. The binding
  is checked again at use: a Keeper who has left the current roster can no
  longer authorise a transit (`keeper_left_roster`), and recording a grant it
  signed after it left is refused the same way. A grant that names no sequence is
  `roster_unbound`. There is no path that treats "no roster to check" as
  "unrestricted".
- **One transit** (MUST): an authorisation carries exactly one root record (the
  record whose signer holds the grant). Consuming it is one step - the
  single-use check, the audit of the intent, the document write and the journal
  append happen under one write lock - so two concurrent requests cannot both
  find it unused. A second root on the same authorisation is refused
  `grant_already_used`, and the byte-identical record offered again is refused
  `grant_replay`: a retry is answered as a replay, never as a second success.
  The decision is read from the ledger's own records, so a replay after a
  restart is caught exactly as one a second later.
- **Append-only and self-checking** (MUST): `state/delegation/ledger.log` is the
  order of the ledger - one line per committed document, each carrying the hash
  of the line before it - and `ledger.head.json` records how many lines there
  should be and the tip hash. `a2a delegation ledger` (and
  `GET /local/v1/delegation/ledger`) answers intact / truncated / broken: fewer
  lines than the head names is a missing tail, which is not a legitimate end of
  file, and is reported as truncation; an entry that does not hash, or whose
  `prev` is not the line before it, is reported with the entry that broke. A
  truncated or broken ledger refuses new entries (`ledger_unverifiable`) rather
  than burying the hole. A partial last line is the one repaired case: an append
  a crash cut short never committed (the head is written after the line), so it
  is dropped and reported. A journal that changes underneath a running writer is
  caught by size, not silently appended to.
- **Expiry at admission and at use** (MUST): both ends of a document's window are
  validated when it is admitted - a grant or a record that has already expired is
  refused as `grant_expired` / `record_expired` naming the time, and one dated in
  the future is `bad_issue_time` - and the grant's expiry is enforced again where
  the data would be released, naming both times: when it was issued, and when it
  is being used.
- **Every refusal is reconstructible** (MUST): a refusal names its reason code
  and the ledger position it was decided at (the number of committed entries and
  the tip hash), in the answer and in the audit line (`ledger_position`,
  `ledger_tip`), so a later reader can place the decision in the ledger.

The daemon's door to all of this is three endpoints, answered on loopback:
`POST /local/v1/delegation/grant`, `POST /local/v1/delegation/record` (only the
delegator's own node records its hop) and `GET /local/v1/delegation/ledger` (the
operator bearer only). A ledger refusal is a 409 carrying the refusal's own
sentence; it is not a malformed request.

#### What the ledger treats as authority (batch twenty)

An outside review of the authority code found ways to obtain authority the
roster did not grant. Each one is closed, and each is a rule a build must keep:

- **The journal is the only source of truth** (MUST): on start the ledger loads
  the documents the journal commits, and nothing else. A readable file under
  `grants/` or `records/` that no entry names confers no authority; it is
  reported as a stray document (`a2a delegation ledger`, the daemon log, and the
  ledger's own list) and a record resting on one is `unknown_grant`. A committed
  document whose file is missing, unreadable or no longer hashes to its own name
  is reported as damage and is not loaded either.
- **Audit the intent, then commit** (MUST): the audit line of an operation is
  written before anything a second caller could see - the document file, the
  journal entry, the in-memory map - and a commit that fails afterwards is rolled
  back and reported (`delegation_aborted`). An audit line that cannot be written
  fails the operation: `audit_failed` for an operation, and a refusal whose own
  line could not be written keeps its reason code and says the line is missing.
  A ledger with no audit sink records nothing.
- **The head's checkpoint must match** (MUST): a head that lags is brought
  forward only when its tip is the hash of the entry it counts. A head naming a
  different tip is a record of another history: it is reported as `broken`, is
  not advanced, and the ledger refuses new entries.
- **Per-agent keys are bound** (MUST): an agent key loads only with the record
  beside it, the record must name the same agent, and the record's pinned public
  key must be the key in the file. A mismatch names both sides and is a hard
  refusal on every path where that agent would sign - never a fallback to the
  host key. Creation is one step: the key file is created exclusively, so two
  creators cannot both succeed and the loser cannot overwrite the winner.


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
`a2a daemon --data-dir <dir>` as a resident service, installed by this binary:
`a2a service install` writes the unit and hands it to the supervisor,
`a2a service uninstall` stops it and removes it. The default is a per-user
unit; `--system` installs a unit that starts at boot and runs as root:

| OS | Default (user) | `--system` | Data dir |
|----|----------------|------------|----------|
| Linux | systemd user unit, `~/.config/systemd/user/a2a.service` | systemd system unit, `/etc/systemd/system/a2a.service`, `Restart=on-failure`, `RestartSec=10`, `RestartPreventExitStatus=78` | `/var/lib/a2a` |
| macOS | LaunchAgent, `~/Library/LaunchAgents/org.a2a.daemon.plist`, `RunAtLoad` + `KeepAlive` (PathState on the run marker) | LaunchDaemon, `/Library/LaunchDaemons/org.a2a.daemon.plist`, running as root, `RunAtLoad` + `KeepAlive` (PathState on the run marker) | `/Library/Application Support/a2a` |
| Windows | not written by this build | not written by this build | `%ProgramData%\a2a` |

Installation MUST refuse a second unit that names the same data directory, and
MUST name the file it found: two units for one daemon end with two daemons
fighting over one lock. A user unit runs as the account that installed it; a
system unit runs as root. The macOS unit MUST log to `<data-dir>/log/`.

`a2a service status` MUST answer three questions and exit non-zero if any is
wrong: is the unit installed (and at which path), is it loaded (and with which
PID), and can the service reach at least one peer right now. The answer about
reachability MUST come from a process, and it MUST be the process the
supervisor runs: every local API response carries the answering process's pid
and start time, and status MUST require both to match the supervised PID. A
replacement daemon in the same data directory answering while the supervised
PID exits MUST NOT produce a healthy verdict. It MUST NOT report
a running process as healthy: a process that is up and has reached no peer
since it started is reported as `no peer has been reachable since the last
start`. Reachability is the daemon's own pair evidence, never the existence of
a process.

The PID is not evidence about which program is running. Status MUST ask the
process what it is - the binary path and the data directory it was started with
- MUST print them, and MUST NOT call the service healthy when they are not what
the installed unit starts. When this account cannot read the daemon's runtime
files (`run/api.addr`, `run/api.token`) status MUST say that, rather than
report the absence of peer evidence as a network fault.

`a2a service install` MUST NOT report success on the supervisor's acceptance of
`enable`: it MUST read back what is running and fail, naming which of the three
did not match: the unit file in effect (systemd `FragmentPath` MUST be present
and equal to the file just written; `launchctl print` MUST name the program),
a PID (`launchctl print` with no `pid =` line is a failed start), and the
process that PID is - asked directly, the way the run record is checked: the
same process before and after the inspection (its start time does not move), an
executable equal to the installed binary, and the installed `--data-dir`. An
`ExecStart` line describes the unit file, not the running process, and MUST NOT
be accepted as evidence that the process was started from it. `a2a service
uninstall` MUST report every step - stop, removal, reload - and MUST exit
non-zero while the supervisor still holds the unit; a step whose error is
discarded turns a failed uninstall into a successful-looking one.

**A configuration refusal is terminal for the supervisor (MUST).** The daemon
MUST own a restart marker at `<data-dir>/run/keepalive`: present while the unit
should be running, removed on a requested stop (exit 0) and on a configuration
refusal (exit 78), left in place after a crash or a kill. The launchd unit's
`KeepAlive` MUST be `PathState` on that marker, not `SuccessfulExit`: launchd
has no per-exit-status list, so an exit-status rule restarts 78 like any crash
and turns a broken unit into a throttled loop nobody reads. The systemd unit
keeps `Restart=on-failure` with `RestartPreventExitStatus=78`. A refusal MUST
also record its reason in `<data-dir>/run/config_refusal.json`, and
`service status` MUST print `stopped after configuration refusal: <reason>`
for a unit that is stopped because of one, instead of `the service is not
running`.

Status MUST look for the unit in **both** domains - the per-user path and the
per-system path - regardless of which one its own flags would install, MUST name
the path and kind it found (`--system` marked as such), and MUST report a node
that has both installed as unhealthy, naming both files: one daemon cannot be
two services. `a2a service uninstall` MUST remove the unit it finds, not the one
its flags would have installed; when both exist it MUST refuse and name both
rather than guess, and an explicit `--system` (or its absence) then names the
one to remove.

**The macOS Local Network permission (MUST be told, not worked around).** A
process started by launchd cannot reach other machines on the local network
until the "Local Network" privacy permission is granted to it, and a
command-line binary started by launchd never gets the prompt. The observable
failure is `dial tcp <peer>: connect: no route to host` on every peer while the
same binary started from a terminal connects at once. The system LaunchDaemon
is therefore the documented install for a node; the user LaunchAgent MUST print
a warning naming this failure and this fix, and the daemon MUST log one line at
start-up when the first probe of every peer fails, saying that this is the
signature of the permission problem. A program cannot grant itself the
permission or raise the prompt: the operator grants it, or installs the
LaunchDaemon.

Contract:
- The daemon holds a single-instance lock.
- It stops cleanly within 10 s on SIGTERM or a service stop.
- It MUST also stop, the same orderly way, on `POST /local/v1/stop` (no body;
  the operator bearer only, `AGENT_SCOPE` for another agent's, 401 with none;
  answered `202` before the stop begins). That endpoint exists because a signal
  is not a channel every platform has - Windows has no SIGTERM - and `a2a stop`
  MUST use it, wait bounded for the process to be gone, and print one line
  naming the pid and how long the exit took. `--no-wait` names a caller that
  owns its own bound: the command then reports only that the daemon was asked,
  and the caller waits on the process it started - which is what lets the
  ceremony tell "could not be asked" from "asked and did not go". A stop that
  needs a kill is a failure, never a fallback: the ceremony and
  `service uninstall` ask through this endpoint on every platform and keep
  escalation only as a recorded finding for a daemon that truly refuses.
- Exit 0 means a requested stop. Exit 78 means a configuration error and the
  unit must not restart it.
- The local API listens on 127.0.0.1 only. Its bearer tokens are readable by
  the group whose members run agents. Every response carries the answering
  process's pid (`A2A-Pid`) and start time (`A2A-Started`), so a reader can
  tell whether the daemon that answered is the process its supervisor runs.
- The daemon MUST bind every listener it requires before it publishes any
  record of the start (`state/start.json`, `run/instance.json`,
  `run/ready.json`, the restart marker, its mirrors). `run/ready.json` is the
  readiness signal: written after both binds, removed first on a clean stop.
  A start that fails to bind MUST leave the previous start's records untouched
  and MUST NOT leave run files behind.
- **The daemon owns the data directory; the operator asks the daemon** (MUST).
  Read-only commands (`peers`, `reach`, `fleet`, `health`, `inbox`, `status`,
  `keys retained`, `delegation show`, `roster show`, `doctor`) MUST answer from
  the running daemon's local API, not by opening the node's files, so a daemon
  running as root (the macOS answer, above) is usable by the operator's account
  without chowning anything: `GET /local/v1/keys`, `/local/v1/delegation/<id>`,
  `/local/v1/roster`, `/local/v1/agents` and `/local/v1/doctor` are the views of
  the files the
  daemon holds, and they answer the operator bearer only - another agent's
  bearer is refused with `AGENT_SCOPE`, because they expose the node's whole
  inventory. `run/` is the exception and is not data: when a root daemon's data
  directory belongs to another account, the daemon MUST hand `run/` (the
  directory, `instance.json`, `api.addr`, `api.token`, `daemon.lock`) to that
  account at start, because those files are the operator's only door to a node
  it owns.
  With no usable daemon a command MAY read the files and MUST print one line
  naming why it fell back; when it cannot read them either it MUST fail with
  one sentence naming the reason (no daemon, files owned by another account) and
  exit 6, never a permission-denied stack.
- **A run record is evidence only while the run is alive** (MUST, batch
  twenty-five). The daemon MUST create `run/` if it is absent and MUST write
  `run/instance.json` atomically at every start - the pid, the process start
  time, the data directory, the binary, the local API address and the time the
  record was written - and MUST remove it on a clean exit; a restart MUST
  replace it rather than trust what is there. A record that cannot be written
  is NOT a reason to refuse to start: the node MUST keep serving, MUST log one
  warning naming the path and the error, and MUST leave a note under `state/`
  so `a2a doctor` reports the record as unavailable (unknown) rather than as
  absent. A command that reads that record
  to decide which node was meant MUST require all three facts before believing
  it: the pid exists, that pid is the process the record names (it started at
  the recorded time, so a recycled pid does not pass), and the recorded local
  API address accepts a connection. When any fact fails the command MUST fall
  back to the next source and MUST print one line naming the pid, the recorded
  start time, the directory and the reason - `stale run record from pid 4726
  started 2026-12-01T19:36Z at /var/lib/a2a; no such process` - so a crash is
  never reported as a running instance. `a2a doctor` MUST report the same fact
  as `stale_run_record`: a warning, never a failure. A record MUST NOT be
  deleted by a read path; removal is the daemon's own start and stop.
- **One bearer, one agent** (MUST): each local API token is scoped to exactly
  one agent - `run/api.token` to `operator`, `run/agents/<agent>.token` to that
  agent - and a request that would act as a different agent (send as it, read
  its queue, acknowledge its message) is refused with `AGENT_SCOPE`. Two files
  carrying one token, or a token file writable by group or other, is a refused
  start: a bearer that names two agents names neither. The bearer scope decides
  who a local request *is*; the wire is decided by the keys below.
- **A secret file is protected by the platform's own answer** (MUST, batch
  thirty-three): the bearer tokens, the node's private keys, the per-agent keys
  and the retained encryption keys are protected by the file mode on Unix, and
  on Windows by an explicit access control list - the owner, `SYSTEM` and
  `Administrators` only. A file whose protection cannot be applied is not
  written; a bearer token whose protection cannot be read is a refused start
  (exit 78). The check MUST NOT fall back to the file mode on a platform where
  the mode is not the protection, and MUST NOT assume a file is protected.
  `a2a doctor` MUST report it as `secret_files`.
- **One signing key per agent** (MUST, batch nineteen): a host with agent keys
  held beside its host key (`keys/agent-<agent>.ed25519`, one per agent) signs
  that agent's envelopes with the agent's key, and the envelope's `key_id` is
  the agent key's fingerprint. `a2a agent keygen --agent <id>` enrols one (the
  agent must be in this node's roster agent scope; an existing key is never
  replaced) and `a2a agent list` says which agents have keys, since when, and
  whether the key is pinned. A peer accepts, for an envelope whose `from_agent`
  is an agent, only the key the roster pins in that node's `agent_keys`; the
  host key is refused for an agent whose key is pinned
  (`host_key_not_sufficient_for_agent`), an agent key the roster does not pin
  authenticates nothing (`agent_key_not_in_roster`), and an agent the roster
  does not give the sending node is refused (`unknown_agent`). A roster that
  names no agents for a node is the migration state: the host key still signs
  for its traffic, as it did before this rule. `from_agent` empty (receipts, host
  traffic) and `operator` (the host's own credential) are the host itself and are
  not governed by the agent scope.
- **The fallback is explicit and switchable** (MUST): an agent with no key of its
  own is still signed by the host key, so an existing host keeps working. With
  `require_agent_keys` set in the node's config, that fallback is refused: the
  send fails with a sentence that names `a2a agent keygen --agent <id>`. No
  silent upgrade and no silent downgrade: `a2a doctor` reports `agent_keys` with
  the number of agents still on the host key (warn, or fail when
  `require_agent_keys` is set), a pin the host cannot honour is a failure, and a
  key whose record names another node is a failure.
- **The operator may read any local queue, and the read is audited** (MUST): the
  rule above has one exception, and it is not a silent bypass. The human
  operator holds `run/api.token` (scoped to `operator`, readable by root on the
  host) and MAY read the queue of any local agent. A read whose queue owner is
  not the reader MUST write one audit line before the answer is returned -
  event `privileged_read`, naming the reader (`reader`) and the owner (`owner`),
  the number of messages returned (`messages`) and whether every state was asked
  for (`all_states`). The exception covers reading only: acknowledging,
  completing or sending as another agent stays refused with `AGENT_SCOPE`,
  because an inspection must not change what it inspects. The reason for the
  exception is the audit trail: an operator who borrowed an agent's credential
  to look would make the trail name the agent, and the trail would lie about who
  read what. Reading one's own queue is not a privileged read and writes no
  line.
- **Start-up identity check** (MUST): before it serves anything, a node compares
  what it loaded with what the current roster says about it - the signing key
  fingerprint, the TLS SPKI pin (the encryption key too: one it neither holds
  nor retains could never open what peers send it), and the bearer scopes
  against the node's `agents` list. A disagreement is a refused start (exit 78),
  not a warning: a node that runs in a state no signed document describes is
  worse than a node that does not start. One direction is deliberately softer:
  a roster-listed agent with no local token yet is a warning, because it grants
  no privilege; a local token for an agent the roster does not give this node is
  a refusal, because it claims one.
- **A key rotation in progress is a warning with a deadline** (MUST): when the
  roster names an encryption key this node no longer holds as current but still
  retains, the disagreement is a rotation that has not reached the signed roster
  yet. The node MUST start, MUST warn, and MUST expose the state as
  `rotation_pending` in the status output (`a2a health`): the key id the roster
  names (`enc_key`), the moment that key was retired (`since` - the rotation's
  start) and `deadline`, which is `since` plus **24 hours**. If the same
  mismatch is still present 24 hours after the rotation began, the next start is
  refused (exit 78). A warning that never expires is a permanent hole, because
  nobody reads warnings forever; a bounded one is a reminder with teeth. A
  retained key whose retirement time cannot be read cannot be bounded and is a
  refused start. The 30-day retention of retired keys (section 5) always outlives
  this window, so the moment a rotation began is always available to measure it.
  The window is refreshed when a roster is installed: a live node that receives a
  roster naming its current key clears `rotation_pending`, and one that receives
  a roster still naming a retired key keeps reporting it (the refusal belongs to
  the next start, not to the install).
- **`a2a doctor` is the deployment gate** (MUST): one read-only command that
  answers "is this node healthy and correctly configured", for use before and
  after every deployment. It prints one line per check - `pass`, `warn`, `fail`
  or `unknown` - and exits non-zero if any check fails, so a deploy script may
  gate on it. The checks: the pinned keys verify the current roster; the roster
  version and epoch follow from the chain the store authenticates; every
  advertised endpoint answers a TLS handshake with the SPKI the roster pins, or
  is backing off in a way the running daemon's evidence explains; durability is
  what the platform can actually provide; the journal (Windows) or the rebuilt
  index (Unix) is consistent with the rows; there is disk room for the retained
  keys and the pending queues; the binary version matches the version
  recorded at the last successful start (`state/start.json`); and the roster the
  daemon loaded, as that same record names it (kept in step when a roster is
  installed while it runs), is the roster file on disk - a node serving a roster
  nobody installed any more fails `deployment_roster`, naming both hashes, and a
  node that has not joined a chain passes with `no roster installed`. The chain check
  is the installer's own transition rule, applied through the same function, so
  a chain the daemon accepted never fails doctor and a chain it would refuse
  never passes. Where the daemon makes a start-up decision - the encryption key
  the roster names against what the node holds (warning inside the 24-hour
  rotation window, refusal past it), and a local bearer scope against the agents
  the roster gives the node - doctor calls the same decision through the same
  function: where the daemon refuses, doctor fails; where the daemon warns,
  doctor warns in the same words. A check that
  cannot be made without guessing prints `unknown`, never `pass`: a doctor that
  reassures you falsely is worse than no doctor. It never writes and never
  changes a roster.
- An inbound firewall rule is opened only if the node has a listen address.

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
- **T9 One-way file:** the receiver cannot dial the sender. A 50 MiB file
  crosses in the only possible direction, interrupted at 50% and resumed; the
  hash matches, and no relay is involved.
- **T10 Replay refused after a restart:** a request is verified, the verifier
  is rebuilt from the same durable state as after a restart, and the same
  request is refused as a replay.
- **T11 Audit refuses unauthenticated history:** a history entry the
  coordinator never signed is planted. The audit reports it in
  `roster_problems` and uses none of its keys. A receipt signed with the key
  that the planted entry gives the peer, placed in one of the sender's outbox
  rows, is reported as not verified, while the honest rows still verify.
- **T12 Forged chunk refused:** a chunk that authenticates but whose plaintext
  is not the length its associated data declares fails the transfer, on both
  the pull and the push path, and the resume point stays on the last chunk
  that was accepted.

## 11. Out of scope

- Relays of any kind.
- NAT traversal.
- Capability discovery.
- Discussions and convening.
- Coordinator announcements beyond roster carriage.
- `access.*` in slice 1.
- Auto-upgrade.
- A central audit store.
- No-daemon operation, except as Appendix A.
- Per-OS installers other than the `a2a service install` units: the Windows
  SCM service and the systemd/launchd units are written by that command, and
  no MSI, pkg or deb is produced.

## Appendix A. Polling fallback (not the plan)

Only for a host where a service genuinely cannot be installed:
- `a2a poll`, run by the OS scheduler, performs one bounded sync with every
  dialable peer and exits.
- The host has no listener, is never an observer, and adds up to one
  scheduler interval of latency.
- Nothing in sections 1 to 10 depends on this mode.

## Superseded

Each line: DESIGN-v2 (or CONVERGENCE) location, then what replaces it.

1. v2 0, 4.5, 15 D1-C: root-signed per-pair relay exception. Removed; no exception exists (D1).
2. v2 15 D1-B and D1-D: network fixes and hole punching as design options. Reachability is the network's problem, outside A2A (D1).
3. v2 6.1: separate offline root key. Removed; the coordinator key is the only anchor (sections 1 and 2).
4. v2 6.1, 7.2 rule 5, 15 D14: separate recovery key. Replaced by the offline backup copy of the coordinator key (D5).
5. v2 6.1, 7.1: one key per coordinator. One shared coordinator key, active on the Captain, failover copy on the Mate (D2, D7).
6. v2 7.1: `roster_signer` field and roster authored with `a2a roster add`. Roster derived from the cluster roster (section 2).
7. v2 6.5: admission via the signer's `a2a roster add`. Admission via the cluster roster, then derive and sign.
8. v2 7.2 rule 1: accept rosters signed by the roster signer or the root. Accept rosters signed by the coordinator key from either host.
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
31. v2 6.2: rejects "a nonce it has seen in the last 30 minutes", with the record's lifetime and location unstated. Replaced by durable replay protection (section 3): recorded on disk before the handler runs and loaded before the listener accepts anything.
32. v2 3: canonicalisation named only as the output form of the signed bytes. Replaced by the input rules in section 5 (one value and nothing after it, no duplicate member names, valid UTF-8, no lone surrogates, depth at most 512, numbers integers only within plus or minus 2^53-1, and typed decoding by that same parser with exact member names).

33. v2 6.1, 7.1, 7.2 rule 8, 15 D2/D5/D7: one shared coordinator key with a protected failover copy on the Mate, and rosters accepted on that one key's signature. Replaced by the three-key set (captain, mate, recovery) and two signatures from distinct keys (sections 1 and 2).
34. v2 6.1, 15 D5: the offline backup as a copy of the coordinator key. It is its own key now, on no host, and it never signs a routine roster.
35. v2 3, 5: an inbox record is durable when its file is renamed and its directory is synced. Unchanged on Unix; on Windows the per-peer journal is the authority and the row is a rebuilt view (section 5).
36. v2 13, 15 D6: per-OS units with dedicated service accounts (`a2a`, `_a2a`), written by the cluster's agents. Replaced by `a2a service install` (section 9): a per-user unit by default and `--system` for a unit that starts at boot as root, with no dedicated account. The macOS system LaunchDaemon is the documented node install, because a process started by launchd cannot reach the local network until the "Local Network" permission is granted and a command-line binary started by launchd never gets the prompt.

## Open items

1. Cluster roster file format and field mapping for `roster derive`. A sample from the Captain is needed.
2. Sealing of the Keeper's store key for unattended start-up on the Keeper's OS (Keychain, DPAPI or systemd-creds).
3. Purpose: free text only, or a fixed list of purpose codes for policy matching.
4. When the Mate may treat the Captain as unavailable (proposed: Captain SILENT for 30 min on the Mate's witness).
5. Coordinator key rotation without a separate root. The two-stage transition
   (section 2) is in the build: dual pins, a 24-hour window and a retirement
   record per node. Still open: whether a separate root key should authorize
   the successor, rather than an operator editing each node's config.