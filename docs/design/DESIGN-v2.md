# A2A: a direct, relay-free message layer for a heterogeneous agent fleet

> Historical design draft, kept for the reasoning and the decision record. It is
> not the current description of the system: the normative contract is
> `docs/SPEC.md`, and the encryption posture as implemented (payloads encrypted
> to the receiver, plaintext on every host's disk except `access.*` and the
> Keeper) is stated in the README's "Security posture" section. Phrases like
> "end-to-end encrypted" below belong to this v0.1 design draft, not to the
> shipped at-rest behaviour.

Status: design proposal, for operator decision. Version 2 (round 2 review
applied; every change is listed in the final section "Round 2 changes").
Scope: 4 to 16 hosts (11 today), Linux / macOS / Windows, no broker, no mesh, no cluster manager
Format: plain ASCII markdown. Code fragments are illustrative only.

---

## 0. How to read this document

Section 1 is the one-paragraph decision. Section 15 is the register of every
place where two requirements fight and the operator has to choose; each
decision there has a recommended default and its consequences. Everything in
between is the mechanism.

Two statements the operator asked to have made plainly, made here first:

1. **This design does not assume that every host can reach every other host.**
   It measures, per pair, which direction (if any) a connection can be opened,
   and uses whichever direction exists. It works with one-way reachability. It
   does not work, and does not pretend to work, for a pair where neither host
   can open a connection to the other.

2. **There is no hidden relay anywhere in this design.** A message from A to B
   is carried only on a connection between A and B. Where a requirement cannot
   be met without a third party (the clearest case: two hosts that both cannot
   accept inbound connections), the document says so and puts the choice in
   section 15. The only thing ever passed from host to host on behalf of a
   third party is a *fleet document* (the roster and coordinator
   announcements), which are signed by their author, addressed to everyone,
   and carry no private payload. Even that is a decision (D2), not an
   assumption.

Requirement map:

| Req | Topic                          | Sections        |
|-----|--------------------------------|-----------------|
| R1  | Any-to-any messaging           | 4, 15 (D1)      |
| R2  | No relay                       | 4, 7.5, 15      |
| R3  | Knowledge and files            | 9               |
| R4  | Approval for sensitive data    | 10              |
| R5  | Auditing                       | 5.6             |
| R6  | Roster and broadcast           | 6, 7            |
| R7  | Conversational work            | 11              |
| R8  | Portability                    | 2, 13           |
| --  | Liveness (fleet constraint)    | 8               |
| --  | One-host-at-a-time rollout     | 13.3            |

---

## 1. The core decision

**Every host runs one small daemon (a single static binary, `a2a`) that owns
the host's signing key, one embedded SQLite file (outbox, inbox, receipts,
audit) and one content-addressed blob directory. A message is a signed,
end-to-end-encrypted envelope written to the sender's outbox and moved to the
receiver in one HTTP exchange between exactly those two hosts. Which host opens
the connection is decided per pair from measured reachability, not from who is
sending: if A can dial B, A pushes; if only B can dial A, B collects from A on
a poll interval; one exchange carries traffic both ways. If neither host can
dial the other, the design refuses the message at send time and shows the pair
as UNROUTABLE; carrying it anyway requires an explicit, per-pair,
root-signed relay exception that the operator must choose, never a default.
Identity, addresses and keys live in a hash-chained roster signed by one
designated coordinator key under an offline root key; the roster and
announcements are signed files that any node can hand to any other, so no
service has to be up for the fleet to keep working. Liveness is a separate
probe layer in which a host is judged only by what other hosts have observed
of it, never by its own report. Agents never wait on agents: `send` returns at
once with an id, and receipts (accepted, processed, outcome) come back later
as ordinary messages.**

### 1.1 Options rejected

| Option | Why rejected |
|--------|--------------|
| Message broker (NATS, RabbitMQ, Redis, MQTT) | A service everyone must reach; it is a relay by definition; it is the single host whose loss disconnects the others. Violates R2 and the "no mandatory hub" rule. |
| Shared drop box (S3 bucket, shared folder, git repo, mail server) both peers can reach | Works for the NAT-to-NAT case, which is why it is tempting, but it is a third party on the message path. It is a relay with a different name. Offered openly as option D1-C, never used silently. |
| Overlay VPN with coordination server (Tailscale/Headscale, ZeroTier, Nebula) | Good networking, but (a) the coordination server becomes something everything depends on for new connections, and (b) when direct paths fail they fall back to their own relays (DERP, etc.), which is exactly the hidden relay the operator forbade. Could be used *underneath* this design as a network fix if relay fallback is disabled; see D1-B. |
| Remote conversation: open a session with the peer's model and wait for its answer | Banned by the brief. The transport would inherit the peer model's latency, loops and crashes. This design never blocks on a remote agent. |
| Gossip / epidemic routing of messages through peers | Each forwarding peer is a relay. Rejected for messages. (Allowed only for signed fleet documents, and only if the operator accepts D2.) |
| Full mesh with every host listening | The network will not give us this. Some hosts cannot accept inbound connections at all. |
| UDP/TCP hole punching with a rendezvous server | Needs a third party for address exchange, fails on symmetric NAT and on the host that only has outbound HTTP (likely through a proxy), and is hard to debug with ordinary tools. Deferred; listed as D1-D. |
| Central registry service (etcd, Consul, a REST "directory") | A service that must be up. The roster is a signed file instead. |
| Distributed consensus for the roster (Raft between coordinators) | Two coordinators cannot form a safe quorum; three would be another service to run. A single designated signer plus an offline root key is simpler and cannot diverge (section 7.4). |
| Per-host directory of message files as the only store | Inspectable, but atomic rename and locking semantics differ on Windows, and dedupe/audit queries become scripts. SQLite gives atomic transactions on all three OSes and is still readable with one ordinary tool (`sqlite3`). Human-readable JSON-lines logs are kept alongside. |

---

## 2. The component

### 2.1 What is installed

One binary, `a2a` (`a2a.exe` on Windows). It is written in a language that
cross-compiles to a single static executable without a C toolchain (Go with a
pure-Go SQLite driver is the working assumption). The same binary is the
daemon, the CLI, the MCP server and the coordinator; roles are configuration.

**The smallest installable thing** is: the `a2a` binary, plus a data directory
containing a node key pair and a copy of a signed roster that lists this node.
With only that, the host can send, receive and be probed. Nothing else is
required: no Python, no Node, no database server, no certificate authority.

Data directory layout (Linux `/var/lib/a2a`, macOS `/Library/Application Support/a2a`
or `~/Library/Application Support/a2a` for user installs, Windows
`%ProgramData%\a2a`):

```
a2a/
  config.toml              local settings (listen address, poll interval, hooks)
  keys/
    node.ed25519           signing key, mode 0600 / ACL: service account only
    node.x25519            encryption key, same protection
    tls.pem                self-signed TLS cert+key for the listener (if listening)
  roster/
    current.json           the roster this node is using now
    history/000041.json    every accepted roster version, kept forever (small)
    incoming/              drop a signed roster or announcement here by hand
  announce/                accepted coordinator announcements, one file each
  state.db                 SQLite: outbox, inbox, receipts, dedupe, peers,
                           witness, approvals, audit
  blobs/
    sha256/ab/abcdef...    complete, verified blobs (content-addressed)
    partial/               in-progress transfers with resume offsets
  log/
    a2a.log                JSON lines, one event per line, rotated by size
    audit.log              JSON lines mirror of the audit table, append-only
  run/
    api.token              bearer token for the local API (readable by agent users)
    api.addr               "127.0.0.1:7442"
```

The operator can read the state of the channel with `ls`, `tail -f log/a2a.log`,
`sqlite3 state.db 'select * from audit order by ts desc limit 20'`, and
`a2a status` / `a2a fleet`, which are only pretty-printers over the same files.

### 2.2 Processes

Exactly one long-running process per host: `a2a daemon`, installed as a
system service (systemd unit, launchd plist, Windows service). Inside it:

| Loop | What it does |
|------|--------------|
| Local API | HTTP on 127.0.0.1 only (default port 7442), bearer token from `run/api.token`. Used by every adapter. |
| Peer listener | Optional. HTTPS on a configured address (default 7443) if this host can accept inbound. Serves `/v1/sync`, `/v1/probe`, `/v1/blob`, `/v1/roster`. A host that cannot accept inbound simply does not start it. |
| Sync loop | Per peer: push when there is something to send and the peer is dialable; poll on an interval when this node is the only side that can dial. |
| Prober | Probes every dialable peer on a fixed interval, independent of messaging (section 8). |
| Blob mover | Fetches/uploads blobs referenced by envelopes, with resume. |
| Sweeper | Expires messages past deadline, purges dedupe entries, rotates logs, checks disk space. |
| Fleet-document handler | Verifies and installs new roster versions and announcements, from any source. |

Short-lived processes: the CLI (`a2a send ...`) and the MCP shim (`a2a mcp`),
which an MCP client spawns over stdio. Both are thin clients of the local API.
If the daemon is not running, they fail immediately with a clear error; they
never talk to peers themselves.

### 2.3 Adapters

All adapters expose the same eight verbs over the local API. None of them
blocks on a remote agent.

| Verb | Meaning |
|------|---------|
| `send` | Queue a message; returns `msg_id` immediately, or an error (UNROUTABLE, DISK_LOW, UNKNOWN_PEER, TOO_LARGE). |
| `inbox` | List messages available to this agent (envelope delivered and all blobs verified). |
| `ack` | Mark a message as taken for processing. Emits a `processed` receipt to the sender. |
| `complete` | Record the outcome (done / failed / rejected, short text, optional reply). Emits an `outcome` receipt. |
| `status` | Delivery state of a sent message or of everything under a correlation id. |
| `wait` | Bounded wait (max 60 s per call) for new inbox items or a status change. Returns empty on timeout. It waits on the *local* daemon only. |
| `peers` | Roster view plus measured path and liveness for each peer. |
| `reach` | (Round 2, C6.) "Can I reach peer X now, and how old is the evidence?" Answered from local state in milliseconds; optional bounded live check. See 4.7. |
| `access_status` | (Round 2, C11.) State of an access request as seen by the requester, including "still waiting for the holder" with evidence. See 10.9. |
| `blob` | Put a local file into the blob store (returns a reference) or fetch a received blob to a path. |

Plus `request_access` (section 10) and `discussion_*` (section 11). There is
deliberately **no `approve` verb in any agent adapter** (section 10.6).

**(a) MCP client (Claude Code, Codex).** Configure the client to run
`a2a mcp` as a stdio server. The shim exposes tools `a2a_send`, `a2a_inbox`,
`a2a_ack`, `a2a_complete`, `a2a_status`, `a2a_wait`, `a2a_peers`, `a2a_blob_put`,
`a2a_blob_get`, `a2a_request_access`, `a2a_discussion_post`. Tool results are
small JSON objects. MCP clients are not always running; messages wait in the
daemon's inbox. If the operator wants the agent woken when mail arrives, the
daemon can run a configured local hook (`on_message = "..."`) fire-and-forget
with a timeout; the hook's success or failure never affects the transport.

```
// illustrative MCP client config
{ "mcpServers": { "a2a": { "command": "a2a", "args": ["mcp"] } } }
```

**(b) Python agent runtime.** A single file, `a2a_client.py`, standard library
only (`urllib`, `json`), that reads `run/api.addr` and `run/api.token` and
wraps the verbs. A skill manifest for each in-house runtime maps these
functions to that runtime's tool format. Two runtimes, two small manifests, one
client file.

```python
# illustrative
from a2a_client import A2A
a2a = A2A()                                   # finds the local daemon
mid = a2a.send(to="lin-02/indexer", kind="msg.task",
               text="re-index 2026-11", deadline_s=3600,
               idempotency_key="reindex-2026-11")
for m in a2a.inbox(kinds=["msg.task"]):
    a2a.ack(m.id)
    ...                                       # do the work
    a2a.complete(m.id, outcome="done", text="1204 docs")
```

**(c) Shell script.** The CLI, with stable exit codes and `--json`:

```
a2a send --to win-01 --kind msg.text --text "build finished" --deadline 2h
a2a send --to mac-01 --kind file --attach ./report.pdf --corr job-77
a2a inbox --json | jq -r '.[].id'
a2a ack MSGID ; a2a complete MSGID --outcome done --text "ok"
a2a status --corr job-77
# exit codes: 0 ok, 2 usage, 3 unroutable, 4 peer unknown, 5 disk low,
#             6 daemon not running, 7 rejected by policy
```

**(d) Anything else.** The local HTTP API is documented and stable
(`POST /local/v1/send`, `GET /local/v1/inbox`, ...). A foreign agent that can
make an HTTP request to localhost can adopt the component without our code.

### 2.4 Addressing

A node id is a short lowercase name from the roster (`lin-02`). An agent on a
node is addressed `node/agent` (`lin-02/indexer`); `node` alone means "any
agent on that node, the inbox is shared". The node is authenticated by
cryptography; the agent name is asserted by the sending node and vouched for by
it, nothing more. The design does not try to authenticate individual agents
across hosts.

**Capability discovery is deliberately out of scope (Round 2, C10):** nothing
in this design tells an agent which tasks a peer accepts or what it is good
for; agents learn that from their humans or by asking in an ordinary message.

### 2.5 No-daemon mode (Round 2, C1)

For hosts where installing a service is not acceptable (the human's Windows
workstation, the Windows treasury machine), the same binary runs without a
resident process.

What is installed: the binary in the user's profile, the data directory in
`%LOCALAPPDATA%\a2a` (same layout as 2.1), and one Task Scheduler task created
by `a2a schedule install --every 5m` under the user's own account. No
administrator rights, no service, no inbound firewall rule, no listener.

What one run of `a2a poll` does, then exits:

1. Takes an exclusive lock file `run/poll.lock` (a second overlapping run
   exits at once with "already running").
2. For every peer it can dial: one `/v1/sync` exchange (push its outbox, pull
   what is queued for it, exchange receipts and roster seq), repeated while
   either side still has a full batch, then blob transfers for anything
   received.
3. That exchange is also its heartbeat to its observers (8.7).
4. Installs any newer roster or announcements; runs the sweeper; writes
   `last_run` to `state.db`.
5. Exits within a hard time limit (default 120 s) whatever happens.

The CLI, MCP shim and Python client work unchanged: with no daemon present
they write and read `state.db` directly (SQLite WAL, same transactions), so
`send` still commits to the outbox and returns at once; the message leaves at
the next scheduled run. An agent may also call `a2a poll --now` to send
immediately.

Semantics are identical: same keys, envelope, dedupe, receipts, audit. What is
lost:

| Lost | Consequence |
|------|-------------|
| Latency | Up to one schedule interval in *both* directions (nobody can dial this host). With 5 minutes, a round trip to it takes up to 10 minutes. |
| Being dialled | It never listens. Toward a listening peer the pair is `I_DIAL` (from the peer's side `THEY_DIAL`); toward any other non-listening host it is `NO_PATH` (declared). |
| Probe participation | It does not probe others between runs; it probes only as a side effect of its syncs. |
| Being an observer or watcher | Not allowed. The roster signer refuses to list a scheduled node in anyone's `observers` or in `watchers`. Its witness data is still recorded and shared, but it is not responsible for any alarm. |
| Serving blobs | Only during its runs, by pushing (`PUT`). Large blobs from it may take several runs; resume makes that safe. |

How the pair table and liveness account for a peer that is only awake briefly:
the roster entry carries `"runtime": "scheduled", "cadence_s": 300`. Peers
then (a) display the pair as `THEY_DIAL (scheduled 5m)`, (b) compute liveness
thresholds from the cadence instead of the probe interval: `UP` if heard
within 3 x cadence, `SILENT` after max(10 x probe interval, 6 x cadence), and
(c) warn at `send` if the message deadline is shorter than 3 x cadence.
`presence: business-hours` still applies, so a workstation that is switched
off at night is `EXPECTED_AWAY`, not `SILENT`.

Treasury machine. The review says it "may only read". This design reads that
as "must not originate work for other hosts". The roster field
`"receive_only": true` makes its node emit only receipts, heartbeats and
outcome replies to messages it received; peers reject any other kind from
it. If "may only read" means something else (for example no writes to disk
outside a fixed path), the operator should say so; no-daemon mode writes only
inside its own data directory.

---

## 3. The envelope

The envelope is JSON. The signed part is canonicalised with RFC 8785 (JSON
Canonicalization Scheme) before signing, so every implementation produces the
same bytes. Header fields are in clear (needed for routing, dedupe and
audit); the payload is encrypted to the receiver.

| Field | Type | Meaning |
|-------|------|---------|
| `v` | integer | Envelope schema version. Receivers accept `v` and `v-1` (section 13.4). |
| `msg_id` | string, UUIDv7 | Globally unique id chosen by the sender once, never reused, identical across retries. Primary dedupe key. |
| `from` | string | Sender node id from the roster. |
| `from_agent` | string, optional | Agent name on the sender, asserted by the sender node. |
| `to` | string | Receiver node id. Exactly one receiver per envelope; fan-out is N envelopes. |
| `to_agent` | string, optional | Agent name on the receiver. Empty = node inbox. |
| `kind` | string enum | `msg.text`, `msg.task`, `msg.reply`, `knowledge`, `file`, `receipt`, `discussion.convene`, `discussion.post`, `discussion.position`, `discussion.close`, `access.request`, `access.notice`, `access.decision`, `access.redeem`, `access.result`, `ops.digest`. Unknown kinds are rejected with a receipt, not dropped. |
| `correlation_id` | string, optional | Groups related messages (a task and its replies, a discussion, an access request). Free-form, chosen by the originator. |
| `in_reply_to` | string, optional | `msg_id` this message answers. |
| `idempotency_key` | string, optional | Application-level key: "this is the same intended action". Scoped to (`from`, key). Lets an agent re-send with a *new* `msg_id` after a crash and still get the original outcome instead of a second execution. |
| `created_at` | string, RFC 3339 UTC, ms | Sender's clock at creation. Informational and for audit; never used for dedupe. |
| `deadline` | string, RFC 3339 UTC | After this instant the sender stops retrying and declares failure if not accepted, and the receiver must not hand the message to an agent. Required. Default 24 h, maximum 7 days. |
| `roster_seq` | integer | Roster version the sender used. Lets the receiver detect that one side is out of date. |
| `payload` | object | `{ "enc": "x25519-chacha20poly1305", "rcpt_key": "<key id>", "ct": "<base64>", "size": n, "content_type": "text/markdown" }`. Inline ciphertext up to 256 KiB. |
| `payload_hash` | string | `sha256:` of the plaintext payload. Ties the signature to content. |
| `payload_refs` | array, optional | Blob references for large content: `[{ "hash": "sha256:...", "size": n, "content_type": "...", "name": "report.pdf" }]`. Covered by the signature. (Round 2, C5: the blob key wrap no longer lives in the envelope; it is issued per transfer, see 9.3.) |
| `key_id` | string | Fingerprint of the sender signing key used. |
| `sig` | string | Ed25519 signature over the canonical form of every field above. |

Outside the signed envelope, in the transport wrapper (it changes per attempt
and must not invalidate the signature):

| Field | Type | Meaning |
|-------|------|---------|
| `attempt` | integer | Retry count for this delivery, starting at 1. Recorded in audit by both sides. |
| `sent_at` | string | Sender's clock at this attempt. |

Receipts are envelopes of kind `receipt` with payload
`{ "for": "<msg_id>", "stage": "accepted|processed|outcome|rejected|expired", "outcome": "done|failed|rejected|unprocessed", "detail": "..." , "at": "..." }`,
signed by the receiving node. A receipt is never itself receipted.

---

## 4. Delivery without a relay

### 4.1 The pair table

For every peer, each node keeps a row in `peers` with the measured path mode:

| Mode | Meaning | Who opens the connection |
|------|---------|--------------------------|
| `DUPLEX` | I can dial them and they can dial me | Sender pushes immediately. |
| `I_DIAL` | I can dial them, they cannot dial me | I push my messages immediately and I poll them for theirs. |
| `THEY_DIAL` | They can dial me, I cannot dial them | I hold my messages; they collect on their poll and push theirs to me. |
| `NO_PATH` | Neither side can dial the other | Nothing moves (4.5). |

"Can dial" is derived from two things: the roster's `listen` entries (a host
with no listen address cannot be dialled, by declaration), and the probe
history (section 8; a listed address that has not answered a probe recently is
treated as currently not dialable). The mode is recomputed on every probe
result and every inbound contact. The mode is observable: `a2a peers` prints it,
`a2a fleet` prints the whole matrix.

Example of what the operator sees:

```
$ a2a fleet
           to: lin-01 lin-02 mac-01 win-01 ws-01 http-01 ...
from lin-01      .    <->    <->    ->     <-     <-
from mac-01     <->   <->     .     --     <-     <-
from http-01     ->    ->     ->    ->     --      .
  <->  DUPLEX   ->  I_DIAL   <-  THEY_DIAL   --  NO_PATH (declared)   ??  NO_PATH (measured)
```

### 4.2 The sync exchange

There is one peer-to-peer endpoint for messages: `POST /v1/sync` on the
listener of the dialable side. The initiator sends, in one request:

- envelopes it has queued for the responder (up to a batch limit),
- acks and receipts for envelopes it previously received from the responder,
- its roster `seq` and latest announcement ids.

The responder answers, in the same HTTP response:

- `accepted` / `rejected` for each envelope received (written to its database
  before the response is sent),
- envelopes it has queued for the initiator,
- its own receipts, roster `seq` and announcement ids.

The initiator then commits what it received and acknowledges it at the start
of the next exchange (or in an immediate follow-up exchange if anything was
received). The request and response are both signed (section 6.3), so the
exchange is authenticated even over plain HTTP.

Optional long-poll: if the responder has nothing for the initiator it may hold
the response up to 25 s, returning early if something is queued. Off by
default (some HTTP proxies kill idle requests); per-peer setting.

### 4.3 Case by case

**Both directions work (`DUPLEX`).** A's `send` commits the envelope to A's
outbox and wakes A's sync loop for B. A dials B and pushes. B commits to its
inbox and returns `accepted` in the same response. Latency: one round trip. B
replies the same way in the other direction. No polling is needed beyond a
slow safety sync (default every 5 minutes) that catches anything a lost wakeup
missed.

**Only B can reach A (A sends to B; from A's side the mode is `THEY_DIAL`).**
A commits to its outbox and does nothing else; it has no way to reach B and
does not try. B polls A every `poll_interval` (default 30 s) with a sync
request. A's response contains the envelope. B commits, and B's *next* sync
carries the ack and the `accepted` receipt. Latency: up to one poll interval,
plus one more for A to learn it was accepted. B's own messages to A travel
inside B's poll requests with no added latency. This is the "poll interval,
not relay" the operator accepted.

**Only A can reach B (A sends to B; mode `I_DIAL`).** A pushes immediately as
in the duplex case. B's replies and receipts wait in B's outbox until A's next
poll of B; so A polls B every `poll_interval` even when A has nothing to send.
The direction of the *connection* and the direction of the *message* are
independent; that is the whole trick.

**Neither can reach the other (`NO_PATH`).** See 4.5.

### 4.4 The outbound-HTTP-only host

One host's only guaranteed capability is outbound HTTP. It runs no listener.
Its mode is `I_DIAL` toward every host that listens and that it can reach, and
`NO_PATH` toward every host that also has no listener. It polls each listening
peer every `poll_interval`. With 11 hosts that is at most 10 small HTTP
requests per 30 s. If its outbound HTTP goes through a proxy that intercepts
TLS, pinned TLS will fail; see decision D7.

### 4.5 Neither side can reach the other: the design refuses

This is the point where R1 ("every host must be able to exchange messages with
every other host ... including hosts that cannot accept inbound connections at
all") and R2 ("a message from A to B must travel between A and B only") cannot
both be met. If A has no listener and B has no listener, no packet can flow
between them without some third machine that both can reach. That third
machine is a relay, whatever it is called (a broker, a bucket, a shared
folder, a VPN coordination server's fallback, a coordinator forwarding on
their behalf). The design does not invent one.

What the design does:

- **Declared NO_PATH** (the roster shows neither side has a listen address):
  `send` fails immediately with `UNROUTABLE`, exit code 3, and the text
  `no direct path between http-01 and ws-01: neither accepts inbound
  connections; this layer does not relay (DESIGN section 4.5, decision D1)`.
  Nothing is queued. An audit row is written with state `UNROUTABLE`. The agent
  gets a definite answer, not a silent wait.
- **Measured NO_PATH** (a listen address exists but probes have been failing):
  the path is assumed to be temporarily broken. The message is queued with
  state `WAITING_PATH` until its deadline. If the path returns it is delivered
  normally; if not it fails at the deadline (section 5.4). `a2a status` shows
  `WAITING_PATH since 14:02, deadline 2026-11-26T14:02Z`.
  (Round 2, C6.) The default deadline is the fleet default, 24 hours
  (`policy.default_deadline_s`), unless the sender sets one. What the agent
  sees at send time is not a bare success: `send` returns
  `{ "msg_id": "...", "state": "WAITING_PATH", "deadline": "...",
  "path": { "mode": "NO_PATH(measured)", "last_ok": "2026-11-26T09:12:40Z",
  "evidence_age_s": 1840, "last_error": "connect timeout" } }`, the CLI prints
  the same on stderr and exits 0, and the MCP tool result carries it. A sender
  that would rather fail fast passes `--require-path` (`require_path=true`):
  then a measured NO_PATH returns `NO_CURRENT_PATH` (exit 3) and nothing is
  queued.
- **Fleet view:** `a2a fleet` shows declared NO_PATH pairs as `--` and measured
  ones as `??`. A coordinator announcement lists the declared `--` pairs after
  every roster change, so the operator always knows which pairs cannot talk.

What the operator can do about it is decision D1: accept it, fix the network so
one side can accept inbound, or sign an explicit and visible relay exception
for that pair.

### 4.6 Path discovery is never assumed symmetric

A probe that succeeds from A to B says nothing about B to A. Each node records
only what it has itself dialled successfully and who has dialled it. The pair
mode is the combination of the two, and a node learns the "they can dial me"
half only by being dialled.

### 4.7 Reachability as a query (Round 2, C6)

An agent can ask before it composes work: `a2a reach X` (CLI),
`a2a_reach` (MCP), `reach()` (Python), `GET /local/v1/reach/X` (HTTP). The
answer comes from the local `peers` and `witness` tables and never blocks:

```
$ a2a reach http-01 --json
{ "peer": "http-01", "mode": "THEY_DIAL", "runtime": "scheduled", "cadence_s": 300,
  "i_can_dial":   { "value": false, "basis": "declared: no listen address" },
  "they_dial_me": { "value": true,  "last_contact": "2026-11-26T09:40:02Z", "age_s": 95 },
  "verdict": "UP", "verdict_age_s": 95,
  "expected_delivery_s": { "to_peer": 300, "from_peer": 0 },
  "outbox_pending": 2, "oldest_pending_age_s": 61,
  "deliverable_now": "queued; leaves on peer's next poll (<= 300 s)" }
```

`--probe-now` (bounded to 5 s) performs a live probe first when this node can
dial the peer, and reports `"evidence_age_s": 0` on success. The answer is
evidence with a timestamp, not a promise: a path that worked 95 seconds ago
may be gone now. Agents that depend on a fast reply should check
`expected_delivery_s` and set their own deadlines accordingly.

### 4.8 Ceiling (Round 2, C7)

Load per host, with probes every 60 s, polls every 30 s, N hosts of which U
cannot be dialled:

Upper bounds: probes N x (N-1), polls 2 x U x (N-U).

| N | Probes sent per host per min (at most) | Polls received per listener per min (2 x U) | Fleet probe+poll requests per min (at most) |
|---|------------------------------|---------------------------------------------|-----------------------------------|
| 11 | 10 | 8 (U=4) | ~170 |
| 16 | 15 | 12 (U=6) | ~360 |
| 30 | 29 | 24 (U=12) | ~1,300 |
| 60 | 59 | 48 (U=24) | ~5,300 |

Bandwidth and CPU are not the limit at any of these sizes (each request is a
few hundred bytes when idle). What stops being reasonable, in the order it
happens:

1. **Around N = 25 to 30: all-to-all probing and the N x N matrix.** Alert
   noise (one dead listener is reported by N-1 observers) and the readability
   of `a2a fleet` degrade first. Change: probe only the peers you are a listed
   observer of, plus peers you have traffic for (O(N x k), k = 2 or 3), and
   group the matrix by network.
2. **Around N = 40 to 50: idle polling by undialable hosts.** Change: the poll
   becomes a conditional request (`GET /v1/sync/pending` returning 304 with an
   ETag when nothing is queued), and long-poll becomes the default where no
   proxy interferes.
3. **Around N = 50: discussion fan-out and hand-maintained roster.** Each
   post costs N-1 envelopes, and admitting nodes one roster version at a time
   by hand becomes the operator's bottleneck.
4. **Beyond about 100**, "no hub and no relay" is itself the constraint that
   breaks; that fleet needs a different design. Not planned.

At 16 hosts, the target for the next year, nothing in this list applies.

---

## 5. Store, retry, dedupe, audit

### 5.1 Where a pending message lives

In the sender's `state.db`, table `outbox`, from the moment `send` returns. The
insert into `outbox` and the insert into `audit` are one transaction; if either
fails (disk full, database locked past timeout) `send` returns an error and
nothing was sent. There is no in-memory-only queue anywhere.

Outbox states:

```
QUEUED --> IN_FLIGHT --> ACCEPTED --> PROCESSED --> DONE | FAILED_OUTCOME
   |           |             |
   |           +--> QUEUED (no response / transport error; attempt += 1)
   |                         +--> UNPROCESSED (deadline passed, no 'processed' receipt)
   +--> WAITING_PATH (measured NO_PATH) --> QUEUED (path returns)
   +--> FAILED_UNDELIVERED (deadline passed, never accepted)
   +--> REJECTED (receiver refused: bad signature, unknown kind, expired, policy)
UNROUTABLE is decided at send time and never enters the outbox.
```

Receiver inbox states:

```
ACCEPTED --> AVAILABLE (all referenced blobs fetched and verified) --> TAKEN (ack)
         --> COMPLETED (complete)
ACCEPTED|AVAILABLE --> EXPIRED (deadline passed before ack; 'expired' receipt sent)
```

### 5.2 Retries and backoff

Retries are per peer, not per message: if a peer is unreachable, every message
for it waits together, and one successful contact flushes them all.

- Push side: on failure, back off 2 s, 4 s, 8 s ... capped at 5 min, with
  +/-20% jitter. Any successful contact with the peer (probe or sync) resets
  the backoff to zero.
- Poll side: fixed `poll_interval` (default 30 s) while the peer answers; on
  failure the same exponential backoff, capped at 5 min. Polling never stops
  for a roster-listed peer.
- `attempt` is incremented per push of each envelope and recorded.
- A receiver that is overloaded may answer `retry_after` for part of a batch;
  the sender honours it.

### 5.3 Dedupe

Delivery between two hosts is at-least-once on the wire; the receiver makes it
once-only on acceptance.

- **By `msg_id`.** Table `dedupe(from, msg_id, first_seen, deadline, state)`.
  A re-delivered envelope gets the same answer it got the first time
  (`accepted`, or the original rejection) and is not stored twice. The
  acceptance commit happens *before* the response is sent, so a crash between
  commit and response produces a retry that dedupe absorbs.
- **Bounded memory.** A receiver rejects any envelope whose `deadline` has
  passed (with a 120 s skew allowance). Therefore a dedupe entry can be purged
  safely at `deadline + 120 s + 1 day`. The table stays small without risking a
  late duplicate.
- **By `idempotency_key`.** Table `idem(from, key, msg_id, outcome, at)`,
  retained 30 days. If a new `msg_id` arrives with a key already seen from the
  same sender, the receiver accepts the envelope for audit but does not hand it
  to the agent; it sends back an `outcome` receipt carrying the original
  outcome (or "in progress, see msg_id X"). This covers an agent that crashed
  after sending and sent again.

Exactly-once *processing* is not promised; it depends on the agent honouring
`ack` and `complete`. The transport guarantees exactly-once *handing over* of a
given `msg_id`, and the idempotency key gives agents the tool to make their own
actions safe.

### 5.4 When a message is declared failed

- Not accepted by `deadline`: `FAILED_UNDELIVERED`.
- Accepted but no `processed` receipt by `deadline`: `UNPROCESSED`. (The
  receiver also refuses to hand it to an agent after the deadline and sends an
  `expired` receipt when it can.)
- Rejected by the receiver: `REJECTED` with the receiver's reason.
- Unroutable at send: never queued; `send` returns the error.

### 5.5 How a human finds out

All of these, none of which depends on a coordinator being up:

1. The sending agent gets a local `receipt` with stage `failed` in its own
   inbox (from its own daemon), so the agent learns without polling `status`.
2. A line at level ERROR in `log/a2a.log` with `msg_id`, peer, reason.
3. `a2a status --failed` on the sending host lists them.
4. Optional local hook `on_failure = "<command>"` (desktop notification,
   e-mail, a line in an ops channel), run with the failure as JSON on stdin.
5. Every node sends an `ops.digest` message (a normal direct message) to each
   watcher node it has a path to (section 8.5), every 15 minutes, listing new
   failures. The watcher's `a2a fleet --failures` aggregates them.

### 5.6 Audit (R5)

Both ends of every message write an audit row. Table `audit`, mirrored
append-only to `log/audit.log`:

| Column | Sender row | Receiver row |
|--------|------------|--------------|
| `msg_id`, `kind`, `correlation_id`, `idempotency_key` | yes | yes |
| `from`, `from_agent`, `to`, `to_agent` | yes | yes |
| `created_at` | sender clock | copied from envelope |
| `first_attempt_at`, `attempts` | yes | attempts seen |
| `path` | `push` / `pulled-by-peer` | `pushed-by-peer` / `pull` |
| `accepted_at` | from signed receipt | own clock |
| `processed_at` | from signed receipt | when the agent called `ack` |
| `outcome`, `outcome_at`, `outcome_detail` | from signed receipt | when the agent called `complete` |
| `final_state` | one of the outbox states | one of the inbox states |
| `payload_hash`, `blob_hashes` | yes | yes |
| `receipt_sigs` | the receiver's signed receipts, stored verbatim | -- |

Because receipts are signed by the receiving node, the sender's row is evidence,
not a claim: "B's key signed that it accepted message X at 14:02:11Z". The
fleet-wide audit trail is the union of all hosts' rows, joined on `msg_id`;
`a2a audit export --since ...` produces JSON lines for that. There is no
central audit store that must be up.

### 5.7 Fleet-wide question: "did message X reach everyone?" (Round 2, C8)

A message "to everyone" is N envelopes, one per receiver, sharing one
`correlation_id` (each has its own `msg_id`). The question is answered by one
aggregation command run on the sending host, in two layers:

1. **From the sender's own database, always.** The sender holds every
   receiver's signed receipts. That is sufficient evidence of accepted,
   processed and outcome, with no network access at all.
2. **Optionally from the receivers (`--verify-remote`).** For each receiver
   this host can dial, it fetches that receiver's own audit row with
   `GET /v1/audit/<msg_id>` (signed request; a node answers only the sender of
   that message, a listed watcher, or a coordinator). Receivers it cannot dial
   are marked `remote: not dialable` and rely on layer 1. The command never
   goes through a third host.

```
$ a2a audit trace --corr ann-2026-11-26-01 --verify-remote
correlation ann-2026-11-26-01  kind msg.text  from coord-a  created 2026-11-26T09:00:02Z
recipients 10   accepted 8   processed 6   done 5   failed 1   waiting 1   undelivered 1

TO       MSG_ID      STATE               ACCEPTED   PROCESSED  OUTCOME  EVIDENCE                         REMOTE
lin-01   0193..a1    DONE                09:00:02Z  09:00:15Z  done     receipts ok (signed lin-01)      agrees
mac-01   0193..a2    DONE                09:00:03Z  09:01:40Z  done     receipts ok                      agrees
http-01  0193..b7    ACCEPTED            09:00:31Z  -          -        receipt ok                       not dialable
win-02   0193..d9    FAILED_OUTCOME      09:00:04Z  09:00:09Z  failed   receipts ok, "template missing"  agrees
ws-01    0193..c2    WAITING_PATH        -          -          -        last contact 11-25T18:01Z        unreachable
tr-01    0193..e4    FAILED_UNDELIVERED  -          -          -        deadline passed 11-26T09:00Z     unreachable
...
exit code: 0 all done | 1 some not yet final | 2 some failed
```

`--json` emits one object per receiver with the same fields. To ask the
question from a host that was not the sender, run the command on the sender,
or use `a2a audit export` from each host and join on `correlation_id`; there is
deliberately no host that can answer for everyone.

---

## 6. Trust between peers without a central authority

### 6.1 Keys

Each node generates, locally and once, an Ed25519 signing key and an X25519
encryption key. Private keys never leave the host. The node's TLS listener
certificate is self-signed with a key whose SPKI hash is in the roster.

Above the nodes:

- **Root key** (one, Ed25519). Generated on an offline machine or a hardware
  token, held by the operator, used rarely: to authorise coordinator keys,
  approver keys and relay exceptions, and for emergency roster changes.
- **Recovery key** (Round 2, C3; one, Ed25519). Generated at the same time as
  the root, stored separately (different place, different custodian if
  possible), never online. It can do exactly one thing: sign a roster that
  replaces the root key (and, if needed, itself). Its fingerprint is pinned in
  every roster in the field `recovery`, which only the recovery key can
  change. It exists so that a compromised root does not require visiting
  every host.
- **Coordinator keys** (one per coordinator). Authorised by the root key, listed
  in the roster. Exactly one of them is the current roster signer (7.4).
- **Approver keys** (one per human approver). Authorised by the root key,
  listed in the roster with the datasets they may approve. Distinct from any
  node key (section 10.6).

### 6.2 How a peer proves it is the node in the roster

Every request and response on `/v1/sync`, `/v1/probe` and `/v1/blob` carries a
signed header:

```
A2A-Auth: node=lin-02; key=ed25519:3f9c..; ts=2026-11-25T22:40:01.233Z;
          nonce=8c1e..; body=sha256:..; sig=base64(...)
```

The signature covers method, path, `ts`, `nonce`, body hash and the
responder's node id (so a request to lin-01 cannot be replayed against lin-03).
The receiver looks the key up in its current roster, checks the node is
`active`, checks `ts` within 15 minutes of its clock, and rejects a nonce it
has seen in the last 30 minutes. Responses are signed the same way, binding
the request nonce, so the initiator knows the answer came from the node it
meant to reach.

When the listener is reached over TLS, the dialer also pins the listener's
certificate SPKI from the roster; there is no CA. The application-layer
signature is what proves identity; TLS adds confidentiality of metadata. This
split is deliberate so that the system still authenticates correctly through
an HTTP proxy (decision D7).

Every envelope is separately signed (section 3), so an envelope stored in a
database remains verifiable later, independent of the connection it came on.

### 6.3 Pinning and rotation

- Keys are pinned by the roster: a node trusts exactly the keys listed in the
  latest roster it has accepted. There is no trust-on-first-use between peers.
- **Planned rotation:** the node generates a new key pair and its operator
  sends the new public keys to the roster signer (by any channel; the
  fingerprint is read out-of-band). The next roster version lists the new key
  as `current` and the old one as `retiring_until` (default 7 days). Peers
  accept either during the overlap. After that, only the new one.
- **Self-signed rotation without the roster signer is not allowed** by default
  (decision D6): if a stolen key could sign its own successor, the thief could
  lock the real host out permanently.

### 6.4 What a stolen key gets an attacker

| Stolen | Attacker can | Attacker cannot |
|--------|--------------|-----------------|
| One node's keys | Send messages that peers will accept as from that node; poll listening peers and collect messages queued for that node (and decrypt them); serve as that node if it can take its network address. | Impersonate any other node; sign rosters or announcements; approve sensitive access (approver keys are separate); read messages between other pairs; widen an existing approval. |
| A coordinator key that is the current roster signer | Publish a roster version that adds/removes ordinary nodes or changes their keys/addresses. | Change the root key, the coordinator set, the approver set or relay exceptions (root-only fields, 7.3); hide the change (every roster version is kept and diffed on every node; 7.6). |
| An approver key | Approve requests (for the datasets that approver is listed for). | Create requests; redeem them (redemption is bound to the requesting node); approve their own requests from their own node (self-approval rule, 10.5). |
| The root key | Everything. Hence offline. | -- |

Detection: a node key used from two places shows up as two daemon
incarnations (section 12, F6); unexpected rosters show up as diffs in every
node's log; a poll from a new source address is logged (not blocked, because
NATed addresses change).

Response to a stolen node key: the roster signer (or the root, if the
coordinators are down) publishes a roster marking the node `revoked`. Peers
drop anything queued for it and stop accepting from it as soon as they see the
new roster.

### 6.5 Admitting a new host without a server

1. On the new host: install the binary, run `a2a init --node win-02`. It
   generates keys and prints the public key fingerprints and a one-line
   admission request (node id, keys, TLS SPKI, proposed listen address or
   none, OS).
2. The operator carries that line to the roster signer by any trusted means
   (copy-paste in a session the operator controls is fine; it contains no
   secrets) and reads back the fingerprint to confirm.
3. On the roster signer: `a2a roster add ...` then `a2a roster sign`. This is a
   local command that edits and signs a file. No service involved.
4. The new roster spreads to the fleet (section 7.5). The operator also copies
   it onto the new host (`roster/incoming/`) together with the root public key
   fingerprint, which the installer asks for and pins at install time.
5. The new host starts its daemon; peers already know it from the roster.

The trust anchor for a new host is the root fingerprint typed or pasted by the
operator at install time. That is the one manual, out-of-band step and it is
intentional.

---

## 7. Roster and broadcast

### 7.1 Format

One JSON document, canonicalised (RFC 8785) and signed.

```json
{
  "schema": 1,
  "seq": 42,
  "prev": "sha256:9b1f...",
  "issued_at": "2026-11-25T21:00:00Z",
  "signed_by": "coord-a",
  "root": { "key": "ed25519:aa01..." },
  "recovery": { "key_fp": "sha256:5e7d..." },
  "coordinators": [
    { "node": "coord-a", "key": "ed25519:c0a1...", "roster_signer": true,  "authorised_by_root": "sig..." },
    { "node": "coord-b", "key": "ed25519:c0b2...", "roster_signer": false, "authorised_by_root": "sig..." }
  ],
  "approvers": [
    { "id": "approver-1", "key": "ed25519:ap11...", "datasets": ["sor-sensitive"], "authorised_by_root": "sig..." }
  ],
  "watchers": ["coord-a", "coord-b", "ws-01"],
  "nodes": [
    { "id": "lin-01", "status": "active", "os": "linux",
      "sign_key": "ed25519:...", "enc_key": "x25519:...", "tls_spki": "sha256:...",
      "listen": ["https://203.0.113.10:7443"],
      "presence": "always", "min_version": "0.4.0",
      "observers": ["lin-02", "coord-a"] },
    { "id": "http-01", "status": "active", "os": "windows",
      "sign_key": "...", "enc_key": "...", "listen": [],
      "presence": "always", "observers": ["lin-01", "coord-a"] },
    { "id": "ws-01", "status": "active", "presence": "business-hours", "...": "..." }
  ],
  "relay_exceptions": [],
  "policy": { "poll_interval_s": 30, "probe_interval_s": 60,
              "default_deadline_s": 86400, "max_deadline_s": 604800,
              "min_protocol": 1 },
  "rollout": { "slot": "mac-01", "target_version": "0.5.0", "opened_at": "..." },
  "sigs": [ { "key": "ed25519:c0a1...", "sig": "..." } ]
}
```

### 7.2 Acceptance rules on every node

A node accepts a candidate roster, from any source, only if:

1. It is signed by the key that the node's *current* roster names as
   `roster_signer`, or by the root key.
2. `seq` is greater than the current `seq`.
3. If `seq` is exactly current+1, `prev` equals the hash of the current roster.
   If it skips versions, the node asks the source for the missing versions and
   verifies the chain; if they cannot be obtained, it accepts only a
   root-signed jump.
4. Root-only fields (`root`, `coordinators`, `approvers`, `relay_exceptions`)
   are unchanged, or the document carries a root signature.
5. (Round 2, C3.) The `recovery` field is unchanged, or the document carries
   a recovery-key signature. A recovery-signed roster is accepted regardless
   of `seq` ordering against root-signed versions it supersedes (an attacker
   holding the root could have published an enormous `seq`); after it, the
   old root key is rejected for good.
6. (Round 2, C3.) Changes to `approvers` additionally require local
   confirmation on each holder of sensitive data (`a2a approvers accept`, run
   by that host's operator). Until confirmed, the holder keeps using the
   previous approver set. A stolen root therefore cannot silently add an
   approver.

Accepted versions go to `roster/history/`, the diff against the previous
version is written to the log at level NOTICE, and the node starts using it.

### 7.3 Who may sign

- Membership, addresses, keys of ordinary nodes, policy, rollout slot,
  watchers: the current roster signer (one coordinator key) or the root.
- Coordinators, approvers, relay exceptions, root rotation: the root only.
- Announcements: either coordinator, each with its own sequence (7.5).

### 7.4 How two coordinators avoid diverging

By construction, only one key may sign roster versions at a time: the
coordinator marked `roster_signer: true`. The standby holds a coordinator key
too, but nodes will not accept a roster signed by it. So two different
version 43s cannot both be valid.

Handover:

- **Planned:** the primary signs a roster version that moves `roster_signer` to
  the standby. From that version on, only the standby's signatures count.
- **Primary dead or compromised:** the operator signs, with the offline root
  key, a roster version that moves `roster_signer` to the standby. This is the
  only routine use of the root key and it is a deliberate human act.

Fork detection anyway: if a node ever sees two different documents with the
same `seq`, both validly signed (possible only if a key is misused), it keeps
its current roster, refuses both, logs `ROSTER_FORK` at level ALERT and
reports it in every probe response, so every watcher sees it. A root-signed
version with a higher `seq` resolves it.

The cost of this choice (decision D4): while the roster signer is down and the
root key holder has not acted, the fleet cannot add, remove or re-key ordinary
nodes. Messaging is not affected.

### 7.5 How a node learns the roster or an announcement changed

No server has to be up. Three paths, any one sufficient:

1. **Piggyback.** Every sync and probe exchange carries the sender's roster
   `seq` and latest announcement id per coordinator. A node that sees a higher
   number asks that peer for the document (`GET /v1/roster/<seq>`,
   `GET /v1/announce/<id>`) over the same connection, and verifies the
   signature itself. Because the document is signed by its author, the peer
   that hands it over is a courier for a public, signed, fleet-wide document;
   it cannot alter it.
2. **Direct.** Coordinators push new versions to every peer they can dial, and
   peers that poll coordinators pick them up.
3. **By hand.** Any signed roster or announcement file dropped into
   `roster/incoming/` or `announce/incoming/` is picked up within seconds.
   This is the path for emergencies and for a host that nothing can reach.

Path 1 is the only place in the design where something passes through a host
other than its author and its addressee. It is limited to signed fleet
documents with no private payload. Whether to allow it is decision D2; if the
operator forbids it, only paths 2 and 3 remain and a host with no path to
either coordinator gets updates only by hand.

Announcements: an `announce` document is `{ "issuer": "coord-b", "seq": 17,
"issued_at": ..., "expires_at": ..., "type": "node-added|node-removed|upgrade|notice",
"text": "...", "refs": {...}, "sig": ... }`. Sequences are per issuer, so the
two coordinators never conflict over announcement numbers. Nodes put each new
announcement in `announce/` and in the inbox of every local agent as a
message of kind `msg.text` with `from_agent = "announce"`.

### 7.6 While both coordinators are down

- All messaging, receipts, blob transfer, liveness probes and audit continue
  unchanged. Coordinators are not on any message path.
- Discussions already convened continue; their conclusions queue at the
  participants until the convener returns (or until their deadline).
- No new announcements. No roster changes by the coordinators.
- The operator can still change the roster in an emergency: sign it with the
  root key on any machine and drop the file onto any one host it can reach.
  Piggyback spreads it (if D2 allows).
- The watcher function continues on any other watcher (the roster lists at
  least one non-coordinator watcher; the human workstation is a good one).
- Every node's `a2a status` shows `coordinators: unreachable since ...`. That is
  information, not an error.

### 7.7 Operator procedures for signer loss, root compromise and forks (Round 2, C3)

Common first step for all three: `a2a fleet --rosters` on any host prints,
for every reachable node, its roster `seq`, hash and signer, so the operator
knows what the fleet actually holds before acting.

**P1. The roster signer is permanently lost** (disk dead, machine stolen,
key unrecoverable).

1. Take the highest `seq` that `a2a fleet --rosters` shows (copy
   `roster/current.json` from any node holding it) to the offline machine.
2. `a2a roster edit`: set `roster_signer` to the surviving coordinator; mark
   the lost coordinator `revoked` (its key may still exist somewhere).
3. `a2a roster sign --root` (root key). Result: `seq+1`, root-signed.
4. Drop the file into `roster/incoming/` on the surviving coordinator and on
   any one other host; piggyback spreads it (D2).
5. Confirm with `a2a fleet --rosters` that every reachable node is at the new
   `seq`. From then on the surviving coordinator signs alone, for any number
   of changes. Root is used once per lost signer, not once per change.
6. When a replacement coordinator exists, admit it with a second root-signed
   version (coordinators are a root-only field).

**P2. The root key is compromised.**

1. Treat every roster version signed by the root since the suspected
   compromise as hostile. `a2a roster history --diff` on any node shows what
   changed and when (root-only field changes were already logged at ALERT).
2. Generate a new root key offline.
3. Take the last roster known to be good, set `root` to the new key, raise
   `seq` above anything seen, and sign it with the **recovery key**.
4. Drop it on any host; it spreads. Every node now rejects the old root.
5. On each sensitive-data holder, review `a2a approvers list`: because of rule
   7.2.6, an approver added by the attacker was never accepted there unless
   that holder's operator confirmed it.
6. If the recovery key is also believed compromised, the only remedy is to
   re-pin a new root by hand on every host (`a2a trust reset --root <fp>`),
   one host at a time, in the rollout order. That is slow on purpose; it is
   the price of having no online authority.

**P3. Two rosters appear with the same `seq`.**

1. Nodes have already frozen on their last common version and report
   `ROSTER_FORK` (F13); messaging continues on that version.
2. `a2a roster diff <hashA> <hashB>` shows both contents and signers.
3. Both signed by the roster signer key: that key was misused (or the signer
   software is broken). Follow P1 with the root: publish a root-signed
   `seq+1` built from the intended content, moving `roster_signer` to the
   other coordinator or to a freshly issued key for the same coordinator.
4. One signed by the root and one by the signer: decide which content is
   right, and publish it root-signed as `seq+1`.
5. Confirm with `a2a fleet --rosters` that no node still reports the fork.

**Why one signer plus root, and not "both coordinators must sign".**
The requirement is that a membership change is possible while one coordinator
is down. Requiring both signatures (2 of 2) fails that requirement outright:
with either coordinator down for days, no change is possible at all, and the
two equally-trusted hosts become two single points of failure instead of
one. The real alternative is "either may sign" (1 of 2, D4-B). That keeps
changes possible, but if the two coordinators cannot see each other (which
the fleet's networks make likely) both can publish version 43, the fleet
forks and freezes, and a human with the root key must clean up anyway, at a
worse moment. With one signer plus root: while the signer is up, changes are
immediate; while the standby alone is down, nothing is lost; while the signer
is down, one deliberate root action moves signing to the standby, which then
works alone for as long as needed. The root is touched once per outage, never
per change, and the fleet can never hold two valid versions of the truth.
If the operator wants zero root use even for that, see D4-D in section 15.

---

## 8. Liveness, separate from messaging

### 8.1 Principle

A host's health is a fact about what *others* have observed, never about what
the host says of itself. "I ran my checks and they said ok" is worth nothing
if nobody has heard from the host for three hours. Liveness runs on its own
timer, whether or not there is anything to say, and absence of a signal is
itself the signal.

### 8.2 Who probes whom

- Every node probes every peer it can dial, every `probe_interval` (60 s), with
  `POST /v1/probe` carrying a fresh nonce.
- A node that cannot be dialled (no listener, or behind NAT) is observed
  through its own outbound contacts: it must make a **heartbeat sync** to at
  least two peers every `probe_interval`, even when it has nothing to send.
  (Round 2, C2: those peers are exactly its listed `observers`, all of them.)
  This is unconditional; the daemon does it, not the agents. A silent task
  cannot suppress it.
- The roster lists `observers` for every node: at least two nodes that are
  responsible for noticing its absence. The roster signer refuses to sign a
  roster in which a node has fewer than two observers with a measured path to
  it (warning only on first admission, when no measurement exists yet).
  (Round 2, C2.) "Measured path" means, for a dialable node, "the observer's
  probes to it succeed"; for a node nobody can dial, it means the opposite
  direction: "the observer has received that node's heartbeats in the last
  24 hours". Section 8.7 gives the full rule for undialable hosts.

### 8.3 What the probe returns

A signed response:

```
{ node, incarnation, version, now, uptime_s, nonce,
  roster_seq, announce_seqs,
  outbox_depth_by_peer, oldest_pending_age_s,
  disk_free_bytes, db_ok,
  seen_by: { "lin-01": "2026-11-25T22:39:58Z", ... },   # last contact from each peer
  task_beats: { "nightly-index": "2026-11-25T02:00:04Z" } }
```

`incarnation` is random per daemon start. `seen_by` lets every observer learn
the probed node's view of who reaches it. `task_beats` is optional: scheduled
tasks can call `a2a beat <task-name>` when they run, so a silent task produces
a positive signal that observers can see (and miss).

### 8.4 What a probe proves and does not prove

It proves: at time T the daemon on that host was running, held the node's
private key, had a working database, and the network path *from the prober to
it* worked.

It does not prove: that the reverse path works; that any agent on the host is
running or healthy; that the host's scheduled jobs are running (unless they
emit `task_beats`); that messages are being processed (watch
`oldest_pending_age_s` and UNPROCESSED counts for that).

For a node observed only through its own heartbeats, "not heard from" cannot
distinguish "host is down" from "host's outbound path is broken". The design
reports both as `SILENT` and says so; telling them apart needs someone on that
network (decision D5).

### 8.5 Verdicts and who raises the alarm

Each observer keeps a `witness` table: per peer, last successful probe by me,
last contact from it, last incarnation, measured clock offset.

| Verdict | Rule |
|---------|------|
| `UP` | Heard from (probe or heartbeat) within 3 x interval. |
| `STALE` | 3 to 10 intervals. |
| `SILENT` | More than 10 intervals (10 minutes by default). |
| `EXPECTED_AWAY` | Silent but the roster `presence` says it should be (e.g. `business-hours` outside hours). |

Every node can answer `GET /v1/witness` with its table. `a2a fleet` on any
node gathers witness tables from every peer it can reach and prints the
merged view, so the operator never relies on one host's opinion.

Watchers (listed in the roster; recommended: both coordinators and the human
workstation) raise alerts through their `on_alert` hook when any node is
`SILENT` according to the witness tables they can collect. A watcher does not
need the silent node to cooperate; it needs only other observers.

### 8.6 How this avoids the silent-host trap

The trap: a host loses its network path, keeps running its schedules, its own
checks say "ok", and nobody notices for hours.

- Other hosts notice: its observers stop seeing it, its verdict becomes
  `SILENT` after 10 minutes, and a watcher alerts. No action by the silent host
  is required.
- The host itself stops saying "ok": its `a2a status` shows
  `last observed by a peer: 2h13m ago` (computed from the last signed
  `seen_by` it received back from a peer), and its local health command
  (`a2a health`, suitable for the host's existing checks) exits non-zero when
  no peer has confirmed contact within the threshold. A host that is isolated
  cannot tell anyone, but at least it does not lie to itself.
- Scheduled tasks that call `a2a beat` become visible to observers, so "ran
  but had nothing to report" is distinguishable from "did not run".

### 8.7 Observers for a host that nobody can dial (Round 2, C2)

**Who may observe it.** Only nodes that (a) run a listener, (b) run as a
daemon (not no-daemon mode, 2.5), and (c) the undialable host can itself
reach, as shown by heartbeats actually received. The undialable host's daemon
sends its heartbeat to **every** node in its own `observers` list every probe
interval (in no-daemon mode: every run), not to "any two". Observers watch
heartbeats, not probes; they never attempt to dial it. Example roster entry:
`"id": "http-01", "listen": [], "observers": ["lin-01", "coord-a"],
"alarm_owner": "lin-01"`.

**What the operator sees when the daemon is healthy but its outbound path is
broken.** From outside, exactly the same as "host down", and the design says
so instead of guessing:

```
SILENT http-01  undialable: cannot distinguish "host down" from "outbound path broken"
  last heartbeat 2026-11-26T08:05:12Z (lin-01), 08:05:13Z (coord-a)
  last incarnation 7f3a.., uptime then 9d, roster seq 42, outbox depth 0
  to diagnose: look at http-01 itself: `a2a status` / log/a2a.log
```

On the host itself the cause is visible, because its daemon logs every failed
dial with the reason: `DIAL_FAIL lin-01: proxy 407`, `DNS_FAIL`,
`connect timeout`. `a2a status` there shows `isolated: no outbound contact
succeeded since 08:05; last errors: ...`, and `a2a health` exits non-zero, so
the host's own monitoring (if any) turns red instead of "ok".

**Who raises the alarm.** One node is named responsible: the roster's
`alarm_owner` for that host, which must be one of its observers and must have
an `on_alert` hook configured (`a2a health` on the owner exits non-zero if
the hook is missing). The owner raises `SILENT` after the threshold. If the
owner is itself not `UP` in the other observers' tables, the next observer in
the list raises instead. Watchers raise a fleet-level alert if a node has
been `SILENT` for twice the threshold and no observer has recorded raising
it. Every alert names who raised it, so "everyone assumed someone else
would" cannot happen silently.

---

## 9. Files and knowledge

### 9.1 Where blobs live and how they are named

Large text and files are blobs in `blobs/sha256/<2 hex>/<64 hex>` on the host
that created them. The name is the SHA-256 of the plaintext content. A blob is
immutable; the same content always has the same name; storing it twice is a
no-op.

Inline limit: payloads up to 256 KiB travel inside the envelope. Above that,
`send` stores the content as a blob and the envelope carries a
`payload_refs` entry. Per-blob maximum is a policy setting (default 2 GiB).

### 9.2 Verification and origin

- The envelope's signature covers the blob hash, size and content type. So
  "lin-02 sent you this exact file, as part of this exact message" is signed by
  lin-02.
- The receiver verifies the SHA-256 after the transfer and before the message
  becomes `AVAILABLE`. A mismatch deletes the partial and retries from zero.
- **Origin:** knowledge items carry, inside the (signed, encrypted) payload,
  `origin: { node, agent, created_at, derived_from: [ "sha256:...", ... ],
  source: "free text, e.g. URL or query name" }`. When an agent forwards
  knowledge it received, `derived_from` keeps the chain of hashes, so a fact
  can be traced back through every hop it took, each hop signed by the node
  that made it. (Forwarding knowledge is a new message by the forwarder, not a
  relay: the forwarder signs it as its own and is accountable for it.)

### 9.3 Encryption

Each blob is encrypted for transfer with a random per-blob key (ChaCha20-Poly1305,
in 1 MiB chunks, each chunk authenticated). The blob key is wrapped to the
receiver's X25519 key inside the envelope (`key_wrap`). The stored local copy
on sender and receiver is plaintext unless decision D8 says otherwise.

(Round 2, C5; replaces the paragraph above where they differ.) Encryption to
the receiver is **transport encryption only**. The key is random **per
transfer** (one blob sent to three hosts uses three keys), and the wrap of that
key to the receiver's current X25519 key is handed over at the start of each
transfer session (`/v1/blob` response header or first `PUT`), not stored in
the envelope. What a host stores is the verified plaintext under its hash, or,
under D8-B, the plaintext encrypted with a node-local storage key that never
leaves the host. No stored blob is ever encrypted to a peer's key.

### 9.3.1 Sharing a received blob with a third host (Round 2, C5)

Knowledge is shared, not consumed once. Host C gets a blob that A sent to B
in one of two ways, both direct:

- **B shares it (default).** B's agent sends C a new `knowledge` or `file`
  message referencing the same hash. B and C transfer it as any blob, with a
  fresh key for C. B is the accountable sender of this message. To keep the
  origin traceable, B may attach `origin_proof`: A's original signed envelope
  header, verbatim. C can verify that A's key signed that hash at that time,
  without A being online and without any payload of the original message
  (which stays encrypted to B). Consequence: C also learns that A sent it to
  B; B decides whether to include it.
- **C asks the origin.** C sends A a `blob.request` naming the hash. A serves
  it only if its agent or a local policy decides to send C a message
  referencing it (9.4: a blob is served only to a named recipient). No host
  ever serves a blob to someone it was not addressed to.

### 9.3.2 Receiver key rotation and stored blobs (Round 2, C5)

Stored blobs are neither re-encrypted, nor re-fetched, nor lost when a
receiver rotates its X25519 key: they were never stored under that key.
Transfers in progress across a rotation continue: during the overlap window
(6.3) the old key still unwraps; after it, the sender issues a new wrap for
the new key at the next transfer session, and the chunks already received
stay valid because the per-transfer content key and the hash are unchanged
(the receiver asks for the content key again, not for the data). Only a
transfer that stays incomplete past both the overlap window and the message
deadline fails, through the ordinary deadline rule. Rotating the node-local
storage key under D8-B re-encrypts the local store in the background on that
host only.

### 9.4 Transfer and resume

The transfer direction follows the pair mode, like envelopes:

- Receiver can dial sender: receiver `GET /v1/blob/<hash>` with `Range` headers.
- Only sender can dial receiver: sender `PUT /v1/blob/<hash>?offset=n` in
  chunks; receiver answers each chunk with its committed offset.

Resume: the receiver keeps `blobs/partial/<hash>.part` and
`<hash>.part.json` (`{ offset, chunk_size, from, msg_id }`). After a restart
on either side, the next transfer asks for or reports the committed offset and
continues from there. Chunks are authenticated individually, so a corrupted
chunk is detected at that chunk, not only at the end.

Access control: a node serves a blob only to a peer named as `to` in an
envelope that references it and that is not yet expired. A blob is not a public
download.

### 9.5 Tying blob and message

- The message is `ACCEPTED` when its envelope is stored, but it is
  `AVAILABLE` to agents only when every referenced blob is verified. An agent
  never sees a message whose attachment is missing or wrong.
- The sender keeps blobs referenced by any non-final outbox message; the
  sweeper deletes unreferenced blobs after a retention period (default 30
  days) so disk use is bounded.
- The audit rows on both sides list the blob hashes.

---

## 10. Approval as a state machine (R4)

### 10.1 Roles

- **Requester (R):** a node (and agent) that wants data.
- **Holder (S):** the one host that holds the sensitive data and serves it. S
  is the only authority on the state of a request; its ledger is the single
  source of truth. There is exactly one holder per dataset (decision D9 for
  the read-only replica).
- **Approver (P):** a human with an approver key listed in the roster for that
  dataset. The approver key lives on the approver's machine, passphrase- or
  hardware-protected, and is not a node key.

### 10.2 What a request contains (all mandatory)

```
access.request payload:
  request_id      UUIDv7 chosen by R
  requester       { node, agent }
  dataset         "sor-sensitive"
  scope           { query_template: "customer_orders_by_region",
                    params: { region: "north", from: "2026-10-01", to: "2026-10-31" },
                    columns: ["order_id","total","created_at"],
                    max_rows: 5000 }
  purpose         free text (shown to approver, marked as requester-supplied)
  duration_s      requested validity window, max per policy (default max 24h)
  deliver_to      { node, agent }   must equal requester in v1
```

Scope is a *named query template* with typed parameters defined on S, never
free SQL. S computes `scope_hash = sha256(canonical(scope))`. Any missing
field: S rejects the request with a reason. There are no defaults.

### 10.3 States

```
            R: access.request            S: notice delivered
  (none) ----------------------> REQUESTED ------------------> PENDING_APPROVAL
                                    |                               |
                                    | R: cancel                     | P: decision=approve
                                    v                               v
                               CANCELLED                        APPROVED --- R: redeem ---> REDEEMED (terminal)
                                                                    |  \
            PENDING_APPROVAL -- P: deny --> DENIED (terminal)        |   \-- not_after passes --> EXPIRED (terminal)
            PENDING_APPROVAL -- request_ttl passes --> EXPIRED       |
                                                                    \-- P or S operator: revoke --> REVOKED (terminal)
```

| Transition | Who may move it | Checked by S |
|-----------|-----------------|--------------|
| none -> REQUESTED | R, by sending `access.request` to S | R is active in roster; all fields present; template exists; params type-check |
| REQUESTED -> PENDING_APPROVAL | S, when its `access.notice` to the approver(s) is accepted | -- |
| -> APPROVED | P, by a signed `access.decision` (approve) | P's key is listed for this dataset; P is not the requester's human operator for that node (10.5); decision binds `request_id`, `scope_hash`, `requester`, `holder`; window valid |
| -> DENIED | P | same key checks |
| APPROVED -> REDEEMED | R, by `access.redeem`; S executes once | grant not redeemed before; now within window by S's clock; redeem comes from the requester node; S's clock is confirmed by peers (F7) |
| -> REVOKED | P, or S's local operator via CLI | -- |
| -> EXPIRED | S's sweeper | request TTL (default 72 h) or grant `not_after` |
| REQUESTED/PENDING -> CANCELLED | R | -- |

### 10.4 The grant

```
access.decision payload (signed by the approver key, not a node key):
  grant_id        UUIDv7
  request_id
  scope_hash      must equal S's stored hash
  requester       { node, agent }
  holder          "sor-01"
  dataset
  decision        "approve" | "deny"
  not_before      RFC 3339
  not_after       RFC 3339   (<= not_before + requested duration, may be shorter)
  max_uses        1          (fixed in v1)
  narrowed        optional: approver may reduce max_rows or columns; never add
  approver        "approver-1"
  reason          free text
  sig             Ed25519 by approver key
```

### 10.5 What stops reuse or silent widening

- **Single use.** S's ledger records `grant_id -> REDEEMED` in the same
  transaction that releases the data. A second redeem gets `REJECTED:
  already redeemed`. Since S is the only holder, there is no second ledger to
  race against.
- **Bound to one requester, one holder, one scope.** The grant names all
  three and the `scope_hash`. S executes the scope it stored from the original
  request, not anything sent at redeem time; redeem carries only `grant_id`.
  Any change in scope is a new request.
- **Narrowing only.** An approver can shorten the window or reduce rows and
  columns. S refuses a decision that names anything outside the stored scope.
- **No self-approval.** The roster records which human operates which nodes;
  S refuses a grant whose approver is recorded as operator of the requester
  node. (If the team is too small for this, it is decision D10.)
  (Round 2, C4: this rule is replaced by the three rules in 10.8, because
  with one person operating eight of eleven hosts it would be vacuous or
  would block nearly everything.)
- **No standing or blanket approvals** in v1. No "approve all from lin-02",
  no multi-use grants, no auto-approve rules.
- **Nothing implicit.** Every field is mandatory; S fills no defaults; there is
  no "default approver".
- **Results are bound too.** The `access.result` message carries `grant_id` and
  `request_id`, is encrypted to the requester's key, and is a normal audited
  message.

### 10.6 How the approver sees the request

S sends an `access.notice` (a direct message) to each listed approver's node.
On that node, `a2a approvals` lists pending requests, and
`a2a approve <request_id>` shows:

```
Request  01HZX...   from lin-02/analyst   to holder sor-01
Dataset  sor-sensitive
Query    customer_orders_by_region(region=north, from=2026-10-01, to=2026-10-31)
Columns  order_id, total, created_at        Max rows 5000
Window   requested 4h
Purpose  (requester-supplied) "reconcile October totals for report 77"
History  lin-02 has 2 previous grants on this dataset (both redeemed)
Approve for [4h]? Narrow rows/columns? (type the request id to confirm)
```

The command asks for the approver key passphrase (or hardware touch), signs,
and sends the decision directly to S. **The approve command exists only in the
CLI and is not exposed through MCP, the Python skill or the local HTTP API
used by agents.** An agent must not be able to approve its own or anyone's
request.

### 10.7 Holder offline when approval is granted

The decision is a signed document. It is delivered to S directly if the
approver's node has a path, and a copy is sent to R. If S is offline, the
decision waits in the approver's outbox (normal store and retry), and R can
also carry the signed grant inside its `access.redeem`; S accepts the grant
from either source (dedupe by `grant_id`). The window is fixed at approval
time: if S comes back after `not_after`, the request goes to EXPIRED and R
must ask again. The window does not silently start later (decision D11).

### 10.8 When the requester's operator is the only approver (Round 2, C4)

"Operator of the requesting node" is the wrong line to draw in this fleet:
one person runs eight of eleven hosts. The thing the approval step must stop
is **data released without a human deciding**, and **a human approving their
own request**. The design draws the line at the *originator of the request*,
not at who administers the node. Every request records
`originated_by`: either `agent:<node>/<agent>` (made through an agent adapter)
or `human:<approver-id>` (made by a person at the CLI with their own
approver key unlocked, which the CLI requires for human requests).

Three rules, enforced by S:

1. **Agent-originated, approver also operates the requesting node:
   allowed**, with two non-skippable additions: the grant is marked
   `same_operator: true` in S's ledger and in every audit row, and S sends an
   after-the-fact `access.review` notice to the roster's named `reviewer` (a
   second person with a reviewer key, root-authorised, who need not be
   available at the time). The approver still sees the full request (10.6)
   and still decides by hand with a key no agent can reach.
2. **Human-originated, and the approver is that same human: refused
   outright.** S rejects the grant with `SELF_APPROVAL`. A delay does not
   help: it adds time, not a second person.
3. **Datasets the roster marks `dual_control: true`: two distinct approver
   keys must sign the grant**, whoever originated the request. There is no
   time-delay substitute. If the second approver is not available the
   request waits until its TTL and expires, visibly.

Answer to the review's either/or: the design refuses outright only in case 2;
it does not offer "time delay plus second-party confirmation" because the
second party already provides the protection and the delay alone provides
none. The operator chooses which datasets are `dual_control` (D17).

### 10.9 Requests to a holder that is down for a long time (Round 2, C11)

- `access.request` envelopes get the fleet maximum deadline by default,
  7 days (`policy.max_deadline_s`), not the 24-hour default, so a holder that
  is down for most of a week does not turn every request into a failure.
- The request TTL for approval (default 72 h) starts when S **accepts** the
  request, not when R created it, so requests that waited a week do not
  expire the moment S returns.
- R keeps its own local `access` table mirroring every request it made. Its
  states are R's view: `WAITING_FOR_HOLDER` (envelope not yet accepted by S),
  then the states of 10.3 as S's receipts and notices arrive.
- `a2a access status <request_id>` (MCP `a2a_access_status`) shows, e.g.:

```
request 0193..f0   dataset sor-sensitive   state WAITING_FOR_HOLDER
holder sor-01: SILENT since 2026-11-24T03:10Z (observers lin-01, coord-a; evidence age 40s)
queued here since 2026-11-24T09:02Z, attempts 0 (holder not dialable), envelope deadline 2026-12-01T09:02Z
this request is pending, not lost; it will be delivered when sor-01 returns or fail on 2026-12-01
```

- Once a day while a request is `WAITING_FOR_HOLDER`, R's daemon puts a
  local `access.pending` notice in the requesting agent's inbox ("still
  pending, holder unreachable since ..."), so an agent that does not poll
  status still learns it is waiting, not lost.
- Per holder, R queues at most 50 pending requests (policy); beyond that
  `request_access` returns `HOLDER_QUEUE_FULL` at once rather than growing
  a silent backlog. Requests carry an `idempotency_key`, so an agent that asks
  again does not create a duplicate.
- When S returns, it receives the backlog in creation order; each request
  starts its own TTL then, and approvers see them as a batch in
  `a2a approvals`.

The loss of S degrades only access to S's data. It does not block anyone's
messaging, and nobody's ability to *ask* is lost; asking is recorded and
queued at the requester.

---

## 11. Conversational work (R7)

### 11.1 Convening

A coordinator (or any node allowed by policy) sends a `discussion.convene`
message directly to each chosen participant:

```
{ discussion_id, topic, brief, participants: ["lin-01/planner","mac-01/reviewer","win-01/builder"],
  convener: "coord-a/chair", scribe: "lin-01/planner",
  opens_at, closes_at, max_posts_per_participant: 10,
  path_matrix: { "lin-01->mac-01": "DUPLEX", "mac-01->win-01": "NO_PATH", ... } }
```

The convener computes the path matrix among participants from its own and
others' witness tables and includes it, so every participant knows in advance
who it cannot reach.

### 11.2 Talking

Participants post `discussion.post` messages directly to each other participant
(N-1 envelopes per post), `correlation_id = discussion_id`, with a per-author
sequence number and `in_reply_to` where relevant. There is no global ordering
and no central transcript; each participant's database holds what it sent and
received, which is the discussion as it saw it. The convener is not on the
path of posts.

The transport does not wait for anyone to answer. A participant that is slow,
loops or is not running simply contributes nothing; its unread posts expire at
`closes_at`.

### 11.3 Conclusion

At `closes_at`, each participant sends a short `discussion.position` to the
convener, and the scribe sends a `discussion.close` with the conclusion and
the list of post ids it took into account. The convener records the
conclusion, notes who did not respond, and closes. If the convener is down at
`closes_at`, positions wait in participants' outboxes (normal store and retry)
until it returns or until their deadline.

### 11.4 Incomplete mesh

If some participants cannot reach each other, the convener must not forward
their posts (that would be a relay). Decision D3: refuse to convene such a
subset, or convene it as a partial mesh where each participant knows exactly
who cannot hear them.

---

## 12. Failure catalogue

Each entry: what happens, what the design does, what the operator sees.

**F1. Primary coordinator dies.**
Does: nothing changes on any message path. Standby continues to issue
announcements under its own sequence. Roster changes pause until handover.
Sees: `SILENT coord-a` from watchers within 10 minutes; `a2a status` on every
node shows `roster signer coord-a unreachable`. Action: planned handover is
impossible (primary is dead), so if roster changes are needed, sign a handover
with the root key (7.4).

**F2. Both coordinators die.**
Does: all messaging, liveness, blobs and audit continue on the cached roster.
No announcements, no new discussions. Ongoing discussions' conclusions queue.
Sees: both `SILENT` in `a2a fleet` from any node; the remaining watcher (the
workstation) alerts. Emergency roster changes via root-signed file dropped on
any host (7.6).

**F3. A peer is reachable in one direction only.**
Does: pair mode becomes `I_DIAL` / `THEY_DIAL`; the side that can dial both
pushes and polls; messages flow both ways with up to one poll interval of
latency in one direction. Liveness: the dialable side is probed; the other is
observed through its heartbeats.
Sees: `->` or `<-` in the `a2a fleet` matrix. If this differs from what the
roster declares (e.g. a listener that should be reachable is not), the
mismatch is logged as `PATH_DEGRADED lin-03: declared listen, not reachable
from 4 of 6 peers`.

**F4. A peer restarts mid-transfer.**
Does: envelope state is in SQLite and survives. A crash after the receiver
committed but before the response leads to a resend that dedupe absorbs. A blob
transfer resumes from the committed offset recorded in `.part.json`. The new
daemon has a new `incarnation`, which observers note.
Sees: `incarnation changed lin-02` at INFO in observers' logs; `attempts=2` on
the affected audit rows; nothing else.

**F5. Duplicate delivery after a partition heals.**
Does: A pushed, B committed, the response was lost, the partition began. When
it heals A retries the same `msg_id`; B's dedupe table answers `accepted
(duplicate)` and does not hand it to an agent again. If A's agent had meanwhile
re-sent with a new `msg_id` and the same `idempotency_key`, B returns the
original outcome instead of running it twice.
Sees: audit `attempts=N`, receiver log `DUPLICATE msg_id=...` at DEBUG,
counters in `a2a status`.

**F6. Two hosts claim the same node id.**
Case a, different keys (someone ran `a2a init --node lin-02` on a new machine):
the impostor fails authentication everywhere; peers log `AUTH_FAIL claimed
lin-02 with unknown key` and watchers alert after 3 occurrences. No messages
are exchanged with it.
Case b, same key (a cloned VM or disk image): peers see two incarnations
alternating within one probe interval, which a single daemon cannot produce.
They mark the node `DUPLICATE_IDENTITY`, stop serving its queued messages to
either copy (otherwise the two copies would split the node's mail between
them), keep accepting nothing new from it, and alert.
Sees: `DUPLICATE_IDENTITY lin-02: incarnations 7f.. and c2.. from
198.51.100.4 and 192.0.2.9`. Action: rotate the real host's keys (roster
change), destroy the clone.

**F7. Clock skew.**
Does: dedupe never uses time. Deadlines are absolute with a 120 s allowance.
Request authentication tolerates 15 minutes. Every probe measures the peer's
offset (peer `now` against the midpoint of the round trip). Over 60 s: warning.
Over 15 minutes: authentication fails, and the error returned is explicit,
`CLOCK_SKEW: your clock is 17m ahead of lin-01 (lin-01 time
2026-11-25T22:40:01Z)`. The sensitive-data holder refuses to redeem grants
while its own measured skew against a majority of peers exceeds 60 s (fail
closed).
Sees: `a2a fleet --clocks` shows offsets per node; alerts above thresholds.

**F8. Disk full on the sender.**
Does: before accepting `send`, the daemon checks free space. Below the soft
threshold (default 2 GiB or 5%), blob sends are refused; below the hard
threshold (500 MiB), all sends are refused with `DISK_LOW` (exit code 5).
Outbox, audit and receipts are written in one transaction, so a full disk
causes a clean error, never an unaudited or half-queued message. Already-queued
messages continue to be delivered and receipts are still recorded (they are
tiny; a 64 MiB reserve file is released for this if needed).
Sees: `DISK_LOW` in `a2a status`, in the log, and in every probe response, so
observers alert even if the host's own alerting is broken.

**F9. Sensitive-data host offline when approval is granted.**
Does: the grant waits in the approver's outbox and is also given to the
requester; it reaches S whichever path comes first. The window does not move.
If S returns before `not_after`, R redeems normally; if after, EXPIRED.
Sees: on approver and requester, `a2a approvals` shows `APPROVED, holder
unreachable since 13:10, window closes 17:10`. If it expires: `EXPIRED
unredeemed` on all three, with the times.

**F10. A host loses its network path and still reports "ok" (the silent host).**
Does: observers stop hearing it; it becomes `SILENT` after 10 intervals; a
watcher alerts. Its own `a2a health` exits non-zero once no peer has confirmed
contact within the threshold. Messages for it queue at senders until deadline.
Sees: watcher alert `SILENT http-01: last heartbeat 22:05 (seen by lin-01,
coord-a)`. On the host itself: `isolated: no peer contact for 2h13m`.

**F11. The peer's agent is slow, loops, or is not running.**
Does: nothing on the transport changes. The envelope is `ACCEPTED` by the
peer's daemon. If no agent `ack`s it by the deadline it becomes `UNPROCESSED`
on the sender. No connection is held open waiting for a model.
Sees: `ACCEPTED, not processed` in `a2a status`, then `UNPROCESSED` at
deadline; `oldest_pending_age_s` rising in the peer's probe responses.

**F12. Disk full on the receiver.**
Does: the receiver answers `retry_after` for envelopes it cannot commit and
refuses blob transfers. Senders back off. Nothing is acknowledged that was not
committed.
Sees: `DISK_LOW` in the receiver's probe response; growing `WAITING` queues on
senders.

**F13. Roster fork.**
Does: a node that sees two valid rosters with the same `seq` keeps its current
one, refuses both, and reports `ROSTER_FORK` in every probe response.
Sees: ALERT on every watcher. Action: root-signed roster with higher `seq`.

**F14. Stolen node key.**
Does: see 6.4. Detection via duplicate incarnations or unexpected source
addresses. Response: a roster marking the node `revoked`; peers then drop
everything queued for it.
Sees: `DUPLICATE_IDENTITY` or the operator's own discovery; after revocation,
`REJECTED: sender revoked` for any further attempts.

**F15. The human workstation sleeps overnight.**
Does: messages for it queue at senders until their deadline. Its roster
`presence: business-hours` turns its overnight `SILENT` into `EXPECTED_AWAY`,
so no alert. It is not the only watcher, so watching continues.
Sees: nothing at night; on wake, it syncs and the queues drain.

**F16. Message addressed to a removed node.**
Does: once a roster removes a node, `send` to it fails with `UNKNOWN_PEER`,
and queued messages for it go to `FAILED_UNDELIVERED` with reason `removed`.
Sees: those failures in the next digest.

**F17. Version skew during rollout.**
Does: nodes accept envelope `v` and `v-1`. A feature that needs new kinds is
used only toward peers whose probe-reported version supports it. The roster's
`min_protocol` is raised only after every node reports the new version.
Sees: `a2a fleet --versions`.

**F18. Corrupted blob.**
Does: per-chunk authentication fails at the bad chunk; the chunk is refetched.
A final SHA-256 mismatch discards the partial and restarts; after 3 failures
the message is `REJECTED: blob integrity` and the sender is told.
Sees: `BLOB_INTEGRITY` in both logs.

**F19. TLS-intercepting proxy in front of the outbound-HTTP-only host.**
Does: the pinned TLS handshake fails (the proxy presents its own certificate).
The host reports `TLS_PIN_MISMATCH` instead of falling back silently.
Sees: that error; then decision D7.

**F20. Probe succeeds but sync fails (e.g. a proxy allows small GETs but blocks large POSTs).**
Does: liveness says `UP`, messaging shows a growing queue with transport
errors. The two are reported separately, so the mismatch is visible.
Sees: `UP` with `oldest_pending_age_s` rising and `SYNC_ERROR` in the log of
the sending side.

**F21. The sensitive-data host is down for a week (Round 2, C11).**
Does: access requests queue at each requester with a 7-day envelope
deadline; each requester's local `access` table records them as
`WAITING_FOR_HOLDER`; a daily `access.pending` notice reaches the requesting
agent; per-holder queue cap of 50; approval TTL starts only when the holder
accepts. Ordinary messaging between all other hosts is unaffected. After 7
days without the holder, requests fail as `FAILED_UNDELIVERED` with reason
`holder unreachable`, visibly.
Sees: holder `SILENT` raised by its `alarm_owner`; on any requester,
`a2a access status` showing "pending, not lost" with the holder's last-seen
time; after the deadline, the failures in the digest (5.5). Details: 10.9.

**F22. A no-daemon host stops running its scheduled task (Round 2, C1).**
Does: the host's observers stop receiving its heartbeats; liveness
thresholds derived from `cadence_s` make it `SILENT` after 6 x cadence (30 min
at a 5-minute cadence); messages for it wait until their deadlines. Nothing
on the host can raise this itself, because nothing is running.
Sees: `SILENT tr-01 (scheduled 5m): last run 10:05` from its `alarm_owner`;
on the host, `a2a status` shows `last_run` and the Task Scheduler history
shows why the task stopped.

---

## 13. Portability and rollout

### 13.1 Packaging

| OS | Artefact | Service | Data dir |
|----|----------|---------|----------|
| Linux amd64/arm64 | static binary, `.tar.gz`, optional `.deb`/`.rpm` | systemd unit (`a2a service install`) | `/var/lib/a2a` |
| macOS arm64/amd64 | signed and notarised binary, `.tar.gz` | launchd daemon or agent plist | `/Library/Application Support/a2a` |
| Windows amd64 | `a2a.exe`, zip (optionally MSI later) | Windows service via the service control manager | `%ProgramData%\a2a` |
| Windows amd64, no-daemon (Round 2, C1) | same `a2a.exe`, per-user | none; Task Scheduler task under the user account (`a2a schedule install`) | `%LOCALAPPDATA%\a2a` |

(Round 2, C1.) No-daemon mode is not Windows-specific: the same
`a2a schedule install` creates a cron entry on Linux or a user launchd agent
on macOS. In no-daemon mode keys are protected by the user profile's ACL
rather than a service account; anyone who can log in as that user can use
the node key. That is the accepted cost of not installing a service.

- `a2a service install` writes the right unit/plist/service and, on Windows,
  an inbound firewall rule only if the node is configured to listen.
- File permissions: Unix mode 0600 on keys; Windows ACL restricting keys to
  the service account. `run/api.token` is readable by the group/users that run
  agents.
- All paths are handled with the OS path library; no shell-outs; no symlinks
  required; SQLite in WAL mode works on all three.
- Release artefacts carry SHA-256 sums and a signature by a release key
  authorised by root. Nodes verify but **never auto-install** (13.3).

Agent runtimes:

| Runtime | What is installed beyond the binary |
|---------|-------------------------------------|
| Claude Code, Codex (MCP) | One MCP config entry pointing at `a2a mcp`. |
| In-house Python runtime 1 and 2 | `a2a_client.py` (stdlib only) plus one skill manifest per runtime. |
| Shell / anything else | Nothing; the CLI or the local HTTP API. |
| Human workstation | The binary; the human uses the CLI (and is where `a2a approve` runs if the human is an approver). |

### 13.2 What "adoptable by an agent that is not ours" means

A foreign agent needs only: the ability to run a command or make an HTTP
request to localhost, and read access to `run/api.token`. The envelope and
local API are documented in a short spec derived from sections 3 and 2.3.

### 13.3 Rollout: never two hosts at risk

Rules:

1. One host changes at a time. A host's change is "done" only when (a) at
   least two observers report it `UP` for 24 hours, (b) a canary round trip
   (send, accepted, processed, outcome) with two peers passes, and (c) `a2a
   fleet` shows no new `??` or `--` cells involving it.
2. The roster's `rollout.slot` names the one host currently allowed to change.
   `a2a upgrade` and `a2a config apply --dangerous` refuse to run on any other
   host. The slot moves only by a new roster version, so it is serialised by
   the single roster signer.
3. Coordinators are never in the slot at the same time, and a host is never
   upgraded while one of its observers is in the slot.
4. Protocol changes are additive; `min_protocol` is raised only after the
   whole fleet runs the new version (F17).

Initial order for the 11 hosts (roles, not names):

| Step | Host | Why this position |
|------|------|-------------------|
| 0 | (offline) | Generate root key; write and sign roster v1 by hand. |
| 1 | Most reachable Linux host (accepts inbound from most peers) | Becomes coordinator A. First listener. |
| 2 | Human workstation | Observes everything; watcher; the human can test by hand. |
| 3 | Second well-reachable host on a different network | Becomes coordinator B; first real one-way pairs appear. |
| 4 | One macOS host | Surface macOS packaging issues early, on a host that is not critical. |
| 5 | One Windows host | Same for Windows. |
| 6 | First NAT-only host | First `I_DIAL`/`THEY_DIAL` pairs in production. |
| 7 | The outbound-HTTP-only host | Exercises proxy and heartbeat-only liveness. |
| 8 | Claude Code host (MCP) | First non-Python agent adapter. |
| 9 | Codex host (MCP) | |
| 10 | Python runtime host 1, then 11: host 2 | Skills. |
| 12 | Read-only replica host | Ordinary node; no sensitive adapter (D9). |
| 13 | System-of-record host | Last, after messaging has run stably for at least a week; approval feature switched on as its own separate step afterwards. |

(The exact host-to-step mapping depends on which physical hosts fill each
role; the principle is: reachable before unreachable, non-critical before
critical, one new OS or adapter type per step.)

(Round 2, C4 and C1; supersedes the order of steps 4 to 13 above.) Revised
order after step 6, so that gated access arrives early without putting two
critical hosts at risk together:

| Step | Host | Note |
|------|------|------|
| 1, 2, 3 | Listener, workstation, coordinator B | As above. If the workstation is one of the Windows hosts that may not run a service, it joins in no-daemon mode. |
| 4 | First NAT-only host (old step 6) | Ends slice 1 (with steps 1 and 2). |
| 5 | System-of-record host, **holder-only mode** | Only after the slice 1 hosts have met the gate (13.3 rule 1) for 7 days. Holder-only mode: the node accepts only `access.*` kinds and receipts and rejects everything else, so the sensitive host carries no general traffic. |
| 6 | One macOS host | |
| 7 | One Windows host (service), then the Windows treasury host (no-daemon, `receive_only`) | Two separate steps. |
| 8 | Outbound-HTTP-only host | |
| 9, 10 | Claude Code host, Codex host | |
| 11, 12 | Python runtime hosts | |
| 13 | Read-only replica | Ordinary node; never serves sensitive data (D9). |
| 14 | System-of-record host leaves holder-only mode | Separate step, after blobs exist, if general traffic is wanted there at all. |

### 13.4 Upgrades later

A coordinator announcement says "version X available, sha256 ..., order:
...". The operator moves `rollout.slot` host by host. Standby coordinator before
primary. The system-of-record host last.

---

## 14. Smallest useful first slice, tests, and refusals

### 14.1 First slice

Goal: replace the human copying text between machines, for three hosts, in
both directions, including one host that cannot accept inbound.

In:

- `a2a` binary for Linux, Windows and macOS: daemon, CLI, `a2a mcp` shim.
- Keys, roster v1 signed by the root key by hand (no coordinator role yet).
- Envelope with signature and payload encryption; inline payloads up to
  256 KiB (enough for most "knowledge" text).
- `/v1/sync` with push and poll, pair modes, UNROUTABLE refusal.
- Outbox/inbox/dedupe/idempotency in SQLite; receipts `accepted`, `processed`,
  `outcome`; audit table and log.
- Probe, heartbeat, witness tables, `a2a fleet`, `a2a health`.
- MCP tools `a2a_send`, `a2a_inbox`, `a2a_ack`, `a2a_complete`, `a2a_status`,
  `a2a_wait`, `a2a_peers`.
- Deployed to steps 1, 2 and 6 of the rollout (a listener, the workstation, a
  NAT-only host).

Out of the first slice: blobs, coordinators and announcements, discussions,
approvals, Python skill (the CLI covers the Python runtimes until then),
rollout slot enforcement.

Slice 2: blobs, Python client, coordinators/announcements/roster gossip.
Slice 3: discussions. Slice 4: approvals, only after slices 1 to 3 have run on
the whole fleet.

(Round 2, C9.) Slice 1 by role: rollout step 1 is **the listener** (the most
reachable Linux host, later coordinator A); step 2 is **the human
workstation**; step 6 (step 4 in the revised order of 13.3) is **the first
NAT-only host**. Confirmed: slice 1 includes **neither the read-only replica
nor the sensitive-data host**. If the workstation is one of the Windows hosts
that may not run a service, slice 1 also includes no-daemon mode (2.5).

(Round 2, C4; supersedes the slice order above.) Approval moves from slice 4
to slice 2:

- **Slice 1:** messaging, as listed above. Unchanged.
- **Slice 2: approvals.** Built in parallel with slice 1 by whoever is not
  working on the transport; it uses only envelopes and receipts, which slice
  1 already has, and its own code (holder ledger, query templates, approve CLI,
  approver keys, `access_status`). Tested first against a stand-in holder
  with a synthetic dataset on the test bench. Goes live on the real holder,
  in holder-only mode, as soon as the slice 1 hosts have met the 7-day gate.
  Results limited to inline size (256 KiB) until blobs exist; templates must
  set `max_rows` low enough to fit, which also suits a first cautious use.
- **Slice 3:** blobs, Python client, coordinators/announcements/roster
  gossip.
- **Slice 4:** discussions.

Why this does not block messaging and why it is safe early: approval is an
application on top of the transport, not a change to it, so the two streams
of work touch different code. Its failure mode is closed: if anything is
wrong, no grant validates and no data is released; an early bug costs
availability of access, not confidentiality. The controls that protect the
data (single ledger, templates instead of SQL, approver keys unreachable by
agents, scope hash, holder-only mode) are local to the holder and testable in
isolation. And gated access is the reason that host is in the fleet; leaving
it for last would leave the human copying sensitive results by hand, which is
less controlled than this design. What it does cost: the sensitive host joins
a young system. Holder-only mode and the 7-day gate are what make that
acceptable; if the operator is not satisfied by them, keep slice 4 (D16).

### 14.2 Tests that prove each requirement

Test bench: three to five VMs (one per OS where possible), with host firewall
rules (nftables, pf, Windows Firewall) to create each reachability pattern;
plus an in-process network simulator for the deterministic cases.

| Req | Test |
|-----|------|
| R1 | For each pattern DUPLEX, I_DIAL, THEY_DIAL: 1000 messages each way between a pair; all accepted, none duplicated in any inbox, order of `msg_id` arrivals irrelevant. Includes a host with no listener at all. |
| R1/R2 | NO_PATH declared: `send` exits 3 with the documented text within 1 s; no outbox row; audit row `UNROUTABLE`. NO_PATH measured: message `WAITING_PATH`, delivered when the firewall rule is lifted, `FAILED_UNDELIVERED` at deadline if not. |
| R2 | Packet capture on a third host on the same network during all R1 tests: zero A2A traffic involving it. Code review check: no code path forwards an envelope whose `to` is not the local node. |
| R3 | 1 GiB blob, kill the receiver at 30%, 60%, 90%: transfer resumes from the committed offset; final hash matches; message not `AVAILABLE` until then. Flip one byte in a chunk on the wire (test proxy): detected at that chunk. |
| R4 | Every transition of 10.3 with valid and invalid actors; second redeem rejected; redeem with different scope impossible (scope not in redeem); approval by a node key rejected; approval by an approver not listed for the dataset rejected; self-approval rejected; redeem after `not_after` rejected; holder offline during approval then back before/after window. |
| R5 | For 100 random messages, the sender's audit row contains receiver-signed receipts that verify, and joins with the receiver's row on `msg_id`; `final_state` is correct for each injected failure type. |
| R6 | Roster v2 dropped by hand on one host with both coordinators stopped: every other host has it within 5 poll intervals (with D2 allowed). Roster signed by standby (not signer): rejected everywhere. Two different v3s: `ROSTER_FORK` on every node, both refused. |
| R7 | Convene 3 participants; one participant's agent is stopped; discussion closes at `closes_at` with the other two positions; convener receives conclusion; packet capture shows no post traffic through the convener. |
| R8 | The whole R1 suite runs with each of the three OSes in each role. MCP client test with a scripted MCP client; Python client test; shell test using only `a2a` and `jq`. |
| Liveness | Cut a host's network while its scheduler keeps running: watcher alert within 10 min; host's own `a2a health` non-zero within threshold. Clone a VM: `DUPLICATE_IDENTITY` within 2 intervals. |
| Transport indifference | Peer agent that never calls `ack`, and one that sleeps for 10 minutes inside `ack`: sender's transport state is `ACCEPTED` within one round trip; no connection stays open longer than the sync timeout. |
| Rollout | `a2a upgrade` on a host not in `rollout.slot` refuses. |
| No-daemon (C1) | Workstation VM with no service, task every 5 min: 1000 messages each way delivered, none duplicated; two overlapping runs, the second exits at once; disable the task: `alarm_owner` raises `SILENT` within 6 x cadence. |
| Undialable observers (C2) | Block outbound on the HTTP-only test host while its daemon runs: `alarm_owner` raises `SILENT` with the "cannot distinguish" wording within threshold; the host's `a2a health` is non-zero and its log names the dial error; stop the `alarm_owner` too: the next observer raises. |
| Reach (C6) | `reach` answers in under 50 ms without network; `--probe-now` returns within 5 s; measured NO_PATH `send` returns `WAITING_PATH` with evidence; `--require-path` returns exit 3 and queues nothing. |
| Audit trace (C8) | Fan-out to 10 receivers with each failure type injected: every row's state matches; with all receivers unreachable afterwards, layer 1 still gives the same answer. |
| Blob sharing and rotation (C5) | B shares A's blob with C including `origin_proof`, verified by C while A is offline; rotate B's key mid-transfer: transfer completes without restarting; stored blobs on B readable after rotation. |
| Same-operator approval (C4) | Agent-originated with same operator: granted, flagged, review notice sent; human-originated self-approval: `SELF_APPROVAL`; `dual_control` with one signature: rejected. |
| Holder down (C11) | Holder down 6 days: requests delivered on return with fresh TTL; 8 days: `FAILED_UNDELIVERED` with reason; daily `access.pending` notices seen; 51st request returns `HOLDER_QUEUE_FULL`. |
| Root recovery (C3) | Attacker-simulated root publishes `seq` 10^9; recovery-signed roster with lower `seq` wins everywhere; old root rejected after; root-added approver not active on holder without local confirmation. |

### 14.3 What I would refuse to build

- Any relay that is not an explicit, root-signed, per-pair exception visible in
  the roster and in every audit row (D1-C). In particular: no automatic
  fallback to a relay "when the direct path fails".
- Forwarding of discussion posts through the convener.
- A remote "ask the model and wait" call, synchronous RPC to an agent, or any
  transport timeout tied to an agent's reasoning.
- An `approve` tool in any agent-facing adapter; standing, blanket or
  multi-use approvals; free-form SQL against the sensitive database; auto-
  approve rules.
- A central audit server, central registry or dashboard that the fleet depends
  on. (A dashboard that reads `a2a fleet` output is fine; it is not the source
  of truth.)
- Fleet-wide automatic upgrades or simultaneous configuration pushes.
- Global message ordering, distributed consensus, or "exactly-once
  processing" claims.
- Self-signed key rotation (unless the operator explicitly chooses D6-B).
- NAT hole punching in the first three slices.

---

## 15. Decision register: where requirements fight

Each decision has a recommended default. "Consequence" is what the operator
lives with.

**D1. Any-to-any (R1) versus no relay (R2), for pairs where neither host can
accept inbound.**
These cannot both be satisfied. Options:

- **A. Refuse (recommended default).** Such pairs cannot exchange messages.
  `send` fails fast with UNROUTABLE; the pair shows `--` in the matrix and in
  every roster announcement. Consequence: R1 is met only for pairs where at
  least one side accepts inbound. Agents on such pairs must use a third host
  *at the application level* (agent on C receives from A and decides itself to
  send something to B), which is visible, accountable work by C, not
  transport forwarding.
- **B. Fix the network for that pair.** Give one of the two hosts an inbound
  path: a port forward on its router, a firewall rule, or a direct VPN link
  between those two hosts with relay fallback disabled. Consequence: changes
  outside this design, one per pair; the pair becomes `I_DIAL`/`THEY_DIAL` and
  needs nothing special. Not possible for the outbound-HTTP-only host.
- **C. Declared relay exception.** The root signs a roster entry
  `{ pair: [http-01, ws-01], via: lin-01, reason, expires }`. Envelopes remain
  signed by the sender and encrypted to the receiver, so the relay sees only
  metadata (who, when, size). Every such message is marked `RELAYED via
  lin-01` in both audit trails and in `a2a status`. Consequence: R2 is
  knowingly broken for that pair; the relay host becomes a dependency for that
  pair (if it is down, they cannot talk) and learns their traffic metadata.
- **D. NAT traversal (hole punching) with a coordinator as rendezvous.**
  Consequence: data flows directly when it works, but setup depends on a
  coordinator being up, it fails for symmetric NAT and for proxy-only hosts,
  and it is hard to inspect. Not before slice 4.

**D2. Spreading signed fleet documents (roster, announcements) through peers
versus strict "only author and addressee".**

- **A. Allow piggyback for signed fleet documents only (recommended).**
  Consequence: a host that cannot reach either coordinator still gets roster
  updates within a few poll intervals of any reachable peer having them. Peers
  act as couriers for public, signed documents; they cannot alter them.
- **B. Strict.** Only coordinator-to-node or by hand. Consequence: hosts with
  no path to a coordinator (or while both coordinators are down) get updates
  only when someone copies the file by hand; a revocation of a stolen key may
  take hours to reach them.

**D3. Convening a discussion among participants who cannot all reach each
other.**

- **A. Refuse to convene** unless every participant pair has a path.
  Consequence: some subsets cannot be convened at all.
- **B. Convene as a partial mesh (recommended)**, with the path matrix in the
  convene message so each participant knows who cannot hear them; the scribe's
  conclusion notes it. Consequence: some participants argue without hearing
  each other; the convener must not forward between them.

**D4. One roster signer (no divergence) versus both coordinators able to sign
(availability of membership changes).**

- **A. Single designated signer plus offline root (recommended).**
  Consequence: if the signer is down, membership/keys cannot change until it
  returns or the root key holder signs a handover. Messaging unaffected.
- **B. Both may sign.** Consequence: two different versions can be published
  during a partition between the coordinators; nodes detect the fork and
  freeze, and the root must resolve it. Higher availability, worse failure.
- (Round 2, C3.) **C. Both must sign (2 of 2).** Rejected: no membership
  change is possible while either coordinator is down, which fails the
  operator's own requirement (7.7).
- (Round 2, C3.) **D. Root-pre-authorised succession.** The root signs, once,
  a standing token letting the standby sign when it wants to; if both
  coordinators sign the same `seq`, the designated signer's version wins
  automatically and revocations from both versions are kept. Consequence: no
  root use ever for routine outages, but a change the standby made during a
  split can be silently undone when the signer returns (except revocations).
  Recommended default stays A.

**D5. Liveness for hosts that cannot be probed.**
A host with no listener can only be observed through its own outbound
heartbeats; "down" and "outbound path broken" look identical from outside.

- **A. Accept and report both as SILENT (recommended).**
- **B. Place an observer on the same network** (any host on that LAN that can
  reach it). Consequence: one more listener and one more node to run.

**D6. Key rotation without the roster signer.**

- **A. Roster-only rotation (recommended).** Consequence: rotation waits for
  the signer or the root.
- **B. Self-signed rotation (old key signs new key, accepted provisionally).**
  Consequence: faster, but a thief with the old key can rotate the real host
  out of its own identity.

**D7. A host whose only outbound path is through a TLS-intercepting HTTP
proxy.**

- **A. Allow plain HTTP for that host (recommended if the proxy intercepts).**
  Identity still holds (signed requests and responses) and payloads are still
  end-to-end encrypted; the proxy sees metadata (who talks to whom, sizes,
  timing, message kinds). The roster marks the node `transport: http`.
- **B. Exclude that host** until a non-intercepting path exists.
- **C. Trust the proxy's CA for that host.** Consequence: the proxy sees the
  same metadata as in A and the design gains nothing; not recommended.

**D8. Operator readability versus encryption at rest.**
The brief wants state readable with ordinary tools; the payloads may be
sensitive.

- **A. Payloads encrypted in transit, stored in clear in each host's
  `state.db` (recommended for ordinary kinds),** sensitive kinds (`access.*`)
  kept encrypted at rest. Consequence: anyone with root on a host can read
  that host's messages; operator can inspect with `sqlite3`.
- **B. Everything encrypted at rest.** Consequence: inspection needs `a2a`
  commands and the node key.

**D9. The read-only replica holds a copy of the sensitive data.**
Single-use approval needs a single ledger. If the replica also served
sensitive reads, a grant could be redeemed on each, or the two would need
coordination.

- **A. Only the system-of-record host serves sensitive data (recommended).**
  Consequence: when it is down, sensitive reads are unavailable even though
  the replica is up.
- **B. Allow the replica to serve**, with the ledger on the primary consulted
  before release. Consequence: the replica depends on the primary for every
  sensitive read, which removes most of the point.

**D10. No self-approval versus a team too small to always have a second
person.** (Round 2, C4: superseded by D17; kept for the diff.)

- **A. Strict: approver must not be the operator of the requesting node
  (recommended).** Consequence: some requests wait for a second person.
- **B. Allow self-approval with mandatory reason, flagged in audit.**

**D11. Approval window when the holder is offline.**

- **A. Window fixed at approval time (recommended).** Consequence: if the
  holder is down for the whole window, the requester must ask again.
- **B. Window starts at first contact with the holder.** Consequence: an
  approval granted on Monday may be usable on Friday, after its context has
  changed.

**D12. Poll interval versus load and latency.**
Default 30 s. Shorter means faster one-way delivery and more requests (at 11
hosts, still small); longer means slower replies on one-way pairs. Long-poll
(4.2) can cut latency where no proxy interferes.

**D13. Who may convene discussions.**

- **A. Coordinators only (as briefed).** Consequence: no new discussions when
  both coordinators are down.
- **B. Any node allowed by a roster policy list.** Consequence: discussions
  continue to be possible during coordinator outages.

**D14. Recovery key (Round 2, C3).**

- **A. Create one, stored apart from the root (recommended).** Consequence:
  a compromised root is fixed by one signed file; one more secret to keep
  offline, ideally with a different custodian.
- **B. No recovery key.** Consequence: a compromised root means re-pinning
  trust by hand on every host, one at a time.

**D15. Which hosts run in no-daemon mode, and at what cadence (Round 2, C1).**

- **A. Only hosts where a service is not acceptable (the workstation and the
  treasury machine), every 5 minutes (recommended).** Consequence: round
  trips to them take up to 10 minutes; they cannot observe or watch others,
  so the watcher role moves from the workstation to another host.
- **B. Shorter cadence (1 minute).** Consequence: faster, but a scheduled
  task launching every minute on a human's workstation is visible and
  intrusive.

**D16. When approvals ship (Round 2, C4).**

- **A. Slice 2, holder-only mode, after a 7-day stability gate on slice 1
  (recommended).** Consequence: gated access arrives weeks earlier; the
  sensitive host joins a young system, constrained to `access.*` traffic.
- **B. Keep slice 4.** Consequence: the sensitive host joins only a mature
  system, and sensitive results keep being copied by hand until then.

**D17. Approval when the requester's operator is the only approver (Round 2,
C4; replaces D10).**

- **A. Rules of 10.8 (recommended):** agent-originated same-operator grants
  allowed, flagged, and reviewed after the fact by a named reviewer;
  human self-approval refused; `dual_control` datasets need two approvers.
  The operator must name the reviewer and decide which datasets are
  `dual_control`. Consequence: with no `dual_control` datasets, one person
  can release data to agents alone, but never unrecorded and never without a
  second person seeing it afterwards.
- **B. Mark every sensitive dataset `dual_control`.** Consequence: nothing is
  released without two people; requests wait when the second is absent.
- **C. Refuse every same-operator approval.** Consequence: with one person
  operating eight of eleven hosts, most requests can never be approved.

**D18. Meaning of "the treasury machine may only read" (Round 2, C1).**

- **A. `receive_only`: it may receive messages and reply to them, never
  originate (assumed in 2.5).**
- **B. Something else** (for example no network writes beyond fetching).
  The operator states it; the design adapts the node policy.

---

## Round 2 changes

Response to each review item. Section references are to this file.

### Accepted without change (the review's list)

- **ACCEPT** - Core decision, pair table, connection direction independent of
  message direction. No change.
- **ACCEPT** - One `POST /v1/sync` exchange carrying both directions. No
  change. (Two additive endpoints sit beside it: `GET /v1/audit/<msg_id>`
  for 5.7 and the blob key handover in 9.3.)
- **ACCEPT** - UNROUTABLE at send time and the root-signed relay exception.
  No change. (4.5 now also documents what `send` returns for measured
  NO_PATH, per C6.)
- **ACCEPT** - Hash-chained roster, one signer under an offline root, signed
  files carried by peers. No change to the model; a recovery key and holder
  confirmation of approver changes are added on top (C3).
- **ACCEPT** - Liveness by observers, mandatory heartbeats, task_beats. No
  change to the model; the observer rule is made precise for undialable
  hosts (C2).
- **ACCEPT** - Approval: single-use ledger, scope_hash, narrowing only, no
  standing approvals, result bound to grant. No change; the self-approval
  rule beside them is replaced (C4).
- **ACCEPT** - Packaging table and "adoptable by a foreign agent". No change
  except one added row for no-daemon Windows (C1).
- **ACCEPT** - Slice plan and refusals. Refusals unchanged. The slice order
  *is* changed, because C4 explicitly asked whether approval can move
  earlier and the answer is yes (14.1). Flagged here so the operator sees
  that an accepted item moved; if the operator prefers the original order,
  that is D16-B.

### Challenges

- **C1. ACCEPT.** No-daemon mode `a2a poll` via Task Scheduler (or cron /
  launchd), same state, keys and semantics: 2.5. Losses tabled there;
  scheduled peers in the pair table and liveness thresholds from
  `cadence_s`: 2.5. Packaging row: 13.1. Failure F22. Tests: 14.2.
  Decisions D15, D18.
- **C2. ACCEPT.** Who may observe an undialable host, what the operator sees
  when its daemon is healthy but its outbound path is broken, and the named
  `alarm_owner` who raises the alarm: 8.7, with 8.2 amended. Tests: 14.2.
- **C3. ACCEPT.** Procedures P1 (signer lost), P2 (root compromised), P3
  (same `seq` twice): 7.7. Argument for one signer plus root over 2-of-2:
  7.7. Recovery key: 6.1, 7.1, 7.2 rule 5. Local approver confirmation on the
  holder: 7.2 rule 6. Options D4-C and D4-D, new D14.
- **C4. ACCEPT.** Same-operator approval: refuse outright only for human
  self-approval; agent-originated same-operator grants allowed but flagged
  and reviewed by a named second person; two approvers for `dual_control`
  datasets; time delay rejected as a control because it adds no second
  person: 10.8, 10.5 amended, D17 replaces D10. Second half: position taken,
  approval moves to slice 2, built in parallel, live in holder-only mode
  after a 7-day gate: 14.1, 13.3, D16.
- **C5. ACCEPT.** Encryption to the receiver is transport-only with a
  per-transfer key handed over at transfer time; stored blobs are never
  under a peer key: 9.3 amended, envelope table amended (3). Third-party
  access by re-sharing with optional `origin_proof`, or by asking the origin:
  9.3.1. Key rotation: stored blobs neither re-encrypted, re-fetched nor
  lost: 9.3.2.
- **C6. ACCEPT.** Default deadline for measured NO_PATH is 24 h; `send`
  returns `WAITING_PATH` with evidence, or fails fast with `--require-path`:
  4.5. New `reach` verb with evidence age and optional live probe: 4.7, 2.3.
- **C7. ACCEPT.** Load table and the order in which things stop being
  reasonable (probing and the matrix at about 25 to 30 hosts first): 4.8.
  Nothing changes at 16.
- **C8. ACCEPT.** `a2a audit trace --corr ... [--verify-remote]`, answered
  from the sender's signed receipts and optionally cross-checked against each
  dialable receiver, with output shape and exit codes: 5.7.
- **C9. ACCEPT.** Restated by role (listener, workstation, NAT-only);
  confirmed that slice 1 includes neither the read-only replica nor the
  sensitive-data host: 14.1.
- **C10. ACCEPT.** One line: capability discovery is deliberately out of
  scope: 2.4.
- **C11. ACCEPT.** Holder down for a week: 7-day deadline for access
  requests, TTL starting at holder acceptance, requester-side
  `WAITING_FOR_HOLDER` state, `access_status`, daily pending notices, queue
  cap: 10.9, F21, 2.3.

### Decisions changed in this round

- D4: options C (2-of-2, rejected) and D (pre-authorised succession) added;
  recommendation unchanged (A).
- D10: superseded by D17.
- New D14 (recovery key), D15 (no-daemon hosts and cadence), D16 (approvals
  in slice 2), D17 (same-operator approval rules), D18 (meaning of
  "may only read").
- Slice order: approvals moved from slice 4 to slice 2; blobs and
  coordinators to slice 3; discussions to slice 4.
- Rollout order: system-of-record host moves from last to step 5 in
  holder-only mode; it leaves holder-only mode as a separate last step.
- Blob encryption: per-transfer key, wrap delivered at transfer time instead
  of inside the envelope.
- Observers of undialable hosts: heartbeat to all listed observers; one
  named `alarm_owner`.
- Access requests: default deadline 7 days instead of 24 hours.
