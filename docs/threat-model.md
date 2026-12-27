# Threat model

Status: advisory. `docs/SPEC.md` is normative; where this file and the SPEC disagree,
the SPEC wins. This file is inside the drift discipline: every claim below is checked against
the SPEC and the code, and a mismatch is recorded in `docs/spec-drift.md` exactly as a SPEC
mismatch would be. A security document that drifts is worse than a README that drifts. This file exists because the SPEC states its security properties one at a
time, in eleven sections, and an operator deciding whether to trust A2A should not have to
assemble them.

## 1. Trust boundary

| Component | Trusted? | What that means |
|---|---|---|
| The host, its kernel and its root account | Yes | A host whose root is compromised is not defended against. It can read plaintext, mint messages as that node, and rewrite the store. |
| The local OS account running the daemon | Yes | Same reason: it owns the keys and the data directory. |
| The agent runtime and its model | Yes, for its own output | A2A authenticates *that* an agent sent something, never *whether it should have*. |
| The local bearer token holder | Scoped, not trusted | A bearer is scoped to one principal; it authorises API calls, not identity claims (SPEC 3). |
| A peer node's software | No | Any node holding a valid roster may be compromised; the protocol is built so that one compromised peer cannot forge another's messages, rewrite the roster, or replay traffic. |
| The network | No | Treated as fully hostile: able to read, modify, drop, delay and replay. |
| The optional hub, when relay is enabled | No, for plaintext | It stores sealed envelopes and returns the same bytes. It is not given a key that opens them. While relay is off there is no hub, and the no-relay guarantees hold. |
| The operator | Explicitly | The operator can read plaintext at rest. A2A does not defend the data against whoever runs the machines (README, Security posture). |
| The optional public gateway, when explicitly enabled | Only for its narrow public contract | Off by default. When enabled it is a separate listener with its own caller keys, replay store, audit stream, admission limits, and dedicated gateway agent identity. It authenticates external callers and submits only authorized ordinary text as its own enrolled gateway agent; it does not expose local administration, inbox, roster, or credential operations, and the destination sees the gateway agent, not the external caller, in baseline. |

## 2. Adversaries

- **A1 - passive network.** Reads every byte on the wire. Wants message content, and the
  who-talks-to-whom graph.
- **A2 - active network.** A1 plus the ability to modify, inject, drop, delay and replay.
- **A3 - compromised peer.** Holds a valid roster and its own private keys. Wants to
  impersonate another node, get a forged roster accepted, or exhaust the receiver.
- **A4 - local non-root user.** Can execute code on a host but not as the daemon's user.
  Wants the keys, the store, or the local API.
- **A5 - root or physical access.** Can do anything on one host.
- **A6 - authorised reader.** An agent or operator allowed to read plaintext, or a
  credential holder (coordinator key, approver key).
- **A7 - supply chain.** A dependency, a build host, or a published artefact is subverted.
- **A8 - external public gateway caller.** Holds or steals a registered caller key, probes destinations, replays or mutates requests, floods the public endpoint, or spoofs proxy/forwarding headers. Protected only while the public gateway is explicitly enabled and its deployment controls hold.

## 3. The matrix

Each row names the defence and where it lives. "Residual" is what still gets through.

### 3.1 Message authenticity and integrity (A1, A2, A3)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| A peer sends an envelope claiming to be another node | Envelope is signed with the sender's Ed25519 key; the verifying public key comes from the signed roster, not from the message | A compromised peer can send *as itself*; it cannot send as another node | SPEC 1, 5; `internal/envelope` |
| Message content is altered in transit | Signature covers the RFC 8785 canonical form of every field except `sig`; the canonicaliser refuses duplicate members, case-aliased members and unknown members, so the parser and the verifier cannot disagree about what was signed | None known | SPEC 5; `internal/jcs`, `internal/envelope.Parse` |
| An envelope body is swapped while keeping a valid signature | `payload_hash` is inside the signed document and is checked against the decrypted payload | None known | SPEC 5 |
| A request or response is replayed | `A2A-Auth` header carries node, key, ts, nonce, body hash, target node and an Ed25519 signature; ts tolerance 15 min, nonces remembered 30 min | A replay inside the 30-minute window from a host whose clock is skewed; the nonce cache bounds this | SPEC 3 |
| A message is replayed after delivery | Dedupe on (`from`, `msg_id`) until `deadline` + 120 s + 1 day; a redelivered id gets its first answer again | A replay after the dedupe window expires; the deadline makes this bounded in practice | SPEC 5 |
| The same operation is executed twice | `idempotency_key` bound to plaintext, blobs, recipient and kind; a repeat with the same binding returns the original `msg_id`; a repeat with a different binding is refused with `409` | A sender that does not set a key gets no protection, by design | SPEC 5 |
| A `msg_id` that is not the UUIDv7 the dedupe table assumes | Refused on the receive path (`VerifyRaw`), so a peer cannot collide its own ids and have a legitimate message swallowed | None known | `internal/ids.ValidateUUIDv7` |
| A replayed request is accepted because the daemon restarted in between | The nonce set is durable: `state/nonces` is loaded at start-up and pruned in memory and on disk together. The daemon uses `NewDurableVerifier`; the in-memory `NewVerifier` exists for tests and tools, not for a running node | A restart re-opens nothing. The window stays the `ts` tolerance, 15 min | SPEC 3; `internal/auth`; `daemon.go` (NewDurableVerifier) |
| The wall clock is stepped backwards so an expired window reopens | `state/nonces.floor` holds the highest time this node has observed, and verification uses the later of the wall clock and the floor; an unreadable floor is an error, never a fresh start | An attacker who can write the state directory can reset the floor, but that attacker already holds the keys | `internal/auth` (floor); `batch5_floor_test.go` |
| A rostered peer delivers to a node it "should not be allowed to" | There is no delivery-authorisation matrix to bypass: the roster is the complete peer set, and every rostered node may address every other. What the receiver does enforce is that `from` is a rostered node, `from_agent` is one of that node's agents, the signature verifies against that agent's pinned key, and a host key is not sufficient once an agent key is pinned | A compromised peer can send to any node in the roster, as itself, for as long as it stays in the roster. Pair modes (`DUPLEX`, `I_DIAL`, `THEY_DIAL`) describe who can reach whom, not who may write to whom | SPEC 2, 4; `daemon/sync.go` (unknown_sender, unknown_agent, host_key_not_sufficient_for_agent) |
| Identity is asserted by the transport, not the message | TLS identifies the hop by SPKI pin; the envelope identifies the sender. A mis-pinned or missing certificate fails the dial, it does not silently fall back | None known | SPEC 1, 3; `internal/roster` |

### 3.2 Confidentiality (A1, A2)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| Payload read on the wire | Encrypted to the receiver's X25519 key: ECDH, HKDF-SHA256, AES-256-GCM | Traffic analysis: message timing, size and peer identity stay visible | SPEC 1, 5; `internal/envelope.Seal` |
| TLS is stripped or replaced by a MITM | Callers pin the peer's SPKI hash, taken from the signed roster, not from the presented chain | A host that is already compromised can substitute its own pin only by rewriting the roster, which needs two signatures (3.3) | SPEC 1, 3 |
| An old payload is decrypted later from a stolen key | None: there is no ephemeral key agreement, so a stolen X25519 private key decrypts every payload ever sent to that node | **No forward secrecy.** Accepted: an always-online daemon cannot ratchet without a session store, and the SPEC does not claim it | SPEC 1, 5 |
| A blob is read on the wire | Per-transfer key, sealed to the receiver's current X25519 key at session start; ChaCha20-Poly1305 per 1 MiB chunk | Same traffic analysis; same lack of forward secrecy | SPEC 6; `internal/blob`, `blobpush.go` |
| A blob transfer is resumed after the receiver rotated its key | The partial holds plaintext and an offset, never ciphertext, and every push session re-seals a fresh transfer key to the receiver's key *as the sender currently knows it*. A sender that has not yet learned the new key fails to unwrap; the push is refused and the offset is kept | The transfer stalls until the roster carries the new key - it is neither lost nor mis-decrypted. A sender that never learns it retries until the deadline | SPEC 6; `blobpush.go`; `internal/blob` |
| A third party needs a stored blob later | The per-transfer key can be handed over separately, so the store does not have to be opened | Whoever receives that key reads the file | SPEC 6 |

### 3.3 Roster integrity - the trust anchor (A2, A3, A6)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| A forged roster adds a node or replaces a key | Acceptance needs two signatures from distinct keys of the captain/mate/recovery set; every node pins the coordinator key at install | Two colluding key holders can rewrite the fleet. They are the root of trust by construction | SPEC 2; `internal/roster.Verify` |
| A roster is rolled back to an older version | `seq` must be greater than the current one; `prev` must chain to the current version's hash | None known | SPEC 2 |
| Two different rosters claim the same `seq` | Hard stop: both are refused, the current roster is kept, `ROSTER_FORK` is logged and the node stops accepting roster changes until an operator acts | A fork is visible but needs a human to resolve: this is deliberate | SPEC 2; `internal/roster` |
| A v1 (single-signature) roster is used to bypass the two-signature rule | A node holding any v2 roster refuses v1 outright; a fresh node refuses it too; a v1 document carrying `epoch` or `recovery` is refused rather than read | A fleet that has never moved past v1 keeps the weaker rule, which is what a migration is | SPEC 2 |
| The Mate signs a roster while the Captain is actually alive | Failover signing refuses while the active host is `UP` or `STALE`; it must carry `signed_on`, `captain_last_seen` and `reason`, and an unmeasured note must end with ` [unverified: no daemon verdict]` | A partition that looks like a death for longer than the STALE window (180-600 s) lets the Mate sign; the epoch rule then forces a bump on return | SPEC 2; `docs/operations.md` |
| A retired key still verifies during the rotation window | A roster signed by a key being rotated away from is accepted for at most 24 hours from `key_rotation_start`, and refused after that. Retirement is performed by a signed roster, never by editing config | Those 24 hours are a live window: the old key still verifies a roster under rotation and still verifies stored history. If it leaked, the leak is usable exactly that long | SPEC 1, 2; `docs/architecture.md` (Key rotation); `roster/rotation.json` |
| The coordinator key leaks | Three-layer custody: captain online copy, passphrase-encrypted Mate copy loaded only by `roster sign --failover`, offline backup; leak runbook bumps the epoch and re-pins every node | **This is a single point of trust.** Threshold signing (t-of-n) would remove it and is not implemented. Judged not worth the operational cost for a fleet of this size | SPEC 1, 2; `docs/operations.md` (If the key has leaked) |

### 3.4 Availability and resource exhaustion (A2, A3)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| A peer opens many sessions | Listener admits at most 8 concurrent sessions; above that it answers `503` with `Retry-After` set to 5-30 s | A peer with many valid identities multiplies this | SPEC 3 |
| A peer holds a connection open | A session is bounded at 20 s, an idle connection is closed after 5 s, so nothing lives past 30 s | None known | SPEC 3 |
| A peer floods requests | Per-sender request budget (default 50 rps / 200 burst) | Budgets are per sender; a fleet-sized attacker multiplies them | `internal/daemon` (budget log line) |
| A peer sends a huge body or batch | Request body capped at 32 MiB, refused with `400` before it is read; first sync after restart capped at 64 envelopes or 1 MiB; steady state at 256 envelopes or 8 MiB | None known | SPEC 3 |
| A peer hammers a peer that was down | Backoff `random(0, min(300 s, 2 s x 2^n))`, reset per peer on success; first contact after start-up delayed by a random 0-30 s | The jitter is a mitigation against synchronised retries, not a guarantee | SPEC 3 |
| A peer never answers, so the sender waits forever | Every message carries a deadline (default 24 h, enforced at 1 s to 7 days at send time, never silently clamped); expiry is an explicit state | A long deadline is a long wait, by the sender's own choice | SPEC 5 |
| A transfer stalls mid-blob and nobody notices | `BLOB_WAITING` after 15 s without committed progress, carrying age and reason, logged on both sides, back to `ACCEPTED` when bytes move | An operator still has to read the log | SPEC 5 |
| The data directory is deleted or the disk is swapped | The daemon stops with `DATA_DIR_LOST` and refuses to re-create an empty store | Losing the disk loses the store; there is no remote replica | SPEC 5 |
| An attacker drives the disk full | Bounded by the deadline on every message and by the dedupe retention; blob storage is content-addressed, so repeated sends of the same file cost nothing | No quota per peer; a fleet-sized attacker with valid keys can still fill a disk | SPEC 5, 6 |

### 3.5 Local host (A4, A5, A6)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| Another local user reads keys or the store | The data directory is owned by the daemon's user; private keys are 0600 and never leave the host | Root, or anyone who can read that user's disk image, reads everything | SPEC 1; `docs/operations.md` (safe defaults) |
| Another local process calls the local API | Bound to loopback; every call needs a bearer scoped to one principal | Any process running as the daemon's user can read the bearer | SPEC 3; `docs/operations.md` |
| Someone reads the disk at rest | **Nothing in the application.** Payloads are written plaintext into the data directory, on a Keeper as on any other node - the Keeper role confers authority over a grant, it is not a mode the node runs in. The defence is the volume: D8 is met by encrypting the filesystem the data directory sits on (FileVault, LUKS, BitLocker, systemd-creds), and a node named Keeper is expected to run on one | **Whatever the volume gives you.** On an encrypted volume, a disk removed from the machine is unreadable; on an unencrypted one every payload is readable. This is the row that decides whether a stolen disk is an incident, so the requirement is stated as a deployment obligation and not as a code flag | SPEC 5 (At rest); README (Security posture); `internal/delegation` (Keeper is a grant field) |
| Someone reads the audit trail and rewrites it | Receipts are signed by the receiving node and stored verbatim; chained roster versions are content-addressed | A root attacker can delete a record; there is no external anchor or append-only store | SPEC 5 |
| An agent that is allowed to read plaintext leaks it | Nothing: authentication says who sent what, not what may be read | **Explicitly out of scope** (SECURITY.md). A2A carries references, not the data | SECURITY.md |

### 3.6 Supply chain (A7)

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| A dependency is subverted | Exactly two direct dependencies (`golang.org/x/crypto`, `golang.org/x/sys`), pinned by `go.sum`; no CGO, no database, no message broker | A compromise of `x/crypto` is a compromise of A2A | `go.mod` |
| The published binary differs from the source | Reproducible static build documented and CI-verified | Whoever builds it must still compare | `docs/operations.md`; CI |
| A protocol change breaks another implementation silently | The wire format is versioned (`v`, `roster_v`) and the SPEC is the contract; the english-only and CI gates keep the document honest | Nothing prevents a peer from implementing a different reading of an ambiguous clause. This is why SPEC/implementation mismatches are treated as bugs | `docs/SPEC.md`, `docs/spec-drift.md` |

### 3.7 Public gateway boundary (optional, default off)

The public gateway is an optional listener that stays off unless an explicit
`public_gateway` block passes validation. Its implementation is wired into the
daemon lifecycle; its presence is still not an approval to expose it, and the
deployment guide's enablement checklist and security sign-off gate apply.

| Threat | Defence | Residual | Evidence |
|---|---|---|---|
| Unauthenticated, malformed, replayed, or revoked public caller submits messaging | Per-caller Ed25519 signed request over TLS or a trusted reverse proxy; exact Host/Origin; bounded body; durable nonce replay store; registry reload with fail-closed staleness; strict JSON and closed schema; authorization before any native side effect | An unauthenticated scan remains visible metadata; a live stolen caller key works until revocation takes effect; content trust at the destination remains the destination's policy | SPEC 14; `internal/publicgateway`; `internal/daemon/public_gateway_listener_test.go`; `docs/public-gateway-deployment.md` |
| Public caller reaches local operator/admin, roster, keys, credentials, inbox, ack, or another agent's mailbox | A separate gateway listener and route contract serve only `/rpc`, `OPTIONS /rpc`, and the optional minimal Agent Card; all other paths return 404/405; the gateway uses a narrow text-submission capability rather than the local API | Same-process code compromise remains a host-compromise risk | SPEC 14; `internal/publicgateway/http_contract_test.go`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes` |
| Caller selects a host/operator/other local agent identity or destination | Caller identity derives only from the verified registry key; the dedicated gateway agent is fixed by configuration, non-operator, and must have its own enrolled key; destination allowlist and roster placement are enforced; no caller-supplied from/agent/principal field is honored | The destination trusts the gateway agent's native authority for messages admitted through the gateway; baseline does not claim external caller identity at the destination | SPEC 14; `internal/publicgateway/authorize.go`, `submission.go`; identity/submission tests; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` |
| Missing TLS, plaintext downgrade, spoofed forwarding headers, or directly reachable proxy backend | Gateway requires TLS 1.2+ or reverse-proxy mode with HTTPS assertion and trusted source CIDRs; plaintext is refused on the TLS port; untrusted forwarded identity headers are rejected; proxy backend bind must be loopback/private and the deployment guide requires a firewall reachability check | A compromised proxy or host can observe/modify traffic; a host firewall misconfiguration is an acceptance/deployment risk checked manually | SPEC 14; `internal/publicgateway/transport.go`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion`; deployment guide proxy drill |
| Oversized, high-rate, or concurrent gateway traffic starves direct messaging | Bounded headers/body/text/response, timeouts, connection cap, per-caller and global in-flight/rate/pending budgets, gateway queue share with direct reserve, prompt bounded 429/503 rejection, and per-request panic recovery | Application budgets do not replace upstream volumetric defense; soak/hostile load testing and infrastructure capacity remain operational gates | SPEC 14; `internal/publicgateway` admission/processor/queue tests; `TestGatewayQueueShareProtectsDirectSendOnNativeOutbox`; qualification report labels soak items structural/manual |
| Gateway secrets, payloads, or signatures leak through logs/audit/errors | Structured redacted gateway audit stream with closed schema and integrity chain; sanitized bounded API errors; accepted sends fail closed if decision audit is unavailable; auth failure aggregation is bounded | Authorized local operators can read audit metadata; a compromised host can read local state | SPEC 14; audit stream/processor tests; `TestAuditStreamProcessorAcceptedAndFailClosed`; `TestAuditStreamIntegrityAndPermissionsFailClosed`; `TestPublicGatewayAuditUnavailableFailsClosedBeforeOutbox` |
| Gateway failure, invalid config, bind conflict, or shutdown takes down direct service | Invalid enabled config, component failure, or bind failure disables only the gateway with a safe `unavailable` status/code; direct peer listener/local API/direct messaging continue; daemon shutdown gracefully stops only the gateway with a bounded timeout | Operators may not notice a non-listening gateway without monitoring; deployment guide includes alerting and health separation | SPEC 14; `TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging`; `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon` |
| Revoked caller retains access or queued rows are silently lost | Registry reload window is bounded (1–5 s), maximum staleness 30 s, stale/unreadable registry fails closed; revocation stops new admissions but documents that already queued rows are retained until explicit local operator action | Already accepted rows are not recalled by revocation; key validity and revocation timing depend on trusted local clock/filesystem | SPEC 14; registry/revocation tests; `TestPublicGatewayDisablementDrillRevokeRestore`; `TestPublicGatewayRegistryReloadFailureFailsClosedAndRecovers`; deployment guide revocation section |

## 4. Residual risks we accept

These are not gaps that were missed. They are the price of the shape in the README.

1. **No forward secrecy.** Payload and blob keys are derived against long-lived X25519 keys.
   A stolen private key decrypts history.
2. **A forwarder can misdescribe a request it forwards (slice 2).** In Case B a node
   hands an access request to the Keeper. The Keeper checks the request's provenance
   (the original envelope's signature, against the requester's roster key) but cannot
   check its content: the envelope is sealed to the forwarder, and the Keeper holds no
   key that opens it. A compromised forwarder can therefore forward a request that is
   not the one it received. Accepted because no check available to the Keeper closes it -
   the bytes that would prove the content are encrypted to somebody else - and because a
   compromised roster member already holds the keys to speak as itself. An operator who
   cannot accept it should have requesters address the Keeper directly. SPEC 7,
   appendix B.8, and the Case B section state it in the same words.
3. **The application does not encrypt its store.** Encryption at rest is a volume property:
   a node on an unencrypted filesystem writes readable payloads, and D8 is met by encrypting
   that filesystem. `access.*` (slice 2) will add in-application encryption on top.
3. **The operator can read everything.** This is not "encrypted against the admin"; the README
   says so in those words.
4. **The coordinator key is a single trust anchor**, mitigated by three-layer custody and a
   failover/epoch protocol, not eliminated.
5. **Traffic analysis is not addressed.** Peers, timing and sizes are visible to a passive
   observer.
6. **A compromised peer can send as itself, indefinitely**, until an operator removes it from
   the roster. There is no automatic detection of a peer that behaves badly.
7. **A roster fork stops the fleet and needs a human.** Fail-closed is chosen over automatic
   resolution.
8. **No per-peer storage quota.** A fleet-sized attacker with valid keys can fill a disk.
9. **On Windows the durability promise is weaker.** Windows has no call that flushes a
   directory, so a write there reports `journal-only`: a crash may undo the last rename even
   though the bytes reached the disk. The commit rule in SPEC 5 has no platform exception, and
   this is the gap between the rule and what Windows can deliver. `a2a doctor` reports it as a
   warning and does not refuse to run, because a journal-only platform is a fact about the OS,
   not a fault in the node. A deployment that needs the full promise must run on a platform
   that can sync a directory (Linux, macOS).
10. **Public gateway agent authority.** When the optional public gateway is enabled, an
    accepted external caller exercises the dedicated gateway agent's native sending authority
    to allowed destinations. The destination can verify the gateway agent identity but, in
    baseline, cannot verify the external caller identity; the caller principal is audit-only.
    The gateway agent must be dedicated and narrowly rostered, and the deployment guide must be
    followed.
11. **Stolen public caller key and revocation window.** A stolen caller key can be used until
    the caller registry change is reloaded and the configured revocation/staleness window
    elapses. Already accepted outbox rows are not recalled by revocation unless an operator
    explicitly inspects or purges them.
12. **Public gateway deployment misconfiguration.** Wildcard hosts/origins/proxies, a directly
    reachable reverse-proxy backend, weak caller key custody, or a compromised proxy or host
    can weaken the gateway boundary. The baseline refuses wildcard and unsafe configurations,
    but firewall/proxy reachability, OS account separation, certificate custody, and caller
    approval remain operator responsibilities.

## 5. Not defended, out of scope

- NAT traversal. A node that cannot be reached is a network problem.
- A relay, while `relay.enabled` is false (the default). SPEC 12 describes the optional hub. The no-relay guarantees apply only in the default.
- Forward secrecy. This design does not rotate keys in order to make old ciphertext unreadable, and it does not delete a payload after it is read. A holder of an old key can still open ciphertext sealed to that key, within the key's existing retention.
- Capability discovery, discussions, convening (SPEC 11).
- A host whose kernel, root account or agent runtime is compromised (SECURITY.md).
- A runtime adapter's own prompt or model behaviour.
- Storing raw secrets, credentials or private documents: A2A carries references.
- Traffic analysis resistance (padding, cover traffic, timing obfuscation).
- Post-quantum confidentiality. Ed25519 and X25519 are not PQ; no hybrid mode exists.

## 6. Where each defence is tested

| Defence | Test |
|---|---|
| Canonicalisation cannot disagree with the signature | `FuzzVerify` (property: verified implies the canonical form was signed *and* the parsed value matches); `internal/jcs` fuzz |
| Altered bytes are never accepted | `FuzzEnvelopeRoundTrip` bit-flips raw JSON, including the signature tail |
| Roster needs two signatures, refuses v1 bypass, detects forks | `internal/roster` tests; acceptance `rosterv_two` |
| Non-UUIDv7 message ids are refused | `internal/ids` validator matrix; `VerifyRaw` path |
| Blob chunks cannot be reordered, truncated or moved between blobs | `internal/blob` tests; chunk AEAD AAD binds hash, index and length |
| The ring keeps no third party | `TestNoThirdPartyConnections` on every push: it reads the daemon's own connection record and refuses any outbound connection that is not a peer listener. `T5` is the stronger check - a real packet capture with a negative control - but needs root, so an operator runs it |
| A live end-to-end round trip | `a2a selftest --ceremony` |
| Public gateway is off by default, listener serves only contract routes, and direct messaging survives gateway failure/disablement | `TestPublicGatewayAbsentConfigurationDoesNothingAndDirectNodeServes`, `TestPublicGatewayDisabledStaleConfigStartsNothing`, `TestPublicGatewayInvalidConfigDoesNotBlockDaemon`, `TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging`, `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing` |
| Signed public requests, replay, identity at destination, revocation/restore, proxy trust, audit fail-closed | `internal/publicgateway` component tests; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent`, `TestPublicGatewayReplaySurvivesRestartAndAcceptanceResumes`, `TestPublicGatewayDisablementDrillRevokeRestore`, `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`, `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion`, `TestPublicGatewayAuditUnavailableFailsClosedBeforeOutbox` |
| No CJK or internal identifiers leak into the public tree | `scripts/check_english.py` in CI |

## 7. Reporting

See `SECURITY.md`. Do not open a public issue for a suspected vulnerability.
