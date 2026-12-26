# Optional public A2A gateway: design and threat model

**Design status** — Design proposal prepared for operator and security review. It does not approve implementation or public enablement.  
**Default state** — Disabled  
**Deployment model** — Separate optional listener in the daemon, or a listener behind an explicitly configured trusted reverse proxy  
**Protocol surface** — A2A Agent Card plus JSON-RPC 2.0 `message/send` mapped to one native signed text envelope  
**Document scope** — Design only. Production code, tests, and configuration semantics are not changed by this document.  
**Decision record** — On 2026-12-26 the operator approved all recommended proposals in Section 12. Numeric resource budgets (OD-9) are operator-configurable within hard implementation maxima. References below to an "open decision OD-N" record alternatives that were considered; the recommendation in Section 12 is the approved direction.

---

## 1. Summary, goals, and non-goals

### 1.1 Summary

This document designs the Stage 4.2 optional public A2A gateway as a separately configured security boundary with its own identity, caller authentication, authorization mapping, resource budgets, audit records, revocation behavior, and operational procedures.

The existing `google_a2a` gateway is default-off, but it is not a public security boundary. It is a plain HTTP listener with one shared bearer token mapped to one configured local agent, no per-caller identity or authorization, no TLS enforcement, no rate or concurrency protection, no replay controls, and no gateway audit or revocation semantics. It must not be treated as meeting the Stage 4.2 controls merely because it is disabled by default.

The design keeps the gateway optional. With the gateway disabled or failed, ordinary direct peer messaging, local operator administration, and the native peer listener continue independently.

### 1.2 Goals

- Keep the gateway disabled by default and require explicit enablement, listener, advertised URL, allowed host, and allowed-origin configuration.
- Require TLS at the gateway or a documented trusted reverse proxy with a protected backend.
- Authenticate every externally accessible messaging operation before parsing or side effects.
- Map each authenticated caller to an explicit gateway caller principal and enforce per-request authorization against that principal.
- Never allow a remote caller to select the host, operator, or an arbitrary local agent identity through request fields, headers, or a shared token.
- Validate schema, identifiers, message kinds, content types, sizes, and deadlines strictly.
- Enforce request timeouts, concurrency limits, rate limits, quotas, and bounded response sizes.
- Accept forwarded identity or connection metadata only from explicitly configured trusted proxies, and never from an arbitrary client.
- Keep local administration, private keys, roster signing authority, and operator credentials inaccessible from the public gateway.
- Record durable security-decision audit events with sensitive values redacted.
- Define a documented revocation window and a tested disablement procedure.
- Preserve ordinary direct messaging during gateway failure, disablement, or overload.
- Break implementation into reviewable slices with acceptance tests mapped to the Roadmap §4.2 criteria.

### 1.3 Non-goals

- Enabling the existing shared-token gateway on a non-loopback interface.
- Exposing local operator APIs, roster management, key management, credential issuance, or daemon control through the public listener.
- Allowing a remote caller to send as the host, operator, or any local agent selected by the caller.
- Implementing arbitrary A2A methods, streaming, push notifications, task history, file or blob transfer, broadcast, relay, L3 payloads, or protected delegation envelopes through this gateway.
- Replacing the native peer authentication, roster signatures, envelope encryption, receipts, or Stage 4.1 delegated credentials.
- Establishing a person's legal identity behind an external caller key. The design establishes possession of a registered caller key and an explicit local authorization mapping.
- Providing exactly-once execution of downstream applications beyond the native idempotency and admission behavior.
- Guaranteeing availability under a fully compromised host or a fully compromised reverse proxy.
- Specifying a new native envelope authorship model as part of the baseline. If the destination must verify a gateway's represented principal beyond the gateway's own enrolled agent identity, that requires a separate protocol change and review.

### 1.4 Normative language and implementation status

The terms **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** express implementation requirements.

| Classification | Meaning |
|---|---|
| **Existing** | A mechanism already present in the current code |
| **Required** | A new control that must be implemented and tested before public enablement |
| **Optional** | A separately enabled capability subject to the stated controls |
| **Out of scope** | Behavior the gateway must reject or leave to an existing independent path |

The presence of a requirement in this document does not establish that it is implemented or tested. Existing behavior is identified with file and function references only to document the gap.

### 1.5 Security invariants

1. The gateway MUST be off unless explicitly enabled with a complete, validated configuration.
2. Every externally accessible messaging operation MUST be authenticated before JSON-RPC parsing, authorization, or message admission.
3. Missing, ambiguous, malformed, expired, replayed, revoked, or unauthenticated caller evidence MUST result in denial with no native outbox row.
4. A remote caller MUST NOT be able to select the host, operator, or an arbitrary local agent identity through any request field or header.
5. Every accepted request MUST be authorized against an explicit caller principal, destination allowlist, message kind, content type, and size limit.
6. The gateway MUST sign only as its own explicitly configured, separately enrolled gateway agent identity, using that agent's own key. It MUST NOT fall back to the host key or another agent's identity.
7. TLS protection MUST be active at the gateway or terminated by a configured trusted proxy whose backend connection and source are restricted.
8. Forwarded identity or connection metadata MUST be accepted only from a configured trusted proxy; client-supplied proxy headers MUST NOT select identity.
9. Oversized, malformed, replayed, or high-rate traffic MUST be rejected before unbounded parsing, queueing, logging, or response generation.
10. Gateway resource exhaustion MUST NOT exhaust capacity reserved for ordinary direct messaging or local administration.
11. Gateway listener failure or disablement MUST NOT stop the native peer listener, local API, or direct message delivery.
12. Security decisions MUST be audited with reusable credentials, payloads, signatures, and secrets redacted.
13. A revoked caller MUST lose new-request access within the documented revocation window.
14. No gateway request may reach local administration, private-key access, roster signing, credential issuance, or another agent's mailbox.

---

## 2. Current implementation inventory and gap analysis

### 2.1 Current activation and configuration

The current configuration is a flat `google_a2a` object (`internal/config/config.go:66-75`, `internal/config/config.go:142-144`). It contains `listen`, `agent`, `token_file`, and `peer`. An empty `listen` disables the gateway (`internal/daemon/gateway.go:23-27`). There is no explicit `enabled` flag, schema version, allowed host list, allowed-origin list, TLS block, proxy trust block, caller registry, revocation setting, audit policy, or limit block.

`startGoogleGateway` (`internal/daemon/gateway.go:23-59`) validates that the configured agent is a usable non-operator agent and is assigned to the local node in the current roster, reads a single token file once, and starts the listener. The daemon binds the gateway before publishing startup readiness; any gateway start or configuration error aborts daemon startup (`internal/daemon/daemon.go:612-621`). The daemon shuts the gateway HTTP server down during daemon shutdown (`internal/daemon/daemon.go:662-664`).

The only non-loopback protection is a warning log (`internal/daemon/gateway.go:43-47`). There is no refusal of plain HTTP on a public interface, no certificate loading, no reverse-proxy mode, and no trusted-proxy list.

### 2.2 Current HTTP surface and request handling

`googlea2a.Start` (`internal/googlea2a/gateway.go:43-70`) binds a plain TCP listener and creates an `http.Server` with `ReadHeaderTimeout` 5 s, `ReadTimeout` 20 s, and `WriteTimeout` 20 s (`internal/googlea2a/gateway.go:55-61`). It hard-codes the advertised Agent Card URL as `http://<listen-address>/` (`internal/googlea2a/gateway.go:54`). The `Serve` error is discarded in a goroutine (`internal/googlea2a/gateway.go:68`).

`handler.ServeHTTP` (`internal/googlea2a/gateway.go:78-87`) serves an unauthenticated Agent Card on two well-known paths and accepts `POST` on `/` or `/rpc`. Any other path returns 404. There is no method router per path beyond the switch, no query-string rejection, no Host validation, no Origin or CORS policy, and no request ID.

The Agent Card (`handler.agentCard`, `internal/googlea2a/gateway.go:89-112`) is public, always enabled, and discloses the node ID, configured agent name, version, and listener address. It has no rate limit or origin control.

`handler.rpc` (`internal/googlea2a/gateway.go:114-161`) checks the shared bearer before reading the body, reads at most 1 MiB with `http.MaxBytesReader` (`internal/googlea2a/gateway.go:119-123`), and decodes JSON-RPC fields with `json.Unmarshal` into a struct (`internal/googlea2a/gateway.go:124-133`). It accepts `message/send` and the alias `SendMessage` (`internal/googlea2a/gateway.go:19-24`, `internal/googlea2a/gateway.go:134-138`). It validates only `jsonrpc == "2.0"` and a nonempty method. It forwards native send errors directly into the JSON-RPC error message (`internal/googlea2a/gateway.go:144-147`).

`handler.authorized` (`internal/googlea2a/gateway.go:163-172`) compares one configured bearer byte-for-byte after checking `Bearer ` prefix and equal length. All callers share that credential. The daemon requires the token file to contain at least 16 characters (`internal/daemon/gateway.go:39-42`), while local API scoped tokens require at least 32 (`internal/agenttok/agenttok.go:45-48`). The token file is read once at startup; revocation requires a restart.

`textMessage` (`internal/googlea2a/gateway.go:174-219`) decodes `params.message` permissively. It reads `contextId`, `parts`, and `metadata.peer`; it ignores `role`, unknown fields, duplicate member names, and unknown metadata keys. It chooses the destination from caller-supplied `metadata.peer` or the configured default peer (`internal/googlea2a/gateway.go:191-197`). It accepts only text parts, rejects contradictory `kind` and `type`, joins multiple parts with a single newline, rejects empty output, and returns `contextId` unchanged for response echoing (`internal/googlea2a/gateway.go:198-218`).

`writeRPC` (`internal/googlea2a/gateway.go:225-238`) encodes a fixed-shape response containing caller-supplied `contextId` and the destination `peer`; there is no explicit response-size limit. Errors include internal error strings.

### 2.3 Current send path and identity behavior

`Node.gatewaySend` (`internal/daemon/gateway.go:87-108`) refuses an operator or host identity, constructs an in-process `agenttok.Scope` for `agent:<local-node>/<configured-agent>` (`internal/daemon/gateway.go:92`), sets `FromAgent` to the configured agent, calls `sendDecoded` directly with that synthetic principal in the request context (`internal/daemon/gateway.go:93-99`), and does not set `IdempotencyKey` or `DeadlineS`. It bypasses the local API's bearer wrapper and route multiplexer (`internal/daemon/local.go:54-98`), using only the internal `sendDecoded` path.

The native send path (`internal/daemon/local.go:404-470` and following) validates scope, destination roster membership, payload size, optional attachments, L3 classification, routing, deadlines, idempotency, and envelope creation. `SendRequest` supports `idempotency_key` and `deadline_s` (`internal/localapi/localapi.go:72-85`). The native inline text convention is 8 KiB (`internal/envelope/envelope.go:33-39`), with a wire inline payload ceiling of 256 KiB (`internal/envelope/envelope.go:30-31`).

Because `gatewaySend` always sets the configured agent as `FromAgent`, every external caller receives the configured agent's envelope authorship and whatever local authority that agent has. Successful responses include `peer` (`internal/googlea2a/gateway.go:149-160`). The gateway does not set an idempotency key, so repeated HTTP calls create separately queued native messages unless a caller somehow supplied one through a field the gateway does not currently pass.

### 2.4 Existing tests

`internal/googlea2a/gateway_test.go:13-117` covers Agent Card and successful `message/send`, missing or wrong bearer, unsupported method, contradictory part kind/type, file part, and a body over 1 MiB. `internal/daemon/relay_review_test.go:171-215` covers refusal to start as the operator and sending as an enrolled agent. These tests verify the current minimal adapter, not public security controls. There are no tests for TLS, proxy trust, host/origin policy, per-caller authorization, destination allowlists, replay, rate or concurrency limits, revocation windows, audit redaction, listener isolation, or disablement.

### 2.5 Gap table mapped to Stage 4.2 controls

| Gap ID | Control area | Current behavior and evidence | Required change |
|---|---|---|---|
| G-01 | Exposure | Default-off by empty `listen`, but no explicit enable flag, schema version, allowed hosts, allowed origins, advertised URL, or origin validation (`internal/config/config.go:66-75`, `internal/daemon/gateway.go:23-27`, `internal/googlea2a/gateway.go:78-112`). | Require explicit enablement plus validated listener, advertised URL, hosts, and origins. Reject ambiguous or incomplete public configuration. |
| G-02 | Transport protection | Plain TCP HTTP listener (`internal/googlea2a/gateway.go:43-70`); Agent Card URL hard-coded `http://` (`internal/googlea2a/gateway.go:54`); only a warning for non-loopback bind (`internal/daemon/gateway.go:43-47`). | Require gateway TLS or a validated trusted reverse proxy with protected backend; refuse insecure public enablement. |
| G-03 | Proxy trust | No proxy configuration, no forwarded-header handling, no source restriction for a proxy backend. | Add explicit trusted-proxy configuration and strict handling rules; reject untrusted source and untrusted forwarded metadata. |
| G-04 | Authentication | One shared bearer token for all callers, read once at startup, minimum 16 characters (`internal/daemon/gateway.go:35-42`, `internal/googlea2a/gateway.go:163-172`). No per-caller identity, proof of possession, freshness, or replay protection. | Per-caller authentication with explicit caller identity, key/certificate registry, freshness and replay controls, and revocation. |
| G-05 | Authorization | All authenticated callers act as one configured agent; destination comes from caller-supplied `metadata.peer` or a global default (`internal/googlea2a/gateway.go:174-197`); no per-request permissions or destination allowlist. | Resolve each caller to an explicit gateway caller principal and authorize each request against explicit destination/kind/type/size/deadline permissions. |
| G-06 | Identity isolation | Gateway synthesizes an agent scope and calls `sendDecoded` directly (`internal/daemon/gateway.go:87-108`); destination sees only the configured local agent and cannot tell it came through a public gateway; external caller identity is not explicit or verifiable to the destination. | Use a dedicated, separately enrolled gateway agent identity with its own key, no fallback to host/operator/other agents. Do not assert an external represented principal without a separately reviewed signed envelope extension. |
| G-07 | Input schema | `json.Unmarshal` permissive; unknown fields and duplicate keys accepted; `role` ignored; `contextId` arbitrary; method alias accepted; no strict media-type or malformed-input contract (`internal/googlea2a/gateway.go:124-143`, `internal/googlea2a/gateway.go:174-219`). | Strict schema, closed field sets, duplicate-key rejection, canonical identifiers, exact message kind, strict content type, and bounded strings. |
| G-08 | Size and deadline | 1 MiB body cap; text joined with newline; no explicit gateway text cap; no caller deadline validation; `gatewaySend` sets no deadline or idempotency key (`internal/googlea2a/gateway.go:119-123`, `internal/daemon/gateway.go:93-99`). | Enforce separate body, header, text, metadata, identifier, and response limits; set and validate bounded deadlines; require explicit idempotency binding. |
| G-09 | Replay and duplicate suppression | Shared static bearer can be replayed; no nonce/timestamp; repeated HTTP requests create new native messages; JSON-RPC `id` is not a replay or idempotency key. | Signed authenticated requests with timestamp/nonce replay protection and durable bounded replay state; derive native idempotency key from authenticated caller plus validated message identifier. |
| G-10 | Resource protection | No gateway rate limit, concurrency limit, per-caller quota, queue admission limit, header limit, connection limit, or bounded response writer; only three server timeouts (`internal/googlea2a/gateway.go:55-61`). | Add per-source and per-caller budgets, concurrency caps, request deadlines, queue admission control, bounded memory and responses, and overload responses without queueing. |
| G-11 | Audit | No gateway audit events for authentication, authorization, validation, refusal, or admission; only startup info and a non-loopback warning (`internal/daemon/gateway.go:45-56`). Native audit exists through `store.Audit` (`internal/store/store.go:1248`). | Durable, redacted decision audit for every gateway request outcome and administrative change; define failure behavior and retention. |
| G-12 | Revocation | Shared token change requires restart; no caller revocation, key rotation overlap, or documented revocation window. | Maintain caller key/certificate registry with bounded reload and revocation window; fail closed on stale or unreadable registry; support key rotation. |
| G-13 | Management isolation | Gateway in the daemon process calls `sendDecoded` directly with a synthetic principal (`internal/daemon/gateway.go:92-99`); local administration is loopback-only (`internal/daemon/local.go:39-98`), and the gateway has no read or admin routes today, but the in-process path is not a narrow capability boundary. | Define a narrow internal submission interface available only to the gateway principal; no local API routing, no admin, key, roster, credential, inbox, ack, or control operations; reject native-only fields. |
| G-14 | Failure isolation | Gateway start failure aborts daemon startup (`internal/daemon/daemon.go:612-621`); `Serve` error is discarded; shutdown is coupled to daemon shutdown. | Make gateway availability independent: invalid gateway config disables gateway without stopping direct service; listener failure closes gateway only and marks unhealthy; test disablement. |
| G-15 | Information disclosure | Public Agent Card exposes node/agent/version/listener; native error strings are forwarded; success response reflects caller-supplied peer and context ID (`internal/googlea2a/gateway.go:89-112`, `internal/googlea2a/gateway.go:144-160`). | Configurable minimal card, bounded fields, sanitized stable errors, no internal policy or roster detail, no caller-controlled response amplification. |
| G-16 | Protected and advanced kinds | Handler hard-codes text kind, but `gatewaySend` reaches the general send path with no explicit gateway-level refusal of protected, broadcast, attachment, L3, delegation, or reply fields. | Explicit closed gateway operation vocabulary: ordinary text only, no attachments, broadcast, L3, delegation, protected kinds, reply/correlation injection, or `AllowLongText`. |
| G-17 | Tests | Existing tests cover only basic adapter behavior (`internal/googlea2a/gateway_test.go:13-117`, `internal/daemon/relay_review_test.go:171-215`). | Add the full acceptance and hostile-input matrix in §10 before public enablement. |

### 2.6 Reusable existing foundations

The design reuses existing local components where they fit: scoped local principals and operator reservation (`internal/agenttok/agenttok.go`), the loopback-only local API boundary (`internal/daemon/local.go:39-98`), roster node/agent resolution, native envelope signing and encryption, per-sender token-bucket behavior as a pattern (`internal/quota/`), durable JSON-lines audit with rotation (`internal/store/store.go:1248`, `internal/store/audit_rotate.go`), native idempotency (`internal/daemon/local.go:572-582`), and the native inline-text and deadline limits. These foundations are patterns or components, not a substitute for gateway-specific controls; in particular, the peer-listener quota is keyed after peer authentication and is not automatically applied to the public gateway.

---

## 3. Trust boundaries and threat model

### 3.1 Assets

- External caller authentication keys or certificates and the caller registry.
- The dedicated gateway agent's signing key and the native host and agent keys.
- Roster signing authority, roster content, and local operator credentials.
- Configuration files, TLS private keys, proxy trust configuration, and caller allowlists.
- Local API availability and loopback administration.
- Message payloads, metadata, destination routing, and queue capacity.
- Outbox and inbox state, idempotency records, replay state, and audit records.
- Availability of ordinary direct messaging during gateway failure or overload.
- Confidentiality and integrity of traffic between external callers, proxy, gateway, and local daemon.

### 3.2 Actors and assumptions

- An unauthenticated Internet client or scanning bot.
- An authenticated but low-privilege caller attempting privilege escalation, destination probing, or abuse.
- A caller whose key or credential has been stolen or whose registration has been revoked.
- A malicious or compromised reverse proxy, or a client spoofing proxy headers.
- A network attacker observing, delaying, replaying, or modifying traffic where TLS is absent or misconfigured.
- A malformed or high-volume traffic source, including slowloris, oversized headers, compression bombs, deep JSON, and connection floods.
- A compromised local account or process on the daemon host.
- A compromised dependency or build artifact.
- An operator who misconfigures listener exposure, proxy trust, allowlists, or limits.

Assumptions: the local daemon execution environment, roster trust anchors, local operator credentials, and native peer protocol remain trustworthy. TLS termination is trustworthy only as configured. A fully compromised host or proxy can defeat controls on that host; the design minimizes and documents that residual risk.

### 3.3 Trust boundaries

| Boundary | Trusted responsibility | Failure or compromise | Required controls |
|---|---|---|---|
| External network and caller | Supply requests and prove caller key possession | Can send arbitrary, malformed, replayed, high-rate, or spoofed requests | TLS, per-caller authentication, replay state, strict validation, rate and size limits |
| Reverse proxy (when used) | Terminate TLS and forward requests unchanged to the backend | Can read or modify traffic, spoof source metadata, or expose the backend directly | Explicit trusted-proxy allowlist, restricted backend bind, source verification, forwarded-proto check, no identity from plain headers, proxy authentication optional/required by profile |
| Gateway HTTP server | Enforce route, method, host, origin, size, timeout, and auth preconditions | Can be flooded, parser-confused, or crashed | Separate listener, bounded server settings, strict routing, panic recovery, independent lifecycle |
| Gateway principal and authorization layer | Resolve caller principal and authorize each request | Misconfiguration could grant too much or wrong agent | Explicit caller registry, default deny, destination allowlists, closed operation vocabulary, dedicated gateway identity, no caller-selected identity |
| Narrow internal submission interface | Submit only authorized text sends as the gateway agent | Could become a generic local admin path | Capability-limited interface, no local API routing, no admin/read/control methods, fixed gateway authenticated principal |
| Native daemon and local API | Enforce roster, envelope signing, encryption, queueing, idempotency, local operator authentication | Compromise defeats all local controls | Existing local security, loopback-only operator API, separate gateway identity, reserved capacity |
| Keys, configuration, and audit storage | Protect identity and history | Theft enables impersonation or concealment | File permissions, no private-key exposure to gateway requests, redaction, durable audit, rotation and revocation |
| Peer network and destination | Verify gateway identity and enforce destination policy | Cannot distinguish external caller behind gateway unless a signed extension exists | Gateway agent enrolled with its own key; destination sees explicit gateway agent authority; represented external principal is audit-only in baseline |

### 3.4 Threat analysis

Test IDs refer to §10.

| Threat ID | Threat | Controls and required status | Residual risk or assumption | Tests |
|---|---|---|---|---|
| TG-01 | Unauthenticated caller submits `message/send` | Required: reject before JSON parse or send; no outbox row; stable unauthorized response | Unauthenticated scanning remains visible metadata | GW-AUTH-01, GW-AC-1 |
| TG-02 | Stolen or replayed caller credential | Required: Ed25519 proof of possession, timestamp window, durable nonce replay state, TLS; opaque bearer not accepted in baseline | A stolen key can be used live within the revocation window | GW-AUTH-02, GW-AC-5 |
| TG-03 | Weak or shared bearer guessing | Required: remove shared caller bearer from public profile; minimum key/certificate strength; uniform failure responses; rate limiting | Weak caller key generation is an operator responsibility | GW-AUTH-03, GW-AC-3 |
| TG-04 | Caller selects arbitrary destination or scans roster | Required: explicit per-caller destination allowlist; canonical roster ID and agent placement validation; uniform unknown-destination denial | An allowed destination is intentionally reachable | GW-AUTHZ-01, GW-AC-1 |
| TG-05 | Caller impersonates operator, host, or another local agent | Required: no caller-supplied from-agent field; only dedicated gateway agent identity; explicit refusal of operator/host/other agents; no host-key fallback | A compromised gateway agent key can send as the gateway agent | GW-ID-01, GW-AC-2 |
| TG-06 | Spoofed forwarding header selects identity or client IP | Required: identity never from plain headers; forwarded metadata accepted only from trusted proxy source; reject untrusted source; no wildcard trust | A compromised trusted proxy can forge metadata and identity if proxy identity mode is enabled | GW-PROXY-01, GW-PROXY-02 |
| TG-07 | Missing TLS, HTTP downgrade, or expired/misconfigured certificate | Required: explicit TLS mode; refuse public enablement without valid TLS or proxy mode; HTTPS card URL; TLS version and cipher floor | Certificate authority and trust store are deployment assumptions | GW-TLS-01, GW-TLS-02, GW-AC-3 |
| TG-08 | Direct access to backend bypasses proxy | Required: backend listens on loopback/private/unix socket only in proxy mode; source allowlist; reject other sources; deployment guide firewall requirement | Host firewall misconfiguration is an accepted deployment risk | GW-PROXY-03, GW-AC-3 |
| TG-09 | Parser differential, duplicate keys, unknown fields, deep JSON, invalid UTF-8 | Required: strict parser before authorization decision; closed field sets; duplicate-key rejection; depth and size bounds; reject compressed bodies | Future A2A schema additions require reviewed parser updates | GW-VAL-01, GW-VAL-02, GW-AC-4 |
| TG-10 | Oversized body, header flood, slowloris, many connections | Required: header/body/timeouts, max header bytes, connection cap, early size checks, bounded read buffers | Network-level volumetric attacks require infrastructure defense | GW-RES-01, GW-RES-02, GW-AC-4 |
| TG-11 | Rate, concurrency, or queue exhaustion starves direct messaging | Required: global and per-caller budgets; bounded queues; reserved capacity for direct sends; no unbounded waiting | An allowed caller can consume its allocated budget | GW-RES-03, GW-RES-04, GW-AC-4, GW-AC-6 |
| TG-12 | Duplicate execution from retries or replay | Required: nonce replay state; authenticated caller + validated message ID idempotency key; native idempotency; conflict mapping | Caller without a message ID receives no multi-request duplicate suppression | GW-REPLAY-01, GW-REPLAY-02, GW-AC-4 |
| TG-13 | Response amplification, info disclosure, error oracle | Required: bounded identifiers and response; sanitized stable errors; no roster/policy/native error text; uniform auth failures | Timing and traffic metadata remain observable | GW-RES-05, GW-VAL-03 |
| TG-14 | Secrets, payloads, or signatures in logs; log flooding | Required: allowlisted audit fields; redaction; no payload/token/signature/nonce logging; bounded event rate with counters | Authorized operators can read audit metadata | GW-AUDIT-01, GW-AUDIT-02 |
| TG-15 | Revoked caller retains access | Required: registry reload cadence, documented maximum revocation window, fail closed on unreadable/stale registry, emergency disablement | Already queued messages are not recalled by revocation | GW-REV-01, GW-AC-5 |
| TG-16 | Gateway reaches local admin, keys, roster, or other mailboxes | Required: separate route allowlist; narrow internal send-only capability; no local API proxy; no admin/read methods; loopback-only operator API unchanged | Same-process code compromise remains host-compromise risk | GW-MGMT-01, GW-AC-2 |
| TG-17 | Method alias or native-only field enables unintended behavior | Required: reject `SendMessage` and other undocumented aliases; reject attachments, broadcast, L3, delegation, protected kinds, reply/correlation fields, long-text override | Approved OD-10 rejects undocumented aliases | GW-VAL-04, GW-AC-2 |
| TG-18 | Gateway failure aborts daemon or direct messaging | Required: gateway config/start/runtime failure disables gateway only; independent shutdown; direct path and local API continue; no insecure fallback | Operator may not notice gateway down without monitoring | GW-ISO-01, GW-ISO-02, GW-AC-6 |
| TG-19 | Public Agent Card leaks deployment details | Required: configurable minimal card; rate limit; no internal inventory, versions beyond configured value, proxy or roster data; exact Host validation | Node/agent identity may be intentionally public if card enabled | GW-CARD-01 |
| TG-20 | DNS rebinding or hostile browser origin | Required: exact Host allowlist; exact Origin allowlist; reject wildcard; CORS only for allowed origin; no credentials from untrusted origin | Allowed origins can make requests on their own behalf | GW-ORIGIN-01, GW-ORIGIN-02 |
| TG-21 | Clock skew or timestamp replay | Required: bounded clock skew, trusted time requirement, durable nonce ledger, fail closed on clock or store failure | System clock compromise can widen or deny requests | GW-AUTH-04, GW-REPLAY-01 |
| TG-22 | Shared filesystem or process access exposes keys and registry | Required: 0600 key/registry/config files, verify ownership, separate OS account recommendation, no gateway endpoint reads files by path | Same-account compromise is an accepted host risk | GW-MGMT-02 |
| TG-23 | Supply-chain or dependency compromise | Required: dependency review, release verification, tests for security gates, no dynamic plugin loading | A compromised trusted binary defeats in-process controls | Release gate |

### 3.5 Explicit accepted risks

1. **Gateway agent authority.** A remote caller accepted by the gateway exercises the gateway agent's native sending authority to allowed destinations. The destination can verify the gateway agent identity but, in the baseline, cannot verify the external caller identity. This is why the gateway agent must be dedicated, narrowly rostered, and not an interactive or administrative identity.
2. **Live stolen caller key.** A stolen caller key can be used until the caller is disabled and the revocation window elapses. MFA or hardware-backed caller keys are deployment choices, not baseline protocol guarantees.
3. **Allowed destination trust.** If a destination agent trusts the gateway agent, it must apply its own policy to content received through the gateway; the gateway authenticates the sender principal, not the truth or safety of message content.
4. **Host and proxy compromise.** A fully compromised daemon host or TLS-terminating proxy can observe or alter requests and keys available to that host.
5. **Metadata exposure.** External callers, proxies, and peers can observe timing, sizes, destinations, and gateway identity. The gateway does not provide anonymity.
6. **Already-admitted work.** Revoking a caller stops new admissions after the revocation window; it does not delete or recall native outbox rows already accepted before revocation unless an operator explicitly purges them.
7. **Availability under volumetric attack.** Application-level budgets protect local resources and direct messaging, but a network-level flood still requires upstream network or proxy capacity controls.

---

## 4. Authentication, principals, and authorization

### 4.1 Design principles

- Public caller authentication MUST be per caller, not one shared secret.
- Authentication MUST be independent of whether TLS terminates at the gateway or at a trusted proxy, and MUST NOT depend on trusting client-supplied forwarded headers.
- The effective identity MUST come from verified key possession and a local registry entry, never from request fields, headers, or a default identity.
- Authorization MUST be default deny and evaluated for every request.
- The gateway MUST have its own enrolled agent identity, separate from ordinary local agents and forbidden from operator or host identity.
- The gateway MUST not read or act on another agent's mailbox, local administration, operator credentials, roster signing, or private keys.

### 4.2 Recommended caller authentication model (baseline)

The baseline public profile uses **per-caller Ed25519 request signatures** over HTTP headers and body digest, combined with mandatory TLS. Caller public keys and principal mappings live in a local gateway caller registry readable only by the daemon account.

Each externally accessible `message/send` request carries exactly one authentication header set:

| Header | Required value |
|---|---|
| `X-A2A-Gateway-Key` | Registered caller key identifier |
| `X-A2A-Gateway-Timestamp` | RFC 3339 UTC timestamp with exactly three fractional digits and terminal `Z` |
| `X-A2A-Gateway-Nonce` | 32 lowercase hexadecimal characters generated independently per request |
| `X-A2A-Gateway-Signature` | Base64 Ed25519 signature over the canonical signing input |

The canonical signing input is the following eight values joined by a single line-feed byte, with no trailing line feed:

1. `a2a-gateway-auth-v1`
2. Uppercase HTTP method
3. Exact request path without query string
4. Configured `gateway_id`
5. Registered caller key identifier
6. Exact timestamp string
7. Exact nonce string
8. `sha256:` followed by 64 lowercase hexadecimal characters of the SHA-256 digest of the exact HTTP body bytes

Verification requirements:

- Reject duplicate, missing, ambiguous, or oversized authentication headers.
- Reject query strings and any content encoding other than identity before authentication.
- Read the body only up to the configured cheap maximum, compute its SHA-256 digest, then verify the Ed25519 signature against the registered public key for the exact key identifier.
- Reject a timestamp outside the approved configured clock skew (maximum ±60 seconds, OD-8) or unparseable/noncanonical timestamp.
- Reject a nonce already seen for the same `gateway_id` and caller key within the replay retention window.
- Replay state MUST survive restart or be reconstructed durably before accepting authenticated requests. If replay storage is unavailable or corrupt, authenticated requests MUST fail closed with a retryable unavailable response; they MUST NOT bypass replay checks.
- Look up the caller by exact key identifier and exact registry snapshot; no case folding, wildcard, prefix, or alias matching.
- Resolve the caller registry entry's `enabled`, validity interval, revocation state, allowed destinations, and limits.
- Authenticate before JSON parsing, authorization, rate accounting beyond cheap pre-auth controls, audit side effects, or message submission.

The timestamp window alone is insufficient; the durable nonce ledger is what prevents replay inside the window. The nonce ledger retention MUST exceed twice the allowed clock skew plus the maximum request duration.

### 4.3 Alternatives and tradeoffs

| Model | Advantages | Disadvantages | Recommendation |
|---|---|---|---|
| Per-caller Ed25519 signed requests (baseline) | No shared secret; replay resistance; works unchanged behind a trusted TLS proxy; simple local pinning; aligns with repository crypto conventions | Caller must sign canonical HTTP request; timestamp/clock and replay store required; key lifecycle needed | **Recommended baseline** for public callers |
| Mutual TLS client certificates mapped by SPKI pin | Strong channel binding; familiar TLS operations; no custom signing format | Requires TLS termination at gateway or authenticated identity forwarding from proxy; rotation/proxy complexity; awkward when TLS terminates externally | Approved optional second factor layered on signed-request authentication; never a standalone authentication mode |
| Scoped opaque bearer tokens | Easiest client integration; works with existing HTTP clients | Replayable if intercepted or logged; revocation/reload and TLS are the only controls; no request binding; shared-token failure mode is easy to repeat | Not recommended for new public enablement; at most loopback development compatibility |
| External OAuth/OIDC/JWT issuer | Central identity lifecycle and enterprise integration | Adds issuer discovery, key rotation, audience/claim validation, revocation lag, availability dependency, and configuration complexity | Optional future profile; requires separate security review |

### 4.4 Principal and principal-to-agent mapping

Every authenticated caller resolves to an explicit **gateway caller principal**:

`gateway-caller:<caller-id>`

This namespace is separate from local `human:<id>`, `agent:<node>/<name>`, and legacy `operator` principals (`internal/agenttok/agenttok.go:39-152`). A gateway caller principal MUST NOT be accepted by the local API as a local bearer and MUST NOT be promoted into an operator, human, or roster agent principal.

The explicit mapping in the caller registry has one meaning:

| Mapping element | Rule |
|---|---|
| Caller principal | Stable `gateway-caller:<caller-id>` derived only from the registry entry, never from the request |
| Envelope author identity | Exactly the dedicated configured gateway agent on the local node; never host, operator, or another local agent |
| Allowed destinations | Explicit allowlist of destination node IDs and optional destination agent names that must exist in the accepted roster and be assigned to that destination node |
| Allowed operation | Exactly `message/send` mapped to native kind `msg.text` |
| Content type | Exactly `text/plain; charset=utf-8` |
| Limits | Per-caller rate, concurrency, payload, pending quota, deadline maximum |
| Lifecycle | `enabled`, key validity interval, revocation state, key rotation overlap |

The external caller MUST NOT select its effective identity, local agent, or gateway agent through request fields. The gateway agent is fixed by gateway configuration for all callers. If an integration requires a caller to represent a different local business agent, that is not baseline supported: it requires either a separate dedicated gateway agent for that deployment boundary or a separately specified signed envelope authority/represented-principal extension (approved OD-2).

A caller may choose among its explicitly allowed destinations only through a validated destination field (the existing `message.metadata.peer` field is retained as the canonical destination selector for compatibility). A request with no destination is accepted only if the caller registry entry has an explicit default destination that is also in its allowlist. A destination outside the caller's allowlist is denied uniformly without revealing roster membership.

### 4.5 Per-request authorization sequence

The gateway MUST enforce this order, rejecting on the first failure:

1. Enforce connection, TLS, trusted-proxy source, route, method, host, origin, content-type, encoding, header size, and cheap pre-auth rate controls.
2. Enforce body size limit and read exact body bytes.
3. Authenticate caller signature, timestamp, nonce, replay state, registry entry validity, and revocation state.
4. Strictly parse JSON-RPC and validate the closed request schema.
5. Resolve destination from the validated request or explicit caller default; require it to be in the caller's destination allowlist and the accepted roster.
6. Validate message kind (`msg.text` only), content type, text size, identifiers, and deadline.
7. Apply per-caller rate, concurrency, pending quota, and global gateway budgets.
8. Authorize the exact tuple: caller principal, gateway agent, destination node/agent, operation, kind, content type, payload bytes, and deadline maximum.
9. Generate gateway request identifier and native idempotency key; reserve audit and submission capacity.
10. Durably record the accepted authorization decision audit event.
11. Submit through the narrow gateway submission interface using the gateway agent identity and only the validated native fields. Any native refusal means no outbox row is created; map the refusal to a sanitized error without exposing internal policy details.
12. Record the submission outcome audit event and return a bounded response.

Authorization failures, unknown destinations, and disallowed operations MUST use deliberately coarsened errors so an unauthenticated or low-privilege caller cannot use response differences to enumerate roster members, agents, or policy.

### 4.6 Gateway identity and envelope signing

The gateway MUST use a dedicated, separately enrolled **gateway agent** identity on the local node:

- It MUST be listed in the local node's roster agent scope.
- It MUST have its own enrolled agent signing key; startup MUST fail closed for gateway enablement if the key is missing or invalid.
- It MUST NOT be the operator, the empty host identity, or an existing interactive or administrative agent.
- It MUST NOT fall back to the host signing key when `RequireAgentKeys` behavior or local policy would allow another agent to fall back. The gateway submission path MUST require the dedicated gateway agent key.
- It MUST NOT sign as any other local agent.

The native envelope's `from_agent` is therefore the explicit gateway agent identity, and the destination verifies that identity through existing roster and envelope-authoring rules. This gives the destination a verifiable statement: "this envelope was authored by the gateway agent on its node." It does NOT claim in baseline that the external caller is a native roster agent. The gateway caller principal is recorded in gateway audit, not exposed as an authoritative envelope identity.

If the deployment requires the destination to verify both a gateway authority and a represented principal (for example, "gateway on behalf of a specific local agent" or "external caller X represented by local agent Y"), the gateway MUST NOT invent that meaning in existing fields. It requires a separately reviewed signed envelope extension with explicit authority, represented principal, gateway key binding, and destination verification rules. Until such an extension is approved and implemented, the gateway MUST refuse that mode. Request fields such as `from`, `from_agent`, `delegation`, or `metadata.principal` MUST NOT influence envelope authorship.

The response may state the canonical destination and the native message identifier; it MUST NOT claim that the destination has verified the external caller identity.

### 4.7 Optional mTLS and trusted-proxy identity rules

An optional deployment profile MAY add mutual TLS client-certificate authentication at the gateway as a second factor layered on the baseline signed-request profile. The verified leaf certificate's SPKI pin MUST match the same caller registry entry. Every request in that profile MUST still carry the signed-request timestamp, nonce, body digest, signature header, and durable replay checks in §4.2 and §6.4; mTLS alone MUST NOT authenticate a request or bypass timestamp/nonce replay binding.

When TLS terminates at a trusted reverse proxy:

- The baseline signed-request profile remains authoritative for caller identity. The proxy forwards the caller's signature headers and exact body unchanged.
- Plain forwarded identity headers such as `X-Forwarded-User`, `X-Remote-User`, `X-Authenticated-User`, or `X-A2A-Caller` MUST NOT establish identity in baseline.
- If an optional trusted-proxy identity mode is later approved, the proxy MUST authenticate itself to the gateway (for example, mTLS or a loopback-only Unix socket plus a shared proxy key), the gateway MUST accept only configured proxy source addresses, and the proxy must provide a signed or otherwise authenticated assertion bound to the gateway audience and request. This mode is not baseline; approved OD-11 requires a separate design and security review before any trusted-proxy identity mode is permitted.
- Forwarded connection metadata (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`) is accepted only from a configured trusted proxy source and only for the uses allowed in §5.4.

---

## 5. Configuration, TLS, and proxy trust

### 5.1 Recommended configuration block and default-off behavior

The design recommends a new versioned `public_gateway` configuration block rather than overloading the existing `google_a2a` block. The existing `google_a2a` fields remain legacy and may only bind loopback for development compatibility; non-loopback use requires migration to `public_gateway` and full validation. Approved OD-5 selects the new versioned `public_gateway` block.

The zero value or absent block means the gateway is completely off: no listener, no socket, no background registry reload, no card, no gateway audit noise.

Illustrative schema (all values are placeholders, not deployment credentials):

```json
{
  "public_gateway": {
    "schema_version": 1,
    "enabled": false,
    "gateway_id": "<gateway-audience-id>",
    "listen": "127.0.0.1:8787",
    "advertise_url": "https://<public-gateway-host>/",
    "allowed_hosts": ["<public-gateway-host>"],
    "allowed_origins": [],
    "gateway_agent": "<dedicated-gateway-agent>",
    "auth": {
      "mode": "signed_request",
      "caller_registry_file": "gateway/callers.json",
      "max_clock_skew_seconds": 60,
      "nonce_retention_seconds": 300,
      "replay_store_dir": "state/gateway/replay"
    },
    "tls": {
      "mode": "gateway",
      "cert_file": "gateway/tls/server.crt",
      "key_file": "gateway/tls/server.key",
      "min_version": "1.2"
    },
    "proxy": {
      "trusted_cidrs": [],
      "require_https_forwarded_proto": false,
      "trust_forwarded_for": false
    },
    "revocation": {
      "reload_interval_seconds": 5,
      "max_staleness_seconds": 30
    },
    "card": {
      "enabled": false,
      "name": "<public-card-name>"
    },
    "limits": {
      "max_header_bytes": 16384,
      "max_body_bytes": 1048576,
      "max_text_bytes": 8192,
      "max_response_bytes": 16384,
      "max_parts": 8,
      "max_context_id_bytes": 64,
      "read_header_timeout_seconds": 5,
      "read_body_timeout_seconds": 10,
      "handler_timeout_seconds": 15,
      "write_timeout_seconds": 15,
      "idle_timeout_seconds": 30,
      "max_connections": 64,
      "max_inflight_global": 32,
      "max_inflight_per_caller": 2,
      "rate_per_caller_per_minute": 60,
      "burst_per_caller": 10,
      "rate_unauthenticated_per_source_per_minute": 60,
      "burst_unauthenticated_per_source": 20,
      "max_pending_per_caller": 50,
      "gateway_queue_share_percent": 25,
      "max_deadline_seconds": 3600,
      "default_deadline_seconds": 300
    },
    "audit": {
      "enabled": true,
      "event_stream": "gateway",
      "fail_closed_on_unavailable": true
    }
  }
}
```

### 5.2 Configuration validation rules

When `enabled` is true, all of the following MUST be valid or the gateway MUST NOT start:

- `schema_version` is exactly `1`; unknown versions refuse enablement.
- `gateway_id` is a canonical bounded identifier and matches the audience used in signed-request validation.
- `listen` is explicit; no wildcard port zero in production; the address must be a concrete host and port. A public bind is allowed only with `tls.mode = "gateway"` or a validated proxy-fronted bind restricted as in §5.4.
- `advertise_url` is an absolute `https://` URL with no credentials, query, or fragment; it MUST match an entry in `allowed_hosts` and the card URL when the card is enabled.
- `allowed_hosts` is nonempty and contains exact normalized host authorities. Wildcards, empty strings, and unparsed values are rejected.
- `allowed_origins` contains exact `scheme://host[:port]` origins or is empty. Wildcard `*`, `null`, prefix wildcards, and userinfo are rejected. Requests with an `Origin` header are accepted only if that exact origin is listed.
- `gateway_agent` is a valid non-operator agent name assigned to the local node in the accepted roster, has its own enrolled key, and is not the same as any interactive/admin agent configured by the operator.
- `auth.mode` is exactly `signed_request`; optional mTLS is a separate second-factor profile layered on signed requests and MUST NOT be an alternative authentication mode that bypasses signed-request timestamp, nonce, and replay checks. `caller_registry_file` resolves beneath an approved local root, is owned by the daemon account, is mode `0600`, and is readable.
- `tls.mode` is exactly `gateway` or `reverse_proxy`. In `gateway` mode, certificate and key files exist, are readable, match, are not expired or not-yet-valid, and key file permissions exclude group and other access. In `reverse_proxy` mode, `proxy.trusted_cidrs` is nonempty and does not include `0.0.0.0/0` or `::/0`; the backend bind address is loopback, private, or a Unix socket protected by filesystem permissions.
- `proxy.trusted_cidrs` contains only canonical CIDR ranges. When `tls.mode` is `gateway`, forwarded headers are not trusted unless an explicit trusted-proxy configuration is approved; default is to ignore/reject forwarded metadata from all sources.
- `revocation.reload_interval_seconds` is at least 1 and no greater than 5; `max_staleness_seconds` is at least the reload interval and no greater than 30.
- Limit values are positive, internally consistent, and bounded above by hard implementation maxima. Fixed hard implementation maxima (not configurable): header 64 KiB, body 4 MiB, text 64 KiB, response 64 KiB, parts 32, connections 256, global inflight 128, per-caller inflight 16, rate 600/minute, burst 50, gateway queue share 50%, handler/read/write timeout 60 seconds, deadline 86400 seconds. Hard maxima cannot be raised by configuration; values above them refuse enablement, and operator-configurable values within them are validated.
- Audit cannot be disabled for authenticated public enablement; its stream directory is writable and durable.

Any failure when `enabled` is true MUST result in the gateway not listening, a clear safe diagnostic (configuration field name, not secret values), and an audit event. Per approved OD-12, the daemon's direct service continues; invalid gateway configuration disables only the gateway and reports a safe diagnostic and audit event.

When `enabled` is false, partial or stale gateway configuration MUST NOT bind or start any gateway listener. Legacy `google_a2a.listen` on a non-loopback address MUST be refused (not merely warned), and the refusal message must direct migration to `public_gateway`.

### 5.3 Gateway TLS requirements

In direct gateway TLS mode:

- Serve HTTPS with a configured certificate chain and private key. Do not auto-generate a long-lived self-signed public certificate.
- Require TLS 1.2 or higher; prefer TLS 1.3 where available. Disable TLS 1.0, 1.1, compression, renegotiation, and NULL/RC4/3DES-style cipher suites.
- Do not expose an HTTP listener on the same public port. Redirects are not an acceptable substitute for TLS enforcement; plaintext `message/send` MUST be refused before authentication or body processing.
- Verify the certificate at startup and fail closed on unreadable, mismatched, expired, or unusable material.
- The Agent Card and `advertise_url` MUST use `https://`.
- Keep server timeouts, header limits, connection limits, and request limits in §6–§7 applied to the TLS server as well as behind a proxy.
- Document certificate renewal and rotation. Reloading certificate material must be atomic; per approved OD-14, reload is atomic, a failed reload keeps only still-valid old material or fails closed, and certificate expiry is monitored.

### 5.4 Trusted reverse-proxy requirements

A trusted reverse proxy is permitted only when all of the following hold:

- `tls.mode` is `reverse_proxy`; the proxy terminates TLS with the same version and cipher floor as §5.3 and publishes an `https://` endpoint.
- The gateway backend listener is reachable only from the proxy: loopback, a private interface restricted by firewall, or a local Unix socket with restricted permissions. The deployment guide MUST show how to verify the backend is not publicly reachable.
- Every request's immediate source address matches `proxy.trusted_cidrs`. Requests from any other source are rejected before authentication, with no body read beyond cheap limits.
- The proxy overwrites, removes, or prevents client-supplied forwarding headers from reaching the gateway. The gateway MUST reject a request from an untrusted source that carries any `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, or forwarded-identity header with a security-relevant name.
- Forwarded metadata from a trusted proxy is used only for:
  - Client IP attribution for rate limiting and audit when `trust_forwarded_for` is true;
  - Scheme validation when `require_https_forwarded_proto` is true, requiring the first trusted hop to show `https`;
  - Host/authority consistency checks against `allowed_hosts`.
- The gateway MUST NOT accept caller identity, agent identity, caller key, admin flag, source port, or authorization result from forwarded headers in baseline.
- If a chain contains multiple proxies, only explicitly listed immediate proxies are trusted; the gateway uses the rightmost untrusted client address according to the proxy chain contract or rejects an ambiguous/unparseable chain. It MUST NOT blindly trust the leftmost value.
- The proxy MUST preserve HTTP method, path, body bytes, authentication headers, content type, and relevant request size; it MUST NOT transform, rewrite, or inject JSON-RPC fields. The proxy timeout and body/header limits MUST be at least as strict as the gateway's, and the proxy MUST NOT retry non-idempotent POST requests automatically.
- The deployment guide must include firewall/proxy checks and a test proving the backend rejects direct connections.

---

## 6. API contract, strict validation, deadlines, and replay

### 6.1 HTTP route and method contract

| Method and path | Behavior |
|---|---|
| `GET /.well-known/agent-card.json` | Optional minimal Agent Card only when `card.enabled` is true; unauthenticated by A2A convention, rate-limited, exact Host allowlist, no cacheable sensitive data |
| `POST /rpc` | Authenticated JSON-RPC `message/send` endpoint |
| `POST /` | Unsupported legacy alias; rejected with 404. Clients MUST use `/rpc`. |
| `OPTIONS /rpc` | CORS preflight only for an exact allowed origin; no auth bypass |
| Any other method/path | 404 or 405 with minimal body; no reflection of path or internal routing |

Query strings are prohibited on every route and are rejected before authentication. Unknown `Content-Type` parameters, content encodings, transfer encodings, and formats are rejected. A request body is required for `message/send` and MUST be a single JSON object, not an array or batch. JSON-RPC batch requests are not implemented and are rejected.

`Content-Type` MUST be exactly `application/json` (optional canonical `charset=utf-8` may be accepted only if explicitly specified in the contract; the default recommendation is exact `application/json`). `Accept` must accept JSON or be absent. `Content-Encoding` MUST be absent or `identity`; compressed bodies are rejected to prevent decompression amplification. Response `Content-Type` is `application/json; charset=utf-8` or `application/json`.

### 6.2 Strict JSON and JSON-RPC schema

The parser MUST:

- Limit body bytes before parsing, reject invalid UTF-8, reject NUL and disallowed control characters, limit nesting depth, limit total members/strings/array lengths, and reject trailing data.
- Reject duplicate member names at every object level, reject case-insensitive field variants, reject unknown fields, and reject unexpected null values.
- Use exact JSON types; integers must be within the interoperable safe integer range and strings exact.
- Reject a JSON-RPC request if `jsonrpc` is not exactly `"2.0"` or `method` is not exactly `"message/send"`.
- Reject the `SendMessage` alias; require exactly `message/send` (approved OD-10).
- Require `id` to be a string of 1 to 64 ASCII safe characters or a safe integer; reject null, objects, arrays, floats, and booleans. Echo the exact validated `id` in the response. The `id` is not a replay key or idempotency key.
- Require `params` to be an object with exactly the `message` member; reject all other parameter members, including any task, stream, push, or extension members.
- Require `params.message` to be an object with only these allowed fields:
  - `role`: required, exactly `"user"` in v1.
  - `contextId`: optional string, 1–64 ASCII characters from a documented safe set (letters, digits, `_`, `-`, `.`, `:`), no control or whitespace, echoed exactly or rejected.
  - `messageId`: optional canonical lowercase UUIDv4 or UUIDv7 string; reject other UUID versions, uppercase or noncanonical forms, and use it for idempotency derivation (approved OD-10).
  - `parts`: required array of 1–8 objects, each with exactly:
    - `kind`: required, exactly `"text"`;
    - `text`: required nonempty UTF-8 string, no NUL, bounded length; total concatenated text bounded by `max_text_bytes`.
  - `metadata`: optional object with only the allowed members:
    - `peer`: optional destination selector, either canonical roster node ID or `node/agent` with valid agent name; MUST be in the caller's destination allowlist; if absent, the caller's configured default destination is used only if present and allowed;
    - `deadline`: optional RFC 3339 UTC timestamp with exactly three fractional digits and terminal `Z`, bounded as in §6.3;
    - `idempotency_key`: unsupported in v1 and MUST be rejected; native idempotency is derived only from a validated `messageId` (approved OD-10).
- Reject `type`, `mediaType`, `url`, `data`, `file`, `bytes`, `role` values other than `"user"`, `referenceTaskIds`, `extensions`, `taskId`, `status`, `final`, `pushNotification`, `historyLength`, `attach`, `attach_data`, `allow_long_text`, `broadcast`, `delegation`, `data_class`, `correlation_id`, and `in_reply_to` in this gateway profile. These are either unsupported A2A features or native fields that only the local API may set.
- Preserve text semantics exactly: require valid UTF-8, reject NUL. Allow 1–8 text parts and concatenate their text values in array order with one LF (U+000A) between parts, with no leading or trailing added LF; `max_text_bytes` bounds the concatenated UTF-8 byte length. No trimming, Unicode normalization, HTML stripping, or template expansion is permitted (approved OD-10).
- Reject unknown `metadata` members and any field whose only effect would be routing, identity, authority, kind, attachment, broadcast, or deadline extension.

### 6.3 Deadline and timeout validation

- Each HTTP request has a server-side deadline shorter than or equal to `handler_timeout_seconds` (proposed 15 s) covering authentication, parsing, authorization, quota checks, and native enqueue submission. Delivery to the destination is asynchronous and governed by the native envelope deadline; the HTTP request MUST NOT wait for delivery.
- If `metadata.deadline` is present, parse it strictly as RFC 3339 UTC with exactly three fractional digits and terminal `Z`. It MUST be in the future with a small clock allowance, MUST NOT exceed `now + max_deadline_seconds`, and MUST be at least the configured minimum (for example, one second). Absent means the gateway sets the configured default deadline. Expired, malformed, sub-second-noncanonical, or overlong deadlines are rejected before submission.
- The gateway MUST pass the validated deadline as the native submission deadline (`deadline_s`), rounded down conservatively to whole seconds, never extending beyond the caller's validated request and never exceeding the configured maximum. The native send path still applies its own deadline bounds (`internal/daemon/local.go:493-501`).
- A client disconnect or server deadline cancellation MUST release concurrency slots, rate tokens where appropriate, and any submission reservation; it MUST NOT leave an orphaned queued message after an unauthenticated or unauthorized request.
- Clock rollback, loss of trusted time above the configured uncertainty, or inability to compare deadline timestamps MUST fail closed for authenticated requests.

### 6.4 Replay, idempotency, and duplicate suppression

- Every externally authenticated request MUST carry a fresh nonce and timestamp bound into the signature. The gateway records the nonce in a bounded durable replay store before admitting the request; a duplicate nonce is rejected as a replay with no side effect.
- Replay records are keyed by `gateway_id`, caller key identifier, and nonce. They are retained for at least twice the allowed clock skew plus the maximum request handling time (matching §4.2 and OD-8), and are not evicted to make room for newer admissions while still live.
- The JSON-RPC `id` is only a response correlation identifier, not an idempotency key.
- When a validated `messageId` is present, the gateway derives a native idempotency key bound to the caller principal and message ID (for example, a canonical length-delimited or digest form that cannot collide across callers). Repeated logical retries with the same authenticated caller and same validated message ID and same payload MUST reuse the native idempotency behavior and return the original result or a conflict without creating another outbox row. A reused key with a different destination, payload, content type, or kind MUST return a conflict and MUST NOT overwrite the original row.
- When no `messageId` is present, the gateway generates a new native message identity per accepted request and cannot suppress duplicate logical operations across separate HTTP requests. The response MUST make this distinction visible in documentation; applications needing duplicate suppression should send a validated `messageId`.
- Replay or idempotency state unavailability MUST fail closed for authenticated messaging, not silently degrade to no-replay protection.

### 6.5 Sanitized errors and bounded responses

The gateway MUST use stable error categories and fixed sanitized messages. Native errors MUST NOT be passed through verbatim because they can disclose roster sequence, policy details, internal paths, or whether a destination exists.

Suggested mapping (exact numeric codes remain an implementation detail subject to compatibility review):

| Condition | HTTP status | JSON-RPC style category | Notes |
|---|---|---|---|
| Malformed HTTP/JSON/schema | 400 | invalid request / parse error | Do not echo raw parser error or raw field values |
| Unauthenticated / expired / replayed auth | 401 or 403 | unauthorized | Coarsened message; never reveal whether key exists except stable auth failure |
| Authorization denied / destination not allowed | 403 | forbidden | Uniform for unknown or disallowed destination |
| Method or path unsupported | 404/405 | method not found | No internal route names |
| Oversized body/header/response | 413 | invalid request / too large | Close connection or send bounded error |
| Rate, concurrency, or quota exceeded | 429 or 503 | resource limit | Include bounded `Retry-After` only when safe |
| Gateway unavailable / replay or audit store unavailable | 503 | unavailable | Retryable, no side effect |
| Native send refusal after authorization | 409 or mapped safe category | conflict / unavailable | Sanitized; no native error text, no roster details |
| Accepted | 200 | result | Bounded fixed structure |

Success responses MUST contain only bounded fields needed by an A2A client: task/message identifier, status state, bounded `contextId`, and minimal metadata such as native message ID and canonical destination. They MUST NOT echo arbitrary caller metadata, internal agent lists, roster data, internal queue state detail, or unvalidated strings. The total encoded response MUST be bounded by `max_response_bytes`; if construction would exceed the bound, the gateway returns a bounded safe error and records an audit event. Response writing uses a limit-aware writer; no chunked unbounded streaming, streaming responses, or server-sent events are implemented.

---

## 7. Resource protection and bounded processing

### 7.1 Budget model

Budgets are layered so unauthenticated traffic cannot consume authenticated caller quota and authenticated callers cannot starve each other or direct messaging.

| Budget | Scope | Enforcement point | Behavior on exhaustion |
|---|---|---|---|
| Connection cap | All gateway connections | Accept/listener wrapper | Reject/close with bounded response; no backlog growth |
| Header/body size | Connection/request | HTTP server and MaxBytesReader | Reject 413; stop reading |
| Read/header/write/idle timeouts | Connection/request | HTTP server | Close connection |
| Handler deadline | Request | Request context + timers | Cancel processing; release slots; no queue after deadline |
| Unauthenticated rate | Source IP (resolved only through trusted proxy rules) | Pre-auth fixed-window/token bucket | Reject 429 before body parse; bounded audit counter |
| Global inflight | All RPC handlers | Semaphore | Reject 503/429 immediately; no unbounded waiting queue |
| Per-caller inflight | Caller principal | Semaphore | Reject 429 immediately for that caller |
| Per-caller request rate | Caller principal | Token bucket | Reject 429 with Retry-After |
| Per-caller pending quota | Caller principal | Count of accepted-but-not-terminal gateway submissions or native queue rows | Stop accepting new sends; do not delete other callers' rows |
| Gateway queue share | Gateway as a class | Reserved-capacity admission control in native send path | Gateway cannot use capacity reserved for direct/local sends |
| Audit/log rate | Source and global | Aggregated counters + sampled/aggregated security events | Preserve first/last and counts; never drop required acceptance decisions |
| Response size | Request | Limit-aware writer | Safe bounded error or truncation refusal; never unbounded |

Approved initial numeric defaults are in §5.1 (OD-9); every budget is operator-configurable within the fixed hard maxima in §5.2 and effective values are reported safely by local health/diagnostics.

### 7.2 Processing rules

- Enforce cheap checks first: connection source, TLS status, exact route/method, Host/Origin, header size, declared body size, and pre-auth rate before expensive body hashing, signature verification, JSON parsing, or audit expansion.
- Do not allocate or parse based on unauthenticated declared lengths; use bounded reads and reject early on limit.
- Bound concurrency of expensive cryptographic verification in addition to handler concurrency.
- Reject compressed bodies and prohibit decompression in the gateway path.
- Bound all maps, slices, strings, header values, JSON depth, arrays, and per-request object counts.
- No request may wait unboundedly for a queue slot, audit lock, replay-store lock, or native send lock. Waiting is limited by the request deadline and then rejected without side effect.
- On overload, prefer rejecting new gateway work with 429/503 and preserve native direct peer listener capacity, local API responsiveness, existing queued messages, acknowledgements, and operator recovery operations. Do not sacrifice direct-messaging capacity to keep the public gateway accepting traffic.
- Resource accounting MUST be race-free under `go test -race`; concurrent identical replay requests MUST result in at most one accepted admission and one reject/conflict.
- Gateway panics MUST be recovered per request, audited with safe fields, and returned as a sanitized 500/503 without taking down the daemon or listener process.

---

## 8. Audit, revocation, management isolation, and failure isolation

### 8.1 Audit events and redaction

Every request reaching the gateway MUST produce exactly one terminal decision event (accepted, denied, rejected, rate-limited, unavailable) and any required phase event without duplicating payload data. Required fields:

| Field group | Content |
|---|---|
| Identity | Event time, event ID, gateway ID, gateway request ID, whether caller was authenticated, caller principal if verified, caller key ID if verified, source address and whether it came through a trusted proxy |
| Request | Method, route, bounded JSON-RPC ID digest or value if safe, HTTP status, stable error code, reason code, destination node/agent if validated, operation (`message/send`), kind if validated, declared/actual payload byte count, content type if validated, deadline if validated |
| Decision | Accepted/denied/rejected/rate-limited/unavailable, authorization rule or allowlist entry reference, replay/idempotency outcome, native message ID only after successful native acceptance, no native error text |
| Configuration | Registry generation/revision, config generation/revision, revocation sequence or snapshot ID where applicable |
| Not recorded | Raw bearer credentials, signatures, private keys, full request or response bodies, message text, attachments, nonce secrets if reusable, full TLS material, roster secret data, internal file contents, unrelated agent data |

Additional required administrative events: gateway enablement/disablement, configuration validation refusal, registry reload success/failure/revocation, key rotation, TLS material reload failure, listener start/stop/failure, replay-store/audit-store failure, and overload activation/deactivation.

Redaction rules:

- Audit and diagnostics use structured JSON fields with allowlisted keys; never dump request headers wholesale.
- Error messages and logs MUST NOT include caller-supplied metadata other than bounded validated fields already permitted in the schema.
- Authentication failures are logged coarsely with key identifier only if that does not enable enumeration; repeated failures are rate-aggregated to prevent log flooding.
- Audit records are appended durably using the existing audit facility or an equivalent durable stream under restricted permissions. For accepted requests, the authorization decision MUST be durable before or atomically with native submission; if audit is unavailable, authenticated messaging MUST fail closed when `fail_closed_on_unavailable` is true (required for public enablement).
- Audit retention follows the existing 30-day rotation policy unless a stricter deployment policy is configured; the retention and backup procedure are in the deployment guide.
- Audit deletion, rotation failure, or truncation is a security-relevant operational event and must be reported by local diagnostics.

### 8.2 Revocation window and key lifecycle

The caller registry is the authoritative local source for caller principals and keys. It has a version/revision, owner/permission checks, and atomic replacement.

- The gateway reloads the registry on a bounded interval of at most 5 seconds and on an authenticated local administrative reload/revoke signal if provided.
- The maximum documented revocation window is 30 seconds under normal operation: after `enabled: false`, key removal, revocation, or `not_after` passes, no new request may be accepted beyond the configured `max_staleness_seconds` (proposed 30 s).
- Registry entries support independent `enabled`, `not_before`, `not_after`, and key-level revocation. Key rotation allows a bounded overlap of old and new keys; removing the old key is audited.
- If the registry is unreadable, invalid, stale beyond `max_staleness_seconds`, or fails integrity/ownership checks, the gateway MUST fail closed for authenticated requests rather than continue with a stale cached view. Readiness diagnostics must report this state.
- Revocation stops new admissions within the window. Already-queued native rows remain under native retention and are not silently recalled; the operator may inspect and purge queued rows through the existing local administrative path with audit. This distinction must be documented to callers.
- Emergency disablement (disable listener, stop proxy exposure, revoke caller keys, rotate gateway agent key) is in §8.5. The expected behavior must be tested with a controlled clock and registry update.

### 8.3 Management-plane isolation

- The public gateway listener has its own mux, HTTP server, limits, and lifecycle; it MUST NOT share the local API mux or route table (`internal/daemon/local.go:53-98`).
- The gateway route allowlist is exactly the Agent Card (if enabled) and JSON-RPC `message/send`. Local API paths such as `/local/v1/*`, credential issuance/revocation, roster, keys, agents, delegation, inbox, ack, complete, cleanup, blob, relay, status, health, stop, and test ingress are not reachable and MUST return 404/405 without authentication bypass.
- The gateway MUST NOT use a loopback HTTP call to the local API with a bearer token. It calls a narrow internal submission capability that:
  - accepts only a verified gateway caller principal and the dedicated gateway agent identity;
  - accepts only the closed text-send fields validated in §6;
  - sets `FromAgent` to the dedicated gateway agent;
  - refuses operator/host/other-agent values and native-only flags;
  - enforces scope, destination, kind, payload, deadline, idempotency, and resource rules;
  - returns sanitized categories without internal strings.
- Gateway code paths MUST NOT read private keys, roster signing keys, operator credentials, caller secrets, or configuration files through request-controlled paths. Key use is limited to the normal native signing operation for the gateway agent.
- The local operator API remains loopback-only and authenticated as today (`internal/config/config.go:206-208`, `internal/daemon/local.go:39-51`). Gateway enablement or disablement MUST NOT relax loopback enforcement or local principal checks.
- The Agent Card, when enabled, is minimal: configured name, protocol version, `message/send` capability, and advertised URL; no roster nodes, peer list, agent list, internal URLs, build metadata beyond a configured version string, proxy address, or error detail. Card requests are rate-limited and Host-validated.
- Recommend separate OS account or sandbox for the gateway listener in hardened deployments if the architecture is later separated; in-process deployment must still preserve the narrow internal capability boundary and document the shared-process residual risk.

### 8.4 Failure isolation

- Gateway configuration validation failure, TLS material failure, registry failure, port bind failure, or listener serve failure MUST result in the gateway being unavailable/closed. It MUST NOT stop or degrade the native peer listener, local API, or direct message delivery.
- The gateway HTTP server runs independently with its own error handling. A `Serve` error closes the gateway listener, marks gateway health unavailable, and emits an administrative audit event; it does not propagate as a fatal daemon error. Requests after failure fail closed; there is no fallback to plaintext or weaker auth.
- Daemon shutdown may stop all components gracefully, but the gateway must not hold the daemon's shutdown or readiness hostage beyond its own configured timeout. The gateway readiness signal is separate from direct-node readiness.
- A panic in gateway handling is recovered per request and bounded; it does not kill the listener or daemon.
- Ordinary direct sends do not depend on gateway configuration, registry, replay store, TLS files, or proxy availability.
- Health/diagnostics should distinguish: daemon up, direct peer listener up, local API up, gateway disabled, gateway enabled-healthy, gateway enabled-unavailable with a safe reason code.

### 8.5 Disablement procedure

The operator must be able to disable public exposure without stopping ordinary direct messaging:

1. **Graceful disable:** set `public_gateway.enabled` to false or invoke the authenticated local disable control if implemented; reload/restart the gateway component (or daemon if configuration loading requires restart). Verify no gateway listener remains and `advertise` endpoint is down.
2. **Immediate emergency disable:** remove upstream proxy/firewall exposure and, if available, stop the gateway listener via local operator control. Stopping the listener MUST leave the daemon and native peer listener running. If only daemon restart is available, document the restart scope and verify direct messaging resumes.
3. **Caller containment:** disable/remove the affected caller registry entry or key, reload; confirm denial within the revocation window; rotate the gateway agent key if gateway identity is suspected; inspect gateway audit and queued rows.
4. **Queue handling:** decide explicitly whether already-accepted queued messages should remain, be inspected, or be purged using existing local administrative mechanisms. Record the decision in audit.
5. **Recovery:** restore valid configuration only after security review; verify TLS, proxy source restriction, caller registry, limits, audit, and a test denied request before re-enabling.
6. **Verification:** run direct messaging send/receive, local health/doctor, and a public denial check; record timestamp and operator action in audit.

---

## 9. Rollout, security gates, and slice breakdown

### 9.1 Security gates

No public enablement until all of the following are complete:

- This design's open decisions resolved and recorded as approved.
- Separate security review completed against this document, the implementation diff, and the deployment guide.
- Threat model updated with gateway-specific boundaries and residual risks.
- All controls in §2.5 implemented with default-off behavior and verified by tests in §10.
- Deployment guide complete with TLS, proxy, allowlist, revocation, monitoring, and disablement procedures.
- Tests for hostile inputs, unauthenticated/unauthorized side-effect freedom, revocation window, resource exhaustion, and gateway outage/direct-messaging continuity passing.
- Release gate verifies newly optional feature remains disabled by default and unsafe legacy non-loopback configuration is refused.
- Operator enablement checklist and rollback/disablement drill recorded.

### 9.2 Slice breakdown

| Slice | Scope | Deliverables | Exit criteria |
|---|---|---|---|
| **4.2a — Configuration, activation boundary, and lifecycle isolation** | New `public_gateway` schema or approved versioned configuration; explicit enablement and validation; separate server/lifecycle; default-off; legacy non-loopback refusal; doctor/health states; gateway config failure does not stop direct daemon (subject to OD-12) | Config structs/helpers, validation, diagnostics, safe logging, tests for every invalid configuration matrix | Zero config starts nothing; incomplete/unsafe config never binds; direct node starts/serves; legacy public bind refused |
| **4.2b — Transport, proxy trust, and caller authentication** | Gateway TLS and trusted reverse-proxy mode; host/origin policy; Ed25519 signed-request verification; durable replay store; caller registry schema/loading; key rotation and revocation reload; optional mTLS/trusted-proxy decisions if approved | TLS loader, proxy source/header checks, auth verifier, replay ledger, registry loader/reloader, tests for TLS/proxy/replay/registry | Publicly enabled listener only over TLS or restricted trusted proxy; all RPCs authenticated before parse; replay and expiry rejected; revoked caller loses access within window |
| **4.2c — Authorization, strict API, and gateway identity** | Caller principal mapping, destination allowlists, closed JSON-RPC/message schema, strict parser, identifier/content-type/size/deadline validation, dedicated gateway agent submission interface, sanitized errors, bounded responses, management isolation | Strict parser/schema validator, authorization engine, narrow internal submission capability, response writer, audit hook points, tests | Every request passes explicit authorization; no caller identity/agent/destination bypass; gateway signs only as dedicated agent with own key; no admin/read/other-mailbox reachability; malformed/oversized/unknown fields rejected |
| **4.2d — Resource protection and audit** | Timeouts, connection/header/body caps, global/per-caller rate/concurrency quotas, pending quota, queue share/reserved capacity for direct messaging, overload behavior, durable redacted audit stream, administrative events, retention/failure behavior | Limiters, admission control integration, audit event definitions/redaction, observability/health counters, race and load tests | Hostile/high-rate/oversized traffic bounded; direct messaging protected under gateway overload; audit captures decisions without secrets/payloads; audit failure fails closed for sends |
| **4.2e — Qualification, deployment guide, and enablement review** | Full acceptance matrix, default-off and disablement drills, deployment guide, security review package, operator checklist, threat-model/SPEC documentation updates | Test report, deployment guide, security review checklist, enablement/rollback runbook, compatibility/limitations note | All §10 tests pass; separate security review signed; deployment guide complete; disablement and direct-messaging continuity demonstrated; final enablement decision recorded |

Slices must preserve default-off and never ship an insecure fallback (for example, accepted plaintext when TLS config is missing, or stale registry acceptance when reload fails). Intermediate slices may leave the gateway unavailable to public callers; that is preferable to exposing an incomplete boundary.

---

## 10. Test and acceptance matrix

### 10.1 Roadmap acceptance criteria mapping

| Roadmap acceptance criterion | Required tests | Pass condition |
|---|---|---|
| Unauthenticated or unauthorized request produces no queued message or privileged side effect | GW-AUTH-01, GW-AUTHZ-01, GW-AC-1, GW-MGMT-01 | No outbox row, inbox row, native msg ID, audit acceptance event, or queue state change; no audit payload leakage |
| Remote requests cannot invoke operator-only operations or access another agent's mailbox | GW-ID-01, GW-AC-2, GW-MGMT-01, GW-MGMT-02 | Operator/host/other-agent identity refused; `/local/v1/*`, credential, roster, inbox, ack, stop, and control routes unreachable; gateway agent cannot be operator/empty; no mailbox read path exists |
| Missing TLS protection, unsafe proxy configuration, or missing authentication prevents public enablement | GW-TLS-01/02, GW-PROXY-01/02/03, GW-AUTH-03, GW-AC-3 | Invalid/unsafe config yields no listener and safe diagnostic; plaintext public bind refused; forwarded identity from untrusted source rejected; proxy backend direct access rejected |
| Oversized, malformed, replayed, and high-rate requests rejected within bounded resource budgets | GW-VAL-01/02, GW-RES-01..05, GW-REPLAY-01/02, GW-AC-4 | Bounded status/errors; memory/CPU/queue/response bounded; direct capacity preserved; no partial side effects; concurrent replay yields at most one admission |
| Revoked caller loses access within documented revocation window | GW-REV-01, GW-AC-5 | After `enabled:false`, key removal/revocation, or `not_after`, no new accepted request beyond configured window; stale/unreadable registry fails closed |
| Gateway outage leaves ordinary direct messaging operational | GW-ISO-01, GW-ISO-02, GW-AC-6 | Killing/failing gateway, closing listener, bad gateway config, or panic does not stop direct peer/local API; direct send/receive and restart verified |
| Separate security review and public deployment guide complete | GW-DOC-01, GW-AC-7 | Security review record and deployment guide present, complete, reviewed; enablement checklist and disablement drill executed |

### 10.2 Detailed test inventory

| Test ID | Scenario | Expected |
|---|---|---|
| GW-DEFAULT-01 | Zero/absent `public_gateway` config | No listener/socket; daemon direct paths unchanged; no gateway card |
| GW-DEFAULT-02 | `enabled:false` with partial stale fields | No listener; no validation-driven public exposure; safe diagnostic if appropriate |
| GW-DEFAULT-03 | Legacy `google_a2a.listen` non-loopback | Refused; warning-only behavior removed; migration guidance returned |
| GW-CONFIG-01 | Each missing/invalid field matrix: schema version, listen, advertise URL, hosts, origins, gateway agent, TLS, proxy trust, auth, registry, audit, limits | Gateway not enabled; no listener opened; safe field-specific diagnostic; audit event |
| GW-TLS-01 | Direct TLS valid, invalid, missing, mismatched, expired, or weak TLS configuration | Valid HTTPS only; invalid refuses enablement; plaintext `message/send` rejected; HTTPS card URL |
| GW-TLS-02 | HTTPS downgrade attempt on public port or proxy mode without TLS assertion | Rejected before auth/parse; no fallback to HTTP |
| GW-PROXY-01 | Trusted proxy source with valid forwarded proto/client metadata | Metadata accepted only for allowed uses; identity still from signed request |
| GW-PROXY-02 | Untrusted source sends `X-Forwarded-For`, `X-Forwarded-User`, `Forwarded`, `X-A2A-Caller` | Rejected before auth; no identity or client-IP trust; no rate-limit evasion |
| GW-PROXY-03 | Direct connection to backend in reverse-proxy mode from non-proxy source | Rejected; deployment check proves backend not publicly reachable |
| GW-ORIGIN-01 | Host mismatch / DNS rebinding-style Host header | Rejected before auth; no card/rpc |
| GW-ORIGIN-02 | Allowed and disallowed Origin, wildcard config attempt, CORS preflight | Exact allowlist behavior; wildcard rejected at config |
| GW-AUTH-01 | No auth, wrong header, malformed signature, unknown key, disabled caller | Uniform 401/403; no body-derived side effect; no outbox row |
| GW-AUTH-02 | Valid signature but bad body hash, path/method/gateway-id binding mismatch | Rejected; no parse side effect |
| GW-AUTH-03 | Weak/legacy shared token config, duplicate headers, oversized auth fields | Public profile refuses shared token; duplicate/oversized rejected cheaply |
| GW-AUTH-04 | Timestamp past/future beyond skew, noncanonical timestamp, malformed nonce | Rejected; no admission |
| GW-REPLAY-01 | Same valid authenticated request replayed within retention, including after restart | First accepted at most once; replay rejected; replay state recovered durably |
| GW-REPLAY-02 | Same caller/messageId same payload retry with new nonce; same messageId different payload/destination | Same-payload retry returns original or idempotent result without second row; mismatch returns conflict; no overwrite |
| GW-AUTHZ-01 | Caller destinations outside allowlist, default destination not allowed, unknown roster node/agent, operator target | Uniform denial; no native call; no roster enumeration difference |
| GW-ID-01 | Caller requests operator/empty/other local agent identity via fields/headers; gateway agent misconfigured to operator or lacking own key | Refused at config or request; gateway signs only as dedicated agent with own key; no host-key fallback |
| GW-ID-02 | Destination verifies gateway envelope identity | Destination sees gateway agent identity from roster/enrolled key; no false external representation |
| GW-MGMT-01 | Requests to `/local/v1/*`, credentials, roster, keys, agents, inbox, ack, stop, blobs, relay, test ingress | 404/405 before auth or safe denial; no state change |
| GW-MGMT-02 | Config/registry/key file permissions wrong, path traversal, symlink, gateway request attempts file path influence | Enablement/reload refused; no gateway-controlled file read |
| GW-VAL-01 | Malformed JSON, duplicate keys, unknown fields, case variants, null, invalid UTF-8, deep nesting, trailing data, batch, wrong JSON-RPC version | Rejected strictly; bounded work; sanitized error |
| GW-VAL-02 | Empty/unknown text parts, nontext kinds, file/data/url parts, wrong role, bad contextId, oversized strings/metadata, caller-supplied native flags | Rejected; no native submission; text rule exact (1–8 parts, single-LF concatenation, `max_text_bytes` on concatenated UTF-8) |
| GW-VAL-03 | Error paths trigger internal native errors; inspect response | No native strings, roster details, policy details, stack traces, or payload echoes |
| GW-VAL-04 | `SendMessage` alias, `tasks/get`, streaming, push, extensions, attachment/broadcast/L3/delegation/reply fields | Unsupported method or field rejected; no alternative path |
| GW-RES-01 | Body/header over limits, declared/actual mismatch, compressed body, chunked slow body | Early bounded rejection; connection timeout/close; no unbounded allocation |
| GW-RES-02 | Slowloris, header flood, max connections, idle connection, read/write timeout | Timeouts and caps enforced; daemon health unaffected |
| GW-RES-03 | Burst above per-caller rate/concurrency and global concurrency; quota exhaustion | Excess requests rejected promptly with 429/503 and bounded `Retry-After`; no unbounded wait queue; slots and tokens restored after cancellation |
| GW-RES-04 | Gateway traffic saturates queues while direct send/local API traffic runs | Direct traffic retains capacity and succeeds; gateway rejects 429/503 without unbounded wait |
| GW-RES-05 | Large contextId/peer/response attempt | Response bounded; oversized response refused safely |
| GW-AUDIT-01 | Inspect audit after accepted, denied, malformed, replay, rate-limited, config, revocation, admin events | Required fields present; exactly one terminal event per request; no secrets/payload/signature/token; durable before accept |
| GW-AUDIT-02 | Audit store unavailable/corrupt; log flooding attempt | Authenticated sends fail closed; bounded aggregated failure counters; no secret leakage |
| GW-REV-01 | Disable caller/key, remove key, expire `not_after`, rotate keys, corrupt/stale registry, controlled clock | Denial within max window; stale/unreadable fail closed; rotation works; already queued rows documented |
| GW-ISO-01 | Gateway listener closed/fails, port bind failure, panic, config error; then direct send/receive | Native peer listener/local API/direct messaging remain operational; gateway unavailable; no plaintext fallback |
| GW-ISO-02 | Disablement drill: config false, emergency stop, revoke caller, inspect/purge, restore | Procedure works without daemon outage; verification recorded in audit |
| GW-CARD-01 | Card disabled/enabled, fields, Host checks, rate limit, enumeration attempt | Disabled by default; enabled card minimal/bounded/rate-limited; no internal inventory |
| GW-AC-1..7 | End-to-end acceptance runs mapped in §10.1 | All pass with evidence captured in test report |
| GW-DOC-01 | Deployment guide review, security review, default-off release check | Documents complete; reviewer sign-off recorded; no unresolved gate items |

### 10.3 Test layers and properties

- Unit and property tests: canonical signature input, timestamp/nonce parsing, strict JSON duplicate/unknown field rejection, destination allowlist matching, limit accounting, registry reload/revocation, redaction allowlist.
- Conformance and integration: two daemons with gateway enabled/disabled, direct peer delivery unaffected, native envelope identity verified at destination, destination receives text exactly per documented concatenation rule.
- Hostile-input tests: fuzzing for JSON and header parsers, randomized replay/concurrency races, oversized inputs, malformed TLS/proxy scenarios, panic paths.
- Performance/soak: sustained gateway load with direct traffic concurrently; memory, goroutine, queue, audit size, and latency bounds observed; cleanup/pruning bounded.
- Release checks: `go test -race` (or the repository's supported race runner), deterministic fixtures, English-only check, documentation checks, default-off verification, and deployment/disablement checklist.

---

## 11. Public deployment guide outline

The separate deployment guide required by the Roadmap acceptance criteria should contain at least:

1. **Scope and prerequisites** — supported OS/version, daemon installed and direct messaging healthy, accepted roster with dedicated gateway agent and its own key, trusted clock source, TLS certificate or proxy plan, local filesystem permissions, backup and audit retention, and a documented owner for caller approvals.
2. **Threat boundary summary** — what TLS/proxy protects, what the gateway authenticates, what it does not claim (external caller identity at destination in baseline), accepted risks, and where the operator remains responsible.
3. **Enablement checklist** — explicit `enabled:false` default, required fields, validation/diagnostic command, exact host/origin allowlists, destination allowlists, caller registry permissions, limit review, and security review sign-off before removing `enabled:false`.
4. **TLS option A: gateway TLS** — certificate chain/key permissions, TLS floor, HTTPS advertise URL, expiry/renewal, test with a rejected plaintext request and a valid HTTPS request.
5. **TLS option B: trusted reverse proxy** — proxy TLS floor, backend loopback/private bind, source allowlist, firewall/reachability check proving no direct backend access, forwarded-header sanitization, timeout/size limits, no request transformation/retry, and allowed proxy identity mode only if separately approved.
6. **Caller onboarding** — generate caller Ed25519 key pair off the gateway host, deliver public key to registry through authenticated local administration, assign caller principal, destination allowlist, limits, date bounds, test positive and negative requests, and record approval.
7. **Configuration reference** — sanitized example for default-off, direct TLS, and proxy deployment; field meanings, defaults, hard maxima, and validation errors; explicit warning against shared bearer tokens and wildcard origins/proxies.
8. **Operations** — health/diagnostics commands, audit inspection and retention, monitoring/alerting on auth failures, 429/503, listener down, registry stale, certificate expiry, disk/audit failures, and how to distinguish gateway health from direct-node health.
9. **Revocation and rotation** — disable/remove caller, key rotation overlap, gateway agent key rotation, TLS certificate rotation, registry reload expectations, documented 30-second window, and queued-row handling.
10. **Disablement and incident runbook** — graceful disable, emergency listener/proxy stop, caller containment, gateway key rotation, queue inspection/purge decision, direct-messaging verification, post-incident review, and re-enablement gate.
11. **Limitations and troubleshooting** — unsupported methods/kinds, no attachments/broadcast/L3/protected kinds, no anonymous callers, browser origin behavior, clock-skew failures, replay-store failures, audit fail-closed behavior, and explicit pointers to the approved decisions in Section 12.
12. **Verification log template** — record configuration version, enabled state, test request identifiers (sanitized), TLS/proxy verification result, revocation-window test, disablement drill timestamp, and reviewer approval.

Deployment documentation must use role placeholders, not real host names, addresses, credentials, or personal identifiers.

---

## 12. Decisions for operator and security review

The operator approved all recommended proposals in this table on 2026-12-26. Numeric resource budgets (OD-9) are operator-configurable within hard implementation maxima. This table records the alternatives considered and the security-review ownership; the recommended proposal column is the approved direction.

| ID | Decision area | Options and tradeoffs | Approved direction | Review owner |
|---|---|---|---|---|
| OD-1 | Caller authentication profile | Ed25519 signed requests; mTLS client certs; scoped opaque bearer; external OIDC/JWT | Signed requests as baseline; optional mTLS as second factor/direct-TLS profile; no shared bearer for public enablement | Security review |
| OD-2 | Gateway envelope authority and represented principal | Dedicated gateway agent only; new signed envelope extension declaring gateway authority and represented local principal; gateway authoring as mapped local agent | Dedicated gateway agent only for 4.2 baseline; any represented-principal claim requires separate signed envelope extension and SPEC/threat-model review; refuse silent local-agent impersonation | Security review / protocol owner |
| OD-3 | Whether destination must verify the external caller identity | Not verifiable in baseline (audit-only local); require explicit signed gateway assertion delivered to destination | Baseline does not claim it; add only with the envelope extension in OD-2 | Operator / security review |
| OD-4 | Caller mapping cardinality and destination selection | One fixed destination per caller; explicit allowlist with caller-selected validated destination; multiple gateway agents per listener | One dedicated gateway agent per listener; per-caller explicit destination allowlist with validated `metadata.peer` or per-caller default; no arbitrary destination | Operator / security review |
| OD-5 | Configuration shape | New `public_gateway` block; version `google_a2a` in place; both with legacy removal timeline | New versioned `public_gateway` block; legacy `google_a2a` loopback-only and deprecated; exact removal schedule to be decided | Operator |
| OD-6 | Agent Card exposure | Always on; explicit off-by-default; public minimal card; authenticated card | Off by default; minimal public card only when explicitly enabled and rate-limited; no internal inventory | Security review |
| OD-7 | Revocation window and queued-message semantics | Numeric window values; whether revocation purges already queued rows | 5-second reload, maximum 30-second window; fail closed on stale/unreadable registry; revocation does not recall queued rows; explicit local purge with audit | Operator / security review |
| OD-8 | Replay and clock tolerances | Allowed clock skew, nonce retention, durable replay store implementation and failure behavior | ±60 seconds skew, retention at least twice skew plus max request duration, durable fail-closed replay storage | Security review |
| OD-9 | Default numeric budgets | Connection, body, header, text, response, concurrency, rate, quota, queue share, deadline values | Proposed defaults in §5.1; must be within hard maxima and tunable by local operator; direct-message reserve is mandatory | Operator / capacity review |
| OD-10 | Compatibility surface | Keep or reject `SendMessage` alias, `/` alias, `agent.json` alias, multiple text parts/newline concatenation, `messageId` format/version | Reject undocumented aliases (`SendMessage`, `POST /`, `agent.json`); canonical `POST /rpc` and `GET /.well-known/agent-card.json`; allow 1–8 text parts concatenated in order with one LF and `max_text_bytes` on the concatenated UTF-8; accept canonical lowercase UUIDv4/v7 `messageId` only; reject `metadata.idempotency_key` | Operator / interoperability review |
| OD-11 | Trusted-proxy identity mode | Never accept forwarded identity; accept only from mTLS-authenticated proxy with signed assertion; accept plain trusted-proxy header only inside loopback | Never accept plain forwarded identity in baseline; permit only signed-request identity across proxy; any proxy identity mode requires separate design and review | Security review |
| OD-12 | Invalid gateway config startup behavior | Refuse daemon startup (current behavior); disable gateway only and keep direct service running | Disable gateway only, report error in diagnostics/audit, keep direct messaging operational; explicit operator action required to fix gateway | Operator / availability review |
| OD-13 | Audit stream, retention, and failure behavior | Existing audit log vs separate gateway stream; retention length; fail-closed sends on audit unavailable | Durable gateway decision events in restricted audit stream with existing 30-day minimum; accepted sends fail closed if audit is unavailable; administrative events retained | Security review / operations |
| OD-14 | TLS floor and certificate reload policy | TLS 1.2 vs 1.3 minimum; reload failure behavior; cipher policy | TLS 1.2 minimum, prefer 1.3, AEAD-only policy; atomic reload with fail-closed on invalid new material and expiry monitoring | Security review / operations |
| OD-15 | Caller registry integrity and administration interface | File-only registry; local signed registry; authenticated local admin API for add/revoke/reload | Protected local file plus authenticated local administrative path if existing operator API is extended; file-only is acceptable for initial slice if permissions and reload are verified | Operator / security review |
| OD-16 | Public caller authentication strength requirements | Require hardware-backed/mTLS for all; allow software Ed25519 keys; per-caller risk tiers | Allow software Ed25519 baseline with documented key protection; optional mTLS/hardware tier for high-assurance callers | Security review |
| OD-17 | Gateway process isolation | In-process narrow interface only; separate process/account for gateway listener | In-process narrow capability for 4.2 implementation, with separate-account/process hardened profile documented as future work | Security / architecture review |
| OD-18 | Public exposure of gateway agent identity | Public card names gateway agent/node; hidden identity behind opaque URL; per-deployment labeling | Card off by default; if enabled, only configured public labels; deployment owner chooses how much identity is disclosed | Operator / security review |
| OD-19 | Rate-limit/abuse response visibility | Return 429 with `Retry-After` vs uniform 503; expose counters in health | Return bounded 429 with Retry-After for authenticated callers; uniform coarse response for unauthenticated sources; local diagnostics show counters | Security review / operations |
| OD-20 | Dependency on Stage 4.1 protected delegation | Gateway only ordinary text; gateway permitted to emit protected envelopes later | Gateway baseline emits only ordinary `msg.text`; any protected delegation path is out of scope until separately designed and reviewed | Protocol owner / security review |

---

**End of design.** Implementation proceeds under the approved decisions and requires completion of the security gates in §9.1. No production code, test, configuration behavior, or public enablement is changed by this document.
