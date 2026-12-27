# Public A2A gateway deployment guide

This guide is the operator and security-review package for the optional public
A2A gateway (`public_gateway`). It uses role placeholders only. Replace every
`<...>` placeholder with a value from the deployment record before applying a
configuration; do not copy placeholder text into a live configuration.

The gateway is **off by default**. An absent block, or a block with
`"enabled": false`, opens no listener, creates no replay or audit state, starts
no registry reload loop, and produces no gateway log or audit noise. The direct
peer listener, local operator API, and ordinary direct messaging are unchanged
while the gateway is disabled, invalid, failed, or overloaded.

Related documents:

- `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md` — approved design and threat model.
- `docs/design/STAGE-4.2-QUALIFICATION-REPORT.md` — acceptance matrix mapping
  and qualification evidence.
- `docs/public-gateway-operator-checklist.md` — fill-in enablement checklist
  and disablement/direct-messaging-continuity drill.
- `docs/threat-model.md` and `docs/SPEC.md` — normative boundary summaries.

## 1. Scope and prerequisites

Scope: one optional in-process public HTTP(S) listener serving only the public
contract routes:

- `POST /rpc` — authenticated JSON-RPC 2.0 `message/send`, mapped to one native
  signed ordinary text envelope (`kind: msg.text`) authored by the dedicated
  gateway agent;
- `OPTIONS /rpc` — CORS preflight only for an exact configured origin;
- `GET /.well-known/agent-card.json` — optional minimal Agent Card only when
  `card.enabled` is true.

No local API, operator, roster, credential, key management, inbox, acknowledgement,
completion, blob, relay, status, stop, or test route is served on this listener.
The gateway does not replace the native peer protocol or Stage 4.1 delegated
credentials.

Prerequisites before enablement:

- A supported operating system and installed build of the daemon, with the
  daemon data directory owned by the daemon account and permissions understood
  by the operator.
- Direct messaging is healthy between the gateway node and every intended
  destination node, and the native peer listener and local API are healthy.
- An accepted roster signed by the trusted coordinator keys. The roster names
  the local gateway node with a dedicated non-operator agent in `agents`, and
  pins that agent's own signing key in `agent_keys` so destinations can verify
  the gateway agent envelope identity. The gateway agent must not be the host,
  the operator, an interactive administrator, or an existing business agent.
- A trusted time source on the gateway host. Signed caller requests use a
  bounded clock-skew window, and stale or rolled-back time fails closed.
- A TLS plan: either gateway-terminated TLS with a certificate chain and
  private key, or an explicitly configured trusted reverse proxy that
  terminates TLS and forwards requests unchanged from a restricted source.
- Protected local storage for the caller registry, replay store, TLS material,
  and audit stream, plus an approved backup and audit-retention policy.
- A named owner for caller approvals, a named security reviewer for enablement
  sign-off, and a recorded change ticket or approval reference.

## 2. Threat boundary summary

| Boundary | What the gateway controls | What it does not claim |
|---|---|---|
| External caller to gateway | TLS at the gateway or at a configured trusted proxy; exact Host and Origin allowlist; per-caller Ed25519 signed request with timestamp, nonce, body digest, durable replay ledger, and registry policy | Caller keys are not a legal identity; a live stolen key works until the caller is disabled and the reload window elapses |
| Gateway to destination | The gateway signs only as its own dedicated enrolled gateway agent, with that agent's own key and no host-key fallback; destination verifies that agent identity from the roster | In the baseline the destination sees the gateway agent identity, not the external caller identity; the caller principal is recorded in gateway audit |
| Resource boundary | Bounded header/body/text/response sizes, request timeouts, connection cap, global and per-caller concurrency, caller rate, pending quota, gateway queue share, and bounded admission | Application budgets do not stop volumetric network attacks; upstream network or proxy capacity controls remain an operator responsibility |
| Management boundary | Separate listener and route contract; narrow submission capability with closed text-send fields; no local API proxy or admin/read route | A fully compromised daemon host or process defeats in-process controls |
| Failure boundary | Invalid configuration, component failure, bind failure, or listener failure disables only the gateway and records a safe status; direct peer listener, local API, and direct messaging continue | Already queued native rows are not recalled by disablement or revocation unless an operator explicitly inspects or purges them |

TLS or a trusted reverse proxy protects the external hop. The signed-request
authentication remains authoritative behind a proxy. Plain forwarded identity
headers such as `X-Forwarded-User`, `X-Remote-User`, `X-Authenticated-User`,
or `X-A2A-Caller` never establish identity. A proxy may supply connection
metadata only from a configured trusted source and only for the documented
rate/audit/scheme/host uses. Forwarded identity modes remain out of baseline.

Residual risks the operator accepts on enablement:

- The destination trusts the gateway agent for messages admitted through the
  gateway; content policy at the destination remains the destination's duty.
- A stolen caller key can be used until revocation takes effect (within the
  configured reload/revocation window).
- Revocation blocks new admissions after the window but does not delete queued
  outbox rows already accepted before revocation.
- The gateway does not provide anonymity; timing, sizes, destinations, and
  gateway identity remain observable.
- A compromised host or reverse proxy can observe or alter traffic available
  to it.

## 3. Enablement checklist

Complete every item and record the result in
`docs/public-gateway-operator-checklist.md` before removing `"enabled": false`
from a live configuration.

1. **Explicit default off.** Confirm the current live block is absent or
   `"enabled": false`. Do not enable with a partial block.
2. **Required fields.** Provide `schema_version: 1`, `gateway_id`, explicit
   non-wildcard `listen`, `https://` `advertise_url`, exact `allowed_hosts`,
   `gateway_agent`, `auth`, `tls`, `revocation`, `limits`, and `audit`.
   `allowed_origins` may be empty only when browser-origin access is not
   needed; every listed origin must be exact.
3. **Validation and diagnostic command.** Run
   `a2a doctor --data-dir <data-dir>` and confirm the `public_gateway` check is
   `pass`; a refusal names the safe field and validation code without echoing
   values. Also inspect startup logs/audit for `gateway_config_refused` on any
   deliberately invalid test configuration, and confirm no listener is bound.
4. **Host and origin allowlists.** List only exact `allowed_hosts` authorities
   that resolve to the public endpoint. List only exact `allowed_origins` used
   by an approved browser client; leave empty if none. Never use `*`, `null`,
   wildcard prefixes, userinfo, or path fragments.
5. **Destination allowlists.** For every caller, list only approved destination
   `node` and optional `agent` values that exist in the accepted roster and
   are assigned to that destination node. Never allow the local gateway node,
   the operator, or an unlisted destination. Keep an explicit default
   destination only if it is also in that caller's allowlist.
6. **Caller registry permissions.** Confirm the registry file is owned by the
   daemon account, mode `0600`, regular file, beneath the data directory, and
   not a symlink. Confirm the replay store directory is a separate protected
   directory beneath the data directory and mode `0700`.
7. **TLS or proxy material.** Confirm certificate/key permissions (key `0600`
   or `0400` owned by the daemon), trust roots, certificate validity, or the
   reverse-proxy source CIDR, HTTPS assertion, and protected backend bind.
8. **Registry review.** Confirm revision is non-zero and increasing, caller and
   key identifiers are canonical, each public key is canonical padded base64
   for a valid Ed25519 key, key dates are RFC 3339 UTC with exactly three
   fractional digits and terminal `Z`, and every caller's limits are at or
   below the gateway hard maxima.
9. **Limit review.** Review header/body/text/response sizes, timeouts,
   connection cap, in-flight caps, caller rates/bursts, unauthenticated source
   rate/burst, pending quota, queue share, and deadlines against expected load
   and direct-messaging capacity. Keep direct-messaging reserve: the gateway
   queue share can never be configured above 50 percent.
10. **Audit and storage.** Confirm the audit stream directory is owner-only
    mode `0700`, writable and durable, the stream name is canonical, audit is
    enabled, and `fail_closed_on_unavailable` is true. Confirm the gateway
    audit stream retention and backup plan.
11. **Security sign-off.** Record the security review approval, deployment
    owner, approval reference, and date before enabling. Enablement without
    recorded sign-off is not authorized.

## 4. TLS option A: gateway-terminated TLS

Use `tls.mode: "gateway"` when the daemon owns the public TLS endpoint.

- **Certificate and key permissions.** Store the certificate chain and private
  key as regular files owned by the daemon account. The key file must be mode
  `0600` (or `0400`) with no group or other access; the certificate public file
  may be world-readable. Keep trust roots in a separate file owned by root or
  the daemon and not group/world-writable. Do not alias the certificate, key,
  and trust-root files.
- **Trust verification.** At startup the gateway verifies the served chain
  against the configured trust roots (or operating system roots when
  `tls.trust_roots_file` is empty), including hostname matching to
  `advertise_url`, certificate validity dates, key usage, and chain signatures.
  A private root or self-signed endpoint requires that anchor in
  `tls.trust_roots_file`.
- **TLS floor.** Configure `min_version` as `"1.2"` or `"1.3"`. TLS 1.2 is the
  minimum accepted floor; TLS 1.3 is preferred where the client supports it.
  Weak protocol versions and non-AEAD suites are not offered.
- **HTTPS advertise URL.** `advertise_url` must be an absolute `https://` URL
  with no credentials, query, or fragment, and its host authority must match
  an entry in `allowed_hosts`. The optional Agent Card uses this URL.
- **Expiry and renewal.** Monitor the served certificate's not-after date from
  the deployment's certificate inventory. Before expiry, install the renewed
  chain/key atomically, verify the files pass startup validation, and restart
  the daemon/gateway component during an approved maintenance window. The
  listener rejects handshakes when the loaded certificate is expired; it never
  falls back to plaintext. `a2a doctor` and health report separate configuration
  validity from the running listener state; monitor certificate expiry
  independently.
- **Rejected plaintext attempt.** After enabling, send a plaintext HTTP request
  to the configured public TLS port (for example, the same path and host over
  `http://`). It must not return a gateway success, must not create an outbox
  row, and must not reach authentication or parsing. Record the result in the
  verification log.
- **Valid HTTPS request.** From a trusted operator workstation, send a signed
  request over HTTPS with the exact allowed Host and the canonical `/rpc`
  path. Confirm a bounded success response, exactly one native outbox row, and
  a terminal audit decision for the request. Then replay the same nonce and
  confirm it is refused without a second row.

## 5. TLS option B: trusted reverse proxy

Use `tls.mode: "reverse_proxy"` only when an approved reverse proxy terminates
TLS and forwards requests unchanged to the gateway backend.

- **Proxy TLS floor.** The proxy must require TLS 1.2 or higher (TLS 1.3
  preferred) and AEAD cipher suites for the public endpoint, and must advertise
  an `https://` URL matching `advertise_url`.
- **Protected backend bind.** Configure `listen` on a loopback or private
  backend address. The daemon validates that the proxy backend bind is local.
  Keep the host firewall or network policy restricted so only the approved
  proxy source can reach that address.
- **Source allowlist.** Configure `proxy.trusted_cidrs` with the canonical
  CIDRs of the approved immediate proxy sources only. The all-address IPv4 and IPv6 prefixes and
  wildcard entries are refused. Set `proxy.require_https_forwarded_proto: true`;
  reverse-proxy mode refuses to start without the HTTPS assertion. Set
  `proxy.trust_forwarded_for: true` only when client-IP attribution from that
  proxy is approved; otherwise leave it false.
- **Reachability check proving no direct backend access.** From a host outside
  the approved proxy source set, attempt to connect to the backend bind address.
  The connection must fail or be refused by the firewall/network policy. From
  the approved proxy host, confirm the backend accepts the proxied request.
  Record both results in the verification log. The gateway also rejects a
  request whose immediate source is outside `proxy.trusted_cidrs`, but that is
  defense in depth, not a substitute for the network check.
- **Forwarded-header sanitization.** Configure the proxy to overwrite or remove
  client-supplied `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`,
  `X-Forwarded-Host`, `X-Real-IP`, and all forwarded identity headers before
  forwarding. The proxy must set exactly one `X-Forwarded-Proto: https` (or an
  equivalent strict `Forwarded` element) and no ambiguous multi-hop chain.
  Forwarded identity headers never establish identity in baseline; plaintext
  forwarded user/agent/admin/caller headers from an untrusted source are
  refused.
- **Timeout and size limits.** Configure proxy connect/read/write/idle
  timeouts, header limits, and body limits at least as strict as the gateway's
  configured limits. Do not enable automatic proxy retries for non-idempotent
  `POST /rpc`; a retry with a fresh nonce could become a distinct accepted
  request if the caller reuses no `messageId`. Preserve method, path, exact body
  bytes, authentication headers, and content type.
- **No request rewriting or retries.** The proxy must not add, remove, or
  transform JSON-RPC fields, inject routing/identity metadata, decompress or
  recompress bodies, or rewrite paths or Host. Keep compression disabled for
  requests; the gateway rejects compressed bodies.
- **Allowed proxy identity mode.** Baseline accepts only signed-request caller
  identity across the proxy. Do not enable a plain forwarded identity header
  mode; any proxy identity mode requires a separate approved design and
  security review.

## 6. Caller onboarding

1. **Generate the caller key pair off the gateway host.** The caller operator
   generates an Ed25519 key pair on the caller's own controlled system. The
   private key never leaves the caller system and is never sent to the gateway
   host or gateway operator.
2. **Deliver the public key through local administration.** The caller
   operator delivers the 32-byte raw Ed25519 public key, encoded as standard
   padded base64, together with the requested `<caller-id>`,
   `<caller-key-id>`, `<gateway-agent>`, destination allowlist, limits, and
   date bounds through the approved local administrative channel. The registry
   file is maintained locally under the daemon account; no gateway endpoint
   accepts registry or file writes.
3. **Write the registry atomically.** Update the caller registry file with a
   new strictly higher `revision`, validate its file mode `0600` and owner,
   and replace it atomically. Reload occurs within the configured
   `revocation.reload_interval_seconds`; verify the live decision behavior.
   For an addition, assign only the approved destination node/agent
   allowlist, optional approved default destination, and limits not exceeding
   the gateway maxima.
4. **Assign the caller principal.** The gateway derives
   `gateway-caller:<caller-id>` only from the registry entry. Do not encode a
   local human, operator, or agent principal in the caller identifier.
5. **Positive probing.** From the caller side, sign a canonical request and
   send `POST /rpc` with the exact Host, `Content-Type: application/json`,
   valid timestamp/nonce/body hash/signature, and an allowed destination.
   Confirm a bounded success response, exactly one native outbox row, and the
   expected audit decision.
6. **Negative probing.** Probe at least: unsigned request, wrong key/signature,
   replayed nonce, timestamp outside skew, disallowed origin/Host, disallowed
   destination, and malformed/unknown JSON field. Confirm each rejection is
   sanitized, produces no outbox row, and is audited with no payload or secret.
7. **Recorded approval.** Record the caller identifier, key identifier, public
   key fingerprint, gateway agent, destination allowlist, limits, date bounds,
   approver role, approval reference, and date in the deployment record.

## 7. Configuration reference

Every example below is sanitized. Values in `<...>` are role placeholders and
must be replaced by the deployment record. The default-off block is literal.

### 7.1 Default-off (absent or disabled)

```json
{
  "public_gateway": {
    "schema_version": 1,
    "enabled": false
  }
}
```

With `enabled: false`, stale or partial fields in the block are ignored and
never cause a listener, socket, reload loop, card, or gateway audit event.

### 7.2 Direct gateway TLS (sanitized)

```json
{
  "public_gateway": {
    "schema_version": 1,
    "enabled": true,
    "gateway_id": "<gateway-audience-id>",
    "listen": "<gateway-bind-address>",
    "advertise_url": "https://<gateway-public-host>/",
    "allowed_hosts": ["<gateway-public-host>"],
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
      "trust_roots_file": "gateway/tls/trust-roots.pem",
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

### 7.3 Trusted reverse proxy (sanitized)

```json
{
  "public_gateway": {
    "schema_version": 1,
    "enabled": true,
    "gateway_id": "<gateway-audience-id>",
    "listen": "<proxy-loopback-or-private-backend-address>",
    "advertise_url": "https://<gateway-public-host>/",
    "allowed_hosts": ["<gateway-public-host>"],
    "allowed_origins": ["https://<approved-browser-origin>"],
    "gateway_agent": "<dedicated-gateway-agent>",
    "auth": {
      "mode": "signed_request",
      "caller_registry_file": "gateway/callers.json",
      "max_clock_skew_seconds": 60,
      "nonce_retention_seconds": 300,
      "replay_store_dir": "state/gateway/replay"
    },
    "tls": {
      "mode": "reverse_proxy",
      "min_version": "1.2"
    },
    "proxy": {
      "trusted_cidrs": ["<trusted-proxy-source-cidr>"],
      "require_https_forwarded_proto": true,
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

### 7.4 Field meanings

| Field | Meaning and rules |
|---|---|
| `schema_version` | Must be exactly `1`. Missing or other versions refuse enablement. |
| `enabled` | Explicit boolean. The zero value/false means the gateway is completely off. |
| `gateway_id` | Canonical gateway audience identifier: 1–64 lowercase letters, digits, `.`, `_`, `-`, starting with a letter or digit. It is bound into signed request input and audit. |
| `listen` | Concrete host:port, no wildcard host or port zero. In `reverse_proxy` mode the host must be loopback or private. |
| `advertise_url` | Absolute `https://` URL with no credentials, query, or fragment; host authority must match `allowed_hosts`; used by the Agent Card. |
| `allowed_hosts` | Non-empty list of exact normalized host authorities (optionally `:port`); no wildcards, userinfo, path, or whitespace. Requests with any other Host are refused before authentication. |
| `allowed_origins` | Optional list of exact `http`/`https` `scheme://host[:port]` origins; `*`, `null`, wildcard prefixes, userinfo, and paths are refused. A request with `Origin` is accepted only when it exactly matches an entry. |
| `gateway_agent` | Dedicated non-operator agent assigned to the local node in the accepted roster with its own enrolled key. It is the only envelope author and signer. |
| `auth.mode` | Must be `signed_request`. Shared bearer tokens are not a public authentication mode. |
| `auth.caller_registry_file` | Path beneath the data directory to the protected caller registry file. Must be owned by the daemon, mode `0600`, regular, not a symlink. |
| `auth.max_clock_skew_seconds` | Positive, at most `60`. Signed timestamp must fall within ± this window. |
| `auth.nonce_retention_seconds` | Positive and at least `2 * max_clock_skew_seconds + handler_timeout_seconds`, fitting in a duration. Must exceed the replay window. |
| `auth.replay_store_dir` | Separate protected directory beneath the data directory, mode `0700`; durable ledger and anchor. |
| `tls.mode` | `gateway` for gateway-terminated TLS or `reverse_proxy` with a protected backend and trusted proxy source. |
| `tls.cert_file` | Gateway mode only: regular readable certificate chain PEM file. |
| `tls.key_file` | Gateway mode only: regular readable private key PEM file; mode `0600` or `0400`, owned by daemon; must match cert. |
| `tls.trust_roots_file` | Optional PEM trust anchors; must be stored separately from cert/key, owned by root or daemon, not group/world-writable. Empty uses system roots; private or self-signed chains must be listed here. |
| `tls.min_version` | Empty (defaults to 1.2), `"1.2"`, or `"1.3"`. Other values refuse enablement. |
| `proxy.trusted_cidrs` | Canonical CIDRs of trusted immediate proxy sources; never all-address ranges. Required in `reverse_proxy` mode and when forwarded metadata trust flags are set in gateway TLS mode. |
| `proxy.require_https_forwarded_proto` | Must be true in `reverse_proxy` mode; otherwise optional and requires trusted CIDRs if true. Trusted proxy must assert `https`. |
| `proxy.trust_forwarded_for` | Optional; when true requires trusted CIDRs. Forwarded client IP is used only from a trusted proxy for attribution/rate/audit, never identity. |
| `revocation.reload_interval_seconds` | `1`–`5`; registry reload loop cadence. |
| `revocation.max_staleness_seconds` | `1`–`30` and at least `reload_interval_seconds`; stale/unreadable registry fails closed. |
| `card.enabled` | Default false. When true, serves the minimal card at `GET /.well-known/agent-card.json`; rate-limited, Host-validated, no inventory. |
| `card.name` | Required non-empty single-line bounded name (max 128 runes, no NUL/CR/LF/tab) when card is enabled. |
| `limits.*` | Positive bounded resource budgets; values above hard maxima refuse enablement. See table below. |
| `audit.enabled` | Must be true for enabled gateway. |
| `audit.event_stream` | Canonical stream name; durable stream is `<data-dir>/log/<event_stream>.jsonl`. Directory must be protected and writable. |
| `audit.fail_closed_on_unavailable` | Must be true for enabled gateway; accepted sends fail closed if the decision audit cannot be durably recorded. |

### 7.5 Defaults and hard maxima

| Limit | Default | Hard maximum |
|---|---:|---:|
| `max_header_bytes` | `16384` | `65536` |
| `max_body_bytes` | `1048576` | `4194304` |
| `max_text_bytes` | `8192` | `65536` |
| `max_response_bytes` | `16384` | `65536` |
| `max_parts` | `8` | `8` |
| `max_context_id_bytes` | `64` | `64` |
| `read_header_timeout_seconds` | `5` | `60` |
| `read_body_timeout_seconds` | `10` | `60` |
| `handler_timeout_seconds` | `15` | `60` |
| `write_timeout_seconds` | `15` | `60` |
| `idle_timeout_seconds` | `30` | `60` |
| `max_connections` | `64` | `256` |
| `max_inflight_global` | `32` | `128` |
| `max_inflight_per_caller` | `2` | `16` |
| `rate_per_caller_per_minute` | `60` | `600` |
| `burst_per_caller` | `10` | `50` |
| `rate_unauthenticated_per_source_per_minute` | `60` | `600` |
| `burst_unauthenticated_per_source` | `20` | `50` |
| `max_pending_per_caller` | `50` | `1000` |
| `gateway_queue_share_percent` | `25` | `50` |
| `max_deadline_seconds` | `3600` | `86400` |
| `default_deadline_seconds` | `300` | `86400` (and at most `max_deadline_seconds`) |

Additional consistency rules: `max_text_bytes <= max_body_bytes`,
`max_inflight_per_caller <= max_inflight_global`,
`burst_per_caller <= rate_per_caller_per_minute`,
`burst_unauthenticated_per_source <= rate_unauthenticated_per_source_per_minute`,
and `default_deadline_seconds <= max_deadline_seconds`.

### 7.6 Validation diagnostics

An invalid enabled block refuses enablement, opens no listener, records a safe
status with `state: "unavailable"`, a field name, and a stable code, logs
`gateway_config_refused`, and writes a gateway configuration refusal audit
event. Values are never echoed. Common codes include:

- `invalid_config_json`, `unsupported_schema_version`;
- `invalid_gateway_id`, `invalid_listen`, `invalid_advertise_url`,
  `advertise_host_not_allowed`, `empty_allowed_hosts`, `invalid_allowed_host`,
  `invalid_allowed_origin`;
- `invalid_gateway_agent`, `gateway_agent_not_in_roster`,
  `gateway_agent_key_missing`;
- `unsupported_auth_mode`, `invalid_caller_registry`,
  `invalid_replay_store_dir`, `not_positive`, `exceeds_hard_maximum`,
  `nonce_retention_too_short`;
- `unsupported_tls_mode`, `invalid_tls_min_version`, `invalid_tls_cert_file`,
  `invalid_tls_key_file`, `invalid_tls_trust_roots_file`, `tls_material_invalid`,
  `tls_cert_not_yet_valid`, `tls_cert_expired`, `tls_trust_unavailable`;
- `invalid_trusted_cidr`, `trusted_cidrs_required`,
  `https_assertion_required`, `proxy_backend_not_local`;
- `out_of_range`, `below_reload_interval`, `invalid_card_name`,
  `limit_inconsistent`, `audit_required`, `audit_fail_closed_required`,
  `invalid_event_stream`, `audit_stream_unavailable`.

**Warnings.** Never use shared bearer tokens for public callers. Never use
wildcard hosts, wildcard origins, `null` origins, all-address proxy CIDRs, or
unrestricted proxy trust. The public profile refuses them structurally; do not
attempt to bypass validation by putting a legacy `google_a2a` adapter on a
non-loopback interface. Legacy `google_a2a` remains loopback-only and
deprecated for development compatibility.

## 8. Operations

### 8.1 Health and diagnostics

- `a2a doctor --data-dir <data-dir>` validates the `public_gateway` block
  read-only and reports `public_gateway` pass/fail with safe field/code detail.
  It does not replace a live listener health check.
- `GET /local/v1/health` on the loopback local operator API reports:
  - `public_gateway`: the safe gateway status (`state`: `disabled`,
    `unavailable`, or `listening`; optional `field`, `code`, `reason`), with no
    configuration values, addresses, or internal error text;
  - `public_gateway_health`: a bounded report with enabled/available state,
    overload state, decision/rejection counters, admission gauges, queue share
    gauges, and audit stream status. The report never contains payloads,
    credentials, caller text, or configuration values.
- Direct-node health remains separate: the node can be healthy and serving
  direct messaging/local API while `public_gateway.state` is `disabled` or
  `unavailable`. Conversely, a `listening` gateway does not imply peer
  connectivity for a destination; check native peer health and delivery rows
  separately.
- Startup logs and audit distinguish configuration refusal (`gateway_config_refused`)
  from runtime unavailable (`gateway_unavailable`, `gateway_listener_failed`)
  and listener start/stop (`gateway_enabled`, `gateway_listener_started`,
  `gateway_listener_stopped`, `gateway_disabled`). A failed gateway start never
  stops the daemon; the direct peer listener and local API stay up.

### 8.2 Audit inspection and retention

- Gateway decision and administrative events are appended durably to
  `<data-dir>/log/<event_stream>.jsonl` (for example, `log/gateway.jsonl`) with
  owner-only permissions, a per-record integrity chain, redaction to a closed
  schema, and bounded rotation.
- Default rotation/retention follows the repository 30-day policy: the active
  stream rotates at the configured byte ceiling and retained archives are
  bounded; rotated archives are compressed with names derived from the stream
  and generation. Preserve the protected audit-state anchor alongside the
  stream directory; do not delete or replace it independently.
- Inspect audit records with operator-approved tools under the daemon account.
  Never copy payloads, credentials, signatures, or caller private data into
  tickets or logs. Audit records contain identifiers, safe codes, decisions,
  and integrity metadata only.
- If the stream file is tampered with, truncated, replaced, loses its anchor,
  or fails permission checks, the stream fails closed. Accepted sends then
  return a sanitized unavailable response before native submission; the audit
  stream status in health reports unhealthy.

### 8.3 Monitoring and alerting

Alert on at least:

- **Authentication failures:** rising `denied` or rejection reasons such as
  `unauthenticated`, `replay_detected`, `caller_inactive`,
  `registry_unavailable` in audit aggregated counters/metrics; preserve bounded
  aggregation rather than logging raw headers or bodies.
- **Throttling responses:** rises in HTTP `429`/`503`, reasons `rate_limited`,
  `gateway_queue_full`, `pending_quota_exceeded`, `inflight_exhausted`; check
  direct-messaging latency and success separately.
- **Listener down:** `public_gateway.state` not `listening` when intended to be
  enabled, `gateway_listener_failed` audit event, bind failure code
  `bind_failed`, or refused TCP/TLS checks to the advertised endpoint.
- **Stale registry:** `gateway_registry_reload_failed` audit event, health
  `registry_unavailable`, or caller authentication suddenly failing with
  registry unavailable; verify registry file ownership/mode/schema/revision.
- **Certificate expiry:** certificate inventory/monitoring on the served chain
  and trust anchors; a failed startup or handshake due to expiry refuses
  service and requires renewal/restart.
- **Audit failure:** `gateway_audit_store_failed`/health audit status
  unhealthy, `audit_unavailable` rejections, or zero audit growth while
  traffic exists; fix storage permissions/space before accepting traffic.
- **Overload:** `overloaded` flag or overload activation/deactivation audit
  events; overload must reject gateway work promptly without blocking direct
  traffic.

### 8.4 Distinguishing gateway health from direct-node health

- Direct node up: local API and peer listener accept connections, native peer
  health/doctor pass, and direct send/receive works.
- Gateway disabled: `public_gateway.state` is `disabled`; no gateway listener
  is bound; no gateway audit noise on a fresh startup.
- Gateway enabled healthy: `public_gateway.state` is `listening`,
  `public_gateway_health.available` is true, audit is healthy, and a known
  denied probe plus a known accepted loopback/local test behave correctly.
- Gateway enabled unavailable: `public_gateway.state` is `unavailable` with a
  safe field/code; direct paths must still pass. Diagnose configuration, bind
  conflict, TLS material, registry/replay/audit storage, or listener failure
  from the safe code and logs without exposing configuration values.

## 9. Revocation and rotation

- **Disable or remove a caller.** Edit the registry with a higher `revision`,
  setting `enabled: false` for the caller or key, or removing the key/caller,
  and replace the file atomically. The reload loop runs at
  `revocation.reload_interval_seconds` (1–5 seconds). The documented maximum
  revocation window is 30 seconds under normal operation, bounded by
  `revocation.max_staleness_seconds`; no new request may be accepted beyond the
  configured window. If the registry becomes unreadable, invalid, stale, or
  fails ownership/integrity checks, authenticated requests fail closed with a
  sanitized unavailable response and health/audit report the failure.
- **Key rotation overlap.** A caller may have up to two keys in the registry
  for a bounded overlap. Add the new key with its `not_before`/`not_after`
  window and a higher revision, verify the caller can authenticate with the
  new key, then remove the old key with a further revision. Removing a key
  ends that key's access within the reload window; record the rotation and
  approval reference.
- **Gateway agent key rotation.** Rotate the dedicated gateway agent's key
  through the existing local agent-key administration and publish a roster
  update that pins the new agent key, then replace/retire the old key under the
  approved maintenance procedure. The gateway never falls back to the host key
  or another agent's key; a missing, unbound, or mismatched gateway agent key
  refuses enablement/startup. Verify a destination still accepts the gateway
  agent envelope after rotation.
- **TLS certificate rotation.** Install renewed chain/key files atomically and
  restart the gateway component/daemon in a controlled window so startup
  validation loads the new material. Confirm the served chain and expiry,
  re-run the plaintext rejection and valid HTTPS request probes, and record the
  verification. Never weaken TLS to plaintext during renewal.
- **Registry reload expectations.** The caller registry is the local
  authoritative source. A reload requires a higher revision for changed
  content; an unchanged file with the same revision and digest is accepted and
  refreshes the load timestamp. A rollback, same-revision content change,
  unreadable file, permission change, or expired staleness fails closed. Audit
  records include the registry revision for accepted decisions.
- **Queued-row handling.** Revoking a caller or disabling the gateway stops new
  admissions within the window; it does **not** delete or recall native outbox
  rows already accepted before revocation. Inspect queued rows through the
  existing local administrative path, decide explicitly whether to retain,
  complete, or purge them, and record the decision in audit. Do not purge
  another caller's or an unrelated direct-message row.

## 10. Disablement and incident runbook

1. **Graceful disable.** Set `public_gateway.enabled` to `false` in the live
   configuration and restart the daemon (or reload the gateway component if an
   approved local control is installed). Confirm no gateway listener remains
   bound on the configured port and the advertised endpoint is down. Confirm
   direct messaging and local API health are unaffected. Startup with the
   disabled block produces no gateway listener or gateway audit noise.
2. **Immediate emergency disable.** Remove upstream proxy or firewall exposure
   first, then stop the gateway listener through the approved local daemon
   stop/restart path or local disable control if present. Stopping the gateway
   listener leaves the native peer listener and local API running. If only a
   daemon restart is available, document that scope, perform an orderly stop,
   and verify direct messaging resumes.
3. **Caller containment.** Disable or remove the affected caller key/caller in
   the registry with a higher revision and reload. Confirm denial within the
   revocation window. If gateway identity is suspected, rotate the dedicated
   gateway agent key. Inspect gateway audit and queued native rows.
4. **Queue decision.** Decide explicitly whether already accepted queued rows
   remain, are inspected, completed, or purged through existing local
   administrative mechanisms. Revocation itself does not recall them. Record
   the decision and operator role/reference in audit or the incident record.
5. **Recovery.** Restore valid configuration only after security review.
   Verify TLS or trusted proxy restrictions, caller registry, limits, and
   audit storage, then run a known-denied request and a known-accepted request
   on loopback or with an approved test caller before re-enabling public
   exposure.
6. **Verification.** Run direct messaging send/receive, local health/doctor,
   and a public denial check. Record timestamp, operator role, actions, and
   outcome in the incident record and the drill form. Never include secrets,
   payloads, or private keys in the record.

## 11. Limitations and troubleshooting

- Supported operations are only `message/send` with text parts (1–8 parts,
  joined by a single LF), role `user`, canonical lowercase UUIDv4/v7
  `messageId`, bounded `contextId`, allowed `metadata.peer`, and optional
  strict UTC deadline. Attachments, file/data/url parts, broadcast, L3,
  delegation, protected kinds, reply/correlation fields, `allow_long_text`,
  `SendMessage` alias, `/`, `agent.json`, streaming, tasks, push notifications,
  history, and batch requests are not supported and are rejected with a
  sanitized error.
- Callers without a validated `messageId` get one native message per accepted
  HTTP request and no cross-request duplicate suppression. Use a validated
  `messageId` when retries must be idempotent; a reused `messageId` with a
  different payload/destination/kind returns a conflict without overwriting.
- Browser origins must be exact configured origins. Wildcard origins are
  refused at validation, and requests with a disallowed `Origin` are refused
  before authentication. Preflight `OPTIONS /rpc` never bypasses
  authentication for the actual `POST`.
- Clock skew, missing/bad timestamp, malformed nonce, or a rolled-back /
  unavailable clock fail closed. Check trusted time synchronization.
- Replay-store unavailability, corruption, permissions, or unsupported
  platform durability fail closed for authenticated requests. Check health
  `replay_failures`/reason and the protected replay directory/anchor.
- Audit fail-closed behavior distinguishes two cases. A failure of the
  pre-submission decision audit returns a sanitized `503` and creates no
  outbox row. After the native row has been created, a failure of the terminal
  submission-outcome audit also returns a sanitized `503`, but the accepted
  row is retained: the message may still be delivered, and an idempotent retry
  with the same message id and a new nonce resolves to the retained row rather
  than creating a second one. Fix storage permissions/space, restart only after
  validation, and verify a denied and accepted probe.
- A revoked caller is denied within the reload/revocation window; requests
  accepted before revocation remain queued as documented. Registry errors fail
  closed instead of serving stale policy.
- TLS certificate rotation requires replacing files atomically and restarting
  the gateway component/daemon in this build; expired certificates refuse
  handshakes and never downgrade to plaintext. Optional mTLS client
  certificates and any trusted-proxy identity mode are not configured in the
  baseline schema; refer to the approved decisions in the design document.
- If the gateway will not start, read the safe status field/code and
  `gateway_config_refused`/`gateway_unavailable` events, run
  `a2a doctor --data-dir <data-dir>`, and confirm the direct node still passes
  health. Do not bypass validation or route public traffic to the legacy
  compatibility adapter.
- References to approved decisions: `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md`
  Section 12 (OD-1 through OD-20).

## 12. Verification log template

Record one line per check in the deployment record. Use sanitized identifiers
only; never record private keys, shared secrets, payloads, or real personal
identifiers. Role placeholders are intentional.

| Item | Recorded value |
|---|---|
| Configuration revision / version | `<configuration-revision>` |
| Enabled state verified | `<enabled-true-or-false>` |
| Operator role and approval reference | `<operator-role> / <approval-reference>` |
| Security reviewer role and approval date | `<reviewer-role> / <date>` |
| TLS mode and public endpoint check | `<gateway-tls-or-reverse-proxy> / <result>` |
| Plaintext rejection result | `<result-and-timestamp>` |
| Valid HTTPS or trusted-proxy accepted request sanitized ID | `<sanitized-request-reference>` |
| Unsigned / replayed / disallowed negative probes | `<result-and-timestamp>` |
| Destination gateway-agent identity check | `<result-and-timestamp>` |
| Caller revocation window check | `<result-and-timestamp>` |
| Disablement drill timestamp and direct-continuity result | `<result-and-timestamp>` |
| Audit/health check result | `<result-and-timestamp>` |
| Reviewer sign-off | `<reviewer-role-signature-block>` |
