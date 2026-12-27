# Stage 4 exit status (2026-12-27)

Stage 4 is "Public interoperability". This note records what was delivered,
what evidence exists, and what remains unqualified. It follows the Stage 3
exit-status pattern: an exit records the delivered scope with explicit limits
and unperformed manual gates, not a claim that Stage 4 is enabled in
production.

Stage 4 has two parts, both delivered default-off:

- 4.1 receiver-verifiable scoped credentials (protected delegation);
- 4.2 the optional public gateway.

No node enables either part in production. Real public exposure and real
protected node relationships remain operator gates and are not performed.

## Exit criteria

| Roadmap exit criterion | Evidence | Status |
|---|---|---|
| Receiver-enforced delegation, revocation, and gateway isolation pass independent authorization, revocation, gateway isolation, and hostile-input tests | `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` and its implementation; `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md`, its qualification report, and the deployment guide and operator checklist | Met for the default-off implementation; real exposure not performed |
| Documented trust boundaries | `docs/public-gateway-deployment.md` Section 2; `docs/threat-model.md`; `docs/SPEC.md` Section 14; the 4.1 design's trust model and threat model | Met |
| Measurable abuse limits | 4.2 design hard maxima and validation; `docs/public-gateway-deployment.md` Section 7.5; gateway admission, rate, concurrency, queue-share, and audit tests | Met for the configured limits; production soak is manual |
| A tested disablement procedure | Automated disablement, revoke/restore, bind-failure, and direct-continuity tests; operator checklist Part B (manual signed drill) | Automated subset met; the signed operator drill is not yet performed |
| External interoperability can be enabled deliberately | No public gateway listener is bound and no protected relationship is enabled on any real node | Not performed (operator and security sign-off) |

The per-requirement acceptance matrix for 4.2 is mapped to tests or manual
items in `docs/design/STAGE-4.2-QUALIFICATION-REPORT.md` Section 2.

## Delivered work

### 4.1 Receiver-verifiable scoped credentials

- Design: `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md`.
- Credential version 2 with its own strict codec; the existing store and
  revocation markers serve both versions; v1 cannot be used for protected
  admission.
- Signed delegation policy (parse, verify, successor chain, fork detection) and
  a durable policy store with a signed recovery checkpoint.
- Exchange documents: capability, status, action, issuance query/challenge/
  request/response, bounded snapshot, admission query/response, each with
  strict parsing, binding checks, resource limits, and canonical JSON (JCS)
  output.
- Issuer side: durable challenge records and single-use consumption, issuance
  history, and an issuance logic layer; a dedicated issuer signing key.
- Receiver side: durable admission state, terminal rejections, admission
  recovery, replay prevention, opaque receipt details, and signed checkpoints
  for admission, rejection, audit, availability, issuance, policy, and
  protection state.
- Audit: protected admission audit events and stream with a hash chain and a
  signed checkpoint; separate administration audit stream; recovery audit
  events.
- Supporting packages: trusted clock monitor with uncertainty; revocation
  high-water and freshness acceptance; capability acceptance and caching;
  protection state selector with explicit downgrade notices; protected payload
  and caller proof; equivalent-path gate; inbound preflight, freshness, and
  admission record construction; sender-side envelope preparation and
  direct-sync delivery selection.
- Daemon wiring: capability, status, snapshot, issue challenge/issue, and
  admission recovery endpoints; operator-only local status and protection
  change endpoints; inbound protected admission on the sync path; doctor and
  offline credential-inventory CLI.
- First deployment scope per design Section 9.3: `send.text` under
  `required-fresh` for explicitly selected node and agent relationships.
  `send.task` and `send.reply` are not enabled; `required-bounded` remains
  off; no onward delegation; single status authority is an accepted risk for
  v1.

### 4.2 Optional public gateway

- Design: `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md`.
- 4.2a configuration boundary: `public_gateway` block, strict validation, hard
  maxima, lifecycle isolation, legacy non-loopback bind refusal.
- 4.2b transport: gateway-terminated TLS or trusted reverse proxy, trusted
  proxy source rules, Ed25519 signed-request caller authentication with
  durable replay protection, caller registry with reload and revocation.
- 4.2c authorization and strict API: caller principal mapping, exact host and
  origin allowlists, destination allowlists, `POST /rpc`, `OPTIONS /rpc`, and
  optional agent card only; gateway signs as its own dedicated agent.
- 4.2d resources and audit: size, timeout, connection, concurrency, rate,
  pending-quota, and queue-share bounds; bounded response; durable redacted
  audit stream with anchor; health and metrics; admission and idempotency
  pre-checks; shared native outbox capacity with direct-messaging reserve.
- 4.2e completion: default-off listener wiring (binds only when enabled and
  valid), doctor read-only configuration check, in-process qualification
  tests, deployment guide, operator enablement checklist, disablement drill,
  and SPEC and threat-model updates.
- Gateway serves only the documented public contract; no local API,
  management, inbox, acknowledgement, completion, blob, relay, status, stop,
  or test route is reachable on the public listener.

### Documentation

- `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md`
- `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md`
- `docs/design/STAGE-4.2-QUALIFICATION-REPORT.md`
- `docs/public-gateway-deployment.md`
- `docs/public-gateway-operator-checklist.md`
- `docs/SPEC.md` Section 14 and `docs/threat-model.md` updates

## Qualification evidence

- 4.2 qualification: `docs/design/STAGE-4.2-QUALIFICATION-REPORT.md`
  Section 3 records the test commands and observed results for the listener
  wiring on Linux amd64: package tests for `internal/publicgateway`,
  `internal/daemon`, `internal/doctor`, and `internal/cli`; targeted race runs
  for `internal/publicgateway` and `internal/daemon`; and `go vet` on the
  touched packages plus `go build`, all passed, and the loopback tests ran
  rather than skipping. Section 2 maps the design Section 10 acceptance matrix
  to tests, and Section 4 lists the items that are manual or structural.
- 4.1 conformance: protected admission tests cover credential binding, replay,
  restart persistence, revocation recovery, downgrade resistance, and
  unsupported-operation rejection; `required-bounded` stays off.
- Limits of the evidence: all 4.2 tests are component, in-process, or loopback
  tests. There has been no real public deployment, no production caller, and
  no production protected node pair.

## Default-off and compatibility

- All Stage 4 switches default to false: `protection_enabled`,
  `delegation_policy_enabled`, `delegation_status_enabled`,
  `delegation_issuer_enabled`, `delegation_receiver_enabled`,
  `delegation_clock_enabled`, and `public_gateway.enabled`.
- Ordinary message kinds, direct messaging, the optional relay, and broadcast
  keep their existing behavior.
- Credential version 1 remains supported and shares revocation markers with
  version 2; a version 1 credential cannot authorize a protected operation.
- A disabled or invalid gateway configuration binds no listener and does not
  affect the direct peer listener, the local API, or direct messaging.
- A receiver with protection disabled still refuses protected envelopes and
  records the refusal; it never falls back to ordinary admission.

## Manual and structural gates not yet performed

These items are listed in the qualification report Section 4 and have not been
performed:

1. Real deployment reachability proof that the gateway backend is not
   directly reachable outside the approved proxy source (GW-PROXY-03).
2. Real host account, filesystem ACL, and backup permission review
   (GW-MGMT-02).
3. Production-scale slowloris, connection-flood, and memory/goroutine soak
   observation (GW-RES-02).
4. Sustained gateway saturation with concurrent direct traffic on the target
   deployment (GW-RES-04).
5. Gateway agent key rotation and TLS certificate renewal/rotation
   procedures (GW-REV-01).
6. Listener hard-failure and handler-panic fault injection in a process test
   (GW-ISO-01).
7. The signed emergency disablement and queue-decision drill in the operator
   checklist Part B (GW-ISO-02).
8. Public agent-card exposure, card content review, and production
   rate-limit observation (GW-CARD-01).
9. Independent security review sign-off and operator enablement sign-off
   (GW-AC-7, GW-DOC-01). No agent can self-approve this gate.

## Known limitations

- Protected delegation v1: `send.text` under `required-fresh` only for
  explicitly selected node and agent relationships; the represented agent and
  caller must share the originating node; a single status authority is an
  accepted trust point; `required-bounded` is off; `send.task` and
  `send.reply` are not enabled for protected operations.
- Public gateway baseline: the destination sees the dedicated gateway agent,
  not the external caller; authentication is signed-request only; mTLS caller
  certificates and forwarded-identity proxy modes are not implemented and
  require a separate design and security review.
- TLS certificate hot reload is not wired to a periodic listener reload;
  rotation requires atomic file replacement plus a controlled restart.
- Revocation blocks new admissions after the configured window but does not
  purge native outbox rows queued before revocation; the operator records an
  explicit queue decision.
- Gateway isolation is in-process; a separate process or account profile for
  the gateway listener remains future work (4.2 design decision record OD-17).
- Protected delegation envelopes through the gateway are out of scope
  (4.2 design decision record OD-20); the baseline gateway emits ordinary
  `msg.text` only.
- Application-level budgets do not replace upstream network or proxy
  volumetric defense.

## Follow-ups and open decisions

- Next direction after Stage 4: real public gateway pilot, real protected
  node-pair enablement, Stage 5 scale work, or 4.2 hardening slices. This is an
  operator decision and is not assumed by this note.
- Stage 5 (scale and remote nodes) remains parked pending operator decisions:
  cloud or remote node source, WireGuard overlay choice, and whether to start
  now.
- Candidate 4.2 hardening items (not approved, not scheduled): TLS certificate
  hot reload; mTLS caller certificates and trusted-proxy identity forwarding
  (separate design and security review); explicit queued-row handling on
  revocation; gateway process or account isolation; protected delegation
  through the gateway; a clarification of capability-exchange list strictness
  in the 4.1 design.
