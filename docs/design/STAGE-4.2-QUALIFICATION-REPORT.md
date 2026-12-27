# Stage 4.2 public gateway qualification report

Status: qualification evidence for the final default-off listener wiring and
gateway qualification tests. This report maps the acceptance matrix in
`docs/design/STAGE-4.2-PUBLIC-GATEWAY.md` Section 10 to automated tests or
explicitly manual/structural procedures. It does not replace the separate
security review sign-off required by the design document and the operator
checklist.

## 1. Wiring summary and scope

Implemented in this slice:

- `internal/daemon/publicgateway_listener.go` — one optional HTTP(S) server
  composing the existing validated public gateway components. It binds only
  when `public_gateway.enabled` is true, configuration validation succeeds,
  and the bind succeeds.
- `internal/daemon/gateway.go`, `internal/daemon/daemon.go`,
  `internal/daemon/local.go` — startup evaluation, safe status, graceful
  shutdown, local health exposure, and daemon context unwinding.
- `internal/daemon/outboxqueue.go` — unchanged native submission sink reused by
  the wired capability through the shared native outbox queue admission
  controller.
- `internal/publicgateway/registry.go` — added the read-only `Revision()`
  accessor used by the daemon lifecycle reload loop for safe administrative
  audit reporting; no authentication, validation, transport, schema, identity,
  limits, or audit semantics were changed.
- `internal/doctor/publicgateway.go` and `internal/doctor/doctor.go` — read-only
  validation check for the optional configuration block.
- `docs/public-gateway-deployment.md`,
  `docs/public-gateway-operator-checklist.md`, this report, `docs/SPEC.md`, and
  `docs/threat-model.md`.

What the wiring does:

- Off by default: an absent block or `enabled: false` opens no listener, starts
  no reload loop, opens no replay/audit state, serves no card, and emits no
  gateway log or audit noise. Direct peer listener, local API, and direct
  messaging are untouched.
- Validation failure, component construction failure, or bind failure records
  a safe `unavailable` status with a field/code, logs/audits the refusal or
  unavailability, and leaves direct service running. It never falls back to
  plaintext and never routes public traffic to legacy `google_a2a`.
- When enabled and valid, one listener is constructed with the configured TLS
  or trusted-reverse-proxy mode, connection cap, request contract, transport
  and forwarded-header policy, caller authenticator with durable replay store,
  caller registry and reload loop, authorizer, submission capability backed by
  the daemon's native submission sink, processor, bounded response writer,
  durable redacted audit stream, admission controller, and shared metrics.
- Per-request order is cheap transport/contract rejection before body read,
  authentication and replay reservation, strict parsing, authorization,
  admission, durable authorization audit, narrow submission, and bounded
  response. Accepted requests create at most one native outbox row per
  validated idempotency key; requests rejected before submission create none.
  A failure of the pre-submission decision audit also creates no outbox row,
  while a failure of the terminal submission-outcome audit after the native
  row was created returns a sanitized 503 with the accepted row retained (the
  message may still be delivered, and an idempotent retry with the same
  message id and a new nonce resolves to the retained row rather than a
  second one).
- The listener serves only `POST /rpc`, `OPTIONS /rpc`, and the optional
  `GET /.well-known/agent-card.json`. No local API, management, roster,
  credential, inbox, ack, stop, or legacy route is reachable.
- Lifecycle: bounded graceful server shutdown, registry loop stop, audit
  stream flush/close, admission release, idempotent stop, safe no-op if never
  started, and daemon context cancellation unwinds all of it.
- Administrative start/stop events: `gateway_enabled`, `gateway_listener_started`,
  `gateway_listener_stopped`, and `gateway_disabled` on the durable gateway
  stream, plus `gateway_listener_failed`/`gateway_unavailable` on failures and
  existing daemon `gateway_config_refused`/`gateway_unavailable` events.
  Registry reload changes/failures also emit bounded administrative events.

What the wiring does not do:

- It does not provide optional mTLS caller certificates or a trusted-proxy
  identity forwarding mode; baseline signed-request caller identity is used in
  both TLS and reverse-proxy modes.
- It does not wire periodic TLS material hot reload. `ServerTLS` validates
  material at startup and checks loaded certificate validity on every
  handshake; certificate rotation requires atomic file replacement plus a
  controlled gateway/daemon restart in this build.
- It does not replace destination-side content policy, upstream volumetric
  protection, host firewall maintenance, OS account separation, or security
  review sign-off.
- It does not recall already accepted native outbox rows on revocation or
  disablement.

No genuine wiring defect was found in the existing configuration, transport,
authentication, strict API, identity, limits, or audit components during this
qualification. The native queue-share sink and admission integration behaved
as documented. The only remaining gaps are the explicit limitations and
manual/structural items listed in Section 4 below.

## 2. Acceptance matrix mapping

Legend:

- **Automated component** — unit/property/integration test inside
  `internal/publicgateway`.
- **Automated loopback** — in-process/loopback daemon test with real signed
  fixtures/wire shapes in `internal/daemon`.
- **Structural** — implemented and reviewed in code but not fault-injected or
  measured at production scale in this repository.
- **Manual** — requires a real deployment, operator action, or signed review
  record; procedure is in `docs/public-gateway-deployment.md` and
  `docs/public-gateway-operator-checklist.md`.

| Item | Scenario | Evidence (tests or procedure) | Status |
|---|---|---|---|
| GW-DEFAULT-01 | Zero/absent `public_gateway` config | `TestPublicGatewayAbsentConfigurationDoesNothingAndDirectNodeServes`; `TestValidateDisabledConfigDoesNothing`; `TestDefaultOffResourceAndAuditBlocksCreateNothing`; `TestAuditStreamDisabledConfigCreatesNothing` | Automated loopback + component |
| GW-DEFAULT-02 | `enabled:false` with partial stale fields | `TestPublicGatewayDisabledStaleConfigStartsNothing`; `TestValidateDisabledConfigDoesNothing`; `TestDefaultOffResourceAndAuditBlocksCreateNothing` | Automated loopback + component |
| GW-DEFAULT-03 | Legacy `google_a2a.listen` non-loopback | `TestLegacyGoogleGatewayNonLoopbackRefused` | Automated loopback |
| GW-CONFIG-01 | Each missing/invalid field matrix | `TestValidateInvalidConfigMatrix`; `TestValidateEveryLimitIsBounded`; `TestValidateRejectsConfiguredMaxPartsAboveEight`; `TestValidateDiagnosticsNeverEchoValues`; `TestValidateDecodeErrorIsADiagnostic`; `TestPublicGatewayInvalidConfigMatrixRefusesWithoutBinding`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon` | Automated component + loopback |
| GW-TLS-01 | Direct TLS valid, invalid, missing, mismatched, expired, weak | `TestServerTLSHandshake`; `TestTLSReloadAndExpiry`; `TestTLSRejectsSystemLeafTrust`; `TestTLSRejectsAliasedTrustRoots`; `TestTLSRejectsWorldWritableTrustRoots`; `TestTLSVerifiedIssuerValidity`; `TestTLSReloadRejectsUntrustedReplacement`; `TestServerTLSStartupRejectsUntrustedChain`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; deployment guide TLS section for expiry/renewal | Automated component + loopback; expiry/renewal operations manual |
| GW-TLS-02 | HTTPS downgrade on public port or proxy without TLS assertion | `TestTransportBeforeAuthentication`; `TestProxyWithoutAttributionStillRequiresHTTPS`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion` (missing proto and untrusted CIDR) | Automated component + loopback |
| GW-PROXY-01 | Trusted proxy source with valid forwarded proto/client metadata | `TestForwardingPolicy`; `TestProxyStillRequiresSignature`; `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion` (trusted loopback) | Automated component + loopback |
| GW-PROXY-02 | Untrusted source sends forwarded/client headers | `TestForwardingPolicy`; `TestTransportBeforeAuthentication`; `TestCheapHeaderRejection`; `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion` (untrusted source CIDR) | Automated component + loopback |
| GW-PROXY-03 | Direct connection to backend from non-proxy source; prove backend not publicly reachable | `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion` proves the gateway rejects a non-trusted source; actual firewall/proxy reachability proof is a required manual deployment check in `docs/public-gateway-deployment.md` Section 5 and checklist item 9 | Automated loopback source rejection + **manual** deployment reachability proof |
| GW-ORIGIN-01 | Host mismatch / DNS-rebinding-style Host | `TestForwardingPolicy`; `TestPublicGatewayAgentCardAndCORSContract` (host mismatch card); `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes` | Automated component + loopback |
| GW-ORIGIN-02 | Allowed/disallowed Origin, wildcard config, preflight | `TestValidateInvalidConfigMatrix` (wildcard origins); `TestRequestContractPreflightAndCORSContract`; `TestPublicGatewayAgentCardAndCORSContract` | Automated component + loopback |
| GW-AUTH-01 | No auth, wrong header/signature, unknown/disabled caller | `TestAuthenticationBindingAndReplay`; `TestCheapHeaderRejection`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent`; `TestPublicGatewayDisablementDrillRevokeRestore` | Automated component + loopback |
| GW-AUTH-02 | Valid signature with bad body hash/path/method/gateway binding | `TestAuthenticationBindingAndReplay`; `TestAuthClockAndBodyBounds` | Automated component |
| GW-AUTH-03 | Shared bearer refused, duplicate/oversized auth fields | `TestValidateInvalidConfigMatrix` (`auth.mode`); `TestCheapHeaderRejection`; `TestRequestContractHeadersAndBody`; deployment guide warning against shared bearer tokens | Automated component + loopback; deployment policy manual |
| GW-AUTH-04 | Timestamp outside skew, noncanonical timestamp, malformed nonce | `TestAuthClockAndBodyBounds`; `TestAuthenticationBindingAndReplay`; `TestRegistrySchema` (registry timestamp format); `TestParseDeadlineStrict` | Automated component |
| GW-REPLAY-01 | Same authenticated request replayed including after restart | `TestReplayScopeCapacityAndRetention`; `TestReplayRestartRetainsConsumedNonce`; `TestConcurrentSignedReplay`; `TestReplayStorageLossFailsClosedAfterAdmission`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent`; `TestPublicGatewayReplaySurvivesRestartAndAcceptanceResumes` | Automated component + loopback |
| GW-REPLAY-02 | Same caller/messageId same payload retry and mismatch conflict | `TestProcessorIdempotentRetryReleasesReservations`; `TestProcessorIdempotentRetryAllowedWhenPendingQuotaSaturated`; `TestProcessorPerRequestVsDerivedIdempotencyAudit`; `TestSubmissionResultConflictDispositionReleasesQueue`; `TestGatewayQueueShareProtectsDirectSendOnNativeOutbox` (same-id retry returns original id without second row) | Automated component + loopback |
| GW-AUTHZ-01 | Destination outside allowlist/unknown/operator/local denied uniformly | `TestAuthorizerAllowsExplicitAndDefaultDestination`; `TestAuthorizerUniformDestinationDenial`; `TestAuthorizerRejectsDefaultOutsideAllowlistAndInvalidMapping`; `TestAuthorizerCallerStateAndRegistryFailures`; `TestAuthorizerStrictCallerPrincipalNamespace`; `TestProcessorRejectionsAreSanitizedAndSideEffectFree` | Automated component |
| GW-ID-01 | Caller selects operator/local/other identity; gateway agent misconfigured | `TestGatewayIdentityLoadAndSign`; `TestGatewayIdentityRefusesWrongEnvelopeAndMissingKey`; `TestGatewayAgentSigningNotHostKey`; `TestSubmissionCapabilityRejectsReservedAndMutatedPrincipals`; `TestValidateInvalidConfigMatrix` (`gateway_agent`); `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` | Automated component + loopback |
| GW-ID-02 | Destination verifies gateway agent envelope identity | `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` (destination inbox accepted, envelope `from_agent`/`key_id` verified against dedicated gateway agent key) | Automated loopback |
| GW-MGMT-01 | Requests to local/management/credential/roster/inbox/ack/stop/blob/relay/test routes | `TestRequestContractManagementPathsDenied`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; `TestPublicGatewayAgentCardAndCORSContract` | Automated component + loopback |
| GW-MGMT-02 | Wrong config/registry/key permissions, traversal, symlink, file-path influence | `TestValidateInvalidConfigMatrix`; `TestGatewayStartupRefusesInvalidRegistry`; `TestRegistryReloadAfterDataRootReplacement`; `TestReplayAncestorReplacementCannotRedirectWrites`; `TestAuditStreamIntegrityAndPermissionsFailClosed`; `TestTLSRejectsAliasedTrustRoots`; `TestTLSRejectsWorldWritableTrustRoots`; Windows ACL tests `TestGatewayACL*`/`TestGatewayDACL*` | Automated component; OS account/host permission review manual |
| GW-VAL-01 | Malformed JSON, duplicate/unknown/case fields, null, invalid UTF-8, deep nesting, trailing data, batch, wrong JSON-RPC | `TestParseSendRequestRejectsStrictly`; `TestParseSendRequestErrorsAreSanitized`; `TestParseSendRequestValid`; `TestJSONIDRoundTrip`; `TestRequestContractHeadersAndBody` | Automated component |
| GW-VAL-02 | Text parts, kinds, role, contextId, metadata, native flags, text concatenation | `TestParseSendRequestValid`; `TestParseSendRequestRejectsStrictly`; `TestParseSendRequestRejectsNativeAndRoutingFields`; `TestAuthorizerTextLimitsAndDeadlines`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` (two parts joined by LF and delivered) | Automated component + loopback |
| GW-VAL-03 | Native/internal error text never leaks | `TestParseSendRequestErrorsAreSanitized`; `TestProcessorRejectionsAreSanitizedAndSideEffectFree`; `TestResponseWriterErrorsCanonicalAndBounded`; `TestSubmissionCapabilitySanitizesSinkErrors`; `TestValidateDiagnosticsNeverEchoValues`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon` | Automated component + loopback |
| GW-VAL-04 | Undocumented aliases and unsupported methods/fields | `TestParseSendRequestRejectsNativeAndRoutingFields`; `TestParseSendRequestRejectsStrictly`; `TestRequestContractRoutesAndMethods`; `TestRequestContractNonCanonicalEncodedPath` | Automated component |
| GW-RES-01 | Body/header over limits, declared/actual mismatch, compressed body, chunked slow body | `TestRequestContractHeadersAndBody`; `TestResourceCapsHeaderBodyTextResponse`; `TestAuthClockAndBodyBounds`; `TestRequestContractDuplicateHeaderNameCaseInsensitive` | Automated component; slow-body socket behavior bounded by Go server timeouts and marked structural for hostile network timing |
| GW-RES-02 | Slowloris, header flood, max connections, idle/read/write timeouts | `TestEffectiveLimitsAndTimeoutsBounded`; `TestResourceTimeoutsBounded`; `TestConnectionLimiterCapAndRelease`; `TestConnectionLimiterConcurrentRace`; `TestAdmissionBoundIsImmediateUnderContextDeadline` | Automated component; full slowloris/soak measurement **manual/structural** |
| GW-RES-03 | Burst above caller rate/concurrency/global quota | `TestAdmissionPerCallerConcurrencyPendingAndRate`; `TestUnauthenticatedAdmissionWithAuthenticator`; `TestConcurrentAdmissionRace`; `TestProcessorRateLimitPrometheusAndRetryAfter`; `TestProcessorPerCallerConcurrencyBlocksSecondRequest`; `TestProcessorPendingQuotaRejectAndRelease`; `TestProcessorGlobalConcurrencyOverloadAudit` | Automated component |
| GW-RES-04 | Gateway saturates queues while direct traffic succeeds | `TestQueueShareReservesDirectCapacity`; `TestQueueReservationConcurrentBounds`; `TestSubmissionCapabilityRejectsWhenQueueShareFull`; `TestProcessorQueueShareRejectionAndOverloadAudit`; `TestGatewayQueueShareProtectsDirectSendOnNativeOutbox` | Automated component + loopback; sustained-listener soak **manual/structural** |
| GW-RES-05 | Large contextId/peer/response bounded | `TestResponseWriterSuccessBounded`; `TestResponseWriterOverflowFallbackAudit`; `TestResponseWriterInvalidSuccessRefused`; `TestResourceCapsHeaderBodyTextResponse` | Automated component |
| GW-AUDIT-01 | Inspect audit after accepted/denied/malformed/replay/rate/config/revocation/admin events | `TestAuditStreamAppendChainAndFields`; `TestAuditStreamRedactionDropsSecrets`; `TestAuditStreamProcessorAcceptedAndFailClosed`; `TestAuthenticatorFailuresAreAudited`; `TestAuditStreamRotationRetentionAndChain`; `TestPublicGatewayValidEnabledStartsListenerAndStopsCleanly`; `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing`; manual audit inspection procedure in deployment guide | Automated component + loopback; live audit review manual |
| GW-AUDIT-02 | Audit unavailable/corrupt; log flooding bounded | `TestAuditStreamProcessorAcceptedAndFailClosed`; `TestAuditStreamMetricsOnFailure`; `TestAuditStreamIntegrityAndPermissionsFailClosed`; `TestAuditStreamTamperAndTruncationFailClosed`; `TestAuthFailureLogFloodIsAggregatedAndBounded`; `TestAuthFailureRequestPathDoesNotBlockOnAuditHook`; `TestPublicGatewayAuditUnavailableFailsClosedBeforeOutbox` | Automated component + loopback |
| GW-REV-01 | Disable caller/key, remove, expire, rotate, corrupt/stale registry, controlled clock | `TestRegistrySchema`; `TestScheduledRevocation`; `TestRegistryRotation`; `TestRegistryUnavailableAndRecovery`; `TestRegistryConcurrentReload`; `TestPublicGatewayDisablementDrillRevokeRestore`; `TestPublicGatewayRegistryReloadFailureFailsClosedAndRecovers`; deployment guide rotation procedure | Automated component + loopback; gateway-agent and TLS certificate rotation operations manual |
| GW-ISO-01 | Listener closed/fails, bind failure, panic, config error; direct send/receive remains | `TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon`; `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing`; handler panic recovery implemented structurally; listener `Serve` failure path implemented structurally | Automated loopback for bind/config/closed/disablement; listener hard-failure injection and panic path structural |
| GW-ISO-02 | Disablement drill: config false, emergency stop, revoke, inspect/purge, restore | `TestPublicGatewayDisablementDrillRevokeRestore`; `TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging` (listener stopped and direct service continues); `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing`; operator signed drill procedure in `docs/public-gateway-operator-checklist.md` Part B | Automated loopback subset + **manual signed drill** |
| GW-CARD-01 | Card disabled/enabled, fields, Host checks, rate limit, enumeration | `TestRequestContractCardRoute`; `TestPublicGatewayAgentCardAndCORSContract`; `TestUnauthenticatedAdmissionWithAuthenticator` (pre-auth/card rate mechanism) | Automated component + loopback; production rate-limit observation manual |
| GW-AC-1 | Unauthenticated/unauthorized no queued message or privileged side effect | `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent`; `TestProcessorRejectionsAreSanitizedAndSideEffectFree`; `TestAuthorizerUniformDestinationDenial`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes` | Automated component + loopback |
| GW-AC-2 | Operator operations/other mailbox unreachable; gateway identity isolated | `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; `TestRequestContractManagementPathsDenied`; `TestGatewayIdentityRefusesWrongEnvelopeAndMissingKey`; `TestGatewayAgentSigningNotHostKey`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` | Automated component + loopback |
| GW-AC-3 | Missing TLS/unsafe proxy/missing auth prevents enablement | `TestValidateInvalidConfigMatrix`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon`; `TestPublicGatewayInvalidConfigMatrixRefusesWithoutBinding`; `TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes`; `TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion`; manual backend reachability check | Automated component + loopback; firewall proof manual |
| GW-AC-4 | Oversized/malformed/replayed/high-rate rejected bounded, no partial side effects, concurrent replay at most one | `TestResourceCapsHeaderBodyTextResponse`; `TestParseSendRequestRejectsStrictly`; `TestConcurrentSignedReplay`; `TestAdmissionPerCallerConcurrencyPendingAndRate`; `TestConcurrentAdmissionRace`; `TestReplayCorruptionFailsClosed`; `TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent` | Automated component + loopback |
| GW-AC-5 | Revoked caller denied within window; stale/unreadable fails closed; rotation works | `TestRegistryRotation`; `TestScheduledRevocation`; `TestRegistryUnavailableAndRecovery`; `TestPublicGatewayDisablementDrillRevokeRestore`; deployment guide revocation/rotation section | Automated component + loopback; rotation operations manual |
| GW-AC-6 | Gateway outage leaves direct messaging operational; direct send/receive and restart verified | `TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging`; `TestPublicGatewayDisablementDrillRevokeRestore` (direct during revocation); `TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing`; `TestPublicGatewayInvalidConfigDoesNotBlockDaemon` | Automated loopback |
| GW-AC-7 | Separate security review and deployment guide complete | This report and deployment guide/checklist are present; security review sign-off is recorded manually in `docs/public-gateway-operator-checklist.md` Part A | **Manual review/sign-off**; docs present |
| GW-DOC-01 | Deployment guide review, security review, default-off release check | Deployment guide and operator checklist complete; default-off tests above; security review signature is an external human gate | Automated documentation/default-off checks + **manual review/sign-off** |

## 3. Test commands and observed results

Run in the repository working tree with a writable local Go cache where the
sandbox default cache is read-only:

```text
GOCACHE=$PWD/.gocache go test ./internal/publicgateway ./internal/daemon ./internal/doctor ./internal/cli -count=1
GOCACHE=$PWD/.gocache go test -race ./internal/publicgateway -count=1
GOCACHE=$PWD/.gocache go test -race ./internal/daemon -run 'PublicGateway|GatewayQueue|GatewayPending|GatewayTerminal' -count=1
GOCACHE=$PWD/.gocache go vet ./internal/publicgateway ./internal/daemon ./internal/doctor
GOCACHE=$PWD/.gocache go build ./...
```

Observed at the qualification run on Linux `amd64` with Go 1.26.0:

- `internal/publicgateway`: passed (2.49 s); race run passed (9.56 s).
- `internal/daemon`: passed (32.85 s); targeted gateway/queue race run passed (9.32 s).
- `internal/doctor`: passed (0.07 s); `internal/cli`: passed (3.72 s).
- `go vet` on the touched packages: exit 0.
- `go build ./...`: exit 0. The sandbox emitted only a read-only module-cache
  stat-cache warning during the build; it did not fail the build.

Loopback sockets were available in the test sandbox; the public gateway
listener, TLS, reverse-proxy, restart, revocation, and direct-continuity tests
all ran rather than skipping.
The public gateway tests require platform file locking and full directory
durability for the replay store; on a platform where the existing replay
component reports `replaySupported() == false`, those tests skip with that
explicit reason in `internal/publicgateway` and the daemon listener status
reports replay unavailability safely. No test was weakened for the sandbox.

## 4. Structural and manual items (not automated)

The following acceptance items are not fully automated by this repository and
must be covered by deployment procedures, monitoring, or signed review:

1. **GW-PROXY-03 deployment reachability proof.** The loopback test proves the
   gateway rejects an untrusted source address. Proving the real backend is not
   reachable outside the approved proxy requires the operator's firewall and
   network check in the deployment guide Section 5.
2. **GW-MGMT-02 OS account/ACL separation.** File-permission and path-traversal
   code checks are automated; a real host's daemon account isolation, filesystem
   ACLs, and backup permissions require host review.
3. **GW-RES-02 slowloris/header-flood soak.** Component caps and races are
   tested; production-scale slowloris, connection flood, and memory/goroutine
   soak observation remain operational qualification.
4. **GW-RES-04 sustained gateway saturation with concurrent direct traffic.**
   In-process queue-share and direct-reserve tests pass; sustained load and
   latency measurement on the target deployment remain an operator/performance
   gate.
5. **GW-REV-01 gateway-agent key and TLS certificate rotation.** Registry
   revocation/rotation is automated; gateway-agent roster key rotation and TLS
   certificate renewal/rotation are operator procedures (TLS rotation requires
   atomic replacement plus controlled component restart in this build).
6. **GW-ISO-01 listener hard-failure injection and panic path.** Bind failure,
   configuration failure, closed/stopped listener, and direct continuity are
   tested; handler panic recovery and `Serve` error handling are structural code
   paths, not fault-injected in a process test.
7. **GW-ISO-02 full emergency disablement and queue-decision drill.** Automated
   tests cover graceful stop, disabled restart, revocation/restore, and direct
   continuity; the signed operator drill in `docs/public-gateway-operator-checklist.md`
   Part B, including the explicit queued-row retain/inspect/purge decision, is
   manual.
8. **GW-CARD-01 production card rate-limit/exposure observation.** Card route,
   Host check, minimal fields, and rate mechanism are tested at component and
   loopback level; public exposure and card content review remain manual.
9. **GW-AC-7 / GW-DOC-01 security review and enablement sign-off.** The design
   requires a separate human security review and operator signature. No agent
   can self-approve that gate; the checklist provides the sign-off record.

## 5. Remaining limitations

- Optional mTLS caller certificates and trusted-proxy identity modes are not
  implemented/configured in the baseline schema; signed-request authentication
  remains authoritative in both TLS options.
- TLS certificate hot reload is not wired to a periodic listener reload in this
  slice; startup validation and per-handshake expiry checks fail closed, and
  rotation uses a controlled restart.
- Application-level budgets and gateway isolation protect local capacity but do
  not replace upstream network/proxy volumetric defense.
- Revocation does not purge already queued native rows; operators must make and
  record an explicit queue decision.
- The gateway destination sees the dedicated gateway agent identity, not the
  external caller identity, in the baseline; represented-principal claims
  require a separately reviewed signed envelope extension.
