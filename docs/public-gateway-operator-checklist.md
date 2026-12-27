# Public A2A gateway operator checklist and drill record

This form is for the operator and security reviewer. Use role placeholders and
sanitized identifiers only. Do not write private keys, shared secrets, tokens,
payloads, real host names, addresses, or personal identifiers on this form.
Retain the completed form in the deployment record.

## Part A — Operator enablement checklist

Configuration revision checked: `<configuration-revision>`
Data directory role: `<gateway-data-dir>`
Gateway public role/host placeholder: `<gateway-public-host>`
Gateway agent identity: `<dedicated-gateway-agent>`
Operator role: `<operator-role>`
Approval/change reference: `<approval-reference>`

| # | Item | Evidence / result | Initials / date |
|---|---|---|---|
| 1 | `public_gateway` is absent or explicitly `enabled: false` before this change; default-off behavior confirmed | `<block-state-and-check>` | `<initials-date>` |
| 2 | Required block fields present: schema version 1, gateway id, concrete listen, HTTPS advertise URL, exact allowed hosts, gateway agent, auth, TLS/proxy, revocation, limits, audit | `<doctor-or-review-result>` | `<initials-date>` |
| 3 | `a2a doctor --data-dir <gateway-data-dir>` reports `public_gateway` pass; any deliberate invalid probe reports a safe field/code without value echo | `<command-result>` | `<initials-date>` |
| 4 | Allowed hosts and origins exact; no wildcard host/origin, no `null`, no prefix wildcard, no userinfo | `<allowlist-review-result>` | `<initials-date>` |
| 5 | Each caller destination allowlist matches accepted roster placement; local/operator/unlisted destinations excluded; default destination allowed if set | `<destination-review-result>` | `<initials-date>` |
| 6 | Caller registry file owned by daemon account, mode `0600`, regular file beneath data dir, not symlink; replay dir separate mode `0700` | `<permission-check-result>` | `<initials-date>` |
| 7 | Registry schema/revision/keys/dates/limits reviewed; revision non-zero and increasing; all caller limits within hard maxima | `<registry-review-result>` | `<initials-date>` |
| 8 | TLS option A: certificate/key/trust-root files verified, key mode `0600`/`0400`, hostname matches advertise URL, certificate valid; or TLS option B: proxy TLS floor, source CIDR allowlist, HTTPS assertion required, protected backend bind verified | `<tls-or-proxy-result>` | `<initials-date>` |
| 9 | Reverse proxy only: reachability check proves backend is not directly reachable from outside the approved proxy source, and forwarded headers are sanitized overwritten/removed, no request rewriting/retries | `<firewall-and-proxy-check-result>` | `<initials-date>` |
| 10 | Limits reviewed against direct-messaging reserve; queue share at or below 50 percent; audit enabled and fail-closed true; log directory protected and writable | `<limit-audit-review-result>` | `<initials-date>` |
| 11 | Caller onboarding approved: public key generated off gateway host, delivered via local administration, principal/allowlist/limits/date bounds recorded, positive and negative probes passed | `<caller-approval-reference-and-probe-result>` | `<initials-date>` |
| 12 | Security review sign-off recorded before enabling public exposure | `<reviewer-role-and-approval-ref>` | `<initials-date>` |
| 13 | Enablement applied with explicit `enabled: true`; listener bound; valid signed probe accepted once; replayed/unsigned rejected with no outbox row | `<enable-and-probe-result>` | `<initials-date>` |
| 14 | Direct messaging and local API health verified unaffected | `<direct-health-result>` | `<initials-date>` |

Operator sign-off: `<operator-role>` / `<signature-block>` / `<date>`
Security reviewer sign-off: `<security-reviewer-role>` / `<signature-block>` / `<date>`

## Part B — Disablement and direct-messaging-continuity drill

Perform this drill in a controlled window before production enablement and
after any gateway configuration, proxy, TLS, or registry change. Record only
sanitized evidence.

Drill reference: `<drill-reference>`
Drill date/time: `<drill-timestamp>`
Environment role: `<environment-role>`
Operator role: `<operator-role>`
Witness role (optional): `<witness-role>`

### B.1 Preconditions and baseline

| Step | Action | Expected result | Recorded result |
|---|---|---|---|
| 1 | Confirm gateway enabled and listener healthy | Health `public_gateway.state` is `listening`; known denied and accepted probes behave as configured | `<result>` |
| 2 | Confirm direct messaging baseline between gateway node and destination node | Direct send/receive succeeds; peer/local health healthy | `<result>` |
| 3 | Confirm queued outbox row from accepted probe exists (if testing queued-row handling) | Native outbox has the expected row; note its sanitized id | `<result>` |

### B.2 Graceful disablement

| Step | Action | Expected result | Recorded result |
|---|---|---|---|
| 4 | Set `public_gateway.enabled: false` (keeping stale fields if desired) and restart daemon or invoke approved local disable control | Gateway listener no longer accepts connections; advertised endpoint down; status `disabled` | `<result>` |
| 5 | Confirm no gateway listener is bound on the configured port | Connection refused/unreachable; direct peer listener and local API still bound | `<result>` |
| 6 | Confirm direct messaging still works after disablement | Direct send/receive succeeds without gateway | `<result>` |
| 7 | Confirm local health and `a2a doctor` distinguish gateway disabled from direct-node health | Health shows `public_gateway.state: disabled`; direct health/doctor pass | `<result>` |
| 8 | Confirm startup/disable audit events recorded | Gateway stream contains listener stopped/disabled events; no secret or payload | `<result>` |

### B.3 Emergency stop and caller containment

| Step | Action | Expected result | Recorded result |
|---|---|---|---|
| 9 | Stop gateway listener through approved local stop/restart path (or remove upstream proxy/firewall exposure if emergency) | Listener/proxy exposure stopped; daemon and direct peer listener remain running | `<result>` |
| 10 | Confirm direct messaging continues while gateway listener is down | Direct send/receive succeeds; local API healthy | `<result>` |
| 11 | Restore or re-enable gateway only after review; revoke a test caller in registry with higher revision | Caller denied within configured reload/revocation window; no new outbox row for rejected request | `<result>` |
| 12 | Inspect queued row handling decision | Decision recorded: retain / inspect / complete / purge; queued row not silently recalled by revocation | `<result>` |
| 13 | Restore test caller with higher revision and verify acceptance resumes | New accepted request succeeds; earlier queued row rule documented | `<result>` |

### B.4 Recovery and verification

| Step | Action | Expected result | Recorded result |
|---|---|---|---|
| 14 | Verify TLS or trusted proxy, source restriction, registry, limits, audit storage after recovery | Startup validation and probes pass; no plaintext fallback | `<result>` |
| 15 | Run known-denied and known-accepted probes and direct send/receive | Denied probe sanitized with no outbox row; accepted probe exactly one row; direct messaging succeeds | `<result>` |
| 16 | Run health/doctor and record timestamp and operator actions | Health separates gateway state from direct-node health; audit records actions | `<result>` |

Drill outcome: `<pass-or-fail>` / `<follow-up-reference>`
Operator sign-off: `<operator-role>` / `<signature-block>` / `<date>`
Witness sign-off: `<witness-role>` / `<signature-block>` / `<date>`
