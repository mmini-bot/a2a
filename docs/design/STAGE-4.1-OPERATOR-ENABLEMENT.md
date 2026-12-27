# Stage 4.1 operator enablement for protected delegation

Status: design proposal, revision 4. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (cited as "the protocol design").

## 1. Problem, scope, goals, non-goals

Protected delegation is implemented but cannot be turned on: startup refuses missing stores, only the clock store is auto-created (`internal/daemon/delegationreceiver.go:158-189`), and the send path has no callers outside tests.

Goals: provision every role from files and the `a2a` binary; send, observe and retry one protected `send.text` without duplicate transmission; enforce protocol design Section 9.3 wherever policy authority becomes effective; leave verifiable evidence for every administrative mutation; never silently reset security state.

Topology: S sender (subject node), I issuer and status authority (distinct keys), R receiver with the clock.

Scope: fresh, depth-zero `send.text` under `required-fresh`, `max_lifetime_seconds <= 120`. Non-goals: bounded freshness, `send.task`, `send.reply`, onward delegation, new peer listeners, multi-rule issuers, policy, node or status key rotation, reprovisioning after containment. New commands and endpoints are local (CLI or loopback). The only peer-visible addition is the signed `delegation.error` already defined by protocol design Section 7.6, on the existing issuance exchange (8.3).

## 2. Artifacts and roles

Switches are those of `internal/config/config.go`; `delegation_receiver_enabled` requires `protection_enabled` and `delegation_policy_enabled` (`config.go:263`). Checkpoints (CP) are `protected/<name>.head`. Protected artifacts are `protected/`, `state/protection` and `state/delegation-*`; staging is not one.

| Artifact | Path | S | I | R |
|---|---|---|---|---|
| Pre-provisioning staging | `staging/delegation/` | yes | - | - |
| Provisioning manifest | `protected/provisioning.json` | yes | yes | yes |
| Pending administrative operations | `protected/admin-pending/` | yes | yes | yes |
| Caller activation records | `protected/caller-activations/` | yes | - | - |
| Admin audit stream | `state/delegation-admin-audit` | yes | yes | yes |
| Policy store (all seqs retained) | `state/delegation-policy` | yes | yes | yes |
| Send intent journal | `state/delegation-intents` | yes | - | - |
| Protection store | `state/protection` | - | yes | yes |
| Status store, issuance store | `state/delegation-status`, `-issuance` | - | yes | - |
| Receiver audit, availability, admission, clock floor | `state/delegation-audit`, `-availability`, `-admission`, `-clock` | - | - | yes |
| Issuer and status keys (staged issuer `.next` plus `.next.pub`) | `keys/delegation-issuer.ed25519`, `keys/delegation-status.ed25519` | - | yes | - |
| Caller key (active; staged `.next`) | `keys/delegation-caller-<agent>.ed25519` | yes | - | - |

Roles and lifecycle mode (Section 4.3) are always read from the manifest, never from switches.

## 3. First-deployment profile

### 3.1 One validator, two scopes

`firstprofile.CheckPolicy(policy, roster)` runs offline at `policy sign`, `policy verify` and `caller approve`. `firstprofile.Check(policy, roster, protection, node, roles, mode)` adds node predicates and runs at `init`, `policy install`, startup, every roster change, `protection apply` and the protection endpoint, so externally signed artifacts cannot bypass it. The library is wider (`policy.go:361-369`, `selector.go:43-56`).

`CheckPolicy` requires: `operation=send.text`, `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`, `max_lifetime_seconds<=120`, `issuer==status_node`, `subject_agent==represented_agent`, rule ids valid for `delegation_*_rule_id`, at most one enabled rule per issuer node, key separation against the authenticated roster (Section 7.2) and selector scope (Section 3.2).

`Check` adds, by mode:

| Predicate | `normal` | `contained` and `released` |
|---|---|---|
| Protection | `default_state=disabled`; only `send.text`/`msg.text` tuples in `disabled`, `observe` or `required-fresh` | same |
| Rule eligibility | every non-disabled tuple matches an enabled rule for which this node is the audience (R) or issuer (I) | every non-disabled tuple matches the contained rule (manifest entry), enabled or disabled; no other rule may be enabled; `released` additionally requires the head all-disabled |
| Switches on R | `required-fresh` requires `delegation_receiver_enabled` and `delegation_clock_enabled` | `delegation_receiver_enabled` must be off; `protection_enabled` and `delegation_policy_enabled` on; clock optional |
| Switches on I | `required-fresh` requires `delegation_issuer_enabled` and `delegation_status_enabled` | `delegation_issuer_enabled` and `delegation_status_enabled` must be off |
| Local key files (7.2 row 3) | evaluated for loaded keys | not evaluated; key files may be absent |

The status API's direct registration (`apiStatusCredential`, `delegationstatusapi.go:63-79`) returns 403 `disabled_by_profile` under `profile: first`; issuance registers credentials internally.

### 3.2 Selector scope and live roster changes

The selector tuple (`selector.go:25`) names no subject node, so `CheckPolicy` requires the represented agent hosted only by the subject node, the destination agent only by the audience node, and neither by the issuer node.

Every protected path requires `policyRosterCurrent()` (`capability.go:46-54`), so a roster change makes protected paths unavailable (`stale_heads`) until a policy bound to it is installed; the roster hook runs `Check` and publishes `profile_violation`. Enforced tuples keep refusing ordinary messages; a collision only over-blocks.

## 4. Provisioning lifecycle

### 4.1 Staging

`staging/delegation/` holds only node-signed caller requests (6.1). `init` verifies each with the node key, lists their digests in `begin` and moves them to `protected/caller-requests/`; a resumed `init` finishes listed moves; an unlisted staged file after `begin` refuses.

### 4.2 Manifest

`protected/provisioning.json` is an append-only list of entries signed by the node key and chained by `prev` digest. Kinds: `begin` (profile, roles, policy-key fingerprint, staged request digests, intended stores), `store_created` (store, genesis head digest), `established`, `containment` (rule id), `containment_released`, `retired`.

Publication writes `provisioning.json.next`, syncs, renames and syncs the directory. At open:

| Files | Action |
|---|---|
| current valid, no `.next` | use current |
| current valid, `.next` = current plus exactly one valid entry | rename `.next` over current |
| current valid, other `.next` | remove `.next`, warn |
| no current, `.next` holds exactly one valid `begin` (empty `prev`) and no protected artifact other than `protected/` itself exists | rename (interrupted first publication) |
| no current, any other `.next` | `storage_integrity_failure` |
| current unverifiable | `storage_integrity_failure` |

The `begin` policy-key fingerprint is compared with `delegation_policy_key` at every start and `policy install`; a mismatch refuses (`policy_key_changed`).

### 4.3 Lifecycle states

`a2a protected init --roles ...` holds `run/daemon.lock` and refuses while the daemon runs.

| Latest entry | Mode | `init` | Daemon start |
|---|---|---|---|
| none, no protected artifact, delegation switches off | unprovisioned | writes `begin` | ordinary |
| `begin` or `store_created` | provisioning | resumes | refuses `provisioning_incomplete` |
| `established` | normal | refuses | role stores of Section 9.2 must open |
| `containment` | contained | refuses | Section 10.3 |
| `containment_released` | released | refuses | as contained with all-disabled heads; only `retire`, `check`, `audit` and attestation are accepted |
| `retired` | retired | refuses | ordinary; stores retained read-only |
| no manifest but a protected artifact or switch | lost evidence | `storage_integrity_failure` | refuses |
| recorded store missing, unrecorded store present (outside resumption), or cross-check failure (4.5) | inconsistent | refuses | refuses |

Allowed appends: `begin -> store_created* -> established`; `established -> containment | retired`; `containment -> containment_released`; `containment_released -> retired`.

Resumption: an intended store without `store_created` is created if absent, or accepted only as a complete genesis signed by this node key and then recorded; anything else refuses. `established` requires every store recorded and the genesis policy event durable. The lifecycle check precedes switches, so deleting `state/protection` and clearing switches is refused.

### 4.4 Clock

`init` with role `receiver` creates the clock floor; `loadDelegationClock` no longer creates it (`delegationreceiver.go:164-166`). A missing clock store, or `delegation_clock_enabled` without a manifest, refuses start.

### 4.5 Rollback detection

Local cross-checks at start and `check`: each `store_created` genesis digest equals the store's first entry; each manifest entry has exactly one `lifecycle_transition` event carrying its digest, and every such event names a manifest entry. An older manifest prefix beside a newer audit stream therefore fails (`storage_integrity_failure`). A consistent older restore of everything, or total loss, is undetectable locally.

Off-node: every appending command prints each appended entry digest (init prints every `store_created`); the checklist records all of them, audit export heads and the policy seq. Before destructive recovery, `init`, release or retirement the operator compares `check --offline --json` with it; a node behind is treated as rolled back and contained.

## 5. Administrative operations

### 5.1 Write-ahead events

Every administrative mutation after the admin audit store is recorded uses one pattern:

1. Under the operation's lock, build every event completely (deterministic `event_id`, `event_time`, `actor_kid`, `reason`, `detail_digest`); refuse if `audit.Head()` fails.
2. Write and sync a node-signed pending record `protected/admin-pending/<event_id>.json` with the canonical event bytes and a typed mutation locator.
3. Perform the mutation in idempotent steps.
4. Append each event unless its id exists. Existing events are compared by digest of the canonical bytes; a mismatch is `ErrConflict`, appends `integrity_failure` and fails.
5. Remove the pending record.

Recovery, at start or offline via `a2a protected recover --admin`: if the located mutation is present, the recorded bytes are appended; if absent, the record is discarded and logged; if a multi-step operation is partially applied, start refuses `admin_operation_incomplete` naming the command to rerun. Locators with extra checks: `issuance` (Section 11.2) and `activation` (Section 6.3). A mutation with neither event nor pending record is `storage_integrity_failure`.

Bootstrap exceptions:

- Before the admin audit store exists (`begin`, its own `store_created`), the signed manifest is the write-ahead log; right after recording the audit store, `init` backfills `lifecycle_transition` events for earlier entries (ids from entry digests), completed on resume after a crash.
- Admin audit self-recovery: if `Inspect` finds its journal ahead of the checkpoint with every record verifying, step 1 uses the inspected head; then pending `storage_recovery`, republish, append, remove. `ErrCorrupt` or rollback refuses start before any other mutation or recovery.

Start order: manifest, admin audit (self-recovery), pending records, other stores' recovery (each with a pending `storage_recovery` event), cross-checks, automatic mutations (Section 11.2), endpoints.

### 5.2 Policy installation

`delegationpolicy.Store.InstallAudited(audit, raw, reason)`:

- Event `policy_installation`: `event_time` = policy `issued_at`, node `actor_kid`, `policy_seq`, `detail_digest` = policy digest, `reason`; `event_id` is a UUIDv7 with millisecond field `issued_at` and other bits from SHA-256 of `delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<policy digest>`.
- Every installed seq must have its exact event (`VerifyPolicyChainAudit`) before N+1 installs and at startup before `VerifiedHead()` (`capability.go:27-44`); otherwise `predecessor_unaudited`.
- In `contained` and `released` modes a successor must keep the contained rule disabled.

Fault points: after document write, after checkpoint publication, after event append, before pending removal.

| Case | Restart | Rerun |
|---|---|---|
| Genesis (provisioning) | refuses `provisioning_incomplete` | `init` completes the event, writes `established` |
| Successor | completes the event and starts; document absent: discards the record | no-op, exactly one event |
| Same file, different reason | - | `ErrConflict` |

## 6. Caller registration (protocol design Section 2.4)

### 6.1 Request on S

`a2a protected caller request --agent A --rule RULE_ID --reason CODE` is offline (holds `run/daemon.lock`; no loopback path), requires A hosted by S in the authenticated roster, and refuses in contained, released and retired modes.

1. If `keys/delegation-caller-A.next.ed25519` is absent, create it (exclusive, 0600); if present (a crash before request publication), verify it is a regular 0600 file and reuse it. At most one `.next` per agent exists.
2. Re-emit a published unexpired request for this key, or create a challenge (32 random bytes, 15-minute expiry) binding domain, subject node, agent, public key, rule, challenge id and expiry, signed by the caller key under `delegation-caller-registration-v1` and countersigned by the node key, written atomically to `staging/delegation/` or `protected/caller-requests/`.

The request holds public material only. `--discard-staged` retires an unused `.next`.

### 6.2 Approval on the policy workstation

The policy author first writes the unsigned candidate: the exact JCS policy document to be signed, with the rule's `caller_key` set to the requested key. `a2a protected caller approve --request F --candidate C --roster R --roster-trust K --policy-key P`:

1. Authenticates the roster, verifies countersignature, proof of possession and expiry.
2. Runs `CheckPolicy(C, roster)` and requires that C contains the request's rule id with `caller_key` equal to the requested key and `subject_node`, `subject_agent` equal to the request.
3. Displays the rule from C (subject, represented agent, operation, kind, audience, destination, lifetime, issuer) and requires `--confirm <approval digest>`.
4. Under an exclusive ledger lock: a known challenge id with identical digests re-emits the stored bytes, any other digest refuses `replay`; otherwise sign `{challenge_id, request_digest, agent, caller_key, rule_id, rule_digest (JCS of the rule), candidate_digest, roster_seq, roster_digest}`, append and sync `{challenge_id, approval_bytes}`, then write `caller-approval.json` atomically.

A changed candidate requires a new request. `policy sign --in C --approvals DIR` signs only C itself: it refuses unless C's digest equals every approval's `candidate_digest`, each rule naming a `caller_key` has a ledger entry whose `rule_digest` equals that rule, and the signed output's unsigned body is byte-identical to C.

### 6.3 Activation on S

`a2a protected caller activate --approval F --reason CODE` runs offline in normal mode after the policy naming the key is installed. It verifies the approval with the pinned policy key, the pending request, the challenge expiry (first attempt only), that the installed policy's rule digest equals the approval's `rule_digest`, and that `caller_key` equals the staged key.

Activation record body B = `{agent, caller_fingerprint, rule_id, rule_digest, approval_digest, request_digest, policy_seq}`. Event `caller_registration`: id from the challenge id, `detail_digest` = SHA-256(JCS(B)). Steps, under Section 5.1 with locator `activation`:

1. Pending record with `caller_registration` and, if A has an active key, `key_rotation`.
2. Write the node-signed activation record `protected/caller-activations/<fingerprint>.json` = B plus approval bytes, `event_id` and canonical event digest.
3. Rename the old active key to `keys/retired/<fingerprint>.ed25519`, then `.next` to the active path.
4. Append the events; remove the pending record and the request.

A rerun resumes at the first incomplete step from the record and the files. With the event present and no pending record it refuses `already_activated`.

Before the key is loaded, at start and after every policy install, rotation or recovery, S verifies: active fingerprint equals the rule's `caller_key`; the activation record's node signature; the embedded approval under the pinned policy key, matching B; the installed rule digest equals `rule_digest`; and the admin audit holds `event_id` with the recorded event digest and `detail_digest` = SHA-256(JCS(B)). Otherwise send is unavailable (`caller_key_not_activated`). A lost record with a matching event is rebuilt by `caller activate --approval F --repair` after the same checks. A `.next` key is never loaded.

`caller remove --agent A --reason CODE` refuses while the installed policy names the key, then writes the pending record, moves the key and record to retired paths and appends `caller_removal`.

### 6.4 Key access on I

One daemon process on I loads issuer and status keys, a shared failure boundary (Section 10.3). Loaders refuse key files that are not regular, multiply linked, group or other accessible, or not owned by the daemon user; `keys/` is 0700.

## 7. Policy trust bootstrap and key separation

### 7.1 Pin and roster

The policy key is generated offline; its fingerprint is in the checklist. Each node sets `delegation_policy_key` with `delegation_policy_enabled` false and runs `init --expect-policy-kid`, which requires a match and records it in `begin`. `policy sign` and `caller approve` require `--roster-trust` and verify the roster as `a2a roster install` does. `init`, `policy install` and startup require the policy's roster pins to equal the installed roster, with subject agent on `subject_node`, destination agent on `audience_node`, and issuer, status and audience nodes present.

### 7.2 Key separation

| Boundary | Comparison |
|---|---|
| Library `Policy.Validate` (`policy.go:342-356`) | issuer, caller and status keys pairwise distinct; issuer key differs from policy key |
| `CheckPolicy` on every ingress, including the node for externally signed policies | caller, issuer and status keys each differ from the policy key, each other, every node signing key and every enrolled agent key in the roster |
| `init`, `policy install`, `keygen` on the node, mode `normal` only | local issuer, status and caller files differ from `keys/node.ed25519`, every `keys/agent-*.ed25519` and each other; the status file matches the rule's status key; the rule's issuer key equals the active issuer key or the staged public key in `.next.pub` |

Staged comparison reads only `delegation-issuer.next.pub`; the staged private key is never parsed into a signer. While the rule names only the staged key, issuance is unavailable (`issuer_key_not_activated`).

## 8. Protected send, status and retry

### 8.1 Identities

`ActionDigest` (`delegationsender.BuildAction`) binds the request id. The logical-operation digest is SHA-256 of `delegation-logical-operation-v1\n`, the JCS action with `request_id` and `idempotency_key` empty, and `\n<rule_id>`; it covers payload digest, domain, principals, audience, destination, operation, kind and `Parameters` (`action.go:40-67`).

### 8.2 Handler

`POST /local/v1/protected/send` takes `{rule_id, request_id, text, deadline_seconds}`; authorization is the operator bearer or an agent bearer whose scope equals `rule.subject_agent`.

1. Preconditions: mode `normal`, policy current, rule enabled with `subject_node == node_id`, `Check` passes, caller key activation verified, OS clock synchronized. Failure returns `refused` without an intent.
2. Build the action and both digests; lock the request id and the logical digest.
3. Lookup by request id in the intent journal (never only the outbox). Bindings are `ActionDigest`, `RuleID`, `Issuer`, `SubjectAgent`, `Operation`, `MessageKind`, `Peer`, `FromAgent`, `ToAgent`; any difference is 409 `request_conflict` in every state. Same bindings follow the same-ID rule of Section 8.4. `PayloadHash` is never compared (`protectedoutbox.go:83`).
4. New request id: if any intent with the same logical digest is non-final or `conflict`, return `prior_attempt_unresolved`.
5. Append intent `preparing` with all bindings, `msg_id`, `logical_digest` and deadline.
6. Request the challenge; on success append `requested` with `challenge_not_after` before sending the issue request.
7. Issue (Section 8.3), prepare, `PutOutDurable` under the reserved `msg_id`, append `queued`.

### 8.3 Issuance outcomes and timing

I authenticates eligibility refusals with the protocol design Section 7.6 `delegation.error` under the existing peer response signature: `request_digest` = digest of the challenge query or issue request, HTTP 403, `retryable=false`, existing codes only:

| I condition | Response |
|---|---|
| Challenge: rule disabled, caller or issuer KID revoked, subject, represented or destination agent disabled (checked under `delegationAuthMu` and `statusAPIMu`, gaining the issue path's checks, `authority.go:219-224`) | signed 403 `revoked`; no challenge recorded |
| Issue: `CheckIssuance` returns `ErrRevoked` (`store.go:442-443`), `LookupIssuance` is nil, before `delegationissuance.Issue` | append a durable challenge refusal (later `Issue` for it returns `ErrConsumed`), then signed 403 `revoked` |
| `CheckIssuance` `ErrInvalid`, stale heads, store or clock failure | 503 `verification_unavailable` |
| Any failure after `Issue` commits | 503 |

A signed refusal at the issue stage states that I holds no issuance for that request and never will for that challenge. S's issuance client verifies the signature of a 403 on delegation paths before `deniedError` classification (today `net.go:565-575` returns before `auth.VerifyResponse`).

S classification: any failure before the issue request is sent leaves no commit possible: signed `revoked` is `refused`, anything else (unsigned 403, 400, 503, timeout) is `not_sent`. After the issue request is sent: a signed `revoked` bound to that request is `refused`; every other outcome, including unsigned 403, is `issuance_outcome_unknown`.

Timing: `Issue` takes `clock func() time.Time` and reads `t0` (query), `t1` (challenge), `t2` (reply) instead of one `now` (`client.go:157,197`; I sets `NotBefore` at commit, `delegationissuance.go:316-329`). It accepts when `NotBefore <= t2 + 5s` and `t2 < NotAfter`, and waits until `NotBefore` (at most 5 s, within the deadline) before `Prepare`.

### 8.4 Intent transitions

Intent journal entries are node-signed, carry every binding of 8.2, and are the sole source of state; outbox rows are inputs. Final states: `not_sent`, `refused`, `accepted`, `rejected`, `undeliverable`, `abandoned`, `resolved_not_admitted`, `conflict_closed`. `conflict` is not final.

| From | Event | To |
|---|---|---|
| - | step 5 | `preparing` |
| `preparing` | challenge success | `requested` |
| `preparing` | signed `revoked` | `refused` |
| `preparing` | other challenge failure; crash with no row at reconciliation | `not_sent` |
| `requested` | signed issue-stage `revoked` | `refused` |
| `requested` | other failure; crash with no row | `issuance_outcome_unknown` |
| `preparing`, `requested`, `issuance_outcome_unknown` | row under reserved `msg_id` with matching `ActionDigest` | `queued` |
| `queued` | row `Accepted` with verified receipt / `Rejected` / `FailedUndelivered` | `accepted` / `rejected` / `undeliverable` (receipt digest recorded) |
| `queued` | row `Expired` | `admission_unresolved` |
| `issuance_outcome_unknown` | `--abandon` after window | `abandoned` |
| `admission_unresolved` | verified receipt signed before deadline (`protectedanswer.go:102-115`) | `accepted` or `rejected` |
| `admission_unresolved` | attestation `admitted` / `not_admitted` / `inconsistent` | `accepted` / `resolved_not_admitted` / `conflict` |
| final | agreeing evidence (same receipt digest, repeated attestation, rejected receipt after `resolved_not_admitted`) | unchanged |
| final | contradicting evidence (accepted receipt or `admitted` after `resolved_not_admitted`, `abandoned`, `rejected` or `undeliverable`; different receipt digest) | `conflict` appended, prior entry kept, `integrity_failure` event |
| `conflict` | `send --close-conflict --reason CODE` after review | `conflict_closed` |

Reconciliation (at startup before the endpoint opens, and when step 7 fails) applies the row rule only to the three pre-queued states and mirrors missing row changes for `queued` intents. Rows never change a final intent; a retained `Expired` row cannot reopen a resolution.

Same-ID retry with matching bindings re-executes, with the reserved `msg_id`, only from `not_sent` or `refused`; every other state returns the recorded state without network activity, so `issuance_outcome_unknown` never reaches I.

Outbox purge removes a row only when its intent is final and synced; status and matching then use the intent alone. Intents are retained for the journal's life.

Abandonment applies only to `issuance_outcome_unknown`: S never held a credential and transmits only from rows, so nothing can be admitted. It requires a synchronized clock later than `challenge_not_after + max_lifetime_seconds + 5 s + 2 s` (I cannot commit after `challenge_not_after`) and appends `send_resolution`.

### 8.5 Admission attestation (protocol design line 1802)

1. S: `send --attest-request REQUEST_ID` (intent `admission_unresolved`) writes a node-signed request: domain, subject and audience nodes, request id, `msg_id`, rule id, `ActionDigest`, a 32-byte nonce and the issuer-signed credential from the row (the authenticated expiration evidence). Its digest is recorded in the intent.
2. R: `admission attest --in F --reason CODE` (loopback operator endpoint, or offline under the daemon lock) verifies S's node signature via the roster, the credential under the issuer key of the rule at its `policy_seq` in R's retained policy history, and that the credential's request id, action digest, rule, subject and audience equal the request.
3. Under the `Admit` lock, R requires a fully opened store (no pending recovery, no retention past the credential's `issued_at`), a synchronized clock read under the lock, and `now - uncertainty > not_after`. For key `(domain, subject node, request_id)`: a record with matching credential and action digests yields `admitted` (receipt digest, admission seq); other digests yield `inconsistent`; no record appends a fence (credential digest, `not_after`, receiver audit `admission_fence`) and yields `not_admitted` (fence seq). Repeats return the same result.
4. `Admit` (`store.go:678-711`) gains a final check under the same lock: it reads the trusted clock itself, refuses unless `now + uncertainty` precedes credential `not_after` and the proof deadline, and refuses fenced keys. A request paused before persistence either commits before the fence (attestation says `admitted`) or is refused.
5. R signs with its node key under `delegation-admission-attestation-v1`, binding domain, R node and key id, request digest, subject node, request id, `msg_id`, rule id, `ActionDigest`, credential id, digest and `not_after`, result, admission or fence seq, admission head seq and digest, R policy seq and digest, `attested_at`, uncertainty.
6. S: `send --resolve REQUEST_ID --attestation F --reason CODE` verifies R's roster key for the rule's `audience_node`, every bound field against the intent and credential, the recorded request digest, and `attested_at - uncertainty > not_after`; a mismatch changes nothing. It appends `send_resolution`.

R refuses (`admission_history_incomplete`) on clock failure, recovering store or `ErrCorrupt`; S never treats refusal as negative.

### 8.6 Protected status

`GET /local/v1/protected/status?msg_id=|request_id=` reads the intent journal (row for live detail), not `ordinaryOut` (`local.go:1217-1250`). Authorization: operator bearer or agent scope equal to the intent's `subject_agent`; unauthorized and unknown both return 404. Responses carry state, ids, digests, `credential_reference`, deadline and receipt digest only.

## 9. Protection changes, role predicates and recovery

### 9.1 Apply with an expected predecessor

`protection apply --in rules.json --expect-prev DIGEST --reason CODE` (predecessor from `GET /local/v1/protected/summary`) prints the diff, requires `--confirm <diff digest>`, and the predecessor is compared under `p.mu`. The 409 of `protectionapi.go:59-60` is split: predecessor mismatch or `ErrStaleRevision` is 409 `stale_predecessor`, `ErrConflict` 409 `revision_conflict`, `ErrSuccessor` 400 `invalid_successor`, audit `ErrConflict` 500 `integrity_failure`. In `contained` and `released` only downgrades are accepted.

### 9.2 Role predicates

| Role | Stores opened, `normal` | Stores opened, `contained`/`released` |
|---|---|---|
| S | manifest, admin audit, policy, intents | same |
| I | manifest, admin audit, policy, protection, status, issuance | manifest, admin audit, policy, protection |
| R | manifest, admin audit, policy, protection, receiver audit, availability, admission, clock | manifest, admin audit, policy, protection, receiver audit, admission, clock if enabled |

| Predicate | S | I | R |
|---|---|---|---|
| Ready (`normal`) | policy current, caller activation verified, OS clock synchronized | issuer and status loaded, protection audited, OS clock synchronized | receiver loaded, protection audited, clock synchronized |
| Retire or release allowed | no non-final or `conflict` intent, no pending record | head all-disabled and audited, no pending record | same as I |
| Switches cleared at retirement | policy | issuer, status, protection, policy | receiver, clock, protection, policy |

Protection state at start (I and R): all-disabled and audited starts; observe or enforced and audited starts only with `protection_enabled` (otherwise downgrade first); unaudited (`VerifyHeadAudit` fails) or corrupt refuses.

### 9.3 Rollback order

Downgrade R and I to disabled; stop daemons; clear the role's switches in one edit; `a2a protected retire --reason CODE` checks the predicate and appends `retired` with `lifecycle_transition`; start. Stores are never deleted.

### 9.4 Per-store recovery

| Store | Journal ahead of CP | Shorter | Conflicting at CP | Partial tail | Missing |
|---|---|---|---|---|---|
| Policy | every document re-verified, CP republished (`checkpoint.go:288-316`) | `ErrStorageRollback` (`checkpoint.go:323-325`) | `ErrCorrupt` (`checkpoint.go:340-344`) | `ErrCorrupt` | refuse |
| Protection, issuance, availability | republish (`journal.go:358-364` and peers) | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Status | republish after verifying entries (`journal.go:116-155`) | `ErrRollback` | `ErrRollback` | trailing line truncated | refuse |
| Admission (incl. fences) | republish | `ErrRollback` | `ErrCorrupt` | torn tail truncated (`store.go:561-590`) | refuse |
| Admin and receiver audit | republish (admin: Section 5.1 bootstrap) | `ErrRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Clock floor | only seq = CP+1 authenticated by `.previous`; pending flag restored (`storage.go:232-280`) | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Intents | as issuance | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |

`Inspect*` detects each republication first; a pending `storage_recovery` precedes it. Tests pin each cell.

### 9.5 Check and clock

`check --offline` holds the lock and uses read-only `Inspect*` functions; it reports `recovery_pending`, `admin_pending`, `expected_before_start` (clock before first start) and `inconsistent`. `check --live` evaluates Section 9.2. Readiness uses `run/ready.json`, `run/config_refusal.json` and exit code 78.

The hard-coded `Synchronized: true` (`delegationreceiver.go:195-196`) is replaced by an OS reader (Linux `adjtimex`): synchronized only when `STA_UNSYNC` is clear and `maxerror` is within the configured uncertainty (2000 ms on S and I). Reader failure is non-synchronized; `trustedDelegationTime` and `recheckDelegationTime` (`delegationreceiver.go:199-213`) never fall back to `Current()`, so admission, attestation, issuance and sending refuse before any commit. Platforms without a reader cannot be initialized.

## 10. Rotation and incident containment

### 10.1 Caller key

Request and approve a `.next` key against a candidate naming it; install the successor on I and R; on S stop, `policy install`, `caller activate`, start. Meanwhile sends are refused (`stale_heads`, `caller_key_not_activated`).

### 10.2 Issuer key

`keygen --purpose issuer --stage` creates `delegation-issuer.next.ed25519` and `.next.pub`. Emergency stop; install the successor everywhere (I compares only `.next.pub`, Section 7.2); wait `max_lifetime_seconds`; offline `a2a protected issuer activate --reason CODE` on I (pending `key_rotation`, retire old key, rename `.next` and `.next.pub`, append); clear the stop.

### 10.3 Containment of a compromised I

Containment assumes the issuer and status keys are both compromised and does not rely on I. Per node, offline, in order R, I, S:

1. Edit switches to the contained column of Section 3.1 (R: receiver off; I: issuer and status off; S: unchanged).
2. `a2a protected contain --rule RULE_ID --reason CODE` validates the switches and `Check(..., contained)`, then appends `containment` with a pending `lifecycle_transition` and an `integrity_failure` event.
3. Start. Install a policy successor disabling the rule when available.

Effects: R admits nothing (receiver off; admission also refuses by mode) while enforced tuples keep refusing ordinary matching messages; attestation remains available. I serves no challenge, issuance or status (503; the disabled-rule loader refusal, `delegationissuance.go:50-52`, is not reached). S refuses sends (`contained`) but serves status, reconciliation, abandonment and resolution, none of which relies on I.

Allowed in contained mode: `policy install` (rule kept disabled), protection downgrade, `check`, `recover`, `audit`, `admission attest`, `send --abandon|--resolve|--close-conflict`, `contain --release`. Refused: `init`, `keygen`, `caller request|activate`, `issuer activate`, protection upgrade, rule enable.

Release: after downgrading R and I to all-disabled and resolving every S intent, `contain --release --reason CODE` checks the retire predicate and appends `containment_released`. Startup in `released` follows the contained switch rules with all-disabled heads; the only lifecycle command is `retire`, after which the role's remaining switches are cleared. Reprovisioning (new status key, chain continuation, revocation preservation) is out of scope; `init` refuses, so no reset path exists.

## 11. Audit coverage and evidence

### 11.1 Coverage

Issuer and status handlers today use `n.audit`, which only warns (`net.go:275-279`). `event.go:128-150` gains `status_change`, `send_resolution` and `lifecycle_transition` (subject group plus `detail_digest`).

| Mutation | Event | Node | Detail digest |
|---|---|---|---|
| Caller registration, removal | `caller_registration`, `caller_removal` | S | activation body, approval |
| Caller or issuer key rotation | `key_rotation` | S, I | new key fingerprint record |
| Credential issuance | `credential_issuance` | I | credential digest |
| Revoke credential | `credential_revocation` | I | status entry digest |
| Revoke KID, disable agent, rule disable or re-enable, startup `SetHeads` and `SetRuleEnabled(false)` | `status_change` | I | status entry or heads digest |
| Policy installation | `policy_installation` | all | policy digest |
| Protection change | existing `ApplyAudited` | I, R | change digest |
| Storage recovery | `storage_recovery` | all | recovered head |
| Manifest appends after audit creation, plus backfill (5.1) | `lifecycle_transition` | all | manifest entry digest |
| Containment, integrity failure, conflict | `integrity_failure` | all | failure record |
| Abandon, resolve, close conflict | `send_resolution` | S | intent and attestation digest |
| Admission, fence | receiver audit stream | R | existing; `admission_fence` |

### 11.2 Issuance and automatic mutations

Before `Issue`, under `statusAPIMu`, I writes a pending `credential_issuance` (credential id and digest) with locator `issuance{request_id}`. Recovery: no issuance record discards it; issuance plus status registration appends the event; issuance without registration (a crash after commit, `delegationissuance.go:271-272`) appends the event and `integrity_failure` (`committed_unregistered`). No response was sent, so S never held the credential; a retry fails at `CredentialByRequestID` (503) and R refuses it as unknown. A returned `RegisterCredential` error takes the same path.

Startup `SetHeads` and `SetRuleEnabled(false)` (`delegationstatus.go:80-89`) run after audit recovery under Section 5.1 (ids from store, policy seq and kind); an unavailable audit refuses start first.

### 11.3 Retrieval, export and verification

`audit show --stream admin|receiver --json` prints events with seq and link. `audit export` writes the wire records through the checkpoint, the signed checkpoint and a node-signed `delegation-audit-export-v1` attestation of node, stream, seq, link and time. `audit verify --export F --roster R --roster-trust K` runs anywhere, verifying roster, signatures, every digest and link, and strict event parsing; an older valid export is detected only against checklist heads.

### 11.4 Redaction

Private keys, passphrases, bearer tokens, issuance challenges, status responses, raw envelopes and text never appear in output, logs, arguments or API errors; a complete credential appears only in the attestation request file. Registration, approval, candidate and attestation files are intentionally transferred and written only to their named files (0600). Sentinel tests scan stderr, logs, API errors, `--json` output and transport errors.

## 12. Runbook outline

Published as `docs/protected-delegation-deployment.md` with a checklist: (1) upgrade all nodes with delegation switches off; (2) pin the policy key, `keygen` on I, `caller request` on S, write the candidate, `caller approve --candidate`, `policy sign`; (3) `init` on each node recording every printed entry digest, `caller activate` on S, `check --offline`, enable the role's switches with R all-disabled; (4) confirm readiness and run `a2a protected probe --rule RULE_ID` on S, which calls `fetchDelegationCapability` (`capability.go:135-166`, no outbox row) and reports `qualified`, `not_qualified`, `peer_unavailable`, `unreachable` or `local_prerequisite_missing` (here `not_qualified`); (5) `protection apply --expect-prev` to `observe`, then `required-fresh`, probe `qualified`, run slices 10 and 12; (6) attach exports, `check --json` and heads. Emergency stop is `status rule --enabled=false` on I; later sends get signed `revoked`.

## 13. Slices and acceptance tests

| # | Slice | Depends on |
|---|---|---|
| 1 | Offline tooling: keygen, candidate, `policy sign`/`verify`, roster trust, `CheckPolicy`, key separation | none |
| 2 | Manifest, staging, `init`, lifecycle states, cross-checks, clock auto-create removal, OS clock reader | 1 |
| 3 | Write-ahead operations, bootstrap, `recover --admin`, `InstallAudited` | 2 |
| 4 | Caller request, approval ledger, activation records | 1, 3 |
| 5 | Role predicates, `Check` modes, `retire`, `contain`, release | 2, 3 |
| 6 | `Inspect*`, `check`, summary, readiness | 2, 5 |
| 7 | `protection apply` with expected predecessor | 3, 6 |
| 8 | Status and issuance audit, automatic mutations, new kinds, export and verify | 3 |
| 9 | Issuance timing, signed refusals, eligibility | 2 |
| 10 | Intents, transitions, abandonment, attestation, admission fence, status | 4, 8, 9 |
| 11 | Caller and issuer rotation | 4, 8, 10 |
| 12 | Probe, three-node qualification, guide | all |

| Slice | Positive | Negative | Restart, fault, rollback |
|---|---|---|---|
| 1 | policy and successor verify; sign output equals candidate | bounded, task, depth > 0, lifetime > 120, bad rule id, scope collision, unauthenticated roster; key reuse | n/a |
| 2 | each role provisions | `init` on established node; lost manifest; artifacts outside staging; deleted store with cleared switches; policy-key change; older manifest prefix with newer audit is `inconsistent` | crash with only first `.next` present resumes; invalid lone `.next` refuses; restart at `begin` and after each `store_created`; unrecorded genesis accepted, non-genesis refused |
| 3 | one event per install | audit unavailable; reason conflict; install over unaudited head | four fault points, genesis and successor; crash between audit creation and backfill; admin audit ahead of CP recovers itself first; corrupt audit refuses all recovery |
| 4 | request, approve, activate | agent not on S; candidate lacking or altering the rule; substituted candidate at sign; expired challenge; replayed approval | crash after `.next` before request resumes with same key; crash after ledger append re-emits; crash after each activation step; deleted activation record blocks use and is repaired; record verified after rotation |
| 5 | each role retires; contain R, I, S; release then retire | retire with non-final intent; normal switches under containment refused | contained R refuses ordinary matching message and protected envelope; contained I starts with switches off and disabled rule; restart in contained and released |
| 6 | offline check byte-identical | reader failure blocks admission, attestation and issuance | journal ahead `recovery_pending` |
| 7 | revisions audited | stale predecessor; fork; audit conflict 500; upgrade while contained | concurrent predecessor change |
| 8 | every matrix row; export verifies elsewhere | direct registration 403; tampered or truncated export; sentinels | crash after issuance commit before registration yields `committed_unregistered`; crash around `SetHeads` and `SetRuleEnabled`; crash after each mutation completes its event |
| 9 | 50 ms, 1500 ms, issuer +800 ms | +6 s is `not_sent`; revoked before challenge is signed `refused`, no challenge; revoked between challenge and issue is signed `refused`, challenge voided | unsigned 403 at challenge is `not_sent`, at issue `issuance_outcome_unknown`; 503 storage failure at issue is unknown; same id after unknown returns unknown without contacting I; I holds one record |
| 10 | accepted; same id same `msg_id`; concurrent identical requests share one issuance | cross-agent 404; new text same id 409 after purge; `prior_attempt_unresolved`; early or unsynchronized abandon; attestation for another request, credential, receiver or nonce refused | crash after row reconciles to `queued`; admission suspended before persistence while attestation runs yields `admitted` or a refused admission, never both; fenced late admission refused; late receipt after resolution yields `conflict`; resolution survives restart and row purge |
| 11 | rotations without failed sends after drain | `.next` never loaded | crash between install and activation keeps sends refused |
| 12 | literal runbook | probe failures; ordinary send refused under enforcement | containment with `admission_unresolved` and `issuance_outcome_unknown` intents resolved, release refused until resolved, release and retire; full rollback; default-off |

Default-off regression: with every delegation switch off and no manifest, ordinary transport, credential version 1 handling and revocation, the local API and the on-disk layout are unchanged, and nothing new is created.

## 14. Decisions and residual limits

Open-question verdicts 2, 3, 6, 7, 8, 9 and 10: Sections 7.1, 6, 5, 8.6, 3.1, 10, 9.5. Residual limits: issuer and status keys share one process; consistent local rollback is detectable only off-node; reprovisioning is deferred; attestation needs an operator transfer between S and R.

## 15. Changes since previous drafts

| Review | Blocker | Resolution |
|---|---|---|
| 1 | 1 registration, 15 rotation; 2 lost state, 13 rollback; 3 timing, 5 status, 6 idempotency, 7 outcomes, 8 revocation; 4 crash consistency, 12 audit; 9 profile, 10 trust, 11 check and clock, 14 conflicts | 6, 10; 4, 9.2-9.4; 8; 5, 11; 3, 7, 9.1, 9.5 |
| 2 | C1 staging and approval replay | 4.1, 6.2 |
| 2 | C2 enqueue interruption | reserved `msg_id`, reconciliation (8.2, 8.4) |
| 2, 3 | C3 issuance refusal | signed Section 7.6 `delegation.error`, existing codes, voided challenge, 503 for infrastructure, unsigned never final after issue request (8.3); slice 9 |
| 2, 3 | C4 containment | mode-aware `Check` for eligibility, switches, key files; fail-closed effects; allowed commands; `containment_released` (3.1, 4.3, 9.2, 10.3); slices 5, 12 |
| 2 | H1 policy audit | 5.2 |
| 2, 3 | H2 resolution | credential as expiration evidence, fence and final clock check under the `Admit` lock, full signed bindings, refusal on incomplete history (8.5); one transition table (8.4); slice 10 |
| 2, 3 | H3 approval inputs | candidate and rule digests bound in approval; sign refuses substitution (6.2) |
| 2, 3 | H4 activation evidence | verified activation record; `.next` resumption (6.1, 6.3); slice 4 |
| 2, 3 | H5 audit boundaries | `committed_unregistered`, automatic status mutations, lifecycle events, audit self-recovery order (5.1, 11.2); slices 3, 8 |
| 2 | H6 role predicates, H7 probe | 9.2, 9.5, 12 |
| 2, 3 | M1 recovery table | policy shorter `ErrStorageRollback`, conflict at CP `ErrCorrupt` (9.4) |
| 2, 3 | M2 manifest | lone first `.next`, intermediate and released states, prefix cross-checks, per-entry checklist (4.2-4.5); slice 2 |
| 2, 3 | M3 tests | slices 2, 4, 5, 8, 9, 10, 12 corrected (13) |
| 3 | Notes | staged issuer comparison via `.next.pub` (7.2, 10.2); explicit per-role store lists (9.2); redaction kept (11.4) |
