# Stage 4.1 operator enablement for protected delegation

Status: design proposal, revision 5. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (cited as "the protocol design").

## 1. Problem, scope, goals, non-goals

Protected delegation is implemented but cannot be turned on: startup refuses missing stores, only the clock store is auto-created (`internal/daemon/delegationreceiver.go:158-189`), and the send path has no callers outside tests.

Goals: provision every role from files and the `a2a` binary; send and retry one protected `send.text` without duplicate transmission; enforce protocol design Section 9.3 wherever policy authority becomes effective; audit every administrative mutation; never silently reset security state.

Topology: S sender (subject node), I issuer and status authority (distinct keys), R receiver with the clock.

Scope: fresh, depth-zero `send.text` under `required-fresh`, `max_lifetime_seconds <= 120`. Non-goals: bounded freshness, `send.task`, `send.reply`, onward delegation, new peer listeners, multi-rule issuers, policy, node or status key rotation, reprovisioning after containment. New commands and endpoints are local. The only peer-visible addition is the signed `delegation.error` of protocol design Section 7.6 on the existing issuance exchange (8.3). The admission fence (8.6) is a substantial new persistence feature with its own slice and qualification (13).

## 2. Artifacts and roles

Switches are those of `internal/config/config.go`; `delegation_receiver_enabled` requires `protection_enabled` and `delegation_policy_enabled` (`config.go:263`). Checkpoints (CP) are `protected/<name>.head`. Protected artifacts are `protected/`, `state/protection` and `state/delegation-*`; staging is not one.

- All roles: manifest `protected/provisioning.json`, pending operations `protected/admin-pending/`, admin audit `state/delegation-admin-audit`, policy store `state/delegation-policy` (all seqs retained).
- S: staging `staging/delegation/`, activation records `protected/caller-activations/`, intent journal `state/delegation-intents`, caller keys `keys/delegation-caller-<agent>.ed25519` (staged `.next`).
- I: `state/protection`, `state/delegation-status`, `state/delegation-issuance`, `keys/delegation-issuer.ed25519` (staged `.next` and `.next.pub`), `keys/delegation-status.ed25519`.
- R: `state/protection`, receiver audit `state/delegation-audit`, `-availability`, `-admission` (with fence journal), clock floor `-clock`.

Roles and lifecycle mode (4.3) are always read from the manifest, never from switches.

## 3. First-deployment profile

### 3.1 One validator, two scopes

`firstprofile.CheckPolicy(policy, roster)` runs offline at `policy sign`, `policy verify` and `caller approve`. `firstprofile.Check(policy, roster, protection, node, roles, mode)` adds node predicates at `init`, `policy install`, startup, roster changes, `protection apply` and the protection endpoint, so externally signed artifacts cannot bypass it. The library is wider (`policy.go:361-369`, `selector.go:43-56`).

`CheckPolicy` requires: `operation=send.text`, `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`, `max_lifetime_seconds<=120`, `issuer==status_node`, `subject_agent==represented_agent`, rule ids valid for `delegation_*_rule_id`, at most one enabled rule per issuer node, key separation against the authenticated roster (7.2) and selector scope (3.2).

`Check` requires in every mode `default_state=disabled` and only `send.text`/`msg.text` tuples in `disabled`, `observe` or `required-fresh`. In `normal`: every non-disabled tuple matches an enabled rule for which this node is audience (R) or issuer (I); `required-fresh` on R requires receiver and clock switches, on I issuer and status switches; local key files (7.2) are evaluated. In `contained` and `released`: every non-disabled tuple matches the contained rule, enabled or disabled, no other rule is enabled, and `released` requires the head all-disabled; R has receiver off and protection, policy and clock switches on (the clock serves attestation, 8.5); I has issuer and status off; key files are not evaluated and may be absent.

In `retired` mode delegation switches are not honored: startup warns `retired_switches_set`, opens retained stores read-only and serves no delegation endpoint, so a switch edit after retirement is cosmetic (9.3).

The status API's direct registration (`apiStatusCredential`, `delegationstatusapi.go:63-79`) returns 403 `disabled_by_profile` under `profile: first`; issuance registers credentials internally.

### 3.2 Selector scope and live roster changes

The selector tuple (`selector.go:25`) names no subject node, so `CheckPolicy` requires the represented agent hosted only by the subject node, the destination agent only by the audience node, and neither by the issuer node. Hence the sending (origin) node of every protected envelope is the subject node; R's `Admit` additionally refuses a record whose `SubjectNode` differs from `OriginNode`.

Every protected path requires `policyRosterCurrent()` (`capability.go:46-54`), so a roster change makes protected paths unavailable (`stale_heads`) until a policy bound to it is installed; the roster hook runs `Check` and publishes `profile_violation`. Enforced tuples keep refusing ordinary messages; a collision only over-blocks.

## 4. Provisioning lifecycle

### 4.1 Staging

`staging/delegation/` holds only node-signed caller requests (6.1). `init` verifies each with the node key, lists their digests in `begin` and moves them to `protected/caller-requests/`; a resumed `init` finishes listed moves; an unlisted staged file after `begin` refuses.

### 4.2 Manifest

`protected/provisioning.json` is an append-only list of entries signed by the node key and chained by `prev` digest. Kinds: `begin` (profile, roles, policy-key fingerprint, staged request digests, intended stores), `store_created` (store, genesis head digest), `established`, `containment` (rule id), `containment_released`, `retired`.

Publication writes `provisioning.json.next`, syncs, renames and syncs the directory. At open, a valid current with `.next` equal to it plus one valid entry renames `.next`; any other `.next` beside a valid current is removed with a warning; with no current, a `.next` holding exactly one valid `begin` is renamed only if no other protected artifact exists. Every other case, including an unverifiable current, is `storage_integrity_failure`.

The `begin` policy-key fingerprint is compared with `delegation_policy_key` at every start and `policy install`; a mismatch refuses (`policy_key_changed`).

### 4.3 Lifecycle states

`a2a protected init --roles ...` holds `run/daemon.lock` and refuses while the daemon runs.

Modes by latest entry: none, with no protected artifact and switches off, is `unprovisioned` (`init` writes `begin`; ordinary start). `begin` or `store_created` is `provisioning` (`init` resumes; start refuses `provisioning_incomplete`). `established` is `normal` (9.2 stores must open). `containment` is `contained` (10.3). `containment_released` is `released` (contained switch rules, all-disabled heads; accepts `retire`, `check`, `audit` and, on R, attestation). `retired` starts ordinary (3.1). Outside `unprovisioned` and `provisioning`, `init` refuses. A protected artifact or switch without manifest is `storage_integrity_failure`; a missing recorded store, an unrecorded store outside resumption, or a 4.5 failure is `inconsistent`; both refuse start.

Allowed appends: `begin -> store_created* -> established`; `established -> containment | retired`; `containment -> containment_released`; `containment_released -> retired`.

Resumption: an intended store without `store_created` is created if absent, or accepted only as a complete genesis signed by this node key and then recorded; anything else refuses. `established` requires every store recorded and the genesis policy event durable. The lifecycle check precedes switches, so deleting `state/protection` and clearing switches is refused.

### 4.4 Clock

`init` with role `receiver` creates the clock floor; `loadDelegationClock` no longer creates it (`delegationreceiver.go:164-166`). A missing clock store, or `delegation_clock_enabled` without a manifest, refuses start.

### 4.5 Rollback detection

Local cross-checks at start and `check`: each `store_created` genesis digest equals the store's first entry; each manifest entry has exactly one `lifecycle_transition` event carrying its digest, and every such event names a manifest entry. An older manifest prefix beside a newer audit stream therefore fails (`storage_integrity_failure`). A consistent older restore of everything, or total loss, is undetectable locally.

Off-node: every appending command prints each appended entry digest; the checklist records them, audit export heads and the policy seq. After a crash between publication and printing, `check --offline --json` lists every entry (seq, kind, digest); entries after the last checklist digest are recorded only if their `prev` chain reaches it, otherwise the node is treated as tampered. Before destructive recovery, `init`, release or retirement the operator compares `check --offline --json` with the checklist; a node behind is treated as rolled back.

## 5. Administrative operations

### 5.1 Write-ahead events

Every administrative mutation after the admin audit store is recorded uses one pattern:

1. Under the operation's lock, build every event completely (deterministic `event_id`, `event_time`, `actor_kid`, `reason`, `detail_digest`); refuse if `audit.Head()` fails.
2. Write and sync a node-signed pending record `protected/admin-pending/<event_id>.json` with the canonical event bytes and a typed mutation locator.
3. Perform the mutation in idempotent steps.
4. Append each event unless its id exists. Existing events are compared by digest of the canonical bytes; a mismatch is `ErrConflict`, appends `integrity_failure` and fails.
5. Remove the pending record.

A pending record is the only source of its event bytes; resumption never regenerates them. Resolution (phase P4 of 5.2): if the located mutation is present, the recorded bytes are appended; if absent, the record is discarded and logged; a partially applied multi-step operation refuses start with `admin_operation_incomplete` naming the command to rerun. Locators with extra checks: `issuance` (11.2), `activation` (6.4), `storage_recovery` (5.2). A mutation with neither event nor pending record is `storage_integrity_failure`.

Bootstrap: before the admin audit store exists (`begin`, its own `store_created`), the signed manifest is the write-ahead log; right after recording the audit store, `init` backfills `lifecycle_transition` events for earlier entries (ids from entry digests), completed on resume after a crash.

### 5.2 Recovery order

Startup and offline `a2a protected recover --admin` run one dependency order. A phase starts only after the previous one completes; a crash anywhere restarts at P1.

- P1 Inspect: open the manifest (4.2); read-only `Inspect` of the admin audit journal and checkpoint; list `admin-pending/`. Audit `ErrCorrupt` or rollback refuses before any write.
- P2 Admin audit self-recovery: a `storage_recovery` record names the store, `from` (CP seq, digest) and `to` (journal head seq, digest) and holds the canonical event (`event_id` from SHA-256 of `delegation-storage-recovery-v1\n<node>\n<store>\n<to seq>\n<to digest>`, `reason` `startup_recovery`, `event_time` fixed at record creation). An existing admin-audit record is verified and resumed exactly: `to` must prefix the journal (else `storage_integrity_failure`); republish the CP to at least `to`; append the recorded bytes unless the id exists with the same digest (another digest: `ErrConflict`); remove the record. If none exists and the journal is ahead, the record is built from the inspected head, written, and processed the same way.
- P3 Dependent stores, without business mutations: policy, protection, status, issuance, intents, receiver audit, admission (all four journals), availability and clock are inspected in that order; each store ahead of its CP is recovered by the P2 procedure with its own record. Receiver audit precedes admission because `Open` publishes queued receiver events (`store.go:497-500`). No `SetHeads`, `SetRuleEnabled`, `Admit`, issuance, reconciliation or pending business record runs in P3.
- P4 Pending business records are resolved against P3 state only; the `issuance` locator requires both status and issuance recovered (11.2).
- P5 Cross-checks (4.5), policy chain audit (5.3), activation verification (6.4).
- P6 Automatic mutations (11.2), intent reconciliation (8.4), then endpoints.

`recover --admin` stops after P5; `check --offline` reports the first phase that would act.

### 5.3 Policy installation

`delegationpolicy.Store.InstallAudited(audit, raw, reason)` records `policy_installation` (`event_time` = policy `issued_at`, node `actor_kid`, `policy_seq`, `detail_digest` = policy digest; `event_id` a UUIDv7 with millisecond field `issued_at` and other bits from SHA-256 of `delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<policy digest>`). Every installed seq needs its exact event (`VerifyPolicyChainAudit`) before N+1 installs and at startup before `VerifiedHead()` (`capability.go:27-44`); otherwise `predecessor_unaudited`. In `contained` and `released` a successor keeps the contained rule disabled.

Fault points: after document write, checkpoint publication, event append, and before pending removal. An interrupted genesis refuses start (`provisioning_incomplete`) until `init` completes it; an interrupted successor completes at P4 (document absent: record discarded); reruns are no-ops with one event; the same file with another reason is `ErrConflict`.

## 6. Caller registration (protocol design Section 2.4)

### 6.1 Request on S

`a2a protected caller request --agent A --rule RULE_ID --reason CODE` is offline (holds `run/daemon.lock`), requires A hosted by S in the authenticated roster, and refuses in contained, released and retired modes.

1. Create `keys/delegation-caller-A.next.ed25519` (exclusive, 0600) or, after a crash, verify and reuse it. At most one `.next` per agent exists.
2. Re-emit a published unexpired request for this key, or create a challenge (32 random bytes, 15-minute expiry) binding domain, subject node, agent, public key, rule, challenge id and expiry, signed by the caller key under `delegation-caller-registration-v1`, countersigned by the node key, written atomically to `staging/delegation/` or `protected/caller-requests/`.

`--discard-staged` retires an unused `.next`.

### 6.2 Approved caller scope

An approval authorizes a caller scope, not one policy document. The scope digest is SHA-256 of JCS `{domain, rule_id, subject_node, subject_agent, represented_agent, caller_key, operation, message_kind, freshness, max_depth, max_lifetime_seconds, issuer, audience_node, destination_agent}`. It excludes the issuer and status keys, `enabled`, roster pins and policy seq, so issuer rotation (10.2), emergency disablement (10.3) and roster re-pinning preserve it. Any change to a scope field is a caller rotation (10.1) with a new request and approval.

### 6.3 Approval and signing on the policy workstation

The policy author writes the unsigned candidate C, the exact JCS document to be signed. `a2a protected caller approve --request F --candidate C --roster R --roster-trust K --policy-key P` authenticates the roster; verifies countersignature, proof of possession and expiry; runs `CheckPolicy(C, roster)` and requires the request's rule in C with the requested `caller_key`, `subject_node` and `subject_agent`; displays the rule and requires `--confirm <approval digest>`. Then, under an exclusive ledger lock: a known challenge id with identical digests re-emits the stored bytes, any other digest refuses `replay`; otherwise sign `{challenge_id, request_digest, agent, caller_key, rule_id, scope_digest, candidate_digest, roster_seq, roster_digest}`, append and sync `{challenge_id, scope_digest, approval_bytes}`, then write `caller-approval.json` atomically.

`policy sign --in C --approvals DIR [--prev P]` (verified predecessor, required unless C is genesis) signs only C, with output body byte-identical to C, and requires complete coverage: every enabled rule naming a `caller_key` is covered by (a) an approval in DIR verifying under the policy key, identical to its ledger entry, with `candidate_digest` = digest(C) and `rule_id`, `caller_key`, `scope_digest` equal to the rule's; or (b) a rule in P with the same id and scope digest whose approval is in the ledger. Disabled rules need no approval, so emergency disablement needs no registration. An unused approval refuses. An empty DIR is valid only when (b) covers every enabled rule; a genesis with an enabled rule always needs (a).

### 6.4 Activation on S

`a2a protected caller activate --approval F --reason CODE` runs offline in normal mode after a policy naming the key is installed. It verifies the approval with the pinned policy key, the pending request, the challenge expiry (first attempt only), that the installed rule's scope digest equals the approval's `scope_digest`, and that `caller_key` equals the staged key.

Activation record body B = `{agent, caller_fingerprint, rule_id, scope_digest, approval_digest, request_digest, policy_seq}`. Event `caller_registration`: id from the challenge id, `detail_digest` = SHA-256(JCS(B)). Steps under 5.1, locator `activation`: (1) pending record with `caller_registration` and, if A has an active key, `key_rotation`; (2) write the node-signed record `protected/caller-activations/<fingerprint>.json` = B plus approval bytes, `event_id` and event digest; (3) move the old key to `keys/retired/<fingerprint>.ed25519`, then `.next` to the active path; (4) append the events, remove the pending record and request. A rerun resumes at the first incomplete step; with the event present and no pending record it refuses `already_activated`.

Before the key is loaded, at start and after every policy install, rotation or recovery, S verifies: active fingerprint equals the rule's `caller_key`; the record's node signature; the embedded approval under the pinned policy key, matching B; the installed rule's scope digest equals `scope_digest`; the admin audit holds `event_id` with the recorded digests. Otherwise send is unavailable (`caller_key_not_activated`). Scope-preserving successors need no renewal. `caller activate --approval F --repair` rebuilds a lost record with a matching event. A `.next` key is never loaded.

`caller remove --agent A --reason CODE` refuses while the installed policy names the key, then writes the pending record, moves key and record to retired paths and appends `caller_removal`.

### 6.5 Key access on I

One daemon process on I loads issuer and status keys, a shared failure boundary (10.3). Loaders refuse key files that are not regular, multiply linked, group or other accessible, or not owned by the daemon user; `keys/` is 0700.

## 7. Policy trust bootstrap and key separation

### 7.1 Pin and roster

The policy key is generated offline; its fingerprint is in the checklist. Each node sets `delegation_policy_key` with `delegation_policy_enabled` false and runs `init --expect-policy-kid`, recorded in `begin`. `policy sign` and `caller approve` verify the roster with `--roster-trust` as `a2a roster install` does. `init`, `policy install` and startup require the policy's roster pins to equal the installed roster, with subject agent on `subject_node`, destination agent on `audience_node`, and issuer, status and audience nodes present.

### 7.2 Key separation

The library `Policy.Validate` (`policy.go:342-356`) keeps issuer, caller and status keys pairwise distinct and the issuer key distinct from the policy key. `CheckPolicy`, on every ingress, also separates them from the policy key, every roster node signing key and every enrolled agent key. On the node (`init`, `policy install`, `keygen`; mode `normal` only), local issuer, status and caller files differ from `keys/node.ed25519`, every `keys/agent-*.ed25519` and each other; the status file matches the rule's status key; the rule's issuer key equals the active key or the staged `.next.pub`. The staged private key is never parsed into a signer; while the rule names only it, issuance is unavailable (`issuer_key_not_activated`).

## 8. Protected send, status and retry

### 8.1 Identities

`ActionDigest` (`delegationsender.BuildAction`) binds the request id. The logical-operation digest L is SHA-256 of `delegation-logical-operation-v1\n`, the JCS action with `request_id` and `idempotency_key` empty, and `\n<rule_id>`; it covers payload digest, domain, principals, audience, destination, operation, kind and `Parameters` (`action.go:40-67`).

### 8.2 Handler

`POST /local/v1/protected/send` takes `{rule_id, request_id, text, deadline_seconds}`; authorization is the operator bearer or an agent bearer whose scope equals `rule.subject_agent`.

1. Preconditions: mode `normal`, policy current, rule enabled with `subject_node == node_id`, `Check` passes, caller activation verified, OS clock synchronized. Failure returns `refused` without an intent.
2. Build the action and both digests; lock the request id, then L.
3. Lookup by request id in the intent journal (never only the outbox). Bindings are `ActionDigest`, `RuleID`, `Issuer`, `SubjectAgent`, `Operation`, `MessageKind`, `Peer`, `FromAgent`, `ToAgent`; any difference is 409 `request_conflict` in every state. `PayloadHash` is never compared (`protectedoutbox.go:83`). An existing intent outside `not_sent` and `refused` returns its recorded state without network activity, so `issuance_outcome_unknown` never reaches I.
4. Exclusion, for every execution attempt (new id or retry): refuse `prior_attempt_unresolved` if any intent with digest L other than the subject is non-final or `conflict`. A retry is also refused `superseded` (naming the newer request id) unless the subject is the most recent intent with digest L in journal order. The L index (latest intent, unresolved set) is rebuilt on replay.
5. New id: append `preparing` (attempt 1) with all bindings, `msg_id`, L and deadline. Retry: append `retry` (attempt n+1, reason, digest of the final entry it leaves), moving the intent to `preparing`. Either append is synced before any network activity.
6. Request the challenge; on success append `requested` (attempt, challenge id, challenge digest, `challenge_not_after`, issue request digest) before sending the issue request.
7. Issue (8.3), prepare, `PutOutDurable` under the reserved `msg_id`, append `queued` with credential id, digest and `not_after`.

In the A/B/A sequence (A `refused`, B created with digest L, retry A), step 4 returns `superseded` whatever B's state, so A cannot obtain a second credential.

### 8.3 Issuance outcomes and timing

I authenticates eligibility refusals with the protocol design Section 7.6 `delegation.error` under the existing peer response signature: `request_digest` = digest of the challenge query or issue request, HTTP 403, `retryable=false`, code `revoked`.

`CheckIssuance` (`store.go:430-446`) returns `ErrRevoked` for anything failing `eligible` (`authority.go:219-226`): validity, heads, revocation and disablement alike. A new `delegationstatus.Store.Eligibility(c, now)` returns the first of: `stale_heads`, `outside_validity` (now outside `[NotBefore, NotAfter)`), `refused` with a cause (`rule_disabled`, `credential_revoked`, `kid_revoked`, `agent_disabled`), `eligible`. `CheckIssuance` wraps it; only `refused` maps to `ErrRevoked`. The challenge stage applies the same order to the selector's agents and keys. Both handlers classify, look up and persist under `delegationAuthMu`, `statusAPIMu` and the store locks, with `now` read once from the trusted OS clock (unsynchronized: 503).

Responses: challenge stage `refused` is a signed 403 with no challenge recorded. Issue stage, in order: an existing issuance takes the replay path (`delegationissuance.go:292-301`), never a refusal; an existing `refused` entry for the challenge re-serves the same signed 403 (different request digest: 400); `refused` on an unconsumed challenge within its interval commits `RefuseChallenge`, then sends the signed 403. `stale_heads`, `outside_validity`, `ErrInvalid`, store, clock or `RefuseChallenge` failure, and any failure after `Issue` commits, are unsigned 503 `verification_unavailable`.

`RefuseChallenge(challenge, request_id, request_digest, cause, now)` appends a `refused` issuance-journal entry through the existing `commit`, `needsAck` and `acknowledge` path (`store.go:114-136`, `216-257`); an exact repeat acknowledges, anything else conflicts. `ConsumeChallenge` and `RecordIssuance` return `ErrConsumed` for a refused challenge; `RefuseChallenge` refuses a consumed challenge or a request id with an issuance. The 403 is signed only after the entry is synced and acknowledged, so an issue-stage refusal always rests on a durable non-commit. If persistence fails after the write, the entry may survive restart, leaving the challenge unusable while S, holding a 503, is `issuance_outcome_unknown`. The issuance journal is the refusal's evidence; it is not an administrative mutation. S's client verifies a 403's signature before `deniedError` classification (today `net.go:565-575` precedes `auth.VerifyResponse`).

S classification: before the issue request is sent, signed `revoked` is `refused` and anything else `not_sent`. After it is sent, a signed `revoked` bound to that request is `refused`; everything else, including unsigned 403, is `issuance_outcome_unknown`.

Timing: `Issue` takes `clock func() time.Time` and reads `t0` (query), `t1` (challenge), `t2` (reply) instead of one `now` (`client.go:157,197`; I sets `NotBefore` at commit, `delegationissuance.go:316-329`). It accepts when `NotBefore <= t2 + 5s` and `t2 < NotAfter`, and waits until `NotBefore` (at most 5 s, within the deadline) before `Prepare`.

### 8.4 Intent transitions

Intent journal entries are node-signed, carry the bindings and attempt number, and are the sole source of state; outbox rows are inputs. Final states: `not_sent`, `refused`, `accepted`, `rejected`, `undeliverable`, `abandoned`, `resolved_not_admitted`, `conflict_closed`; only `not_sent` and `refused` are retryable. `conflict` is not final. Entries of earlier attempts are retained.

| From | Event | To |
|---|---|---|
| - | 8.2 step 5, new id | `preparing` (attempt 1) |
| `not_sent`, `refused` | same-id retry passing 8.2 step 4 | `preparing` (attempt n+1) |
| `preparing` | challenge success | `requested` |
| `preparing` | signed `revoked` | `refused` |
| `preparing` | other challenge failure; crash with no row at reconciliation | `not_sent` |
| `requested` | signed issue-stage `revoked` | `refused` |
| `requested` | other failure; crash with no row | `issuance_outcome_unknown` |
| `preparing`, `requested`, `issuance_outcome_unknown` | row under reserved `msg_id` with matching `ActionDigest` | `queued` |
| `queued` | row `Accepted` with verified receipt / `Rejected` / `FailedUndelivered` | `accepted` / `rejected` / `undeliverable` (receipt digest recorded) |
| `queued` | row `Expired` | `admission_unresolved` |
| `issuance_outcome_unknown` | `--abandon` after window | `abandoned` |
| `admission_unresolved` | verified receipt signed before deadline: `StageAccepted` / `StageRejected` / `StageUndeliverable` (`protectedanswer.go:139-149`) | `accepted` / `rejected` / `undeliverable` |
| `admission_unresolved` | attestation `admitted` / `not_admitted` / `inconsistent` | `accepted` / `resolved_not_admitted` / `conflict` |
| final | agreeing evidence: same receipt digest; repeated attestation; rejected or undeliverable receipt after `resolved_not_admitted` | unchanged |
| final | contradicting evidence: accepted receipt or `admitted` after `resolved_not_admitted`, `abandoned`, `rejected` or `undeliverable`; any receipt with a different digest after `accepted`, `rejected` or `undeliverable` | `conflict` appended, prior entry kept, `integrity_failure` event |
| any | invalid or late-signed receipt (`protectedanswer.go:105-135`) | unchanged; logged |
| `conflict` | `send --close-conflict --reason CODE` after review | `conflict_closed` |

Reconciliation (startup P6 and when step 7 fails) applies the row rule only to the three pre-queued states of the latest attempt, and mirrors row changes for `queued` and `admission_unresolved` intents. A receipt newly recorded on a row of a final intent is evidence for the two `final` rows; rows never move a final intent to another final state, and a retained `Expired` row cannot reopen a resolution. A crash during a retry is attempt-scoped: `preparing` of attempt n+1 without a row becomes `not_sent`, `requested` becomes `issuance_outcome_unknown`. Earlier attempts cannot commit: each ended before its issue request was sent or with a durable refusal voiding its challenge.

Outbox purge removes a row only when its intent is final and synced and its deadline is older than `late_evidence_retention` (default 30 days). Receipt verification needs the row (`protectedanswer.go:19-49`), so the late-evidence guarantee ends at purge: an answer for a purged `msg_id` is logged `late_evidence_after_purge` and changes nothing. Intents are retained for the journal's life.

Abandonment applies only to `issuance_outcome_unknown`: S never held a credential and transmits only from rows. It requires a synchronized clock later than the latest attempt's `challenge_not_after + max_lifetime_seconds + 5 s + 2 s` (I cannot commit after `challenge_not_after`) and appends `send_resolution`.

### 8.5 Admission attestation (protocol design line 1802)

1. S: `send --attest-request REQUEST_ID` (intent `admission_unresolved`, allowed in `normal` and `contained`) writes a node-signed request: domain, subject and audience nodes, request id, `msg_id`, rule id, `ActionDigest`, a 32-byte nonce and the issuer-signed credential from the row. Its digest is recorded in the intent.
2. R: `admission attest --in F --reason CODE` (loopback operator endpoint, or offline under the daemon lock) verifies S's node signature via the roster, the credential under the rule's issuer key at its `policy_seq` in R's policy history, and that the credential's request id, action digest, rule, subject node (the signer) and audience equal the request.
3. Under the admission store lock, R requires a fully opened store (P3 complete, no queued receiver event), a synchronized clock read under the lock, and `now - uncertainty > not_after`. The key `(domain, subject node, request_id)` is the admission index key `(domain, origin_node, request_id)` (`store.go:135,169`) because origin equals subject (3.2). A matching admission record yields `admitted`; a record or fence differing in credential digest, action digest or `msg_id` yields `inconsistent` without mutation; a matching fence yields `not_admitted` with its original seq; otherwise a new fence (8.6) yields `not_admitted`.
4. `Admit` (`store.go:678-711`) gains under the same lock a trusted clock read, refusal unless `now + uncertainty` precedes credential `not_after` and the proof deadline, and `ErrFenced` for a fenced key or `(origin, msg_id)`. A request paused before persistence either commits before the fence (attestation says `admitted`) or is refused.
5. R signs with its node key under `delegation-admission-attestation-v1`, only after step 3's state is durable (8.6).
6. S: `send --resolve REQUEST_ID --attestation F --reason CODE` checks two field classes. Matched locally: domain, subject and audience nodes, request id, `msg_id`, rule id, `ActionDigest`, credential id, digest and `not_after` (from `queued`), request digest and nonce; for `admitted`, any receipt digest S holds. Receiver assertions, trusted only via R's roster key for `audience_node`: result, admission or fence seq, admission head seq and digest, R policy seq and digest, `attested_at`, uncertainty. They must be well formed (seqs in `[1, 2^53)`, digest syntax, canonical time), consistent (exactly one of admission or fence seq per result, at most the head seq; R policy seq at least the credential's, with digest equal to S's policy at that seq when held; uncertainty at most 2000 ms) and timely (`attested_at - uncertainty > not_after`; `attested_at` not after S's `now + uncertainty`). A mismatch changes nothing; success appends `send_resolution`.

R refuses (`admission_history_incomplete`) on clock failure, incomplete recovery or `ErrCorrupt`; S never treats refusal as negative.

### 8.6 Admission fence journal

The fence is a first-class journal of the admission store: `admission.fences`, checkpoint `<cp>.fences`, sharing the `journalState` scan, `normalizeTail`, `settle`, signed prefix checkpoint and `checkCurrent` (`store.go:402-640`), the store lock and the receiver audit queue (`syncPending`, `store.go:714-759`). It is created with the other journals at `init`.

Encoding: one bounded JCS line per fence with exact members `seq, domain, origin_node, receiver_node, request_id, subject_node, msg_id, rule_id, action_digest, credential_id, credential_issuer, credential_digest, credential_not_after, attestation_request_digest, fenced_at, audit`; `audit` is a receiver event with new decision `fence`, stage `commit`, bound to receiver, origin, request id, `msg_id`, action digest, credential reference and rule.

Replay validation: exact members, `seq` equal to the line number, `origin_node == subject_node`, `receiver_node` local, syntax as for admission records, audit binding, unique audit id, and no admission record for the key or `(origin, msg_id)`. Any failure is `ErrCorrupt`; under `profile: first` replay also refuses an admission record with `subject_node != origin_node`.

Creation, under the lock: `syncPending`; build the fence; append and sync the line (`appendLine` truncates on failure; a failed truncate needs reopen, and `checkCurrent` blocks every operation, `Admit` included, until then); publish the indexes, so `Admit` refuses the key; `syncPending` appends the audit event; publish the fence checkpoint; only then sign. A failure after the line is synced leaves the fence committed and returns `admission_history_incomplete`; a repeat request repairs the event and checkpoint, as `Reject` does for an exact retry (`rejection.go:167-185`), then signs. A torn line is truncated at reopen (`scan`, `normalizeTail`); no attestation or `Admit` observed it, since signing follows the checkpoint and indexes publish after sync. A complete unsynced line found at reopen is synced, audited and checkpointed by `replay`. Fences are retained indefinitely; recovery follows the admission row of 9.4.

### 8.7 Protected status

`GET /local/v1/protected/status?msg_id=|request_id=` reads the intent journal (row for live detail), not `ordinaryOut` (`local.go:1217-1250`). Authorization: operator bearer or agent scope equal to the intent's `subject_agent`; unauthorized and unknown both return 404. Responses carry state, attempt, ids, digests, `credential_reference`, deadline and receipt digest only.

## 9. Protection changes, role predicates and recovery

### 9.1 Apply with an expected predecessor

`protection apply --in rules.json --expect-prev DIGEST --reason CODE` (predecessor from `GET /local/v1/protected/summary`) prints the diff, requires `--confirm <diff digest>` and compares the predecessor under `p.mu`. The 409 of `protectionapi.go:59-60` splits into 409 `stale_predecessor` (mismatch, `ErrStaleRevision`), 409 `revision_conflict`, 400 `invalid_successor` and 500 `integrity_failure` (audit `ErrConflict`). `contained` and `released` accept only downgrades.

### 9.2 Role predicates

Stores opened: every role opens manifest, admin audit and policy; S adds intents; I adds protection and, in `normal` only, status and issuance; R adds protection, receiver audit, admission and clock, plus availability in `normal`.

Ready (`normal`): S has policy current, caller activation verified, OS clock synchronized; I has issuer and status loaded, protection audited, OS clock synchronized; R has receiver loaded, protection audited, clock synchronized. Retire or release allowed: no pending record, plus on S no non-final or `conflict` intent, on I and R an all-disabled audited head. Switches cleared after retirement: S policy; I issuer, status, protection, policy; R receiver, clock, protection, policy.

Protection state at start (I and R): all-disabled and audited starts; observe or enforced and audited starts only with `protection_enabled` (otherwise downgrade first); unaudited (`VerifyHeadAudit` fails) or corrupt refuses.

### 9.3 Retirement sequence

One sequence serves `normal` and `released` nodes: (1) online, downgrade R and I protection to all-disabled and resolve every S intent; (2) per node, stop the daemon with switches unchanged; (3) `a2a protected retire --reason CODE` checks the 9.2 predicate and the current switches against `Check` for the current mode, then appends `retired` with `lifecycle_transition`; (4) clear the role's switches in one edit and start. A crash before (3) leaves mode and switches consistent; rerun from (2). After (3) the node starts `retired` whether or not (4) happened (3.1). Stores are never deleted.

### 9.4 Per-store recovery

A missing store always refuses. Otherwise, per store (journal ahead of CP; shorter; conflicting at CP; partial tail):

- Policy: every document re-verified and CP republished (`checkpoint.go:288-316`); `ErrStorageRollback` (`checkpoint.go:323-325`); `ErrCorrupt` (`checkpoint.go:340-344`); `ErrCorrupt`.
- Protection, issuance (with refusals), availability, intents: republish (`journal.go:358-364` and peers); `ErrStorageRollback`; `ErrCorrupt`; `ErrCorrupt`.
- Status: republish after verifying entries (`journal.go:116-155`); `ErrRollback`; `ErrRollback`; trailing line truncated.
- Admission, each of four journals: republish (`settle`); `ErrRollback`; `ErrCorrupt`; torn tail truncated (`store.go:561-594`).
- Admin and receiver audit: republish (admin: 5.2 P2); `ErrRollback`; `ErrCorrupt`; `ErrCorrupt`.
- Clock floor: only seq = CP+1 authenticated by `.previous`, pending flag restored (`storage.go:232-280`); `ErrStorageRollback`; `ErrCorrupt`; `ErrCorrupt`.

`Inspect*` detects each republication first; a pending `storage_recovery` precedes it (5.2). Tests pin each case.

### 9.5 Check and clock

`check --offline` holds the lock and uses read-only `Inspect*`; it reports `recovery_pending`, `admin_pending`, `expected_before_start` and `inconsistent`. `check --live` evaluates 9.2. Readiness uses `run/ready.json`, `run/config_refusal.json` and exit code 78.

The hard-coded `Synchronized: true` (`delegationreceiver.go:195-196`) is replaced by an OS reader (Linux `adjtimex`): synchronized only when `STA_UNSYNC` is clear and `maxerror` is within the configured uncertainty (2000 ms on S and I). Reader failure is non-synchronized; `trustedDelegationTime` and `recheckDelegationTime` (`delegationreceiver.go:199-213`) never fall back to `Current()`, so admission, attestation, issuance and sending refuse before any commit. Platforms without a reader cannot be initialized.

## 10. Rotation and incident containment

### 10.1 Caller key

Request and approve a `.next` key against a candidate naming it; install the successor on I and R; on S stop, `policy install`, `caller activate`, start. Meanwhile sends are refused (`stale_heads`, `caller_key_not_activated`).

### 10.2 Issuer key

`keygen --purpose issuer --stage` creates `delegation-issuer.next.ed25519` and `.next.pub`. Emergency stop; sign the successor with `--prev` and no new approval (the caller scope is unchanged, 6.2); install it everywhere (I compares only `.next.pub`, 7.2; S's activation record still verifies, 6.4); wait `max_lifetime_seconds`; offline `a2a protected issuer activate --reason CODE` on I (pending `key_rotation`, retire old key, rename `.next` and `.next.pub`, append); clear the stop.

### 10.3 Containment of a compromised I

Containment assumes the issuer and status keys are both compromised and does not rely on I. Per node, offline, in order R, I, S: (1) edit switches to the contained rules of 3.1 (R: receiver off, clock kept on; I: issuer and status off; S: unchanged); (2) `a2a protected contain --rule RULE_ID --reason CODE` validates switches and `Check(..., contained)`, then appends `containment` with a pending `lifecycle_transition` and an `integrity_failure` event; (3) start, and install a successor disabling the rule, signed without approvals (6.3).

Effects: R admits nothing (receiver off; admission also refuses by mode), enforced tuples keep refusing ordinary matching messages, and the retained admission store and clock keep attestation available. I serves no challenge, issuance or status (503). S refuses sends but serves status, reconciliation, abandonment, attestation requests and resolution, none of which relies on I.

Allowed in contained mode: `policy install` (rule kept disabled), protection downgrade, `check`, `recover`, `audit`, `admission attest`, `send --attest-request|--abandon|--resolve|--close-conflict`, `contain --release`. Refused: `init`, `keygen`, `caller request|activate`, `issuer activate`, protection upgrade, rule enable.

Release: after downgrading R and I to all-disabled and resolving every S intent, `contain --release --reason CODE` checks the 9.2 predicate and appends `containment_released`; switches are unchanged. Retirement then follows 9.3. Reprovisioning is out of scope; `init` refuses, so no reset path exists.

## 11. Audit coverage and evidence

### 11.1 Coverage

Issuer and status handlers today use `n.audit`, which only warns (`net.go:275-279`). `event.go:128-150` gains `status_change`, `send_resolution` and `lifecycle_transition` (subject group plus `detail_digest`); the receiver event schema (`delegationaudit/event.go:169-182`) gains decision `fence`.

Events (node; detail digest): `caller_registration`, `caller_removal` (S; activation body); `key_rotation` (S, I; new fingerprint record); `credential_issuance` (I; credential); `credential_revocation` (I; status entry); `status_change` for KID revocation, agent disablement, rule toggles, startup `SetHeads` and `SetRuleEnabled(false)` (I; status entry or heads); `policy_installation` (all; policy); existing `ApplyAudited` (I, R); `storage_recovery` (all; recovered head); `lifecycle_transition` for manifest appends and backfill (all; entry); `integrity_failure` for containment, integrity failure, conflict (all; failure record); `send_resolution` for abandon, resolve, close (S; intent and attestation); receiver stream admission and `fence` (R).

### 11.2 Issuance and automatic mutations

Before `Issue`, under `statusAPIMu`, I writes a pending `credential_issuance` (credential id and digest), locator `issuance{request_id}`. In P4, after both stores recovered in P3: no issuance discards it; issuance plus registration appends the event; issuance without registration (`delegationissuance.go:271-272`) appends it and `integrity_failure` (`committed_unregistered`). S never held that credential; a retry fails at `CredentialByRequestID` (503). A `RegisterCredential` error takes the same path.

Startup `SetHeads` and `SetRuleEnabled(false)` (`delegationstatus.go:80-89`) run in P6 under 5.1 (ids from store, policy seq and kind).

### 11.3 Retrieval, export and verification

`audit show --stream admin|receiver --json` prints events with seq and link. `audit export` writes the records through the checkpoint, the signed checkpoint and a node-signed `delegation-audit-export-v1` attestation of node, stream, seq, link and time. `audit verify --export F --roster R --roster-trust K` runs anywhere, verifying roster, signatures, digests, links and strict parsing; an older valid export is detected only against checklist heads.

### 11.4 Redaction

Private keys, passphrases, bearer tokens, issuance challenges, status responses, raw envelopes and text never appear in output, logs, arguments or API errors; a complete credential appears only in the attestation request file. Transferred files (registration, approval, candidate, attestation) are written only to their named 0600 files. Sentinel tests scan stderr, logs, API errors, `--json` output and transport errors.

## 12. Runbook outline

`docs/protected-delegation-deployment.md`, with a checklist: (1) upgrade all nodes, delegation switches off; (2) pin the policy key, `keygen` on I, `caller request` on S, candidate, `caller approve`, `policy sign`; (3) `init` per node recording printed digests, `caller activate` on S, `check --offline`, enable switches with R all-disabled; (4) readiness, then `a2a protected probe --rule RULE_ID` on S (`fetchDelegationCapability`, `capability.go:135-166`, no outbox row; `qualified`, `not_qualified`, `peer_unavailable`, `unreachable`, `local_prerequisite_missing`); (5) `protection apply --expect-prev` to `observe`, then `required-fresh`, probe `qualified`, run the slice 11 and 12 acceptance tests; (6) attach exports, `check --json` and heads. Emergency stop is `status rule --enabled=false` on I; later sends get signed `revoked`.

## 13. Slices and acceptance tests

Slices (dependencies in parentheses):

1. Offline tooling: keygen, candidate, scope digest, `policy sign` coverage, verify, roster trust, `CheckPolicy`, key separation (none).
2. Manifest, staging, `init`, lifecycle states, cross-checks, clock auto-create removal, OS clock reader (1).
3. Write-ahead operations, recovery order P1-P6, bootstrap, `recover --admin`, `InstallAudited` (2).
4. Caller request, approval ledger, activation records (1, 3).
5. Role predicates, `Check` modes, retirement, `contain`, release (2, 3).
6. `Inspect*`, `check`, summary, readiness (2, 5).
7. `protection apply` with expected predecessor (3, 6).
8. Status and issuance audit, `committed_unregistered`, automatic mutations, export and verify (3, 6).
9. Issuance timing, `Eligibility`, signed refusals, durable `refused` entries and their recovery (2, 3, 6, 8).
10. Admission fence journal, `ErrFenced`, attestation on R (3, 6, 8). Qualified alone before slice 11: every fault point below, the 9.4 admission cases for the fence journal, and a soak of concurrent `Admit` and attestation.
11. Intents, retry attempts, transitions, abandonment, resolution, status (4, 9, 10).
12. Caller and issuer rotation, probe, three-node qualification, guide (all).

Acceptance tests (positive; negative; restart and fault):

- 1: successor verifies; output equals candidate; issuer-rotation successor signs with empty DIR via `--prev`; bounded, task, depth > 0, lifetime > 120, bad rule id, scope collision, unauthenticated roster, key reuse, genesis with empty DIR, omitted approval, scope change without approval, unused approval.
- 2: each role provisions; `init` on established node, lost manifest, artifacts outside staging, deleted store with cleared switches, policy-key change, older manifest prefix; lone first `.next` resumes, invalid one refuses, restart after each entry, genesis acceptance, digests reconstructed via `check` after a crash before printing.
- 3: one event per install; audit unavailable, reason conflict, unaudited head; four install fault points, crash before backfill; admin self-recovery crash before record, after record, after republication, after append and before removal, each yielding one identical event; non-prefix `to` refuses; corrupt audit refuses all recovery; issuance and status both ahead with pending `credential_issuance`, crash after recovering issuance only.
- 4: request, approve, activate; agent not on S, altered or substituted candidate, expired challenge, replayed approval; crash after `.next`, ledger append and each activation step; deleted record repaired; record verifies after issuer rotation and disablement.
- 5: each role retires; contain, release, retire; non-final intent, normal switches under containment, contained R without clock; crash before and after the `retired` append (normal and released); contained R refuses ordinary matching messages and protected envelopes.
- 6, 7, 8: offline check byte-identical, revisions audited, every 11.1 event, exports verify elsewhere; reader failure blocks admission, attestation and issuance, stale predecessor, fork, audit conflict 500, upgrade while contained, direct registration 403, tampered export, sentinels; `recovery_pending`, concurrent predecessor change, `committed_unregistered`, crashes around `SetHeads`, `SetRuleEnabled` and each mutation.
- 9: 50 ms, 1500 ms, issuer +800 ms; +6 s is `not_sent`; revoked before challenge is signed `refused` with no challenge; revoked after challenge is signed `refused`, challenge unusable; stale heads or outside validity at either stage, even with a disabled rule, is unsigned 503; unsigned 403 is `not_sent` at challenge, unknown at issue; `RefuseChallenge` sync failure gives 503 and S unknown; restart after a persisted refusal re-serves the 403 and `Issue` gets `ErrConsumed`; concurrent issue requests on one challenge yield one outcome.
- 10: repeated `not_admitted` keeps the fence seq; `admitted` for a record; wrong request, credential, receiver or nonce; subject differing from origin; fence with another credential digest is `inconsistent`; faults after line sync, receiver audit append, checkpoint and before signing each restart with one fence, one event, `Admit` refused and a signing repeat; torn line truncated; failed truncate blocks `Admit` until reopen; admission suspended during attestation yields `admitted` or a refused admission, never both.
- 11: accepted; same id same `msg_id`; concurrent identical requests share one issuance; retry from `refused` is attempt 2; A refused, B queued or final, retry A `superseded` without contacting I; an older intent turned `conflict` blocks retry; cross-agent 404; new text same id 409 after purge; early abandon; mismatched or inconsistent attestation; crash after `retry` is `not_sent` attempt 2; crash after `requested` attempt 2 is unknown, never retried; agreeing, contradictory, invalid, late-signed and undeliverable receipts each before and after resolution per 8.4; answer after purge only logged; resolution survives restart and purge.
- 12: literal runbook; rotations without failed sends; probe failures; `.next` never loaded; crash between install and activation; containment with `admission_unresolved` (attestation request made during containment) and `issuance_outcome_unknown` intents resolved, release refused until then, release and retire; full rollback; default-off.

Default-off regression: with every delegation switch off and no manifest, ordinary transport, credential version 1 handling and revocation, the local API and the on-disk layout are unchanged, and nothing new is created.

## 14. Decisions and residual limits

Open-question verdicts 2, 3, 6, 7, 8, 9 and 10: Sections 7.1, 6, 5, 8.7, 3.1, 10, 9.5. Residual limits: issuer and status keys share one process; consistent local rollback is detectable only off-node; reprovisioning is deferred; attestation needs an operator transfer and R's admission store and clock, whose loss leaves `admission_unresolved` intents unresolved and blocks release; late evidence is ignored after purge.

## 15. Changes since previous drafts

Revision 5 answers review 4 (rows marked 4).

| Review | Blocker | Resolution |
|---|---|---|
| 1-3 | All earlier blockers, including C1, C2, H1, H6, H7, M1, M2 | unchanged in substance; see revision 4 |
| 4 | H2b same-id retry bypass (critical) | exclusion on every attempt, `superseded`, durable `retry` entry, attempt-scoped evidence (8.2, 8.4); slice 11 |
| 4 | H2 fence durability | fence journal: key equality, encoding, replay, write order, existing fence, torn append (3.2, 8.5, 8.6); local versus receiver-asserted fields (8.5); own slice, qualification (13) |
| 4 | C3 `ErrRevoked` | ordered `Eligibility`, one serialization boundary, durable `refused` entry before the signed 403 (8.3); slice 9 |
| 4 | C4 release and retirement | one retirement sequence, `retired` ignores switches (3.1, 9.3, 10.3); R keeps the clock; `--attest-request` allowed; disablement needs no approval (6.3) |
| 4 | H5 recovery of recovery | phases P1-P6, exact resumption, stores before pending business records (5.1, 5.2, 11.2); slice 3 |
| 4 | H3/H4 approval across successors | stable caller scope digest in approval and activation, complete coverage with `--prev` carry-over (6.2-6.4, 10.2); slices 1, 4 |
| 4 | M3/H2b late receipts | `StageUndeliverable` mapped, per-kind evidence rows, guarantee ends at purge after `late_evidence_retention` (8.4); slice 11 |
| 4 | Notes | slice 9 dependencies; checklist reconstruction after crash (4.5); fence flagged as new persistence (1, 13) |
