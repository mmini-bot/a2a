# Stage 4.1 operator enablement for protected delegation

Status: design proposal, revision 7. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (cited as "the protocol design").

## 1. Problem, scope, goals, non-goals

Protected delegation is implemented but cannot be turned on: startup refuses missing stores, only the clock store is auto-created (`internal/daemon/delegationreceiver.go:158-189`), and the send path has no callers outside tests.

Goals: provision every role from files and the `a2a` binary; send and retry one protected `send.text` without duplicate transmission; enforce protocol design 9.3 wherever policy authority becomes effective; audit every administrative mutation; never silently reset security state.

Topology: S sender (subject node), I issuer and status authority (distinct keys), R receiver with the clock.

Scope: fresh, depth-zero `send.text` under `required-fresh`, `max_lifetime_seconds <= 120`. Non-goals: bounded freshness, `send.task`, `send.reply`, onward delegation, new peer listeners, multi-rule issuers, policy, node or status key rotation, reprovisioning after containment. New commands and endpoints are local; the only peer-visible addition is the signed `delegation.error` (protocol design 7.6) on the existing issuance exchange (8.3). The admission fence (8.6) is new persistence with its own slice (13).

## 2. Artifacts and roles

Switches are those of `internal/config/config.go`; `delegation_receiver_enabled` requires `protection_enabled` and `delegation_policy_enabled` (`config.go:263`). Checkpoints (CP) are `protected/<name>.head`. Protected artifacts are `protected/`, `state/protection` and `state/delegation-*`, not staging.

- All roles: manifest `protected/provisioning.json`, pending operations `protected/admin-pending/`, admin audit `state/delegation-admin-audit`, policy store `state/delegation-policy` (all seqs retained).
- S: staging `staging/delegation/`, activation records `protected/caller-activations/`, intent journal `state/delegation-intents`, caller keys `keys/delegation-caller-<agent>.ed25519` (staged `.next`).
- I: `state/protection`, `state/delegation-status`, `state/delegation-issuance`, `keys/delegation-issuer.ed25519` (staged `.next` and `.next.pub`), `keys/delegation-status.ed25519`.
- R: `state/protection`, receiver audit `state/delegation-audit`, `-availability`, `-admission` (with fence journal), clock floor `-clock`.

Roles and lifecycle mode (4.3) come from the manifest, never switches.

## 3. First-deployment profile

### 3.1 One validator, two scopes

`firstprofile.CheckPolicy(policy, roster)` runs offline at `policy sign`, `policy verify` and `caller approve`. `firstprofile.Check(policy, roster, protection, node, roles, mode)` adds node predicates at `init`, `policy install`, startup, roster changes and protection changes, so externally signed artifacts cannot bypass it.

`CheckPolicy` requires: `operation=send.text`, `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`, `max_lifetime_seconds<=120`, `issuer==status_node`, `subject_agent==represented_agent`, rule ids valid for `delegation_*_rule_id`, at most one enabled rule per issuer node, key separation against the authenticated roster (7.2) and selector scope (3.2).

`Check` requires in every mode `default_state=disabled` and only `send.text`/`msg.text` tuples in `disabled`, `observe` or `required-fresh`. In `normal`: every non-disabled tuple matches an enabled rule where this node is audience (R) or issuer (I); `required-fresh` needs receiver and clock switches on R, issuer and status switches on I; local key files (7.2) are evaluated. In `contained` and `released`: every non-disabled tuple matches the contained rule, no other rule is enabled, and `released` needs an all-disabled head; R has receiver off and protection, policy and clock on (the clock serves attestation, 8.5); I has issuer and status off; key files are not evaluated and may be absent.

In `retired` mode delegation switches are not honored: startup warns `retired_switches_set`, completes recovery and pending records (P1-P5 of 5.2), then holds retained stores read-only and serves no delegation endpoint (9.3).

Direct status registration (`apiStatusCredential`, `delegationstatusapi.go:63-79`) returns 403 `disabled_by_profile` under `profile: first`; issuance registers internally.

### 3.2 Selector scope and live roster changes

The selector tuple (`selector.go:25`) names no subject node, so `CheckPolicy` requires the represented agent hosted only by the subject node, the destination agent only by the audience node, and neither by the issuer node. Hence every protected envelope originates at the subject node; R's `Admit` also refuses a record whose `SubjectNode` differs from `OriginNode`.

Protected paths require `policyRosterCurrent()` (`capability.go:46-54`), returning `stale_heads` after a roster change until a matching policy is installed; the roster hook runs `Check` and publishes `profile_violation`.

## 4. Provisioning lifecycle

### 4.1 Staging

`staging/delegation/` holds only node-signed caller requests (6.1). `init` verifies them, lists their digests in `begin` and moves them to `protected/caller-requests/`, finishing on resume; an unlisted staged file after `begin` refuses.

### 4.2 Manifest

`protected/provisioning.json` is an append-only list of entries signed by the node key and chained by `prev` digest. Kinds: `begin` (profile, roles, policy-key fingerprint, staged request digests, intended stores), `store_created` (store, genesis head digest), `established`, `containment` (rule id), `containment_released`, `retired`.

Publication writes `provisioning.json.next`, syncs, renames and syncs the directory. At open, a `.next` equal to a valid current plus one valid entry is renamed; any other `.next` beside a valid current is removed with a warning; with no current, a `.next` of exactly one valid `begin` is renamed only if no other protected artifact exists. Anything else, including an unverifiable current, is `storage_integrity_failure`.

The `begin` policy-key fingerprint is compared with `delegation_policy_key` at every start and `policy install`; a mismatch refuses (`policy_key_changed`).

### 4.3 Lifecycle states

`a2a protected init --roles ...` holds `run/daemon.lock`.

Modes by latest entry: none, with no protected artifact and switches off, is `unprovisioned` (`init` writes `begin`; ordinary start); `begin` or `store_created` is `provisioning` (`init` resumes; start refuses `provisioning_incomplete`); `established` is `normal`; `containment` is `contained` (10.3); `containment_released` is `released` (contained switch rules, all-disabled heads; accepts only `retire`, `check`, `recover`, `audit`, on R attestation, on S E, protected status and `send --close-conflict`; this list is authoritative over 10.3); `retired` starts ordinary (3.1). `init` refuses in other modes. A protected artifact or switch without manifest is `storage_integrity_failure`; a missing recorded store, an unrecorded store outside resumption, or a 4.5 failure is `inconsistent`; both refuse start.

Allowed appends: `begin -> store_created* -> established`; `established -> containment | retired`; `containment -> containment_released`; `containment_released -> retired`.

Resumption: an intended store without `store_created` is created if absent, or accepted only as a complete genesis signed by this node key, then recorded; anything else refuses. `established` requires every store recorded and the genesis policy event durable. The lifecycle check precedes switches, so deleting a store and clearing switches is refused.

### 4.4 Clock

`init` with role `receiver` creates the clock floor; `loadDelegationClock` no longer does (`delegationreceiver.go:164-166`). A missing clock store, or `delegation_clock_enabled` without manifest, refuses start.

### 4.5 Rollback detection

Local cross-checks at start and `check`: each `store_created` genesis digest equals the store's first entry; manifest entries and `lifecycle_transition` events correspond one to one, so an older manifest prefix beside a newer audit stream fails (`storage_integrity_failure`). A consistent older restore of everything, or total loss, is locally undetectable.

Off-node: the checklist records each printed entry digest, export heads and policy seq. After a crash before printing, `check --offline --json` lists entries; those after the last checklist digest count only if their `prev` chain reaches it. Before destructive recovery, `init`, release or retirement the operator compares that output with the checklist; a node behind is rolled back.

## 5. Administrative operations

### 5.1 Write-ahead events

Every administrative mutation after the admin audit store is recorded follows:

1. Under the operation's lock, build every event completely (deterministic `event_id`, `event_time`, `actor_kid`, `reason`, `detail_digest`); refuse if `audit.Head()` fails.
2. Write and sync a node-signed pending record `protected/admin-pending/<event_id>.json` with the canonical event bytes and a typed mutation locator.
3. Perform the mutation in idempotent steps.
4. Append each event unless its id exists. Existing events are compared by digest of the canonical bytes; a mismatch is `ErrConflict`, appends `integrity_failure` and fails.
5. Remove the pending record.

A pending record is the only source of its event bytes; resumption never regenerates them. Resolution (P4 of 5.2): a present mutation gets the recorded bytes appended; an absent one discards and logs the record; a partial multi-step operation refuses start with `admin_operation_incomplete` naming the command to rerun. Locators with extra checks: `issuance` (11.2), `activation` (6.4), `storage_recovery` (5.2). A mutation with neither event nor pending record is `storage_integrity_failure`.

Bootstrap: before the admin audit store exists (`begin`, its own `store_created`), the signed manifest is the write-ahead log; right after recording the audit store, `init` backfills `lifecycle_transition` events for earlier entries (ids from entry digests), completing on resume.

### 5.2 Recovery order

Startup and offline `a2a protected recover --admin` run one order; each phase starts after the previous completes; a crash restarts at P1.

- P1 Inspect: open the manifest (4.2); read-only `Inspect` of the admin audit journal and checkpoint; list `admin-pending/`. Audit `ErrCorrupt` or rollback refuses before any write.
- P2 Admin audit self-recovery: a `storage_recovery` record names the store, `from` (CP seq, digest), `to` (journal head seq, digest) and holds the canonical event (`event_id` from SHA-256 of `delegation-storage-recovery-v1\n<node>\n<store>\n<to seq>\n<to digest>`, `reason` `startup_recovery`, `event_time` fixed at creation). An existing record is resumed exactly: `to` must prefix the journal (else `storage_integrity_failure`); republish the CP to at least `to`; append the recorded bytes unless the id exists with the same digest (another digest: `ErrConflict`); remove the record. If none exists and the journal is ahead, one is built from the inspected head and processed the same way.
- P3 Dependent stores, without business mutations: the role's recovery set (below) in the order policy, protection, status, issuance, intents, receiver audit, admission (four journals), availability, clock. Per store, an existing `storage_recovery` record is resumed exactly as in P2 even if the CP already equals `to`; then a store still ahead gets a new record. A record naming a store outside the set is `storage_integrity_failure`. Receiver audit precedes admission because `Open` publishes queued receiver events (`store.go:497-500`). No `SetHeads`, `SetRuleEnabled`, `Admit`, issuance, reconciliation or pending business record runs in P3.
- P4 Pending business records are resolved against P3 state only; the `issuance` locator requires both status and issuance recovered (11.2).
- P5 Cross-checks (4.5), policy chain audit (5.3), activation verification (6.4).
- P6 On S: repeat until stable, in order: automatic mutations (11.2), intent reconciliation (8.4), evidence reconciliation E (8.4); a pass that changes an intent state or leaves E work outstanding is followed by another pass. Endpoints and the execution-eligibility gate open only after a pass in which intent reconciliation performs no transition and E reports nothing outstanding. Intent reconciliation performs the E pass for an intent it moves to a final or `conflict` state under the same intent lock before that state becomes visible to execution eligibility (8.4). Restricted by mode (below).

The recovery set depends on role only, not on mode or services: all roles manifest, admin audit, policy; S intents; I protection, status, issuance; R protection, receiver audit, admission, availability, clock. Every mode past `provisioning` runs P1-P5 on it. Status and issuance checkpoints are signed by the node key (`delegationstatus.go:75`, `delegationissuance.go:73-74`), so recovery never loads the issuer or status key. P6 by mode: `normal` all; `contained` S reconciliation and the 10.3 list; `released` S reconciliation and the authoritative, narrower 4.3 list; `retired` nothing, then read-only, so a pending `retired` event is appended in P4 first.

`recover --admin` stops after P5; `check --offline` reports the first phase that would act.

### 5.3 Policy installation

`delegationpolicy.Store.InstallAudited(audit, raw, reason)` records `policy_installation` (`event_time` = policy `issued_at`, node `actor_kid`, `policy_seq`, `detail_digest` = policy digest; `event_id` a UUIDv7 with millisecond field `issued_at` and other bits from SHA-256 of `delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<policy digest>`). Every installed seq needs its exact event (`VerifyPolicyChainAudit`) before N+1 installs and at startup before `VerifiedHead()` (`capability.go:27-44`); otherwise `predecessor_unaudited`. In `contained` a successor keeps the contained rule disabled; `released` refuses installation (4.3).

Fault points: after document write, checkpoint publication, event append, before pending removal. An interrupted genesis refuses start (`provisioning_incomplete`) until `init` completes it; a successor completes at P4 (document absent: record discarded); reruns are no-ops; the same file with another reason is `ErrConflict`.

## 6. Caller registration (protocol design Section 2.4)

### 6.1 Request on S

`a2a protected caller request --agent A --rule RULE_ID --reason CODE` is offline (holds `run/daemon.lock`), requires A hosted by S in the authenticated roster, and refuses in contained, released and retired modes.

1. Create `keys/delegation-caller-A.next.ed25519` (exclusive, 0600) or, after a crash, verify and reuse it; at most one `.next` per agent.
2. Re-emit a published unexpired request for this key, or create a challenge (32 random bytes, 15-minute expiry) binding domain, subject node, agent, public key, rule, challenge id and expiry, signed by the caller key under `delegation-caller-registration-v1`, countersigned by the node key, written atomically to `staging/delegation/` or `protected/caller-requests/`.

`--discard-staged` retires an unused `.next`.

### 6.2 Approved caller scope

An approval authorizes a caller scope with digest SHA-256 of JCS `{domain, rule_id, subject_node, subject_agent, represented_agent, caller_key, operation, message_kind, freshness, max_depth, max_lifetime_seconds, issuer, audience_node, destination_agent}`. It excludes the issuer and status keys, `enabled`, roster pins and policy seq, so issuer rotation (10.2), emergency disablement (10.3) and roster re-pinning preserve it. Changing a scope field is a caller rotation (10.1).

### 6.3 Approval and signing on the policy workstation

The unsigned candidate C is the exact JCS document to be signed. `a2a protected caller approve --request F --candidate C --roster R --roster-trust K --policy-key P` authenticates the roster; verifies countersignature, proof of possession and expiry; runs `CheckPolicy(C, roster)` and requires the request's rule in C with the requested `caller_key`, `subject_node` and `subject_agent`; displays the rule and requires `--confirm <approval digest>`. Then, under an exclusive ledger lock: a known challenge id re-emits the stored bytes if digests match, else refuses `replay`; otherwise sign `{challenge_id, request_digest, agent, caller_key, rule_id, scope_digest, candidate_digest, roster_seq, roster_digest}`, append and sync `{challenge_id, scope_digest, approval_bytes}`, then write `caller-approval.json` atomically.

`policy sign --in C --approvals DIR [--prev P]` (verified predecessor, required unless C is genesis) signs C byte-identically and requires complete coverage: every enabled rule naming a `caller_key` is covered by (a) an approval in DIR verifying under the policy key, identical to its ledger entry, with `candidate_digest` = digest(C) and `rule_id`, `caller_key`, `scope_digest` equal to the rule's; or (b) a rule in P with the same id and scope digest whose approval is in the ledger. Disabled rules need no approval. An unused approval refuses; an empty DIR is valid only when (b) covers every enabled rule, never for a genesis with one.

### 6.4 Activation on S

`a2a protected caller activate --approval F --reason CODE` runs offline in normal mode once a policy naming the key is installed. It verifies the approval under the pinned policy key, the pending request, the challenge expiry (first attempt only), the installed rule's scope digest against `scope_digest`, and `caller_key` against the staged key.

Activation record body B = `{agent, caller_fingerprint, rule_id, scope_digest, approval_digest, request_digest, policy_seq}`. Event `caller_registration`: id from the challenge id, `detail_digest` = SHA-256(JCS(B)). Steps under 5.1, locator `activation`: (1) pending record with `caller_registration` and, if A has an active key, `key_rotation`; (2) write node-signed `protected/caller-activations/<fingerprint>.json` = B, approval bytes, `event_id`, event digest; (3) move the old key to `keys/retired/<fingerprint>.ed25519`, then `.next` to the active path; (4) append events, remove pending record and request. A rerun resumes at the first incomplete step, or refuses `already_activated` once complete.

Before loading the key, at start and after every policy install, rotation or recovery, S verifies the fingerprint against the rule's `caller_key`, the record's node signature, the embedded approval (pinned policy key, matching B), the installed scope digest, and the admin audit event with the recorded digests. Otherwise send is unavailable (`caller_key_not_activated`). Scope-preserving successors need no renewal. `caller activate --approval F --repair` rebuilds a lost record with a matching event. `.next` keys are never loaded.

`caller remove --agent A --reason CODE` refuses while the installed policy names the key; otherwise it retires key and record under 5.1 (`caller_removal`).

### 6.5 Key access on I

One daemon on I loads both keys, a shared failure boundary (10.3). Loaders refuse key files that are not regular, multiply linked, group or other accessible, or not daemon-owned; `keys/` is 0700.

## 7. Policy trust bootstrap and key separation

### 7.1 Pin and roster

The policy key is generated offline; its fingerprint is in the checklist. Each node sets `delegation_policy_key` with `delegation_policy_enabled` false and runs `init --expect-policy-kid`, recorded in `begin`. `policy sign` and `caller approve` verify the roster with `--roster-trust` like `a2a roster install`. `init`, `policy install` and startup require the policy's roster pins to equal the installed roster, subject agent on `subject_node`, destination agent on `audience_node`, and issuer, status and audience nodes present.

### 7.2 Key separation

`Policy.Validate` (`policy.go:342-356`) keeps issuer, caller and status keys pairwise distinct and the issuer key distinct from the policy key. `CheckPolicy` also separates them from the policy key, every roster node signing key and every enrolled agent key. On the node (`init`, `policy install`, `keygen`; mode `normal` only), local issuer, status and caller files differ from `keys/node.ed25519`, every `keys/agent-*.ed25519` and each other; the status file matches the rule's status key; the rule's issuer key equals the active key or the staged `.next.pub`. The staged private key is never parsed into a signer; while the rule names only it, issuance is unavailable (`issuer_key_not_activated`).

## 8. Protected send, status and retry

### 8.1 Identities

`ActionDigest` (`delegationsender.BuildAction`) binds the request id. The logical-operation digest L is SHA-256 of `delegation-logical-operation-v1\n`, the JCS action with `request_id` and `idempotency_key` empty, and `\n<rule_id>`; it covers payload digest, domain, principals, audience, destination, operation, kind and `Parameters` (`action.go:40-67`).

### 8.2 Handler

`POST /local/v1/protected/send` takes `{rule_id, request_id, text, deadline_seconds}`; authorization is the operator bearer or an agent bearer whose scope equals `rule.subject_agent`.

1. Preconditions: mode `normal`, policy current, rule enabled with `subject_node == node_id`, `Check` passes, caller activation verified, OS clock synchronized. Failure returns `refused` without an intent.
2. Build the action and both digests; lock the request id, then L.
3. Look up the request id in the intent journal (never only the outbox). Any difference in `ActionDigest`, `RuleID`, `Issuer`, `SubjectAgent`, `Operation`, `MessageKind`, `Peer`, `FromAgent`, `ToAgent` is 409 `request_conflict`; `PayloadHash` is never compared (`protectedoutbox.go:83`). An intent outside `not_sent` and `refused` returns its state without network activity, so `issuance_outcome_unknown` never reaches I.
4. Exclusion, for every execution attempt (new id or retry), checked in this order: (a) a retry is refused `superseded` (naming the newer request id) unless the subject is the most recent intent with digest L in journal order; (b) any attempt is refused `prior_attempt_unresolved` if another intent with digest L is non-final or `conflict`. The first match is returned, so a superseded retry always gets `superseded`. The L index (latest intent, unresolved set) is rebuilt on replay.
5. New id: append `preparing` (attempt 1) with bindings, `msg_id`, L and deadline. Retry: append `retry` (attempt n+1, reason, digest of the final entry it leaves), entering `preparing`. Both are synced before network activity.
6. Request the challenge; on success append `requested` (attempt, challenge id, challenge digest, `challenge_not_after`, issue request digest) before sending the issue request.
7. Issue (8.3), prepare, `PutOutDurable` under the reserved `msg_id`, append `queued` with credential id, digest and `not_after`.
### 8.3 Issuance outcomes and timing

I signs eligibility refusals as the `delegation.error` of protocol design 7.6 under the existing peer response signature: `request_digest` of the challenge query or issue request, HTTP 403, `retryable=false`, code `revoked`.

`CheckIssuance` (`store.go:430-446`) returns `ErrRevoked` for every `eligible` failure (`authority.go:219-226`). A new `delegationstatus.Store.Eligibility(c, now)` returns the first of: `stale_heads`, `outside_validity` (now outside `[NotBefore, NotAfter)`), `refused` with a cause (`rule_disabled`, `credential_revoked`, `kid_revoked`, `agent_disabled`), `eligible`. `CheckIssuance` wraps it, mapping only `refused` to `ErrRevoked`; the challenge stage applies the same order to the selector's agents and keys. Both handlers classify, look up and persist under `delegationAuthMu`, `statusAPIMu` and the store locks, reading `now` once from the trusted OS clock (unsynchronized: 503).

Responses: challenge stage `refused` is a signed 403, no challenge recorded. Issue stage, in order: an existing issuance replays (`delegationissuance.go:292-301`); an existing `refused` entry re-serves the same signed 403 (other request digest: 400); `refused` on an unconsumed challenge within its interval commits `RefuseChallenge`, then sends the signed 403. `stale_heads`, `outside_validity`, `ErrInvalid`, store, clock or `RefuseChallenge` failure, and any failure after `Issue` commits, are unsigned 503 `verification_unavailable`.

`RefuseChallenge(challenge, request_id, request_digest, cause, now)` appends a `refused` issuance-journal entry through the existing `commit`, `needsAck` and `acknowledge` path (`store.go:114-136`, `216-257`); an exact repeat acknowledges, anything else conflicts. `ConsumeChallenge` and `RecordIssuance` return `ErrConsumed` for a refused challenge; `RefuseChallenge` refuses a consumed challenge or issued request id. The 403 is signed only after the entry, the refusal's evidence, is synced and acknowledged. If persistence fails after the write, a surviving entry leaves the challenge unusable and S, holding a 503, `issuance_outcome_unknown`. S's client verifies a 403's signature before `deniedError` classification (today `net.go:565-575` precedes `auth.VerifyResponse`).

S classification: a signed `revoked` bound to the request is `refused`; anything else, including unsigned 403, is `not_sent` before the issue request is sent and `issuance_outcome_unknown` after.

Timing: `Issue` takes `clock func() time.Time` and reads `t0` (query), `t1` (challenge), `t2` (reply) instead of one `now` (`client.go:157,197`; I sets `NotBefore` at commit, `delegationissuance.go:316-329`). It accepts when `NotBefore <= t2 + 5s` and `t2 < NotAfter`, then waits for `NotBefore` (at most 5 s, within the deadline) before `Prepare`.

### 8.4 Intent transitions

Intent journal entries are node-signed, carry bindings and attempt, and alone define state; rows are inputs. Final states: `not_sent`, `refused`, `accepted`, `rejected`, `undeliverable`, `abandoned`, `resolved_not_admitted`, `conflict_closed`; only `not_sent` and `refused` are retryable. `conflict` is not final. Entries of earlier attempts are retained.

| From | Event | To |
|---|---|---|
| - | 8.2 step 5, new id | `preparing` (attempt 1) |
| `not_sent`, `refused` | same-id retry passing 8.2 step 4 | `preparing` (attempt n+1) |
| `preparing` | challenge success | `requested` |
| `preparing`, `requested` | signed `revoked` (8.3) | `refused` |
| `preparing` | other failure; crash with no row | `not_sent` |
| `requested` | other failure; crash with no row | `issuance_outcome_unknown` |
| `preparing`, `requested`, `issuance_outcome_unknown` | row under reserved `msg_id` with matching `ActionDigest` | `queued` |
| `queued` | row `Accepted` with verified receipt / `Rejected` / `FailedUndelivered` | `accepted` / `rejected` / `undeliverable` (receipt digest recorded) |
| `queued` | row `Expired` | `admission_unresolved` |
| `issuance_outcome_unknown` | `--abandon` after window | `abandoned` |
| `admission_unresolved` | verified receipt signed before deadline: `StageAccepted` / `StageRejected` / `StageUndeliverable` (`protectedanswer.go:139-149`) | `accepted` / `rejected` / `undeliverable` |
| `admission_unresolved` | attestation `admitted` / `not_admitted` / `inconsistent` | `accepted` / `resolved_not_admitted` / `conflict` |
| final except `conflict_closed` | agreeing evidence: same receipt digest; repeated attestation; rejected or undeliverable receipt after `resolved_not_admitted`; first accepted receipt after attestation-based `accepted`, whose digest becomes the intent's anchor | `evidence` entry (digest recorded), state unchanged |
| final except `conflict_closed` | contradicting evidence: accepted receipt or `admitted` after `resolved_not_admitted`, `abandoned`, `rejected` or `undeliverable`; rejected or undeliverable receipt after attestation-based `accepted`; any receipt whose digest differs from the anchor (the receipt of a receipt-based final state, or the first after attestation-based `accepted`), including a second distinct accepted one | `conflict` appended naming the digest, prior entry kept, `integrity_failure` event |
| `conflict` | any further unnamed digest or attestation | `evidence` entry, state unchanged, no further event |
| `conflict_closed` | unnamed digest | classified as above against the state before the conflict and its anchor: `evidence` or a new `conflict` |
| any | invalid or late-signed receipt (`protectedanswer.go:105-135`) | unchanged; logged |
| `conflict` | `send --close-conflict --reason CODE` after review, its event published (E below) | `conflict_closed` |

Reconciliation (P6, and when step 7 fails) applies the row rule only to the latest attempt's pre-queued states and mirrors row changes for `queued` and `admission_unresolved`; receipts on a final intent's row are only evidence. A crash during a retry is attempt-scoped: attempt n+1 `preparing` without a row becomes `not_sent`, `requested` becomes `issuance_outcome_unknown`. Earlier attempts cannot commit: each ended before its issue request or with a durable refusal voiding its challenge.

Final-row evidence. Today final non-expired protected rows drop answers unverified (`protectedanswer.go:88-90`, `126-129`). New `applyFinalProtectedEvidence` handles a receipt for a row in `Accepted`, `Rejected` or `FailedUndelivered`: `verifyProtectedAnswer`, with the signed-before-deadline rule (line 61) applied to every final row; failures are logged only. A digest already in `Receipts` or the new row field `Evidence` changes nothing. `Evidence` holds at most eight additional receipts, distinct by digest from each other and from the original in `Receipts`; a ninth is logged `evidence_limit`, so a contradiction after exhaustion is only logged (14). Otherwise `UpdateOut` appends it to `Evidence`, leaving `State`, `Reason`, `AcceptedAt` and `Receipts`, the original delivery result, unchanged. Expired rows keep today's path, so the first receipt after attestation-based acceptance moves the row while the intent stays final.

Notification and durability. Evidence publication, durability tracking and E eligibility are serialized by one per-row evidence lock shared with E and intent reconciliation. Under that lock the writer validates and appends the receipt, calls `UpdateOut`/`SyncOut`, and on success records the row's new evidence sequence; on `ErrNotDurable` (memory updated, sync uncertain) it registers the row and that sequence in `evidenceUnsynced` before releasing the lock, and a retry loop rewrites with `Store.SyncOut(id)`. Any later successful full-row write under the same lock clears every `evidenceUnsynced` entry whose sequence it covers, because it persists the complete row; a retry clears an entry only if that entry still names the failed generation it is repairing, so an older retry never clears a newer marker. A success that clears a marker notifies reconciliation. Lock order is evidence lock then intent lock; notifications and reconciliation-capable terminal handlers run only after the evidence lock is released; the existing terminal hook only releases queue tokens (`outboxqueue.go:197-203`) and may run synchronously; a reconciliation-capable handler must not run while the evidence lock is held. E acquires the same lock and treats rows with an `evidenceUnsynced` entry as having no durable evidence; it cannot observe an unconfirmed receipt. The terminal hook fires only on non-final-to-final transitions (`store.go:833-842`), so after any successful receipt commit that leaves the row final, including the existing expired-row path where no terminal hook fires, the handler calls `reconcileEvidence(msg_id)`; the expired-row commitment path uses the same lock and unsynced retry. After a crash the disk row is authoritative, but a visible row is not proof of durability: a failed directory sync can leave a renamed `Accepted` row visible to a freshly opened store (`durable_test.go:63-88`). Recovery therefore re-syncs the outbox directory and its parent and re-verifies the row's canonical bytes before consuming any receipt-derived state; if confirmation fails, startup refuses `storage_integrity_failure` and consumes nothing. Recovery tests: a failed rename and directory sync whose receipt was lost leaves `admission_unresolved`; when the receipt survived, finalization proceeds only after the durability confirmation succeeds. Ordinary intent reconciliation shares the evidence lock and applies the same rule: a marked row is read as its last durable state, and any receipt-derived transition from it is deferred until durability is confirmed; the confirming retry triggers intent reconciliation and then E before execution eligibility is re-evaluated. The existing synchronous terminal hook in `UpdateOut` (`store.go:801-804`, `833-843`) may run while an outer evidence lock is held; handlers that could call reconciliation must be deferred until after release, and the store hook comment claiming the mutex is held needs correction. Tests: an expired row whose accepted receipt returns `ErrNotDurable` does not finalize the intent, and restart before the retry leaves `admission_unresolved`; a restart with a `queued` intent whose row already carries an original rejection and a contradictory accepted receipt reaches publication before endpoints open; a writer returning `ErrNotDurable` while E is triggered concurrently is skipped until the retry succeeds; a failed write followed by a newer successful write and then a stale retry leaves one cleared marker and reconciles; an accepted receipt after `resolved_not_admitted` on an expired row reconciles without a restart.

Evidence reconciliation E, under the intent lock with only outbox, intent journal, admin audit and node key, runs after each notification, in P6 of every mode but `retired`, and before release and retirement (9.3, 10.3):

1. Each durable receipt digest on the row of a final or `conflict` intent not named in its journal gets `evidence` or `conflict` by the table.
2. Selected by journal entry, not unnamed digest: every `conflict` entry, open or closed, is the write-ahead record of its `integrity_failure` event. The entry's canonical `conflict_body` names the request id, the receipt or attestation digest, the prior state and `event_time`; the digest of that body (without the embedded event or signature) is the `detail_digest`. The entry also stores the complete canonical event bytes (5.1 fields: `actor_kid` is the local node signing-key fingerprint, `reason` is `evidence_conflict`, `event_time` from the body, `detail_digest` the body digest; id from SHA-256 of `delegation-intent-conflict-v1\n<request_id>\n<digest>`). A missing event is appended from those bytes; an existing id with another digest is `ErrConflict`, refusing start (`storage_integrity_failure`). So a crash between entry and event is published at the next pass and the bytes never depend on configuration. Recovery verifies the entry signature, recomputes the body digest and the event from the body, and requires the embedded event bytes to match exactly.

E is outstanding while a row holds an unnamed digest, a conflict lacks its event, or `evidenceUnsynced` is non-empty. `--close-conflict` first runs E and refuses `conflict_publication_pending` without the event.

Outbox purge removes a row only when its intent is final and synced, E has nothing outstanding for it, and its deadline is older than `late_evidence_retention` (default 30 days). Verification needs the row (`protectedanswer.go:19-49`), so the evidence guarantee ends at purge: an answer for a purged `msg_id`, or any protected answer on a `retired` S, is only logged. Intents are retained for the journal's life.

Abandonment applies only to `issuance_outcome_unknown`. S may have held a credential in memory before a crash, but nothing is transmitted without a durable outbox row, and none exists. The window requires a synchronized clock later than the latest attempt's `challenge_not_after + max_lifetime_seconds + 5 s + 2 s` (I cannot commit after `challenge_not_after`) and appends `send_resolution`.

### 8.5 Admission attestation (protocol design line 1802)

1. S: `send --attest-request REQUEST_ID` (intent `admission_unresolved`, allowed in `normal` and `contained`) writes a node-signed request: domain, subject and audience nodes, request id, `msg_id`, rule id, `ActionDigest`, a 32-byte nonce and the issuer-signed credential from the row. Its digest is recorded in the intent.
2. R: `admission attest --in F --reason CODE` (loopback operator endpoint, or offline under the daemon lock) verifies S's node signature via the roster, the credential under the rule's issuer key at its `policy_seq` in R's policy history, and its request id, action digest, rule, subject node (the signer) and audience against the request.
3. Under the admission store lock, R requires a fully opened store (P3 complete, no queued receiver event), a synchronized clock read under the lock (Linux `adjtimex`, macOS `ntp_adjtime`, or Windows `w32tm /query /status` with the fail-closed Windows reader rules of 9.5: strict English output, external non-local Source, Stratum 1..15, bounded query, and uncertainty as the RFC 5905 synchronization distance Root Dispersion plus half Root Delay, rounded up), and `now - uncertainty > not_after`. The key `(domain, subject node, request_id)` is the admission index key `(domain, origin_node, request_id)` (`store.go:135,169`) because origin equals subject (3.2). Lookup order: admission journal by key, then by `(origin, msg_id)`; then fence journal the same way; the first hit is the evidence. An admission hit matching in credential digest, action digest and `msg_id` yields `admitted`; a matching fence yields `not_admitted` with its original seq; a hit differing in any of them yields `inconsistent` without mutation, naming `evidence_journal` (`admission` or `fence`), `evidence_seq` and the differing fields; no hit creates a fence (8.6) and yields `not_admitted`.
4. `Admit` (`store.go:678-711`) gains under the same lock a trusted clock read, refusal unless `now + uncertainty` precedes credential `not_after` and the proof deadline, and `ErrFenced` for a fenced key or `(origin, msg_id)`. A paused request either commits before the fence (`admitted`) or is refused.
5. R signs with its node key under `delegation-admission-attestation-v1`, only after step 3's state is durable (8.6). It commits to both evidence journals (not rejections or outcomes): `heads = {admission: {seq, digest}, fence: {seq, digest}}`, each published under the lock at signing. An empty journal is seq 0 with the empty-prefix digest `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (`journalState.digest`, `checkpoint.go:112-114`), so R with zero admissions and one fence signs admission `{0, empty}` and fence `{1, d}`.
6. S: `send --resolve REQUEST_ID --attestation F --reason CODE` matches locally the request fields of step 1, credential id, digest and `not_after` (from `queued`), request digest and, for `admitted`, any receipt digest S holds. Receiver assertions, trusted only via R's roster key for `audience_node`: result, evidence seq, journal and fields, `heads`, R policy seq and digest, `attested_at`, uncertainty. Well formed: head seqs in `[0, 2^53)`, seq 0 exactly with the empty digest, digest syntax, canonical time. Result-specific: `admitted` carries an admission seq in `[1, heads.admission.seq]`, `not_admitted` a fence seq in `[1, heads.fence.seq]`, `inconsistent` a journal, a seq in `[1, its head seq]` and a differing field; no other seq member. R policy seq at least the credential's, with digest equal to S's policy at that seq when held, uncertainty at most 2000 ms, and timely (`attested_at - uncertainty > not_after`; `attested_at` not after S's `now + uncertainty`). A mismatch changes nothing; success appends `send_resolution`.

R refuses (`admission_history_incomplete`) on clock failure, incomplete recovery or `ErrCorrupt`; S never reads refusal as negative.

### 8.6 Admission fence journal

The fence is a fourth journal of the admission store (`allJournals`, `store.go:398-400`): `admission.fences`, checkpoint `<cp>.fences`, sharing `journalState` scan, `normalizeTail`, `settle`, signed prefix checkpoint and `checkCurrent` (`store.go:402-640`), the store lock and the receiver audit queue (`syncPending`, `store.go:714-759`), created at `init`. Its seqs are independent of the admission journal's.

Encoding: one bounded JCS line per fence with exact members `seq, domain, origin_node, receiver_node, request_id, subject_node, msg_id, rule_id, action_digest, credential_id, credential_issuer, credential_digest, credential_not_after, attestation_request_digest, fenced_at, audit`; `audit` is a receiver event with new decision `fence`, stage `commit`, bound to receiver, origin, request id, `msg_id`, action digest, credential reference and rule.

Replay validation: exact members, `seq` equal to the line number, `origin_node == subject_node`, local `receiver_node`, admission-record syntax, audit binding, unique audit id, no admission record for the key or `(origin, msg_id)`; failure is `ErrCorrupt`. Under `profile: first` replay also refuses an admission record with `subject_node != origin_node`.

Creation, under the lock: `syncPending`; build the fence; append and sync the line (`appendLine` truncates on failure; after a failed truncate `checkCurrent` blocks every operation, `Admit` included, until reopen); publish the indexes, so `Admit` refuses the key; `syncPending` appends the audit event; publish the fence checkpoint; then sign. A failure after line sync leaves the fence committed and returns `admission_history_incomplete`; a repeat repairs event and checkpoint, as `Reject` does (`rejection.go:167-185`), then signs. A torn line, never observed since indexes publish after sync, is truncated at reopen (`normalizeTail`); a complete unsynced line is synced, audited and checkpointed by `replay`. Fences are retained indefinitely; recovery follows the admission row of 9.4.

### 8.7 Protected status

`GET /local/v1/protected/status?msg_id=|request_id=` reads the intent journal, not `ordinaryOut` (`local.go:1217-1250`). Operator bearer or agent scope equal to `subject_agent`; unauthorized and unknown are 404. Responses carry only state, attempt, ids, digests, credential reference and deadline.

## 9. Protection changes, role predicates and recovery

### 9.1 Apply with an expected predecessor

`protection apply --in rules.json --expect-prev DIGEST --reason CODE` (predecessor from `GET /local/v1/protected/summary`) prints the diff, requires `--confirm <diff digest>` and compares under `p.mu`. The 409 of `protectionapi.go:59-60` splits into 409 `stale_predecessor` (`ErrStaleRevision`), 409 `revision_conflict`, 400 `invalid_successor`, 500 `integrity_failure` (audit `ErrConflict`). `contained` accepts only downgrades; `released` refuses apply.

### 9.2 Role predicates

Every mode recovers the role's recovery set (5.2); I's status and issuance and R's admission and availability services run in `normal` only, apart from R's attestation (8.5).

Ready (`normal`, all with clock synchronized): S policy current and caller activation verified; I issuer and status loaded, protection audited; R receiver loaded, protection audited. Retire or release allowed, evaluated only after E (8.4) has run to completion: no pending record, plus on S nothing outstanding in E and no non-final or `conflict` intent, on I and R an all-disabled audited head. Switches cleared after retirement: S policy; I issuer, status, protection, policy; R receiver, clock, protection, policy.

Protection at start (I and R): all-disabled and audited starts; audited observe or enforced needs `protection_enabled` (else downgrade first); unaudited (`VerifyHeadAudit` fails) or corrupt refuses.

### 9.3 Retirement sequence

One sequence serves `normal` and `released` nodes: (1) online, downgrade R and I protection to all-disabled and resolve every S intent; (2) per node, stop the daemon, switches unchanged; (3) `a2a protected retire --reason CODE` runs P1-P5 and, on S, E (8.4), then checks the 9.2 predicate and switches against `Check` for the current mode and appends `retired` with a pending `lifecycle_transition`; a resulting conflict refuses `intent_unresolved` until the operator starts the node, runs `send --close-conflict`, stops and reruns (3); (4) clear the role's switches in one edit and start. A crash before (3) is rerun from (2). After (3) the node starts `retired` whether or not (4) happened (3.1, 5.2). Stores are never deleted.

### 9.4 Per-store recovery

A missing store always refuses. Per store, for journal ahead of CP; shorter; conflicting at CP; partial tail:

- Policy: re-verify documents and republish (`checkpoint.go:288-316`); `ErrStorageRollback` (`323-325`); `ErrCorrupt` (`340-344`); `ErrCorrupt`.
- Protection, issuance (with refusals), availability, intents: republish (`journal.go:358-364` and peers); `ErrStorageRollback`; `ErrCorrupt`; `ErrCorrupt`.
- Status: verify and republish (`journal.go:116-155`); `ErrRollback`; `ErrRollback`; truncate.
- Admission, four journals: republish (`settle`); `ErrRollback`; `ErrCorrupt`; truncate (`store.go:561-594`).
- Admin and receiver audit: republish (admin: P2); `ErrRollback`; `ErrCorrupt`; `ErrCorrupt`.
- Clock floor: only seq CP+1 authenticated by `.previous`, pending flag restored (`storage.go:232-280`); `ErrStorageRollback`; `ErrCorrupt`; `ErrCorrupt`.

`Inspect*` detects each republication, which a `storage_recovery` record precedes (5.2).

### 9.5 Check and clock

`check --offline` holds the lock, uses read-only `Inspect*` and reports `recovery_pending`, `admin_pending`, `expected_before_start`, `inconsistent`; predictions evaluate the projected post-P1 manifest (including a promotable `provisioning.json.next` successor) while the manifest report keeps the current on-disk view. The lock file `run/daemon.lock` is never removed: one stable inode serves the life of the data directory. `run/ready.json` and `run/config_refusal.json` are written or removed only while this process holds that lock, so a refused second start cannot touch a running daemon's files. `check --live` evaluates 9.2, preferring the running daemon's `run/ready.json` while it holds the lock; the record must pass a strict v1 schema check (mode, roles, ready/state, reason, explicit non-null `ready` and predicate `ok` booleans at both the document and nested report levels, and the deterministic predicate set for that mode and roles) and its `pid`/`started` process identity must match a live process proven to hold `run/daemon.lock`, falling back to disk derivation when the file is absent, malformed, stale or mismatched or when lock ownership cannot be established. The runtime file reflects the configuration and services loaded at startup and is not refreshed on later config, roster or store changes until restart, but the clock predicate and the policy validity interval (`issued_at <= now <= not_after`) are re-evaluated from scratch on every live request, so losing synchronization or policy validity after startup is reported immediately. Readiness uses `run/ready.json`, `run/config_refusal.json` and exit code 78 only for configuration refusals, never for lock contention.

The hard-coded `Synchronized: true` (`delegationreceiver.go:195-196`) becomes an OS reader (Linux `adjtimex`; macOS `ntp_adjtime`, whose `maxerror` is in microseconds; Windows `w32tm /query /status`): synchronized only with `STA_UNSYNC` clear (on Windows, Leap Indicator other than 3, which maps to `STA_UNSYNC`) and `maxerror` within the uncertainty (2000 ms on S and I). On Windows the reader runs `w32tm.exe /query /status` directly without a shell through `exec.CommandContext` under a 5-second timeout, and availability checks use the same `w32tm.exe` name on PATH; the `w32time` service must be running and synchronized. The English output grammar is strict: every line must be a recognized English label and no label may repeat, so unknown, mixed-locale, duplicate, extra or empty lines (apart from one trailing newline) refuse; Leap Indicator is a single digit 0-3 with optional parenthesized text, Stratum must be 1..15 (0, 16 and invalid values refuse), Root Delay and Root Dispersion are unsigned decimal seconds in `digits[.digits]s` form (no sign, exponent or hex), and Source must be nonempty and external, refusing local or free-running clocks including `Local CMOS Clock` and `Free-running System Clock` (case-insensitive). The uncertainty is the RFC 5905 synchronization distance, `maxerror = Root Dispersion + Root Delay / 2`, not Root Dispersion alone: decimal seconds convert to `time.Duration` with fractional nanoseconds rounded up, the halved delay is rounded up, and additions are checked for overflow; any command failure, timeout, nonzero exit, malformed or non-finite value, overflow or over-limit distance refuses. Reader failure (including a nonzero Darwin `ntp_adjtime` return or a failed Windows `w32tm` query) is unsynchronized, with no fallback to `Current()` (`delegationreceiver.go:199-213`), so admission, attestation, issuance and sending refuse. Linux, macOS and Windows have a reader; unsupported platforms have none and cannot initialize.

## 10. Rotation and incident containment

### 10.1 Caller key

Request and approve a `.next` key against a candidate naming it; install the successor on I and R; on S stop, `policy install`, `caller activate`, start; sends are refused meanwhile.

### 10.2 Issuer key

`keygen --purpose issuer --stage` creates `delegation-issuer.next.ed25519` and `.next.pub`. Emergency stop; sign the successor with `--prev` and no new approval (scope unchanged, 6.2); install it everywhere (I compares only `.next.pub`; S's activation still verifies); wait `max_lifetime_seconds`; offline `a2a protected issuer activate --reason CODE` on I (pending `key_rotation`, retire old key, rename `.next` and `.next.pub`, append); clear the stop.

### 10.3 Containment of a compromised I

Containment assumes both I keys compromised and does not rely on I. Per node, offline, in order R, I, S: (1) edit switches to the contained rules of 3.1 (R: receiver off, clock kept on; I: issuer and status off; S: unchanged); (2) `a2a protected contain --rule RULE_ID --reason CODE` first runs P1-P5 (5.2), resolving an interrupted issuance by 11.2 without issuer or status keys (if recovery refuses, so does `contain`, and the stopped I serves nothing), then validates switches and `Check(..., contained)` and appends `containment` with a pending `lifecycle_transition` and an `integrity_failure` event; (3) start, and install a successor disabling the rule, signed without approvals (6.3).

Effects: R admits nothing, enforced tuples keep refusing ordinary matching messages, and attestation stays available. I serves no challenge, issuance or status (503). S refuses sends.

Contained mode allows `policy install` (rule kept disabled), protection downgrade, `check`, `recover`, `audit`, `admission attest`, `send --attest-request|--abandon|--resolve|--close-conflict`, `contain --release`; it refuses `init`, `keygen`, `caller request|activate`, `issuer activate`, protection upgrade, rule enable.

Release: once R and I are all-disabled and every S intent resolved, `contain --release --reason CODE` runs E (offline after P1-P5), then checks the 9.2 predicate and appends `containment_released`, switches unchanged; retirement follows 9.3. `init` refuses, so there is no reset path.

## 11. Audit coverage and evidence

### 11.1 Coverage

Issuer and status handlers today use the warn-only `n.audit` (`net.go:275-279`). `event.go:128-150` gains `status_change`, `send_resolution` and `lifecycle_transition`; the receiver schema (`delegationaudit/event.go:169-182`) gains decision `fence`.

Events (node; detail digest): `caller_registration`, `caller_removal` (S; activation body); `key_rotation` (S, I; fingerprint record); `credential_issuance` (I; credential); `credential_revocation` (I; status entry); `status_change` for KID revocation, agent disablement, rule toggles, `SetHeads`, `SetRuleEnabled(false)` (I; entry or heads); `policy_installation` (all; policy); existing `ApplyAudited` (I, R); `storage_recovery` (all; recovered head); `lifecycle_transition` for manifest appends and backfill (all; entry); `integrity_failure` for containment, integrity failure, intent conflict (all; failure record or `conflict` entry); `send_resolution` for abandon, resolve, close (S; intent, attestation); receiver admission and `fence` (R).

### 11.2 Issuance and automatic mutations

Before `Issue`, under `statusAPIMu`, I writes a pending `credential_issuance` (credential id and digest), locator `issuance{request_id}`. In P4 of any mode, after both stores recovered in P3, by lookup only (no key, no `RegisterCredential`): no issuance discards it; issuance plus registration appends the event; issuance without registration (`delegationissuance.go:271-272`) appends it and `integrity_failure` (`committed_unregistered`). S never held that credential; a retry fails at `CredentialByRequestID` (503). A `RegisterCredential` error takes the same path.

Startup `SetHeads` and `SetRuleEnabled(false)` (`delegationstatus.go:80-89`) run in `normal` P6 under 5.1 (ids from store, policy seq, kind).

### 11.3 Retrieval, export and verification

`audit show --stream admin|receiver --json` prints events. `audit export` writes records through the signed checkpoint plus a node-signed `delegation-audit-export-v1` attestation (node, stream, seq, link, time). `audit verify --export F --roster R --roster-trust K` parses strictly anywhere; an older valid export is detected only against checklist heads.

### 11.4 Redaction

Private keys, passphrases, bearer tokens, challenges, status responses, envelopes and text never appear in output, logs, arguments or API errors; a complete credential appears only in the 0600 attestation request file. Sentinel tests scan every output channel.

## 12. Runbook outline

`docs/protected-delegation-deployment.md`: (1) upgrade, switches off; (2) pin policy key, `keygen` on I, `caller request`, `caller approve`, `policy sign`; (3) `init` recording digests, `caller activate`, `check --offline`, switches on with R all-disabled; (4) readiness, `a2a protected probe --rule RULE_ID` on S (`capability.go:135-166`, no outbox row); (5) `observe`, then `required-fresh`, probe `qualified`, slice 11 and 12 tests; (6) attach exports and heads. Emergency stop: `status rule --enabled=false` on I.

## 13. Slices and acceptance tests

Slices (dependencies in parentheses):

1. Offline tooling: keygen, candidate, scope digest, `policy sign` coverage, verify, roster trust, `CheckPolicy`, key separation (none).
2. Manifest, staging, `init`, lifecycle states, cross-checks, clock auto-create removal, OS clock reader (Linux `adjtimex`; macOS `ntp_adjtime` with `maxerror` in microseconds; Windows `w32tm.exe /query /status` under a 5-second timeout with strict English grammar for Leap Indicator, Stratum 1..15, Root Delay, Root Dispersion and external Source, and uncertainty as Root Dispersion plus half Root Delay in decimal seconds rounded conservatively up; all fail closed on reader failure, unknown, duplicate, mixed-locale or missing fields, local/free-running sources, unsynchronized status or over-limit error) (1).
3. Write-ahead operations, recovery order P1-P6, bootstrap, `recover --admin`, `InstallAudited` (2).
4. Caller request, approval ledger, activation records (1, 3).
5. Role predicates, `Check` modes, retirement, `contain`, release (2, 3).
6. `Inspect*`, `check`, summary, readiness (2, 5).
7. `protection apply` with expected predecessor (3, 6).
8. Status and issuance audit, `committed_unregistered`, automatic mutations, export and verify (3, 6).
9. Issuance timing, `Eligibility`, signed refusals, durable `refused` entries and their recovery (2, 3, 6, 8).
10. Admission fence journal, `ErrFenced`, attestation on R (3, 6, 8). Qualified before slice 11: its fault points, the 9.4 admission cases for fences, and a concurrent `Admit` and attestation soak.
11. Intents, retry attempts, transitions, abandonment, resolution, status (4, 9, 10).
12. Caller and issuer rotation, probe, three-node qualification, guide (all).

Acceptance tests (positive; negative; restart and fault):

- 1: successor verifies; output equals candidate; issuer-rotation successor signs with empty DIR and `--prev`; bounded, task, depth > 0, lifetime > 120, bad rule id, scope collision, unauthenticated roster, key reuse, genesis with empty DIR, omitted approval, scope change without approval, unused approval.
- 2: each role provisions; `init` on established node, lost manifest, stray artifacts, deleted store with cleared switches, policy-key change, older manifest prefix; lone first `.next` resumes, invalid one refuses, restart after each entry, genesis acceptance, digest reconstruction, OS clock reader layout and `maxerror` mapping, including Windows `w32tm` output parsing with synchronized NTP, `Local CMOS Clock` and disconnected/stratum 16 fixtures, strict negative grammar cases (mixed locale, unknown and duplicate labels, signed Leap Indicator, non-decimal numbers, just-over-limit fractions), synchronization-distance threshold (dispersion 1.9 s + delay 0.4 s = 2.1 s refused under a 2 s limit), and fail-closed command failure and timeout refusal.
- 3: one event per install; audit unavailable, reason conflict, unaudited head; four install fault points, crash before backfill; admin self-recovery crash at each step yields one identical event; non-prefix `to` refuses; corrupt audit refuses all recovery; status and issuance both ahead with pending `credential_issuance`, crash after status and before issuance recovery, and after both before P4; dependent-store crash after CP republication, before record removal, resumes the record.
- 4: request, approve, activate; agent not on S, altered or substituted candidate, expired challenge, replayed approval; crash after `.next`, ledger append, each activation step; deleted record repaired; record verifies after issuer rotation and disablement.
- 5: each role retires; contain, release, retire; non-final intent, normal switches when contained, contained R without clock; crash before and after the `retired` append (normal and released), including after manifest publication before the event (start appends one event, then read-only); I crash after `Issue` commits, before registration and event, then `contain` without issuer and status keys yields the event and `committed_unregistered`; contained R refuses ordinary matching messages and protected envelopes; S final `rejected`, contradictory accepted receipt synced to `Evidence`, crash, immediate offline `retire`: one `conflict`, one event (also after a crash between them), refusal until `--close-conflict`, then retirement; likewise release; purge waits for E.
- 6, 7, 8: offline check byte-identical, revisions audited, every 11.1 event, exports verify elsewhere; reader failure blocks admission, attestation and issuance; stale predecessor, fork, audit conflict 500, upgrade while contained, direct registration 403, tampered export, sentinels; `recovery_pending`, concurrent predecessor change, `committed_unregistered`, crashes around `SetHeads`, `SetRuleEnabled` and each mutation.
- 9: 50 ms, 1500 ms, issuer +800 ms; +6 s is `not_sent`; revoked before challenge is signed `refused` without challenge, after it signed `refused` with the challenge unusable; stale heads or outside validity at either stage, even with a disabled rule, is unsigned 503; unsigned 403 is `not_sent` at challenge, unknown at issue; `RefuseChallenge` sync failure gives 503 and S unknown; restart after a persisted refusal re-serves the 403 and `Issue` gets `ErrConsumed`; concurrent issue requests on one challenge yield one outcome.
- 10: repeated `not_admitted` keeps the fence seq; `admitted` for a record; zero admissions with one fence, and more fences than admissions, verify on S; wrong request, credential, receiver or nonce; subject differing from origin; a conflicting admission record or fence is `inconsistent` naming its journal; on S, seq above its head, seq 0 with another digest, or an extra seq member refuse; each creation fault point restarts with one fence, one event, `Admit` refused and signing on repeat; torn line truncated; failed truncate blocks `Admit` until reopen; admission suspended during attestation yields `admitted` or refusal, never both.
- 11: accepted; same id same `msg_id`; concurrent identical requests share one issuance; retry from `refused` is attempt 2; A refused, B queued or final, retry A `superseded` (never `prior_attempt_unresolved`) without contacting I; an older intent turned `conflict` blocks retry; cross-agent 404; new text same id 409 after purge; early abandon; mismatched or inconsistent attestation; crash after `retry` is `not_sent` attempt 2, after `requested` attempt 2 unknown, never retried; agreeing, contradictory, invalid, late-signed and undeliverable receipts before and after resolution; a second verified receipt after each terminal row state and after attestation-based acceptance keeps the row result and appends `conflict` or `evidence` (after attestation, a second distinct accepted one conflicts); receipts while `conflict` are `evidence` only; duplicates change nothing; eight additional distinct receipts stored, the ninth logged `evidence_limit`; `ErrNotDurable` retried; restart after row sync and after the `conflict` entry yields one entry and one event, also with `--close-conflict` attempted between (closed only after publication); conflicting event bytes refuse start; answer after purge only logged; resolution survives restart and purge.
- 12: literal runbook; rotations without failed sends; probe failures; `.next` never loaded; crash between install and activation; containment with `admission_unresolved` (attestation requested during containment) and `issuance_outcome_unknown` intents, release refused until resolved, then release and retire; full rollback; default-off.

Default-off regression: with switches off and no manifest, transport, credential version 1, revocation, local API and on-disk layout are unchanged; nothing is created.

## 14. Decisions and residual limits

Open-question verdicts 2, 3, 6, 7, 8, 9 and 10: Sections 7.1, 6, 5, 8.7, 3.1, 10, 9.5. Residual limits: issuer and status keys share one process; consistent local rollback is detectable only off-node; reprovisioning is deferred; attestation needs an operator transfer and R's admission store and clock, whose loss leaves `admission_unresolved` intents unresolved and blocks release; evidence beyond eight additional receipts per row, including a contradiction, or after purge or retirement, is only logged.

## 15. Changes since previous drafts

Revision 7 answers review 6 (rows marked 6).

| Review | Finding | Resolution |
|---|---|---|
| 1-5 | All earlier findings | unchanged in substance; see revisions 4 to 6 |
| 6 | High: conflict-event recovery | E step 2 publishes from every `conflict` entry, open or closed; other bytes `ErrConflict`; closure waits for publication (8.4); slice 11 |
| 6 | High: retirement bypassing evidence | P1-P5 then E before release and retirement predicates; purge waits for E (8.4, 9.2, 9.3, 10.3); slice 5 |
| 6 | Evidence capacity | eight additional distinct receipts, ninth tested, overflow logged (8.4, 14) |
| 6 | Evidence durability | explicit notification, `evidenceUnsynced` retry (8.4) |
| 6 | Subsequent evidence | anchor digest, `conflict` and `conflict_closed` rows (8.4) |
| 6 | Released-mode list | 4.3 list authoritative (4.3, 5.2, 5.3, 9.1) |
| 7 | High: evidence visibility race | per-row evidence lock shared by writer, retry and E; `evidenceUnsynced` keyed by row and evidence sequence; tests (8.4) |
| 7 | High: E ordering vs intent reconciliation | P6 repeats until stable; E runs for newly final intents under the intent lock before eligibility; test (5.2, 8.4) |
| 7 | Expired-row evidence notification | same lock and unsynced retry on the expired-row path; test (8.4) |
| 7 | Conflict event bytes | complete canonical event bytes stored in the conflict entry (8.4) |
| 8 | High: circular conflict digest | canonical conflict body excludes embedded event and signature; `detail_digest` over body; sign complete entry; recovery rule (8.4) |
| 8 | High: stranded unsynced marker | newer successful full-row write clears covered entries; retry conditions on the marker still naming its failed generation; success notifies (8.4) |
| 8 | Lock and notification order | evidence lock then intent lock; notifications after release; no re-entry from terminal hook (8.4) |
| 9 | High: intent finalization from unconfirmed receipt | intent reconciliation reads marked rows as last durable state and defers receipt-derived transitions; confirming retry reruns reconciliation then E; tests; terminal-hook deferral note (8.4) |
| 10 | High: restart consuming unconfirmed receipt | recovery re-syncs outbox directory and parent and re-verifies row bytes before receipt-derived state; fail closed `storage_integrity_failure`; both recovery tests (8.4) |
| 10 | Terminal-hook scope | only reconciliation-capable handlers deferred; existing queue-token hook may run synchronously (8.4) |
