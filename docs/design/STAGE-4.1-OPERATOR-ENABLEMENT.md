# Stage 4.1 operator enablement for protected delegation

Status: design proposal, revision 3. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (cited as "the protocol design").

## 1. Problem, scope, goals, non-goals

Protected delegation is implemented but cannot be turned on: startup refuses missing stores, only the clock store is created automatically (`internal/daemon/delegationreceiver.go:158-189`), and the send path has no callers outside tests.

Goals: provision every role from files and the `a2a` binary; send one protected `send.text`, observe it and retry without duplicate transmission; enforce the protocol design Section 9.3 boundary wherever policy authority becomes effective; leave verifiable evidence for every administrative mutation; never silently recreate or reset security state.

Topology: S is the sender (subject node), I the issuer and status authority with distinct issuer and status keys, R the receiver with the clock enabled.

Scope is the first-deployment boundary: fresh, depth-zero `send.text` under `required-fresh`, `max_lifetime_seconds <= 120`. Non-goals: bounded freshness, `send.task`, `send.reply`, onward delegation, new peer listeners or wire formats, multi-rule issuers, rotation of the policy, node or status key, and reprovisioning after containment (Section 10.3). Every new command and endpoint is local (CLI or loopback API).

## 2. Artifacts and roles

Switches are those of `internal/config/config.go`; `delegation_receiver_enabled` requires `protection_enabled` and `delegation_policy_enabled` (`config.go:263`), and `delegation_policy_key` is parsed only when `delegation_policy_enabled` is on. Checkpoints (CP) live at `protected/<name>.head`. "Protected artifacts" means `protected/`, `state/protection` and `state/delegation-*`; staging (Section 4.1) is not one.

| Artifact | Path | S | I | R |
|---|---|---|---|---|
| Pre-provisioning staging (new) | `staging/delegation/` | yes | - | - |
| Provisioning manifest (new) | `protected/provisioning.json` | yes | yes | yes |
| Pending administrative operations (new) | `protected/admin-pending/` | yes | yes | yes |
| Admin audit stream | `state/delegation-admin-audit` | yes | yes | yes |
| Policy store (one signed document per seq) | `state/delegation-policy` | yes | yes | yes |
| Send intent journal (new) | `state/delegation-intents` | yes | - | - |
| Protection store | `state/protection` | - | yes | yes |
| Status store, issuance store | `state/delegation-status`, `-issuance` | - | yes | - |
| Receiver audit, availability, admission, clock floor | `state/delegation-audit`, `-availability`, `-admission`, `-clock` | - | - | yes |
| Issuer and status keys | `keys/delegation-issuer.ed25519`, `keys/delegation-status.ed25519` | - | yes | - |
| Caller key (active; staged `.next`) | `keys/delegation-caller-<agent>.ed25519` | yes | - | - |

The manifest records the role set. Every role-dependent rule below (startup, readiness, retirement, containment, check) reads the role set from the manifest, never from switches.

## 3. First-deployment profile

### 3.1 One validator wherever authority becomes effective

A pure function `firstprofile.Check(policy, roster, protection, node, roles)` runs at `policy sign`, `policy verify`, `caller approve`, `init`, `policy install`, daemon startup, every accepted roster change, `protection apply` and the daemon protection endpoint. While the manifest says `profile: first` the daemon enforces it, so externally signed artifacts cannot bypass it. The library is wider (`policy.go:361-369`, `selector.go:43-56`). It requires:

- Rules: `operation=send.text`, `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`, `max_lifetime_seconds<=120`, `issuer==status_node`, `subject_agent==represented_agent`, rule ids valid for `delegation_*_rule_id`; at most one enabled rule per issuer node.
- Protection: `default_state=disabled`; only `send.text`/`msg.text` tuples in `disabled`, `observe` or `required-fresh`; every non-disabled tuple matches an enabled rule for which this node is the audience (R) or issuer (I), except under the containment state of Section 10.3. On R, `required-fresh` additionally requires `delegation_receiver_enabled` and `delegation_clock_enabled`; on I it requires `delegation_issuer_enabled`.
- Key separation against the authenticated roster (Section 7.3).
- Scope (Section 3.2).

The status API's direct credential registration (`apiStatusCredential`, `delegationstatusapi.go:63-79`) bypasses issuance. Under `profile: first` it returns 403 `disabled_by_profile`; issuance registers credentials internally. The revoke and rule endpoints remain, with the audit of Section 5.

### 3.2 Selector scope and live roster changes

The selector tuple is `(operation, message_kind, represented_agent, destination_agent)` (`selector.go:25`); it names no subject node. On R an enforced tuple applies to every inbound `msg.text` with matching `FromAgent` and `ToAgent` from any node. `Check` therefore requires, in the accepted roster, the represented agent to be hosted only by the subject node, the destination agent only by the audience node, and the issuer node to host neither.

Live roster changes fail closed: every protected path requires `policyRosterCurrent()` (`capability.go:46-54`), which compares roster seq and digest with the policy's pins, so any accepted roster change makes capability, issuance, admission and protected send unavailable (`stale_heads`) until a policy bound to the new roster is installed, which runs `Check`. The roster-change hook also runs `Check` and publishes `profile_violation` in `run/ready.json`. Enforced tuples keep refusing matching ordinary messages; a collision can only over-block.

## 4. Provisioning lifecycle

### 4.1 Staging

`staging/delegation/` holds only node-signed pending caller requests (Section 6.1); the staged `.next` key is in `keys/`. It never holds a store, checkpoint or manifest. `init` verifies every staged file with the node key (failure refuses), lists the request digests in `begin`, then moves the files to `protected/caller-requests/`; a resumed `init` finishes moving listed files, and an unlisted staged file after `begin` refuses. Staging is outside `protected/`, so it cannot be confused with established state.

### 4.2 Manifest

`protected/provisioning.json` is an append-only list, each entry signed by the node key and chained by `prev` digest. Kinds: `begin` (profile, roles, policy-key fingerprint, staged request digests, intended stores), `store_created` (store, genesis head digest), `established`, `containment` and `containment_released` (Section 10.3), and `retired` (Section 9.3). Appends write `provisioning.json.next`, sync and rename. At open, a `.next` equal to the current file plus exactly one valid entry replaces it; any other `.next` is removed with a warning; an unverifiable current file refuses. The `begin` policy-key fingerprint is compared with `delegation_policy_key` at every start and `policy install`; a mismatch refuses (`policy_key_changed`).

### 4.3 Init and startup states

`a2a protected init --roles ...` holds `run/daemon.lock` and refuses while the daemon runs.

| Observed state | Meaning | `init` | Daemon start |
|---|---|---|---|
| No manifest, no protected artifact, delegation switches off (staging allowed) | never provisioned | writes `begin`, creates stores | ordinary |
| Manifest at `begin` | incomplete provisioning | resumes (below) | refuses `provisioning_incomplete` |
| `established` | established | refuses | role stores must open |
| latest entry `containment` | contained | refuses | Section 10.3 rules |
| `retired` | retired | refuses | ordinary; stores retained read-only |
| No manifest but any protected artifact or switch | lost lifecycle evidence | refuses `storage_integrity_failure` | refuses |
| Store recorded as `store_created` now missing | lost store | refuses | refuses |

Resumption: an intended store without `store_created` is created if absent; if present it is accepted only as a complete genesis (journal and checkpoint, exactly the genesis head for its kind, signed by this node key, nothing further) and then recorded. Anything else, such as only a journal or only a checkpoint, refuses. An empty policy store resumes with the audited install (Section 5.2). `established` follows only when every store is recorded and the genesis policy event is durable.

The startup check precedes any switch, so deleting `state/protection` and clearing switches while the manifest or a checkpoint remains is refused.

### 4.4 Clock

`init` with role `receiver` creates the clock floor file; `loadDelegationClock` no longer creates it (`delegationreceiver.go:164-166`). A missing clock store, or `delegation_clock_enabled` without a manifest, refuses start.

### 4.5 Limits and off-node anchors

A signed hash chain cannot prove that later entries did not exist. Restoring an older valid manifest with older stores and checkpoints, or losing everything, is locally undetectable. Detection is off-node: the checklist records the manifest digest after every entry, each audit export head and the policy seq. Before any destructive recovery, `init` or retirement, the operator compares `check --offline --json` with the checklist; a node behind it is treated as rolled back and contained (Section 10.3), never re-provisioned.

## 5. Administrative operations

### 5.1 Write-ahead events

Every administrative mutation on every role uses one pattern:

1. Under the operation's lock, build every event completely (deterministic `event_id`, `event_time`, `actor_kid`, `reason`, `detail_digest`); refuse if `audit.Head()` fails.
2. Write and sync a node-signed pending record `protected/admin-pending/<event_id>.json` with the canonical event bytes and a mutation locator.
3. Perform the mutation in idempotent steps.
4. Append each event unless its id exists. Existing events are compared by the digest of the canonical event bytes, never by `detail_digest` alone; a mismatch (for example another reason) is `ErrConflict`, appends `integrity_failure` and fails.
5. Remove the pending record.

Recovery, at daemon start or offline via `a2a protected recover --admin` (lock held): if the located mutation is present, the recorded bytes are appended (completing an event fixed before the mutation, not manufacturing one); if absent, the record is discarded and logged; if a multi-step operation is partially applied (Section 6.3), start refuses `admin_operation_incomplete` naming the command to rerun. A mutation with neither event nor pending record is `storage_integrity_failure`. An unwritable audit stream refuses start.

### 5.2 Policy installation

`delegationpolicy.Store.InstallAudited(audit, raw, reason)`:

- Event: `kind=policy_installation`, `event_time` = policy `issued_at`, `actor_kid` = node key, `policy_seq`, `detail_digest` = policy digest, `reason`; `event_id` is a UUIDv7 with millisecond field `issued_at` and other bits from SHA-256 of `delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<policy digest>`. The policy digest identifies the document; the event digest the complete event, including the reason.
- Before installing seq N+1, every installed seq must have its exact event (`VerifyPolicyChainAudit`); otherwise install refuses `predecessor_unaudited`, so an unaudited head cannot be superseded. Startup runs the same check in `loadDelegationPolicy` before `VerifiedHead()` (`capability.go:27-44`).

Fault points: after document write, after checkpoint publication, after event append before audit checkpoint, before pending removal.

| Case | Restart | Rerun of the command |
|---|---|---|
| Genesis (manifest `begin`) | always refuses `provisioning_incomplete`, even once the event is durable | `init` completes the event from the pending record, then writes `established` |
| Successor (manifest `established`) | completes the event from the pending record and starts; if the document is absent, discards the record | no-op with exactly one event |
| Same file, different reason | - | `ErrConflict` |

## 6. Caller registration (protocol design Section 2.4)

### 6.1 Request on S

`a2a protected caller request --agent A --rule RULE_ID --reason CODE` is offline: it holds `run/daemon.lock` and needs read access to `keys/node.ed25519`; no loopback path exists, so no bearer token can trigger it. It checks that A is hosted by S in the authenticated roster, creates `keys/delegation-caller-A.next.ed25519` (exclusive, 0600), and writes a node-signed pending request to `staging/delegation/` (never provisioned) or `protected/caller-requests/`. The challenge (32 random bytes, 15-minute expiry) binds domain, subject node, agent, public key, rule, challenge id and expiry; the caller key signs it under `delegation-caller-registration-v1` and the node key countersigns. `registration-request.json` holds public material only.

### 6.2 Approval on the policy workstation

`a2a protected caller approve --request F --roster R --roster-trust K --policy-key P` authenticates the roster, verifies countersignature, proof of possession and expiry, runs `Check`, displays subject, agent, operation and destination, and requires `--confirm <request digest>`. Under an exclusive lock on the workstation's append-only approval ledger it then:

1. If the challenge id is in the ledger with the same request digest, re-emits the stored approval bytes (recovery); with another digest, refuses `replay`.
2. Otherwise signs the approval and appends and syncs `{challenge_id, request_digest, approval_bytes}`: reservation and approval are one record.
3. Writes `caller-approval.json` atomically from that entry.

A crash before step 2 leaves no approval; after it, a rerun re-emits identical bytes. Concurrent approvals serialize on the lock. `policy sign --approvals DIR` refuses any `caller_key` without a ledger entry.

### 6.3 Activation on S

`a2a protected caller activate --approval F --reason CODE` runs offline after the policy naming the key is installed. It verifies the approval with the manifest's policy-key fingerprint, the pending request, the challenge expiry (first attempt only) and that the rule's `caller_key` equals the staged key. Steps, under Section 5.1:

1. Pending record with `caller_registration` (id from the challenge id, `detail_digest` = approval digest) and, if A has an active key, `key_rotation`.
2. Rename the old active key to `keys/retired/<fingerprint>.ed25519`, then `.next` to the active path.
3. Append the events; remove the pending record and the request.

A rerun with a pending record resumes at the first incomplete step, determined from the record and the key files. A rerun with the event present and no pending record is a replayed approval, refused `already_activated`.

Use requires activation: the sender selects the active key whose fingerprint equals the rule's `caller_key` and that has a `caller_registration` event with that approval digest, verified at startup; otherwise protected send is unavailable (`caller_key_not_activated`). A `.next` key is never loaded.

`caller remove --agent A --reason CODE` refuses while the installed policy names the key, then writes the pending record, moves the key to `keys/retired/`, and appends `caller_removal`.

### 6.4 Key access on I

One daemon process on I loads the issuer and status keys: a shared failure boundary in which compromise of the process or its OS account exposes both, as Section 10.3 assumes. The loaders refuse key files that are not regular, have more than one link, have group or other permission bits, or are not owned by the daemon user; `keys/` must be 0700. Process-level separation is not provided (Section 14).

## 7. Policy trust bootstrap and key separation

### 7.1 Pin before init

The policy key is generated offline and its fingerprint recorded in the checklist. On each node the operator sets `delegation_policy_key` with `delegation_policy_enabled` still false (inert) and runs `init --expect-policy-kid`, which parses the key, requires the fingerprint to match and records it in `begin`.

### 7.2 Authenticated roster

`roster.Hash` only computes a digest. `policy sign` and `caller approve` require `--roster-trust` and verify the roster as `a2a roster install` does. `init`, `policy install` and startup require the policy's `roster_seq` and `roster_digest` to equal the installed, authenticated roster. Placement: subject agent on `subject_node`, destination agent on `audience_node`, issuer, status and audience nodes present, plus Section 3.2.

### 7.3 Key separation

| Boundary | Comparison |
|---|---|
| Library `Policy.Validate` (`policy.go:342-356`) | issuer, caller and status keys pairwise distinct by purpose; issuer key differs from policy key. Nothing else. |
| `firstprofile.Check` on every ingress of Section 3.1, including on the node for externally signed policies | caller, issuer and status keys each differ from the policy key, from each other, from every node signing key and every enrolled agent key in the authenticated roster |
| `init`, `policy install`, `keygen` on the node | local issuer, status and caller files differ from `keys/node.ed25519`, every `keys/agent-*.ed25519` and each other; issuer and status files match the rule's public keys |

## 8. Protected send, status and retry

### 8.1 Identities

`ActionDigest` (`delegationsender.BuildAction`) binds the request id. The logical-operation digest identifies the same send under any id: SHA-256 of `delegation-logical-operation-v1\n`, the JCS action with `request_id` and `idempotency_key` set to the empty string, and `\n<rule_id>`. It covers `payload_digest` (the text), domain, principals, audience, destination, operation, message kind and the full `Parameters` (`action.go:40-67`).

### 8.2 Handler

`POST /local/v1/protected/send` takes `{rule_id, request_id, text, deadline_seconds}`; authorization is the operator bearer or an agent bearer whose scope equals `rule.subject_agent`.

1. Preconditions: policy current, rule enabled with `subject_node == node_id`, `Check` passes, caller key activated, OS clock synchronized (Section 9.6). Failure returns `refused`.
2. Build the action and both digests.
3. Lock the request id and the logical-operation digest.
4. Idempotency: a protected outbox row or intent matches if `Protected.ActionDigest` and `RuleID`, `Issuer`, `SubjectAgent`, `Operation`, `MessageKind`, `Peer`, `FromAgent`, `ToAgent` all match; it returns that state. Same request id with any other binding is 409 `request_conflict`. `PayloadHash` is never compared (`protectedoutbox.go:83`). A different request id with the same logical digest and a non-final intent returns `prior_attempt_unresolved`.
5. Append intent `{request_id, msg_id, rule_id, action_digest, logical_digest, subject_agent, state=preparing}` to the intent journal.
6. Request the challenge. On success, append `{state=requested, challenge_not_after}` before sending the issue request.
7. Issue (Section 8.3), prepare, and `PutOutDurable` the row under the reserved `msg_id`.
8. Append `state=queued`.

### 8.3 Pre-issuance eligibility and timing

The challenge handler (`delegationissuance.go:136`) gains the status eligibility that today only the issue path applies (`authority.go:219-224`): under `delegationAuthMu` and `statusAPIMu` it checks rule enabled, caller and issuer KID not revoked, and subject, represented and destination agents not disabled, and returns 403 `delegation_ineligible` without recording a challenge. `commitIssue` returns the same 403 when `CheckIssuance` fails before `delegationissuance.Issue`; after `Issue` commits, failures stay 503.

S classifies only what it observes: 403 at either stage and any challenge-stage failure (including the issuer's query-time check, `delegationissuance.go:125-127`) are `refused`; any other failure after the issue request is sent is `issuance_outcome_unknown`. An unauthenticated 403 can at worst mislabel a committed credential that S never received. That is safe: without an outbox row nothing can be transmitted, a same-id retry gets 409 (`issue.go:74-78`) and is reclassified unknown, and the logical-digest gate applies.

Timing: `Issue` takes `clock func() time.Time` (Section 9.6) and reads `t0` for the query, `t1` after the challenge, `t2` after the issue reply (today one `now` is used, `client.go:157,197`, while the issuer sets `NotBefore` at commit, `delegationissuance.go:316-329`). It accepts when `NotBefore <= t2 + 5s`, `t2 < NotAfter` and the bounds hold, and waits until `NotBefore` (at most 5 s, never past the deadline) before `Prepare`.

### 8.4 States, reconciliation and abandonment

| Intent state | Meaning | Next |
|---|---|---|
| `preparing` | no issue request sent | crash or failure: `refused`; same id may retry |
| `requested` | issue request may have been sent | reconcile |
| `queued` | outbox row exists | follows the row |
| `issuance_outcome_unknown` | no row; issuer may have committed | abandon after window |
| `admission_unresolved` | row reached `Expired` without receipt | late receipt or resolution |
| final: `accepted`, `rejected`, `undeliverable`, `refused`, `abandoned`, `resolved_not_admitted` | settled | new id allowed |

Reconciliation runs at startup before the send endpoint opens, and in-process whenever step 7 or 8 fails: a row under the reserved `msg_id` with matching `Protected.ActionDigest` makes the intent `queued` whatever its state, including `Expired`. Only without a row does `requested` become `issuance_outcome_unknown`. The row always takes precedence over abandonment.

`protected send --abandon REQUEST_ID --reason CODE` applies only to `issuance_outcome_unknown` after reconciliation. The issuer cannot commit after `challenge_not_after` (`commitIssue`), so any credential expires by `challenge_not_after + max_lifetime_seconds`. Abandonment requires a synchronized OS clock reading later than that plus 5 s skew plus 2 s uncertainty; an unsynchronized or failed reader refuses. It appends `send_resolution`.

`admission_unresolved` (from `Expired`) is not final: a receipt signed before the deadline still applies (`protectedanswer.go:102-115`). Without a receipt, `a2a protected admission attest --credential-ref X` on R issues a node-signed statement of whether R's admission store holds that credential, only once R's trusted time is past the credential `not_after` plus uncertainty, when no later admission is possible. `send --resolve REQUEST_ID --attestation F --reason CODE` verifies it with R's roster key and yields `resolved_not_admitted` or `accepted`. Outbox purge skips rows whose intent is non-final; intents are retained for the journal's life.

### 8.5 Protected status

`GET /local/v1/protected/status?msg_id=|request_id=` reads the outbox and intent journal directly, not `ordinaryOut` (`local.go:1217-1250`). Authorization: operator bearer, or agent scope equal to `Protected.SubjectAgent` or, for intent-only lookups, the intent's `subject_agent`. Unauthorized and unknown lookups return the same 404. Responses carry state, ids, digests, `credential_reference`, deadline and receipt digest, never envelope, text, credential, proof or receipt body. Mapping: verified `Accepted` is `accepted`, `Rejected` is `rejected`, `FailedUndelivered` is `undeliverable`, `Expired` is `admission_unresolved`.

## 9. Protection changes, role predicates and recovery

### 9.1 Apply with an expected predecessor

`GET /local/v1/protected/summary` returns the signed current protection change. `protection apply --in rules.json --expect-prev DIGEST --reason CODE` prints the effective-rule diff, requires `--confirm <diff digest>` and sends `{change, reason, expected_prev_digest}`, compared under `p.mu` before `applyProtectionChange`; rules outside the diff are carried unchanged. The 409 of `protectionapi.go:59-60` is split: predecessor mismatch or `ErrStaleRevision` is 409 `stale_predecessor`, `ErrConflict` 409 `revision_conflict`, `ErrSuccessor` 400 `invalid_successor`, audit `ErrConflict` 500 `integrity_failure`. No automatic retry; after a 409 the operator reviews a new diff.

### 9.2 Role predicates

| Predicate | S | I | R |
|---|---|---|---|
| Stores opened at start | manifest, admin audit, policy, intents | plus protection, status, issuance | plus protection, receiver audit, availability, admission, clock |
| Ready | policy current, caller key activated, OS clock synchronized | issuer and status loaded, protection audited, OS clock synchronized | receiver loaded, protection audited, clock reading accepted and synchronized |
| Retire allowed | no non-final intent, no pending record | protection head all-disabled and audited, no pending record | same as I |
| Switches cleared at retirement | policy | issuer, status, protection, policy | receiver, clock, protection, policy |

Protection state at start (I and R only; S never opens a protection store):

| Head | `protection_enabled` on | off |
|---|---|---|
| all-disabled, audited | start | start |
| observe or enforced, audited | start | refuse: downgrade first |
| unaudited (`VerifyHeadAudit` fails) or corrupt | refuse | refuse |
| manifest `containment` | Section 10.3 | refuse |

### 9.3 Rollback order

Optional emergency stop; `protection apply` to disabled on R and I (audited downgrade); stop daemons; clear the role's switches in one edit (clearing `protection_enabled` alone on R fails `config.go:263`); `a2a protected retire --reason CODE`, which checks the role's predicate and writes `retired`; start. Stores are never deleted.

### 9.4 Per-store recovery

| Store | Journal ahead of CP | Shorter | Conflicting at CP | Partial tail | Missing |
|---|---|---|---|---|---|
| Policy | every document re-verified with the policy key, CP republished (`checkpoint.go:288-316`) | `ErrStorageRollback` | `ErrStorageRollback` | unverifiable document: `ErrCorrupt` | refuse |
| Protection, issuance, availability | republish (`journal.go:358-364` and peers) | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Status | republish after verifying each node-signed entry (`journal.go:116-155`) | `ErrRollback` | `ErrRollback` | incomplete trailing line truncated | refuse |
| Admission | republish | `ErrRollback` | `ErrCorrupt` | torn tail truncated, missing newline restored (`store.go:561-590`) | refuse |
| Admin and receiver audit | republish | `ErrRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Clock floor | only seq = CP+1, authenticated by `.previous` (or the fixed genesis); a cleared pending flag without a new CP is restored (`storage.go:232-280`) | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |
| Intents (new) | as issuance | `ErrStorageRollback` | `ErrCorrupt` | `ErrCorrupt` | refuse |

A read-only `Inspect*` pass detects each republication first and writes a pending `storage_recovery` event (id from store, seq and head digest). Restoring journal and checkpoint together is undetectable locally (Section 4.5). Tests pin each cell.

### 9.5 Check

`check --offline` holds the lock and uses `Inspect*` functions that open files read-only and never advance a checkpoint, create or truncate; a journal ahead is `recovery_pending`, a pending record is `admin_pending`, a missing clock reading before first start is `expected_before_start`. Recovery happens only at start or via `protected recover --store NAME|--admin`. `check --live` evaluates the role predicate of Section 9.2. Readiness uses `run/ready.json`, `run/config_refusal.json` and exit code 78.

### 9.6 Clock assurance

`delegationClockSample` hard-codes `Synchronized: true` (`delegationreceiver.go:195-196`). It is replaced by an OS reader (Linux `adjtimex`): synchronized only when `STA_UNSYNC` is clear and `maxerror` is within the configured uncertainty (2000 ms on S and I). S uses it for issuance and abandonment, I for challenge and commit, R at every observation. Reader failure is a non-synchronized reading, never "no sample": `trustedDelegationTime` and `recheckDelegationTime` (`delegationreceiver.go:199-213`) must not fall back to `Current()` or the supplied fallback, so admission is refused; on S and I the operation is refused before any commit. Platforms without a reader cannot be initialized with any role.

## 10. Rotation and incident containment

### 10.1 Caller key

Request and approve a `.next` key (Section 6). Install the successor policy on I and R, then on S stop, `policy install`, `caller activate`, start. Between the I and S installs protected sends are refused (`stale_heads` or `caller_key_not_activated`), never sent with an unregistered key.

### 10.2 Issuer key

`keygen --purpose issuer --stage` creates `delegation-issuer.next.ed25519`. Emergency stop; install the successor everywhere; wait `max_lifetime_seconds`; offline `a2a protected issuer activate --reason CODE` on I (Section 5.1: pending `key_rotation`, retire old key, rename `.next`, append); clear the stop. `.next` is never loaded.

### 10.3 Containment of a compromised I

Because issuer and status keys share I's boundary (Section 6.4), containment assumes both are compromised and does not rely on I. `a2a protected contain --rule RULE_ID --reason CODE` runs offline on each node and appends a manifest `containment` entry plus an `integrity_failure` event. Transitions:

| Role | Config | Effect |
|---|---|---|
| R (first) | clear `delegation_receiver_enabled`; protection and clock stay | no protected admission; the enforced tuple keeps refusing ordinary messages |
| I | clear `delegation_issuer_enabled` and `delegation_status_enabled` | no challenge, issuance or status; avoids the disabled-rule startup refusal (`delegationissuance.go:50-52`) |
| S | none | protected send refused `contained` |

Then a policy successor disabling the rule is installed on all three. In containment, `Check` accepts an enforced tuple whose rule is disabled, and startup requires the receiver and issuer switches off. Evidence is preserved by `audit export` and copies; stores are never moved.

Leaving containment is an explicit reviewed decision: the rollback of Section 9.3 (downgrade on R and I, `contain --release` writing `containment_released`, `retire`), or a future reprovisioning design. Reprovisioning (new status key, chain continuation, revocation preservation, store replacement) is out of scope; `init` refuses a contained node, so no reset path exists.

## 11. Audit coverage and evidence

### 11.1 Coverage

Today issuer and status handlers use `n.audit`, which only warns (`net.go:275-279`). Every row uses Section 5.1. `event.go:128-150` gains `status_change` and `send_resolution` (subject group plus `detail_digest`).

| Mutation | Event | Node | Detail digest |
|---|---|---|---|
| Caller registration, removal | `caller_registration`, `caller_removal` | S | approval digest |
| Caller or issuer key rotation | `key_rotation` | S, I | new key fingerprint record |
| Credential issuance | `credential_issuance`, pending written before `Issue` | I | credential digest |
| Revoke credential id | `credential_revocation` | I | status entry digest |
| Revoke KID, disable agent, rule disable, rule re-enable | `status_change` | I | status entry digest |
| Policy installation | `policy_installation` | S, I, R | policy digest |
| Protection change or downgrade | existing `ApplyAudited` | I, R | change digest |
| Storage recovery | `storage_recovery` | any | recovered head |
| Containment, integrity failure | `integrity_failure` | any | manifest entry or failure record |
| Abandon, resolve | `send_resolution` | S | intent and attestation digest |
| Admission decisions | receiver audit stream | R | existing |

Status mutations take the pending record under `statusAPIMu` before the store call; a `RegisterCredential` failure after commit still appends `credential_issuance` and adds `integrity_failure` (`committed_unregistered`, fail-closed at status).

### 11.2 Retrieval, export and verification

`audit show --stream admin|receiver [filters] --json` prints events with seq and link. `audit export` writes the stored wire records from seq 1 through the checkpoint seq, the signed checkpoint verbatim, and a node-signed attestation under `delegation-audit-export-v1` binding node, stream, seq, link and time. Events are redacted by construction (`event.go:31-33`), so no bytes are removed and every link is recomputable (`stream.go:56-60`). `audit verify --export F --roster R --roster-trust K` runs anywhere without node data: it authenticates the roster, verifies both signatures, recomputes every digest and link and parses every event strictly. A modified byte, missing record or tail, or substituted checkpoint fails; an older valid export is detected only against checklist heads.

### 11.3 Redaction

Private keys, passphrases, bearer tokens, complete credentials, issuance challenges, status responses, raw envelopes and application text never appear in output, logs, arguments or API errors. The public registration request, proof and approval of Section 6 are intentionally transferred and written only to their named files, never to logs or diagnostics. Sentinel tests scan stderr, logs, API errors, `--json` output and peer transport errors.

## 12. Runbook outline

Published as `docs/protected-delegation-deployment.md`, with a checklist.

1. **Prepare.** Upgrade S, I and R with every delegation switch off.
2. **Pin and keys.** Set the policy pin (Section 7.1); `keygen` issuer and status keys on I; `caller request` on S (staging); `caller approve`; `policy sign --approvals`.
3. **Init.** `init --expect-policy-kid --roles ...` on each node (staged requests move into `protected/`); `caller activate` on S; `check --offline`; record manifest digests; enable only the role's switches with R's protection all-disabled.
4. **Start and probe.** Confirm `run/ready.json` and `check --live`. `a2a protected probe --rule RULE_ID` on S uses a loopback operator endpoint that builds a `CapabilityQuery` from the installed rule and calls `fetchDelegationCapability` (`capability.go:135-166`; existing exchange, no outbox row). Prerequisites: S has a current policy with the rule's `subject_node == S`; R has protection and policy loaded (`capability.go:60`). Results: `qualified` (verified, `required-fresh`, matching heads); `not_qualified` (verified, other state or heads, reported); `peer_unavailable` (unsigned error such as 503 `delegation_unavailable` or `stale_heads`); `unreachable`; `local_prerequisite_missing`. Here: `not_qualified`, `disabled`.
5. **Observe, enforce, verify.** `protection apply --expect-prev` to `observe`, then `required-fresh`, on I and R; probe reports `qualified`; run the slice 10 and 12 cases.
6. **Evidence.** Attach `audit export`, `check --json` and head digests from all nodes.

Emergency stop is `status rule --enabled=false` on I. Under an honest, synchronized authority a revocation committed before eligibility evaluation yields `refused`; a later one may race with admission within the bounds of protocol design Section 4.7. A dishonest authority is handled by Section 10.3.

## 13. Slices and acceptance tests

| # | Slice | Depends on |
|---|---|---|
| 1 | Offline tooling: keygen, `policy sign`/`verify`, roster trust, `firstprofile.Check`, key separation | none |
| 2 | Manifest, staging, `init`, startup states, clock auto-create removal, OS clock reader | 1 |
| 3 | Write-ahead admin operations, `recover --admin`, `InstallAudited` | 2 |
| 4 | Caller request, approval ledger, activation | 1, 3 |
| 5 | Role predicates, `retire`, `contain` | 2, 3 |
| 6 | `Inspect*`, `check`, summary, readiness | 2, 5 |
| 7 | `protection apply` with expected predecessor; endpoint `Check` | 3, 6 |
| 8 | Status and issuance audit, new kinds, `audit show`/`export`/`verify` | 3 |
| 9 | Issuance timing and pre-issuance eligibility | 2 |
| 10 | Protected send, intents, reconciliation, abandonment, resolution, status | 4, 8, 9 |
| 11 | Caller and issuer rotation | 4, 8, 10 |
| 12 | Probe, three-node loopback qualification, operator guide | all |

| Slice | Positive | Negative | Restart, fault, rollback |
|---|---|---|---|
| 1 | policy and successor verify | bounded, task, depth > 0, lifetime > 120, bad rule id, scope collision, unauthenticated roster; externally signed policy reusing a roster node or agent key or the policy key | n/a |
| 2 | each role provisions with staged requests | `init` on established node; lost manifest; artifacts outside staging; deleted store plus cleared switches; policy-key change | unrecorded genesis store accepted, non-genesis refused; manifest `.next` recovered or discarded; missing clock refuses |
| 3 | one event per install | audit unavailable; different reason conflicts; install over unaudited head | four fault points, genesis and successor separately; `recover --admin` when start fails |
| 4 | request, approve, activate | agent not on S; substituted key; expired challenge; replayed approval; concurrent approvals | crash after ledger append re-emits identical approval; crash after each activation step resumes |
| 5 | each role retires; contain each role | S retire with non-final intent; enforced with flag off | every state row; contained node refuses `init` |
| 6 | offline check leaves files byte-identical | sync loss or reader failure blocks R admission and S and I issuance, no fallback | journal ahead `recovery_pending`; S ready without protection store |
| 7 | revisions 2 and 3 audited | stale predecessor; fork; audit conflict 500; `required-fresh` on R without receiver | concurrent predecessor change; unrelated rules preserved |
| 8 | every matrix row; export verifies on another machine | status credential registration 403; tampered, omitted, truncated export; sentinels | crash after each mutation completes the event at restart |
| 9 | 50 ms and 1500 ms delays, issuer +800 ms | issuer +6 s is `refused`; revocation before challenge is `refused`, no challenge recorded; revocation between challenge and issue is `refused`, no issuance record | response loss after commit and +6 s step after commit are unknown; same id then gets 409; I holds one record |
| 10 | accepted; same id same `msg_id`; concurrent identical requests share one issuance | cross-agent status 404; new text same id 409; `prior_attempt_unresolved`; early or unsynchronized abandon | crash after row write reconciles to `queued`, transmits once; `requested` without row is unknown; expiry then late receipt is `accepted`; attestation resolution; purge keeps unresolved rows |
| 11 | rotations without failed sends after drain | `.next` never loaded; unmatched key | crash between install and activation keeps sends refused |
| 12 | literal runbook | probe `not_qualified`, `peer_unavailable`, `unreachable`; ordinary send refused under enforcement | containment; full rollback; default-off |

Default-off regression: with every delegation switch off and no manifest, ordinary transport, credential version 1 handling and revocation, the local API and the on-disk layout are unchanged, and no delegation store, staging directory or manifest is created.

## 14. Decisions and residual limits

Open-question verdicts 2, 3, 6, 7, 8, 9 and 10 are satisfied by Sections 7.1, 6, 5, 8.5, 3.1, 10 and 9.6. Residual limits accepted for the first deployment: co-located issuer and status keys share one process boundary (Section 6.4); local rollback of all state together is detectable only off-node (Section 4.5); reprovisioning after containment is deferred.

## 15. Changes since previous drafts

| Blocker | Resolution |
|---|---|
| First review 1 registration, 15 rotation | 6, 10 |
| 2 lost state, 13 rollback | 4, 9.2-9.4 |
| 3 timing, 6 idempotency, 7 outcomes, 8 revocation, 5 status | 8.1-8.5, 12 |
| 4 crash consistency, 12 audit | 5, 11 |
| 9 profile, 10 trust bootstrap, 11 check and clock, 14 conflicts | 3, 7, 9.5-9.6, 9.1 |
| C1 | Staging outside `protected/` accepted by `init` (4.1, 4.3); approval and replay reservation are one synced ledger record with idempotent re-emission (6.2) |
| C2 | Reserved `msg_id`, `requested` state, mandatory outbox reconciliation before classification, row precedence (8.2, 8.4); slice 10 test corrected |
| C3 | Challenge-stage eligibility and pre-commit 403; observable classification with safety argument; +6 s is `refused`; post-commit loss and skew cases (8.3, slice 9) |
| C4 | Manifest `containment` state with per-role transitions and profile exception; reprovisioning deferred, no reset path (10.3) |
| H1 | Full event digest vs policy digest, chain-wide predecessor verification, write-ahead event bytes, separate genesis and successor table (5.2) |
| H2 | Logical-operation digest (8.1); `admission_unresolved` not final, attestation resolution, purge exemption; abandonment from `challenge_not_after` with synchronized clock (8.4) |
| H3 | Status credential API disabled under profile; roster changes fail closed via head pins plus hook; full key separation on node install (3.1, 3.2, 7.3) |
| H4 | Activation transaction, replay vs resume, use only after `caller_registration` (6.3); key access and shared boundary (6.4) |
| H5 | Write-ahead events for every mutation incl. issuance, agent disable and rule re-enable; offline `recover --admin`; verifiable complete export (5.1, 11) |
| H6 | Role predicates, S has no protection store, OS clock on S and I, no fallback on reader failure (9.2, 9.6) |
| H7 | Standalone probe after init with prerequisites and four distinguished results (12) |
| M1 | Per-store recovery table (9.4) |
| M2 | Genesis acceptance for unrecorded stores, manifest `.next` publication, containment replaces quarantine, policy-key fingerprint check, prefix rollback limits (4) |
| M3 | Slice dependencies and acceptance rows updated (13) |
| Notes | Default-off regression (13); redaction permits public registration artifacts (11.3); reprovisioning deferred with containment-only path (10.3) |
