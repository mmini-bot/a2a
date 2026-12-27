# Stage 4.1 operator enablement for protected delegation

Status: design proposal, revision 2. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (cited as "the protocol design").

## 1. Problem, scope, goals, non-goals

Protected delegation is implemented but cannot be turned on: startup refuses missing stores, only the clock store is created automatically (`internal/daemon/delegationreceiver.go:158-189`), and the `Create*` APIs and the send path have no callers outside tests.

Goals: (G1) provision every role from files and the `a2a` binary without writing Go; (G2) send one protected `send.text` action, observe its outcome and retry safely; (G3) enforce the protocol design Section 9.3 boundary at every ingress; (G4) leave verifiable, redacted, integrity-protected evidence for every administrative action; (G5) never silently recreate security state.

Topology: S is the sender (subject node), I the issuer and status authority with distinct issuer and status keys, R the receiver with the clock enabled.

Non-goals: new peer listeners, endpoints or wire formats; bounded freshness, `send.task`, `send.reply`, relay, multi-rule issuers; rotation of the policy, node or status key (Section 10 defines containment instead). Config edits, file transfer and daemon restarts stay manual.

## 2. Artifact inventory and corrected facts

### 2.1 Configuration switches (`internal/config/config.go`)

| Switch | Load-time validation |
|---|---|
| `protection_enabled` | none; when false `loadProtection` (`internal/daemon/protection.go:49`) does not open the store |
| `delegation_policy_enabled`, `delegation_policy_key` | key parsed only when the switch is on |
| `delegation_status_enabled`, `delegation_status_rule_id` | rule id 1..128 bytes in ASCII `!`..`~` (`config.go:253`) |
| `delegation_issuer_enabled`, `delegation_issuer_rule_id` | same subset |
| `delegation_receiver_enabled` | requires `protection_enabled` and `delegation_policy_enabled` (`config.go:263`) |
| `delegation_clock_enabled`, `delegation_clock_uncertainty_ms` | 1..2000 ms; today a missing clock store is created (changed in Section 4.3) |

### 2.2 Durable artifacts

| Artifact | Path (CP is `protected/<name>.head`) | Roles |
|---|---|---|
| Provisioning manifest (new, Section 4) | `protected/provisioning.json` | S, I, R |
| Admin audit stream | `state/delegation-admin-audit` | S, I, R |
| Protection store | `state/protection` | I, R |
| Policy store (signed document chain) | `state/delegation-policy` | S, I, R |
| Status store (header pins status `Config`) | `state/delegation-status` | I |
| Issuance store | `state/delegation-issuance` | I |
| Receiver audit, availability, admission | `state/delegation-audit`, `-availability`, `-admission` | R |
| Clock store (floor file, not a journal) | `state/delegation-clock` | R |
| Issuer and status keys (plaintext PKCS8) | `keys/delegation-issuer.ed25519`, `keys/delegation-status.ed25519` | I |
| Caller key (new, 0600, staged `.next`) | `keys/delegation-caller-<agent>.ed25519` | S |

Receiver startup reports `stale policy or roster heads` when the policy does not match the roster.

## 3. First-deployment profile and scope

### 3.1 One validator at every ingress

A single pure function `firstprofile.Check(policy, roster, protection, nodeID)` is called by `policy sign`, `policy verify`, `init`, `policy install`, `caller approve`, `protection apply` (CLI side) and the daemon protection endpoint. The manifest records `profile: first`, and while it is set the daemon endpoint rejects failing changes, so externally signed artifacts cannot bypass the CLI. The library is wider than the profile: `delegationpolicy` accepts `bounded` for eligible operations (`policy.go:361-369`), and `delegationprotection` accepts `required-bounded`, task and reply tuples and any default state (`selector.go:43-56`). The profile requires:

- Policy rules: `operation=send.text`, `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`, `max_lifetime_seconds<=120`, `issuer==status_node`, `subject_agent==represented_agent`, and rule ids of 1..128 bytes within ASCII `!`..`~` so that they are valid in `delegation_*_rule_id`. The parser accepts a wider identity vocabulary.
- At most one enabled rule per issuer node.
- Protection changes: `default_state=disabled`; rules only for `send.text`/`msg.text` with states `disabled`, `observe` or `required-fresh`; every non-disabled tuple must match an enabled policy rule for which this node is the audience (R) or the issuer (I).

### 3.2 Actual selector scope

The selector tuple is `(operation, message_kind, represented_agent, destination_agent)` (`selector.go:25`); it names no subject node or subject agent. On R an enforced tuple applies to every inbound `msg.text` with matching `FromAgent` and `ToAgent` from any node, and on I to messages I receives under those names. `firstprofile.Check` therefore rejects a deployment unless, in the accepted roster, the represented agent name is hosted only by the subject node, the destination agent name only by the audience node, and the issuer node hosts neither. Roster changes can break this, so the check repeats at `policy install` and at every start (a readiness failure that keeps protected operations unavailable), and `check` reports it.

## 4. Provisioning lifecycle

### 4.1 Manifest

`protected/provisioning.json` is an append-only list of entries, each signed by the node key and chained by `prev` digest. Kinds: `begin` (profile, roles, policy-key fingerprint, intended stores), `store_created` (store and genesis head digest), `established` (all stores present, policy installed and audited), `retired` (Section 9) and `quarantine` (Section 10). The manifest digest after `established` is printed and must be recorded in the off-node deployment checklist.

### 4.2 Init and startup rules

`a2a protected init` holds `run/daemon.lock` and refuses while the daemon runs. It and the daemon classify the node as follows:

| Observed state | Meaning | `init` | Daemon start |
|---|---|---|---|
| No manifest, no `protected/` directory, no `state/protection` or `state/delegation-*`, every delegation switch off | never provisioned | writes `begin` and creates the stores | ordinary start |
| Manifest at `begin` | incomplete provisioning | creates only the listed stores that are missing and not yet recorded as `store_created`, then installs the policy | refuses: "protected provisioning incomplete" |
| Manifest `established` | established deployment | refuses | every listed store must open; missing means refuse |
| No manifest but any protected artifact or switch present | lost lifecycle evidence | refuses with `storage_integrity_failure` | refuses |
| Manifest names a store recorded as `store_created` that is now missing | lost store | refuses | refuses |

A store with only a journal or only a checkpoint is never completed by `init` ("Never reinitialize a lost store"). An empty policy store with a `begin` manifest is incomplete provisioning; `init` resumes with the audited install of Section 5.

The startup check runs before any switch is consulted. A node therefore cannot bypass it by deleting `state/protection` and clearing switches while the manifest or any checkpoint remains.

### 4.3 Clock store

`init --roles receiver` creates the clock floor file and `loadDelegationClock` no longer does (`delegationreceiver.go:164-166`). A missing clock store, or `delegation_clock_enabled` without a manifest, refuses start.

### 4.4 Limits

If the manifest, every checkpoint, every store and the switches are all lost, the node is locally indistinguishable from a fresh node. Only off-node evidence detects that case: the checklist manifest digest, the policy authority's record of provisioned nodes, and peers' audit referencing this node. The runbook requires comparing the checklist before any `init`. A node with a recorded manifest digest may be provisioned again only through the reviewed `--reprovision` path (Section 10).

## 5. Crash-consistent policy installation

`delegationpolicy.Store.InstallAudited(audit, raw, reason)` follows `ApplyAudited` (`delegationprotection/audit.go:215`): check audit health (`audit.Head()`) before mutating; verify the policy and the profile; `Install`; then append `policy_installation` (`detail_digest` = policy digest) unless an event with the same id and digest exists (sync only) or with a different digest (`ErrConflict`). Like `transitionEventID`, the event id is a UUIDv7 whose millisecond field is the policy `issued_at` and whose other bits come from SHA-256 of `delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<policy digest>`.

At restart, `VerifyPolicyHeadAudit` runs in `loadDelegationPolicy` before `VerifiedHead()` is used (`capability.go:27-44` does not check today). A head without its exact event refuses start; startup never manufactures events. The operator repairs by rerunning `policy install` with the same file: `Install` is a no-op for the current head and the event is appended. `init` uses the same function for the genesis policy and writes `established` only after the event is durable.

Fault injection at four points (after journal append, after checkpoint publication, after audit append before its checkpoint sync, before the manifest update) must show: restart refuses exactly while the event is absent, and a rerun completes with exactly one event.

## 6. Caller registration (protocol design Section 2.4)

Registration is an administrative workflow over files and the loopback API. It adds no peer endpoint.

1. **Request on S.** `a2a protected caller request --agent A --rule RULE_ID --reason CODE` runs under the daemon lock and requires the operator token (`run/api.token`); an agent token is refused, since a local bearer alone must not establish a caller key. It verifies that A is hosted by S in the accepted roster, generates `keys/delegation-caller-A.next.ed25519` (exclusive, 0600), and records a node-signed pending request in `protected/caller-requests/`. The challenge (32 random bytes, 15-minute expiry) binds domain, subject node and agent, proposed public key, intended rule, challenge id and expiry. The caller key signs it under context `delegation-caller-registration-v1` (proof of possession) and the node key countersigns. The output `registration-request.json` holds public material only.
2. **Approval on the policy workstation.** `a2a protected caller approve --request F --roster signed-roster.json --roster-trust KEYFILE --policy-key K` authenticates the roster (Section 7), verifies the node countersignature against S's roster key, the proof of possession and the expiry, checks key purpose (Section 7.3) and the profile, displays subject, represented agent, operation and destination, and requires `--confirm <request digest>`. It then writes `caller-approval.json`, signed by the policy key, and appends the challenge id to the workstation's approval ledger. A second approval of the same challenge id is refused. `policy sign --approvals DIR` refuses any `caller_key` that has no matching approval.
3. **Activation on S.** `a2a protected caller activate --approval F` runs with the daemon stopped. It verifies the approval against `delegation_policy_key`, checks that the challenge is unexpired and matches the pending request and that the installed policy names the key, renames `.next` to the active path, and appends `caller_registration` with an event id derived from the challenge id. An existing event with that id means a replay, which is refused. `caller remove --agent A --reason CODE` appends `caller_removal` and moves the key to `keys/retired/`. Removal is effective only after a policy successor drops the key.

The sender loads the caller key before `NewQuery`, which requires the private key. It selects the key file whose public key equals the rule's `caller_key`, and refuses if none matches.

## 7. Policy trust bootstrap and key separation

### 7.1 Pin before init

The policy key is generated offline, its fingerprint is recorded in the checklist, and the public key is distributed out of band. On each node the operator sets `delegation_policy_key` while `delegation_policy_enabled` stays false, which is inert because the key is parsed only when the switch is on, and then runs `init`. `init` parses the configured key itself, requires `--expect-policy-kid` to equal its fingerprint, and verifies the policy against it. The config fragment printed afterwards then enables only switches.

### 7.2 Authenticated roster

`roster.Hash` only computes a digest. `policy sign` and `caller approve` require `--roster-trust` (the coordinator key, and the mate key for two-signature rosters) and verify the roster with the same verification that `a2a roster install` uses. On every node, `init` and `policy install` also require the policy's `roster_seq` and `roster_digest` to equal the node's installed, already authenticated roster. Placement checks require the subject agent on `subject_node`, the destination agent on `audience_node`, the issuer, status and audience nodes in the roster, and the Section 3.2 scope rules.

### 7.3 Key separation: what is enforced where

| Boundary | Comparison |
|---|---|
| Library `Policy.Validate` (`policy.go:342-356`) | issuer, caller and status keys are pairwise distinct by purpose; issuer key differs from the policy key. Nothing else. |
| `policy sign`, `caller approve` (offline) | caller, issuer and status keys differ from the policy key and from every node signing key and agent key in the authenticated roster |
| `init`, `policy install`, `keygen` on the node | local issuer, status and caller key files differ from `keys/node.ed25519`, every `keys/agent-*.ed25519`, and each other; the issuer and status files match the rule's public keys |
| Policy keygen | none possible; it cannot see node key directories |

## 8. Protected send, status and retry

### 8.1 Handler

`POST /local/v1/protected/send` takes `{rule_id, request_id, text, deadline_seconds}`. Authorization is the operator bearer or an agent bearer whose scope equals `rule.subject_agent`. The handler:

1. Checks preconditions: the policy is current, the rule is enabled with `subject_node == node_id`, and the rule passes the profile. Otherwise it returns `refused` with reason `policy_stale` or `rule_not_enabled`.
2. Builds the canonical action with `delegationsender.BuildAction`. The action contains no timestamps, so the same `request_id` and text always yield the same `ActionDigest`.
3. Takes a per-`request_id` lock and, in the same critical section, a per-(rule, params digest) lock.
4. Looks up idempotency in the outbox and the new intent table (Section 8.3). A protected row matches if `Protected.ActionDigest` equals the computed digest and `RuleID`, `Issuer`, `SubjectAgent`, `Operation`, `MessageKind`, `Peer`, `FromAgent` and `ToAgent` all match the rule. A match returns that row's state. A row with the same `request_id` but any other binding returns 409 `request_conflict`. `PayloadHash` is never compared, because it covers credential and proof (`protectedoutbox.go:83`).
5. Writes a durable intent `{request_id, msg_id, rule_id, action_digest, params_digest, state=issuing, created_at}` before any network call.
6. Issues with the corrected client (Section 8.2), prepares the envelope (deadline at or before credential `not_after`; policy bytes pinned by a round-trip test) and enqueues it.
7. Marks the intent `queued` and returns `msg_id`, `request_id`, `envelope_digest`, `credential_reference` and the deadline.

The locks are held until the intent is durable and marked terminal or `queued`, so a concurrent identical request waits and then returns the same `msg_id` and state; two issuances for one action cannot start. Intents are cleared only after their outbox row is terminal.

### 8.2 Issuance timing correction

Today `issueDelegationCredential` passes one `now` (`delegationclient.go:217-229`) and `client.Issue` uses it for both exchanges. It rejects `now.Before(NotBefore)` (`client.go:197`), while the issuer sets `NotBefore` to its own issuance instant (`delegationissuance.go:316-329`). A successful issuance after a few milliseconds of latency can therefore be rejected after the issuer has committed it.

Correction: `Issue` takes `clock func() time.Time` (the sender's trusted time). It reads `t0` for query validation, `t1` after the challenge reply (challenge validity and request `CreatedAt`), and `t2` after the issue reply (response time and credential validity). The credential is accepted when `NotBefore <= t2 + 5s` (the bound already used for challenge `IssuedAt`), `t2 < NotAfter`, and the lifetime and policy bounds hold. If `NotBefore > t2`, the sender waits until its clock reaches `NotBefore` (at most 5 s and never past the deadline) before calling `Prepare`. Prepared envelopes therefore never predate the credential.

Test: a real-time integration test with separate sender and issuer clocks, a transport that adds 50 ms and 1500 ms delays, and the issuer 800 ms ahead must succeed. With the issuer 6 s ahead, the result must be classified `issuance_outcome_unknown`, never `refused`.

### 8.3 Outcome states

| State | When | Credential | Row | Operator guidance |
|---|---|---|---|---|
| `refused` | precondition failure, challenge refused, or local validation failure before the issue request is sent | none issued | none | fix the cause; the same `request_id` may be retried |
| `issuance_outcome_unknown` | failure or 503 after the issue request was sent; unverifiable response; crash while `issuing` | may be committed | none | reissue is impossible: a new challenge changes the request digest and the issuer returns `ErrConflict` (`issue.go:46-76`). Nothing was transmitted. After `max_lifetime_seconds` plus clock uncertainty, `protected send --abandon REQUEST_ID` marks the intent `abandoned`. |
| `committed_unregistered` (issuer) | `RegisterCredential` failed after commit (`delegationissuance.go:271-290`) | unknown to status | none | fails closed at fresh status; `check` on I reports it and `integrity_failure` is appended |
| `queued`, then `admission_not_confirmed` | deadline passed without a receipt | used | yes | never retry under a new id; late receipts still apply (`applyExpiredProtectedAnswer`) |

A new `request_id` for the same rule and `params_digest` is refused with `prior_attempt_unresolved` while an earlier intent is `issuing`, `issuance_outcome_unknown` or `queued`. It is allowed only after that intent is terminal or `abandoned`. A new id is therefore never advertised as universally safe.

### 8.4 Protected status

`GET /local/v1/protected/status?msg_id=|request_id=` reads the outbox and intent table directly. It does not use `ordinaryOut` (`local.go:1217-1250`), which excludes protected rows through `OrdinaryEnvelope` (`store.go:747-750`). Authorization uses the operator bearer or an agent scope equal to `Protected.SubjectAgent`. `FromAgent` is not used, because it is the represented agent. Unauthorized and unknown lookups return the same 404.

The response carries state, ids, rule, envelope and action digests, `credential_reference`, deadline, expiry and receipt digest; never the envelope, plaintext, credential, proof or receipt body. Terminal mapping:

| Outbox state | Reported state |
|---|---|
| `Accepted` with a verified `delegation.v1 <digest>` receipt | `accepted` |
| `Rejected` | `rejected` |
| `FailedUndelivered` (`protectedanswer.go:148`) | `undeliverable` |
| `Expired` | `admission_not_confirmed` |

`--wait` polls this endpoint.

## 9. Protection changes, rollback and readiness

### 9.1 Apply with an expected predecessor

`GET /local/v1/protected/summary` returns the signed current protection change bytes and digest, so the CLI can verify the node signature and build the successor. `protection apply --in rules.json --expect-prev DIGEST --reason CODE` prints the effective-rule diff, requires `--confirm <diff digest>`, and sends `{change, reason, expected_prev_digest}`. The endpoint compares `expected_prev_digest` with `p.digest` under `p.mu` before `applyProtectionChange`. The single 409 of `protectionapi.go:59-60` is split:

| Cause | Response | Meaning |
|---|---|---|
| predecessor mismatch, `ErrStaleRevision` | 409 `stale_predecessor` | ordinary concurrency |
| `ErrConflict` (same revision, different digest) | 409 `revision_conflict` | possible fork; investigate |
| `ErrSuccessor` after the predecessor matched | 400 `invalid_successor` | malformed change |
| `delegationadminaudit.ErrConflict` | 500 `integrity_failure` | appends `integrity_failure` when writable; protected admission stays fail-closed |

There is no automatic rebuild or retry. After any 409 the operator re-reads the summary and reviews a new diff.

### 9.2 Startup protection-state table

The sentinel opens the protection store read-only whenever the manifest exists, whether or not `protection_enabled` is set.

| Head state | `protection_enabled` on | `protection_enabled` off |
|---|---|---|
| absent, no manifest | refuse (provision first) | ordinary |
| all-disabled, audited | start | start |
| observe present, audited | start | refuse: downgrade to disabled first |
| enforced present, audited | start | refuse |
| unaudited head (`VerifyHeadAudit` fails) | refuse | refuse |
| partially missing or corrupt | refuse | refuse |
| manifest `retired` | refuse until re-provisioned | ordinary; stores retained, never reopened for writing |

### 9.3 Rollback order

After an optional emergency stop, `protection apply` to `disabled` on R and I (audited `protection_downgrade`), then stop the daemons. Clear switches in one edit per node, because validation applies to the final file and clearing `protection_enabled` alone on R fails `config.go:263`: on R the receiver, clock, protection and policy switches; on I the issuer, status, protection and policy switches; on S the policy switch. Run `a2a protected retire --reason CODE`, which requires an all-disabled audited head and writes `retired`, then start. Never delete stores.

### 9.4 Store-specific checkpoint expectations

- A valid journal ahead of its checkpoint is an interrupted publication, not a rollback. Policy recovery re-verifies every document with the policy key (`checkpoint.go:287-314`); journal stores and audit streams republish. The daemon or `protected recover` appends `storage_recovery` when this happens.
- A journal shorter than, or different from, its checkpoint is refused (`ErrStorageRollback`, or `ErrRollback` in admission, the audit streams and status; status refuses any disagreement).
- Restoring journal and checkpoint together is undetectable locally (Section 4.4).

Tests pin each store separately; there is no blanket "older checkpoint refused" expectation.

### 9.5 Check and readiness

- `check --offline` holds the lock and uses new `Inspect*` functions that open files read-only and never advance a checkpoint (as `delegationpolicy/checkpoint.go:288-314` does today), create or truncate. A journal ahead of its checkpoint is reported `recovery_pending`; a missing clock reading before first start is `expected_before_start`, not a failure. Recovery happens only at daemon start or via `protected recover --store NAME` under the lock.
- `check --live` uses the summary and requires an accepted clock reading, clock assurance `synchronized`, current heads and, on I, a reachable status store.
- Readiness uses the signals in `docs/operations.md`: `run/ready.json`, `run/config_refusal.json`, and exit code 78 on a refused start.

### 9.6 Ongoing clock assurance

`delegationClockSample` hard-codes `Synchronized: true` (`delegationreceiver.go:195-196`). It is replaced by an OS reader (Linux `adjtimex`): `Synchronized` only when `STA_UNSYNC` is clear and `maxerror` is within `delegation_clock_uncertainty_ms`, sampled at every observation, so lost synchronization blocks admission (protocol design Section 4). The summary reports `clock_assurance`. Platforms without a reader cannot enable the receiver under the first profile. Manual verification remains only a precondition.

## 10. Rotation and incident recovery

- **Caller key.** Run the Section 6 ceremony for a `.next` key. Install a policy successor naming it on S, I and R. The sender selects the key by fingerprint match with the installed rule, so it has no switch-over window. `caller activate` retires the old file and appends `key_rotation`.
- **Issuer key.** `keygen --purpose issuer --stage` creates `delegation-issuer.next.ed25519`. The daemon loads both and signs with the one matching the installed rule's `issuer_key`, so the policy successor is the activation point. Sequence: emergency stop, install everywhere, wait `max_lifetime_seconds`, clear the stop. The first start that activates the staged key appends `key_rotation`.
- **Compromised status signer.** It cannot enforce its own revocations, so containment does not depend on it. (1) On R, stop, clear `delegation_receiver_enabled` and start: protected admission becomes impossible while the enforced tuple keeps ordinary messages refused. (2) Install a policy successor disabling the rule, signed offline, on R, S and I. (3) Preserve evidence with `audit export` from I and R and copies of the status and issuance stores. (4) `protected quarantine --reason CODE` on I appends `integrity_failure`, writes `quarantine`, and moves the stores to `state/quarantine/<manifest digest>/`. (5) Reprovision only through `init --reprovision --previous-manifest DIGEST`, which requires a reviewed policy with a new status key and a new rule id or domain, and appends `storage_recovery` and `status_authority_reassignment`. Plain `init` never creates fresh stores over a recorded manifest.
- Policy-key and node-key rotation remain out of scope and block expansion.

## 11. Audit coverage and evidence

### 11.1 Coverage of protocol design Section 7.7

Every kind below exists in `delegationadminaudit/event.go:128-150`, but only protection changes write them; issuer and status handlers use `n.audit`, which merely warns on failure (`net.go:275-279`).

| Requirement | Durable record | Node | Status |
|---|---|---|---|
| Caller registration, removal | `caller_registration`, `caller_removal` | S | new (Section 6) |
| Credential issuance | `credential_issuance` (event id from the credential id), appended before the response is signed; append failure returns 503, which is `issuance_outcome_unknown` | I | new; replaces the best-effort line |
| Credential or caller revocation | `credential_revocation`; caller-kid and rule revocations as `caller_removal` with the revocation digest. Revocation commits first; restart refuses until a missing event is repaired by rerunning the identical revoke | I | new |
| Policy installation | `policy_installation` | S, I, R | new (Section 5) |
| Protection change, downgrade | existing `ApplyAudited` | I, R | exists |
| Key rotation | `key_rotation` | S, I | new (Section 10) |
| Status authority reassignment | `status_authority_reassignment` | I | new (reprovision only) |
| Storage recovery | `storage_recovery` | any | new (Section 9.4) |
| Integrity failures | `integrity_failure`, appended when the stream is writable; otherwise the refused start and `config_refusal.json` are the evidence | any | new |
| Admission decisions and reasons | receiver audit stream (`delegationaudit`) | R | exists |

### 11.2 Retrieval and verification

`a2a protected audit show --stream admin|receiver [--event-id|--kind|--msg-id|--credential-ref] --json` prints whitelisted fields, record sequence, record digest and chain link. `audit verify` recomputes the chain to the checkpoint and checks its signature against the node key in the roster. `audit export` writes the redacted chain so a third party can verify a specific decision, reason or downgrade; a head digest and count alone are not evidence.

### 11.3 Redaction

Private keys, passphrases, bearer tokens, complete credentials, caller proofs, challenges, status responses, raw envelopes and application text never appear in output, logs or arguments. Negative tests inject unique sentinel values into each secret and scan stderr, structured logs, API error bodies, `--json` output and errors returned by peer transports.

## 12. Runbook outline

Published as `docs/protected-delegation-deployment.md`, with a checklist.

1. **Prepare.** Upgrade S, I and R. `a2a protected probe --peer R` runs the existing authenticated capability exchange (`qualifyProtected`) and must show that disabled R does not qualify, without Go code or hand-built envelopes.
2. **Pin and keys.** Set the policy pin (Section 7.1), generate issuer and status keys on I, register the caller (Section 6), then `policy sign --approvals`.
3. **Init.** `init --expect-policy-kid` on each node; record manifest digests; `caller activate` on S; `check --offline` clean; apply the fragment.
4. **Start.** Confirm `run/ready.json` and run `check --live`.
5. **Observe, enforce, verify.** `protection apply --expect-prev` to `observe`, then `required-fresh`, on I and R; run the slice 10 and 12 cases.
6. **Evidence.** Attach `audit export` and `check --json` from all nodes to the checklist.

The emergency stop is `status rule --enabled=false` on I. Under an honest, synchronized status authority, a revocation committed before status evaluation of a fresh challenge prevents an active response. A revocation committed after evaluation may race with admission, bounded by the 5-second exchange deadline, the 10-second response lifetime and the recheck before commit (protocol design Section 4.7). Containment of a dishonest authority follows Section 10.

## 13. Slices and acceptance tests

| # | Slice | Depends on |
|---|---|---|
| 1 | Offline tooling: keygen, `policy sign` and `verify` with roster trust and `firstprofile.Check` | none |
| 2 | Provisioning lifecycle: manifest, `init`, startup rules, clock auto-create removal | 1 |
| 3 | Audited policy install (`InstallAudited`, restart verification) | 2 |
| 4 | Caller registration ceremony | 1, 3 |
| 5 | Sentinel state table, `retire`, `recover`, `quarantine` | 2, 3 |
| 6 | Non-mutating `Inspect*`, `check --offline` and `--live`, summary, clock assurance | 2 |
| 7 | `protection apply` with expected predecessor and split errors; endpoint profile check | 6 |
| 8 | Audit integration: issuance and revocation events, `audit show`, `verify`, `export` | 3 |
| 9 | Issuance timing fix in `delegationissuanceclient` | none |
| 10 | Protected send, intents, idempotency, protected status | 3, 9 |
| 11 | Staged caller and issuer rotation | 4, 8 |
| 12 | Three-node loopback qualification, probe, operator guide | all |

| Slice | Positive | Negative | Restart / fault / rollback |
|---|---|---|---|
| 1 | signed policy verifies; successor chain | bounded, task, depth > 0, lifetime > 120, rule id outside `!`..`~`, scope collision, unauthenticated roster; no key bytes in any output | n/a |
| 2 | fresh node provisions each role | `init` on established node; lost manifest with artifacts; deleted store plus cleared switches refuses | crash after each `store_created` resumes; clock missing refuses |
| 3 | install appends one event | audit unavailable refuses before mutation; different reason conflicts | the four Section 5 fault points: restart refuses while the event is absent; rerun leaves exactly one event |
| 4 | request, approve, activate | agent bearer; agent not on S; substituted key; expired challenge; replayed challenge; approval without confirm | restart keeps approval and event; sign without approval refused |
| 5 | audited all-disabled, flags cleared, starts | observe or enforced with flag off; unaudited head | every state-table row; full rollback order passes config validation |
| 6 | offline check leaves byte-identical files | stale roster; sync lost blocks admission | journal ahead reported `recovery_pending` and unchanged |
| 7 | revisions 2 and 3 audited | stale predecessor; same-revision fork; audit conflict is 500 | selector persists after restart |
| 8 | each matrix row produces its event; export verifies | issuance audit failure returns 503 and no response; redaction sentinels absent | revocation without event refuses start until rerun |
| 9 | 50 ms and 1500 ms delays, issuer +800 ms | issuer +6 s classified unknown | n/a |
| 10 | accepted; same `request_id` returns same `msg_id`; concurrent identical requests share one issuance | cross-agent status lookup is 404; new text with the same id is 409; `prior_attempt_unresolved`; revoke before issuance gives `refused` with no row; revoke after issuance and before status evaluation gives denied admission (`rejected`) | restart with intent `issuing` gives unknown; queued row delivers; expiry then a late receipt gives `accepted`; undeliverable maps correctly |
| 11 | caller and issuer rotation without failed sends after drain | unmatched key file refused | crash between install and activation |
| 12 | runbook run literally | probe reports disabled R; ordinary send refused under enforcement | containment procedure; full rollback |

## 14. Open-question decisions

The review verdicts are adopted with their conditions: questions 2, 3, 6, 7, 8, 9 and 10 are satisfied by Sections 7.1, 6, 5, 8.4, 3.1, 10 and 9.6 respectively.

## 15. Changes since the previous draft

| Blocker | Change |
|---|---|
| 1 Registration | Section 6 ceremony with proof of possession, replay guard and approval record; slice 4 |
| 2 Lost state | Section 4 manifest, state table, clock auto-create removed, limits; slice 2 |
| 3 Issuance timing | Section 8.2 fresh readings, bounded wait, delayed real-time test; slice 9 |
| 4 Crash consistency | Section 5 `InstallAudited`, deterministic event id, restart verification, fault points; slice 3 |
| 5 Status | Section 8.4 protected status with subject-agent authorization and redaction; slice 10 |
| 6 Idempotency | Section 8.1 action-digest comparison, binding checks, locks and intents |
| 7 Outcomes | Section 8.3 outcome states; new id gated by `prior_attempt_unresolved` |
| 8 Revocation | slice 10 split cases; Section 12 race qualification |
| 9 Profile scope | Section 3 validator at every ingress, selector scope rules |
| 10 Trust bootstrap | Section 7 pin before init, roster trust, placement, key-separation table |
| 11 Check and clock | Sections 9.5 and 9.6 offline and live checks, `Inspect*`, OS clock assurance |
| 12 Audit | Section 11 matrix, new events, retrieval and verification; slice 8 |
| 13 Rollback | Sections 9.2 to 9.4 state table, switch order, per-store expectations |
| 14 Conflicts | Section 9.1 expected predecessor, split errors, reviewed diff |
| 15 Rotation | Section 10 staged keys and independent containment; slice 11 |
