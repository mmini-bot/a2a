# Stage 4.1 operator enablement for protected delegation

Status: design proposal. No code in this document is implemented yet.

Companion to `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md` (the protocol design, cited below as "the protocol design").

## 1. Problem, scope, goals, non-goals

### 1.1 Problem

Protected delegation is implemented, but an operator cannot turn it on. Startup opens every durable store and refuses to start if one is missing, and only the clock store is created automatically. The other `Create*` APIs are called only from tests (for example `internal/daemon/delegationreceiver_test.go`). No command signs a policy or builds a protection change. The send path (`enqueueProtectedOutbox` in `internal/daemon/protectedoutbox.go`, `issueDelegationCredential` in `internal/daemon/delegationclient.go`) has no caller outside tests. There is no guide comparable to `docs/public-gateway-deployment.md`.

### 1.2 Scope and goals

- G1. An operator can create every artifact for each role from files and the `a2a` binary, without writing Go.
- G2. An agent or operator can send one protected `send.text` action through the existing issuance, outbox and direct-sync code.
- G3. The deployment covers exactly the first-deployment boundary of protocol design Section 9.3: `send.text` under `required-fresh` for explicitly selected node and agent relationships. `send.task` and `send.reply` are not enabled, bounded authorization stays off, and onward delegation is not allowed.
- G4. Every enablement, downgrade and rollback produces admin audit evidence and never prints secrets.

### 1.3 Non-goals and what stays manual

- No new network listeners, no new peer endpoints, and no new wire formats.
- Out of scope: bounded freshness, `send.task`, `send.reply`, relay, broadcast, multi-rule issuers, rotation of the policy key or the node signing key, and storage-loss recovery.
- Manual steps:
  - Editing `config.json` (the tool prints the fragment and verifies it).
  - Distributing the signed policy file between hosts.
  - Keeping the policy private key offline.
  - Confirming OS clock synchronization.
  - Stopping and starting the daemon.

## 2. Artifact inventory

All paths are relative to the node data directory. "CP" means the signed checkpoint under `protected/`. `config.Init` (`internal/config/config.go`) creates `keys`, `roster`, `state`, `blobs`, `log` and `run`, but not `protected/`.

### 2.1 Configuration switches (`internal/config/config.go`)

| Switch | Load-time validation | Startup effect |
|---|---|---|
| `protection_enabled` | none | `loadProtection` (`internal/daemon/protection.go`) opens the protection store; missing or invalid refuses start |
| `delegation_policy_enabled`, `delegation_policy_key` | key must be canonical ed25519 (`PolicyPublicKey`) | `loadDelegationPolicy` (`internal/daemon/capability.go`) refuses start on a missing store or empty head |
| `delegation_status_enabled`, `delegation_status_rule_id` | rule id 1..128 printable ASCII | `loadDelegationStatus` (`internal/daemon/delegationstatus.go`) requires protection, policy, the rule, a matching key, and a current roster |
| `delegation_issuer_enabled`, `delegation_issuer_rule_id` | same as status | `loadDelegationIssuance` (`internal/daemon/delegationissuance.go`) requires an enabled rule, the issuer key, a key distinct from the node key, and current heads |
| `delegation_receiver_enabled` | requires `protection_enabled` and `delegation_policy_enabled` | `loadDelegationReceiver` (`internal/daemon/delegationreceiver.go`) opens the audit, availability and admission stores |
| `delegation_clock_enabled`, `delegation_clock_uncertainty_ms` | 1..2000 ms when enabled | `loadDelegationClock` creates the clock store if missing |

### 2.2 Durable artifacts

| Artifact | Path | Roles | Library create API | Startup if missing |
|---|---|---|---|---|
| Node signing key | `keys/node.ed25519` | all | `a2a init` | refuse |
| Admin audit stream | `state/delegation-admin-audit`, CP `delegation-admin-audit.head` | any node with protection | `delegationadminaudit.Create` | starts while protection revision is 1; `POST /local/v1/delegation/protection` returns "storage unavailable" |
| Protection store | `state/protection`, CP `protection.head` | receiver, issuer, status | `delegationprotection.CreateStore(dir, cp, nodeKey, rev1)` | refuse |
| Policy store | `state/delegation-policy`, CP `delegation-policy.head` | all four, including sender | `delegationpolicy.CreateStore` then `Store.Install` | refuse ("missing delegation policy head") |
| Status store | `state/delegation-status`, CP `delegation-status.head` | status | `delegationstatus.CreateStore(..., Config{Domain, Issuer, RuleID, StatusNode, StatusKID})` | refuse |
| Status key | `keys/delegation-status.ed25519` (PKCS8, plaintext) | status when co-located with the issuer | none (`identity.LoadEd25519` reads it) | refuse |
| Issuance store | `state/delegation-issuance`, CP `delegation-issuance.head` | issuer | `delegationissuance.CreateStore` | refuse |
| Issuer key | `keys/delegation-issuer.ed25519` | issuer | none | refuse |
| Receiver audit stream | `state/delegation-audit`, CP `delegation-audit.head` | receiver | `delegationaudit.Create` | refuse |
| Availability store | `state/delegation-availability`, CP `delegation-availability.head` | receiver | `delegationavailability.CreateStore` | refuse |
| Admission store | `state/delegation-admission`, CP `delegation-admission.head` | receiver | `delegationadmission.Create(..., audit)` | refuse |
| Clock store | `state/delegation-clock`, CP `delegation-clock.head` | receiver | `delegationclock.Create` | created automatically if the clock switch is on; otherwise admission fails closed with `ErrNoReading` |
| Caller key | not defined | sender | none (`delegationsender.Request.Caller` is in-memory only) | not applicable |
| Envelope signer | `keys/agent-<id>.ed25519` | sender | `a2a agent keygen` | existing behavior |
| Policy private key | off-node | policy authority | none | not applicable |

No operator tool exists today for any row above except the node key, agent keys and roster installation. Every store checkpoint is signed by the node key and records its fingerprint (for example `delegationadmission/checkpoint.go`). The status journal header pins the whole status `Config` (`delegationstatus/journal.go`), so a changed status key or rule id makes `OpenStore` fail.

### 2.3 Stale artifacts

- **Roster change.** The policy pins `roster_seq` and `roster_digest`, and `policyRosterCurrent` compares them exactly.
  - While running, any roster change sends capability requests to `stale_heads` (503), stops issuance and admission, and stops the sender from offering protected rows (`protectedCandidates`).
  - On the next start, the status, issuer and receiver roles refuse start ("invalid or stale delegation heads").
  - Every roster change therefore needs a policy successor installed on every participating node.
- **Issuer node protection.** The issuer node must itself enforce the tuple. `validateIssueQuery` returns 503 unless its own selector resolves the tuple to an enforced state.
- **Issuer without status.** The issuer node must also run the status role for that rule. `handleDelegationIssue` returns 503 without a local status store.
- **One rule per issuer.** Each issuer node serves exactly one rule, because `delegation_issuer_rule_id` is a single value.
- **No policy installation event.** Nothing produces the `policy_installation` admin audit kind defined in `delegationadminaudit/event.go`. Today only protection changes are audited (`delegationprotection/audit.go`, `ApplyAudited`).

### 2.4 Topology for the first deployment

- Node S is the sender (subject node).
- Node I is the issuer and status authority, holding distinct issuer and status keys.
- Node R is the receiver, with the clock enabled.

Policy validation already requires the issuer to differ from the subject node (`delegationpolicy/policy.go`).

| Node | Switches on |
|---|---|
| S | `delegation_policy_enabled` (+ key) |
| I | `protection_enabled`, `delegation_policy_enabled`, `delegation_status_enabled`, `delegation_issuer_enabled` (same rule id) |
| R | `protection_enabled`, `delegation_policy_enabled`, `delegation_receiver_enabled`, `delegation_clock_enabled` |

## 3. Proposed operator tooling

### 3.1 Design rules

- New top-level group `a2a protected`. The existing `a2a delegation show|ledger` (`internal/cli/delegation.go`) is the unrelated data delegation ledger.
- Store-writing commands take `config.AcquireLock(run/daemon.lock)`, as `rosterInstall` does (`internal/cli/commands.go`), and refuse while the daemon runs. The daemon caches the policy and selector in memory, and `delegationstatus.Store` holds exclusive locks until `Close`.
- Private keys come only from files, with an optional `--passphrase-file` as in `a2a roster keygen`. They are never arguments, environment values, output or log content.
- `--json` on every command. Refusals exit non-zero with `ExitRejected`.
- Default-off is unchanged: no switch is turned on, and no command edits `config.json`.

### 3.2 Commands

**1. `a2a protected keygen --purpose policy|issuer|status|caller`**

- `--out FILE` for `policy`; `--data-dir` for the others.
- `policy` writes `--out` and supports `--passphrase-file`, reusing `identity.GenerateCoordinatorKey` or `GenerateCoordinatorKeyEncrypted`.
- `issuer` and `status` write `keys/delegation-issuer.ed25519` or `keys/delegation-status.ed25519` exclusively with mode 0600. They stay plaintext PKCS8 because `identity.LoadEd25519` is what the daemon reads.
- `caller --agent A` writes `keys/delegation-caller-<A>.ed25519`.
- The command refuses if the new key equals the node key or any agent key. It prints the canonical public key.
- Idempotency: an existing file is never overwritten.

**2. `a2a protected policy sign`**

- Arguments: `--key FILE [--passphrase-file F] --in rules.json --roster signed-roster.json [--prev signed-policy.json] --not-after RFC3339 --out policy.json`.
- Fills `seq`, `prev`, `roster_seq`, `roster_digest` (`roster.Hash`), `issued_at` and `key_id`. Signs with `delegationpolicy.Sign` and checks `delegationpolicy.CheckSuccessor` against `--prev`.
- The default `--profile first` refuses any rule that is not:
  - `operation=send.text`
  - `freshness=fresh`
  - `max_depth=0`
  - `max_lifetime_seconds <= 120`
  - an issuer equal to its status node
- Runs offline on the policy workstation and needs no data directory.

**3. `a2a protected policy verify --policy-key KEY --in policy.json [--roster FILE]`**

- Read-only. Prints the digest, sequence, roster binding and one line per rule.

**4. `a2a protected init --roles sender|issuer|receiver[,...] --policy policy.json --reason CODE`**

Runs with the daemon stopped and creates the stores in this order:

1. `protected/` directory (0700).
2. Admin audit stream (`delegationadminaudit.Create`).
3. Protection store, for the issuer and receiver roles. Revision 1 has `default_state=disabled` and `rules=[]`, is signed with the node key, and is created with `delegationprotection.CreateStore`.
4. Policy store (`CreateStore` then `Install`), followed by a `policy_installation` admin event whose `detail_digest` is the policy digest.
5. Issuer role: the status store (Config derived from the rule and `keys/delegation-status.ed25519`) and the issuance store.
6. Receiver role: the receiver audit stream, the availability store, the admission store, and the clock store.

Before creating anything, `init` checks the policy against the node:

- the policy verifies against `delegation_policy_key`
- the role matches the rules (for example, `rule.issuer == node_id` for the issuer role)
- the policy matches the current roster

Idempotency: a store with both journal and checkpoint is opened and reported `present`; a store with neither is created; a store with only one of them is refused with `storage_integrity_failure` ("Never reinitialize a lost store", `delegationprotection/journal.go`). A rerun after a partial failure completes the remaining stores.

`init` ends by printing the exact `config.json` fragment for the roles.

**5. `a2a protected policy install --in policy.json --reason CODE`**

- Runs with the daemon stopped and installs a successor policy with `Store.Install`.
- Appends `policy_installation`. Installing the current head again is a no-op success, as the library already behaves.
- Used after every roster change.

**6. `a2a protected protection apply --in protection-rules.json --reason CODE`**

- Runs with the daemon running.
- Reads the current head from a new read-only endpoint (Section 3.3), builds revision N+1 with `prev_digest`, and signs it with the node key (`delegationprotection.Sign`).
- Submits it to the existing `POST /local/v1/delegation/protection` using the operator bearer `run/api.token`.
- Prints the revision, the digest, and whether the change was a downgrade.
- Conflict (409) means another change won; re-read and retry.

**7. `a2a protected check [--json]`**

- Read-only.
- Reports switches against stores, policy against roster currency, key file modes, key distinctness, the issuer and status rule match, the protection head and its enforced tuples, the clock reading, and the admin and receiver audit heads (count and last digest).
- Uses the daemon endpoint when the daemon is running, and opens the stores under the daemon lock otherwise.
- Also exposed as an `a2a doctor` section.

**8. `a2a protected status summary|revoke|rule`**

- Thin wrappers over the existing `/local/v1/delegation/status*` routes (`internal/daemon/delegationstatusapi.go`).

**9. `a2a protected send`**

- See Section 4.

### 3.3 New local API surface

All routes are on the existing loopback API:

- `GET /local/v1/protected/summary` is operator-only. It returns heads, digests, revisions, counts and flags, and no documents.
- `POST /local/v1/protected/send` is described in Section 4.

Protection changes and status administration reuse the existing routes.

## 4. Protected send entry point

### 4.1 Request

`a2a protected send --as SUBJECT_AGENT --rule RULE_ID --text-file F [--request-id UUIDv7] [--wait]` posts to `POST /local/v1/protected/send` with:

```
{"rule_id": "...", "request_id": "<uuidv7>", "text": "...", "deadline_seconds": 60}
```

- Authorization: a bearer scoped to `rule.subject_agent`, or the operator. Any other agent scope is refused with `agent_scope`.
- The rule supplies the destination node, destination agent, represented agent and operation, so the caller cannot widen scope.
- The CLI generates `request_id` once and prints it before posting, so a retry can reuse it.

### 4.2 Daemon handler steps

The handler wraps existing unexported functions:

1. **Precondition.** Require `n.delegationPolicy != nil`, `policyRosterCurrent()`, an enabled rule with `subject_node == node_id`, `operation == send.text` and `freshness == fresh`. Otherwise return `delegation_unavailable` with the specific reason (`policy_stale`, `rule_not_enabled`).
2. **Idempotency lookup.** Call `n.st.FindOutByIdem(request_id)`. A protected row with the same payload hash and tuple returns that row's `msg_id` and state without new issuance. Any other row returns 409 `request_conflict`.
3. **Build the action.** Use `delegationsender.BuildAction` with text v1 parameters.
4. **Issue the credential.**
   - Call `delegationissuanceclient.NewQuery`, then `issueDelegationCredential(ctx, rule.issuer, ...)`. That wraps `client.Issue` over the existing authenticated peer transport (`issueTransport`), including the challenge step.
   - Load the caller key from `keys/delegation-caller-<agent>.ed25519` for this call only and zero it afterwards.
5. **Prepare the envelope.** Call `delegationsender.Prepare` with:
   - the policy raw bytes, obtained by `jcs.Marshal` of the verified head (the exact form `delegationpolicy.Sign` emits; a test must pin this round trip)
   - the recipient X25519 key from the roster
   - the envelope signer selected by the existing agent-key rules
   - `Trusted` from `admissionQueryTime`
   - a deadline at or before the credential's `not_after`
6. **Enqueue.** Call `enqueueProtectedOutbox`, which validates every binding, writes one row with `RequirePath`, and wakes the peer.
7. **Respond.** Return `msg_id`, `request_id`, `envelope_digest`, `credential_reference` (`delegationaudit.CredentialReference`), `state=queued` and the deadline.

### 4.3 Delivery and how failures surface

- Delivery is direct sync only. `protectedCandidates` and `qualifyProtected` perform the authenticated capability exchange. `applyDirectAnswer` (`internal/daemon/protectedanswer.go`) accepts only a receiver-signed `accepted` receipt whose `detail` is `delegation.v1 <envelope_digest>`.
- Terminal states appear through the existing `a2a status <msg-id>`. With `--wait`, the CLI polls it until a terminal state or the deadline:

| Surface | Meaning |
|---|---|
| 503 `issuer_unavailable`, 400/409 `issuance_refused` | No credential was issued and nothing was queued. Retrying the same `request_id` is safe. |
| `queued` after the deadline -> `expired` | No admission receipt was received. Reported as "admission not confirmed", never as "not delivered". A late signed receipt is still applied (`applyExpiredProtectedAnswer`). |
| `rejected` | Terminal refusal by the receiver. |
| `accepted` | Durable admission with a verified receipt. |

- No ordinary fallback ever happens. `errProtectedOutbox` is terminal for the prepared document.
- A crash between issuance and enqueue leaves no row, so nothing was transmitted. A retry with the same `request_id` gets an issuance answer or a 409 from `delegationissuance.Issue`. After a 409, a new `request_id` is safe.

## 5. Runbook outline

The operator guide will be published as `docs/protected-delegation-deployment.md` with a checklist file, following the public gateway documents.

1. **Prepare.**
   - Upgrade all three nodes.
   - Check that R rejects `delegation.protected` while disabled (protocol design 7.3; existing qualification tests in `internal/daemon/step11_qualify_test.go`).
   - Confirm OS time synchronization on R.
2. **Keys.**
   - On the policy workstation, run `keygen --purpose policy` with a passphrase.
   - On I, run `keygen --purpose issuer` and `keygen --purpose status`.
   - On S, run `keygen --purpose caller --agent A`.
   - Expected output: public keys only.
3. **Policy.**
   - Write a one-rule `rules.json`.
   - Run `policy sign` against the current signed roster, then `policy verify`.
   - Copy `policy.json` to S, I and R.
4. **Init.**
   - On each node, with the daemon stopped, run `protected init` with its roles.
   - Expected output: each store reported as `created`, and the config fragment.
   - Apply the fragment by hand.
   - Run `protected check`. It must report no failures.
5. **Start** each daemon and confirm that startup logs show no `cfgErr`.
6. **Observe.**
   - Run `protection apply` on R and I to move the tuple to `observe` (revision 2).
   - Send ordinary text from S to R and confirm that "protected observation" log lines appear.
7. **Enforce.**
   - Run `protection apply` to set the tuple to `required-fresh` (revision 3) on I and R.
   - Run `check` and confirm the enforced tuple appears.
8. **Verify.**
   - A positive `protected send --wait` from S returns `accepted`.
   - An ordinary `a2a send` for the same tuple is refused (`protected_required`).
   - A second agent's bearer is refused.
   - After `status revoke` of the rule's caller kid, a new send is `rejected`.
9. **Evidence.** Record the outputs of `check --json` from all nodes: the admin audit head, the receiver audit head and count, and the status summary.

### 5.1 Disablement and rollback

- **Emergency stop** (does not weaken anything): `a2a protected status rule --enabled=false` on I. Every fresh admission then fails closed.
- **Planned disable:** `protection apply` that sets the tuple to `disabled` or `observe`. This records a `protection_downgrade` admin event (`ApplyAudited`).
- **Full rollback**, only after the planned disable:
  1. Stop the daemon.
  2. Clear the switches.
  3. Start the daemon.
  4. Keep all stores. Never delete them, because re-creation would hide rollback.

Today, clearing `protection_enabled` skips loading the protection store completely (`loadProtection`), so an unaudited config edit can silently remove enforcement. Slice 3 closes this gap (Section 7).

### 5.2 Evidence and redaction

- **Required evidence:**
  - admin audit events: `policy_installation`, `protection_state_change`, `protection_downgrade`
  - receiver admission audit events with `decision` and `reason`
  - the status summary
- **Never print, log, or accept as an argument:**
  - private keys or passphrases
  - bearer tokens
  - complete credentials, caller proofs, issuance challenges, or status responses
  - raw protected envelopes
  - application text

  This list matches protocol design 7.7. `send` echoes digests and references only, and the text is read from a file.

## 6. Security and failure constraints

- No new listener or peer route. The tooling uses files, the existing loopback API, and the existing peer exchanges.
- Default-off is preserved. Every switch is opt-in, no command edits config, and an unused binary behaves exactly as before.
- Fail closed:
  - any store integrity error, stale head, missing clock reading or audit failure leaves protected operations unavailable
  - the tool never runs `Create` over a partial store
  - `send` never falls back to an ordinary message
- Key separation: the tool refuses key reuse across the node, agent, caller, issuer, status and policy keys. Policy validation already refuses cross-purpose reuse within a policy.
- Protection changes are signed by the node key, and successors must keep the same `key_id` (`CheckSuccessor`). A local compromise of the node key can therefore downgrade protection. Admin audit makes this detectable but does not prevent it, which matches the accepted risk in protocol design 6.8.
- The daemon marks clock samples `Synchronized: true` with the configured uncertainty (`delegationClockSample`). The operator is asserting synchronization, so the runbook must verify it.
- Key rotation: caller and issuer keys rotate through a policy successor naming the new key, installed on all nodes before the issuer key file is replaced. Status keys cannot rotate in place (the journal header pins `StatusKID`). The policy key is a single pin with no successor, and the node key signs every checkpoint. These three are out of scope and block expansion (Section 8).

## 7. Slices

| # | Slice | Depends on | Parallel |
|---|---|---|---|
| 1 | `keygen`, `policy sign`, `policy verify` (pure, offline) | none | yes |
| 2 | `protected init` and `policy install`, with `policy_installation` events | none (tests generate keys) | yes |
| 3 | Startup sentinel: refuse start if `state/protection` exists with an enforced head while `protection_enabled` is false, unless an audited downgrade to all-disabled is the head | none | yes |
| 4 | `GET /local/v1/protected/summary` and `protected check`, plus doctor section | 2 | after 2 |
| 5 | `protection apply` CLI | 4 (head read) | after 4 |
| 6 | `status summary|revoke|rule` CLI wrappers | none | yes |
| 7 | `POST /local/v1/protected/send` and CLI | none for unit tests; 2 for end-to-end | yes |
| 8 | Three-node loopback qualification and operator guide | all | last |

Acceptance tests:

| Slice | Positive | Negative | Restart / rollback |
|---|---|---|---|
| 1 | signed policy verifies; successor chain holds | first profile refuses `send.task`, bounded, lifetime > 120 s, depth > 0; wrong `--prev`; no key bytes on stdout or stderr | not applicable |
| 2 | daemon starts per role after `init` | refuses while daemon runs; roster mismatch; journal without checkpoint | rerun reports `present`; crash after each store completes on rerun; restored older checkpoint refused |
| 3 | audited all-disabled head, then cleared flag, starts | cleared flag with enforced head refuses start | not applicable |
| 4 | output holds digests only | stale roster and missing clock reported | not applicable |
| 5 | revisions 2 and 3 applied and audited | concurrent change gives 409; invalid reason | selector persists; downgrade event present |
| 6 | revoked caller kid gives `rejected` | non-operator bearer refused | not applicable |
| 7 | `accepted` with verified receipt; same `request_id` returns same `msg_id` | wrong bearer; unknown rule; stale policy, no issuance; issuer down, no row; receiver `disabled` gives `expired` with no fallback; same `request_id` with new text gives 409 | queued row survives restart and delivers |
| 8 | protocol design 8.2 to 8.8 end to end; Section 5 runbook run literally | unsupported receiver excluded | disablement and rollback |

## 8. Open questions

1. **Command namespace.** Should the commands be `a2a protected` or more `a2a delegation` subcommands? Recommendation: `a2a protected`, so they stay separate from the data delegation ledger.
2. **Config editing.** Should the tool edit `config.json`? Recommendation: no. Print the fragment and verify it with `check`. Config stays written once by `a2a init`, with manual edits.
3. **Caller key storage.** Recommendation: a per-agent file on S for the first deployment, documenting the residual risk in protocol design 9.2 (independent caller authorization). A separate signing environment can come later.
4. **Genesis protection.** Recommendation: revision 1 is always all-disabled, so every enabling transition goes through the audited `ApplyAudited` path and `VerifyHeadAudit` needs no change.
5. **Co-locating issuer and status on the receiver.** Recommendation: use the three-node topology until a test proves the receiver's status query path works when the status node is itself.
6. **Runtime policy install.** Recommendation: no. Install offline and restart, because roster changes already require coordinated maintenance.
7. **Synchronous send.** Should send wait for the outcome? Recommendation: asynchronous API, with the CLI `--wait` polling `a2a status`.
8. **Multiple relationships per issuer.** Recommendation: accept one rule per issuer node now. Multi-rule issuance is a separate change to `delegation_issuer_rule_id`.
9. **Status, policy and node key rotation.** Recommendation: block expansion beyond the first deployment until each has a reviewed design. For now, keep the policy key offline and encrypted, and treat a status key compromise as revoke all, then new domain and fresh stores.
10. **Clock assurance.** Recommendation: runbook verification now, plus a later slice that reads the OS synchronization state and refuses `Synchronized: true` when it is unknown.
