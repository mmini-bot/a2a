# Protected delegation deployment guide

This guide is the operator runbook for Stage 4.1 protected delegation on the
three-node topology of the design: S (sender and subject node), I (issuer and
status authority), and R (receiver with the durable clock). It follows the
implemented command-line interface literally. Replace the angle-bracket names
with the values for the deployment. Every administrative reason argument uses
the reason alphabet `[a-z0-9_]{1,64}`.

The deployment is default-off. With every delegation and protection switch off
and no `protected/provisioning.json`, the node runs ordinary transport,
credential version 1, revocation and the local API exactly as before, and
creates no protected artifact.

Protected delegation needs an OS clock reader on S, I and R. Linux uses
`adjtimex`, macOS uses `ntp_adjtime`, and Windows uses `w32tm /query /status`.
All apply fail-closed rules, accepting a sample only when the clock is
synchronized and the reported error bound is within the configured
uncertainty. Linux and macOS require `STA_UNSYNC` clear and check `maxerror`
(in microseconds from `ntp_adjtime` on macOS). Windows runs `w32tm.exe
/query /status` directly without a shell under a 5-second timeout; both the
availability check and execution use `w32tm.exe`, and the `w32time` service
must be running and synchronized. The Windows reader accepts only strict
English output with unique recognized labels, maps Leap Indicator 3 to
`STA_UNSYNC`, requires Stratum 1..15 and a nonempty external Source (it
refuses local or free-running clocks such as `Local CMOS Clock` and
`Free-running System Clock`, case-insensitive), and computes the error bound
as the RFC 5905 synchronization distance, Root Dispersion plus half of Root
Delay, not Root Dispersion alone. Root Delay and Root Dispersion are unsigned
decimal seconds (`digits[.digits]`) converted to durations with fractional
nanoseconds rounded up and checked for overflow, so the bound is never
understated. The `w32time` service must be running and synchronized and
`w32tm.exe` must be available on PATH. A non-English, unknown, duplicate,
mixed-locale or extra line, signed Leap Indicator, empty line other than one
trailing newline, missing field, non-decimal, negative, non-finite or
overflowing value, command failure, timeout or nonzero exit is
unsynchronized, with no fallback. A reader failure (including a nonzero Darwin
`ntp_adjtime` return) is unsynchronized with no fallback. Platforms without an
OS clock reader cannot initialize or check protected delegation.

## 1. Upgrade with switches off

1. Back up each data directory, its roster history and its keys, and keep the
   backup off the host.
2. Install the new `a2a` binary on S, I and R.
3. Leave `delegation_policy_enabled`, `delegation_status_enabled`,
   `delegation_issuer_enabled`, `delegation_receiver_enabled`,
   `delegation_clock_enabled` and `protection_enabled` false or absent in each
   `config.json`. Do not create `protected/`, `state/protection`,
   `state/delegation-*`, `keys/delegation-*` or `staging/delegation/`.
4. Restart each daemon and verify ordinary operation. No protected artifact is
   created and each node reports mode `unprovisioned` in
   `a2a protected check --live --data-dir <DIR> --json`.

## 2. Pin the policy key, generate issuer/status keys, request and approve the caller, sign the policy

On the offline policy workstation:

1. Generate the policy signing key and record its fingerprint as the checklist
   policy key (`PINNED_POLICY_KID`):

       a2a protected keygen --purpose policy --dir <WORKSTATION_DIR>

   The public key is `<sign_key>` from the command output. Set
   `delegation_policy_key` to that `ed25519:<hex>` value in the `config.json`
   of S, I and R while all switches remain off.
2. Stop the daemon on I (`a2a stop --data-dir <I_DATA_DIR>`). Key generation
   in a node data directory holds `run/daemon.lock`, so the daemon must be
   stopped; leave I stopped through `protected init` in section 3. On I,
   generate the active issuer key and the status key:

       a2a protected keygen --purpose issuer --dir <I_DATA_DIR>/keys
       a2a protected keygen --purpose status --dir <I_DATA_DIR>/keys

   Record the `sign_key` values (`ed25519:<hex>`) printed by each command.
   Policy rules carry those public signing keys in `issuer_key` and
   `status_key`, not their fingerprints.

3. Stop the daemon on S (`a2a stop --data-dir <S_DATA_DIR>`); leave it stopped
   through `protected init` and `caller activate` in section 3. On S, request
   the caller key. This writes the staged `.next` caller key and a node-signed
   staged request (`protected caller request` holds `run/daemon.lock`):

       a2a protected caller request --agent <AGENT> --rule <RULE_ID> \
         --reason register --data-dir <S_DATA_DIR> --json

   Record `caller_key`, `caller_fingerprint`, `request_digest` and
   `request_path`.
4. On the policy workstation, write the unsigned candidate policy JSON naming
   the policy domain, roster pins, issuer node I, issuer public signing key,
   status node I, status public signing key, subject node S, subject agent,
   caller key, represented agent,
   audience node R, destination agent, `operation=send.text`,
   `message_kind=msg.text`, `freshness=fresh`, `max_depth=0`,
   `max_lifetime_seconds=60`, and the single enabled rule. Canonicalize it:

       a2a protected policy candidate --in <candidate.json> --out <candidate.canonical.json>

5. Approve the candidate against the staged request. The first invocation
   prints `approval_digest` without writing an approval; rerun with that digest
   as `--confirm`:

       a2a protected caller approve --request <request_path> \
         --candidate <candidate.canonical.json> --roster <ROSTER_JSON> \
         --roster-trust <ROSTER_TRUST_JSON> --policy-key <policy-key.ed25519> \
         --data-dir <POLICY_WORK_DIR>

       a2a protected caller approve --request <request_path> \
         --candidate <candidate.canonical.json> --roster <ROSTER_JSON> \
         --roster-trust <ROSTER_TRUST_JSON> --policy-key <policy-key.ed25519> \
         --data-dir <POLICY_WORK_DIR> --confirm <approval_digest>

   Copy the printed approval file (`approval_path`) into an approvals directory
   and keep the approval ledger written under the work directory's `protected/`
   directory with the checklist evidence.

6. Sign the genesis policy. The approval must be in the approvals directory and
   must be covered by the ledger:

       a2a protected policy sign --in <candidate.canonical.json> \
         --key <policy-key.ed25519> --roster <ROSTER_JSON> \
         --roster-trust <ROSTER_TRUST_JSON> --approvals <APPROVALS_DIR> \
         --data-dir <POLICY_WORK_DIR> --out <policy.json>

   For a successor policy, add `--prev <previous-signed-policy.json>`. An issuer
   rotation successor uses `--prev` and an empty approvals directory when the
   predecessor's approval in the ledger covers the unchanged scope; no new
   approval is needed. Verify the signed policy with
   `a2a protected policy verify --in <policy.json> --policy-key <policy-key> --roster <ROSTER_JSON> --roster-trust <ROSTER_TRUST_JSON>`.

## 3. Initialize each node, activate the caller, run the offline check, turn switches on

1. Stop the daemon on R too (`a2a stop --data-dir <R_DATA_DIR>`). All three
   daemons stay stopped here because `protected init`, `caller activate` and
   `check --offline` hold `run/daemon.lock`. On S, I and R run `protected init`
   with the role and the recorded policy key fingerprint. `init` records the
   returned entry digests in the off-node checklist:

       a2a protected init --roles sender --expect-policy-kid <PINNED_POLICY_KID> \
         --policy <policy.json> --data-dir <S_DATA_DIR> --json
       a2a protected init --roles issuer --expect-policy-kid <PINNED_POLICY_KID> \
         --policy <policy.json> --data-dir <I_DATA_DIR> --json
       a2a protected init --roles receiver --expect-policy-kid <PINNED_POLICY_KID> \
         --policy <policy.json> --data-dir <R_DATA_DIR> --json

   Record the `begin`, `store_created` and `established` entry digests from each
   `--json` output in the checklist.
2. With S still stopped, activate the approved caller key (`caller activate`
   holds the daemon lock):

       a2a protected caller activate --approval <approval.json> \
         --reason register --data-dir <S_DATA_DIR> --json

3. With the daemons still stopped, run the read-only offline check on each
   node and record the audit heads:

       a2a protected check --offline --data-dir <DIR> --json

4. Edit each node's `config.json` to turn the deployment on, then start each
   daemon (`a2a daemon --data-dir <DIR>` under its service manager). R starts
   with its protection store still all-disabled (the genesis head created by
   `init`):

   - S: `delegation_policy_enabled=true`.
   - I: `delegation_policy_enabled=true`, `protection_enabled=true`,
     `delegation_issuer_enabled=true`, `delegation_status_enabled=true`,
     `delegation_issuer_rule_id="<RULE_ID>"`,
     `delegation_status_rule_id="<RULE_ID>"`.
   - R: `delegation_policy_enabled=true`, `protection_enabled=true`,
     `delegation_receiver_enabled=true`, `delegation_clock_enabled=true`,
     `delegation_clock_uncertainty_ms=2000`.

## 4. Readiness and the receiver capability probe

1. Start the daemons and verify readiness on each node. R starts all-disabled,
   so the probe is diagnostic until protection is raised in steps 5 and 6:

       a2a protected check --live --data-dir <DIR> --json
       a2a protected summary --data-dir <S_DATA_DIR> --json

2. On S, with the daemon running, probe the rule through the receiver
   capability exchange. The probe creates no outbox row and no intent:

       a2a protected probe --rule <RULE_ID> --data-dir <S_DATA_DIR>
       a2a protected probe --rule <RULE_ID> --data-dir <S_DATA_DIR> --json

   A failure is reported as non-fatal diagnostic output (`qualified: false`
   with diagnostics such as `unreachable_issuer`, `unreachable_peer`,
   `no_capability` or `refusal`); the command does not create or queue a message.

## 5. Observation

Raise protection from all-disabled to observe on I and R. Write a rules
document with `default_state: "disabled"` and the rule tuple
`send.text`/`msg.text`/`<represented_agent>`/`<destination_agent>` in state
`observe`. `protected protection apply` holds `run/daemon.lock`, so for each
node stop its daemon first, apply the change, and start it again. Read the
current protection head digest from
`a2a protected summary --data-dir <DIR> --json` (`protection.digest`), preview
the diff, confirm the printed `diff_digest`, and restart the daemon:

    a2a stop --data-dir <DIR>
    a2a protected summary --data-dir <DIR> --json
    a2a protected protection apply --in <rules-observe.json> \
      --expect-prev <protection_digest> --reason enable_observe \
      --data-dir <DIR>
    a2a protected protection apply --in <rules-observe.json> \
      --expect-prev <protection_digest> --reason enable_observe \
      --data-dir <DIR> --confirm <diff_digest>
    a2a daemon --data-dir <DIR>

Repeat the stop, apply and start sequence on I and R. In observe state an
ordinary matching message is still accepted, and the probe still reports
`no_capability` because observation is not enforced protection.

## 6. Required-fresh, probe qualified, and slice 11/12 qualification

1. Write the same tuple in state `required-fresh` and apply it on I and R,
   using the current protection digest as `--expect-prev` and confirming the
   printed `diff_digest` as in step 5. Each `protected protection apply` holds
   `run/daemon.lock`: stop that node's daemon before the preview and confirmed
   apply, then start it again.
2. Confirm readiness on all nodes and probe S again:

       a2a protected check --live --data-dir <DIR> --json
       a2a protected probe --rule <RULE_ID> --data-dir <S_DATA_DIR> --json

   The probe must report `qualified: true` with protection `required-fresh`,
   freshness `fresh`, protocol version 1 and credential version 2, and still
   leave no outbox row.
3. Send one protected `send.text` through the S local API
   (`POST /local/v1/protected/send` with the agent bearer and
   `{rule_id, request_id, text, deadline_seconds}`), confirm the intent reaches
   `accepted` with a receipt digest via `GET /local/v1/protected/status`, and
   check probe again creates no row.
4. Run the qualification suites for slices 11 and 12:

       GOCACHE=$PWD/.gocache go test ./internal/cli -run 'TestProtected' -count=1
       GOCACHE=$PWD/.gocache go test ./internal/daemon -run 'TestQualification|TestProtectedProbe|TestSlice11|TestDefaultOff' -count=1

## 7. Attach exports and heads

1. Export the admin audit stream from each node and verify it elsewhere with
   the authenticated roster:

       a2a audit export --stream admin --out <node>-admin-export.json \
         --data-dir <DIR>
       a2a audit verify --export <node>-admin-export.json \
         --roster <ROSTER_JSON> --roster-trust <ROSTER_TRUST_JSON>

2. Export R's receiver audit stream the same way:

       a2a audit export --stream receiver --out <R>-receiver-export.json \
         --data-dir <R_DATA_DIR>

3. Attach the policy document, approvals and ledger, manifest entry digests,
   `protected check --offline --json` outputs, policy digest and sequence,
   protection head digests, and each export's stream, node, seq and link to the
   off-node checklist. Keep the checklist heads off-node: an older valid export
   is detectable only by comparing its sequence and link with those heads.

## 8. Emergency stop

On I, with the daemon running, disable the installed status rule. This stops
new issuance while preserving the protected stores:

    a2a status rule --enabled=false --data-dir <I_DATA_DIR> --json

Clear the stop only after rotation or review is complete:

    a2a status rule --enabled=true --data-dir <I_DATA_DIR> --json

Setting `delegation_issuer_enabled` false and restarting I is a configuration
stop; clearing the switch is a config edit. For containment use the full
procedure in step 9.

## 9. Containment of a compromised issuer (10.3)

Containment assumes both I keys are compromised and does not rely on I. Work
offline in the order R, I, S.

1. Stop the daemons. Edit switches on R to the contained rules
   (`delegation_receiver_enabled=false`, `protection_enabled=true`,
   `delegation_policy_enabled=true`, `delegation_clock_enabled=true`); on I
   (`delegation_issuer_enabled=false`, `delegation_status_enabled=false`,
   `protection_enabled=true`, `delegation_policy_enabled=true`); on S leave the
   switches unchanged.
2. Run containment on each node. It runs P1-P5 first, validates the contained
   switches and role predicates, and appends the `containment` entry and an
   `integrity_failure` audit event:

       a2a protected contain --rule <RULE_ID> --reason compromise \
         --data-dir <R_DATA_DIR> --json
       a2a protected contain --rule <RULE_ID> --reason compromise \
         --data-dir <I_DATA_DIR> --json
       a2a protected contain --rule <RULE_ID> --reason compromise \
         --data-dir <S_DATA_DIR> --json

3. Start the nodes in contained mode (`a2a daemon --data-dir <DIR>` under
   each service manager). R admits nothing and keeps the clock and attestation
   available; I serves no challenge, issuance or status; S refuses new sends.
   Install a successor policy disabling the contained rule on S, I and R,
   signed with `--prev` and no approvals. `protected policy install` holds
   `run/daemon.lock`: stop each node's daemon before installing on it, then
   start it again in contained mode:

       a2a stop --data-dir <DIR>
       a2a protected policy install --in <policy-disable-rule.json> \
         --reason disable_contained --data-dir <DIR> --json
       a2a daemon --data-dir <DIR>

   Run the stop, install and start sequence on S, I and R.

4. Resolve every S intent in contained mode. `send --attest-request`,
   `send --resolve`, `send --abandon` and `send --close-conflict` on S, and
   `protected admission attest` on R, are allowed in contained mode and each
   holds `run/daemon.lock`. Stop S, R and I before running these offline
   commands:

       a2a stop --data-dir <S_DATA_DIR>
       a2a stop --data-dir <R_DATA_DIR>
       a2a stop --data-dir <I_DATA_DIR>
       a2a send --attest-request <REQUEST_ID> --out <attestation-request.json> \
         --data-dir <S_DATA_DIR> --json
       a2a protected admission attest --in <attestation-request.json> \
         --reason revoked --data-dir <R_DATA_DIR> > <attestation.json>
       a2a send --resolve <REQUEST_ID> --attestation <attestation.json> \
         --reason reviewed --data-dir <S_DATA_DIR> --json
       a2a send --abandon <REQUEST_ID> --reason abandoned \
         --data-dir <S_DATA_DIR> --json

   An `issuance_outcome_unknown` intent is abandoned only after its window;
   `admission_unresolved` is resolved with the attestation.

## 10. Release and retirement (10.3 and 9.3)

1. Containment does not downgrade existing protection heads automatically.
   With all three daemons stopped (step 9), explicitly downgrade R and I protection
   to all-disabled before release. Write a rules document with
   `{"default_state":"disabled","rules":[]}`. For each of R and I, read the
   current digest from `a2a protected summary --data-dir <DIR> --json`
   (`protection.digest`), preview the downgrade, confirm the printed
   `diff_digest`, and verify the new head is all-disabled. `protected
   protection apply` holds the daemon lock, so keep R and I stopped:

       a2a protected protection apply --in <rules-all-disabled.json> \
         --expect-prev <protection_digest> --reason containment_downgrade \
         --data-dir <DIR>
       a2a protected protection apply --in <rules-all-disabled.json> \
         --expect-prev <protection_digest> --reason containment_downgrade \
         --data-dir <DIR> --confirm <diff_digest>
       a2a protected summary --data-dir <DIR> --json

   Repeat on R and I. If a head is already all-disabled, the apply refuses
   `no_transition` and can be skipped. Confirm every S intent is resolved.
   Release runs evidence reconciliation E and refuses with `intent_unresolved`
   until every intent is final and E reports nothing outstanding. Release also
   holds the daemon lock, so run it with the daemons stopped:

       a2a protected contain --release --reason released \
         --data-dir <DIR> --json

   Run on R, I and S. The manifest mode becomes `released`; `init` remains
   refused, so there is no reset path.
2. Retire each node in the section 9.3 sequence: the daemons are already
   stopped from step 9 (if any was restarted, stop it first with
   `a2a stop --data-dir <DIR>`), switches unchanged; run `retire` (P1-P5 and,
   on S, E); it checks the 9.2 predicate and switches for the current mode and
   appends `retired`. `retire` holds the daemon lock, so the daemon must be
   stopped first:

       a2a protected retire --reason retire_role --data-dir <DIR> --json

3. Clear the role's switches in one edit. On S clear `delegation_policy_enabled`;
   on I clear `delegation_issuer_enabled`, `delegation_status_enabled`,
   `protection_enabled` and `delegation_policy_enabled`; on R clear
   `delegation_receiver_enabled`, `delegation_clock_enabled`,
   `protection_enabled` and `delegation_policy_enabled`. Start each node; a
   retired node starts ordinary and serves no delegation endpoint, while its
   retained stores remain on disk and are never deleted.

## 11. Caller and issuer key rotation

### 11.1 Caller key rotation (10.1)

1. Stop the daemon on S (`a2a stop --data-dir <S_DATA_DIR>`). Request the
   successor `.next` caller key (`protected caller request` holds the daemon
   lock):

       a2a protected caller request --agent <AGENT> --rule <RULE_ID> \
         --reason caller_rotation --data-dir <S_DATA_DIR> --json

2. On the workstation approve the successor against a candidate naming the new
   `caller_key` (same procedure and `--confirm` as step 2), then sign the
   successor policy with `--prev` and the new approval in the approvals
   directory:

       a2a protected policy sign --in <candidate.canonical.json> \
         --key <policy-key.ed25519> --roster <ROSTER_JSON> \
         --roster-trust <ROSTER_TRUST_JSON> --approvals <APPROVALS_DIR> \
         --prev <policy.json> --data-dir <POLICY_WORK_DIR> --out <policy-next.json>

3. Install the successor on I and R, then on S. `protected policy install` and
   `protected caller activate` hold `run/daemon.lock`, so stop each target
   daemon before its offline command (S is already stopped from step 1) and
   start it again afterwards:

       a2a stop --data-dir <I_DATA_DIR>
       a2a stop --data-dir <R_DATA_DIR>
       a2a protected policy install --in <policy-next.json> \
         --reason caller_rotation --data-dir <I_DATA_DIR> --json
       a2a protected policy install --in <policy-next.json> \
         --reason caller_rotation --data-dir <R_DATA_DIR> --json
       a2a protected policy install --in <policy-next.json> \
         --reason caller_rotation --data-dir <S_DATA_DIR> --json
       a2a daemon --data-dir <I_DATA_DIR>
       a2a daemon --data-dir <R_DATA_DIR>

   S remains stopped for activation. If S is started now, before activation,
   protected sends are refused with `caller_key_not_activated`; stop S again
   before running `caller activate` (it holds the daemon lock). Activate the
   approved caller key and start S:

       a2a protected caller activate --approval <approval.json> \
         --reason caller_rotation --data-dir <S_DATA_DIR> --json
       a2a daemon --data-dir <S_DATA_DIR>

   The old key is retired to `keys/retired/<fingerprint>.ed25519`, `.next` is
   renamed into place, the old activation record no longer matches and sends
   are refused until activation completes. I and R were started so they load
   the successor policy, S is started after activation; confirm readiness and
   a send succeed.

### 11.2 Issuer key rotation (10.2)

1. On I, with the daemon running, set the emergency stop (step 8):

       a2a status rule --enabled=false --data-dir <I_DATA_DIR> --json

   Then stop I (`a2a stop --data-dir <I_DATA_DIR>`) and generate the staged
   successor key pair. Staged keygen on the node data directory holds
   `run/daemon.lock`:

       a2a protected keygen --purpose issuer --stage --dir <I_DATA_DIR>/keys

2. On the policy workstation, sign the successor policy with `--prev` and no
   new approval (ensure `<EMPTY_DIR>` is empty), because the caller scope is
   unchanged:

       a2a protected policy sign --in <candidate.canonical.json> \
         --key <policy-key.ed25519> --roster <ROSTER_JSON> \
         --roster-trust <ROSTER_TRUST_JSON> --approvals <EMPTY_DIR> \
         --prev <policy.json> --data-dir <POLICY_WORK_DIR> --out <policy-rotated.json>

3. Install the successor on I, S and R. `protected policy install` holds
   `run/daemon.lock`: I is already stopped, and stop S and R before installing.
   I compares the staged `.next.pub` and keeps the old active key signing; the
   staged `.next.ed25519` private key is never parsed by a loader before
   activation. While the installed policy names only the staged key, issuance
   is unavailable with `issuer_key_not_activated`, the I daemon cannot start
   into normal service, and sends fail during the activation gap:

       a2a stop --data-dir <S_DATA_DIR>
       a2a stop --data-dir <R_DATA_DIR>
       a2a protected policy install --in <policy-rotated.json> \
         --reason issuer_rotation --data-dir <I_DATA_DIR> --json
       a2a protected policy install --in <policy-rotated.json> \
         --reason issuer_rotation --data-dir <S_DATA_DIR> --json
       a2a protected policy install --in <policy-rotated.json> \
         --reason issuer_rotation --data-dir <R_DATA_DIR> --json
       a2a daemon --data-dir <S_DATA_DIR>
       a2a daemon --data-dir <R_DATA_DIR>

   Leave I stopped: starting it before activation refuses with
   `issuer_key_not_activated`.

4. Wait `max_lifetime_seconds` (60 seconds for the profile) so credentials
   issued under the old issuer key expire.
5. With I still stopped, activate offline on I. The command runs under the
   daemon lock, runs admin recovery, writes a pending `key_rotation` record
   through the write-ahead protocol, retires the old key and renames
   `delegation-issuer.next.ed25519` and `delegation-issuer.next.pub` into
   place, appends the signed admin audit event, then removes the pending
   record. It is idempotently resumable after a crash between install and
   activation:

       a2a protected issuer activate --reason issuer_rotation \
         --data-dir <I_DATA_DIR> --json

6. Start I (`a2a daemon --data-dir <I_DATA_DIR>` under its service manager).
   `status rule` requires the running daemon local API, so only now clear the
   emergency stop:

       a2a status rule --enabled=true --data-dir <I_DATA_DIR> --json

   Confirm readiness on S, I and R (restart S and R if they were stopped while
   I was unavailable) and confirm a send succeeds.

## Roster renewal and policy pins

A weekly roster renewal keeps the same roster content and changes only the
envelope fields `seq`, `prev`, `issued_at` and the signatures (`sig`/`sigs`).
An installed protected policy pins its original `roster_seq` and
`roster_digest`; it does not need to be re-signed for a pure renewal:

    roster seq N (policy pins N / digest_N)      roster seq N+1 (same content)
    +------------------------------------+       +------------------------------------+
    | nodes, humans, agents, keys,       |       | nodes, humans, agents, keys,       |
    | listen endpoints, limits, epoch,   | ===>  | listen endpoints, limits, epoch,   |
    | schema, roster_v ... (unchanged)   | pure  | schema, roster_v ... (identical)   |
    | seq=N, prev, issued_at, signatures | renew | seq=N+1, prev=hash(N), issued_at,  |
    +------------------------------------+       | new signatures                     |
                                                 +------------------------------------+
       daemon runtime check: exact pin OR authenticated history(seq N)
       hash == policy digest, N+1 > N, and content comparison is identical

At runtime, daemon startup, roster-binding and roster-change checks accept a
pure renewal only when the pinned roster raw document is read back from the
authenticated roster store history and its content matches the current roster
after removing the envelope fields. Protected envelopes, receipts and
credentials continue to carry the policy's pinned `roster_seq` and
`roster_digest`; receiver history lookup resolves the older pinned sequence.

Any change to roster content - membership, agents, agent keys, node keys,
listen endpoints, humans, limits, failover, epoch, recovery, supersedes,
schema or `roster_v` - is **not** a pure renewal. The daemon refuses to start
or continue protected delegation on that roster (policy_key_changed or
inconsistent); issue and install a successor policy that pins the new
`roster_seq`/`roster_digest` instead. Policy sign, policy verify, policy
install and protected init keep their exact pin requirement and will not
accept a renewed roster in place of the pinned one.

## 12. Default-off note and full rollback

- With all switches off and no manifest, the node is `unprovisioned`: transport,
  credential version 1 issuance, revocation, the local API and the on-disk
  layout are unchanged, and no `protected/`, `state/protection`,
  `state/delegation-*`, `keys/delegation-*` or `staging/delegation/` artifact
  is created.
- Full rollback before enablement is restoring the pre-upgrade data-directory
  backups (keys, roster history, config with switches off and no protected
  artifacts) and starting the ordinary nodes. After provisioning, retirement
  (step 10) is the supported disablement path and retained stores are never
  deleted; reprovisioning after containment or retirement is not supported by
  this release.
