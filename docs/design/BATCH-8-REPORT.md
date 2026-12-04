# Batch eight: admission, key ids, host signatures, delegation

Four items, in the order you gave them: 1 and 2 first, then 3, then 4. Each was
tested first; the failing output quoted under each item comes from a copy of the
tree with **that behaviour only** removed, so the quote is the new test failing
on the pre-change code rather than on a missing symbol. Raw logs are in
`batch8/` next to this file (`item1-red.txt` ... `item4-red.txt` are the teeth
runs, `itemN-green.txt` the passing runs, `acceptance*.txt` the end-to-end runs,
`t5-final.pcap` the capture the last T5 analysed).

After the batch: 116 Go files and 26,168 lines of our own code (non-vendor; 183
files and 30,086 lines counting `a2a/vendor`), gofmt clean, `go vet ./...`
clean, six cross builds, unit tree green under `-race`, and the acceptance suite
green except for the known T9 socket-bound knife-edge (below).

---

## 1. Admission order and per-sender budgets

### What was wrong

`admit` took one of the 8 inbound sessions **before** `readAuthed` read the
body, and there was no per-sender limit at all (round one, finding 6). Eight
connections that send headers and stop were enough to hold every session open
without proving anything, and the ninth, properly signed request got `503`.

### The order now

```
1. read the body, within MaxBodyBytes
2. authenticate: signature, target, selectors, body hash, durable nonce
3. spend one token of that sender's per-sender budget
4. reserve one of the 8 inbound sessions, run the handler
```

A session is processing capacity; a connection that has not proved who it is
holds none of it. The body read needs no session, which is what makes the order
possible. A blob PUT streams its body and has no body to hash, so its route is
marked `streamBody`: it authenticates on a nil body, as it always did, and then
takes a session.

### The budget

One token bucket **per authenticated sender** (never one for the listener), 50
requests/s and burst 200 by default, and the numbers travel in the **signed
roster** (`limits: {sender_rps, sender_burst}`), because a budget a sender
cannot verify is a budget a sender cannot trust. The verifier refuses a roster
whose limits block is unusable rather than clamping it, and the budget is
installed at start-up and again on every roster install. Over budget the
listener answers immediately:

```
HTTP/1.1 429 Too Many Requests
A2A-Reason: SENDER_QUOTA
Retry-After: 1
{"code":"SENDER_QUOTA","retry_after_s":1,"message":"per-sender request budget exhausted; this request was not processed and not queued"}
```

Refused, not queued: nothing is buffered for the sender. On the sending side a
`429`/`SENDER_QUOTA` is "slow down": `callOnce` records nothing against the
peer's endpoint, `syncOnce` backs off for the window it was given and increments
no failure, and the peer's recorded `last_error` says so. Any other non-200
stays what it was - a refusal or a failure - so the two are told apart by the
code, not by guesswork.

Refusals are logged, not audited: an attacker can send requests at will, and one
fsync'd audit line per refused packet is disk space an attacker gets to spend.
The sender's own record (its last error and its backoff) carries the signal.

### Tests

`internal/quota` (unit, frozen clock): the default is 50/s burst 200; the 201st
request of a burst is refused with a wait that matches the rate; refill is
capped at the burst; one sender at quota does not touch another's bucket;
`SetLimits` takes effect at once and an invalid budget is not installed;
pruning drops only buckets that are full again.

`internal/daemon/admission_test.go` (real TLS listeners, real signed requests):

- `TestUnauthenticatedRequestCannotHoldASlot` - 8 connections stop mid-body,
  then a signed probe must be served.
- `TestTwoHundredthFirstRequestInABurstIsRefusedWithTheQuotaCode` - 200 served,
  201st is 429 with `A2A-Reason: SENDER_QUOTA`, a `Retry-After`, and the code in
  the body.
- `TestPeerAtQuotaDoesNotAffectAnotherPeersThroughput` - three nodes; while `a`
  is at quota, `c` is still served.
- `TestBudgetComesFromTheSignedRosterLimits` - a roster carrying `2/s burst 3`
  installs that budget; a roster carrying an unusable one is refused.
- `TestSenderTreatsAQuotaRefusalAsSlowDownNotAFailure` - a fake endpoint
  answering 429: the exchange fails as a quota refusal, `failures` stays 0, the
  backoff is the advertised window.

### The failing output on the pre-change tree

Slot taken before authentication, and no budget:

```
=== RUN   TestUnauthenticatedRequestCannotHoldASlot
    admission_test.go:94: an authenticated request was answered 503 busy: 8 unauthenticated connections each held an inbound slot
--- FAIL: TestUnauthenticatedRequestCannotHoldASlot (0.49s)
=== RUN   TestTwoHundredthFirstRequestInABurstIsRefusedWithTheQuotaCode
    admission_test.go:123: request 201 was answered 200 ({"node":"b",...,"roster_seq":1,...}), want 429 with the quota code
--- FAIL: TestTwoHundredthFirstRequestInABurstIsRefusedWithTheQuotaCode (0.44s)
```

Green now: `batch8/item1-green.txt` (5 daemon tests + 6 quota tests).

---

## 2. Key ids for queued ciphertext

### What was wrong

A queued envelope is sealed to the receiver's encryption key as it stood when the
message was sealed, and the payload names that key (`payload.rcpt_key`) - but
nothing on the receiving side ever read the name. Decryption was tried with the
current key, and a key that had rotated in the meantime made the message
`payload_decrypt_failed`: a **rejection**, with nothing on the receiver saying
which key was missing, and a sender that could not tell a rotation from a
corrupt payload (round one, finding 20).

### What happens now

A receiver resolves `rcpt_key` against its **retained key history**:
`<data>/state/enc-keys/<hex>.x25519` plus a `<hex>.json` record naming the key id
and the retirement time. A key retired at *t* is kept until *t* + 30 days - the
same window as an idempotency claim (`store.DedupWindow`), because a queued
message is inside that window by construction - and then dropped by
housekeeping, which logs each drop with its retention. The current key is never
retained: a retained copy of it could be pruned out from under it.

A payload whose key id is neither current nor retained can never be opened here.
It is answered `undeliverable`, not `rejected`:

- receiver: answer status `undeliverable`, reason `key_unavailable:<key_id>`, a
  receipt with stage `undeliverable`, and an audit line
  `{"event":"undeliverable", "key_id": ..., "reason": "key_unavailable:..."}`;
- sender: the outbox row goes to `FAILED_UNDELIVERED` (final) with the key id in
  its reason, instead of `REJECTED` and instead of being dropped.

A payload with no `rcpt_key` at all is refused as malformed
(`payload_key_id_missing`), which is a rejection: every sender this code has ever
written sets the field.

### Tests

- `TestQueuedCiphertextOpensAfterTheReceiverRotatesItsKey` - queue a message
  sealed to key A, rotate b to key B (retaining A) and publish the roster, syncing
  A: accepted, plaintext intact, envelope still naming A.
- `TestCiphertextWhoseKeyIsGoneIsReturnedAndAudited` - sealed to a key b never
  had: sender row `FAILED_UNDELIVERED` naming the key id, receiver audit line
  naming the same key id, receiver answer `undeliverable`.
- `TestRetainedKeyIsDroppedAfterTheDedupWindow` - inside the window it resolves,
  past it `Prune` drops it, it does not come back after a restart.

### The failing output on the pre-change tree

```
    keyid_test.go:137: message sealed to key sha256:9aed7e2637274cfb0a721b0856a3eacc was answered "rejected" (payload_decrypt_failed) after the rotation, want accepted
--- FAIL: TestQueuedCiphertextOpensAfterTheReceiverRotatesItsKey (0.32s)
    keyid_test.go:202: sender state is REJECTED (payload_decrypt_failed), want FAILED_UNDELIVERED
--- FAIL: TestCiphertextWhoseKeyIsGoneIsReturnedAndAudited (0.22s)
```

Green now: `batch8/item2-green.txt`.

The rotation itself is not built (SPEC open item: node key rotation). What is
built is the accounting that makes a rotation survivable: the ciphertext names
its key, the receiver keeps what it needs to open old ciphertext, and a key that
is gone produces an audited, named hand-back instead of a rejection.

---

## 3. Host signatures, step one only

Two things, and no per-agent key distribution.

### A bearer token scoped to one agent

`run/api.token` is now the token of agent `operator`; `run/agents/<agent>.token`
carries one token per other agent. Every token resolves to exactly one agent, and
the local API refuses a request that would act as another one with `403`
`AGENT_SCOPE`: sending `from_agent: <other>`, reading `<other>`'s queue, or
acknowledging/completing a message addressed to `<other>`. `from_agent` defaults
to the token's agent, so the identity is on the wire rather than implied. Two
files carrying one token, a token file writable by group or other, or an
unusable agent name is a **refused start** - a bearer that names two agents names
neither.

### The start-up self-check

Before it serves anything the daemon compares what it loaded with what the
current roster says about it: the signing key string, the TLS SPKI pin, the
encryption key, and the bearer scopes against the node's `agents` list. Any
disagreement is a refused start (exit 78), not a warning: a node that runs in a
state no signed document describes is worse than a node that does not start.

Two deliberate asymmetries, both written down in the code and SPEC:

- The encryption key is fatal only when the roster's key is neither the current
  key nor a retained one; a rotation in progress (roster behind the key, old key
  retained) is a warning, because messages sealed to it still open.
- A local token for an agent the roster does not give this node is a **refusal**
  (it claims a privilege); a roster-listed agent with no local token is a
  **warning** (it withholds nothing, and refusing to start over a provisioning
  step would take a node down for it).

The roster gained an optional per-node `agents` list for this. When a roster
lists none, the only agent a token may name is `operator`, so existing
deployments keep working and gain a scoped identity rather than losing their
credential.

Step two - one signing key per agent, so the agent signs its own envelopes and a
peer can tell two agents on one host apart from the wire alone - is not built,
and `internal/agenttok` says so in its package comment so the current shape is
not mistaken for the design.

### Tests

- `TestBearerTokenIsScopedToOneAgent` - operator token cannot send as `claude`,
  claude's token can, claude's token cannot read the operator's queue or
  acknowledge claude's task, an unknown token is 401.
- `TestOneTokenCannotBeTwoAgents` - one token in two files is refused when the
  store is opened.
- `TestIdentityCheckComparesLoadedMaterialWithTheRoster` - matching node: no
  problems; wrong signing key, wrong SPKI, unknown encryption key: each reported.
- `TestBearerScopeMustBeGrantedByTheRoster` - granted scope fine, missing local
  token is only a warning, unlisted local agent is a refusal.
- `TestDaemonRefusesToStartOnAnIdentityMismatch` - a real `Run` against a roster
  naming another signing key returns a configuration error naming the mismatch.

### The failing output on the pre-change tree

```
    agentscope_test.go:73: operator token sending as agent claude: HTTP 200 ({"msg_id":"01a22831-...","state":"QUEUED",...}), want 403
--- FAIL: TestBearerTokenIsScopedToOneAgent (0.18s)
    agentscope_test.go:148: a signing key the roster does not name was not reported: []
--- FAIL: TestIdentityCheckComparesLoadedMaterialWithTheRoster (0.16s)
    agentscope_test.go:209: a bearer scope for an agent the roster does not give this node was not reported: []
--- FAIL: TestBearerScopeMustBeGrantedByTheRoster (0.17s)
```

Green now: `batch8/item3-green.txt`.

---

## 4. Delegation records: the accounting, not the policy engine

`internal/delegation` records, refuses and audits; it does not decide grants and
moves no data.

- **A grant** (signed by the Keeper's roster key) names the requester, the
  purpose, an expiry, whether re-delegation is allowed and `allow`: the node ids
  it may name. A grant signed by any other node is refused and audited.
- **A record** (signed by the delegator's key) names the grant by the hash of its
  signed form, the record it continues (`parent`, empty when its signer holds the
  grant), the worker, the exact slice - content hashes and row ranges, never a
  description - its own expiry (never beyond the grant) and `persist`.
- **Chain:** `ChainOf(record)` walks parent links back to the grant and returns
  requester -> steward(s) -> worker with each hop's signer, worker and slice. No
  message body is read or needed.
- **Refusals**, each with a stable reason token in the audit:
  `redelegation_not_allowed`, `worker_not_allowed`, `grant_expired`,
  `not_the_holder` (only the requester, or the parent's worker, may delegate
  onwards), `bad_parent`, `slice_widened` (a re-delegation narrows, never
  widens), `empty_slice`, `unknown_grant`, `bad_signature`, `bad_document`.
- **Persistence is off by default.** Only a record with `persist: true` lets the
  worker keep the data, and that is audited in its own `delegation_persist`
  event.
- Storage: `state/delegation/grants/`, `state/delegation/records/`, and the
  node's own `log/audit.log` through the daemon's audit sink.

### Tests

`internal/delegation`: one hop (chain, exact slice, no persistence), persisting
asked for and audited separately, a two-hop chain requester -> steward -> mid ->
worker reconstructed from links, every refusal with its reason audited and
nothing recorded, and a grant not signed by the Keeper refused.
`internal/daemon`: `TestDelegationRefusalIsAuditedByTheDaemon` - a refusal
reaches the node's real `log/audit.log` with `"reason":"unknown_grant"`.

### The failing output on the pre-change tree

Each rule was removed from a copy on its own:

```
--- with the redelegate rule removed ---
    delegation_test.go:268: not allowed to re-delegate: refused "worker_not_allowed" (...), want "redelegation_not_allowed"
--- with the worker rule removed ---
    delegation_test.go:268: worker not on the list: refused "" (<nil>), want "worker_not_allowed"
--- with the expiry rule removed ---
    delegation_test.go:268: grant expired: refused "" (<nil>), want "grant_expired"
```

Green now: `batch8/item4-green.txt`.

### Stopped here: how clearances are compared

The one rule I did not implement is how clearances are compared, as you said to
do if it needed a policy decision. The fleet carries no clearance level anywhere
yet, so the check would be inventing policy inside the accounting. Today a delegation
whose slice carries a `clearance` label is refused with `clearance_undecided`
(fail closed) and audited; unlabelled data is delegated normally. The seam is one
function; the options:

1. **An ordered ladder** (`public < internal < confidential < secret`), fixed in
   SPEC, each node's level in the signed roster. Cheapest to implement and to
   explain; a new level, or a level meaning something different by dataset, is a
   spec change and every node must upgrade before the label can be used -
   unknown labels must then be refused, so old nodes fail closed.
2. **A set of compartments/labels** (clearance is a set; the worker must cover
   the data's set). Expressive and the usual answer when data is partitioned by
   project; needs one shared label vocabulary and a way to keep the sets current,
   and "covers" is a subset test, not a number, so an operator cannot summarise
   it in one column.
3. **A numeric rank per node, signed in the roster**, compared `>=`. Simplest
   wire, one integer; invites "just bump the number" mistakes, cannot express
   compartments, and needs a registry of what each number is allowed to see.

My recommendation is (1) with an explicit rank table in SPEC and unknown labels
refused: it is the smallest rule that is checkable by a second implementation,
and refusing unknown labels is already what this code does everywhere else. Say
which, and it is one function plus a roster field.

---

## Verification

```
gofmt -l internal cmd test                      (nothing)
go vet ./...                                    VET-OK
go test ./internal/... -count=1                 all packages ok
    a2a/internal/daemon    21.866s   a2a/internal/store 0.553s
    a2a/internal/roster     2.717s   a2a/internal/audit 3.521s
    a2a/internal/quota      0.003s   a2a/internal/delegation 0.294s
go test -race ./internal/daemon ./internal/quota ./internal/delegation
    daemon 31.062s, quota 1.012s, delegation 1.270s - ok
GOOS/GOARCH builds of ./cmd/a2a: linux/amd64 linux/arm64 darwin/amd64
    darwin/arm64 windows/amd64 windows/arm64 - all ok
GOOS=windows go test -c ./internal/store ./internal/fsutil   compile ok
```

Acceptance, with a real root `tcpdump` capture (`batch8/t5-final.pcap`):

```
25 of 26 top-level tests pass; T5 PASS: 6 A2A 4-tuples, each between one
daemon's listener and the other daemon's recorded client port on 127.0.0.1;
every daemon-recorded connection found in the capture; no daemon endpoint
reached a third address or DNS; observer never an endpoint; 1158 unrelated
flow(s) listed, mode scoped.

TestT9OneWayFile/push-receiver-cannot-dial-sender:
    t9_test.go:160: too many bytes: pushed 62751900, A socket bytes 62945240, limit 62914560
```

That T9 subtest is the known knife-edge, not this batch: the limit is 1.200x of
50 MiB and protocol framing alone lands at 1.196-1.198x. The same run measured
1.2006x (30 KB over) and the subtest passed 3/3 on immediate re-runs at 1.198x,
1.196x and 1.197x (`batch8/t9-reruns.txt`). Nothing in the push data path changed
here; batch six recorded the same 1.197x against the same 1.2x bound and left the
"relax or keep" decision open. The pull subtest and the rest of the suite passed
in the same run (`batch8/acceptance-final.txt`); the run before the last local-API
change was 26/26 with T5 PASS (`batch8/acceptance.txt`).

One pre-existing build check, unchanged from batch seven:
`GOOS=windows go test -c ./internal/daemon` still fails to compile
`idemclaim_test.go` (it uses `rowOnDisk` from a `!windows` file). Production code
builds and vets for Windows; the daemon's tests are Unix-only by design.

---

## Files touched

```
a2a/internal/quota/quota.go               new: per-sender token bucket, limits, prune
a2a/internal/quota/quota_test.go          new: 6 tests
a2a/internal/enckeys/enckeys.go           new: retained encryption keys, resolve, prune
a2a/internal/agenttok/agenttok.go         new: one bearer per agent; step-two note
a2a/internal/delegation/delegation.go     new: grants, records, chain, refusals, audit
a2a/internal/delegation/delegation_test.go  new: 5 tests
a2a/internal/daemon/net.go                admit: body -> authenticate -> budget -> session; 429 refusal; sender-side quota error
a2a/internal/daemon/sync.go               validateInbound: key-id resolution, undeliverable; applyReceipt/applyAnswer undeliverable; syncOnce backs off on quota
a2a/internal/daemon/selfcheck.go          new: start-up identity check (sign key, TLS pin, enc key, scopes)
a2a/internal/daemon/local.go              bearer -> one agent; scope enforcement on send/inbox/ack/complete; 403 AGENT_SCOPE
a2a/internal/daemon/daemon.go             quota + enc history + agent tokens + delegation ledger wired; budget applied at start and on install
a2a/internal/daemon/blob.go               blob GET/PUT selectors moved to the admission wrapper
a2a/internal/daemon/blobpush.go           blob PUT handler takes the authenticated peer
a2a/internal/daemon/admission_test.go     new: 5 tests (slot order, burst, fairness, signed budget, sender-side quota)
a2a/internal/daemon/keyid_test.go         new: 3 tests (rotation, gone key, retention window)
a2a/internal/daemon/agentscope_test.go    new: 5 tests (scopes, shared token, self-check, roster grant, refused start)
a2a/internal/daemon/delegation_test.go    new: refusal lands in the daemon's audit log
a2a/internal/envelope/envelope.go         StageUndeliverable
a2a/internal/store/store.go               AnswerUndeliverable; DedupWindow exported and used by Purge
a2a/internal/roster/roster.go             Limits (signed), node Agents, CheckLimits/CheckAgents in Verify
a2a/internal/localapi/localapi.go         CodeAgentScope
a2a/internal/cli/cli.go                   AGENT_SCOPE maps to the usage exit code
a2a/internal/daemon/batch5_blob_test.go   call sites of the handler now admit the caller
SPEC.md                                   2 (signed limits and agents), 3 (admission order, per-sender budget,
                                          reason code), 5 (key id, retention, undeliverable), 7 (delegation
                                          accounting, clearance undecided), 9 (one bearer one agent, start-up check)
```

## Decisions I made, and the ones I want confirmed

1. **Where the budget lives.** "Overridable by signed configuration" is the
   roster's `limits` block: it is the only signed, distributed configuration
   this system has. A separate signed configuration document would be a second
   signed format with its own chain; one line to point the reader at it instead,
   if that is what you meant.
2. **Quota refusals are logged, not audited.** Auditing each one would let a
   sender spend our disk at will. If you want refused requests in the audit
   trail anyway, say what rate you want them summarised at.
3. **`from_agent` now defaults to the token's agent** instead of being empty. It
   is a wire change (messages carry an agent name they did not before) and the
   price of "one bearer, one agent".
4. **The operator token is scoped like any other.** Reading another agent's queue
   now needs that agent's token file (which the host's operator can read). Say if
   the human's token should be the one exception that may read all queues - it is
   a second exception to the rule, which is why I did not make it silently.
5. **The encryption key is fatal only when it is neither current nor retained**
   (a rotation in progress is a warning). The strict alternative is to refuse on
   any mismatch, which would take a node down mid-rotation.
6. **Clearance**: stopped, three options above, recommendation (1). Everything
   else in item 4 is implemented and tested.
7. **No CLI for key retention or delegation yet.** Retention is exercised by the
   store API and the daemon (the rotation command does not exist), and the
   delegation ledger is reachable by the daemon, not by an `a2a delegation`
   command. Both are operator surface, not accounting; say if you want them
   before the next batch.
