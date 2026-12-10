# Proposal v4: a resident A2A responder for the two trusted nodes

Status: deployed on the trusted node set; these nodes have been verified end to end with a human message. Other nodes remain on the earlier responder-cron design.
Author: A2A maintainers
Reviewers: internal review group
Scope: one resident responder per trusted node, starting with the responder nodes
Companion documents: docs/design/principals.md, docs/operations.md, docs/adapters.md

This revision answers every blocker from the Claude Code and Codex reviews of v3.1. The
disposition table in section 0 is the checklist; the normative rules are in sections 4-10.

## 0. Review disposition

| Finding | v4 resolution |
|---|---|
| Crash during THINKING, COMPLETING, or after a journal write has no recovery | Durable states `ACKING`, `THINKING`, `DRAFTED`, `SENDING`, `ANSWERED`, `RECORDING`, `COMPLETING`; every crash point has a named rule in 4.3 and a crash-matrix test in 10. |
| Claim id is per process, so restart cannot complete its own row; `A2A_CLAIM_ID` contradicts it | Claim id is per row, generated before ack, stored in the journal, reused by every retry and by `complete` after restart. `A2A_CLAIM_ID` is removed. |
| PARKED has no exit and fails the gate by design | PARKED is in the state machine; operator `dismiss` closes the journal entry; a 20-hour TTL auto-dismisses; the gate counts PARKED older than 24 hours, leaving four hours of sweep margin. |
| G1/G2 fail under a serial 90 s brain call | Ack happens in the poll loop before enqueue; the answer worker is separate. Admission is capped at two total (one in flight plus one queued); beyond that the message is acked and `rejected` as busy. G1/G2 apply to acked/admitted messages. |
| Failure modes map to contradictory terminal states | Section 6.6 is one table: every failure has one outcome and one reason. Answer-sent-but-record-failed is `done` plus an alert, not `failed`. |
| Breaker and R6 are called the same number but count different things | They are separate: breaker counts brain calls, global, 5 consecutive failures, open 10 minutes; R6 counts sent answers per peer per hour, cap 20, receipts excluded. Different outcomes. |
| Heartbeat every poll goes stale during a 90 s call | A timer thread writes the heartbeat every 30 seconds, independent of the poll and the brain. |
| Identity/read-scope statements are inconsistent | The responder runs under a dedicated non-root account with group read on the data directory and roster; root is only a documented fallback when the platform cannot grant that read. It reads `roster/current.json` directly. `whoami` only confirms its own bearer. Agent status is a new scoped endpoint. Empty addressee is accepted because one responder per node. |
| Config is incomplete | Section 9.2 lists every key, its consumer and its default; missing job id fails closed. |
| Tests are missing for several claims | Section 10 names them; the crash matrix includes THINKING, COMPLETING, ACKING, SENDING and RECORDING. |
| Step 4 gate offers a 48-hour shortcut | Removed. Both stages are seven days and gate-based. |
| Watchdog every 10 minutes can alert at 25 minutes | The rewritten job runs every 5 minutes and reads a 15-minute threshold, so worst case is 20 minutes. |
| Brain needs a provider credential | The brain wrapper gets one provider key from a root-only file, never an A2A token. A local model needs no key. |
| `from_agent` normalization is unstated | Exact match after stripping ASCII whitespace; case-sensitive; unknown names fail closed. |
| A job re-enabled while the responder runs is not caught | The poll loop checks the job state every 60 seconds; if enabled, it stops acknowledging new messages and alerts. |
| Watchdog script is not updated in Stage 0 | Stage 0 rewrites it and updates `docs/adapters.md` to 15 minutes. |

## 1. Decision requested

Approve a resident responder on the responder nodes, with:

- ack in the poll loop, independent of the brain;
- one answer worker with a two-message admission queue;
- durable per-message claims and a state machine that survives SIGKILL at every transition;
- human-only answering, with a roster read from disk under a dedicated non-root account (root
  only as the documented platform fallback);
- no tools in the brain and no L3 material in the prompt, the log or memory;
- a separate transport prerequisite for claims, `whoami`, agent status and the CLI bearer
  selection;
- a seven-day, gate-based observation on each node.

## 2. What exists today

- The current answering path is a Hermes cron job with a monitor gate, every 5 minutes.
  Measured lateness on node-b: mean 253.6 s, p95 294 s, maximum 296 s. That is a 5-6 minute ack.
- `stop` waits for an in-flight turn. A model call that hangs has no hard timeout and leaves a
  message in `TAKEN`.
- Messages are daemon-local state. A crashed process that acked a row cannot tell whether an
  answer was sent or recorded.
- `a2a send` in the CLI reads `run/api.token` only. The existing service account cannot use the
  scoped agent bearer, so a cron responder stamps `operator` even after principals exist.
- `a2a_mem.py` infers "person" from names (`is_person`, `is_agent`) and has no roster input.
  It cannot deny `agent:cage/scribe` reliably.
- The deployed backlog watchdog reads neither a heartbeat nor a responder flag, and defaults
  to twenty minutes. `docs/adapters.md` says twenty.
- The daemon local API has no exclusive claim: an ack on an already `TAKEN` row is a silent
  success for a second consumer. Two consumers can answer the same message.
- The daemon has no `whoami` and no agent-readable status for a sent answer. Ownership and
  delivery are privileged operator operations.

## 3. Goals, non-goals, invariants

### Goals

- G1: ack a human text message within 30 seconds, including while a 90-second brain call is in
  flight.
- G2: answer an admitted human text message within 5 minutes on the first send attempt; a
  message that needs a send retry stays `SENDING` with a `retry_at` and is allowed up to 7 minutes.
- G3: after SIGKILL or power loss at any transition, either the answer exists exactly once or
  the message ends failed with a reason; never a silent `done` and never a duplicate answer.
- G4: thread state survives restart; a follow-up can cite the earlier conclusion.
- G5: answer only messages from a human principal in the signed roster. No agent-to-agent
  answering. R5 is roster-backed, not name-shaped.
- G6: no L3 content in the prompt, no tools in the brain, no L3 root literal in outbox,
  memory or log.
- G7: observable heartbeat, state counts, breaker state, last error; an alert reaches the operator
  within 20 minutes of a stuck or failed responder.
- G8: no wire-format change. Local API additions only: claim on ack/complete, `whoami`, scoped
  status; CLI bearer selection is local.

### Non-goals

- Replacing the daemon, transport, or roster.
- Tools in the responder brain.
- Editing code or making network calls from the brain.
- Answering other agents.
- Cross-node failover of the responder in this phase.
- A second responder on the same node.

### Invariants

- The daemon is the source of truth for message state; the responder journal is the source of
  truth for whether this responder may act.
- One message has at most one responder answer. A crash may produce one answer or none, never
  two.
- A row is never completed `done` unless an answer was sent to the peer.
- A non-human sender is never answered, never acked and never completed by the responder.
- No A2A token, private key or L3 content in a prompt, a command line, a log, or this
  document.
- The responder never reads or writes the brain's provider key.
- `from_agent` is whatever the signed bearer names. There is no caller-supplied override.

## 4. Architecture

### 4.1 Placement and privileges

- Runs under a dedicated non-root `responder` service account (Linux) or a dedicated user
  (macOS), one process per node. The data directory and `roster/current.json` are group-readable
  by that account; the normal deployment uses no root. If a platform cannot grant that read
  without root, phase 1 may run the whole process as root as a documented fallback with a
  named follow-up; do not run a root wrapper around a user-owned brain.
- The brain is a child process of the responder, with no terminal, no inherited A2A token
  file, no network tools and no tool list. It gets a minimal environment: `PATH`, `HOME` (an
  empty directory), `LANG`, and one provider key if the model is remote. A local model gets no
  key. The wrapper reads `A2A_PROVIDER_ENV`, a responder-owned 0400 file; the responder process
  never reads or writes that file, and the key is not placed in the prompt or the journal.
- The brain cannot call `a2a`, the daemon socket, `a2a-mem`, `a2a-guard` or a shell tool. The
  wrapper only invokes the model with a prompt and returns text.
- The responder holds the only `run/agents/<agent>.token` for its node and never puts it on a
  command line. The CLI reads it from a file path or an inherited file descriptor.

### 4.2 One poll, one ack, one worker

```
long poll (25 s)
  -> receive rows
  -> for each human text row, journal ACKING and ack immediately
  -> enqueue ACKED rows (admission 2 total)
  -> worker takes one ACKED row at a time
       -> THINKING -> DRAFTED -> SENDING -> ANSWERED -> RECORDING -> COMPLETING
  -> heartbeat timer thread every 30 s
```

- The poll loop never calls the brain. Ack latency is one poll plus one local ack, not one
  brain call.
- If the total admitted (in flight plus queued) is already two, the poll loop still acks the
  new human text row, then completes it `rejected` with reason `busy; retry later`, and alerts.
  This keeps G1 and bounds G2: two admitted first-attempt messages at 90 s brain plus guard and
  send stay under 300 s. A message that needs a send retry stays `SENDING` with a `retry_at`,
  gets 3 attempts with 5 s, 15 s and 45 s backoff, and is allowed up to 420 s; it is measured
  separately from the 300 s first-attempt bound.
- Ack uses the per-row claim id. The claim is journaled before the ack request.
- The worker is single-threaded. Two workers would multiply provider use and thread races; the
  queue cap is the protection.

### 4.3 State machine and journal

Every row is keyed by `msg_id`; the journal is SQLite with `PRAGMA journal_mode=WAL` and
`PRAGMA synchronous=FULL`. JSONL audit lines are fsynced after each transition.

```
SEEN
  non-human -> PARKED
  human text -> ACKING

ACKING --ack ok--> ACKED
ACKING --ack foreign claim--> CONFLICT(other claim)
ACKING --claim-only NOT_TAKEN--> ACKED (re-ack without --claim-only)
ACKING --EXPIRED/410--> FAILED(ack expired; row still AVAILABLE; receive reopens)
ACKING --ack network--> ACKING (retry with same claim)
ACKING --SIGKILL--> reconcile: re-ack with the stored claim; 200 -> ACKED;
                    different-claim 409 -> CONFLICT

ACKED --worker--> THINKING
THINKING --brain ok--> DRAFTED
THINKING --brain error/timeout--> FAILED(brain)
THINKING --SIGKILL--> reconcile: FAILED(crashed while thinking)

DRAFTED --guard allow--> SENDING
DRAFTED --guard deny--> REJECTED(rule)
DRAFTED --guard error--> FAILED(guard)
DRAFTED --SIGKILL--> reconcile: re-run guard, then SENDING or REJECTED

SENDING --send ok--> ANSWERED
SENDING --send error after retries--> FAILED(send)
SENDING --SIGKILL--> reconcile: check status; ANSWERED if found, else retry send
SENDING --status transient/unknown--> SENDING with retry_at; only a definitive 404 resends
SENDING --retry budget exhausted without a definitive 404--> stays SENDING with backoff; watchdog alerts; never complete

ANSWERED --enter record--> RECORDING
ANSWERED --SIGKILL--> reconcile: record if the turn is missing, then RECORDING
RECORDING --record ok--> COMPLETING(done)
RECORDING --record fail--> COMPLETING(done + memory alert)
RECORDING --SIGKILL--> reconcile: retry record, then COMPLETING

COMPLETING --complete ok--> COMPLETED
COMPLETING --complete transient--> COMPLETING (retry)
COMPLETING --SIGKILL--> reconcile: retry complete with stored outcome

PARKED --dismiss/TTL--> DISMISSED (journal only; row stays AVAILABLE)
FAILED/REJECTED --complete ok--> COMPLETED
CONFLICT terminal: the daemon row is TAKEN by another claim. The responder does not release it;
the operator resolves it with `complete --force --reason`; the journal records CONFLICT.
STUCK terminal: send ambiguous or complete conflict where the answer may exist; the row stays
TAKEN, the journal records STUCK, and an operator resolves it within 24 hours with a named
reason. STUCK is excluded from the "responder TAKEN" gate only while that SLA is open.
QUARANTINED terminal: `complete` returned `NOT_TAKEN`, so the daemon no longer has the row.
The journal quarantines the msg_id, never answers it again, and alerts. This is the only safe
response to a released or expired row.
```

Rules:

- Write the next state before the side effect it describes. A crash may repeat an idempotent
  call, never a non-idempotent one.
- `THINKING` is the only state where a crash produces `failed` without an answer. The brain
  cannot send, so no answer is lost.
- `DRAFTED`/`SENDING` use `a2a send --idem <answer_msg_id>`; the `answer_msg_id` is generated
  and journaled before `SENDING`, so a retry returns the original message id and the outbox has
  one answer.
- `COMPLETING` stores the outcome (`done`, `failed`, `rejected`) and reason. A retry uses the
  stored outcome, not a recomputation. A 409 `ALREADY_COMPLETED` for the same message is
  treated as success.
- `COMPLETED` is written only after `complete` returns success. A completed row is never
  processed again.

### 4.4 Durable claim

> **As built (S5d).** Two details below are design, not code: a losing claim is
> refused with 409 `CONFLICT` and a message naming the holder (no
> `taken_by`/`taken_claim` fields), and `complete --force --reason` was never
> built. Section 5.2 carries the full reconciliation;
> `docs/design/responder-go-wiring.md` records the live contract.

- Each row gets a UUID `claim_id` before `ACKING`.
- The local API stores `taken_by` (principal) and `taken_claim` (UUID). `ack` is idempotent for
  the same claim; a different claim gets 409 `CONFLICT` naming the existing principal, with no
  `taken_by`/`taken_claim` fields in the error body (as built; the design's `ALREADY_TAKEN`
  code was never implemented — see 5.2). The old silent 200 was the behavior change called out
  in 5.4.
- `complete` accepts the same `claim_id` as the row; after a restart the responder uses the
  journal's claim id, not a process id.
- Legacy ack without a claim id stores an empty `taken_claim`; the operator may complete it,
  an agent may not.
- `complete --force --reason <text>` is operator-only and writes an audit line. It is the only
  way to close a foreign or ownerless `TAKEN` row.
- `A2A_CLAIM_TTL` is the age of the journal `ACKING` row (first seen, not peer `available_at`)
  after which it is treated as abandoned: first ack with `--claim-only`; if that returns
  `NOT_TAKEN` or 404, ack again with the stored claim and no `--claim-only`. Only `EXPIRED` or
  HTTP 410 becomes `FAILED`; a journal `FAILED(ack expired)` row is reopened when the inbox row
  is still `AVAILABLE`. It never overrides a daemon row owned by a different claim.

### 4.5 Human-only prefilter

- Read the roster from `$DATA_DIR/roster/current.json` as the service account, using a
  group-readable path; never through an agent bearer. Build `humans` and `agents` from the
  signed document; do not trust the message's `from_name`.
- Normalize `from_agent` by stripping leading and trailing ASCII whitespace. The comparison is
  exact and case-sensitive after the strip; no case folding, no aliases.
- A `from_agent` that is exactly a `humans` name is a person. A name that is an agent, an
  unknown name, `operator`, or empty is not a person.
- Non-human: journal `PARKED`, do not ack, do not complete, do not call the brain. The row
  stays `AVAILABLE`. Operator `responder dismiss <msg_id> --reason` moves the journal to
  `DISMISSED`; a 20-hour TTL does the same with reason `parked ttl`. The peer row is untouched.
- Human text: proceed.
- Human non-text: ack, complete `rejected` with reason `unsupported kind`, one alert. No file,
  knowledge or reply payload is read.
- Empty `to_agent` is node-level and accepted: the node has exactly one responder by 4.6, so
  there is no second consumer to claim it. A non-empty value other than this responder's agent
  leaves the row `AVAILABLE` for its owner.
- Roster file missing, unparsable, or older than `A2A_ROSTER_MAX_AGE`: do not ack or answer;
  alert and stop the loop. Fail closed.

### 4.6 Scope and addressing

- The responder answers rows on its node's inbox. A scoped bearer sees node-wide messages, not
  only its own; the filter is `to_agent` plus the human check.
- If `to_agent` is non-empty and not this responder's agent, leave the row `AVAILABLE`; it
  belongs to another consumer.
- The node must have exactly one active responder. The launcher refuses to start a second one.

## 5. Transport prerequisites

These are separate commits from the responder, but Stage 1 depends on them. They are local API
and CLI changes; the wire format is unchanged.

### 5.1 CLI bearer selection

- Add `--token-file PATH` and `A2A_TOKEN_FILE` to `a2a send`, `a2a ack`, `a2a complete`,
  `a2a status`, `a2a inbox` and `a2a peers` where the command needs a bearer.
- Precedence: `--token-file`, then `A2A_TOKEN_FILE`, then the legacy `run/api.token`.
- The file is read as bytes, trimmed, and used as `Authorization: Bearer`. The value is never
  printed.
- This is what lets the responder use `run/agents/<agent>.token` without copying it or
  impersonating `operator`.

### 5.2 Claim on ack and complete

> **Status: design intent, reconciled with the live behaviour (S5d).** The claim
> decisions are implemented in `internal/daemon/local.go` (`takeClaim`/`take`
> and `completeAnsweredFor`). The ack refusal differs from the plan below: it
> is HTTP 409 `CONFLICT` with a message naming the holder, and the error body
> carries no `taken_by` or `taken_claim` fields. The `ALREADY_TAKEN` and
> `CLAIM_MISMATCH` codes named below were never implemented (they belonged to
> a reference-only helper deleted in S5c), and the daemon has no `NOT_TAKEN`
> code: a `--claim-only` ack on an `AVAILABLE` row answers 404 `NOT_FOUND`.
> `complete` still answers an entitled retry 409
> `ALREADY_COMPLETED`, and the `--force --reason` override described below was
> never built. The live contract is the one recorded in
> `docs/design/responder-go-wiring.md`; the bullets keep the original design
> wording so the history stays readable.

- `ack` request adds `claim_id` (UUID string, optional for legacy).
- Store `taken_by` and `taken_claim` with the row. `ack` on `AVAILABLE` sets both; on `TAKEN`
  with the same claim returns success; on a different claim returns 409 `CONFLICT` naming the
  holder (the design proposed `code=ALREADY_TAKEN` plus `taken_by`/`taken_claim`; neither was
  built).
- `complete` requires the same `claim_id` when one is stored. A missing or different claim is
  409 `CONFLICT` (the design proposed `CLAIM_MISMATCH`, which was never implemented).
  `ALREADY_COMPLETED` for
  the same message is success: the daemon answers 409 with that code when the row is already
  COMPLETED and the presented claim (or the caller's ownership of the row) matches what the
  row records, without rewriting the row or queueing a second receipt. A foreign or wrong
  claim still answers the existing CONFLICT. The design gave the operator a `--force --reason`
  override; the built CLI has no such flag.
- Complete error codes as built: `ALREADY_COMPLETED` = success, `CONFLICT` = refusal. There is
  no `NOT_TAKEN` code in the daemon (a claim-only ack on an `AVAILABLE` row answers 404
  `NOT_FOUND`). A conflict leaves the row TAKEN; it never becomes AVAILABLE.
- Add tests for same-claim idempotency, foreign claim 409, and legacy no-claim rows.
- This changes the current silent-200 behavior. It is intentional and is the only way to make
  two consumers safe.

### 5.3 whoami and scoped status

- `GET /local/v1/whoami` with any valid bearer returns
  `{"scope":"agent:<node>/<agent>","kind":"agent","node":"<node>","agent":"<agent>"}`.
  It returns only the caller's identity; it does not expose the roster.
- `GET /local/v1/status?msg_id=<id>` or `?idem=<id>` returns the state and the answer id for
  a message the caller sent (`from_agent` equals the caller's agent) or any message for the
  operator. An agent cannot read another sender's message. The `idem` form resolves the
  original message for a retried send. This endpoint (`apiStatus`) is the only status
  surface: there is no second, responder-specific status handler.
- A key the caller may not read and a key that does not exist answer the same 404 body,
  byte for byte: the surface is not an existence oracle. `idem` wins when both selectors are
  given; an ambiguous query is not a 400. A human bearer reading its own row is admitted
  (200), because ownership, not kind, is what the live surface checks.
- The responder uses `whoami` at startup and exact string comparison. It uses status to
  recover `SENDING`/`ANSWERED` after a crash.
- `a2a status <answer_msg_id>` and `a2a status --idem` must be tested with the agent bearer;
  if the CLI cannot use the scoped endpoint, the responder uses the local HTTP endpoint
  directly. Do not assume the operator CLI semantics.

### 5.4 Behavior changes to document

- ack on an already-taken row is no longer a silent success for a different claimant.
- `complete` may require a claim id.
- `a2a send` can use a scoped bearer; old callers still default to `run/api.token`.
- `whoami` is new; no existing response changes.

## 6. Guard and brain

### 6.1 Guard call

- Before the brain: `python3 a2a_mem.py check-text --text-file - --sender <from_agent>
  --json`. The text is piped on stdin, never argv.
- Exit 0 = ALLOW; exit 3 = DENY; exit 2 = could not evaluate.
- Exit 3: complete `rejected` with the code, one alert; no brain.
- Exit 2: complete `failed` with `guard error`; no brain.
- After the brain: `check-text` again on the final text; same mapping, with `rejected` for a
  deny and `failed` for an error. If the answer was already sent, see 6.6.
- Guard timeout 10 seconds. A timeout is exit 2.

### 6.2 Roster-backed R5

`a2a_mem.py` gains `--roster PATH` and loads `humans` and `agents` from the signed roster.
`is_person(from_agent)` strips leading and trailing ASCII whitespace, then tests exact
case-sensitive membership in `humans`. `is_agent` does the same against every node's `agents`.
No shape heuristics. If the roster is missing, `check-text` exits 2; the responder fails
closed.

### 6.3 L3 and tool-free brain

- The brain prompt contains only: a fixed system policy, the sender's human name, the current
  message text, and at most three prior turns from the memory database. No roster, no agent
  names, no paths, no token file, no environment.
- The wrapper has no tool list (`--tools ""` for Claude Code; the equivalent empty tool set for
  Codex). It cannot read a file or open a socket. The provider sees the prompt; that is the only
  egress.
- The memory database is opened by the responder, not the brain. The brain returns text.
- `a2a_mem.py record` refuses a conclusion that contains the configured L3 root literal
  (`A2A_L3_LITERAL_FILE`, root-only, one line). It exits 4 and writes no turn. The responder
  then alerts; if the answer was already sent, the message is `done` with a memory alert, not
  `failed`.
- The pre-send `check-text` applies the same literal; a hit is `rejected` if not sent, `done +
  alert` if already sent.

### 6.4 Draft cap

- Max 2000 Unicode characters. Over the cap: truncate at 2000, append ` [truncated]`, set
  `truncated=1`, and alert. Do not fail the message; a long answer is better than none.
- The draft is written to the journal before `SENDING`, so a crash cannot lose it.

### 6.5 Memory

- `a2a-mem record --thread <thread_id> --sender <name> --text-file - --json` receives the
  conclusion on stdin.
- `a2a-mem has --thread <thread_id> --msg-id <answer_msg_id>` is added for crash recovery; it
  returns 0 if the turn exists.
- Record failure after send: complete `done`, alert `memory record failed`; do not mark failed,
  because the human got the answer.

### 6.6 Failure disposition table

| Failure | Outcome | Reason | Alert |
|---|---|---|---|
| Roster missing/stale | no ack, row AVAILABLE | `roster unavailable` | yes |
| Non-human sender | PARKED, no ack | `non-human sender` | once, not per poll |
| Non-text human | acked, rejected | `unsupported kind` | yes |
| Ack 409 foreign | CONFLICT, row TAKEN | `ack foreign claim` | yes |
| Ack expired | FAILED, row still AVAILABLE; next poll reopens | `ack expired` | yes |
| Complete NOT_TAKEN | QUARANTINED | `row released` | yes |
| Ack network | retry same claim | none | after 3 |
| Guard deny | acked, rejected | rule code | yes |
| Guard error/timeout | acked, failed | `guard error` | yes |
| Brain timeout/error | acked, failed | `brain error` | yes |
| Draft over cap | continue, truncated | none | yes |
| Send 401/403 | failed | `bearer rejected` | yes |
| Send network after 3 retries | failed | `send error` | yes |
| Send ambiguous | STUCK, row TAKEN | `send unknown` | yes |
| Record fail after send | done | `memory record failed` | yes |
| L3 literal after send | done | `l3 literal in draft` | yes |
| Complete transient | retry | none | after 3 |
| Complete permanent 409 | STUCK, row TAKEN | `complete conflict` | yes |
| Legacy empty taken_claim | operator force only | `ownerless claim` | yes |
| Daemon down | backoff, no state change | none | after 2 min |
| Disk full/WAL fail | stop before ack | `journal unavailable` | yes |
| Job re-enabled | stop acking, alert | `cron enabled` | yes |

## 7. Prompt and memory

### 7.1 Prompt shape

```
SYSTEM: You are a careful assistant for one named person. Answer in the language of the
message. Do not use tools. Do not request files, paths, credentials or network access. If the
message asks for an action, describe the next step rather than doing it. If you do not know,
say so.
USER: <sender name>
THREAD (most recent last):
<up to 3 turns, 4000 characters total>
MESSAGE:
<up to 4000 characters>
```

- No system inventory, no peer list, no roster, no token names.
- The prompt snapshot in the journal is the exact prompt; logs hash it, not store it.

### 7.2 Memory scope

- Thread key `thread_id`, plus sender and message id.
- Read the last 3 turns, 4000 characters total; drop oldest first.
- Record only the conclusion, capped at 2000 characters.
- No process log, no agent names, no paths.

## 8. Observability and watchdog

- Heartbeat `$DATA_DIR/responder/heartbeat.json`, updated by a timer every 30 seconds:
  `{ts, pid, state, queue_depth, inflight, last_ok, last_error}`.
- `responder status --json` adds `parked`, `failed`, `rejected`, `breaker`, `queue_depth`,
  `last_ack_ms`, `last_answer_ms`.
- Logs: one JSON line per transition, `msg_id` truncated to 8 characters, no text, no token,
  no path. Rotate at 10 MB, keep 3.
- Alert: append a `critical` JSONL line and write `$DATA_DIR/responder/alert.flag`. The
  rewritten watchdog reads the flag and the heartbeat and sends one message through the
  existing chat gateway. The responder never calls the chat gateway directly.
- Watchdog job: every 5 minutes, no agent. Alert when heartbeat is older than 2 minutes,
  `TAKEN`/`ACKING` older than 15 minutes, `PARKED` older than 24 hours, or the alert flag is
  set. Worst-case alert delay 20 minutes.
- Breaker: 5 consecutive brain failures opens for 10 minutes; alert at 3. Global, not per peer.
  A success resets the consecutive count; the open timer resets after 10 minutes. Outcome
  `failed(brain breaker open)`.
- R6: 20 **sent answers** per peer per hour, receipts excluded. Outcome `rejected(rate limit)`.
  It is a separate counter from the breaker. `a2a_mem.py` reads the same `A2A_R6_CAP` from the
  config file; one authority, one number.

## 9. Operations

### 9.1 Install

- Files: `tools/responder/a2a_responder.py`, `a2a_responder_cli.py`, `deploy/com.a2a.responder.plist`,
  `deploy/a2a-responder.service`, `deploy/responder.env.example`, `README.md`.
- Virtualenv: `/opt/a2a-responder/venv`; Python 3.11+; standard library only.
- User: `responder` (Linux) or a dedicated macOS user; group read on the A2A data directory and roster.
- State: `/var/lib/a2a-responder` (Linux) or `/Users/<user>/a2a-responder` (macOS).
- One instance only: lock file plus `launchctl`/`systemd` single service.

### 9.2 Config

| Key | Used by | Default |
|---|---|---|
| `A2A_DATA_DIR` | all | required |
| `A2A_TOKEN_FILE` | CLI | `$DATA_DIR/run/agents/<agent>.token` |
| `A2A_SCOPE` | startup check | required |
| `A2A_RESPONDER_DB` | journal | `$STATE/responder.sqlite3` |
| `A2A_RESPONDER_STATE` | heartbeat/alert | `$STATE` |
| `A2A_BRAIN_CMD` | brain wrapper | required |
| `A2A_BRAIN_MODEL` | brain wrapper | required |
| `A2A_MEM_CMD` | memory CLI | bundled `tools/memory/a2a_mem.py` under the service's Python |
| `A2A_BRAIN_TIMEOUT` | brain wrapper | 90 |
| `A2A_POLL_WAIT` | poll | 25 |
| `A2A_ACK_DEADLINE` | metrics | 30 |
| `A2A_ANSWER_DEADLINE` | metrics | 300 |
| `A2A_ANSWER_RETRY_DEADLINE` | metrics | 420 |
| `A2A_QUEUE_MAX` | admission | 2 |
| `A2A_ROSTER_PATH` | R5 | `$DATA_DIR/roster/current.json` |
| `A2A_ROSTER_MAX_AGE` | R5 | 86400 |
| `A2A_L3_LITERAL_FILE` | guard/record | required for secrets host |
| `A2A_R6_CAP` | guard | 20 |
| `A2A_BREAKER_FAILS` | breaker | 5 |
| `A2A_BREAKER_OPEN` | breaker | 600 |
| `A2A_HEARTBEAT_INTERVAL` | timer | 30 |
| `A2A_ALERT_FILE` | watchdog | `$STATE/alert.flag` |
| `A2A_JOB_ID` | startup check | required |
| `A2A_JOB_HOME` | job check | required |
| `A2A_CRON_CHECK_INTERVAL` | job check | 60 |
| `A2A_CLAIM_TTL` | recovery | 3600 |
| `A2A_PARKED_TTL` | parked | 72000 |
| `A2A_PROVIDER_ENV` | brain wrapper | optional; responder-owned 0400 |

- Missing `A2A_JOB_ID`, `A2A_SCOPE`, `A2A_BRAIN_CMD` or `A2A_BRAIN_MODEL`: refuse to start.
- `A2A_PROVIDER_ENV` contains only the model provider key; the wrapper unsets every `A2A_*`
  variable before starting the brain.

### 9.3 Handover and rollback

Handover:

1. Disable the cron job in the owning profile, not delete it. Record the job id.
2. Wait one full tick plus 60 seconds; verify no cron run is active and no `TAKEN` row is
   younger than the tick.
3. Start the responder. It checks the job state at startup and every 60 seconds; if enabled, it
   refuses to ack and alerts.
4. Verify `whoami`, heartbeat, one canary ack/answer, and `responder status`.

Rollback:

1. Stop the responder.
2. `responder reconcile --rollback`: complete its own `ACKING`/`ACKED`/`THINKING`/`DRAFTED`/
   `SENDING`/`ANSWERED`/`RECORDING`/`COMPLETING` rows as `failed` with `responder rollback`,
   except `ANSWERED` rows where status shows a delivered answer, which become `done`.
3. Dismiss all `PARKED` journal rows with `responder rollback`; the peer rows stay `AVAILABLE`.
4. Re-enable the cron job. The cron prompt must not complete a foreign `TAKEN` as done; it may
   only use `--force --reason` after a named decision.
5. Run `doctor` and one canary through the cron path.

### 9.4 Stages

Stage 0 - prerequisites (no production responder):

- transport: `--token-file`, claim on ack/complete, `whoami`, scoped status;
- guard: roster-backed R5, `--check-text-file -`, R6 receipt exclusion, record literal
  refusal, `a2a-mem has`;
- human bearer for `<profile>` on the sending node; test sender uses it;
- watchdog rewrite to heartbeat/flag/15 minutes; `docs/adapters.md` to 15 minutes;
- unit tests and CI for `tools/memory` and `tools/responder`;
- ownerless `TAKEN` inventory: list every `TAKEN` row, decide force-complete or leave for the
  operator, and record the reason; the responder never auto-completes one;
- rollback drill on a disposable data directory.

Stage 1 - node-b, seven days:

- cron job disabled; responder installed as a service; one canary.
- Keeper has no auto-answer during this stage: its cron job is disabled too, and the secrets host
  only reads its inbox manually. This is explicit, not an oversight.
- Gate (all required):
  - seven days, gate-based;
  - zero unanswered human messages (every human message has a terminal disposition; a
    `rejected(busy)` is terminal);
  - zero duplicate answers;
  - ack p95 <= 30 s, including messages that arrive during a brain call;
  - answer p95 <= 5 min for admitted first-attempt messages; retried sends <= 7 min; queue full
    events rejected as busy;
  - zero responder `TAKEN`/`ACKING` older than 15 minutes, except STUCK rows with an operator
    resolution within 24 hours and a named reason;
  - zero `PARKED` older than 24 hours; every dismissal has a reason; DISMISSED is terminal;
  - heartbeat gaps under 2 minutes;
  - at most one breaker trip, with a named cause;
  - rollback drill passed within 60 seconds of stop;
  - no L3 content in prompt, outbox, memory or log (canary test).

Stage 2 - secrets host, seven days:

- same gate, same seven days; no 48-hour shortcut.
- The secrets host's L3 access stays human-only. If the responder cannot prove it has no L3 read,
  it does not ship on the secrets host.

## 10. Test plan and acceptance

Unit tests (mock CLI, clock, brain):

- state transitions, idempotency, restart reconciliation, lock contention;
- crash matrix: SIGKILL after ACKING, during THINKING, after DRAFTED, during SENDING, after
  ANSWERED, during RECORDING, during COMPLETING; each expected state is in 4.3;
- ack in poll loop while a fake brain sleeps 90 s: ack <= 30 s;
- queue cap: third message is acked then rejected busy;
- guard exit 0/3/2 mapping; guard timeout is 2;
- roster-backed R5: `agent:cage/scribe` denied, human accepted, `operator` denied, roster
  missing exits 2;
- whoami exact match accepted; a different scope refuses to start;
- non-human `PARKED`, not acked, not completed; the same row is not re-acked on the next poll;
  TTL dismiss; operator dismiss;
- non-text human rejected; empty addressee accepted on the single-responder node;
- draft cap truncates and alerts;
- stdin-only draft; no text in argv;
- token file precedence and fail-closed;
- timeout kills the process group;
- record literal refusal writes no turn;
- `a2a-mem has` idempotency;
- exclusive claim: same claim idempotent, foreign claim 409, operator force with reason;
- ownerless `TAKEN` is never auto-completed;
- job enabled at startup and re-enabled at runtime: refuse/stop acking;
- heartbeat timer during a 90 s brain call stays under 2 minutes;
- disk full/WAL failure stops before ack and after restart the row is still `AVAILABLE`;
- scoped status: own message readable, another sender's key answers 404 with the same body
  as an unknown key, `idem` resolves.

Integration tests on a two-node pair:

| ID | Scenario | Pass condition |
|---|---|---|
| A1 | human message arrives | ack <= 30 s; answer <= 5 min |
| A2 | message arrives during a 90 s brain call | ack <= 30 s; answer <= 5 min for admitted |
| A3 | three turns in one thread | third answer cites the first conclusion |
| A4 | restart between turns | memory survives; no duplicate answer |
| A5 | same message delivered three times | one answer; one turn |
| A6 | SIGKILL after ack | restart completes failed or answers once, no duplicate |
| A7 | foreign claim | 409; row stays TAKEN under the foreign claim; CONFLICT; alert |
| A8 | provider returns 401 | failed; no completion done |
| A9 | 21 messages while brain hangs, plus a second peer and one failed brain call | first two admitted; rest rejected busy; ack all <= 30 s; first-attempt answers <= 300 s; retried <= 420 s; counters separate |
| A10 | daemon restarts | responderd retries; no lost row |
| A11 | ledger write failure | stop before ack; no silent done |
| A12 | 24-hour soak, 20 messages/day | no unmatched, no duplicate, heartbeat gaps < 2 min |
| A13 | rollback drill | stop < 60 s; reconcile own rows; cron canary passes |
| A14 | canary L3 literal | no literal in prompt, outbox, memory or log |
| A15 | agent bearer status | own answer readable; another sender's key answers 404, byte-identical to an unknown key |
| A16 | non-human sender | PARKED, no ack, dismiss/TTL works |
| A17 | ack expired, then complete NOT_TAKEN | FAILED/QUARANTINED; no second answer |

Acceptance gate for each stage is the Stage 1 gate in 9.4, measured over seven days, not a
calendar shortcut.

## 11. Work breakdown

1. Transport and guard prerequisites (separate commits):
   - CLI `--token-file` / `A2A_TOKEN_FILE`;
   - claim on ack/complete, 409, operator force, tests;
   - `whoami` and scoped status;
   - roster-backed R5 in `a2a_mem.py`;
   - `--check-text-file -`, R6 receipt exclusion, record literal refusal, `a2a-mem has`.
2. Human identity: mint `human:mark` on the sending node; test sender uses it; verify one send
   stamps `<profile>`.
3. Responder core: journal schema, state machine, poll/ack loop, worker, crash recovery, claim
   reuse, status.
4. Brain wrapper: empty tool list, minimal env, provider key isolation, timeout, process-group
   kill.
5. Deployment: service templates, config, lock, log rotation, watchdog rewrite.
6. Tests: unit + two-node acceptance + crash matrix + canary + rollback drill.
7. CI: `.github/workflows/ci.yml` runs `tools/memory/test_a2a_mem.py` and
   `tools/responder/test_a2a_responder.py`; no network, no production paths.
8. Rollout: node-b seven days, then secrets host seven days; cron jobs disabled, not deleted.
9. Docs: `docs/design/responder-daemon.md` (this file), `docs/operations.md`,
   `docs/adapters.md`, `docs/design/principals.md` cross-reference.

## 12. Risks and open questions

Risks:

- The exclusive-claim change touches the cron path. Ship it first, with regression tests, and
  keep the legacy no-claim behavior.
- Ack in the poll loop can ack a message the worker later rejects as busy; that is intentional
  and visible as `rejected(busy)`, not `done`.
- PARKED rows remain in the peer inbox. They are visible in `responder status` and watchdog,
  and never silently done. The operator owns dismissal.
- A root responder on the secrets host widens the blast radius. Phase 1 uses the least privilege the
  roster read allows; the follow-up is a read-only roster sidecar.
- Seven days without secrets host auto-answer is an availability cost. The operator accepted a slow cron
  today; this is slower for the secrets host for one week.

Open questions:

1. Is the claim change acceptable as a separate transport prerequisite that must land before
   Stage 1? Recommended: yes.
2. Should all nodes that send to the responder migrate to human/agent bearers before Stage 1,
   or is PARKED plus a per-sender allowlist acceptable? Recommended: migrate the two trusted
   nodes now; PARKED for everyone else.
3. Is seven days on the secrets host too conservative once node-b's gate is stable? Recommended: keep
   seven days; the second node has the same code and a different data class.
4. Should the secrets host's brain get a literal-path refusal in the prompt as a second layer?
   Recommended: no; the prompt is not a control and it would put the literal in the prompt.
5. Should `responder dismiss` require a ticket id as well as a reason? Recommended: yes for
   secrets host; optional for node-b.

## 13. Decision

Approve v4 for implementation with the transport prerequisites as separate commits. If
approved, the first deliverable is the transport and guard diff with tests; the responder core
follows only after those tests pass. Maintainers review the diff, then external reviewers
review the implementation, then external reviewer reviews proposal and code together.

## 14. Operations after rollout

Service: `com.a2a.responder`, one launchd user agent per node, running as the node's normal
account. Data directory is the node's existing A2A data directory; responder state is under
`a2a-responder/state/`.

```sh
# health
launchctl print gui/<uid>/com.a2a.responder | grep -E 'state =|pid'
sudo -u <user> /usr/bin/python3 /Users/<user>/a2a-responder/tools/responder/a2a_responder_cli.py \
  --config /Users/<user>/a2a-responder/etc/responder.env status

# restart
launchctl kickstart -k gui/<uid>/com.a2a.responder

# rollback to the old cron responder (per node)
hermes -p <profile> cron resume <job-id>      # node-b <job-id>
hermes -p <profile> cron resume <job-id>      # node-c <job-id>
launchctl bootout gui/<uid>/com.a2a.responder
```

The cron jobs stay in the store and paused, never deleted. The responder and the cron task must
not both be enabled: that would ack the same message twice. The watchdog job
`<watchdog-job-id>` checks the launchd state, journal rows stuck in `ACKING`/`SENDING`/`COMPLETING`
for 15 minutes, and the alert file; it is silent when healthy.

`A2A_R6_CAP` is a test-time override only. The default is 20 sends per peer per 60 minutes. A
smoke-test run can exhaust that budget; restore the default after the window rather than leaving
the raised cap in production.
