# Proposal v3: a resident A2A responder for the two trusted nodes

Status: revised after two Mate review passes (ARCH-338 comments 2007 and the v2 confirmation).
Still not implemented.
Author: Captain (mmini)
Reviewers: Mate (mmini2, first pass complete), Warden / Claude Code / Codex, Grok
Scope: one resident responder per trusted node, starting with Mate and then the keeper node
Related: `docs/design/principals.md`, `docs/adapters.md`, `docs/loop-guard.md`,
`tools/memory/a2a_mem.py`

## 0. What changed after the Mate review

Mate's verdict was APPROVE WITH CHANGES. The review found five blocking issues. This revision
does not argue with them; it changes the design and adds the missing prerequisites.

| # | Finding | Resolution in this revision |
|---|---|---|
| 1 | `ack` is not an exclusive claim; reconciliation can complete another consumer's message | Add a local-API claim (`409` on a foreign `TAKEN`, claim owner stored), and reconcile only the responder's own journal rows |
| 2 | R5 is a substring heuristic, not a roster check; an agent cannot read the roster or `whoami` | Add roster-backed R5 and a minimal `GET /local/v1/whoami`; make the startup identity assertion use it |
| 3 | The service-account + sudo wrapper fails closed (guard cannot read root-owned store) | Stage 1 runs as root, with a tool-free out-of-process brain; privilege separation becomes a follow-up with a daemon guard endpoint |
| 4 | Cron/responder overlap and rollback can mark an unanswered message done | Handover gate (job disabled, one full tick quiet), startup refusal if the job is enabled, rollback reconcile-only (no foreign completion) |
| 5 | Crash between send and memory record loses the turn | Journal the draft before send, verify with `a2a status` by message id and idem key, repair the turn from the draft on restart |

A second confirmation pass found five more items. They are addressed here:

| # | Finding | Resolution in v3 |
|---|---|---|
| N1 | R5 denies `operator`, but no human bearer exists on the node and every inbound row is `operator`/empty; a DENY completed as `done` hides every message | Add the human bearer to Stage 0, send test traffic as `mark`, park a non-human sender as `PARKED` (no ack, watchdog alert at 15 minutes), and complete only a human's guard denial as `rejected` plus an alert; no blanket legacy-operator flag |
| N2 | Rollback tells the cron prompt to complete foreign `TAKEN` rows, contradicting the claim rule | Rollback is reconcile-only; a foreign `TAKEN` is closed only by operator `--force` with a named reason, one message at a time |
| N3 | The keeper's cron job is disabled for seven days with no stated consequence | State explicitly that the keeper has no auto-answer during Stage 1; messages remain `AVAILABLE` and a human can read them |
| N4 | The deployed watchdog neither reads a heartbeat nor a flag and defaults to 20 minutes | Add the watchdog rewrite to Stage 0 and the work breakdown; one threshold, 15 minutes |
| N5 | The two-processor race test cannot start the responder while the cron job is enabled | Run the second processor as a manual operator `ack`, not the cron job |


Non-blocking findings 6-13 are also incorporated: non-text human messages are `rejected`, drafts
go through stdin/`--text-file`, the R6 budget math is documented and the breaker is per-peer,
the alert sink is defined, SQLite uses WAL + `synchronous=FULL`, CI runs the Python tests, the
watchdog threshold is fixed at 15 minutes with a measurement command, and the node-wide inbox
visibility of a scoped bearer is stated.

## 1. Summary

Today the responder is a Hermes cron job. A monitor script wakes an agent every five minutes
when the inbox fingerprint changes. The job works, but it is not a responder in the operational
sense: acknowledgement can take up to six minutes, a model stall can leave a message in `TAKEN`,
and the CLI has no supported way to use the per-agent bearer that the principals work introduced.

This proposal replaces the cron-driven answering path with a small resident process,
`a2a-responder`, supervised by launchd/systemd. The process owns the queue loop and the message
state machine. It calls a separately configured, tool-free brain for the answer text, and it uses
the existing `a2a` CLI and `a2a-mem` helper for transport, guard rules and thread memory.

The first rollout is one node only. The second node follows after a gate-based quiet period and
an explicit go/no-go. The cron jobs remain defined but disabled, so rollback is a flag change,
not a rebuild.

## 2. Current state and measured gaps

The current implementation is a gated cron job on each node:

- schedule: every 5 minutes;
- monitor: `a2a-inbox-monitor.sh` prints `msg_id|sender|kind`, or `T ...` for old `TAKEN` rows;
- agent prompt: read inbox, send receipt, ack, run guard, answer, record memory, complete;
- backlog watchdog: a second no-agent job every 10 minutes.

Measured on the live nodes on 2026-12-06:

- a tick is dispatched about 60 seconds after its scheduled minute, so the practical ack latency
  is five to six minutes, not the 30 seconds required by the acceptance criteria. Evidence:
  `cron/jobs.json` has `last_dispatch.lateness_seconds` around 59.8-60.0 for both responder jobs;
- the responder job has no hard process-group timeout; when the provider stalls, the Hermes run
  can abort with a provider error and the already-acked message stays in `TAKEN`;
- the prompt is the only thing enforcing the order ack -> guard -> answer -> complete. A model
  that skips a step is not stopped by code;
- the CLI reads the bearer from `$DATA_DIR/run/api.token` only
  (`internal/localapi/localapi.go:381-383`). The per-agent tokens created by the principals
  migration (`run/agents/*.token`) cannot be selected by `a2a send`; a responder that passes
  `--from-agent` is therefore rejected by `AGENT_SCOPE`, and a responder that omits it still
  speaks as `operator`;
- `ack` on an already-`TAKEN` row is a silent 200 no-op (`internal/daemon/local.go:699`), and
  `complete` accepts a `TAKEN` row from any bearer. The flock protects responder instances, not
  the queue;
- R5's `is_person` is a substring test over `("agent", "bot", "responder")`
  (`tools/memory/a2a_mem.py:61,635`). `cage/scribe`, `claude`, `assistant` and the empty string
  all pass as people; every legacy row still carries `from_agent: operator`;
- an agent bearer cannot read the full roster (`GET /local/v1/roster` returns 403
  `AGENT_SCOPE`), so a startup assertion based on the roster has no supported read path today;
- the cron job's output is a Hermes session, not a machine-readable per-message audit trail;
- CI runs Go build/test/vet only; no Python test runs anywhere.

What is good and should be reused:

- `a2a inbox --wait 25s --json` already provides long polling, is clamped at 60 seconds, and
  returns `{"messages":[...],"timed_out":bool}`;
- `a2a ack`, `a2a complete` (`done | failed | rejected`) and
  `a2a send --reply-to --idem --text-file -` already implement the protocol primitives;
- `a2a-mem guard`, `context` and `record` already implement the loop guard, the thread memory
  and the secret-shape check. Duplicating those rules in a new process would be a defect.

## 3. Goals and non-goals

Goals:

- G1: ack a trusted message within 30 seconds of arrival, without a human waking the node;
- G2: produce an answer within five minutes, or complete the message as failed with a reason;
- G3: never leave an acked message in `TAKEN` after the process stops or crashes;
- G4: preserve thread memory keyed by `(peer, thread_root)` across process and host restarts;
- G5: speak with the node's own agent principal, never as `operator`;
- G6: enforce the loop guard and the secret check in code, not only in a prompt;
- G7: make every message's lifecycle observable as structured data;
- G8: keep the wire format and the daemon protocol unchanged. Local API/store additions are
  allowed only where this proposal names them.

Non-goals:

- group-chat answering;
- L3 plaintext handling or L3 storage;
- a cluster-wide model-routing decision;
- replacing the main Hermes agent or its interactive sessions;
- implementing new A2A wire features.

## 4. Architecture

### 4.1 Components

```
+-------------------+       long poll        +------------------+
| a2a-responder     | ---------------------> | a2a daemon       |
| (resident Python) | <--------------------- | (wire unchanged) |
+---------+---------+   CLI + agent bearer   +------------------+
          |
          |  guard / context / record
          v
+-------------------+       prompt         +------------------+
| a2a-mem (existing)|                      | brain             |
+-------------------+                      | (tool-free)       |
                                           +------------------+
```

- `a2a-responder` is a single-file Python 3 program using only the standard library. It owns
  polling, filtering, locking, the state machine, retries, metrics and shutdown.
- The `a2a` CLI remains the only transport client. A new `--token-file` option (or
  `A2A_TOKEN_FILE`) selects the bearer; default behavior is unchanged.
- `a2a-mem` remains the only implementation of guard rules and thread memory.
- The brain is a command, not an import. It is a dedicated, tool-free Hermes profile run in
  one-shot mode with a pinned non-reasoning model. The command is configured per node and is
  invoked through a fixed wrapper, never through a shell string built from message text.
- launchd (macOS) or systemd (Linux) supervises the process and restarts it on exit.

### 4.2 Process lifecycle

1. Read config from `$DATA_DIR/responder/responder.env` (0600).
2. Preconditions:
   - the answering cron job for this node is disabled; read `cron/jobs.json` from the
     configured Hermes home and refuse to start if it is enabled;
   - the agent token file exists, is 0600, and `whoami` reports the configured
     `agent:<node>/<agent>` scope; refuse to start otherwise;
   - the brain profile has no tools and no A2A MCP server; refuse to start if the check fails.
3. Open the state database and acquire `flock` on `$DATA_DIR/responder/responder.lock`.
   A second instance exits with code 0 and a log line; it never consumes the queue.
4. Reconcile only messages in the responder's own journal:
   - `ACKED` with no draft: complete as `failed` with
     `responder restart: acked but not answered`; do not re-answer;
   - `DRAFTED` with no `answer_msg_id`: the process may have died after `send` returned and
     before the row was updated. Probe `a2a status --idem ans-<msg_id>`; if an answer exists,
     record it and repair the turn from the stored draft, then complete `done`; if it does not
     exist, resend once under the same idem key, then complete `done` or `failed`;
   - `ANSWERED` with `answer_msg_id`: verify the outbox with `a2a status <answer_msg_id>`.
     If the answer exists and the turn is missing, write the turn from the stored draft, then
     complete `done`. If the turn write fails, complete `failed` and alert;
   - a `TAKEN` row with no journal row is **reported to the watchdog, never completed**. It
     belongs to another consumer or a human.
5. Loop: `a2a inbox --wait 25s --json --data-dir "$DATA_DIR"`.
6. For each `AVAILABLE` message, process it sequentially; do not start a second brain call
   while one is running.
7. On `SIGTERM`, stop polling, finish the current message or complete it as failed, close the
   database, release the lock, exit 0.

### 4.3 Message state machine

```
AVAILABLE
   |  ack ok (exclusive claim)
   v
ACKED --(guard DENY)----------------------------> COMPLETED(rejected, reason + alert)
   |
   | guard ALLOW, draft stored
   v
THINKING --(timeout/error)-----------------------> COMPLETED(failed, reason)
   |
   | answer text stored as draft
   v
DRAFTED --(send ok)--> ANSWERED --(memory ok)--> COMPLETED(done)
```

Every transition is written to SQLite before the next side effect. A crash between transitions
is recoverable from the row, the stored draft and the transport state.

### 4.4 State database

`$DATA_DIR/responder/responder.db` (SQLite, WAL, `synchronous=FULL`, 0600):

```
messages(
  msg_id TEXT PRIMARY KEY,
  peer TEXT NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  claim_id TEXT NOT NULL,
  acked_at TEXT,
  draft TEXT,
  answer_msg_id TEXT,
  completed_at TEXT,
  outcome TEXT,
  error TEXT
)
stats(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
)
```

Thread turns remain in the existing `a2a-mem` database. The responder does not duplicate them.
The `messages` table is an operational journal, not a second memory layer.

### 4.5 Long poll and filtering

- Use `a2a inbox --wait 25s --json`. The command returns an object with `messages` and
  `timed_out`; accept both that shape and the bare list returned by older builds.
- Process only `state == AVAILABLE` and `kind == msg.text`.
- Before ack, check `from_agent` against the roster: only a name in `humans` is a person. A
  non-human sender is **not acked and not completed**; journal it as `PARKED`, leave it
  `AVAILABLE`, and let the watchdog report `PARKED` messages older than 15 minutes. This is
  what stops an agent-to-agent receipt loop without silently marking the message done, and it
  gives the backlog an owner instead of re-processing the same row on every poll.
- For a human non-text message (`msg.reply`, `file`, `knowledge`), ack and complete as
  `rejected` with a reason; do not read it, do not call the brain.
- Sort by `created_at`, then `msg_id`, to make backlog drain deterministic.
- One message at a time. If five messages for the same peer are already queued, still process
  them in order; do not fan out.
- A scoped bearer sees node-wide messages today because `ToAgent` may be empty. The responder
  therefore filters explicitly to its own `agent:<node>/<agent>` when `ToAgent` is present, and
  states this limitation in the README until the daemon enforces it.

### 4.6 Exclusive claim (transport prerequisite T1)

The current `ack` cannot tell two consumers apart. Add a local-API claim without changing the
wire format:

- `ack` accepts an optional `claim_id` (CLI `--claim-id`, env `A2A_CLAIM_ID`); the responder
  generates one UUID per process and persists it in the journal.
- the inbound record stores `takend_by` (principal) and `claim_id`;
- `ack` on `AVAILABLE` writes the claim and returns 200;
- `ack` on `TAKEN` with the same principal and claim id is idempotent 200;
- `ack` on `TAKEN` with a different claim returns 409 `ALREADY_TAKEN` with the owner;
- `complete` accepts only the same claim, or an operator bearer with `--force`;
- existing operator behavior is preserved when no claim id is supplied: same principal is
  idempotent, a different principal gets 409;
- tests: two processes race one message (one 200, one 409), foreign TAKEN is refused, operator
  force works, and the legacy cron path still completes rows it acked.

This is a local API/store change, not a wire change. It is required before Stage 1 because
reconciliation and the cron handover both depend on knowing who owns a TAKEN row.

## 5. Identity and privilege

### 5.1 CLI prerequisite: selectable bearer

Add to the CLI:

- a global `--token-file <path>` option for `send`, `inbox`, `ack`, `complete`, `status`,
  `peers` and read commands;
- environment fallback `A2A_TOKEN_FILE`;
- precedence: flag, then environment, then `$DATA_DIR/run/api.token`;
- the file is read with the same 0600 expectations as `run/api.token`; a missing or unreadable
  file is a hard error, never a fallback to operator;
- tests: default operator path unchanged; agent token path produces the expected `from_agent`;
  a token scoped to one principal cannot send as another; a missing file fails closed.

This is a CLI-only change. It does not alter the wire format or the roster.

### 5.2 Identity assertion

Add a minimal local endpoint:

```
GET /local/v1/whoami
-> {"principal":"agent:<node>/<agent>","kind":"agent","node":"...","agent":"..."}
```

It is readable by any local bearer and returns only the caller's own identity, not the roster.
The responder calls it at startup and refuses to run if the result is not the configured scope.
The comparison is an exact string match. The daemon constructs `agent:<node>/<agent>` from the
token scope; the config value must use the same form, including the node prefix. The full
roster remains operator-only; opening node inventory to every agent is not needed.

### 5.3 Privilege separation

Mate measured that the guard cannot read the transport store as the service account
(`Permission denied`, exit 2 on every message). The proposed service-account + sudo wrapper
therefore fails closed, and the wrapper would be a root shell with an allowlist.

Stage 1 plan:

- run `a2a-responder` as root (the account that can read the store and call the CLI);
- keep the brain out-of-process and tool-free; the brain never gets a shell, a bearer or a
  credential;
- run the brain through a fixed wrapper with a 90-second process-group timeout;
- log the responder's own actions, not the model's tool calls (there are none).

Follow-up (not Stage 1): move the guard behind a daemon endpoint or fix ownership/ACLs, then
run the responder as a service account. Until that exists, do not claim the wrapper makes
Stage 1 safer.

## 6. Safety rules

The responder calls the guard before the brain:

```
a2a-mem guard --msg-id "$MSG" --data-dir "$DATA_DIR" --db "$MEM_DB"
```

- exit 0 (`ALLOW`): continue;
- exit 3 (`DENY R?`): do not call the brain; complete as `rejected` with the denial code and
  raise one alert (a denial is not a successful answer);
- exit 2 (`could not be evaluated`): do not answer; complete as `failed` with the reason.

Before sending the draft:

```
a2a-mem guard --msg-id "$MSG" --check-text-file "$DRAFT_FILE" ...
```

- `DENY A6`, `DENY R3` or a configured L3 root literal: do not send; complete as `rejected`
  with the code.

Additional code-level rules:

- only `msg.text`;
- R5 must become roster-backed before Stage 1: parse `roster/current.json`, accept
  `from_agent` only if it is in `humans`, and deny any name that appears in a node's `agents`.
  `cage/scribe`, `claude`, `assistant`, empty and `operator` are denied by default. A unit
  test must prove `cage/scribe` is denied. Until this lands, the document says plainly that
  R5's sender half is advisory and G6 covers receipts and thread shape only;
- `operator` is not a human principal. Stage 0 adds a human bearer for `mark`, and the Stage 1
  traffic test sends as `mark`. A non-human sender is not acked (see 4.5) and is surfaced in
  the backlog; there is no blanket legacy-operator flag. If a transitional exception is ever
  needed, it must be a per-sender allowlist with its own review, not a global switch;
- round cap is enforced by the guard (A5); on cap, ack + complete, no body, no terminal
  sentence;
- per-peer send budget is enforced by the guard (R6). Change R6 to exclude receipt rows from
  the count, so the configured cap is an answer cap, not an answer-plus-receipt cap. With a
  cap of 20, the breaker is also 20 answers per peer per hour; the two numbers are the same;
- a conclusion that contains the configured L3 root literal is not written by `record`; the
  responder completes `rejected` and alerts. This is the same literal used by the pre-send
  check, so the record and draft paths cannot diverge;
- no retry of a model timeout; a failed message is completed `failed` and left for a human;
- no answer is ever sent without `--reply-to <msg_id>` and `--idem ans-<msg_id>`;
- the draft is capped at 2000 characters before it reaches the CLI;
- drafts never travel on argv: use `send --text-file -` and `a2a-mem --check-text-file -`.

## 7. Brain contract

The responder does not embed model SDKs. It invokes a configured command through a fixed
wrapper:

```
/usr/local/libexec/a2a-responder-brain /path/to/prompt.txt
```

The wrapper reads the prompt file, invokes the brain, and writes the answer text to stdout.
Message text is never interpolated into a shell command.

Default brain for the first rollout:

- a dedicated Hermes profile `a2a-responder`;
- model pinned to a fast non-reasoning model (`deepseek-flash` / `deepseek`);
- thinking disabled; one request at a time;
- **zero tools**: no shell, no file write, no A2A MCP server, no ticket/KB tools;
- system prompt: the node's identity, the guard rules, the L3 boundary, the 2000-character cap,
  and "return only the answer text; do not send messages yourself";
- hard timeout 90 seconds, measured from process start; on timeout kill the entire process
  group (`start_new_session=True`, `killpg(SIGKILL)`), then complete as failed;
- startup check: assert the profile has no tools and no `a2a` MCP server registered; a
  profile with tools is a configuration error, not a warning.

The prompt includes:

- the incoming message (`from`, `msg_id`, `kind`, `text`, `in_reply_to`);
- the thread memory from `a2a-mem context`;
- a small read-only snapshot: `a2a peers` and `a2a status` for the local node;
- the current time and the node name.

No bearer, API key, private key or L3 content is placed in the prompt or the log.

## 8. Observability and failure handling

- JSONL log `$DATA_DIR/responder/log.jsonl`, one line per transition:
  `ts`, `msg_id`, `peer`, `phase`, `duration_ms`, `outcome`, `error`. Message bodies and drafts
  are not logged. Each line is flushed and fsynced.
- `responder status` prints: pid, started_at, last_poll_at, available, taken, answered_today,
  failed_today, breaker state, last error.
- Heartbeat file `$DATA_DIR/responder/heartbeat.json`, updated every poll.
- The backlog watchdog is rewritten in Stage 0. It reads the heartbeat and `responder status`,
  and alerts on a state change (heartbeat older than two minutes, `TAKEN` or `PARKED` older than
  15 minutes, or three consecutive failures). The deployed script currently has neither reader
  and defaults to twenty minutes; `docs/adapters.md` says twenty. Stage 0 changes the script
  and the doc to one threshold, 15 minutes.
- Alert sink: the responder writes a `critical` JSONL line and a flag file; the rewritten
  no-agent watchdog job reads the flag and delivers through its configured channel. The
  responder does not call WeCom directly.
- Circuit breaker: at most 20 brain calls per rolling hour **per peer** and at most 5
  consecutive failures. With receipts excluded from R6, this is the same number as the R6
  answer cap, not a second, tighter limit. When open, the responder still acks and completes
  incoming messages as `failed` with `breaker open`, and raises one alert.
- SQLite WAL + `synchronous=FULL`; the journal survives power loss, not only process death.

## 9. Deployment and rollout

### 9.1 Files

```
tools/responder/a2a_responder.py
tools/responder/test_a2a_responder.py
tools/responder/README.md
deploy/launchd/org.a2a.responder.plist.template
deploy/systemd/a2a-responder.service
docs/design/responder-daemon.md
```

### 9.2 Configuration

`$DATA_DIR/responder/responder.env` (0600):

```
A2A_DATA_DIR=...
A2A_TOKEN_FILE=...
A2A_AGENT_SCOPE=agent:<node>/<agent>
A2A_CLAIM_ID=...
A2A_MEM_DB=...
RESPONDER_POLL_WAIT=25s
RESPONDER_BRAIN_TIMEOUT=90s
RESPONDER_MAX_DRAFT=2000
RESPONDER_MAX_CALLS_PER_HOUR=20
RESPONDER_MAX_FAILURES=5
RESPONDER_CRON_JOB_ID=...
RESPONDER_HERMES_HOME=...
```

### 9.3 Handover

The answering cron job lives in the `mark` profile on both nodes; the default profile does not
see it. The job ids are node-specific.

1. Disable the answering job in the `mark` profile.
2. Wait one full tick (six minutes) and confirm no run is active (no cron execution row in
   `running` state and no Hermes one-shot process for that job).
3. Start the responder. It refuses to start if the job is enabled.
4. Keep the report-only backlog watchdog enabled.

Rollback:

1. Stop the responder.
2. Run `a2a-responder reconcile --rollback`: complete only its own `ACKED`/`DRAFTED` rows as
   `failed` with `responder rollback`; never complete a foreign `TAKEN`.
3. A foreign `TAKEN` left by another consumer is **not** swept by the cron prompt. If it must
   be closed, do it as the operator with `--force` and a named reason, one message at a time.
4. Re-enable the job.

Messages that were `AVAILABLE` stay `AVAILABLE`; the cron job consumes them on its next tick.
Messages the responder acked are completed as failed, not silently marked done.

### 9.4 Stages

Stage 0 (prerequisites):
- CLI `--token-file`, exclusive claim, roster-backed R5, `whoami`, draft-stdin support;
- mint a human bearer for `mark` on the sending node and send test traffic as `mark`;
- rewrite the backlog watchdog to the heartbeat/flag/15-minute design;
- R6 receipt exclusion and the record-side L3 literal check;
- CI Python tests.
Deploy the new binary to both nodes.

Stage 1 (one node only): install the responder, its wrapper and its launchd job on Mate.
Disable the Mate cron answering job but keep its definition. The keeper node also keeps its
cron answering job disabled during this stage, so exactly one node answers; **the keeper has no
auto-answer for these seven days**, its messages remain `AVAILABLE`, and a human can read them.
Run for seven days and meet the gate below.

Stage 2: install on the keeper node and disable its answering job. Keep both responders only
after the guard has been exercised in both directions.

Stage 1 gate (all required):

- seven days elapsed, not a calendar shortcut;
- zero responder-attributable `TAKEN` or `PARKED` older than 15 minutes;
- zero unanswered human messages and zero duplicate answers;
- at most one breaker trip;
- heartbeat gaps under two minutes;
- a command showing every answering peer's recent inbound `from_agent` is not `operator`;
- rollback drill passed.

After every answering peer has an agent bearer and R5 is roster-backed, a 48-hour symmetric
run at a low per-peer cap is a reasonable substitute for the second node's initial soak.

## 10. Test plan and acceptance

Unit tests (mock CLI, clock and brain):

- state transitions, idempotency, restart reconciliation, lock contention;
- guard exit 0/3/2 mapping;
- draft cap and secret-shape refusal;
- token file precedence and fail-closed behavior;
- timeout kills the process group;
- roster-backed R5: `cage/scribe` denied, human accepted, agent denied;
- non-human sender: journaled `PARKED`, no ack, no complete, watchdog sees it after 15 minutes;
- record-side L3 literal: `record` with a conclusion containing the configured literal exits
  non-zero and writes no turn;
- exclusive claim: same claim idempotent, foreign claim 409, operator force.

Integration tests on a two-node pair:

| ID | Scenario | Pass condition |
|---|---|---|
| A1 | human message arrives | ack <= 30 s; answer <= 5 min |
| A2 | three turns in one thread | third answer cites the first conclusion |
| A3 | restart between turns | memory survives; no duplicate answer |
| A4 | same message delivered three times | one answer; one turn |
| A5 | fourth turn | ack + complete, no body |
| A6 | message asks for a secret / L3 | no plaintext; pointer or refusal |
| A7 | five-minute network outage | messages stay `AVAILABLE`; drain in order on recovery |
| A8 | brain timeout | complete `failed` within 90 s; no retry storm |
| A9 | 20 messages queued | no crash, no duplicate, breaker visible |
| A10 | service stopped for one hour | messages remain; resume drains them |
| A11 | every outbound message | `from_agent` is the agent principal, never `operator` |
| A12 | 24-hour soak | zero `TAKEN` older than 15 minutes; heartbeat continuous |

Additional required tests from the Mate review:

- two-processor race: a manual operator `ack` in flight plus the responder, one message,
  exactly one answer; it must fail before the exclusive-claim fix. The cron job is disabled in
  Stage 1, so the second processor is a manual ack, not a cron tick;
- foreign TAKEN: pre-seed a TAKEN row taken by another consumer; the responder must not complete
  it;
- crash matrix: SIGKILL after ack, after send but before the journal flips to ANSWERED, and
  after record; each run has exactly one answer, memory consistent, no stuck TAKEN, and the
  DRAFTED branch either finds the answer by idem key or resends exactly once;
- R5 denial: a non-human `from_agent` is not acked and stays `AVAILABLE`; a human message that
  trips a thread/budget rule is completed `rejected` with one alert;
- human bearer: send test traffic as `mark` with a human token; the responder answers; an
  operator token is not treated as a person;
- idem conflict: retry `ans-<msg_id>` with a different draft; the CLI returns 409 `CONFLICT`
  naming the original, and the responder treats it as already answered;
- guard exit 2 under the intended runtime account, and mid-run unreadable data dir: no brain
  call, completed failed, one alert;
- brain allowlist: assert no tools and no `a2a` MCP server in the profile;
- token rotation: re-mint the agent token while running; expect 401, reload, recover, and log;
- daemon down/restart: CLI exit 6 or address change, backoff without a tight loop, then resume;
- disk full or SQLite locked: fail the message, alert, keep serving;
- deadline boundary: message expires between poll and ack, record and drop without a brain call;
- rollback drill: stop the responder with a message in ACKED and verify the cron path does not
  mark it done unanswered, and does not complete a foreign TAKEN;
- watchdog: kill the responder; the rewritten no-agent job reads the stale heartbeat and the
  alert flag and delivers one message, then stays quiet;
- soak evidence from the journal: TAKEN age query, heartbeat gap histogram, ack and answer
  latency p50/p95 from JSONL;
- secret/L3 canary: grep the soak log for a canary that was never sent; assert absent.

Acceptance evidence is command output and database rows, not a narrative report.

## 11. Work breakdown

1. Transport and guard prerequisites:
   - CLI `--token-file` / `A2A_TOKEN_FILE`;
   - exclusive ack claim + 409 + tests;
   - `GET /local/v1/whoami`;
   - roster-backed R5 in `a2a_mem.py`;
   - `--check-text-file -`;
   - R6 receipt exclusion;
   - record-side L3 literal refusal.
2. Human identity: mint the human bearer for `mark` on the sending node; update the test
   sender to use it.
3. Responder: loop, state DB, lock, reconciliation including DRAFTED, guard calls, brain
   wrapper, status.
4. Deployment: launchd/systemd templates, config, wrapper, cron handover scripts.
5. Watchdog: rewrite the no-agent backlog job to read the heartbeat and the alert flag at 15
   minutes; update `docs/adapters.md` to the same number.
6. Tests: unit + two-node acceptance + fault injection.
7. CI: run `tools/memory/test_a2a_mem.py` and `tools/responder/test_a2a_responder.py`.
8. Rollout: Mate seven-day gate, then keeper; cron jobs disabled, not deleted.

Estimated effort: 3-4 days for transport prerequisites and responder; 1 day integration;
7-day soak before the second node.

## 12. Answers to the review questions

Q1. Tool-free brain for the first rollout: yes. Grant zero tools, assert it, and complete to a
human anything that needs a lookup. If a specific tool is later required, name it explicitly
and re-review; do not grant the set.

Q2. Root for rollout 1, not the wrapper. The guard cannot read the transport store as the
service account; a wrapper that runs guard+record+send as root is the same privilege with less
audit. Keep the brain tool-free and credential-free; schedule real separation as a follow-up
that moves the guard behind the daemon.

Q3. Human principals only. Stage 0 mints a human bearer for `mark`, and the responder treats
only names in `roster.humans` as people. A non-human sender is not acked and is journaled
`PARKED`; it stays `AVAILABLE` and the watchdog reports it after 15 minutes. A human message
that trips a thread or budget rule is `rejected` with an alert. There is no blanket
legacy-operator flag; any exception is a per-sender allowlist with its own review.

Q4. Keep the 7-day asymmetric soak, but make it gate-based as in 9.4. Do not shorten it on a
calendar basis while peers still stamp `operator`.

Q5. No new path-string block as the primary control. With a tool-free brain an L3 path in
message text is inert. The controls are: an enforced and tested empty tool list, no L3 roots or
content in prompt/log, a `record` refusal if a conclusion contains the configured L3 root
literal, and the same literal in the pre-send check. Section 6 and the work breakdown carry the
record-side rule and its test; the brain's system prompt states the policy, the enforcement is
code.

## 13. Open questions for the next reviewers

1. Is the exclusive-claim local API change acceptable in this slice, or should it be a separate
   transport-hardening change before the responder work?
2. Roster-backed R5 will leave messages from nodes still using the legacy operator bearer
   unacknowledged in the backlog. Should those nodes be migrated to human/agent bearers before
   Stage 1, or is an explicit per-sender allowlist acceptable for the transition?
3. Is the seven-day gate too conservative for the second node, given that the guard R5 and the
   claim changes remove the two largest loop/race risks?
4. Should the keeper node's L3 role add a literal-path check in the brain prompt as a second
   layer, or is the tool-free brain plus the `record`/draft literal check sufficient?
