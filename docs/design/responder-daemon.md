# Proposal: a resident A2A responder for the two trusted nodes

Status: draft for review (not implemented)
Author: Captain (mmini)
Reviewers: Mate (mmini2), Warden / Claude Code / Codex, Grok
Scope: one resident responder per trusted node, starting with Mate and then the keeper node
Related: `docs/design/principals.md`, `docs/adapters.md`, `docs/loop-guard.md`, `tools/memory/a2a_mem.py`

## 1. Summary

Today the responder is a Hermes cron job. A monitor script wakes an agent every five minutes
when the inbox fingerprint changes. The job works, but it is not a responder in the operational
sense: acknowledgement can take up to six minutes, a model stall can leave a message in `TAKEN`,
and the CLI has no supported way to use the per-agent bearer that the principals work introduced.

This proposal replaces the cron-driven answering path with a small resident process,
`a2a-responder`, supervised by launchd/systemd. The process owns the queue loop and the message
state machine. It calls a separately configured brain for the answer text, and it uses the
existing `a2a` CLI and `a2a-mem` helper for transport, guard rules and thread memory.

The first rollout is one node only. The second node follows after a quiet week and an explicit
go/no-go. The cron jobs remain defined but disabled, so rollback is a flag change, not a rebuild.

## 2. Current state and measured gaps

The current implementation is a gated cron job on each node:

- schedule: every 5 minutes;
- monitor: `a2a-inbox-monitor.sh` prints `msg_id|sender|kind`, or `T ...` for old `TAKEN` rows;
- agent prompt: read inbox, send receipt, ack, run guard, answer, record memory, complete;
- backlog watchdog: a second no-agent job every 10 minutes.

Measured on the live nodes on 2026-12-06:

- a tick is dispatched about 60 seconds after its scheduled minute, so the practical ack latency
  is five to six minutes, not the 30 seconds required by the acceptance criteria;
- the responder job has no hard process-group timeout; when the provider stalls, the Hermes run
  can abort with a provider error and the already-acked message stays in `TAKEN`;
- the prompt is the only thing enforcing the order ack -> guard -> answer -> complete. A model
  that skips a step is not stopped by code;
- the CLI reads the bearer from `$DATA_DIR/run/api.token` only. The per-agent tokens created by
  the principals migration (`run/agents/*.token`) cannot be selected by `a2a send`; a responder
  that passes `--from-agent` is therefore rejected by `AGENT_SCOPE`, and a responder that omits
  it still speaks as `operator`;
- the cron job's output is a Hermes session, not a machine-readable per-message audit trail;
- there is no per-node single-instance lock. Two schedulers or a manual run can race.

What is good and should be reused:

- `a2a inbox --wait 25s --json` already provides long polling and returns
  `{"messages":[...],"timed_out":bool}`;
- `a2a ack`, `a2a complete` and `a2a send --reply-to --idem` already implement the protocol
  primitives we need;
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
- G8: keep the transport daemon and its protocol unchanged.

Non-goals:

- group-chat answering;
- L3 plaintext handling or L3 storage;
- a cluster-wide model-routing decision;
- replacing the main Hermes agent or its interactive sessions;
- implementing new A2A protocol features.

## 4. Architecture

### 4.1 Components

```
+-------------------+       long poll        +------------------+
| a2a-responder     | ---------------------> | a2a daemon       |
| (resident Python) | <--------------------- | (unchanged)      |
+---------+---------+   CLI + agent bearer   +------------------+
          |
          |  guard / context / record
          v
+-------------------+       prompt         +------------------+
| a2a-mem (existing)|                      | brain             |
+-------------------+                      | (Hermes one-shot) |
                                           +------------------+
```

- `a2a-responder` is a single-file Python 3 program using only the standard library. It owns
  polling, filtering, locking, the state machine, retries, metrics and shutdown.
- The `a2a` CLI remains the only transport client. A new `--token-file` option (or
  `A2A_TOKEN_FILE`) selects the bearer; default behavior is unchanged.
- `a2a-mem` remains the only implementation of guard rules and thread memory.
- The brain is a command, not an import. The default is a dedicated Hermes profile run in
  one-shot mode with a pinned non-reasoning model. The command is configured per node and is
  invoked through a fixed wrapper, never through a shell string built from message text.
- launchd (macOS) or systemd (Linux) supervises the process and restarts it on exit.

### 4.2 Process lifecycle

1. Read config from `$DATA_DIR/responder/responder.env` (0600).
2. Open the state database and acquire `flock` on `$DATA_DIR/responder/responder.lock`.
   A second instance exits with code 0 and a log line; it never consumes the queue.
3. Reconcile local `TAKEN` messages:
   - if the state row says an answer was sent, complete it as `done`;
   - if the row says ack only, complete it as `failed` with
     `responder restart: acked but not answered`;
   - if there is no row, complete it as `failed` with `responder restart: orphaned TAKEN`.
   Reconciliation never re-answers.
4. Loop: `a2a inbox --wait 25s --json --data-dir "$DATA_DIR"`.
5. For each `AVAILABLE` message, process it sequentially; do not start a second brain call
   while one is running.
6. On `SIGTERM`, stop polling, finish the current message or complete it as failed, close the
   database, release the lock, exit 0.

### 4.3 Message state machine

```
AVAILABLE
   |  ack ok
   v
ACKED --(guard DENY)----------------------------> COMPLETED(done, reason)
   |
   | guard ALLOW
   v
THINKING --(timeout/error)-----------------------> COMPLETED(failed, reason)
   |
   | answer text
   v
ANSWERED --(send ok)--> MEMORY_RECORDED --> COMPLETED(done)
```

Every transition is written to SQLite before the next side effect. A crash between transitions
is recoverable from the row plus the transport state.

### 4.4 State database

`$DATA_DIR/responder/responder.db` (SQLite, 0600):

```
messages(
  msg_id TEXT PRIMARY KEY,
  peer TEXT NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  acked_at TEXT,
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
- Ignore `msg.reply`, receipt kinds and any non-text kind: ack and complete them as skipped,
  but never call the brain (R2).
- Sort by `created_at`, then `msg_id`, to make backlog drain deterministic.
- One message at a time. If five messages for the same peer are already queued, still process
  them in order; do not fan out.

## 5. Identity and privilege

### 5.1 CLI prerequisite: selectable bearer

Add to the CLI:

- a global `--token-file <path>` option for `send`, `inbox`, `ack`, `complete`, `status`,
  `peers` and `guard`-adjacent read commands;
- environment fallback `A2A_TOKEN_FILE`;
- precedence: flag, then environment, then `$DATA_DIR/run/api.token`;
- the file is read with the same 0600 expectations as `run/api.token`; a missing or unreadable
  file is a hard error, never a fallback to operator;
- tests: default operator path unchanged; agent token path produces the expected `from_agent`;
  a token scoped to one principal cannot send as another; a missing file fails closed.

This is a CLI-only change. It does not alter the daemon protocol or the roster.

### 5.2 Responder identity

- Config carries `AGENT_SCOPE=agent:<node>/<agent>` and `TOKEN_FILE=$DATA_DIR/run/agents/<agent>.token`.
- Every CLI call uses `--token-file "$TOKEN_FILE"`.
- The responder asserts at startup that the token resolves to the configured scope; if not, it
  refuses to start.
- The responder never passes `--from-agent` to override the token. `from_agent` is derived by
  the daemon. This removes the current "speak as operator" fallback entirely.

### 5.3 Privilege separation

The transport data directory is root-owned because the daemon must be able to dial. The
responder should not be a root shell for a language model.

Recommended shape:

- run `a2a-responder` as the node's service account (`mate` or `keeper`), not root;
- install a small wrapper `/usr/local/libexec/a2a-responder-cli` owned by root, mode 0755,
  which accepts only `inbox`, `ack`, `complete`, `send`, `status` and `peers` and execs the
  real `a2a` with the fixed data directory and token file;
- a sudoers drop-in allows the service account to run only that wrapper, with no wildcard;
- the brain profile has no shell, no `sudo`, no A2A tools and no file-write tools. It receives
  message text and memory in its prompt and returns text only.

If the platform cannot support the wrapper in the first iteration, the fallback is to run the
responder as root but keep the brain tool-free. That is a documented exception, not the target.

## 6. Safety rules

The responder calls the guard before the brain:

```
a2a-mem guard --msg-id "$MSG" --data-dir "$DATA_DIR" --db "$MEM_DB"
```

- exit 0 (`ALLOW`): continue;
- exit 3 (`DENY R?`): do not call the brain; complete as `done` with the denial code;
- exit 2 (`could not be evaluated`): do not answer; complete as `failed` with the reason.

Before sending the draft:

```
a2a-mem guard --msg-id "$MSG" --check-text "$DRAFT" ...
```

- `DENY A6` or `DENY R3`: do not send; complete as `done` with the code.

Additional code-level rules:

- only `msg.text`;
- no answer to a message whose sender is an agent; R5 covers this, but the responder also
  refuses to call the brain for a `from_agent` that is not a human principal in the roster;
- round cap is enforced by the guard (A5); on cap, ack + complete, no body, no terminal
  sentence;
- per-peer send budget is enforced by the guard (R6); on refusal, complete with the reason;
- no retry of a model timeout; a failed message is completed `failed` and left for a human;
- no answer is ever sent without `--reply-to <msg_id>` and `--idem ans-<msg_id>`;
- the draft is capped at 2000 characters before it reaches the CLI.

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
- no A2A tools, no shell, no file-write tools;
- system prompt: the node's identity, the guard rules, the L3 boundary, the 2000-character cap,
  and "return only the answer text; do not send messages yourself";
- hard timeout 90 seconds, measured from process start; on timeout kill the entire process
  group (`start_new_session=True`, `killpg(SIGKILL)`), then complete as failed.

The prompt includes:

- the incoming message (`from`, `msg_id`, `kind`, `text`, `in_reply_to`);
- the thread memory from `a2a-mem context`;
- a small read-only snapshot: `a2a peers` and `a2a status` for the local node;
- the current time and the node name.

No bearer, API key, private key or L3 content is placed in the prompt or the log.

## 8. Observability and failure handling

- JSONL log `$DATA_DIR/responder/log.jsonl`, one line per transition:
  `ts`, `msg_id`, `peer`, `phase`, `duration_ms`, `outcome`, `error`. Message bodies are not
  logged.
- `responder status` prints: pid, started_at, last_poll_at, available, taken, answered_today,
  failed_today, breaker state, last error.
- Heartbeat file `$DATA_DIR/responder/heartbeat.json`, updated every poll.
- The existing backlog watchdog remains, but reads the heartbeat and the responder status; it
  alerts only on a state change (heartbeat older than two minutes, `TAKEN` older than 15
  minutes, or three consecutive failures).
- Circuit breaker: at most 20 brain calls per rolling hour and at most 5 consecutive failures.
  When open, the responder still acks and completes incoming messages as `failed` with
  `breaker open`, and writes one alert.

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
A2A_MEM_DB=...
RESPONDER_POLL_WAIT=25s
RESPONDER_BRAIN_TIMEOUT=90s
RESPONDER_MAX_DRAFT=2000
RESPONDER_MAX_CALLS_PER_HOUR=20
RESPONDER_MAX_FAILURES=5
```

### 9.3 Rollout

Stage 0 (prerequisite): CLI `--token-file` change, tests, and a clean build; deploy the new
binary to both nodes.

Stage 1 (one node only): install the responder, its wrapper and its launchd job on Mate.
Disable the Mate cron answering job (`A2A inbox handling`) but keep its definition. The keeper
node keeps its cron job disabled for answering during this stage, so exactly one node answers.
Run for seven days.

Stage 2: if Stage 1 is quiet (no loops, no `TAKEN` older than 15 minutes, no unanswered human
message), install on the keeper node. Disable its cron answering job. Keep both responders
running only after the guard has been exercised in both directions.

Rollback at any point:

```
launchctl bootout system /Library/LaunchDaemons/org.a2a.responder.plist
# re-enable the existing cron job
```

Messages that were `AVAILABLE` stay `AVAILABLE`; the cron job consumes them on its next tick.
No data migration is required.

## 10. Test plan and acceptance

Unit tests (mock CLI, clock and brain):

- state transitions, idempotency, restart reconciliation, lock contention;
- guard exit 0/3/2 mapping;
- draft cap and secret-shape refusal;
- token file precedence and fail-closed behavior;
- timeout kills the process group.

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

Acceptance evidence is command output and database rows, not a narrative report.

## 11. Work breakdown

1. CLI: `--token-file` / `A2A_TOKEN_FILE`, tests, docs. (small Go change)
2. Responder: loop, state DB, lock, reconciliation, guard calls, brain wrapper, status. (Python)
3. Deployment: launchd/systemd templates, config, wrapper, sudoers drop-in. (ops)
4. Tests: unit + two-node acceptance + fault injection. (Python/shell)
5. Rollout: Mate, seven days, then keeper; cron jobs disabled, not deleted.

Estimated effort: 2-3 days for implementation and unit tests; 1 day for integration; 7 days
soak before the second node.

## 12. Open questions for reviewers

1. Is a tool-free brain acceptable for the first rollout, or must the responder retain the
   current agent's tool access? If tools are required, which exact tools and which profile?
2. Is the service-account + sudo wrapper worth the setup cost, or should the first rollout run
   as root with a tool-free brain and revisit privilege separation later?
3. Should the responder answer only human principals, or also trusted agent principals when
   the guard allows? Current guard R5 says human only; confirm this remains the rule.
4. Should the second node be enabled after seven days, or after a shorter fixed window with a
   lower per-peer cap?
5. Does the keeper node's L3 role require an additional hard block (for example, refusing any
   prompt containing an L3 path) beyond the guard's A6 check?
