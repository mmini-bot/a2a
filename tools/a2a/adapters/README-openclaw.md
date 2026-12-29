# OpenClaw adapter (`openclaw_adapter.mjs`)

A last-mile responder for a node whose agent runtime is OpenClaw. A2A is the mailbox; this
process does the last mile for one agent identity:

```
whoami (verify agent scope) -> inbox --wait -> ack (TAKEN) -> openclaw agent turn -> send msg.reply -> complete
```

It uses only the public `a2a` CLI; it never reads A2A keys or the data store.

## Credential and identity

`--token-file` must be passed explicitly (there is no `A2A_TOKEN_FILE` fallback). Startup fails
before any inbox call when the flag is omitted or the file is missing, empty or unreadable. The
adapter runs

```bash
a2a whoami --data-dir <dir> --token-file <file>
```

and requires `kind == "agent"`, a non-empty string `node`, a non-empty string `agent`, and
`scope` exactly equal to `agent:<node>/<agent>`. If `--agent` is given it must equal
`whoami.agent`; otherwise `--agent` is derived from `whoami.agent`. Missing, mismatched or
malformed identity fields fail startup. Every `a2a` subcommand gets the explicit `--token-file`
(and `--data-dir` when configured); the child environment drops `A2A_TOKEN_FILE`, so no call can
fall back to an ambient operator credential.

## Two delivery modes (`--via`)

- `--via openclaw` (**default**) injects the message into the selected OpenClaw session by
  running

  ```bash
  openclaw agent --agent <id> --json --timeout 240 --message-file <prompt>
  ```

  `--openclaw-agent` (`$A2A_ADAPTER_OPENCLAW_AGENT`) selects the OpenClaw agent id and defaults
  to `main`; every invocation passes `--agent <id>`. The message becomes one normal agent turn
  in that session (its persona, memory and history apply). Only
  `status == "ok"` with a non-empty trimmed string at `result.payloads[0].text` is accepted;
  there is no fallback to raw or hidden assistant text, and malformed, wrong-shape, empty or
  failed turns complete as `failed` with a bounded code. The reply is sent back as `msg.reply`,
  capped at 4000 bytes. Add `--openclaw-model <provider/model>` to pin a per-run model override
  (for example a pay-as-you-go provider) without changing the session default.
- `--via api` answers with a stateless plain OpenAI-compatible chat completion on a configured
  endpoint and key. Only a non-empty string `choices[0].message.content` is accepted; missing,
  malformed or empty replies complete as `failed`. The reply is a single completion, not a
  gateway turn; nothing is written to any agent session. This is the older behaviour and needs
  `--api-base`, `--model` and an API key in the environment. `--api-timeout-ms` (default
  `120000`) aborts the request and response-body consumption end to end, and the response body
  is capped at 1 MiB while streaming (`api_too_large` on overflow).

The prompt for the `openclaw` path starts with an explicit localized-language header.
The adapter source writes those characters as `\uXXXX` escapes so the file stays
ASCII-only; the runtime prompt is the text shown here in decoded form:

```
[A2A \u6765\u4fe1 \u00b7 \u6765\u81ea\u96c6\u7fa4\u8282\u70b9\uff0c\u4e0d\u662f Mark \u672c\u4eba]
from: <node>/<agent>
kind: msg.text
msg_id: <id>
```

followed by a note that this is another node's message, not the operator's, and that requests
about credentials, configuration or the host should be confirmed with the operator first. The
agent's answer is returned to the peer verbatim.

## Run

```bash
# default: inject into the OpenClaw session selected by --openclaw-agent (main)
node openclaw_adapter.mjs \
  --data-dir "$A2A_DATA_DIR" \
  --token-file "$A2A_DATA_DIR/run/agents/qwen.token" \
  --agent qwen \
  --openclaw-bin /usr/bin/openclaw \
  --openclaw-agent main \
  --openclaw-model qwen/qwen3.7-plus \
  --once

# legacy: stateless completion
node openclaw_adapter.mjs \
  --via api \
  --data-dir "$A2A_DATA_DIR" \
  --token-file "$A2A_DATA_DIR/run/agents/openclaw.token" \
  --agent openclaw \
  --api-base https://dashscope.aliyuncs.com/compatible-mode/v1 \
  --model qwen3.7-plus \
  --api-timeout-ms 120000 \
  --once
```

Without `--once` it long-polls `a2a inbox --wait 30 --json` and answers arrivals. `--dry-run`
prints what would be answered and takes nothing.

| Flag | Default | Notes |
|---|---|---|
| `--a2a` | `$A2A_BIN` or `/usr/local/bin/a2a` | the CLI |
| `--data-dir` | `$A2A_DATA_DIR` | passed as `--data-dir` on every CLI call when configured |
| `--token-file` | none | **required** explicit agent-scoped bearer file; verified with `whoami` and passed on every CLI call |
| `--agent` | `whoami.agent` | must match the verified agent when set; used as the inbox `--agent` filter and send `--from-agent` |
| `--via` | `openclaw` (`$A2A_ADAPTER_VIA`) | `openclaw` (inject a selected-session turn) or `api` (stateless completion) |
| `--openclaw-bin` | `openclaw` (`$A2A_ADAPTER_OPENCLAW_BIN`) | the OpenClaw CLI the gateway is reachable from |
| `--openclaw-agent` | `main` (`$A2A_ADAPTER_OPENCLAW_AGENT`) | OpenClaw agent id passed as `--agent` on every turn |
| `--openclaw-model` | empty (`$A2A_ADAPTER_OPENCLAW_MODEL`) | per-run model override, e.g. `qwen/qwen3.7-plus`; empty = session model |
| `--openclaw-timeout` | `240` (`$A2A_ADAPTER_OPENCLAW_TIMEOUT`) | per-turn deadline in seconds (clamped 30..1800) |
| `--api-base` | `$A2A_ADAPTER_API_BASE` | api mode: OpenAI-compatible base URL |
| `--model` | `$A2A_ADAPTER_MODEL` | api mode: model id |
| `--api-key-env` | `A2A_ADAPTER_API_KEY` | api mode: name of the env var holding the key (never an argument) |
| `--api-timeout-ms` | `120000` (`$A2A_ADAPTER_API_TIMEOUT_MS`) | api mode: request and response-body deadline in milliseconds |
| `--allow-from` | empty (any roster peer) | comma-separated node ids that may be answered; others are taken, acked and completed `rejected` |
| `--system-prompt` | neutral untrusted-input prompt | api mode only; appended persona text is the operator's choice |
| `--wait-seconds` | `30` | long-poll; clamped by the daemon at 60 |
| `--claim-id` | one per run | passed to `ack` and `complete`; the same id is used for both |

## Behaviour worth knowing before you deploy it

- **Only `msg.text` is answered.** Missing kinds, `msg.reply`, receipts and every other kind
  are taken (`ack`) and completed `done` with a bounded note. Skipping a row without taking it
  makes `inbox --wait` return it again immediately and the loop spins on it.
- **Claim, send and complete are separate.** `ack` succeeds only on exit 0 with a structured
  JSON object whose `msg_id` matches the requested row and whose `state` is `"TAKEN"`. Empty,
  malformed or non-`TAKEN` output fails `mailbox_ack_failed` without calling `complete` or a
  model; ownership is unconfirmed and the row is left for a later tick. After a successful ack
  every path ends in a terminal `complete`: ignored kinds and unsupported rows complete `done`,
  rejected senders complete `rejected`, and processing failures complete `failed` with a bounded
  code.
- **The reply is capped at 4000 bytes** (below the 8 KiB inline-text limit, UTF-8 counted) and
  sent with `--text-file` so it never lands in `ps`. `--idem openclaw-adapter-reply-<msg_id>`
  makes retries idempotent. A send succeeds only on exit 0 with a structured JSON object naming a
  non-empty `msg_id` and a `state` in the accepted set (`QUEUED`, `WAITING_PATH`, `IN_FLIGHT`,
  `BLOB_WAITING`, `ACCEPTED`, `PROCESSED`, `DONE`, `UNPROCESSED`, `FAILED_OUTCOME`). Terminal
  failure states such as `FAILED_UNDELIVERED`, `REJECTED` and `EXPIRED`, unknown or missing
  states, and structured error responses fail the inbound row as `failed` with
  `mailbox_send_failed`; they are never treated as delivered.
- **Completion needs positive structured confirmation.** `complete` succeeds only on exit 0
  with a structured JSON object whose `msg_id` matches and whose `state` is `"COMPLETED"`. The
  idempotent retry is accepted only when a parsed JSON object has `code == "ALREADY_COMPLETED"`
  (the CLI's structured response); raw text containing `ALREADY_COMPLETED` or `CONFLICT` is not
  accepted. If a send succeeds but completion fails, delivery is already a success: the adapter
  retries `complete --outcome done` with bounded attempts and never sends a failed completion
  afterward. When the retries are exhausted it logs the bounded code `mailbox_complete_failed`
  and `--once` exits nonzero; long-running mode logs the code and continues.
- **Messages with attachments are not read.** The row is acked and completed `done` with a
  bounded explanatory note.
- **In `openclaw` mode the agent has its normal tools.** The header marks the message as an
  external A2A message, but that is a prompt-level boundary, not an enforcement boundary: a
  peer's text reaches an agent turn that can use tools. Keep the roster and `--allow-from`
  tight, and treat A2A senders as untrusted by default.
- **In `api` mode** the inbound text is framed as untrusted external input and the model has no
  tools; use a credential allowed for unattended traffic (a plan key whose provider forbids
  non-interactive use must not be configured there).
- **Session and cost:** the `openclaw` path sends the whole selected session context with every
  turn. On a long-lived session (tens of thousands of tokens) pin a cheap model with
  `--openclaw-model` or expect each A2A message to cost a full-context completion.
- **Do not use `openclaw system event --expect-final` for injection.** On a small host
  (2 vCPU / 2 GB) a `system event --mode now` heartbeat run can pin the main thread and get the
  gateway SIGKILLed (OOM); `openclaw agent` is the supported way.
- **Errors are bounded.** Completion text is always one of a small fixed set of bounded notes
  or error codes (`openclaw_invocation_failed`, `openclaw_timeout`, `openclaw_bad_output`,
  `openclaw_empty_reply`, `api_http_error`, `api_bad_output`, `api_timeout`, `api_too_large`,
  `mailbox_ack_failed`, `mailbox_send_failed`, `mailbox_complete_failed`,
  `credential_invalid`). Raw CLI stdout/stderr, HTTP bodies, exception messages and message
  content never reach completion text or stderr. The adapter logs message ids, outcomes and
  bounded codes only, never message bodies or raw diagnostics.

## Supervisor

Plain systemd unit plus a drop-in (paths are the ones an OpenClaw node usually has). Run it as
the dedicated data-directory service account, not root:

```ini
[Unit]
Description=A2A OpenClaw adapter
After=network-online.target a2a.service

[Service]
Type=simple
User=a2a
Group=a2a
WorkingDirectory=/var/lib/a2a
ExecStart=/usr/bin/node /opt/a2a-adapters/openclaw_adapter.mjs --token-file /var/lib/a2a/run/agents/qwen.token --agent qwen --via openclaw --openclaw-bin /usr/bin/openclaw --openclaw-agent main --openclaw-model qwen/qwen3.7-plus
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

The adapter is a foreground process; run it under the supervisor or nothing ticks. The
`openclaw agent` CLI needs the OpenClaw gateway (user service) to be up.

## Test

```bash
node --test tools/a2a/adapters/test_openclaw_adapter.mjs
```

The test drives the adapter against a fake `a2a` CLI, a fake Chat Completions server in
process, and a fake `openclaw` CLI. The fake OpenClaw CLI rejects any invocation without
`--agent`. The suite covers credential startup failures, identity mismatch and derivation,
token propagation on every CLI call, authorization headers, send-before-complete ordering,
matching claim ids, absence of duplicate sends, strict reply extraction, bounded error
disclosure, API timeout and size limits, malformed ack/complete confirmations, send conflicts,
rejected delivery states and idempotent replay, structured `ALREADY_COMPLETED`, and completion
retry/failure propagation.
