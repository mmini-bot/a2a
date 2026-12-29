# OpenClaw adapter (`openclaw_adapter.mjs`)

A last-mile responder for a node whose agent runtime is OpenClaw. A2A is the mailbox; this
process does the last mile for one agent identity:

```
inbox --wait -> ack (TAKEN) -> openclaw agent turn -> send msg.reply -> complete
```

It uses only the public `a2a` CLI; it never reads A2A keys or the data store.

## Two delivery modes (`--via`)

- `--via openclaw` (**default**) injects the message into the agent's own main session by
  running

  ```bash
  openclaw agent --json --timeout 240 --message-file <prompt>
  ```

  The message becomes one normal agent turn in the session the agent already remembers (its
  persona, memory and history apply), and the turn's reply text
  (`result.payloads[0].text`) is sent back as `msg.reply`. The adapter logs the session and
  model the gateway reports (`agentMeta.sessionFile`, e.g. `agent:main:main`). Add
  `--openclaw-model <provider/model>` to pin a per-run model override (for example a
  pay-as-you-go provider) without changing the session default.
- `--via api` answers with a stateless plain OpenAI-compatible chat completion on a configured
  endpoint and key. The reply is a single completion, not a gateway turn; nothing is written to
  any agent session. This is the older behaviour and needs `--api-base`, `--model` and an API
  key in the environment.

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
# default: inject into the gateway's main session
node openclaw_adapter.mjs \
  --data-dir "$A2A_DATA_DIR" \
  --token-file "$A2A_DATA_DIR/run/agents/qwen.token" \
  --agent qwen \
  --openclaw-bin /usr/bin/openclaw \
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
  --once
```

Without `--once` it long-polls `a2a inbox --wait 30 --json` and answers arrivals. `--dry-run`
prints what would be answered and takes nothing.

| Flag | Default | Notes |
|---|---|---|
| `--a2a` | `$A2A_BIN` or `/usr/local/bin/a2a` | the CLI |
| `--data-dir` | `$A2A_DATA_DIR` | required if the CLI's default is not this node |
| `--token-file` | `$A2A_TOKEN_FILE` | an agent bearer (`a2a agent token --scope agent:<node>/<agent>`); the daemon scopes inbox to it |
| `--agent` | from the bearer | `--from-agent` on send and the inbox `--agent` filter |
| `--via` | `openclaw` (`$A2A_ADAPTER_VIA`) | `openclaw` (inject a main-session turn) or `api` (stateless completion) |
| `--openclaw-bin` | `openclaw` (`$A2A_ADAPTER_OPENCLAW_BIN`) | the OpenClaw CLI the gateway is reachable from |
| `--openclaw-model` | empty (`$A2A_ADAPTER_OPENCLAW_MODEL`) | per-run model override, e.g. `qwen/qwen3.7-plus`; empty = session model |
| `--openclaw-timeout` | `240` (`$A2A_ADAPTER_OPENCLAW_TIMEOUT`) | per-turn deadline in seconds (clamped 30..1800) |
| `--api-base` | `$A2A_ADAPTER_API_BASE` | api mode: OpenAI-compatible base URL |
| `--model` | `$A2A_ADAPTER_MODEL` | api mode: model id |
| `--api-key-env` | `A2A_ADAPTER_API_KEY` | api mode: name of the env var holding the key (never an argument) |
| `--allow-from` | empty (any roster peer) | comma-separated node ids that may be answered; others are taken and completed `rejected` |
| `--system-prompt` | neutral untrusted-input prompt | api mode only; appended persona text is the operator's choice |
| `--wait-seconds` | `30` | long-poll; clamped by the daemon at 60 |
| `--claim-id` | one per run | passed to `ack`/`complete` |

## Behaviour worth knowing before you deploy it

- **Only `msg.text` is answered.** `msg.reply`, receipts and every other kind are taken (`ack`)
  and completed `done` at once. Skipping a row without taking it makes `inbox --wait` return it
  again immediately and the loop spins on it.
- **The reply is capped at 4000 bytes** (below the 8 KiB inline-text limit, UTF-8 counted) and
  sent with `--text-file` so it never lands in `ps`. `--idem openclaw-adapter-reply-<msg_id>`
  makes a retried send a `CONFLICT`, which is treated as already sent.
- **Messages with attachments are not read.** The row is taken and completed `done` with an
  explanatory text.
- **In `openclaw` mode the agent has its normal tools.** The header marks the message as an
  external A2A message, but that is a prompt-level boundary, not an enforcement boundary: a
  peer's text reaches an agent turn that can use tools. Keep the roster and `--allow-from`
  tight, and treat A2A senders as untrusted by default.
- **In `api` mode** the inbound text is framed as untrusted external input and the model has no
  tools; use a credential allowed for unattended traffic (a plan key whose provider forbids
  non-interactive use must not be configured there).
- **Session and cost:** the `openclaw` path sends the whole main session context with every
  turn. On a long-lived main session (tens of thousands of tokens) pin a cheap model with
  `--openclaw-model` or expect each A2A message to cost a full-context completion.
- **Do not use `openclaw system event --expect-final` for injection.** On a small host
  (2 vCPU / 2 GB) a `system event --mode now` heartbeat run can pin the main thread and get the
  gateway SIGKILLed (OOM) — `openclaw agent` is the supported way.
- The adapter logs ids, senders and kinds only, never message bodies; everything goes to stderr.

## Supervisor

Plain systemd unit plus a drop-in (paths are the ones an OpenClaw node usually has):

```ini
[Unit]
Description=A2A OpenClaw adapter
After=network-online.target a2a.service

[Service]
Type=simple
WorkingDirectory=/var/lib/a2a
Environment=A2A_TOKEN_FILE=/var/lib/a2a/run/agents/qwen.token
ExecStart=/usr/bin/node /opt/a2a-adapters/openclaw_adapter.mjs --agent qwen --via openclaw --openclaw-bin /usr/bin/openclaw --openclaw-model qwen/qwen3.7-plus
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
process, and a fake `openclaw` CLI: one text message in `api` mode (order: take, send
`msg.reply` with reply-to and idem, complete done), one non-text row (taken and closed, no
model call), one sender outside `--allow-from` (`rejected`), `--dry-run` (takes nothing), and
one `--via openclaw` message (the CLI gets `agent --json --timeout 240 --message-file ...`,
the prompt carries the A2A header, and the reply comes from the CLI's JSON).
