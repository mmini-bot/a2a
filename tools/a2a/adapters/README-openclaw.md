# OpenClaw adapter (`openclaw_adapter.mjs`)

A last-mile responder for a node whose agent runtime is OpenClaw. A2A is the mailbox; this
process does the last mile for one agent identity:

```
inbox --wait -> ack (TAKEN) -> chat completion -> send msg.reply -> complete
```

It uses only the public `a2a` CLI and a plain OpenAI-compatible chat completions endpoint. It
never reads A2A keys or the data store.

It answers with an API call rather than an OpenClaw session: the reply is a single completion,
not a gateway turn. That keeps the A2A path separate from the interactive channels (WeCom, QQ)
and lets it run on its own credential.

## Run

```bash
node openclaw_adapter.mjs \
  --data-dir "$A2A_DATA_DIR" \
  --token-file "$A2A_DATA_DIR/run/agents/openclaw.token" \
  --agent openclaw \
  --api-base https://dashscope.aliyuncs.com/compatible-mode/v1 \
  --model qwen3.5-plus \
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
| `--api-base` | `$A2A_ADAPTER_API_BASE` | OpenAI-compatible base URL |
| `--model` | `$A2A_ADAPTER_MODEL` | model id |
| `--api-key-env` | `A2A_ADAPTER_API_KEY` | name of the env var holding the key (the key is never an argument) |
| `--allow-from` | empty (any roster peer) | comma-separated node ids that may be answered; others are taken and completed `rejected` |
| `--system-prompt` | neutral untrusted-input prompt | appended persona text is the operator's choice |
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
- **The inbound text is framed as untrusted external input** in the prompt. That is a prompt-level
  boundary, not an enforcement boundary: the model has no tools, so the blast radius is a bad
  reply.
- **Use a credential allowed for unattended traffic.** A subscription or plan key whose provider
  forbids non-interactive use must not be configured here; use a pay-as-you-go key.
- The adapter logs ids, senders and kinds only, never message bodies; everything goes to stderr.

## Supervisor

Plain systemd unit (example, paths are the ones an OpenClaw node usually has):

```ini
[Unit]
Description=A2A OpenClaw adapter
After=network-online.target a2a.service

[Service]
Type=simple
WorkingDirectory=/var/lib/a2a
EnvironmentFile=/etc/a2a/openclaw-adapter.env
# A2A_ADAPTER_API_KEY, A2A_DATA_DIR, A2A_TOKEN_FILE, A2A_ADAPTER_API_BASE, A2A_ADAPTER_MODEL
ExecStart=/usr/bin/node /opt/a2a-adapters/openclaw_adapter.mjs --agent openclaw
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

The adapter is a foreground process; run it under the supervisor or nothing ticks.

## Test

```bash
node --test tools/a2a/adapters/test_openclaw_adapter.mjs
```

The test drives the adapter against a fake `a2a` CLI and a fake Chat Completions server in
process: one text message (order: take, send `msg.reply` with reply-to and idem, complete done),
one non-text row (taken and closed, no model call), one sender outside `--allow-from`
(`rejected`), and `--dry-run` (takes nothing).
