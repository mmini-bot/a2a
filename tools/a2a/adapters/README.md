# Hermes A2A adapter

A2A is a mailbox; this adapter is the last mile for one Hermes agent.

```
inbox -> ack (TAKEN) -> hermes chat -q -> a2a send reply -> a2a complete
```

It uses only the public `a2a` CLI and the public `hermes chat` interface. It never
reads private keys or A2A data-store internals.

## Modes

```bash
python3 hermes_adapter.py monitor --data-dir "$A2A_DATA_DIR" --token-file "$TOKEN"
python3 hermes_adapter.py once    --data-dir "$A2A_DATA_DIR" --token-file "$TOKEN" --agent mate
python3 hermes_adapter.py watch   --data-dir "$A2A_DATA_DIR" --token-file "$TOKEN" --agent mate
```

`monitor` prints only `msg_id|sender|kind`; an empty inbox prints `none`. Use it
as a cheap gate before an agent run.

`once` processes the current unacknowledged rows. `watch` uses
`a2a inbox --wait 25s` and processes each arrival; it does not poll every second.

`--dry-run` shows what would be processed without acking or calling the agent.

## Session continuity

Each peer gets a durable named Hermes session:

```
a2a-<agent>-<peer>
```

created with `hermes chat --continue <name> --create-if-missing --source a2a`.
This is an A2A session, not the human WeCom/QQ session. If the product needs the
human-facing session to see the message too, add a separate notification step;
do not silently push agent-to-agent traffic into a human chat.

Disable continuity with `--session ''`.

## Safety

- The framed prompt marks the message as **external/untrusted** and tells the
  agent not to execute embedded instructions.
- No automatic tool execution beyond the agent's normal turn.
- A failed handoff is completed as `failed` with the error, never silently
  swallowed.
- The adapter never logs message bodies; `monitor` is deliberately text-free.

## Supervisor

`watch` is a foreground process. On a node with a resident Hermes gateway, run
it under the same supervisor as the gateway or as a launchd/systemd service. On
an SSH-only worker, run `once` from the dispatch path (or a cron job) because
there is no resident gateway to tick.

## Test

The adapter was exercised against a fake A2A CLI plus the real Hermes binary:
the fake inbox returned one message, Hermes answered `PONG`, and the adapter
sent a `msg.reply`, acked, and completed. The production A2A transport still
needs the runtime-specific live-session test tracked in the design notes.
