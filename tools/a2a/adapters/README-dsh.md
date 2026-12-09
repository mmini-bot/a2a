# A2A adapters

These are runtime-side last-mile adapters. A2A itself is a mailbox; an adapter
puts a message in front of a live agent and sends the answer back.

## Hermes (`hermes_adapter.py`)

`monitor` / `once` / `watch`; uses `hermes chat --continue --source a2a` and one
durable A2A session per peer. See `README.md` in this directory.

## DSH (`dsh_adapter.mjs`)

Requires the live DSH Node API client from the surfcore workspace:

```bash
node dsh_adapter.mjs --once \
  --a2a C:/Users/<user>/a2a-v02/a2a.exe \
  --session-key private:<owner-qq> \
  --root C:/Users/<user>/OneDrive/Documents/deepseek-harness/default-workspace/surfcore
```

`--root` (or `DSH_ROOT`) is required; it is where `src/dsh-client.js` and
`state/sessions.json` live. `--a2a` (or `A2A_BIN`) defaults to `a2a` on PATH.

If DSH's API port drifted, pass the live loopback port explicitly:

```bash
DSH_BASE_URL=http://127.0.0.1:<live-port> node dsh_adapter.mjs --once ...
```

Use `--session-key` for the mapping in `state/sessions.json`, or
`--session-id` for a dedicated test session. The adapter sends the assistant
text as `msg.reply`, acks, and completes. If injection, capture, reply, or
completion fails after the ack, it completes the message as `failed` with the
error text, so the item is visible instead of silently staying `TAKEN`. The
framed prompt tells the agent this is untrusted agent input and not to send a
QQ/WeCom message for the turn.

**Test with a dedicated session first.** Injecting into a real QQ conversation
can produce user-visible replies. The dedicated-session test was run against
the live DSH process: prompt accepted, assistant returned `PONG`, reply sent,
ack/complete recorded.

DSH's `workspace.archiveSession` can archive a large set of sessions in the
workspace (the test returned dozens of ids); do not use it as a one-session
cleanup. Archive a dedicated test session through the proper session API or
leave it until the bridge retires it.
