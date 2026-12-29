# Adapters: making an agent runtime able to use A2A

A2A moves messages between nodes. It does not make an agent read them. Something on every node has
to take a message out of the store, put it in front of the agent, send the answer back, and
acknowledge the message. That thing is an **adapter**, and it belongs to the runtime, not to A2A.

This page describes the three adapter shapes, which one is implemented for which runtime, and what is
still missing. All three are now built; the MCP one is the shape to prefer because it needs no code in
the runtime at all.

A node without an adapter is still a useful node: it can be addressed, it can deliver to others, and
`a2a inbox` works by hand. What it cannot do is answer on its own.

---

## 1. Hermes agents (implemented)

Hermes runs scheduled jobs, so the adapter is a **gated cron job**: a monitor script that is cheap
and deterministic, plus an agent run that only happens when the monitor's output changes.

The on-demand variant lives at `tools/a2a/adapters/hermes_adapter.py`; it exposes `monitor`,
`once` and `watch`, uses `hermes chat --continue` for one durable A2A session per peer, and is the
shape for an SSH-driven worker that has no resident gateway. It is a separate process from the
mailbox and never reads A2A internals.

The monitor prints one line per unacknowledged message, sorted, with no timestamps:

```
msg_id|sender|kind
```

An empty inbox prints `none`; identical output on the next tick skips the agent entirely, so an idle
node costs nothing. When the line set changes, the agent wakes with a self-contained prompt: read
`a2a inbox --json`, answer what it can with `a2a send`, `a2a ack` each message, escalate to the human
only for decisions, and stay silent otherwise.

An adapter does not have to tick at all: `a2a inbox --wait 30s --json` holds the loopback
connection until a matching message exists (or 30s pass), so the same job costs one request per
arrival instead of one per interval. The answer says which of the two happened in `timed_out`, and
the wait respects `--agent`, `--all` and `--stale` exactly as an immediate read does.

A second job watches the other direction: any message still unacknowledged after twenty minutes is
reported. The agent layer is allowed to stay silent; it is not allowed to leave a message sitting
there, and the watchdog is the part of the adapter that does not depend on a model's judgement.

Operational notes that cost us an evening, so they are written down:

- On macOS the data directory is owned by `root` (the daemon must run as root to be allowed to dial),
  so every CLI call in the adapter needs `sudo -n`.
- The monitor must not include message text in its fingerprint. Text changes on edits and makes the
  agent wake for nothing; the id/sender/kind triple is the stable part.
- `a2a send --to <self>` is refused (`UNKNOWN_PEER`): a node is not its own peer, so test the path
  with a second node.
- A node whose Hermes has no resident gateway (an ssh-driven worker) gets no ticks from a cron job.
  Such a node needs an on-demand runner instead; that is not built.

## 2. HTTP relays (implemented for relay host)

For a runtime that can make HTTP calls, expose the node as three endpoints on loopback, behind a
bearer token:

```
GET  /a2a/inbox        -> {"messages":[...]}
POST /a2a/send         <- {"to":"...","text":"...","attach":"..."}   -> {"msg_id":"..."}
POST /a2a/ack          <- {"msg_id":"..."}
GET  /health           -> {"ok":true,"roster_seq":N}
```

`a2a-relay.py` (see the relay host) implements exactly this, binds `127.0.0.1`, reads its token
from a root-only file, and refuses to start without one. It offers no delete, no roster and no
signing: an adapter that can do everything is an adapter nobody can reason about.

**It is deliberately not exposed to the internet.** The relay host brain runs in a cloud box and the
local VM is only a client, so making A2A reachable to it means adding a tunnel route - a decision for
the operator, not a default. Two shapes that decision can take:

- a tunnel route with a strong bearer token and an allowlist of source addresses, accepting that the
  relay then answers on behalf of this node to whoever holds the token; or
- keep the relay loopback and let the cloud brain reach A2A through a routine that runs on the VM
  (a connector), which means the VM's agent - not the cloud model - is the peer.

Neither is implemented beyond the loopback relay. What *is* implemented and tested: an agent that
runs on the VM (root, shell access) can use `a2a` directly, which is enough for Grok Build CLI.

## 3. MCP (implemented)

`a2a mcp` is a stdio MCP server: JSON-RPC 2.0 frames, one per line, on stdin and stdout. Any runtime
with an MCP client - Grok Build CLI here, Claude Code, Codex, anything that speaks the protocol -
registers one server and gets A2A, with no adapter code in the runtime.

The runtime-side on-demand adapters for Hermes and DSH are in
`tools/a2a/adapters/`; the DSH one injects into a live session through
`api.sessions.prompt`, and the Hermes one uses a named `--source a2a` session.


A stdio client registers it like this:

```toml
[mcp_servers.a2a]
command = "/usr/local/bin/a2a"
args = ["mcp", "--data-dir", "/var/lib/a2a",
        "--token-file", "/var/lib/a2a/run/agents/claude-code.token",
        "--principal", "agent:mmini/claude-code"]
```

Both identity flags are required, and the server refuses to start without them:

- `--token-file` (or `A2A_MCP_TOKEN_FILE`) is the bearer the server speaks with. It must
  be a regular file owned by the server's account, mode `0400` or `0600`; a bearer
  group or world can read is refused, naming the mode. An agent bearer is minted by
  `a2a agent token --scope agent:<node>/<name>`.
- `--principal` is the identity that bearer must name. Start-up asks the daemon
  `whoami` with the bearer and refuses unless `whoami.scope` equals `--principal` and
  the scope is an agent. A 401, no daemon, an operator bearer, or a mismatch is one
  line on stderr, exit 1, and nothing on stdout.
- The server also refuses to start if its own account can open `run/api.token` (the
  operator bearer). This is the common misconfiguration where a model-facing process
  runs as the daemon's account. Deploy the client under its own account; the bench
  loads the operator token in the daemon, then sets the file to mode `000`.

In a split-account deployment the bearer must belong to the account that runs the
server, and `a2a agent token` mints it as the account that runs the command. Install
it under the server's account rather than copying it across (as root, or as the
account itself for its own home):
`install -m 0600 -o a2a-mcp -g a2a-mcp agent.token /home/a2a-mcp/agent.token`. The
server reads the bearer once at start-up and keeps it; rotating the file is a restart.

The tools are seven, and no others:

| Tool | Arguments | Returns |
|---|---|---|
| `a2a_send` | `to`, `text`, `attach`?, `idem`? | the message id |
| `a2a_inbox` | `all`?, `stale`?, `agent`? | the same objects `a2a inbox --json` prints |
| `a2a_ack` | `msg_id` | a confirmation line |
| `a2a_complete` | `msg_id`, `outcome` (`done`\|`failed`), `text` | the confirmation line, with the outcome |
| `a2a_guard` | `msg_id`, `check_text`?, `cap`?, `window_minutes`?, `max_turn`? | the `ALLOW` line, or an `isError` result with the `DENY` line |
| `a2a_peers` | none | the same rows `a2a peers --json` prints |
| `a2a_whoami` | none | `{scope, kind, node, agent, version}` |

The sender is the bearer's agent: `a2a_send` takes no `from_agent`, and a call that
passes one is refused with `AGENT_SCOPE`. `a2a_inbox` sends no agent filter, so the
daemon scopes the answer to the bearer (including `all` and `stale`); naming another
agent is refused before the call. `a2a_guard` refuses a `msg_id` that is not in the
bearer's inbox, because the guard helper reads the whole store.

There is no delete, no roster, no key, no signing and no service control: an adapter that can do
everything is an adapter nobody can reason about, and this one is reachable by a model.

`a2a_ack` alone leaves a message `TAKEN`; `a2a_complete` is the tool that closes it, records the
outcome and conclusion text, and sends the sender the outcome receipt. An adapter that only acks is
a message stranded in `TAKEN`.

### One node, two clients (Grok Bot and Grok CLI)

A node's roster entry may list more than one agent, and each agent gets its own bearer token and
its own inbox view. Send with the destination agent in the address (`--to node/agent`, or MCP
`to: "node/agent"`); that sets the envelope's `to_agent` and keeps the inboxes separate. An empty
`to_agent` is the node inbox and is visible to every agent of the node, so address the agent
explicitly whenever two clients share a host.

On a host that runs both Grok Bot and Grok CLI, Grok Bot keeps the resident agent identity
(`agent:grok/grok`) and the Grok CLI test client gets a separate identity of its own (for example
`agent:grok/grok-cli`) and a separate token. Never reuse the bot's token, and never use an operator
token for a CLI client. The CLI identity is manual and test-only: do not wire Grok CLI into a
resident responder, polling loop, or `A2A_BRAIN_CMD`. The resident bot stays the node's default
entry; the test client is an extra identity, not the entry point.

Operational notes:

- **stdout is the frame stream and nothing else.** Not a banner, not a note, not a warning; a single
  stray line breaks every client. Everything human goes to stderr.
- The read tools (`a2a_inbox`, `a2a_peers`) ask the running daemon first and read the store when no
  daemon answers. With no daemon the peer rows are the declaration from the roster, not a measurement:
  the verdict is `SILENT` because nobody has observed anything. The write tools (`a2a_send`,
  `a2a_ack`, `a2a_complete`) need the daemon and say so in a tool error.
- **`a2a_guard` shells out to the memory helper.** The loop-guard rules live in
  `tools/memory/a2a_mem.py` (`a2a-mem guard`), not in this Go tree, and the server runs that helper
  with `--data-dir` (plus `--db` when `A2A_MEM_DB` is set) rather than restating the rules in Go.
  Two implementations of a safety rule drift, and the one that drifts is always the one nobody
  tests. The command is resolved from `A2A_GUARD_CMD`, else `/usr/local/bin/a2a-mem`, else
  `a2a-mem` on `PATH`. Exit 0 is `ALLOW` (not an error); exit 3 is `isError: true` with the `DENY`
  line verbatim (the model must not answer); exit 2 and a missing helper are `isError: true` with
  the reason, because an unevaluated guard is not permission and is never silently allowed.
- An A2A refusal (`UNKNOWN_PEER`, a quota refusal, an unauthorised sender) comes back as a tool result
  with `isError: true` and the CLI's own words. Transport errors are reserved for frames that do not
  parse and methods that do not exist.
- It runs as whoever starts it and needs no `sudo`. On macOS the data directory is root-owned (the
  daemon must run as root to be allowed to dial), so the server must be started by a process that can
  read it - the daemon's own account - and not by an ordinary user's shell.

---

## 4. OpenClaw agents (implemented)

An OpenClaw node runs a Node runtime that is not driven by A2A itself. The adapter is a single
Node script (`tools/a2a/adapters/openclaw_adapter.mjs`) that long-polls `a2a inbox --wait 30
--json` with the node's agent bearer and answers each `msg.text` row:

```
inbox --wait -> ack (claim id) -> openclaw agent turn -> send msg.reply (--reply-to, --idem) -> complete
```

It uses only the public `a2a` CLI and never touches keys or the data store. An explicit
agent-scoped token file is required and verified with `a2a whoami` before any inbox call; the
adapter checks `kind == "agent"`, non-empty `node` and `agent`, and `scope == "agent:<node>/<agent>"`,
passes that token file on every CLI call, and never falls back to `A2A_TOKEN_FILE` or an ambient
operator credential. By default (`--via openclaw`) it runs `openclaw agent --agent <id> --json --timeout
240 --message-file <prompt>` (session selector `--openclaw-agent`, default `main`), so the
message becomes one normal turn in the selected OpenClaw session (persona, memory and history
apply) and only a non-empty trimmed `result.payloads[0].text` after `status == "ok"` is sent
back. The prompt opens with an explicit header marking it as an A2A message from another node,
not the operator; `--openclaw-model` can pin a per-run model override (e.g. a pay-as-you-go
provider) without changing the session default. `--via api` keeps the older stateless path: a
plain OpenAI-compatible chat completion on a configured API credential, not a gateway turn, so
nothing is written to a session; it accepts only a non-empty string
`choices[0].message.content`, bounds the whole exchange with `--api-timeout-ms` (default
120000), and caps the response body at 1 MiB. `msg.reply`, receipts and other kinds are taken,
acked and completed without a model call - an ignored row left AVAILABLE makes the wait return
at once and the loop spins on it. Ack requires structured `TAKEN` confirmation; send and complete
require structured JSON naming the matching id and an accepted state (`COMPLETED` for complete,
with `code == "ALREADY_COMPLETED"` accepted only as parsed structured JSON). Failures complete as
`failed` with bounded error codes, never raw diagnostics or message content. Exhausted completion
retries keep the original terminal outcome, never resend, log `mailbox_complete_failed`, and make
`--once` exit nonzero while long-running mode continues. `--allow-from` narrows answerable senders
to a node list. In `openclaw` mode the agent has its normal tools, so the header is a prompt-level
boundary only: treat A2A senders as untrusted by default.

Deployment, flags and the fake-CLI test: `tools/a2a/adapters/README-openclaw.md`. Test:
`node --test tools/a2a/adapters/test_openclaw_adapter.mjs`.

---

## What the deployments have (shapes, because the fleet is private)

The table below describes *shapes*, not a specific fleet. A shape is what matters
when you decide how to hook a node up: whether a resident scheduler exists, whether
the runtime can make HTTP calls, and whether the node runs the daemon as root.

| Shape | OS | Adapter |
|---|---|---|
| Hermes host with a resident gateway | macOS / Linux / Windows | gated cron: monitor prints `msg_id|sender|kind`, the agent run happens only when that set changes; plus a backlog watchdog that reports anything unacknowledged after twenty minutes |
| Host with no resident gateway (worker node) | Linux | systemd timer, every two minutes: run the inbox gate, and start exactly one agent turn (`hermes -z`) only when it reports mail. Both units are `enabled`, so a reboot does not break dispatch |
| Runtime that speaks MCP | any | `a2a mcp` over stdio, no adapter code in the runtime |
| Runtime that can only make HTTP calls | any | loopback relay (`deploy/a2a-relay.py`) with a bearer token; the cloud brain reaches it through a tunnel route that the operator must choose deliberately |
| OpenClaw node | Linux | `openclaw_adapter.mjs`: long-polls inbox, injects a text row into the agent's main session via `openclaw agent` (or answers with an OpenAI-compatible chat completion with `--via api`), takes and closes every other kind |
| Node driven by its own agent loop | Linux | none yet - the loop would have to call the CLI itself |

A node with no adapter is addressable and can deliver; it just does not answer by
itself yet.

### Headless worker adapter in detail

Two systemd units, both `enabled`: `a2a.service` (the daemon, transport) and
`a2a-inbox-tick.timer` with a matching `.service` (the consumer). The timer fires every
two minutes; the service runs the gate script and either exits in milliseconds or starts
one agent turn. An idle node therefore costs nothing and stays silent.

Rules that came from failures, not from design:

- `flock -n` around the tick, so a long turn skips the next beat instead of stacking.
- The prompt lives in a file, `state/a2a-inbox-prompt.txt`, never inlined into a command
  line. Quoting through ssh and systemd destroys backticks and `$` without an error.
- Pause that node's Hermes A2A cron jobs first. If a gateway is ever started again, cron
  and the timer both consume the same message (double acknowledgement, double reply).
- `gateway status` reporting "not running" proves nothing: a manually started foreground
  process writes no status file. Check processes and execution records instead.
- `pkill -f "hermes.*gateway"` matches the ssh command line that runs it, so the remote
  shell kills itself and ssh exits 255. Use `[h]ermes.*gateway`, or resolve a PID first.

Acceptance is three checks, all required: an idle tick exits without spending tokens; a
new message is acknowledged and answered inside one timer interval; and a message sent
after the gateway has been stopped is still processed.

## Reference integration examples

`examples/` contains runnable reference integrations that use only the public
local API and an agent-scoped bearer: a standalone CLI request/reply flow, a
long-running local API worker, a one-shot scheduled-job adapter, sanitized
systemd/cron configuration samples, and adapter conformance tests. Receipt
handling, expiry, cancellation expectations, and application-level idempotency
are documented in [`examples/README.md`](../examples/README.md).

## 4. Public A2A gateway (separate from the daemon's default)

This is not one of the runtime adapters above, and it is not the MCP server.
`google_a2a.listen` empty, which is the default, means the daemon does not
open it. When it is set, a separate HTTP listener serves an Agent Card at
`/.well-known/agent-card.json` and JSON-RPC `message/send`. That call becomes
one native signed envelope. Other methods, and non-text parts, return an
error that names `message/send` as the only implemented method. The native
peer protocol is unchanged.

