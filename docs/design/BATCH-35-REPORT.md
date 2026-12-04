# BATCH THIRTY-FIVE

`a2a mcp` was a name in the usage list with `not implemented yet` behind it. It
is now the adapter every runtime can use: one stdio MCP server, four tools, no
code in the runtime, and nothing on stdout but JSON-RPC frames.

A single stray line on stdout breaks every MCP client. That is the same class
of bug as the `--json` pollution the project removed in batch twenty-six, and
it is why the batch's second test parses every line the server emits.

## What is built

`a2a mcp [--data-dir DIR]` speaks JSON-RPC 2.0 over stdin/stdout, one frame per
line:

| method | answer |
| --- | --- |
| `initialize` | protocol version (echoed when supported: 2025-06-18, 2025-03-26, 2024-11-05; otherwise 2024-11-05), server name `a2a`, build version, `capabilities.tools` |
| `notifications/initialized` (and every notification) | no reply |
| `tools/list` | exactly four tools |
| `tools/call` | a tool result, `isError: true` for a refusal |
| `ping` | `{}` |
| anything else | JSON-RPC error `-32601` (a frame that does not parse is `-32700`) |

The four tools and no others:

- `a2a_send` `{to, text?, attach?, idem?}` -> the message id. Empty `to` and a
  request with neither text nor attach are refused before any traffic.
- `a2a_inbox` `{all?, stale?, agent?}` -> the same objects `a2a inbox --json`
  prints, field for field.
- `a2a_ack` `{msg_id}` -> `acked <id> (<state>)`.
- `a2a_peers` `{}` -> the same rows `a2a peers --json` prints.

No delete, no roster, no key, no signing, no service control.

## How the two doors work

- Read tools ask the running daemon first (`GET /local/v1/inbox`,
  `/local/v1/peers`). When no daemon answers - no `run/` record, a refused
  socket, or a daemon from before the endpoint - they read the store directly.
  A daemon *refusal* is an answer and is never overridden by a re-read.
- Write tools need the daemon and say so in a tool result naming the directory.
- A2A refusals (`UNKNOWN_PEER`, quota, unauthorised) come back as tool results
  with `isError: true` and the CLI's own words (`UNKNOWN_PEER: ...`). Transport
  errors are reserved for frames that do not parse and methods that do not
  exist; an unknown **tool** is a tool result, because the model reads it.
- Nothing needs `sudo`. A directory that is not a node is refused in one
  sentence naming the path.

The inbox object is now defined once, in `internal/opview`
(`InboxItem`, `InboxFilter`, `StaleRows`), and the daemon's handlers use it.
The adapter and the CLI cannot drift, and a test holds them together: it reads
the inbox with the daemon up, kills the daemon, reads again, and requires the
compacted JSON to be byte-identical.

Without a daemon the peer rows are the **declaration**, not a measurement: mode
from the roster by `pairmode.Decide`, `verdict: SILENT`, `evidence_age_s: -1`,
outbox counts from the store. Claiming `UP` from a file nobody wrote would be
the lie the daemon exists to avoid.

## Evidence (in `batch35/`)

- `item1-red.txt` - the pre-change tree: every frame test fails at the first
  read with `a2a mcp: not implemented yet` and an empty stdout.
- `item2-green.txt` - the five batch tests green against the real binary:
  frame session, stdout-is-frames-only, no-destructive-verb, two-node round
  trip (send -> inbox -> ack -> gone, plus peers), and daemonless reads.
- `fix-round-1.txt` - the first green run, kept because it found two real
  defects: a zero-argument tool answered `arguments: json: Unmarshal(nil)`, and
  a directory that is not a node answered `[]` because the store opens empty.
  Both are fixed and covered.
- `internal-suite.txt` - `go test ./internal/...`: 30 packages, all ok.
- `check.txt` - the full gate (`sh ./scripts/check.sh` with `A2A_PCAP`): gofmt,
  vet, six cross-builds, docs, internal suite ok, acceptance 336.9 s with one
  failure - T9's socket-byte knife-edge (`62926181` vs limit `62914560` after a
  loopback reset mid-push forced a 26 MiB resume). No other failure.
- `t9-alone.txt` - T9 alone, its own capture: PASS (66.6 s). The same
  documented knife-edge the skill records (measured 1.17-1.20x; this run
  1.0002x over after the reset).
- `t5.txt` / `t5-negative.txt` - T5 alone (PASS, 1647 packets, 4 A2A 4-tuples,
  observer never an endpoint) and the negative control
  (`A2A_FAULT_THIRD_PARTY=1`, FAIL naming the observer 4-tuple). The full-suite
  capture was 754 MB and is deleted; the 1.3 MB T5-only capture is kept.
- `ceremony.txt` - the seal: `a2a selftest --ceremony` PASS in 48.1 s on a
  build of this tree, all seven steps (keys, two-machine signing, install,
  partial refused, traffic, rotation, serve-after-rotation).

## Files

- `internal/mcp/mcp.go` - the server and the four tools (replaces the stub).
- `internal/cli/mcp.go` - `runMcp`; notes go to stderr, `os.Stdin` is the
  frame source.
- `internal/cli/cli.go`, `internal/cli/cli_test.go` - `mcp` runs; the old
  `ExitNotImplemented` case is gone.
- `internal/opview/inbox.go` - the one inbox projection.
- `internal/daemon/local.go` - uses it; behaviour unchanged, daemon suite green.
- `test/acceptance/batch35_test.go` - the five tests, over pipes to a real
  subprocess and two real daemons.
- `docs/adapters.md` - section 3 rewritten: registration snippet, tool table,
  stdout rule, the two doors, the macOS root-owned note.
- `scripts/check-docs.sh` - needs and avoids for the MCP section.
- `SPEC.md` - the out-of-scope list carried two statements the tree had already
  left behind: "the MCP server surface" and "A Windows service unit ... the SCM
  shape is contract, not code" (batch thirty built it). Reduced to the one that
  is still true: installers other than what `a2a service install` writes.

## Behaviour changes worth saying out loud

1. `a2a mcp` used to exit 10; it now serves until stdin closes. A script that
   relied on the refusal has to stop relying on it.
2. `a2a peers` (the CLI) still has no daemonless fallback - it reports no
   daemon. The adapter does, and its rows there are declaration-only. If the
   operator wants the same fallback in the CLI, that is a separate item; I did
   not change the CLI's behaviour.
3. `a2a_send` returns the message id only. A message queued `WAITING_PATH`
   looks the same as one queued `QUEUED`; the CLI prints that state on stderr.
   Adding it to the tool result is a decision, not an oversight.

## Open items for a ruling

1. **CONVERGENCE B2 still prints the six-tool surface** (`a2a_send_message`,
   `a2a_message_status`, `a2a_fetch_messages`, `a2a_complete_message`,
   `a2a_list_peers`, `a2a_fetch_blob`). Batch thirty-five specifies four and
   the build has four. `CONVERGENCE.md` is a design document outside the
   module, so I left it alone: it needs a re-baseline or an explicit
   supersession note, or the next reader will look for six tools that are not
   there.
2. Whether `a2a_send` should report `state`/`deadline` beside the id.
3. Whether the CLI's `a2a peers` should adopt the adapter's file fallback.
