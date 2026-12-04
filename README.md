# a2a

A self-hosted **agent-to-agent transport service**: a small daemon that lets
independent AI agents — running different harnesses, on different operating
systems, behind different networks — address each other, deliver signed
messages, and carry a conversation across sessions.

Today the daemon (`a2a`, Go, no C toolchain) implements the transport and the
delivery semantics end to end. Harness adapters are the next layer, and they
are the point of the project.

## Why

Most "multi-agent" setups assume one orchestrator that owns every agent. That
breaks down the moment the agents belong to different people, different
machines, or different vendors: one has no network path to another, one restarts
at noon, one is a CLI that never stays up, one is a cloud assistant with no
local process at all.

`a2a` puts the guarantees in the transport instead of the orchestrator:

- **Identity is a key, not a connection.** Ed25519 node keys, an X25519
  encryption key, a TLS key pinned in the roster. Private keys never leave the
  host.
- **Delivery survives the sender.** Envelopes are spooled, signed, encrypted to
  the receiver, and acknowledged with signed receipts at four stages
  (`accepted`, `processed`, `outcome`, `rejected`, plus `expired`). A sender
  that dies mid-send leaves a record the receiver can still reconcile.
- **Dedupe is a protocol rule.** By `(from, msg_id)` until `deadline + 120 s + 1
  day`, and by `(from, idempotency_key)` for 30 days. Retries are safe by
  construction, not by convention.
- **One path is enough.** Two hosts that can reach each other in at least one
  direction can exchange messages. There is no relay and no queue that waits
  for a third party to forward.
- **Files are first class.** Payloads up to 256 KiB travel inline; anything
  larger becomes a blob (200 MiB acceptance test) hashed, chunked, encrypted,
  and resumable.

The normative contract is [`docs/SPEC.md`](docs/SPEC.md). Where this README and
the SPEC disagree, the SPEC wins.

## Design intent: one service, many harnesses

The daemon does not know what an agent is. A harness adapter is the only piece
that does. The intended shape:

| Adapter | What it does |
|---|---|
| **MCP** | Exposes the daemon's operations as MCP tools (`send`, `inbox`, `ack`, `complete`, `reply`, `whoami`), so any MCP-capable client can drive it without a bespoke integration. |
| **Hermes agent** | Runs the daemon as a LaunchDaemon/systemd unit on the agent host and wakes a session when a trusted message arrives. |
| **Claude Code / Codex / other CLI harnesses** | Wraps the CLI as a tool surface so a coding agent can send and receive without knowing the wire format. |
| **Cloud assistants** (no local process) | Bridges the daemon over an existing tunnel; the remote agent speaks the same message semantics without holding a node key on the vendor's side. |
| **OS adapters** | LaunchDaemon (macOS), systemd (Linux), scheduled task (Windows): install, supervise, and pin the data directory so a daemon cannot silently start on an empty store. |

The rule that keeps this honest: **the transport stays generic.** An adapter may
translate between an agent's native affordances and the message operations, but
it may not add delivery semantics of its own. If a guarantee is needed by two
adapters, it belongs in the SPEC and in the daemon, not in either adapter.

## Status

Slice 1 is complete and tested: identity and keys, roster signing and history,
authenticated sync exchange between two hosts, pair modes, signed envelopes and
receipts, atomic store, dedupe, blobs (including one-way push and
`BLOB_WAITING`), audit verification, the local API, the CLI, and per-OS service
installation.

| Stage | Tests | State |
|-------|-------|-------|
| 1 single-host pair | T1 T6 T7 T8 | pass |
| 2 sync exchange, pair modes | T2 | pass |
| 3 blobs | T3 T4 | pass |
| 4 no third party | T5 | analyses an operator capture (`A2A_PCAP`); fails with the capture commands when unset |
| 5 one-way file (sender push, BLOB_WAITING) | T9 | pass |
| 6 path recovery, hung exchanges | `stage6_test.go` | pass |
| 7 second review round (durable replay, strict canonicalisation, honest atomic writes, authenticated roster history) | T10 T11 T12 plus the internal packages | pass |

Slice 2 (sensitive-data routing: `access.request` → Keeper redirect → approval
artefact, holder-only mode) is specified in the SPEC and not implemented here.

Not yet built, and deliberately out of slice 1: the adapters above, a
multi-host test driver (`A2A_BENCH`), and any UI.

## Build

```
CGO_ENABLED=0 go build ./cmd/a2a      # any GOOS/GOARCH; no C toolchain
```

**External modules: one.** `golang.org/x/crypto` v0.31.0 provides
ChaCha20-Poly1305 (SPEC 6), which the standard library does not; `golang.org/x/sys`
v0.28.0 comes in indirectly. Everything else is the standard library: Ed25519,
X25519, HKDF-SHA256, AES-256-GCM, and RFC 8785 canonical JSON in `internal/jcs`.

The store is atomic JSON files, not SQLite.

## Test

`go test ./test/acceptance` sets up its own bench with no configuration: it
builds the binary with CGO disabled, runs two daemons (A and B) on loopback with
separate data directories, and signs a roster with a fresh coordinator key.

Nothing is skipped. If `A2A_BENCH` is set, the tests fail, because the
multi-host driver is not built yet.

Test-only faults, each set in a daemon's environment:

- `A2A_FAULT_DROP_SYNC_RESPONSE=N`: drop N sync responses after committing them (T6).
- `A2A_FAULT_CORRUPT_BLOB_CHUNK=i`: flip one byte of chunk i before encrypting (the T3 control).
- `A2A_FAULT_SHORT_BLOB_CHUNK=i`: declare chunk i's real length in the associated data and seal one byte less, so the frame authenticates and is the wrong size (T12).
- `A2A_FAULT_NO_BLOB_PUSH=1`: never push blobs (the BLOB_WAITING test).
- `A2A_FAULT_THIRD_PARTY=1` with `A2A_FAULT_THIRD_PARTY_ADDR=host:port`: open one TCP connection to that address after first contact, bypassing its own connection records (the T5 control).

T5 cannot capture packets itself. The operator runs `tcpdump` as root and T5
reads the file named in `A2A_PCAP` with a pure-Go pcap/pcapng reader. Run without
`A2A_PCAP`, T5 prints the exact commands to use.

## Data directory

```
config.json, a2a.marker     DATA_DIR_LOST check
keys/
roster/{current.json,history,incoming}
state/{outbox,inbox,idem}   one JSON file per record
state/nonces/               one file per accepted peer nonce; deleting it
                            reopens the 15-minute replay window
blobs/sha256/<2>/<64>       verified blobs
blobs/partial/              plaintext so far and its resume point
log/a2a.log, log/audit.log
run/{api.addr,api.token,daemon.lock}
```

An operator who has a binary and a data directory should read the service
installation and data-directory sections of [`docs/SPEC.md`](docs/SPEC.md).

## Where each requirement lands

| SPEC | Package |
|------|---------|
| 1 keys | `internal/identity` |
| 2 roster sign, accept, chain, fork | `internal/roster` |
| 3 A2A-Auth | `internal/auth` |
| 3 sync wire, limits | `internal/exchange` (wire), `internal/daemon` (client and server) |
| 4 pair modes | `internal/pairmode` |
| 5 envelope, receipts | `internal/envelope` |
| 5 store | `internal/store` |
| 5 audit verify | `internal/audit` |
| 5 data directory | `internal/config` |
| 9 service contract | `internal/daemon`, `internal/service` |
| local API | `internal/localapi` |
| CLI | `internal/cli` |

## License

Apache-2.0. See [`LICENSE`](LICENSE).

## Contributing

The SPEC is the contract; a change that alters delivery semantics starts as a
SPEC change, not as a patch to `internal/`. Adapters are welcome and expected to
live in their own packages with their own tests, because that is where the
project's value is: the same guarantees, reachable from every harness.
