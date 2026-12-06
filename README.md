# a2a

A self-hosted **agent-to-agent transport service**: a small daemon that lets
independent agents - different harnesses, different operating systems, networks
that only meet in one direction - address each other, deliver signed messages,
and carry a conversation across sessions.

The normative contract is [`docs/SPEC.md`](docs/SPEC.md); where this README and the
SPEC disagree, the SPEC wins. License: Apache-2.0 ([`LICENSE`](LICENSE)).

## What is delivered

- **Transport**: signed envelopes, encrypted payloads, spooled outbox, signed
  receipts at `accepted` / `processed` / `outcome` / `rejected` / `expired`,
  dedupe by `(from, msg_id)` and `(from, idempotency_key)`, one-way delivery when
  only one direction works, blobs up to 200 MiB with resume.
- **Roster**: a coordinator-signed roster with history, rebaseline and fork
  detection; keys never leave their host.
- **Operations**: CLI, local API, per-OS service installation, `doctor`,
  `selftest`, `audit verify|trace|export`.
- **Adapters** (see [`docs/adapters.md`](docs/adapters.md)): `a2a mcp` (stdio MCP
  server, any MCP client gets A2A with no adapter code), a loopback HTTP relay,
  and a gated-cron shape for Hermes-style hosts.

Adapters belong to the runtime; the transport stays generic. An adapter may
translate between an agent's affordances and the message operations, but it may
not invent delivery semantics: anything two adapters need belongs in the SPEC and
in the daemon.

## Build

```
CGO_ENABLED=0 go build ./cmd/a2a      # any GOOS/GOARCH; no C toolchain
```

**External modules: two, vendored.** `vendor/` holds every byte the build
needs, so `CGO_ENABLED=0 go build ./...` needs no network and no module
cache. Go uses `vendor/` by default when it exists.

- `golang.org/x/crypto` v0.31.0: SPEC 6 requires ChaCha20-Poly1305, which the
  Go standard library does not provide. Only `chacha20poly1305` and its
  internals are vendored.
- `golang.org/x/sys` v0.28.0, used directly for the Windows service adapter:
  `windows/svc` and `windows/svc/mgr` are the Service Control Manager's
  documented structures and calls, and `windows/svc/eventlog` writes a refused
  start to the Event Log. Writing those structures by hand with `syscall` to
  keep a "one dependency" claim would hide struct-layout bugs in the one part
  of the product nobody can test on the build host. x/crypto also uses `cpu`
  from it for feature detection.

Everything else uses the standard library:
- Ed25519 and X25519 come from `crypto/ed25519` and `crypto/ecdh`.
- Envelope payloads use HKDF-SHA256 (RFC 5869, written with `crypto/hmac`) and
  AES-256-GCM.
- RFC 8785 canonical JSON is in `internal/jcs`.

The store is atomic JSON files, not SQLite.

## Repository checks

`scripts/check.sh` is the local gate: gofmt, vet, cross-build, the docs
assertions and the tests. It also runs `scripts/check_english.py`, which fails
if a tracked text file contains CJK characters; `vendor/`, binary files and the
checker's own fixtures under `scripts/testdata/` are the documented exceptions.
CI runs the same checker as the `english-only` job.

## Status by stage

| Stage | Tests | State |
|-------|-------|-------|
| 1 single-host pair | T1 T6 T7 T8 | pass |
| 2 sync exchange, pair modes | T2 | pass |
| 3 blobs | T3 T4 | pass |
| 4 no third party | T5 | analyses an operator capture (`A2A_PCAP`); fails with the capture commands when unset |
| 5 one-way file (sender push, BLOB_WAITING) | T9 | pass |
| 6 path recovery, hung exchanges | `stage6_test.go` | pass |
| 7 second review round (durable replay, strict canonicalisation, honest atomic writes, authenticated roster history) | T10 T11 T12 plus the internal packages | pass |

An operator who has a binary and a data directory should read
`docs/operations.md`; this file is for whoever builds and tests the code.

`go test ./test/acceptance` sets up its own bench with no configuration:
- It builds the binary with CGO disabled.
- It runs two daemons, A and B, with separate data directories and loopback ports.
- It signs a roster with a fresh coordinator key.

Nothing is skipped. If `A2A_BENCH` is set, the tests fail, because the
multi-host driver is not built yet.

Test-only faults, each set in a daemon's environment:
- `A2A_FAULT_DROP_SYNC_RESPONSE=N`: the daemon drops N sync responses after
  committing them (T6).
- `A2A_FAULT_CORRUPT_BLOB_CHUNK=i`: the sender flips one byte of chunk i
  before encrypting it (the T3 control).
- `A2A_FAULT_SHORT_BLOB_CHUNK=i`: the sender declares chunk i's real length in
  the associated data and seals one byte less, so the frame authenticates and
  is the wrong size (T12).
- `A2A_FAULT_NO_BLOB_PUSH=1`: the sender never pushes blobs (the
  BLOB_WAITING test).
- `A2A_FAULT_THIRD_PARTY=1` with `A2A_FAULT_THIRD_PARTY_ADDR=host:port`: the
  daemon opens one TCP connection to that address after first contact,
  bypassing its own connection records (the T5 control).

T5 cannot capture packets itself. The operator runs tcpdump as root, and T5
reads the file named in `A2A_PCAP` with a pure-Go pcap/pcapng reader. Run
without `A2A_PCAP`, T5 prints the exact commands to use.

## Data directory

The layout follows SPEC 5:
- `config.json` and `a2a.marker` for the DATA_DIR_LOST check.
- `keys/`
- `roster/{current.json,history,incoming}`
- `state/{outbox,inbox,idem}` holds one JSON file per record.
- `state/nonces/` holds one file per accepted peer request nonce. It appears
  the first time a peer request is authenticated; deleting it reopens the
  15-minute replay window, so back it up with the rest of the state.
- `blobs/sha256/<2>/<64>` holds verified blobs, `blobs/partial/` the
  plaintext so far and its resume point.
- `log/a2a.log` and `log/audit.log`
- `run/{api.addr,api.token,daemon.lock}`

## Tools

- [`tools/memory/a2a_mem.py`](tools/memory/README.md): adapter-side conversation memory; `context` before answering a message, `record` the conclusion after.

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
