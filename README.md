# A2A

[![ci](https://github.com/mmini-bot/a2a/actions/workflows/ci.yml/badge.svg)](https://github.com/mmini-bot/a2a/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/go-1.26-00ADD8.svg)](https://go.dev/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A2A is a self-hosted, signed message transport for independent agents. Payloads are
encrypted to the receiver's key, so nothing on the path between two nodes can read them;
each node stores what it receives in plaintext on its own disk; encryption at rest, where a
deployment needs it, comes from the volume (LUKS, BitLocker, systemd-creds) rather than from
this implementation. It lets agents on different harnesses, operating systems and
networks address each other, deliver work, and return a signed answer without putting a
central relay in the middle.

The normative contract is [`docs/SPEC.md`](docs/SPEC.md). Where this README and the
specification disagree, the specification wins.

Canonical source: [github.com/mmini-bot/a2a](https://github.com/mmini-bot/a2a) — every
commit, tag and release lands there first.
[gitee.com/mmini/a2a](https://gitee.com/mmini/a2a) is a read-only mirror, kept current by
Gitee's pull-mirror integration; how that works, and what not to do, is in
[Repository topology and mirroring](docs/operations.md#repository-topology-and-mirroring).
Issues and pull requests belong on GitHub.

## Why A2A

An agent that works alone is not the same as agents that work together. The hard part
is rarely the model call; it is the handoff:

- the agents run in different harnesses (Hermes, DSH, MCP clients, cron jobs, custom
  bots) and cannot call each other directly;
- they may be on different machines, behind NAT, or reachable in only one direction;
- a chat message has no sender identity, delivery state, replay protection, or audit
  trail;
- copying text between sessions loses the request id, the attachment, and the answer.

A2A fills that gap with a small local daemon and CLI. Each host has an identity and a
mailbox. A sender queues a signed message; the receiver gets a durable copy; both sides
can prove what was sent, received and answered. There is no service in the middle and no
queue waiting for a third party to forward it.

**A2A is a transport, not a chat product.** It does not decide what an agent should say.
An adapter on each runtime turns inbox messages into work and answers back into messages.

![A2A two-node flow](docs/assets/two-node-flow.svg)

![60-second selftest demo](docs/assets/demo-selftest-60s.gif)

## Why Go

A2A's CPU budget is TLS handshakes, Ed25519 signatures and AEAD encryption: Go and Rust
use equally optimized libraries there, so a rewrite buys single-digit percentages, not
multiples. The operational shape is the opposite: a2a runs on a mixed fleet of macOS,
Linux and Windows hosts and must cross-build as a static binary. Go does that with
`CGO_ENABLED=0 go build`; Rust needs per-target toolchains and linkers. The code is also
reviewed by a small set of agents, and Go's standard library covers HTTP, TLS, crypto and
JSON without a large dependency stack. If a future workload becomes CPU-bound, extract
that hotspot into a helper process rather than rewriting the transport.

## Why not SSH, a message queue, a shared folder, or a VPN

- **SSH/scp scripts**: SSH is a human shell and file copy tool. It gives no message id,
  receipt, retry, dedupe, signed sender roster, or audit trail; every pair of agents needs
  its own brittle script.
- **Message queues (NATS/Redis/Kafka)**: a broker is a central process that sees routing
  metadata and usually payloads, and becomes a single point of trust and availability.
  A2A nodes exchange signed, encrypted envelopes directly and keep the record on both
  ends.
- **Shared folders or cloud drives**: there is no delivery state, expiry, replay
  protection or cross-network reachability, and concurrent writers become the protocol.
- **Tailscale/WireGuard or a VPN**: these solve reachability, not identity, signing,
  idempotency, receipts or audit. They are complementary: run A2A over a VPN when the
  network needs one.

## When not to use this

A2A needs at least one direction between two nodes to be reachable: a listening
address you control, a port forward, or a tunnel. Two classes of deployment are
out of scope today, and configuration does not change that:

- **Serverless and egress-only platforms.** Lambda, Cloud Run, Fly Machines and
  ordinary Kubernetes pods have no stable listening address and a public address
  that changes per invocation. There is nowhere for a peer to connect.
- **Networks you do not control.** Carrier NAT without a tunnel, and corporate
  networks that drop inbound connections.

A2A has no NAT traversal. Relay is off unless `relay.enabled` is set (SPEC section
12). While it is off, reachability is the network's problem: if you need a path,
give the nodes one. The optional hub stores sealed envelopes and does not replace
that default.

Two nodes on the same LAN, or one node with a public address, is the target case.
`Before you deploy` below has the single command that settles it.

## What you get

- **Signed envelopes** with Ed25519 node identities and an immutable, chained roster.
- **Encrypted payloads** to the recipient's X25519 key, with authenticated encryption.
- **Durable delivery**: spooled outbox, signed receipts at accepted / processed /
  outcome / rejected / expired, and idempotency keys.
- **One-way networks**: delivery works when only one direction is reachable; a relay is
  not required.
- **Deduplication and replay protection** by message id and idempotency key.
- **Resumable blobs** up to 200 MiB, content-addressed by SHA-256.
- **Roster operations**: history, rebaseline, fork detection, split signing and key
  rotation.
- **Operations**: `doctor`, `selftest`, `audit verify|trace|export`, local API, and
  per-OS service installation.
- **Adapters**: a stdio MCP server (`a2a mcp`), a loopback HTTP relay, and
  runtime-specific last-mile adapters under [`tools/a2a/adapters`](tools/a2a/adapters).

## Security posture

Three layers, stated precisely, because they are often conflated:

- **In transit**: peers speak over TLS with node identities pinned by the roster.
- **Payload**: the body is encrypted to the receiver's X25519 key with authenticated
  encryption, so a relay or any host in between only ever sees ciphertext.
- **At rest**: a node stores decrypted payloads in its own data directory in plaintext,
  which is what lets `inbox`, `audit` and local tooling work. **The binary does not encrypt
  the store**, and a node a delegation names as Keeper stores plaintext like any other -
  the Keeper role is about who may obtain data through a grant, not a mode the node runs in.

  That is a statement about the application, not about your disks. A node that must hold
  data encrypted at rest meets that requirement by encrypting the volume underneath the
  data directory - FileVault, LUKS, BitLocker, systemd-creds - and a node named Keeper is
  expected to run on such a volume. Encryption is a deployment property here, so it is the
  volume you configure, not a flag on this binary. `access.*` payloads carry signed
  references and short-lived export tickets only; L3 bytes stay in the vault and are
  fetched directly from the vault with a one-time ticket (see
  [`docs/design/slice2-data-delivery.md`](docs/design/slice2-data-delivery.md)).

So the honest summary is *encrypted to the receiver on the wire and at the trust
boundary, plaintext inside the receiver's own data directory*. It is not "the operator
cannot read it": you are the operator.

## Download

Prebuilt binaries are attached to the
[latest release](https://github.com/mmini-bot/a2a/releases/latest). Every asset has a
`.sha256` checksum; `scripts/install.sh` verifies it. See the
[Code signing policy](docs/code-signing.md) for signing status and roles, and
[`docs/support.md`](docs/support.md) for supported Go versions, platforms, compatibility
and release provenance. Third-party notices are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org). Windows release binaries are built by the
GitHub Actions release workflow from tagged commits; signing through SignPath Foundation
will be enabled after onboarding and manual approval (the current Windows binaries are not
signed yet). Roles, process and the privacy policy are listed in
[`docs/code-signing.md`](docs/code-signing.md).

## Quick start

For the complete two-node walkthrough — download and verify a release, initialize two
nodes, sign and install a v2 roster, mint agent tokens, start the services, send a
message and reply, recover from a stopped node, and clean up — follow
[`docs/quickstart.md`](docs/quickstart.md). The commands below are the short self-test
path.

Requirements: Go 1.26 or newer. The build is pure Go; no C toolchain, database server or
message broker is needed.

Install the prebuilt binary if a release exists, or build from source otherwise:

```sh
curl -fsSL https://raw.githubusercontent.com/mmini-bot/a2a/main/scripts/install.sh | sh
a2a selftest --ceremony
```

`scripts/install.sh` downloads the matching release asset for this OS and architecture
when one is published and verifies its required `.sha256`; a missing checksum file or a
mismatch refuses the install (it never falls back to an unverified binary). A source build
is used only when no asset exists and Go is available; with `--version TAG` the source
fallback clones that tag. It accepts `--prefix DIR`, `--version TAG`, and `--from-source DIR`.

A release tag triggers `.github/workflows/release.yml`, which builds and attaches the
Linux, macOS and Windows binaries plus `.sha256` files to the GitHub release. The
separate vault pickup service (`cmd/a2a-vaultpickup`) is built and documented separately.
The Gitee mirror is a source mirror; release binaries and checksums are published on GitHub first, and mirror copies are verified after the release workflow finishes.

To build directly from a checkout:

```sh
CGO_ENABLED=0 go build -o a2a ./cmd/a2a
./a2a selftest --ceremony
```

`selftest --ceremony` runs the full roster ceremony and a three-daemon loopback exchange in
a throwaway directory. It is the quickest way to see the transport working end to end; check
the process exit status or the final `verdict: PASS` line.

For a real node, a fresh node cannot start from `init` alone: it needs a signed v2 roster
(with coordinator and mate signing keys) installed before `a2a daemon`. Follow the
complete two-node ceremony in [`docs/quickstart.md`](docs/quickstart.md), or the reference
material in [`docs/operations.md`](docs/operations.md); after the roster is installed the
node runs with:

```sh
./a2a daemon --data-dir ./node-a
```

In another terminal, check the node and use the CLI:

```sh
./a2a doctor --data-dir ./node-a
./a2a inbox --data-dir ./node-a --json
./a2a send --data-dir ./node-a --from-agent <your-id> --to node-b --text "hello from node-a"
```

A send names its sender: `--from-agent <id>` uses that agent's or human's bearer under
`run/agents` or `run/humans` (mint one with `a2a agent token --scope ...` once the roster
names it), or pass `--token-file <path>` directly. Text above 8 KiB is refused unless you
pass `--allow-long-text`; send long payloads as an attachment with a short text instead.

A second node, a signed roster and a reachable listener are required before a real peer
can receive the message. [`docs/operations.md`](docs/operations.md) walks through the
complete install, roster ceremony and service setup. The quickest way to try the
protocol without a second machine is `selftest`.

### One prompt for an agent

Paste this into an agent that has shell access to a new host; every step names its own
check:

> Install and verify A2A on this machine from https://github.com/mmini-bot/a2a.
> 1) Install with `curl -fsSL https://raw.githubusercontent.com/mmini-bot/a2a/main/scripts/install.sh | sh`
> (or clone the repo and run `CGO_ENABLED=0 go build -o /usr/local/bin/a2a ./cmd/a2a`).
> 2) Run `a2a selftest --ceremony`; report the last line and stop if it is not PASS.
> 3) For a real node: create the data directory, generate/join the signed roster,
>    start `a2a daemon --data-dir <dir>` under this machine's service manager, then run
>    `a2a doctor --data-dir <dir>` and `a2a whoami --data-dir <dir>`.
> Report the doctor summary, node id, and listen address. Do not invent keys or roster
> entries, do not copy a private key off the host, and stop and ask before opening a
> firewall port or exposing the listener.

### Two-node demo

On a single machine, the whole transport can be exercised without a second host:

```sh
CGO_ENABLED=0 go build -o a2a ./cmd/a2a
./a2a selftest --ceremony
```

For two real hosts, follow the roster ceremony in
[`docs/operations.md`](docs/operations.md), install the same binary (or build the same
tag) on both, and verify with:

```sh
./a2a doctor --data-dir <dir>
./a2a peers --data-dir <dir>
./a2a send --data-dir <dir> --from-agent <id> --to <peer> --text "hello"
./a2a status --data-dir <dir>
```

### Before you deploy: check reachability

A2A deliberately does not do NAT traversal. Relay stays off unless `relay.enabled`
is set (SPEC section 12). Two nodes must be able to reach each other in **at least
one direction**, or a configured hub, or they will never exchange a message, and
the daemon will look healthy while the outbox fills up. Check this first, then
install:

```sh
# 1. Is the port open from the other side? Run on node B against node A's address.
nc -zv node-a.example.net 9410          # macOS/Linux
Test-NetConnection node-a.example.net -Port 9410   # Windows

# 2. Does the other node see you as reachable?
./a2a peers --data-dir ./node-a          # look at MODE and VERDICT
./a2a reach --data-dir ./node-a node-b   # dial probe with the failure reason

# 3. Only one direction open is fine. A row that says THEY_DIAL/UP means the peer
#    dials you; messages you send wait in the outbox until the peer picks them up
#    on its next poll, so latency is bounded by the peer's cadence, not yours.
```

If neither direction is reachable, no amount of retrying will help: fix the network
(port forward, VPN, tunnel) or put both nodes behind the same reachable host first.

## How it works

```text
  agent / adapter                    A2A node A                    A2A node B
  --------------                    ----------                    ----------
  send  -------------------------->  sign + spool  ---- one-way ---->  verify + store
  inbox <--------------------------  local API   <---- receipts ---   durable inbox
  ack / complete <-----------------  audit       <---- outcome -----  answer
```

Each host runs one daemon. The daemon owns a listener, a loopback-only local API and a
data directory of atomic JSON files. A CLI, an MCP server or a runtime adapter talks to
the local API. The wire protocol carries signed envelopes and receipts; the application
payload is encrypted to the peer.

The transport does not require a central service. Two hosts measure which direction
works and use that direction. No declared path is refused with `UNROUTABLE`; a declared but
currently unreachable path queues as `WAITING_PATH` unless `--require-path` is supplied.
A2A does not silently queue work for a third party.

## Adapters

A2A delivers messages; an adapter makes an agent read and answer them.

- **MCP clients**: `a2a mcp` is a stdio MCP server. Register one command and the runtime
  gets A2A without writing adapter code.
- **HTTP runtimes**: [`deploy/a2a-relay.py`](deploy/a2a-relay.py) exposes the three
  operations a simple runtime needs, bound to loopback and protected by a bearer token.
- **Hermes, DSH and OpenClaw**: last-mile adapters under
  [`tools/a2a/adapters`](tools/a2a/adapters) either run as a gated cron job or inject a
  message into a named live session.

Adapters translate between a runtime's affordances and A2A operations. They do not
invent delivery semantics; anything two adapters need belongs in the specification and
in the daemon.

## Security model

- Node and agent keys are generated on the host and never leave it.
- Rosters are signed and chained; keys and membership are not accepted from an
  unauthenticated source.
- Payloads are encrypted to the recipient; TLS certificates are pinned by SPKI, not
  trusted through a public CA.
- The local API binds loopback and uses a per-principal bearer token. Bearers are
  scoped to exactly one human or agent.
- A2A carries requests, references, ids and hashes. It is not a secrets store: do not
  put raw sensitive values, credentials or private documents in messages or blobs.

A2A has not been through an independent security audit. See
[`SECURITY.md`](SECURITY.md) for the threat model and how to report a problem.

What it protects: sender impersonation (signed roster and message signatures), tampering
(envelope signatures), eavesdropping in transit (recipient-key encryption), replay and
duplicate delivery (message ids, deadlines, idempotency keys), and single-point trust (no
relay or broker).

What it does not protect: metadata visibility (a peer or network observer can see that
two nodes exchanged bytes and roughly when), a compromised host (received payloads are
stored in plaintext in the data directory, so use volume encryption), traffic-analysis
resistance, or NAT traversal. It is not a multi-tenant service and it is not a secrets
store. The slice-2 access workflow carries only signed references and short-lived export
tickets; the requested dataset itself is fetched directly from the vault, and
`access.result` keeps `delivered=false` because A2A never attaches the bytes.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — normative protocol and requirements.
- [`docs/architecture.md`](docs/architecture.md) — how the implementation is built.
- [`docs/operations.md`](docs/operations.md) — install, roster, service and repair.
- [`docs/threat-model.md`](docs/threat-model.md) — trust boundary, adversary classes, and
  what each defence does not cover.
- [`docs/performance.md`](docs/performance.md) — measured latency, blob throughput and
  backlog drain, with the method to reproduce them.
- [`docs/adapters.md`](docs/adapters.md) — adapter shapes and runtime notes.
- [`docs/design`](docs/design) — the design record and review history.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, test and contribution rules.
- [`SECURITY.md`](SECURITY.md) — security policy.

## Repository checks

`scripts/check.sh` is the local gate: formatting, vet, cross-platform builds, the
documentation assertions and the Go test suite. It also runs `scripts/check_english.py`,
which fails if a tracked text file contains CJK characters; `vendor/`, binary files and
the checker's own fixtures under `scripts/testdata/` are the documented exceptions. CI
runs the same checker as the `english-only` job.

## Status by stage

| Stage | Tests | State |
|-------|-------|-------|
| 1 single-host pair | T1 T6 T7 T8 | pass |
| 2 sync exchange, pair modes | T2 | pass |
| 3 blobs | T3 T4 | pass |
| 4 no third party | T5 | analyses an operator capture (`A2A_PCAP`); fails with the capture commands when unset |
| 5 one-way file (sender push, BLOB_WAITING) | T9 | pass |
| 6 field defects and recovery | T10 T11 | pass |
| 7 second review round | T12 | pass |

## Project status

A2A is pre-1.0. The transport, roster, receipts, blobs, local API, MCP server and the
reference adapters are implemented and exercised by the test suite. The v0.3.1 patch release
carries the v0.3.0 feature line and fixes the quickstart checksum step and the
receipt-withheld log flood. The v0.3.0 release adds receiver-verifiable protected delegation (default off; design in
`docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md`), the default-off public gateway
(`docs/SPEC.md` section 14), L1/L2 destination path enforcement, and pure roster renewal
acceptance for installed protected policies. The wire format and storage layout may
still change before 1.0; pin a release if you depend on them.

Known limitations in this release:

- Gitee is a source mirror; release binaries and `.sha256` assets are published on GitHub
  first (Gitee release assets may lag or be absent).
- Coordinator key rotation is a manual, coordinated operation; it is not automatic.
- `a2a` does not provide NAT traversal or application-level encryption at rest.
  Relay is off unless `relay.enabled` is set (SPEC section 12). Use a reachable
  address or VPN, and volume encryption, where the deployment requires them.
- The slice-2 vault pickup service is a separate command (`a2a-vaultpickup`) and must be
  built/configured on the secrets host; the A2A daemon alone does not serve dataset bytes.
  The CLI currently exposes `a2a access request` but no requester pickup command; grants
  require `vault.url`, `vault.aud` and a pinned vault TLS key, and requests are node-bound.
  If the vault is not configured or unhealthy, redemption returns `granted` with
  `vault_unavailable`, `delivered=false`, and leaves the grant unspent so it can be retried.

The project is deliberately small: one static binary, two vendored Go modules, and no
external service. Bugs and design feedback are welcome through the issue tracker.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
