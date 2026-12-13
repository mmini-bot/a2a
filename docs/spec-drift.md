# SPEC drift: what the implementation does that the SPEC does not say

Source: independent review of `main` at ac3686b, re-checked against the code at
7cc2b65. Each row records what the code does, where, and what should change.
"SPEC" means the normative document `docs/SPEC.md`; "code" means the Go tree.

Principle: where the implementation's choice is defensible, the SPEC is what is
wrong (it is silent, not contradicted). Where the implementation misses a
requirement the SPEC states plainly, the code is what is wrong. Do not fix a
SPEC gap by relaxing the code without saying so.

Also in scope: `docs/threat-model.md`. Its rows assert what each defence covers and what it
leaves open. Those assertions are checked the same way, and a row that overstates a defence
is a drift row like any other. A security document that drifts is worse than a README that
drifts, because it is what an auditor reads instead of the code.

## A. SPEC is silent, implementation is defensible: update the SPEC

All seven rows below are closed. Each says where the SPEC now states the number or
shape; the "Originally" text is kept so the row still explains what was missing.

| # | What the code does | Where | SPEC should say |
|---|---|---|---|
| A1 | **Closed in b027dc8**: §3 now states the steady-state batch cap (256 envelopes or 8 MiB) and the 32 MiB request-body cap beside the first-sync numbers, so the two are read together. Originally: Steady-state sync batch is 256 envelopes or 8 MiB; request body cap 32 MiB | `internal/exchange/exchange.go:86-88` | §3 states only the first sync after a restart (64 envelopes / 1 MiB). Add the steady-state numbers and the body cap beside them, so the two are read together. |
| A2 | **Closed**: §2 states the piggyback cap (8 versions, 32 KiB) and that exceeding it drops the segment without failing the exchange; B.5.1 repeats it. Originally: Roster piggyback carries 8 versions / 32 KiB; exceeding it drops the piggyback and does not fail the exchange | `internal/roster`, `internal/exchange` | §2 says nothing about piggyback size. State the limit and that exceeding it is not an exchange failure. |
| A3 | **Closed**: §4 carries the seconds - contact fresh 150 s, reach fresh 180 s, UP within 180 s, STALE to 600 s, three probe intervals for `health`. Originally: Path freshness: contact fresh 150 s, reach fresh 180 s; verdict UP within 180 s; STALE up to 600 s; `health` needs three probe intervals | `internal/pairmode/pairmode.go:28-33` | §4 talks about "recently" without seconds. The numbers are what operators see in `peers`; put them in. |
| A4 | **Closed**: §3 lists the complete peer surface and B.5 gives every endpoint's request and response shape. Originally: Three peer endpoints the SPEC does not list: `POST /v1/blob/session`, `POST /v1/blob/push`, `GET /v1/roster/{seq}` | `internal/daemon` | §3 and §6 must list the full peer surface; an unlisted endpoint is a protocol nobody can implement against. |
| A5 | **Closed**: §3 states the 20 s session bound and the 5 s idle close. Originally: Exchange session timeout 20 s, idle 5 s | `internal/daemon` | §3. |
| A6 | **Closed**: §5 states the 1 s to 7 days deadline range, §9 names 127.0.0.1:7442 and carries the normative exit-code table. Originally: Deadline cap 7 days; local API default `127.0.0.1:7442` (SPEC 9 still shows a `<<IP>>` placeholder); exit codes 4/5/6/7/10; `DISK_LOW` is any failed outbox commit | `internal/pairmode`, `internal/localapi`, `internal/cli` | §5 and §9. An exit code table belongs in the SPEC: adapters branch on those numbers. |
| A7 | **Closed**: §9 names the default data directory per OS. Originally: Default data directory is a system path (`/var/lib/a2a` on Linux) | `internal/config` | §9 should name the default per OS, or say explicitly that the installer chooses and the CLI defaults are examples. |
| A8 | `DESIGN.md`, `DESIGN-v2.md`, `CONVERGENCE.md` are referenced by the SPEC and are not in this repository | `docs/SPEC.md` | Done in 7cc2b65: a note now says they are not part of the repository and the list exists for traceability. |

## B. SPEC states a requirement the code does not meet: change the code

| # | Requirement | Current state | Severity |
|---|---|---|---|
| B1 | `a2a roster sign --failover` exists and the Mate copy of the coordinator key is passphrase-encrypted; `GenerateCoordinatorKey` writes a protected file | **Done** in 2ea8792: `--failover --reason [--captain-last-seen]`; refuses `UP` and `STALE` (STALE is a quiet host, not an absent one) and refuses an unmeasured view unless the operator passes `--unverified-contact`, which stamps ` [unverified: no daemon verdict]` into the signed reason; `roster keygen --passphrase-file` writes scrypt + XChaCha20-Poly1305 with a bounded work factor, loaded only by `roster sign --failover` | Closed |
| B2 | The module path identifies the project | **Done** on `b2-module-path`: `module github.com/mmini-bot/a2a`; every internal import and the `-X .../internal/cli.Commit` linker path rewritten, `go build`/`vet`/`test` green and `a2a version` still prints the commit | Closed |
| B3 | `inbox` offers a cursor or long poll | **Done** in 51fd691: `a2a inbox --wait <duration>` blocks until a matching message commits or the wait elapses (60 s cap), woken after the store commit by a broadcast channel, filter re-evaluated on each wake; `timed_out` marks the timeout and the bare-array shape is unchanged without `--wait`. A cursor was deliberately not added | Closed |
| B4 | `a2a roster derive --cluster <file>` turns the cluster roster into an unsigned A2A roster (SPEC 2) | **Removed**, because it is not implementable as written. The cluster-roster file format was itself an open item: no format and no sample existed, so there was no input to map from. A store-derived substitute cannot replace it either: a roster entry needs `sign_key`, `enc_key`, `tls_spki` and `listen`, while the store keeps only `from`/`peer`, timestamps and counts; per-endpoint state lives in memory in `internal/daemon/endpoints.go` and is never persisted, and an envelope carries a key id, not a public key. The CLI subcommand, its help entry and `roster.Derive` are gone. The SPEC now says the unsigned roster is assembled from each node's `a2a init` entry; `a2a peers` and `a2a roster show` cover listing, and `a2a init` prints the per-node entry. | Closed |

## C. Fixed already

- Host paths in `scripts/batch*-red.py` (leaked `/home/mark/work/...`) — now relative (7cc2b65).
- `docs/architecture.md` listed the MCP server surface as not built, contradicting `docs/adapters.md` and `internal/mcp` (7cc2b65).
- `.gitignore` matched `cmd/a2a`, so the main package was never committed (858d2b3).

## D. Naming

A1 / A4 / A10 in this project's operational vocabulary are acceptance checks run
against a live pair, not `go test` names. The repository's automated gate is
`go test ./...`; the operational checks live in the deployment runbook. Do not
rename one to match the other.
