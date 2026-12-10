# Go and Python gate evidence

Date: 2026-12-10
Candidate: `integration/v0.2-gate`
Toolchain: Go 1.27.4 on macOS arm64.

## Go

```
CGO_ENABLED=0 go test -count=1 ./internal/...
```

Result: every package `ok` (no failures).

```
CGO_ENABLED=0 go test -count=1 -skip '^TestT5NoThirdParty$' ./test/acceptance
```

Result: `ok github.com/mmini-bot/a2a/test/acceptance 340.918s`.

`TestT5NoThirdParty` was skipped for this run. T5 requires a root
`tcpdump` capture of loopback and an `A2A_PCAP` file; the candidate was built
and tested as a non-root user. The v0.1 packet-capture evidence remains the T5
record; do not read this run as a fresh T5 pass.

```
CGO_ENABLED=0 go test -race -count=1 ./internal/daemon ./internal/mcp
```

Result: `ok github.com/mmini-bot/a2a/internal/daemon 56.520s` and
`ok github.com/mmini-bot/a2a/internal/mcp 4.305s`.

## Python

```
python3 -m unittest discover -s tools/responder -p "test_*.py"
```

Result: `Ran 162 tests ... OK`.

```
python3 -m unittest discover -s tools/memory -p "test_*.py"
```

Result: `Ran 81 tests ... OK`.
