# Contributing

Thanks for helping improve A2A. The project is intentionally small; changes should keep
the transport understandable and the public tree free of private operational data.

## Build and test

Requirements: Go 1.22 or newer. The build is pure Go and uses the vendored modules.

```sh
CGO_ENABLED=0 go build ./cmd/a2a
CGO_ENABLED=0 go test ./internal/...
go vet ./...
```

The full local gate is:

```sh
./scripts/check.sh
```

It checks formatting, vet, cross-platform builds, the operator documentation and the Go
test suite. `go test ./...` includes the acceptance bench and can take several minutes on
a laptop; run it before opening a pull request when you have changed the daemon or the
wire protocol. The default gate skips `TestT5NoThirdParty`, which needs a root tcpdump
capture supplied through `A2A_PCAP`; run it separately as documented in
`test/acceptance/t5_test.go` when you have that capture.

Python adapter tests use Python 3.11:

```sh
python -m unittest discover -s tools/memory
python -m unittest discover -s tools/responder
```

## Contribution rules

- **English comments and documentation.** Keep code comments, docstrings, error text and
  Markdown in English.
- **Synthetic examples only.** Do not add real hostnames, IP addresses, account ids,
  chat ids, email addresses, private paths, tokens or keys to code, tests or docs. Use
  role labels such as `node-a` and documentation ranges such as `192.0.2.10`.
- **Do not commit generated data.** Data directories, logs, blobs, keys and local service
  records are runtime state; they belong outside the repository.
- **Keep the protocol normative.** If behavior changes, update `docs/SPEC.md` and the
  tests together. Adapter-only behavior belongs in `docs/adapters.md`.
- **Small, reviewable changes.** Separate transport changes from adapter changes and
  document the compatibility impact.

## Pull requests

Include:

- what problem the change solves;
- the commands you ran and their result;
- any migration or compatibility note;
- tests for new behavior.

For a security-sensitive change, do not describe an exploitable detail in a public pull
request; follow [`SECURITY.md`](SECURITY.md).

## License

By contributing, you agree that your contribution is licensed under the Apache License
2.0 (see [`LICENSE`](LICENSE)).
