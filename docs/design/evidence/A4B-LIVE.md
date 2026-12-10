# A4b live evidence

Date: 2026-12-10
Fixture: `A4b` — the same signed wrapper replayed three times at ingress.
Candidate: `integration/v0.2-gate` (the integration merge of `main` and
`impl/a2a-v0.2-s8b`, plus the test-only ingress replay hook).
Toolchain: Go 1.27.4 on macOS arm64.

## Command

From `tools/responder`:

```
ROOT=$(python3 -c "from bench import paths; print(paths.new_root())")
python3 -c "from bench.tokens import RunTokens; RunTokens(\"$ROOT\")"
python3 -m bench.e2e --root "$ROOT" \
  --binary <candidate>/a2a \
  --operator-token-file "$ROOT/tokens/operator.token" \
  --case A4b
```

The harness set `A2A_TEST_INGRESS_REPLAY=1` for the bench daemons. The route
`POST /local/v1/test/ingress` is absent unless that variable is set; it takes
the stored envelope and hands it to `acceptInbound` as if the peer had passed
authentication. It is a test hook, not a production receive path.

## Result

```
PASS A4b same signed wrapper replayed 3x at ingress
{"counts": {"PASS": 1}, "started": "2026-12-10T12:52:05+0800",
 "ended": "2026-12-10T12:52:18+0800"}
```

Checks:

- first replay accepted: `accepted`
- second replay accepted without a second answer: `accepted`
- third replay accepted without a second answer: `accepted`
- one answer: `true`
- one inbound row: `1`
- one turn: `1`
- one outbox row: `1`

Raw line: `e2e-a4b-live-20261210.jsonl`.
