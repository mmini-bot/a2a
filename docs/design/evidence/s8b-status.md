# S8b evidence status

Date: 2026-12-07
Branch: `impl/a2a-v0.2-s8b`
Head at this record: `575cdff`

## A11

Run root: `/private/tmp/arch341-s8b`
Command: `python3 -m tools.responder.bench.a11 --root /private/tmp/arch341-s8b`
Result: `{"BLOCKED": 0, "FAIL": 0, "PASS": 155}`

Machine-readable evidence is in `docs/design/evidence/a11-s8b.json` and
`a11-s8b.jsonl`.

## A1-A10

Run root: `/private/tmp/arch341-fullfinal`
Command: `python3 -m tools.responder.bench.e2e --root /private/tmp/arch341-fullfinal --binary /usr/local/bin/a2a --operator-token-file /private/tmp/arch341-fullfinal/tokens/operator.token`

Result: 12 PASS, 0 FAIL, 1 BLOCKED.

- PASS: A1, A2, A2-control, A3, A3-control, A4a, A5, A6, A7, A8, A9, A10
- BLOCKED: A4b (same signed wrapper replayed 3x at ingress). The production
  daemon exposes no ingress replay hook; the signed wrapper is verified before
  the local API, so replaying it requires the peer TLS key. The responder half
  is A11 case 16; the daemon half has no named Go test in this tree.

Evidence: `docs/design/evidence/e2e-a1-a10-s8b.jsonl`.
A4b remains an explicit blocked gap, not a PASS.

No merge, no deployment, no 3B gate sign-off.
