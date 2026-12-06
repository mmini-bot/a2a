# S8b evidence status

Date: 2026-12-07
Branch: `impl/a2a-v0.2-s8b`
Head at this record: `8b81fd3`

## A11

Run root: `/private/tmp/arch341-s8b`
Command: `python3 -m tools.responder.bench.a11 --root /private/tmp/arch341-s8b`
Result: `{"BLOCKED": 0, "FAIL": 0, "PASS": 155}`

Machine-readable evidence is in `docs/design/evidence/a11-s8b.json` and
`a11-s8b.jsonl`.

## A1-A10

Run root: `/private/tmp/arch341-a1a10`
Command: `python3 -m tools.responder.bench.e2e --root /private/tmp/arch341-a1a10 --binary /usr/local/bin/a2a --operator-token-file /private/tmp/arch341-a1a10/tokens/operator.token`

Result: 7 PASS, 5 FAIL, 1 BLOCKED. This is not a gate pass.

- PASS: A1, A2, A2-control, A3, A3-control, A4a, A10
- BLOCKED: A4b (no production ingress replay hook; would need the peer TLS
  key; the responder half is A11 case 16)
- FAIL: A5 (harness TypeError in `case_a5`), A6 (canary not rejected as
  expected), A7 (one of three processed; duplicate check), A8 (one attempt
  expected, got zero), A9 (five brain invocations expected, got zero)
- The A1-A10 clean run is not accepted as evidence until these are resolved.
- An earlier run under `/private/tmp/arch341-e2e-final` produced 7 PASS,
  4 FAIL, 2 BLOCKED; it is not used as evidence.

No merge, no deployment, no 3B gate sign-off.
