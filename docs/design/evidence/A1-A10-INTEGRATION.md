# A1-A10 integration evidence

Date: 2026-12-10
Candidate: `integration/v0.2-gate`
Toolchain: Go 1.27.4 on macOS arm64.

Command:

```
ROOT=$(python3 -c "from bench import paths; print(paths.new_root())")
python3 -c "from bench.tokens import RunTokens; RunTokens(\"$ROOT\")"
python3 -m bench.e2e --root "$ROOT" \
  --binary <candidate>/a2a \
  --operator-token-file "$ROOT/tokens/operator.token" \
  --case A1,A2,A3,A4a,A5,A6,A7,A8,A9,A10
```

## Result

The full run produced **9 PASS and 1 FAIL**:

```
PASS A1, A2, A3, A5, A6, A7, A8, A9, A10
FAIL A4a: one turn actual=0 expected=1
```

A4a was then repeated on a **fresh run root**:

```
PASS A4a same idem and body 3x
{"counts": {"PASS": 1}}
```

The full-run JSONL is `e2e-a1-a10-integration-20261210.jsonl`; the A4a rerun
is `e2e-a4a-rerun-20261210.jsonl`. The failed A4a line is kept rather than
edited, so the flake remains visible.

## Notes

- A6 initially blocked with `L3_PAYLOAD_FORBIDDEN ... (purpose)` because the
  bench put the L3 purpose allow-list only on the responder. The daemon also
  validates at ingress. Passing `A2A_L3_PURPOSES=bench` and
  `A2A_L3_RECEIVERS=b` to the daemon made A6 pass in the full run.
- A4a passed in the first integration run and in the isolated rerun. It failed
  once in the second full run with a memory-turn count of 0 while the answer
  was present; it is a flaky assertion, not a transport loss. The candidate
  needs one clean A4a rerun for the gate record.
