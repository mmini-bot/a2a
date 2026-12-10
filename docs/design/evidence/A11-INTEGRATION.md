# A11 integration evidence

Date: 2026-12-10
Candidate: `integration/v0.2-gate`
Toolchain: Go 1.27.4 on macOS arm64.

Command:

```
ROOT=$(python3 -c "from bench import paths; print(paths.new_root())")
python3 -c "from bench.tokens import RunTokens; RunTokens(\"$ROOT\")"
python3 -m bench.a11 --root "$ROOT"
```

Result:

```
{"BLOCKED": 0, "FAIL": 0, "PASS": 155}
```

Raw fixtures: `a11-integration-20261210.jsonl`.

## Why nine expectations were rebased

The S8b A11 record (155 PASS) was produced before ARCH-346 option A landed. That
decision answers a roster agent's plain-text mail too, so nine fixtures that used
a roster agent and asserted `PARKED`/`non-human sender` were asserting the
pre-ARCH-346 behaviour.

The rebased fixtures are all plain-text agent mail (empty content type):

- case 3, the empty media type;
- the six case 4 literal near misses (`ack`, `ACK `, `ACK.`, `ACK please`,
  `received`, `a sentence`);
- case 10, scan exit 4 with an ordinary body;
- case 18, scan exit 4 with the mode off.

They now assert the receive-side state `ACKED`, which is what the responder
produces for an answered agent message. Typed receipts and every marker case
still assert the D2 ladder result; case 1d (uppercase `ACK`) still parks, because
it is in `LITERAL_BODIES` and is not plain mail.

This is a test-expectation correction required by ARCH-346, not a relaxation of
D2: the typed and marker receipt cases are unchanged and still exercise every
park, crash, recovery and duplicate path.
