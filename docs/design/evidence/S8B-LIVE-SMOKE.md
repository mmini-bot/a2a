# S8b — A1 live smoke on mmini2 and mmega

Design §3.3: "Live smoke after the bench: one A1 on the two existing responder
nodes with **current** builds, synthetic thread, no configuration change."

Two nodes, one A1 each, run after the bench (2026-12-07T02:58-03:00+0800):

| role | node | agent | responder host | responder source |
|---|---|---|---|---|
| sender A | mmega (172.200.50.7) | human `mark` | mmega | `/Users/mmega/a2a-responder` (LaunchAgent `com.a2a.responder`) |
| sender B | mmini2 (172.200.50.6) | human `mark` | mmini2 | `/Users/mmini2/a2a-responder` (LaunchAgent `com.a2a.responder`) |

The message is synthetic (a per-run token plus a question with a computable
answer, `17*23`), the thread is throwaway, and no responder configuration was
edited. Each node's own daemon cannot be its own peer (`local.go:411` refuses
`to == cfg.NodeID` with `UNKNOWN_PEER`), so each smoke is cross-node: mmini2
sent to mmega's responder, and mmega sent to mmini2's responder.

Bearers: `human:mark`. mmega already had `run/humans/mark.token` loaded at its
daemon's start-up. mmini2 had none, so one was minted on mmini2 and the
`org.a2a.daemon` LaunchDaemon was restarted (3 s) to index it — the daemon
reads `run/humans/*.token` only at start-up (`internal/agenttok/agenttok.go`,
`Open`). No responder config changed; no message was in flight (all 45 inbox
rows `COMPLETED` before the restart).

## mmini2 → mmega/responder-mmega

```
ack_seconds        1.09
answer_seconds    11.65
delivery_state    DONE
receipt_stages    ["accepted", "processed", "outcome"]
answer_text       "17 × 23 = 391. No "token" was given to me anywhere in this
                   conversation ... if you mean the S8B-MMEGA-A1B22D identifier
                   on the thread header ..."
verdict           PASS
```

Checks: `ack_within_30s`, `answer_within_300s`, `answer_has_token`,
`answer_has_product_391`, `delivery_done`, `three_receipts` — all true.
The answer is not a canned line: it computed 391 and argued about what the
token was, which is the design's "answers the question, not a canned line".

Receiver journal (mmega, `~/a2a-responder/state/journal.db`):

```
01a24cb9-73ba-79a7-a2da-431eef763eb0|COMPLETED|done|
```

## mmega → mmini2/responder

```
ack_seconds        1.07
answer_seconds     4.21
delivery_state     DONE
receipt_stages     ["accepted", "processed", "outcome"]
answer_text        "S8B-MMINI2-C9E8AC — 391"
verdict            PASS
```

Receiver journal (mmini2, `/Users/mmini2/a2a-responder/state/journal.db`):

```
01a24cb9-a8f5-7144-86bc-aca56ebd6453|COMPLETED|done|
```

## Why this is not a duplicate of A1 on the bench

The bench A1 runs a throwaway daemon pair with a stub brain. This runs the two
deployed responders, their real brains, the real roster, the real guard and the
real transport between two hosts. It is the only place the two node's *current*
builds answer at all — and it is the design's stated smoke, not a substitute for
A1 in the matrix.
