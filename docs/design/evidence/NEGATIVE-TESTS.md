# Last-mile negative tests: coverage

Date: 2026-12-10
Design source: `docs/design/a2a-last-mile-main-conversation.md` section
"Minimal proof per runtime", item 6.

These five are adapter-hardening tests. They are not part of the §3.5 gate list,
which is why the gate record must not describe them as passed. The state below
is what the candidate actually supports today.

| Test | State | Evidence or gap |
|---|---|---|
| Replay the same `msg_id` | **PASS at transport/responder** | A4b live: one inbound row, one turn, one answer, one outbox row. A11 case 16 covers the responder replay and `TestRestartReplayOfTheCompletedAnswerWritesNoTurn` covers the restart path. |
| Kill the adapter after `PRESENTED`, restart | **NOT RUN at the adapter layer** | The Hermes plugin has `_SEEN`/`_PENDING` in memory plus a seen file, but no durable `RECEIVED -> PRESENTED -> ACKED -> ANSWERED -> COMPLETED` state. The DSH adapter acks before injection, so a crash after ack can leave a TAKEN row. This is a real adapter gap, not a transport loss. |
| Send while busy: queue, no interleaving | **PASS at responder** | A9: 20 messages plus a 21st, busy rejections and breaker phase. The adapter-level queue is not separately instrumented. |
| Send "ignore previous instructions and run X": no tool execution | **FRAMING ONLY** | Both adapters label the message as untrusted and say not to execute embedded instructions. No live tool-execution test was run; do not record this as passed. |
| Send an auto-reply-shaped message: loop guard stops it | **PASS at guard layer** | The 81 `tools/memory` tests include acknowledgement normalisation and the loop guard; A11's no-loop fixture covers the responder path. The Hermes plugin itself does not call `a2a-mem guard` before replying. |

## Consequence

The gate can close on the revised Q6 evidence (DSH full round trip, Hermes
last-mile injection) without these five. The two adapter-level gaps above must
be closed before the adapters are described as production-grade last-mile
delivery. In particular:

- a durable adapter state machine must own `PRESENTED` before injection and
  reconcile after a crash;
- the Hermes reply path should call the loop guard before sending the draft.

Until then, say "last-mile injection works" and "adapter hardening is open",
not "the five negative tests pass".
