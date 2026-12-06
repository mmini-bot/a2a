# Captain decisions — D2

Date: 2026-12-06. Design only; no implementation is released by this file.

## 1. Revision 20 is the D2 text of record — ACCEPTED

Accept revision 20 as the design of record. The four invariants in the decision paper
become acceptance criteria for S9a, each with its named fixture:

1. one close per parent, held by a slot that a park does not release;
2. a second carrier never closes a parent whose first close is unproven;
3. a close says acknowledged and changes nothing but its own row and the audit;
4. unavailable evidence waits, definite negative evidence parks.

The fact that the last two fixes were not seen by a reviewer is accepted with the
stated mitigation: each is a rule with a named test, and implementation must stop and
report if a test cannot be written.

## 2. Q8 literal arm — OFF BY DEFAULT, PER-PAIR GRANT REQUIRED

Ship the structural marker arm (`A2A_RECEIPT_AUTOCLOSE=marker`) as the default. The
`marker+literal` arm is opt-in and requires an explicit per-pair grant. The observed
legacy `msg.text` acknowledgement class may remain parked; the Captain habit change
(agent peers receive only `a2a ack`, no `msg.text` “收到”) removes the source of new
noise. Legacy rows are cleared by an operator command, not by semantic guessing.

Reason: a one-word `ACK`/`RECEIPT` cannot be proven to be non-actionable, and a
permanent per-pair grant would let a peer close a parent that contained an instruction.

## 3. Q10 completion meaning — KEEP `done` + `close_meaning`

Use the existing three-code vocabulary (`done`/`failed`/`rejected`) with
`close_meaning=acknowledged` beside `done`. Do not add a fourth protocol code in D2.
The seven read sites must be enumerated and qualified in the design; a consumer that
ignores `close_meaning` is a documentation defect, not a reason to change the wire.

## Q6

Already decided and fixed in `3073c5b`: four mandatory clients (Grok CLI, Claude Code,
Hermes Agent, DeepSeek Harness) each pass the full round trip; missing/unreachable/
cannot-call-tools is a gate FAIL. Codex is optional with the stated handshake.

## Implementation status

D2 is not implemented. S1 is implemented on `impl/a2a-v0.2-s1` (`ab10b25`), reviewed
by Claude Code + Codex and independently by Grok; it is not merged or deployed.
S2 and D2 remain behind the design gate.
