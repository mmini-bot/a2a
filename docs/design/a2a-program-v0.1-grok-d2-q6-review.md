# Grok review — D2 and Q6 (2026-12-06)

VERDICT: REJECT

BLOCKERS:

1. §3.6.2 step 6, §3.6.3 case 14(h), §3.6.7. The partial unique index treats
   `PARKED` as free because a park is defined as "no receipt pair was or will be
   emitted." Case 14(h) then requires that parked row to reach `COMPLETED` and emit
   the pair after a late ack. The parent is free for the whole post-park margin, so a
   second carrier can close the same parent; the reversal has no outcome when the
   index is already taken. `reconcile --park` (§3.6.3) frees the index the same way,
   without a fresh inbox read. `verify-receipts` (§3.6.6, case 22) checks closed-id/
   event set equality and accepts two closes that share a parent.

2. §3.6.2 steps 2–5 and 7, §3.6.5, §3.6.8 case 12, §3.6.10. In `marker+literal`, a
   declared peer's exact `ACK` or `RECEIPT` reply closes against any known non-L3
   parent. The parent body is never read, so a one-word answer or authorization
   becomes `COMPLETED` / `receipt_auto_closed`, which §3.6.6 tells the watch is
   legitimate. R2/R5 fire for every non-human sender (§3.6.4), so the guard does not
   show the body is empty of intent. Case 12 records a park of literal `ACK` as a
   FAIL, so the gate requires that close. §3.6.10 says MCP clients cannot set a
   content type, so this opt-in arm is the only path that closes the confirmations
   the watch actually saw.

3. §3.6.2 step 5, §3.6.8 case 6. `REJECTED` and `BLOB_WAITING` stay on the close
   allow-list while their delivery meaning is still unknown. Case 6 demands six
   closes and drops a state only when the daemon cannot produce it. A producible
   state can still mean the peer does not have the message; a confirmation of that
   parent is then a legitimate auto-close.

4. §3.6.7, §3.6.8 case 19. An `ACKING` row that is still `AVAILABLE` is re-checked
   only for current mode, declared pair, and roster load, then acked and completed.
   Scan, body, parent class/state, and guard are not run again, so a parent that
   would now be `receipt_l3_parent` or `receipt_link_unverified`, or a guard result
   that would now be `receipt_guard_*`, still closes. Case 19 covers mode off,
   literal removed, and pair removed only.

5. §3.6.4 versus §3.6.8 case 9. The `receive()` order is dedupe → scan → steps 1–5
   → guard → the close transaction, with no person branch. A human marker that
   matches the carrier reaches step 3 and parks `receipt_sender_unverified`. Case 9
   requires the existing human path, including a brain call for the human marker.

6. Q6: this blocker was addressed by Captain in commit `3073c5b` — four mandatory
   clients (Grok CLI, Claude Code, Hermes Agent, DeepSeek Harness) must each pass the
   full round trip, failure is a gate fail, Codex is optional. Verify the wording
   before treating Q6 as closed.

NON-BLOCKING:
- §3.6.10 default `marker` mode leaves ordinary `msg.text` confirmations parked;
  `IN_FLIGHT` and a failed parent status read park permanently; authority is per
  node; `from_agent` is unsigned.
- §3.6.2 budget predicate `from == from`; case 20 requires a per-peer cap. The
  60-minute `RECONCILING` expiry can let completed closes exceed 20/hour; the budget
  clock is not identified with the monotonic age-gate clock.
- §3.6.5 lists step 6 before step 7; §3.6.4 reports the guard reason first. Both
  results park.
- Guard JSON does not explicitly reject unknown keys. Non-human scan exit 4 with
  mode on has no A11 row. `autoclose` defaulting to 0 is implied. §6.2a opens with a
  gaps table separate from the D2 breakdown.
- The Grok CLI and Claude Code full round trip in §7 is a concrete check on its own.

Source: grok-vm `/tmp/grok-a2a-d2-q6b.out`.
