# D2 — raw review outputs (rounds 17 and 18)

Design only. This file holds the lane outputs exactly as returned, so the dispositions in
`a2a-program-v0.1-d2-dispositions.md` can be checked against them rather than trusted. The
outputs came through `cage-dispatch` on the sandbox host, which sanitises the outbound task
and scans the answer before writing it to `/var/lib/cage-dispatch/out/`; the text below is the
file content, unedited.

Round 17 reviewed revision 19's *predecessor* (revision 18 plus the dispositions draft).
Round 18 reviewed revision 19. Warden was asked once, directly, in round 17; its answer is
included as it was returned.

## round 17 — Claude Code (`40dff273bedb`)

```
## 1. Per blocker

**B1: AGREE. The fix does not fully close it.**
- **Stale text, §3.6.2 step 8 (lines 199-200).** "A terminal park releases both" is not in the edit list, and it contradicts the new index predicate.
- **Unspecified flag, §3.6.2 steps 6 and 8.** Nothing says which park rows carry `autoclose=1`: the duplicate-parent row, the budget-parked row and the policy-parked row.
  - If the duplicate-parent row carries the flag, it violates the index.
  - If a budget-parked row carries the flag, a rate-limit park kills the parent permanently.
- **`duplicate_parent` cannot catch a post-purge re-close, §3.6.6 and case 22.** It groups surviving `COMPLETED` rows, so after a purge the first close is gone and there is nothing to pair with. `--since` makes the same blind spot at the window edge. The "structurally impossible" claim in the disposition is overstated.
- **Undefined window, §3.6.2 step 6.** The close window has no anchor (the parent's send time, the confirmation's arrival, or something else). The retention rule can't be tested without one.

**B2: AGREE on accepting the harm and rejecting the remedy. The fix closes it only in the journal and the event.**
- **Surfaces outside D2's journal still say `done`.** The inbox row and the peer's receipt keep `outcome=done` and detail `receipt_auto_closed`. The inbox projection has no `close_meaning` (`opview/inbox.go:20-29`). Deferring Q10 is acceptable, but the claim that the meaning is carried explicitly holds only for the journal and event.
- **Grant undefined, §3.6.2 step 2/3 and the `A2A_AGENT_NODES` loader.**
  - The disposition's summary table puts the grant at step 2, but its parking reason (`receipt_sender_unverified`) belongs to step 3. Step 2's refusal is `non-human sender`.
  - The file schema for "listed under `literal`" is not given.
  - It doesn't say whether a `literal` entry without a base declaration parks.
- **Watch and `verify-receipts`, §3.6.6.** The fix says the watch reads `close_meaning` and `verify-receipts` exposes it. Nothing asserts that every autoclose `COMPLETED` row carries `acknowledged`, so a missing or other value would pass as legitimate.

**B3: AGREE. The fix closes the two removed states.**
- **Unevidenced state kept.** `FAILED_OUTCOME` stays on the list on the bare assertion that the peer holds the message. That is the same missing evidence that removed `REJECTED`.
- **Stale clause, case 6 and §3.6.2 lines 166-168.** The "removed at implementation time" clause is still there and makes the gate self-adjusting. The fixed case 6 should be four closes plus two parks, with that clause deleted.

**B4: PARTIAL. The fix does not fully close it.**
- **Scan re-run is possible.** The body is fixed by the stored `carrier`: the marker document, or `ACK` or `RECEIPT` for a literal. The scan can be re-run on those constant bytes with no row read. This undercuts the disposition's "not re-readable" reason for rejecting the scan and body re-read, in §3.6.7.
  - Closing under a rule added by a restart is the same "wider decision slips through a narrower policy" case that §3.6.7 forbids.
  - The one-bit literal value would need storing.
- **Parent-state read failure, §3.6.7 against §3.6.3 (line 265).** The fix parks `receipt_link_unverified` when the parent state is unreadable at recovery. §3.6.3 says never to park on unreadable input. With the permanent slot, one transient read failure now kills the parent for good.
- **Literal grant not re-checked, §3.6.7.** The recovery re-check list doesn't name the literal grant, so a revoked grant would still close.

**B5: AGREE. The fix closes it.** Two points, neither blocking:
- **Scan order, §3.6.4 and step 0.** The person fork must sit after dedupe, because the human path still runs S7's scan with different routing.
- **Unreachable veto, step 1.** The "human is not a candidate" veto is unreachable, and its `non-human sender` reason is wrong for a human. This is the same unreachable-control pattern §3.6.1 criticises.

## 2. New flaws from the fixes

- **Permanent slot against recovery.** Every park after insert holds the parent forever: off, policy, `link_unverified`, `guard_*`, `classify_error`. A rollback restart or a transient guard timeout dead-ends the parent.
  - Later legitimate confirmations then park as `receipt_duplicate_parent`, which hides the real cause.
  - `reconcile --park` works only from `RECONCILING` (§3.6.3), so there is no release path.
  - That recreates the stuck-row problem D2 exists to solve.
- **Per-pair grant against the mode table and case 7.** The mode table (line 107) still selects the literal carrier on mode alone. Cases 1e, 4 and 12 say only "declared pair", so they need a grant in the fixture. No fixture covers declared-but-ungranted in `marker+literal`, so a missing grant check would still pass the gate. Case 7 has no literal rows.
- **`close_meaning` against the watch table.** The legitimate-reading table (lines 403-409) has no meaning row. The `autoclosed` counter in `responder status` is still read as "done".
- **Four-state list against case 6.** See B3: the stale self-adjusting clause.

## 3. Verdict

**CHANGES_REQUIRED**

1. §3.6.2 step 6/8 and §3.6.7: define which parked rows keep the slot, delete the "park releases both" sentence (lines 199-200), and add an operator release path for rows parked before any ack could have left, so recovery and policy parks cannot dead-end a parent.
2. §3.6.6 and case 17/22: `verify-receipts` `duplicate_parent` cannot see a purged first close or a `--since` boundary, so key it on events (which carry `parent_msg_id`) or drop the "structurally impossible" claim, and anchor the close window.
3. §3.6.2 step 2/3, the `A2A_AGENT_NODES` loader, §3.6.7 and cases 1e/4/7/12: specify the grant schema, its step and its park reason, add it to the recovery re-check, and add a declared-but-ungranted fixture.
4. §3.6.7 and case 19: re-run the scan on the carrier's constant bytes, and send a parent-state read failure at recovery to `RECONCILING` rather than a permanent park (§3.6.3 line 265).
5. §3.6.2 lines 166-168 and case 6: delete the "removed at implementation time" clause, and either evidence `FAILED_OUTCOME` or park it; also assert `close_meaning=acknowledged` on every autoclose row in `verify-receipts` (§3.6.6).
```

## round 17 — Codex (`faeab71c5602`)

```
| Blocker | Disposition | Closed as written? |
|---|---|---|
| B1 | PARTIAL | No. The index fixes the post-park race while the row exists. After purge, case 17 permits a second close, and `duplicate_parent` groups only surviving `COMPLETED` rows, so it cannot report the deleted first close from those rows (§3.6.2 step 6, §3.6.6, §3.6.8 cases 17 and 22). |
| B2 | PARTIAL | No. The acknowledgement semantics and case 12b address authorization locally, but the grant is undefined in the existing map contract and exposing `close_meaning` leaves missing or conflicting values acceptable to the verifier (§3.6.2 steps 2–3, §3.6.6, §3.6.8 cases 7 and 12b). |
| B3 | AGREE | Yes. The disposition explicitly replaces case 6’s six closes with four closes and two `receipt_link_unverified` parks, matching step 5 (§3.6.2 step 5, §3.6.8 case 6). |
| B4 | PARTIAL | No. Parent-state and guard checks close the original mutable-input gap, but recovery can still ack a literal after its grant is revoked while the mode and pair remain enabled (§3.6.7, §3.6.8 case 19). |
| B5 | AGREE | Yes. The person branch keeps the human marker on the existing scan and routing path required by case 9 (§3.6.4, §3.6.8 case 9). |

**CHANGES_REQUIRED**

- Decide whether the one-close guarantee ends at a defined cutoff or survives purge, and specify the eligibility clock and retained evidence, since case 17 currently permits a post-purge re-close that the specified verifier can miss (§3.6.2 step 6, §3.6.6, §3.6.8 cases 17 and 22).
- Define reservation handling for same-row recovery and for a different carrier blocked by a parked reservation, since `receipt_duplicate_parent` currently implies a prior close even when no close occurred (§3.6.2 step 6, §3.6.3, §3.6.8 cases 14 and 17).
- Reconcile the mode table with the node-to-names map by defining how the pair grant is represented and checked, preserving case 7’s marker behavior and covering literal refusal alongside the granted fixtures (§3.6.2 steps 2–3, §3.6.8 cases 1e, 4, 7 and 12).
- Require `ACKING`+`AVAILABLE` recovery to honor literal-grant revocation while the mode and pair remain enabled, and cover that policy change in case 19 (§3.6.7, §3.6.8 case 19).
- Make the watch and `verify-receipts` treat missing, invalid or mismatched `close_meaning` in the journal and event as a mismatch, including on recovered closes (§3.6.3, §3.6.6, §3.6.8 case 22).
```

## round 18 — Claude Code (`727d897bbb56`)

```
**Round 18 closure review of D2 rev 19: CHANGES_REQUIRED**

I read `d2-r19-section.md` and the dispositions file in full. Two of the five blockers are not closed, and both need only small design changes.

## 1. Per blocker

**B1 (parent slot): NOT CLOSED.** The double close moved from the index predicate to three places where the slot opens while the holder can still complete.
- **Retention (§3.6.2 step 6, §3.6.10).** "Permanent until a human acts" is false, because the slot dies with the row at `reserved_at + 24 h`. That cutoff is the same instant as the `receipt reconcile overdue` alert and the 6-hourly `receipt parent held` re-fire (§3.6.6), and neither alert can re-fire once its row is gone.
  - The "purged holder" residual is safe for a `COMPLETED` holder, because an event exists for `verify-receipts` to find.
  - It is unsafe for a `PARKED` or `RECONCILING` holder. That row's ack may have landed and it never wrote an event, so the events-based `duplicate_parent` check (§3.6.6) cannot see the second close. The slot opens at the moment the ambiguity is least resolved.
  - This is the same "post-purge second close" I raised in round 17. The fix is detective for completed holders only.
- **Release verb against the late-ack reversal (§3.6.2 step 6, §3.6.3).** `--release-parent` has no stated gate except "holder is `PARKED`". The reversal is a one-shot read after a margin, and "the slot is the row's own" no longer holds once a human releases it.
  - If the release lands before the reversal read, or after a reversal read that failed, a second carrier closes. The old holder's reversal can then complete as well.
  - The text also says an unreadable reversal read leaves the row "stays `RECONCILING`", but the row was `PARKED`. It is unclear whether it is releasable.
- **Index predicate against `slot_released` (§3.6.2 step 6, §3.6.7).** Step 6 says the index is `autoclose=1` "and nothing else". The release sets `slot_released=1`, and nothing says the index excludes it. If the index doesn't exclude it, the release frees nothing. If the release clears `autoclose` instead, it destroys the flag the late-ack path relies on.
  - After a release, which row `--release-parent <parent>` targets is also undefined.

**B2 (meaning): CLOSED.**
- The close completes the confirmation row only, and the seven read sites are enumerated. The grant schema is closed, and mode on grants nobody (step 2, step 3b).
- Case 12b exists. Run it with a marker carrier as well, since the marker arm needs no grant and can acknowledge an authorization parent just the same.

**B3 (allow-list): CLOSED.**
- Case 6 is now three closes and three parks (§3.6.8). The "removed at implementation time" clause is gone.
- The "removed" wording in step 5 reads as history, not rule. Tidy it.

**B4 (recovery re-run): NOT CLOSED.** The fix covers the parent read only and moves the dead-end to the other inputs (§3.6.7, case 19).
- **Other transient failures.** Case 19 pins "guard now `unevaluable`" to a park, and a scanner outage on the re-run gives `scan_unevaluable`. Both are unreadable-evidence failures, the same kind as the parent read.
  - A recovery row holds a slot, so these now park behind a permanent slot. A decision-path row in the same state has `autoclose=0` and holds none.
  - A guard helper restart can therefore permanently burn a parent for a sender who did nothing wrong.
- **State definition.** §3.6.3 says `RECONCILING` is "entered only when the daemon's answer is unavailable after an ack or complete was attempted". B4 now puts never-acked `AVAILABLE` rows into it.
  - The recovery table says "wait" and §3.6.7 says `RECONCILING`.
  - Such a row also counts against the budget (step 8) while open.
- **Parent not found.** A parent that returns not-found is not classified. It could be "no longer qualifies" (park) or "read failed" (`RECONCILING`). If it is `RECONCILING`, it loops until the inbox TTL (20 h) and then needs a human.

**B5 (person branch): CLOSED.**
- Case 9 now holds by construction (§3.6.4).
- One overstatement: "a peer cannot declare itself human" is false as worded. The roster lookup is keyed on `from_agent`, which §3.6.1 says is unsigned. A peer can still pick the human path today, as before, and it gains nothing from D2. Reword the claim; it is not a flaw.

My earlier round-17 points on the flag definition, the `receipt_parent_held` split, the close-window anchor, the grant schema and `close_meaning` assertion are answered. The scan re-run and the parent-read `RECONCILING` are also answered. The post-purge point and the full-ladder `RECONCILING` rule are only partly answered, as above.

## 2. New flaws from the fixes
- **Slot, release, `RECONCILING` and retention** is the B1 and B4 finding above. A `RECONCILING` row older than 24 h is also prunable under the retention rule as written, which removes its budget occupancy and its overdue alert together.
- **Case 17 expected cell (§3.6.8) is internally wrong.**
  - "After release-refusal" is a `COMPLETED` holder, so the second carrier should get `receipt_duplicate_parent`, not `receipt_parent_held`.
  - "After a human release … `verify-receipts` reports `duplicate_parent`" cannot happen. A released `PARKED` holder never wrote an event, so there is one event, not two. Only the pruned-completed-holder fixture produces it.
  - Split the cell into per-fixture expectations.
- **Per-pair grant against the mode table and case 7:** consistent. Case 12's literal fixture must say it carries a grant, or it parks `receipt_carrier_not_granted` and the case fails by its own rule.
- **`close_meaning` against `verify-receipts` and the watch table:** the checks are right, but the point where `close_meaning` is written is unspecified.
  - It isn't in the §3.6.3 step 1 insert list and the `audit_intent` contents aren't stated.
  - Closes completed by recovery paths (`ALREADY_COMPLETED`, `TAKEN`+`OK`, the reversal) could end up without it. That would show as `close_meaning_missing` on legitimate closes.
  - Put it in the decision insert and the intent.
  - The `receipt autoclose` alert text is an eighth read site that the enumeration omits.
- **Case 6 fixtures (non-blocking):** `BLOB_WAITING` and `REJECTED` may not be producible on a `msg.text` outbox row through the daemon. That would force the test-time adjustment B3 forbids. Allow store-seeded parks for the three refused states.

## 3. Verdict

**CHANGES_REQUIRED:**
1. **Make the slot lifetime coherent (§3.6.2 step 6, §3.6.3, §3.6.10, case 17).**
   - Exempt non-`COMPLETED` autoclose rows from the 24 h prune. The alternative is a durable tombstone that keeps the slot held until a human acts.
   - Gate `--release-parent` on a successful post-park read, and disable the reversal once the slot is released.
   - State how the index excludes a released slot and which row the verb targets.
   - Fix case 17's expected results.
2. **Make the recovery re-run uniform (§3.6.7, §3.6.3 state definition, case 19).**
   - Route every unreadable or unavailable ladder input to `RECONCILING`: parent read, guard helper failure and timeout, and scanner unavailable.
   - Reserve parks for definite negative evidence.
   - Widen the `RECONCILING` definition to cover pre-ack rows.
   - Classify parent not-found explicitly, and change case 19's guard-`unevaluable` row to match.

Nothing else is blocking. The `close_meaning` write point, the eighth read site and the case 12 grant fixture are one-line fixes.
```

## round 18 — Codex (`b5a2fb71210b`)

```
### Closure of the five findings

| Finding | Disposition |
|---|---|
| B1 — Parent slot | **NOT CLOSED.** My round-17 comments on the duplicate reason and checking events after pruning were answered. The hole moved to `--release-parent`. Marking `slot_released=1` leaves the row in the `autoclose=1` index. If release does remove the index entry, the late-ack reversal can still complete the former holder after a second carrier takes the slot. Refusing release on `COMPLETED` leaves that race open while the holder is `PARKED`. §3.6.2 step 6, §3.6.3, §3.6.8 case 17. |
| B2 — Meaning | **CLOSED.** My comments on the grant schema and validating `close_meaning` were answered. The confirmation-only effect and case 12b close the authorization finding. The watch introduces a separate contradiction below. §3.6.2 steps 2–3b and meaning paragraph, §3.6.6, §3.6.8 cases 12b and 22. |
| B3 — Allow-list | **CLOSED.** The fixed allow-list and case 6 agree on all six outcomes. §3.6.2 step 5, §3.6.8 case 6. |
| B4 — Recovery | **NOT CLOSED.** My comment about the missing literal-grant recheck was answered. The hole moved to the recovery state machine. §3.6.7 sends a failed parent read to `RECONCILING` before any ack is attempted, while §3.6.3 defines entry only after an ack or complete attempt. §3.6.3 also schedules `RECONCILING` every cycle, leaving unclear whether a retry that finds `AVAILABLE` must satisfy the age gate before issuing an ack. Case 19 checks entry, but stops before the retry. §3.6.3, §3.6.7, §3.6.8 case 19. |
| B5 — Person branch | **CLOSED.** The roster-derived branch preserves S7 human routing. Case 9 sends the question and marker to the brain and keeps scanner exit 4 on the existing human ack-and-DONE path. §3.6.4–§3.6.5, §3.6.8 case 9. |

### Cross-checks on the fixes

- **Slot, retention, and audit.** §3.6.2 step 6 gives a 24-hour minimum measured from reservation, while §3.6.3 continues reconciling open rows beyond that point and §3.6.6 still owes any pending audit export. The pruning rule needs to preserve unresolved holders and completed holders awaiting export. The documented post-prune re-close residual is unsafe if pruning can erase an unexported first close, because the duplicate detector then loses its evidence. Even with a retained export, §3.6.6’s full set-equality check classifies a legitimate event for a pruned row as orphaned. Case 22 tests a duplicate after pruning but leaves the legitimate single-event outcome unspecified.
- **Grant and fixtures.** The mode table and step 3b agree, and cases 1d–1f cover the distinction. Case 7 leaves the carrier unspecified for the `operator` and roster-overlap closes. A declared pair suffices for a marker, while a literal also needs the grant. Case 7 also groups the valid empty map with malformed maps refused at load, despite §3.6.2 shipping an empty map. §3.6.2 steps 2–3b, §3.6.8 cases 1d–1f and 7.
- **Watch and verifier.** §3.6.6 says the watch uses `close_meaning` alone to decide legitimacy, while its table and `verify-receipts` also require state and audit evidence. A `COMPLETED` row with `acknowledged` and a missing event past the export window therefore passes the prose rule and fails the table and verifier. The mismatch alert also names an absent meaning but omits a wrong value, which case 22 expressly treats as a failure. §3.6.6, §3.6.8 case 22.

**CHANGES_REQUIRED** — Parent-slot release, late-ack ownership and retention; pre-ack `RECONCILING` transitions and age gating; watch and verifier agreement on close legitimacy.
```

## round 17 — Warden (advisory, one-shot in its own profile)

```
CONCERN

A. Yes, two.

1. Slot squatting. Any declared peer that is admitted into the close path holds the parent slot until a human releases it, so one bad confirmation dead-ends a parent indefinitely. The rate cap bounds volume, not this. Admission should happen after the guard, not before, and a held slot should age into a page.
2. Fix 5 holds only if the human marker is derived from transport identity or the roster. If it is a carrier field, a peer self-declares human and parks its own rows at will. Bounded to liveness, but real.

Fix 2 is the sharper residual: the one-word grant is per-pair and permanent, while the parent body is deliberately unread. One grant decision therefore covers every future parent of that pair, including authorization requests. The stated rule that an acknowledgement is never an authorization is unenforceable at runtime; the zero-approval-effect test proves only that one store was untouched.

B. Human-only release is the right control. The defect is that the dead-end is silent. Add aging: a slot held past N minutes pages a human with the parked reason. Do not add auto-release. Also give the sender a fresh-message re-send path so release is not the only exit.

C. No. Two authorities disagreeing is worse than either being wrong: any consumer reading completion code done acts on a close the journal calls acknowledged-not-completed. Emit a distinct terminal code, or qualify done at every read site and enumerate those readers. Otherwise the journal field is decoration.

D. Weakest: the per-pair one-word grant. Unbounded in time and scope, gated by a single human decision, and no test can prove it safe because the body is never read.
```
