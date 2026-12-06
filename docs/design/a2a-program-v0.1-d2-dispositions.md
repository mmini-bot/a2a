# D2 — Grok's blockers, dispositions, and the review record

Status: design only. This file records the five D2 blockers Grok raised, the disposition
of each, the change made to the design for it, and what each reviewing lane said. No
implementation, no node, no config and no data directory is touched.

Inputs:

- Grok review: `docs/design/a2a-program-v0.1-grok-d2-q6-review.md`, commit `6348407`.
- Text of record: `docs/design/a2a-program-v0.1.md` §3.6 (revision 19 after this round).
- Q6 as decided: commit `3073c5b` (§2.11, §3.5 item 6, §7 Q6).
- Lane outputs verbatim: `docs/design/a2a-program-v0.1-d2-review-outputs.md`.

Verdict on the review: **all five blockers are accepted in substance.** One (B2) rejects
Grok's implied remedy, not its finding. One (B4) first proposed a partial re-check and was
argued into a full one by Claude Code, who was right that the carrier bytes are constants
and can be re-scanned without a body read.

| # | Grok's finding | Disposition | Fixed in |
|---|---|---|---|
| B1 | parked parent stays free; late ack has no outcome if the index is taken; `reconcile --park` frees the index without evidence; `verify-receipts` accepts two closes per parent | ACCEPT | §3.6.2 step 6, §3.6.3, §3.6.6, cases 14(g), 17, 22 |
| B2 | `marker+literal` closes a parent that may carry an instruction or authorization; `done` reads as satisfaction | ACCEPT harm, REJECT remedy | §3.6.2 step 3b + meaning paragraph, §3.6.6, cases 1e/1f/12b |
| B3 | `REJECTED`/`BLOB_WAITING` on the close allow-list while delivery meaning is unknown | ACCEPT | §3.6.2 step 5, case 6 |
| B4 | `ACKING`+`AVAILABLE` re-checks only mode/pair/roster | ACCEPT (full re-run) | §3.6.7, case 19 |
| B5 | a human marker reaches step 3 and parks, contrary to case 9 | ACCEPT | §3.6.4, §3.6.5, case 9 |

---

## B1 — the parent slot is held for the row's lifetime

**Grok.** `autoclose=1 AND state <> 'PARKED'` treats `PARKED` as free because a park is
defined as "no receipt pair was or will be emitted". Case 14(h) then requires that parked
row to complete after a late ack, the reversal has no outcome if the slot was taken, and
`reconcile --park` frees the index with no fresh evidence. `verify-receipts` accepts two
closes per parent.

**Why it is right.** The premise was false for every park written *after* the decision
insert: a rollback park, a policy park, a foreign claim, a classify error. Those rows may
already have an ack out. A park is evidence of ambiguity, not of a free parent, so the
predicate could not distinguish "no close happened" from "a close is unproven".

**Fix.** The predicate is `autoclose=1` alone. The slot is taken by the decision insert and
held for the row's lifetime.

- Only an admitted row carries the flag; a row parked *instead of* the insert (steps 1–5, 7,
  8, scanner, duplicate, budget) is `autoclose=0` and owns no slot. A park written in a later
  cycle keeps the flag.
- A second carrier conflicts and parks: `receipt_duplicate_parent` when the holder
  `COMPLETED` (a close happened), `receipt_parent_held` when it is parked or waiting (no
  close proven). Two closes for one parent cannot happen while a holder exists.
- The reversal is a state change on the holder, so it cannot lose a race: CAS wins → close;
  CAS loses → alert naming the row and state; unreadable → `RECONCILING`. No undefined branch.
- `reconcile --park` frees nothing. The one release is human:
  `reconcile --release-parent <parent> --reason --evidence`, only on a `PARKED` holder, only
  with a fresh inbox read recorded as the evidence, refused on a `COMPLETED` one, and final:
  `slot_released=1` disappears the index entry atomically and the late-ack reversal is
  refused afterwards, with its own audit event. Revision 20 added the fresh-read gate and the
  finality because Claude Code showed that a release landing before a margin re-read lets the
  former holder complete as well.
- Retention never opens an unresolved slot: an autoclose row with `slot_released=0` and any
  state but `COMPLETED` is never pruned. Only a completed or released holder may be pruned,
  after `reserved_at + 24 h`, and `verify-receipts` catches a second close from the **events**
  (`duplicate_parent` groups logical events by `parent_msg_id`), with orphan redefined as "no
  row and younger than the horizon".
- `receipt parent held`: a held slot older than 60 minutes alerts and re-fires every 6 h, so
  the dead-end is never silent (Warden's point).

## B2 — a receipt is not an answer

**Grok.** In `marker+literal`, an exact `ACK` from a declared peer closes against any known
non-L3 parent. The parent's body is never read, so a one-word answer to an instruction or an
authorization becomes `COMPLETED` / `receipt_auto_closed`, which §3.6.6 then calls
legitimate. R2/R5 fire for every non-human sender, so the guard does not show intent. And
MCP cannot set a content type, so the literal arm is the only path that closes the class the
watch saw.

**What is true.** All of it except the inference that a park is the only safe answer.

**Rejected remedy.** Deciding from the parent's content requires a language judgement. D2
has none and was approved without one ("no natural-language classifier, no
looks-like-an-acknowledgement branch"), and the guard cannot substitute.

**Fix.**

1. The close completes the **confirmation row**, never the parent, and changes nothing else:
   the parent outbox row is byte-identical, no approval, task, thread or memory record.
2. `close_meaning=acknowledged` in the journal and the event. The protocol's code stays
   `done` (three-value enum), so the meaning is carried and **every read site is enumerated**
   (§3.6.6): journal, event, `responder status` as `autoclosed_acknowledged`,
   `verify-receipts` (a missing or different value is a mismatch), the watch, and the peer's
   fixed detail `receipt_auto_closed`. The inbox projection gains nothing.
3. The literal arm needs a **per-pair grant** in `A2A_AGENT_NODES`
   (`{"<node>": {"agents": [...], "literal": [...]}}`, closed schema, whole file refused on
   any violation). Mode on does not grant anybody. An ungranted literal parks
   `receipt_carrier_not_granted`.
4. Stated rule: a one-word acknowledgement of an authorization question is not an
   authorization; no consumer may read a close as approval or completion.
5. Case 12b: the parent asks for an authorization, the reply is a literal `ACK`; expected
   close with `acknowledged`, zero approval records, parent unchanged.

**Residual, and Q10.** A consumer that reads only `outcome` still sees `done`. A fourth code
`acknowledged` would fix that at the wire, at the cost of an envelope/vocabulary change D2
was scoped to avoid. **Q10, owner: Captain**, recommendation (a) keep `done` + qualification.

## B3 — three states on the allow-list, not six

**Grok.** `REJECTED` and `BLOB_WAITING` stay on the list while delivery meaning is unknown;
case 6 demands six closes and drops a state only when the daemon cannot produce it.

**Fix.** `ACCEPTED`, `PROCESSED`, `DONE` close. `REJECTED`, `BLOB_WAITING` and — on Claude
Code's round-17 point that it was kept on a bare assertion — `FAILED_OUTCOME` park
`receipt_link_unverified`. Case 6 is three closes plus three parks, and the
"removed at implementation time" clause is deleted: the list is a design decision, not a
test-time adjustment. Re-adding a state needs a documented transition, an argument that it
implies delivery, and a fixture, as a later design change.

## B4 — recovery re-runs the whole ladder

**Grok.** An `ACKING` row still `AVAILABLE` is re-checked only for mode, pair and roster.

**First position (mine).** Re-check the time-varying inputs (parent state, guard) and reject
a body/scan re-run because the projection has no body.

**Claude Code's round-17 answer, adopted.** The carrier bytes are constants — the marker
document, or `ACK`/`RECEIPT` — so they can be re-scanned and re-validated from the stored
`carrier`/`carrier_value` without any body read. The "not re-readable" objection was wrong,
and it also mattered: a rule added by a restart is exactly the narrowing §3.6.7 exists for.

**Fix.** Recovery re-runs the ladder: S7 scan over the canonical carrier bytes, body shape,
identity, pair, literal grant, the parent's state and class, and the guard. Outcomes: pass →
close; mode `off` → `receipt_autoclose_off`; carrier/pair/grant/roster → `_policy`; parent no
longer qualifies or is not found → `receipt_link_unverified`; guard `ALLOW` →
`receipt_guard_allow`, guard rule → `receipt_guard_rule`.

**Round-18 correction, adopted.** Applying that rule to the parent read alone was not enough,
and both lanes said so from different sides: a guard helper restart or an unavailable scanner
would still park a row that holds a slot. Revision 20 states the rule once and applies it to
every input — **unavailable evidence waits (`RECONCILING`), definite negative evidence parks**
— and redefines `RECONCILING` so a pre-ack row can enter it, because a row whose parent read
timed out has not been acked. The age gate is still checked on every retry, so finding the row
`AVAILABLE` is permission to re-run the ladder, not permission to ack.

## B5 — the person branch runs first

**Grok.** `receive()` order is dedupe → scan → steps 1–5 → guard → close, with no person
branch, so a human marker reaches step 3 and parks, contrary to case 9.

**Fix.** `receive()` computes `person` on the roster resolver (never on a message field, so a
peer cannot self-declare human) after dedupe and before the ladder; a person takes today's
path including S7's human routing and the brain call, and never enters the ladder. Step 1's
veto list drops the human case, which was unreachable and mislabelled (§3.6.1's own
criticism of unreachable controls); §3.6.5 states the human case once, as a fact about the
branch, not as a veto.

---

## Q6 — verified, unchanged

`3073c5b` states the same rule in three places and they agree: §2.11 (four mandatory clients,
each a full round trip; a missing or tool-incapable client is a failed gate item; Codex
optional), §3.5 item 6 (the same in gate-bundle terms), §7 Q6 (DECIDED, with the section
references). No stale reference found. No edit.

## Non-blocking findings

| Finding | Disposition | Owner |
|---|---|---|
| default `marker` parks ordinary `msg.text` confirmations | accepted; now also needs a literal grant, so it is two decisions not one (§3.6.10) | Captain (Q8) |
| `IN_FLIGHT` and a failed parent read park permanently | decision path: park; recovery path: waits. Stated in §3.6.10 | — |
| authority is per node; `from_agent` is unsigned | already §3.6.10; `to_agent` tightening deferred | implementation |
| budget predicate `from == from` | fixed: the predicate names the confirmation's `from` | this revision |
| 60-minute `RECONCILING` expiry vs the budget clock | fixed: non-terminal rows count while open, `COMPLETED` only inside its hour; case 20 adds a row completing after 70 min | this revision |
| §3.6.5 lists step 6 before step 7 | fixed: ladder order | this revision |
| guard JSON does not reject unknown keys | fixed: unknown key is `receipt_guard_unevaluable`; case 11 has the fixture | this revision |
| non-human scan exit 4 with mode on has no A11 row | fixed: case 10 has the fixture, with the human path left to case 9 | this revision |
| `autoclose` default 0 is implied | fixed: stated in §3.6.9 and §3.6.7 | this revision |
| §6.2a gaps table separate from the D2 breakdown | deferred, cosmetic | implementation |
| Grok CLI / Claude Code full round trip in §7 | not a D2 finding; Q6 governs it | Captain (Q6) |

## Review record — round 17

Dispatch: `cage-dispatch` on the sandbox host (sanitisation + Warden's semantic gate +
return scan), ASCII inputs, attachments `d2-section.md`, `a2a-program-v0.1-grok-d2-q6-review.md`,
`a2a-program-v0.1-d2-dispositions.md`, task file `d2-round17-task.md`. Warden was also asked
directly, in its own profile, for an advisory pass on the same material. All three saw the
same five blockers and the same dispositions.

**Claude Code** (`40dff273bedb`, CHANGES_REQUIRED). Agreed with B3 and B5. On B1: the index
fixes the post-park race "while the row exists", but after a purge case 17 would permit a
second close and `duplicate_parent` over surviving rows cannot see the deleted first close;
the disposition's "structurally impossible" was overstated. Also: define which parked rows
carry the flag — if a budget park carries it, "a rate-limit park kills the parent
permanently"; `receipt_duplicate_parent` "implies a prior close even when no close
occurred"; the close window had no anchor. On B2: the grant is undefined in the map
contract, `close_meaning` is exposed but nothing asserts it, and other surfaces still say
`done`. On B4: the scan *can* be re-run on the constant carrier bytes, so the "not
re-readable" reason fails; and a parent-state read failure must not park behind a permanent
slot. Adopted: all of it. `receipt_parent_held` exists because of the second point; the
event-based `duplicate_parent`, the retention rule and `since_inside_retention` exist
because of the first; the scan re-run and the `RECONCILING` read failure are in §3.6.7.

**Codex** (`faeab71c5602`, CHANGES_REQUIRED). B3 and B5 agree; B1, B2, B4 partial, with the
same core findings from a different angle: the post-purge re-close, the missing grant schema,
`close_meaning` validation, and the literal grant missing from the recovery re-check. All
five of its blocking items are the same set, and all are closed above. It also flagged that
`receipt_duplicate_parent` implied a prior close — the same point as Claude's, independently,
which is why the reason was split rather than argued.

**Warden** (advisory, CONCERN). Accepted: slot squatting is real and a held slot must age
into a page, which is why `receipt parent held` exists; the human branch must be derived from
the roster and not from a carrier field, which §3.6.4 now states explicitly; human-only
release is the right control and an auto-release would recreate the failure the slot
prevents. Its sharpest point — that the per-pair one-word grant is permanent, unbounded in
scope, and unenforceable at runtime because the body is never read — is recorded as a
residual in §3.6.10 and is the reason the Q8 recommendation still leaves the literal arm
off. Its point that a meaning field without a distinct code is "decoration" is **Q10**, not
a D2 blocker, because fixing it changes the protocol.

**Where the lanes disagreed with each other.** Nowhere on substance. Claude Code and Codex
independently found the same five holes in the first draft; Warden added two operational
ones (aging, roster-derived person) and one protocol-level one (Q10). No lane rejected a
disposition outright.

**Round 18** (`727d897bbb56` Claude Code, `b5a2fb71210b` Codex). Both **CHANGES_REQUIRED**;
both **closed B2, B3 and B5**. On B1 they converged again: Claude Code found three ways the
slot still opens (the 24 h prune of a non-completed holder, the release racing the reversal,
and the predicate not naming `slot_released`), and Codex found the first and second from the
release side ("if release does remove the index entry, the late-ack reversal can still complete
the former holder"). On B4 they converged too: the wait rule was applied to the parent read and
not to the guard or the scanner, and `RECONCILING` was defined in terms of attempts while B4
put never-acked rows into it. Claude Code also found case 17's expected cell wrong ("after
release-refusal" is a completed holder, and a released holder writes no event, so
`duplicate_parent` cannot follow a release) and case 19's guard row inconsistent; Codex found a
pruned completed row's event would be classified as an orphan. All adopted in revision 20. Both
lanes also agreed the remaining `close_meaning` write point and the case 12 grant fixture were
one-line fixes, and both are made.

**Where it stopped.** Two rounds is the brief's limit, so revision 20 was not re-reviewed.
`docs/design/a2a-program-v0.1-d2-decision.md` records the open decision for Captain: accept
revision 20's four invariants as the design of record (recommended), authorise a third round,
or revert. No lane approved; no approval is claimed.
