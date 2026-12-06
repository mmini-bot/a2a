# D2 — decision paper

Status: design only. This paper exists because the review loop reached its hard stop: two
focused rounds after the brief (rounds 17 and 18), and the two lanes still did not approve
revision 20. It states what is settled, what is not, the options, the recommendation, the
consequence of each, and the owner. It is not a revision and it does not claim a verdict.

## Where the rounds ended

- **Grok's five D2 blockers**: all five accepted in substance; none rejected. Rounds 17 and 18
  closed **B2, B3 and B5** on both lanes. **B1 and B4** stayed open twice, on holes the lanes
  found in the fixes rather than in the diagnosis.
- Revision 20 answers the round-18 findings in full: unresolved autoclose rows are never
  pruned, `--release-parent` requires a fresh read and makes the holder final (the reversal is
  refused afterwards and audited), the index predicate names `slot_released`, "unavailable
  evidence waits / definite negative evidence parks" is one rule applied to every input,
  `RECONCILING` admits a pre-ack row, the age gate is checked on every retry, and the two test
  rows whose expected cells had become wrong were rewritten per fixture.
- **Revision 20 has not been reviewed.** Running a third round would break the brief's hard
  stop, so the choice below is Captain's.

## Decision 1 — accept revision 20 as the D2 text of record?

| Option | What it means | Consequence |
|---|---|---|
| **A. Accept (recommended)** | Revision 20 is the design of record for D2. The four invariants it states become acceptance criteria for S9a, each with the case that tests it. | D2 can be implemented when released. The cost is that the last two fixes were not seen by a reviewer; the mitigation is that each is a rule with a named test, not a judgement call, and the implementation must fail the gate if a test cannot be written. |
| B. One more lane round on revision 20 | Authorise a third round, against the brief's limit. | Highest confidence; but the loop has already produced two rounds of convergence per round of review, and the remaining items are the same two holes each time. Cost is time and the risk of a fourth. |
| C. Revert to revision 19 | Ship the text the lanes saw, with B1 and B4 open. | Not recommended: revision 19 has the prune hole and the release/reversal race, which are the defects the round found. |

**Recommended: A.** The four fixes are small, stated as invariants, and each has a fixture
(cases 14(g), 17(i)–(v), 19, 22). If a reviewer wants one more look, the cheapest form is not
a full round but a check of four specific sentences: §3.6.2 step 6 (retention and release),
§3.6.3 (the age gate and the reversal), §3.6.7 (the wait/park rule), §3.6.8 (cases 17 and 19).

**Owner: Captain.** No implementation starts before this is answered.

## Decision 2 — the literal arm (Q8), now also the weakest residual

The one-word arm is the only path that closes the confirmations the overnight watch actually
saw, because MCP clients cannot set a content type. It is also the arm whose safety rests on
semantics rather than structure: a per-pair grant is permanent, and nothing at runtime can
tell whether a one-word `ACK` answered a question or authorized an action. Revision 20's
protection is that the close grants and completes nothing and says so on every read site.

| Option | Consequence |
|---|---|
| **A. Literal arm off by default, grant required (recommended)** | The structural case closes; the class the watch saw stays parked until the operator grants that peer. Q8's existing recommendation, now with a second lock. |
| B. Enable `marker+literal` with grants | Closes the observed class; each granted peer can close its own confirmation of any message we sent it, with `close_meaning=acknowledged`. |
| C. No literal arm until Q10 | Safest; the observed class stays stuck, and D2 fixes less than it was approved to fix. |

**Owner: Captain** (this is Q8, still his).

## Decision 3 — Q10, a fourth completion code

`done`/`failed`/`rejected` is the protocol vocabulary, so a close reads `done` and carries
`close_meaning=acknowledged` beside it. Warden's argument that this is "decoration" is right
where a consumer reads only the outcome; the design's answer is that the seven read sites are
enumerated and qualified.

| Option | Consequence |
|---|---|
| **A. Keep `done` + qualification (recommended for D2)** | No envelope, parser or Go enum change; D2 stays inside its scope. A consumer that ignores `close_meaning` can still misread a close, which is a documentation defect with a named list of readers. |
| B. Add `acknowledged` as a fourth code | The close is self-describing on the wire; costs a protocol change (`local.go:772-774`, the peer's detail parser) that D2 was scoped to avoid. |

**Owner: Captain.** Recommendation: A for D2, B as a v0.2 protocol item.

## What is not open, and should not be re-opened

- **Q6** is decided and verified against `3073c5b` in all three places it is stated.
- **Q9** (what a pruned daemon record may do to a waiting close) is unchanged by these rounds.
- The four invariants below are not questions; they are what the design says, and a build that
  cannot satisfy one of them must stop and report rather than approximate it:
  1. one close per parent, held by a slot that a park does not release;
  2. a second carrier never closes a parent whose first close is unproven;
  3. a close says acknowledged, and changes nothing but its own row and the audit;
  4. unavailable evidence waits, definite negative evidence parks.

## Evidence trail

- Grok review: `a2a-program-v0.1-grok-d2-q6-review.md` (`6348407`).
- Dispositions and the per-lane record: `a2a-program-v0.1-d2-dispositions.md`.
- Round 17: `40dff273bedb` (Claude Code), `faeab71c5602` (Codex), Warden advisory CONCERN.
- Round 18: `727d897bbb56` (Claude Code), `b5a2fb71210b` (Codex).
- Design text: `a2a-program-v0.1.md` revision 20, §3.6 and §9.
