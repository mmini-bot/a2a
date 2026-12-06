# Review outputs — A2A program design v0.1

Dispatch path: sandbox host, `cage-dispatch` (sanitization + return-scan gate).
Each entry gives the dispatch id; the verbatim output is retained at
`/var/lib/cage-dispatch/out/<id>.out` on that host. Summaries and dispositions are
in `a2a-program-v0.1-reviews.md`.

| Round | Claude Code | Verdict | Codex | Verdict | Completed (UTC) |
|---|---|---|---|---|---|
| 1 | 933df31e6c7b | CHANGES_REQUIRED | 094fa691c873 | CHANGES_REQUIRED | 2026-12-06T07:40Z |
| 2 | a973b386b719 | CHANGES_REQUIRED | 8348778ae9a8 | CHANGES_REQUIRED | 2026-12-06T07:52Z |
| 3 | b2e0b3f0bf8e | CHANGES_REQUIRED | 8b8ad49a2ee2 | CHANGES_REQUIRED | 2026-12-06T08:10Z |
| 4 | (blocked: REWRITE_REQUIRED) | — | c912c975b768 | CHANGES_REQUIRED | 2026-12-06T08:24Z |
| 5 | e3f8bdd60154 | CHANGES_REQUIRED | 991269c4fa46 | CHANGES_REQUIRED | 2026-12-06T08:58Z |
| 6 | 82940af8fde4 | CHANGES_REQUIRED | c0e6bcd8bea0 | CHANGES_REQUIRED | 2026-12-06T09:05Z |
| 7 | bd6f5234a0f7 | APPROVE | 9c62924ec54a | CHANGES_REQUIRED | 2026-12-06T09:19Z |
| 8 | ab65b923b862 | CHANGES_REQUIRED | 6f317c0204c7 | APPROVE | 2026-12-06T09:22Z |
| 9 | e4be892f0b49 | CHANGES_REQUIRED | 67d5a80c2eac | APPROVE | 2026-12-06T09:37Z |
| 10 | 4a2a5039918c | APPROVE | 16f1e9206d2c | APPROVE | 2026-12-06T09:39Z |

Round 4 Claude dispatch: the return-scan gate returned
`{"verdict":"REWRITE_REQUIRED", ...}` because the task/attachment set contained
internal filenames and a clearance-style phrase. No reviewer output was produced and
no gate was bypassed; the input was relabelled and re-dispatched in round 5.

## Round 10, Claude Code (`4a2a5039918c`), verbatim

VERDICT: APPROVE

CLOSURE:
- Test 37 pointer (section 3, line 460) - CLOSED. It now reads "Test 4.7-9", which
  matches the numbered list in section 4.7. Test 9 in that list is
  `TestResponderInboundSecretRefused`, the inbound-secret rejection the pointer means.
- Section 4.7 test 9 assertion - CLOSED. It now says "asserts the `rejected`
  completion text is empty (the reason is the audit event only)". This matches
  section 4.5, section 4.3, and test 37. It also matches the A6 evidence-label note.
- Round 8 blocker, the missing rejection test - CLOSED. Test 37 covers `rejected`
  before and after an ALLOW, and other text is refused. Test 9 adds the
  empty-wire-text check.

NEW BLOCKERS:
none

Non-blocking note: section 9 still has stale wording, "Round 9 re-runs both on this
revision". It should say round 10, or be dropped now that round 10 is confirming.
Fix it in the same pass as the next edit. It doesn't change the design.

## Round 10, Codex (`16f1e9206d2c`), verbatim

VERDICT: APPROVE

CLOSURE:
- Test 37 pointer - CLOSED - "Test 4.7-9" resolves to `TestResponderInboundSecretRefused`
  in section 4.7.
- Empty completion text assertion - CLOSED - Test 4.7-9 explicitly asserts that the
  `rejected` completion text is empty, matching the inbound secret refusal rule in
  section 4.5.

NEW BLOCKERS:
none

Post-approval edit: the stale section 9 sentence named in Claude's note was corrected
to say round 10; it is review-history text, not design text.
