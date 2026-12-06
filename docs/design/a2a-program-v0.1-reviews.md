# Review record — A2A program design v0.1

Design: `docs/design/a2a-program-v0.1.md`
Round 1 dispatched: 2026-12-06T07:35Z (sandbox host, `cage-dispatch`)
Round 1 completed: 2026-12-06T07:40Z
Reviewers: Claude Code (`933df31e6c7b`), Codex (`094fa691c873`)
Verdicts: both CHANGES_REQUIRED
Revision 2 written: 2026-12-06T07:43Z. Round 2: see §3 at the end.

## 0. Dispatch path and fallback (recorded as required)

The design says reviews run through the sandbox operator agent's dispatch path,
with `cage-dispatch` as the fallback. The **fallback was used directly**:

- The operator agent's dispatch is a human-facing channel (its responder answers
  only human principals, R5 in `docs/loop-guard.md`). Mate's A2A principal is
  `agent:<design-host>/responder`; a dispatch request sent as that principal is
  parked, not executed.
- Executing it as the operator's human principal would mean impersonating the
  operator, which is out of bounds for this task.
- `cage-dispatch` is itself the sanitization and return-scan gate (root-only,
  CJK/region/credential rules, return scan on the answer). No gate was bypassed.
- Inputs were ASCII-only, contained no node addresses, no credentials, no L3
  material: design document (50,987 bytes) + ticket brief (4,275 bytes) + task
  file (2,813 bytes).
- Both dispatches returned `{"verdict":"OK","rc":0}`; outputs are stored verbatim
  below in §1 and §2.

## 1. Claude Code — round 1, verbatim verdict and findings

VERDICT: CHANGES_REQUIRED

32 findings (7 blockers). Disposition of each:

1. [B] Gate needs a live install that 3B forbids (circular). **Accepted.** §3.4 now
   separates gate (bench candidate + live current-build regression) from post-gate
   rollout; §5 ordering reconciled (keeper last in both).
2. [B] Operator bearer is the default when the token is missing. **Accepted.** §2.2:
   token mandatory, no fallback; `--allow-operator` only for a TTY.
3. [B] Attach check is TOCTOU; caller-supplied root is not a control. **Accepted.**
   §2.8 redesigned: server opens under a configured root and sends bytes
   (`attach_data`); daemon path form confined to its own root with `O_NOFOLLOW`.
4. [B] L3 free-text fields (`purpose`, `request_id`, `ref`, `approval.id`) reach
   audit/journal/prompt. **Accepted.** §4.2 replaces prose with regex-constrained
   codes/handles; §4.6 adds `requester`; no digest.
5. [B] A6 canary is journaled before the guard runs. **Accepted.** §4.5 adds an
   inbound `check-text` scan before the journal write; A6 asserts it.
6. [B] An old responder will answer an L3 reference as text; "fails safe" is
   unsupported. **Accepted.** §4.3 adds a fail-closed receiver allow-list
   (`L3_RECEIVER_UNVERIFIED`); §4.8 and §5 state the rollback rule.
7. [M] `DataClass`/content-type variants bypass the check. **Accepted.** §4.3.1:
   closed enum, `mime.ParseMediaType`, no normalisation.
8. [M] `complete` carries free text back; blob put is ungated. **Accepted.** §4.3
   completion vocabulary; §4.4 blob class + named residual risk.
9. [M] Body digest is a guessing oracle; error text can echo input. **Accepted.**
   §4.3.6: no digest, fixed reason enum, fixed messages.
10. [M] `--conclusion` on argv contradicts gap 7; `outcome` free text; exit 4
    conflict. **Accepted.** §4.5: `--conclusion-file -` only, outcome enum, exit 6
    for L3 shape; the dead exit-4 branch removed.
11. [M] Scan has no positive control and misses sinks/encodings. **Accepted.**
    §4.7 test 13: positive control, extended roots (WAL, daemon stores, stderr,
    argv), four encodings.
12. [M] No proof a reference is answered without a vault read; `l3_answer_sent`
    has no emitter; `requester` missing. **Accepted.** §4.6 field; test 11 vault
    stub; `l3_answer_sent` emitted and asserted.
13. [M] §1.2 says no daemon L3 inspection, §4.3 does it on send. **Accepted.**
    §1.2 now says "no receive-side daemon parsing".
14. [M] Doctor unreadable-job claim is self-contradictory; G6 tests unnamed.
    **Accepted (fact corrected).** The unreadable case already exits 1; the real
    defect is the missing `kind` check. §3.2 G6 names `TestDoctorCLI`.
15. [M] G4b assumes one reason for all malformed inputs. **Accepted.** §3.2 G4b
    has a stage/reason table; assertions are "rejected, no row, msgs_rx unchanged".
16. [M] A4 is self-contradictory and does not replay a msg_id. **Accepted.** Split
    into A4a (sender idem) and A4b (ingress replay of the same wrapper).
17. [M] A5 pins a non-deployed cap; "no reply" passes if the responder is dead.
    **Accepted.** §3.3 A5: default becomes 3 in the slice; positive control turns
    1-3 answered.
18. [M] A9 submits exactly the cap; breaker never exercised. **Accepted.** A9:
    20 + a 21st, then 5 induced brain failures for the breaker.
19. [M] A7 stops the daemon, not the network. **Accepted.** §3.1 cuttable relay;
    A7 kills the relay only.
20. [M] Characterization tests cannot fail; skips unenforced; Captain review
    missing. **Accepted.** §3.5: mutation table, `--- PASS` per test, `skipped=0`,
    Captain's written approval.
21. [M] Tokens readable by the model's account. **Accepted.** §2.2 token
    permissions; §2.10 one account per MCP client; deployment requirement.
22. [M] Missing MCP error/token/foreign-id tests. **Accepted.** §2.11 adds 12-31.
23. [M] Model can raise guard limits; send never invokes guard. **Accepted.**
    §2.3 limits removed from the tool; §2.6 gating makes a reply without ALLOW a
    `GUARD_REQUIRED` refusal.
24. [M] Model-driven round trip is nondeterministic and unbundled. **Accepted.**
    §2.11: receiver-state evidence in the bundle.
25. [m] Scope parsing/caching/field-name mismatch. **Accepted.** §2.2 cache policy;
    §2.4 one field set `{scope,kind,node,agent,version}`.
26. [m] SIGTERM does not close stdin. **Accepted.** §2.7 explicit handlers.
27. [m] Client version claims are unverifiable. **Accepted.** §2.4/§2.10 remove the
    claim; Grok snippet marked "verified at install".
28. [m] Bench guard accepts any TMPDIR and follows symlinks. **Accepted.** §3.1
    `realpath` + `.bench-marker`.
29. [m] 340a and 342a share `local.go`, yet are called parallel. **Accepted.** §6.4
    restated.
30. [m] Editing damage in test names and cross-references. **Accepted.** Rewritten;
    ASCII pass applied only to the review copy, not the repo document.
31. [m] "Unused exit code cannot break an adapter" is too strong. **Accepted.** Q2
    now says a catch-all branch still errors.
32. [m] 403 on a foreign idem is an existence oracle. **Accepted.** G4a returns 404.

Claude's answers to the five questions: Q1 no (argv evidence missing) -> fixed by
tests 23/G7 with a child recorder; Q2 wire-compatible, semantics unproven -> fixed
by the receiver allow-list; Q3 no (characterization tests) -> fixed by the mutation
table; Q4 no (gate could pass without exercising) -> fixed by A4b, A7, A9, A5
positive control, computed PASS; Q5 partly -> fixed by mandatory bearer, per-client
accounts, foreign-id tests, per-call daemon re-validation.

## 2. Codex — round 1, verbatim verdict and findings

VERDICT: CHANGES_REQUIRED

27 findings (11 blockers). Disposition of each:

1. [B] Gate/install circularity. **Accepted** — same fix as Claude 1.
2. [B] A computed FAIL satisfies the gate wording; Captain review missing.
   **Accepted** — §3.5 requires computed PASS + written approval.
3. [B] Operator fallback default. **Accepted** — §2.2.
4. [B] Attach TOCTOU / caller root. **Accepted** — §2.8.
5. [B] Classification order and unsupported classes. **Accepted** — §4.3.1-2.
6. [B] Old responder answers references; rollback unsafe. **Accepted** — §4.3
   allow-list, §4.8, §5.
7. [B] L3 field constraints; sha prefix mismatch. **Accepted** — §4.2 table.
8. [B] Blob put ungated; quarantine after admission. **Accepted** — §4.4 send-side
   control named, receive check labelled a backstop, residual risk in §4.8.
9. [B] Draft can reach the journal before validation; free-form output cannot be
   proven clean. **Accepted** — §4.5 inbound scan before write; L3 draft not
   persisted.
10. [B] A6 hygiene keyed off the marker. **Accepted** — inbound scan applies to all
    messages.
11. [M] Audit fields incomplete; digest oracle; helper errors echo. **Accepted** —
    §4.3.6/§4.6.
12. [M] Single canary, no vault test, no non-L3 control. **Accepted** — tests 11-14.
13. [B] MCP acceptance ends at ack; guard optional. **Accepted** — §2.6 gating,
    §2.11 evidence includes ack -> complete.
14. [M] Foreign-queue isolation not proven for default/all/stale. **Accepted** —
    §2.11 #19-20.
15. [M] Responder argv issue described as code, not coverage. **Accepted** — §3.2
    G7 states it is a test gap; the child recorder settles it.
16. [M] G1 mixes helper and ingress assertions; G2 has no observable event.
    **Accepted** — G1 driven through ingress; G2 asserts the audit record.
17. [M] G4 reasons/stage and bearer setup. **Accepted** — G4a/G4b tables.
18. [M] G5 misses the direct mismatched-reply_to branch. **Accepted** — row added.
19. [M] G6 needs a named CLI test with exit codes. **Accepted** — `TestDoctorCLI`.
20. [M] G3 ownership/receipt assertions underspecified. **Accepted** — G3 controls
    and single-receipt assertion.
21. [B] A4 can pass by collapsing sends. **Accepted** — A4b ingress replay.
22. [B] A9 never exercises the cap or breaker. **Accepted** — A9 phases.
23. [M] A5/A7/A8 wording vs ticket. **Accepted** — A5 cap, A7 relay, A8 wording.
24. [M] Fake brain canned answer cannot prove memory. **Accepted** — per-run token
    echoed only if it reached the brain.
25. [M] MCP verification commands are not one session and omit initialization.
    **Accepted** — §2.10 single session with `notifications/initialized`.
26. [M] Unknown tool / bad params belong in JSON-RPC `-32602`. **Accepted** — §2.5.
27. [m] Signals. **Accepted** — §2.7.

Codex's answers: Q1 no (no run evidence) -> child recorder tests; Q2 wire-compatible,
mixed-version unsafe -> allow-list; Q3 no (G6/G5/G7 incomplete) -> named tests,
mutation table; Q4 gate could accept inadequate evidence -> computed PASS + mutation
+ Captain; Q5 partly -> mandatory bearer, per-client accounts, isolation tests.

## 3. Round 2

Dispatched 2026-12-06T07:44Z; completed 2026-12-06T07:52Z. Same gates, same ticket
brief; the task asked for closure on round-1 blockers plus any new blocker.
Reviewers: Claude Code (`a973b386b719`), Codex (`8348778ae9a8`).
Verdicts: **both CHANGES_REQUIRED** (new blockers, mostly over-claims that survived
revision 2). Revision 3 addresses them; round 3 then re-runs both.

### Claude Code — round 2 (6 findings, 4 blockers)

1. [B] §§2.6, 4.2, 4.3 still claim "no free text" but `request_id`/`approval.id`/
   `ref` admit 32-64 chars, and `idem`/`corr` were unconstrained; audit logged
   `request_id`. **Partly accepted.** §4.2: `purpose` is now an allow-listed code,
   `idem`/`corr` constrained, every reference string scanned for known secret
   shapes; §4.6 logs `ref_id` (HMAC) not the handle, no digest. **Residual named**
   in §4.2/§4.8: a grammar-valid random string is not detectable; only vault-issued
   signed handles close it (deferred, owner Captain).
2. [B] Guard ALLOW keyed to `msg_id` only, `check_text` optional, `complete` free
   text; an ALLOW could authorise any body for 10 min. **Accepted.** §2.6 binds the
   verdict to `sha256(draft)`, consumes it on use, requires `check_text` for a
   reply, and requires `complete` text to match the sent draft hash.
3. [B] The identity boundary is only on the MCP surface; a model with a shell reads
   its own token, the operator token, or edits its config. **Accepted as scope,
   with a control.** §2.2 states the threat model normatively, refuses to start if
   the uid can read `run/api.token`, and §2.10 requires one account per client. The
   claim is now "the tool surface has no unguarded reply path", not "a model cannot
   bypass the guard". Shell-in-same-account is out of scope by construction.
4. [B] Gate can pass without exercising L3 or MCP. **Accepted.** §3.5 requires the
   §4.7 L3 tests and the §2.11 identity/guard tests on the candidate, plus a
   non-L3 candidate regression.
5. [M] `ref_sha256` in audit contradicts "no digest". **Accepted.** Removed from
   §4.6; hash stays in the payload.
6. [M] "Free text never travels back" only covered `apiComplete`; a reply via
   `apiSend` could carry prose. **Accepted.** §4.3 effective-L3 includes a reply
   whose parent row is L3; reply body must be an outcome code.
7. [M] Inbound `check-text` channel unspecified (argv risk). **Accepted.** §4.5
   `scan --text-file -` on stdin; same scanner for history and drafts.
8. [M] Invalid marker body is still returned verbatim by `a2a_inbox`. **Accepted.**
   §2.4 withholds `text` and sets `redacted:"l3_shape_invalid"`.
9. [m] `TestToolsListIsExactlyEight` while the table lists seven. **Accepted.**
   Renamed; table is the list.
10. [m] Evidence `cmd` could itself put a canary on argv. **Accepted.** §3.1
    redacts `cmd`; canaries travel by stdin/env only.
11. [m] `ref` argument cannot express `operation`/`purpose`/`approval`; broadcast
    unspecified. **Accepted.** §2.3 `ref` is the full object; L3 is single-target
    by field design.

Claude's round-2 answers: Q1 no (gate could skip L3/MCP) -> §3.5; Q2 yes through
grammar-valid ids and free-text replies -> constrained + residual named; Q3 yes
(shell) -> threat model corrected, not hand-waved.

### Codex — round 2 (9 findings, 7 blockers)

1. [B] A1's token echo is a weak target; A2/A3 can pass from thread history rather
   than memory. **Accepted.** A2/A3 add an emptied-DB control; A1 requires a
   question-specific answer, not a canned line.
2. [B] A9's breaker probes come after the rate cap, so the cap blocks them before
   the brain. **Accepted.** Breaker phase runs on a fresh human peer/quota scope.
3. [B] L3 reply policy missing at the send path. **Accepted** — same as Claude 6.
4. [B] A grammar admits values; provenance unaddressed. **Deferred with owner**
   (vault-issued handles, §4.9). Shape + scanner + allow-list is the enforceable
   part; §4.2 states the limit rather than claiming a classifier.
5. [B] Rollback: queued L3 rows still reach an old responder after the allow-list
   change. **Accepted.** §5 requires a drain/quarantine before an old responder
   starts, and aborts the rollback otherwise.
6. [B] `--token-file` selects the bearer; there is no independent expected
   principal. **Accepted.** `--principal` mandatory and compared at start-up.
7. [B] Guard verdict cache. **Accepted** — same as Claude 2.
8. [M] One global positive control; seed each sink. **Accepted.** Test 15 seeds
   each sink separately with four encodings.
9. [M] Client-minimum inconsistency between §3.5 and Q6. **Accepted.** Both say
   Grok CLI + Claude Code; Codex if reachable.

Codex's round-2 answers: Q1 no (A9 quota, A2 history) -> fixed; Q2 yes (grammar,
unclassified, unclassified blobs) -> partial, residual in §4.8; Q3 yes (flag) ->
`--principal`.

### Design-discovered defect D1 (author, verified in the baseline)

`a2a_responder.py:410-419` calls `a2a-mem history` and `a2a-mem check-text`;
`a2a_mem.py:907-955` defines neither. Both exit 2 and `think()` silently drops
history, so A2/A3 would fail today. The unit test fake implements the two
non-existent subcommands (`test_a2a_responder.py:64-73`), which is why it hid.
Revision 3 adds §0.5, D1 to ARCH-341 (with a test that runs the real parser), the
`scan` subcommand, and a rule that fakes implement only real commands.

Round 2 verdicts: _both CHANGES_REQUIRED; revision 3 written 2026-12-06T08:05Z._

## 4. Round 3

Dispatched 2026-12-06T08:06Z, completed 2026-12-06T08:10Z. The task attached this
record so each reviewer could check closure against their own findings.
Reviewers: Claude Code (`b2e0b3f0bf8e`), Codex (`8b8ad49a2ee2`).
Verdicts: **both CHANGES_REQUIRED**, but every remaining item is a concrete,
closable defect; both confirmed the round-1/2 blockers closed except where noted.

### Claude Code — round 3

- R1-5, R2-2 (completion), R2-4 (gate) upgraded from PARTLY to OPEN with specific
  gaps. **Accepted:** §4.5 failure semantics + test 18; §2.6 completion requires an
  ALLOW for any non-`rejected` text + test 35; §3.5 names all tests.
- [B] `scan` failure unspecified (exit 2 swallowed, as in D1). **Accepted** — exit 2,
  missing or timeout refuses and alerts; draft scan same.
- [B] bench is one uid, so the operator-token start-up check would refuse every MCP
  run. **Accepted** — no override flag; the bench chmods `run/api.token` to 000
  after the daemon has loaded it, so the check runs its real path; test 16 unit-tests
  the check.
- [B] send-side scanner is claimed in Go but the only scanner is Python. **Accepted**
  — `internal/l3scan` (Go) + one pattern file + shared fixtures with Python.
- [M] test 17 has no rollback tool. **Accepted** — `scripts/rollback-l3-drain.sh`
  added to 342, test 17 drives it, plus a two-node in-flight variant.
- [M] Q3 (root-only data dir) unresolved with no component. **Accepted** — settled:
  group ACL, no proxy; nodes without ACL capability get no MCP clients.
- [M] Q1 contradicts "no behaviour change" if 3 is not deployed. **Accepted** —
  A5 certifies the deployed value; 3 is a recommendation.
- [m] Inbox rows are not "identical" with `redacted`. **Accepted** — §2.3 wording.
- [m] Audit echoes body fields on refusal. **Accepted** — refusal events omit them.
- Count nit: the round-1 header said 7 blockers, six were tagged `[B]`. No finding
  was dropped: all 32 were transcribed; the count was the reviewer's header.

### Codex — round 3

- [B] The L3 outcome reply contradicts the reference validator: step 3 demands a
  `ref` body, step 5 forces the ref marker, so a valid outcome fails. **Accepted** —
  distinct `application/vnd.a2a.l3-outcome+json` document, own branch, own receive
  rule, `TestL3OutcomeReplyRoundTrip` (test 19).
- [B] Gate minimum omits attach refusal, allow-list, reply inheritance, rollback.
  **Accepted** — §3.5 requires all of §4.7 (1–19) and §2.11 (1–35).
- [B] `scan` returns one status for an acknowledgement and a secret, so acks take the
  secret path. **Accepted** — exit 3 secret, exit 4 acknowledgement; A6 gets an
  acknowledgement control that must be journaled and acked.
- [M] CLI attach lacks a component symlink rule. **Accepted** — `openat`+
  `O_NOFOLLOW` on every component.
- [M] Rollback leaves in-flight deliveries undefined. **Accepted** — quiesce
  barrier: remove allow-list entries, wait outbox empty, 60 s quiet drain, then
  start.
- [M] Completion has no default refusal; `rejected` text unrestricted; sent hash
  undefined after consumption. **Accepted** — §2.6 default refusal, fixed reason
  codes, `lastAllowedHash`.
- [M] Blob owner unnamed. **Accepted** — implementer, reviewed by Captain.
- R2-4 provenance OPEN. **Deferred** (vault-issued handles, owner Captain); both
  reviewers judged the deferral safe.

Round 3 verdicts: _both CHANGES_REQUIRED; revision 4 written 2026-12-06T08:22Z._

## 5. Round 4

Dispatched 2026-12-06T08:23Z. Codex returned (`c912c975b768`), verdict
CHANGES_REQUIRED: R1-5, the acknowledgement split, the completion rule and the gate
coverage were CLOSED; two new blockers and two partly-open items remained.

The Claude dispatch was **rewritten by the return-scan gate** before it ran:
`REWRITE_REQUIRED`, because the task/attachment set contained internal filenames
(`a2a-*.md`) and the phrase "L3 outcome document", which the gate treats as
clearance taxonomy. No reviewer output was produced, and the gate was not bypassed.
The input was relabelled with generic attachment names (`design.md`, `tickets.md`,
`review-record.md`) and re-dispatched in round 5 (§6).

Codex round 4 dispositions (revision 5):

1. [B] Outcome reply has no guard seam: `§2.6` hashed `send.text`, which an outcome
   reply does not carry. **Accepted** — guard hashes the JCS canonical bytes of the
   outcome document; same bytes are sent; test 19 drives MCP guard → send → receive
   and includes a changed-document refusal.
2. [B] Outcome receipt has no journal branch. **Accepted** — `§4.5` stores
   `{request_id, outcome}` only, renders the sentence at read time.
3. [B] Bench hard-codes cap 3 while `§7` allows 4. **Accepted** — cap is read from
   the candidate's deployed default, recorded in evidence; A5 is parametric and
   states the turn-4/turn-5 consequence.
4. [B] Rollback drain names references only. **Accepted** — both marker types;
   test 17 holds a reference and an outcome in flight.
5. [STILL OPEN] Bench identity: mode 000 is not a denial for a privileged process.
   **Accepted** — harness asserts non-root; test 16 runs two real start-ups
   (readable → exit 1; 000 → starts and answers).
6. [STILL OPEN] Provenance deferral. **Remains the agreed post-gate residual**,
   owned by Captain; not a blocker for this phase.

Round 4 verdicts: _Codex CHANGES_REQUIRED; Claude blocked by the gate; revision 5
written 2026-12-06T08:31Z._

## 6. Round 5

Dispatched 2026-12-06T08:56Z with generic attachment names; Claude's dispatch
passed the gate this time. Reviewers: Claude Code (`e3f8bdd60154`), Codex
(`991269c4fa46`). Verdicts: both CHANGES_REQUIRED, but with **no design defect** -
two text/test-definition blockers each.

Claude:
1. [B] §9/preamble claimed round 4 had two reviewers; the record says Claude was
   blocked. **Accepted.** Corrected in the preamble and §9.
2. [B] Test 16 was a unit test in one place and a bench start-up in another, so the
   gate could stay green with the check unwired. **Accepted.** Split into 16 (unit,
   diagnostic asserted) and 36 `TestBenchOperatorTokenGate` (real start-up, 0400 →
   exit 1, 000 → whoami); gate names 36.
3. Notes: canonicaliser ownership; one enum; outcome redaction shape; MCP guard
   limits vs responder; tests 18/19 slices; emitter names; rollback reach; socket
   write permission. **All accepted** (§2.6, §4.2, §2.4, §2.3, §6.3, §4.6, §5, Q3).

Codex:
1. [B] A5 could pass with cap 4 though the ticket says turn 4 silent. **Accepted.**
   Sign-off requires deployed cap 3 unless Captain changes the criterion (Q1).
2. [B] An ALLOW for an L3 outcome reply could not authorise its completion, because
   the hash covered the document and completion uses `done`. **Accepted.** §2.6
   binds the completion to the authorised `outcome` code; test 19 runs through
   completion and refuses a different code.
3. [STILL OPEN -> fixed] Quiet timer reset only on a reference arrival. **Accepted.**
   Both marker types reset it.
4. Provenance remains the agreed deferral (owner Captain).

Round 5 verdicts: _both CHANGES_REQUIRED; revision 6 written 2026-12-06T09:02Z._

## 7. Round 6

Dispatched 2026-12-06T09:03Z; completed 2026-12-06T09:05Z. Reviewers: Claude Code
(`82940af8fde4`), Codex (`c0e6bcd8bea0`). Verdicts: both CHANGES_REQUIRED, **text
only** - stale cross-references, no design defect, as both said explicitly.

1. [B] §3.1 still assigned the two real start-ups to test 16. **Accepted** - now
   test 36; test 16 is the unit test.
2. [B] §4.5 and test 19 gave the receiver the sender's `l3_answer_sent`.
   **Accepted** - receiver audits `l3_answer_received`; test 19 asserts both sides.
3. [B] §4.3 completion list omitted `out_of_scope`. **Accepted** - shared enum.
4. [B] Q3 gave the socket `0750`, which the group cannot write. **Accepted** -
   `0750` on `run/`, `0660` on the socket.
5. [B] The text-hash rule still applied to L3 completion. **Accepted** - non-L3 uses
   the hash; L3 uses the authorised outcome code.
6. [B] Q1 said "nothing else moves" if the cap stays 4. **Accepted** - cap 4 is FAIL
   unless the acceptance criterion changes.

Round 6 verdicts: _both CHANGES_REQUIRED; revision 7 written 2026-12-06T09:16Z._

## 8. Round 7

Dispatched 2026-12-06T09:17Z; completed 2026-12-06T09:19Z. Reviewers: Claude Code
(`bd6f5234a0f7`), Codex (`9c62924ec54a`).
**Claude: APPROVE** (four notes). **Codex: CHANGES_REQUIRED** (one blocker).

1. [B] Codex: an L3 `rejected` completion was still required to match an authorised
   outcome code, which does not exist when a receiver rejects before any outcome.
   **Accepted** - §2.6 scopes the code check to non-`rejected`; §4.3 makes
   `rejected` a separate branch allowed before or after authorisation; §4.5 completes
   the inbound-secret rejection with empty text. Revision 8.
2. Claude notes: §9 omitted round 6; preamble did not narrate 6/7; test 36 listed
   out of order. **Accepted** except the ordering (left as-is, explicit number).

## 9. Round 8

Dispatched 2026-12-06T09:20Z; completed 2026-12-06T09:22Z. Reviewers: Claude Code
(`ab65b923b862`), Codex (`6f317c0204c7`).
**Codex: APPROVE** (no blockers). **Claude: CHANGES_REQUIRED** (one blocker, one
stale-record note).

1. [B] No test exercised the new rejection rule; test 35 covered only the non-L3
   case. **Accepted** - test 37 (L3 `rejected` before and after an ALLOW, other text
   refused), test 9 asserts empty wire text, gate range 1–37. Revision 9.
2. Claude: the review record ended at round 6, so round 7 could not be checked.
   **Accepted** - this section.
3. Notes: §4.3 step 3 wording; A6/A9 evidence labels. **Accepted** - "(non-rejected)"
   and an explicit "evidence label, not wire text".

Round 8 verdicts: _Codex APPROVE; Claude one test gap; revision 9 written
2026-12-06T09:34Z._

## 10. Round 9

Dispatched 2026-12-06T09:35Z; completed 2026-12-06T09:37Z. Reviewers: Claude Code
(`e4be892f0b49`), Codex (`67d5a80c2eac`). **Codex: APPROVE. Claude:
CHANGES_REQUIRED** — one defect: test 37 said "Test 9", which in the MCP list is the
notification test, not the inbound-secret test in section 4.7, so the empty-text
assertion had no home.

**Accepted** — section 4.7 test 9 now asserts empty completion text; test 37 points
to "Test 4.7-9"; section 9 updated. Revision 10.

Claude's note: it would approve without another design round after that edit.

## 11. Round 10 (confirmation)

Dispatched 2026-12-06T09:38Z; completed 2026-12-06T09:39Z. Reviewers: Claude Code
(`4a2a5039918c`), Codex (`16f1e9206d2c`).

**Both APPROVE, no new blockers.**

- Claude: test 37 pointer and the section 4.7 test 9 assertion CLOSED; no blockers;
  one non-blocking note that section 9 still said "Round 9 re-runs both". That line
  was corrected in the same pass, together with the round count; it is review-history
  text, not design text, and both reviewers had already identified it as the only
  remaining item.
- Codex: both items CLOSED; no blockers.

**Final verdict: clean on both lanes.** Residual, accepted by both reviewers: L3
identifier provenance (vault-issued signed handles) is deferred post-gate with
Captain as owner; the threat model is the MCP tool surface plus daemon rules, not a
model with a shell in the same account.


## 12. Grok final review, Captain decisions, revision 11

Grok reviewed revision 10 (`adf4267`) and returned **APPROVE, no blockers**, with
seven non-blocking fixes. Captain accepted the design and decided the three
questions that were still his:

- **Q1 — turn cap = 3.** Turns 1–3 answered, the fourth silent; a deployed cap other
  than 3 fails A5, with no override and no conditional pass.
- **Q2 — exit 8 `POLICY_REFUSED`** for **both** L3 codes, plus the SPEC exit-code
  row. No "else exit 1" fallback.
- **Q6 — client minimum**: Grok CLI + Claude Code full round trip; Codex handshake +
  `whoami` + inbox if reachable, full round trip only if available.

Revision 11 applies the seven fixes and records the decisions. Nothing else in the
design changed, and no decision changed:

1. §4.2 — the reference body now states that every key except `sha256` is required,
   that `sha256` may be omitted but not empty, that `approval` carries exactly its
   two keys, and that an unknown key is refused rather than ignored or defaulted;
   the outcome document's three keys are likewise all required. Tests 3 and 5 carry
   the assertions.
2. §3.5 item 6 — restated at the Q6 minimum, with §2.11 aligned to the same words so
   the gate list and the test section cannot be read two ways.
3. §4.3 and §7 Q2 — the "else exit 1" fallback is gone; exit 8 is mandatory for both
   L3 codes, and the SPEC row is a work item in §6.3 and slice S1. The ticket total
   moves from 12.3 to 12.4 engineering days for that row.
4. §7 — Q1, Q2 and Q6 marked decided with their values; Q3–Q5 and Q7 remain
   recommendations.
5. §2.6 — only guard exit 0 is `ALLOW`; exit 4, exit 2, a missing helper, a timeout
   and every other code are not. The JSON/JCS equality check is scoped to an L3
   outcome document; prose replies stay on the raw `sha256` of their bytes.
6. §4.5 — `scan` precedence is stated: 3 beats 4, so a body that is both a secret
   shape and an acknowledgement is refused and never journaled; the inbound and
   draft mappings repeat the precedence.
7. §4.3 and §4.7 test 8 — reply inheritance looks up the parent by `msg_id` in both
   the local inbox and the local outbox, so a sender-side follow-up cannot drop out
   of the L3 thread. One case the approved text left implicit is now stated: a
   parent found in neither store is refused with `BAD_REQUEST` rather than assumed
   non-L3.
8. §6.5 — test 19 needs the S7 receive path and cannot go green on S4 alone; S7 now
   owns tests 9–19.

Claude's round-10 note about the stale §9 sentence was already applied in the
post-approval edit; revision 11 restates §9 for the closed chain (Grok approve,
Captain acceptance) instead of leaving it as the earlier "pending" wording.

No production code, node, configuration or data directory is touched by this
revision. It is design text and review history only.

## 13. D2 addendum — round 12 (revision 12) and revision 13

D2 was approved as an item by Captain after the overnight watch. It was reviewed as
a **delta**: the full design plus a D2 brief and a task that restricted the round to
§3.6 and the entries it touches. Dispatch path unchanged (`cage-dispatch` on the
sandbox host, sanitisation and return-scan gate, ASCII inputs, generic attachment
names `design.md`, `tickets.md`, `review-task.md`). Both dispatches returned
`{"verdict":"OK","rc":0}`.

Round 12: Claude Code `7cfb4becc13f`, Codex `366057fc9556`.
**Verdicts: both CHANGES_REQUIRED** (Claude 10 blockers, Codex 8; heavy overlap).

Reviewer limitation, recorded because it matters: **neither reviewer had the code
tree** (only the design and the brief). Claude said so explicitly and checked the
code claims for internal consistency only. Every file:line in §3.6 is therefore
evidence the implementer must re-verify, not a fact a reviewer confirmed.

### Claude Code — round 12, dispositions

1. [B] No classification clause excludes attachments or `payload_refs`, so a marker
   message with a file would close and discard the attachment. **Accepted.** §3.6.2
   step 1 is now a veto list (attachments, `payload_refs`, `kind=file`, L3 types,
   non-`msg.text` kinds), and case 15 asserts it.
2. [B] C1 is defined negatively ("outside the human set"), so an unknown sender — or
   a human when the roster fails or lists the name as an agent too — could qualify.
   **Accepted.** §3.6.2 step 3 is a positive rule: roster **agents** or exactly
   `operator`; anything else is `receipt_sender_unverified`; a roster that cannot be
   read stops the poll. Cases 5 and the overlap case assert it.
3. [B] The guard's order is not stated; if R5 precedes the loop rules, a non-human
   sender masks them, and `A5` looked like an acceptance label. **Accepted in part.**
   §3.6.1 and §3.6.4 now state the real order (R2, R5, R4, A5, R7, R6, A6, R3) and
   the exit mapping (0 ALLOW; 3 DENY with the `--json` rule; 2 or any other code
   unevaluable; code and JSON disagreeing unevaluable). §3.6.4 also states the
   masking consequence instead of claiming loop rules run. **Rejected:** requiring
   the guard to evaluate and report every matching rule. That changes an approved
   component's semantics and its 55 tests for a case D2 does not need: a non-human
   row is denied at R2/R5 today, so D2 changes the row's terminal state, not the
   guard's verdict, and the close sends nothing. The "any other rule → park" branch
   is kept as a defence against a future reorder.
4. [B] C4's parent test is a deny-list of three states, so `FAILED`, unknown states
   and a wrong-peer parent pass. **Accepted.** §3.6.2 step 5 is an allow-list
   (`ACCEPTED`, `PROCESSED`, `DONE`, `FAILED_OUTCOME`, `REJECTED`, `BLOB_WAITING`)
   plus `peer == sender` and `kind != receipt`; everything else parks. Case 4.
5. [B] The journal insert and the audit event are separate writes, so a crash
   between them leaves a completed row with no event and the watch reports its own
   anomaly. **Accepted.** The event moved to the `COMPLETED` transition, with an
   `audited` flag, a start-up repair pass, and reader-side de-duplication by
   `msg_id` (§3.6.3, §3.6.6). Case 9.
6. [B] "A close never half-lands" is false once the ack has landed. **Accepted.**
   Rollback is specified by state: before the ack the row parks; after the ack it
   completes regardless of the flag, because a processed receipt is already out
   (§3.6.7). Case 14.
7. [B] "Re-read per message from the loaded config" is incoherent: an environment
   variable cannot change in a running process. **Accepted.** Rollback is a
   restart, stated as such; the responder reads its configuration once
   (`a2a_responder.py:30-63`). §3.6.7.
8. [B] Park reasons contradict each other across §3.6.2, §3.6.5 and the cases;
   `kind=file` cannot be `receipt_shape_invalid`; marker plus L3 content type cannot
   occur. **Accepted.** §3.6.2 is now a ladder with one reason per step: a row that
   fails the carrier keeps today's `non-human sender`, and D2 reasons apply only
   after the carrier matches. The unreachable L3-plus-marker wording is deleted and
   case 8 became case 15.
9. [B] S9 is called independent of S5/S6, shares `test_a2a_responder.py` with them,
   and its bench cases need the S8 harness that S9 was placed before. **Accepted.**
   Split into S9a (implementation, unit tests, Go invariant; parallel with S3/S4,
   after S1 and S7) and S9b (A11 bench cases with the S8 harness). §3.6.9, §6.4,
   §6.5.
10. [B] A11 has no idempotent-replay case. **Accepted.** Case 10 (same `msg_id` 3×,
    replayed wrapper 3×) and case 14 (rollback) were added; case 9 now names three
    crash windows.
11. [M1] §4.6 does not list the new event or fields. **Accepted** — §4.6 updated.
12. [M2] The 1:1 mismatch is called an alert but no alert is defined. **Accepted** —
    `receipt autoclose mismatch`, implemented by the watchdog.
13. [M3] `complete --text` for a `done` outcome, and whether `ack()` acked a
    non-admitted row. **Accepted** — `apiComplete` validates only the outcome
    (`local.go:772-774`), the text appears as the receipt `detail`, and `ack()`
    branches on `autoclose` before the `not admitted → rejected` rule.
14. [M4] The parent's recipient must equal the sender. **Accepted** — step 5.
15. [M5] The default `marker` cannot close the rows the watch saw, and "Mark's habit
    fix" is unverifiable. **Accepted.** Q8 and §3.6.10 say plainly that the default
    fixes the structural case only and the literal arm is needed for `msg.text`; the
    personal reference is gone, replaced by "the operator has replaced the text
    acknowledgement with a receipt ack — a habit, not a control".
16. [m1] §3.3 is still titled A1–A10. **Accepted** — renamed, and §1.1 too.
17. [m2] The rate alert does not throttle. **Accepted** — stated.
18. [m3] The unknown-mode alert can fire repeatedly if the flag is re-read.
    **Accepted** — once per process (the flag is read at start-up).
19. [m4] 0.4 d for the tests is tight. **Accepted** — estimate raised to 1.1 d
    (0.4 implementation, 0.3 unit tests, 0.3 bench, 0.1 docs).

### Codex — round 12, dispositions

1. [B] Negative identity admits an unknown or blank sender. **Accepted** — as
   Claude 2.
2. [B] Parent deny-list, no acceptance evidence, no L3-parent exclusion, and the
   payload vetoes live only in §3.6.5. **Accepted in part.** Steps 1 and 5 now carry
   the vetoes and the allow-list. On the L3 parent: the outbox status row carries no
   content type (`localapi.go:308-330`), so the responder cannot classify the parent
   itself; the veto is S1's reply inheritance (a reply to an L3 parent is L3 and a
   `msg.text` body is refused at send, `local.go:348-363`). §3.6.9 therefore states a
   deployment precondition — **S1 first, and a node without S1 must not enable D2** —
   rather than implying a check that does not exist. This is the honest version of
   the finding.
3. [B] An early R2/R5 does not establish that later rules ran; the exit mapping is
   ambiguous. **Accepted** — as Claude 3, including the rejection of changing the
   guard.
4. [B] An unavailable inbound scanner takes §4.5's terminal `rejected` path before
   D2 can park; unexpected results have no route. **Accepted.** §4.5 adds the
   qualification: for a non-human candidate, exit 2, a missing helper, a timeout and
   any code outside 0/2/3/4 **parks** rather than completing; the human path is
   unchanged. Case 7.
5. [B] A crash between insert and the separate audit write; no reconciliation before
   retry. **Accepted** — repair pass, `audited` flag, and the crash table in §3.6.3;
   the claim makes the ack idempotent (`local.go:708-714`).
6. [B] No live reload, and an `ACKING` row may already be acked; parking it strands a
   half-close. **Accepted** — restart semantics plus the ack cutoff (§3.6.7).
7. [B] Case 9 conflates crash windows and cannot show recovery from a committed
   complete whose result was lost. **Accepted** — three named windows in case 9, with
   exactly one processed receipt, one outcome receipt, one event, zero brain calls.
8. [M] The watch must distinguish audit intent from terminal success, and name the
   correlation key. **Accepted** — the event is written on `COMPLETED` only, and the
   watch table gained a correlation row.
9. [M] A11 wording: "receipt carrier" for the fixture, explicit positive/human/
   refusal expectations, fixed reasons, exit-4 controls. **Accepted** — the matrix
   was rewritten with explicit expectations per row and a human exit-4 control.
10. [M] More cases (unknown sender, wrong-peer or L3 parent, unknown kind,
    `payload_refs`, malformed helper, scanner failure, in-flight disable), the Go
    test file in the file list, A11 named in S8, and the estimate. **Accepted** —
    cases 3–5, 7, 8, 14, 15; the file list and S8 naming updated.
11. [m] Q8: choosing `marker+literal` as the default would change §3.6.2/§3.6.7 and
    the default-mode tests. **Accepted** — Q8 now says either answer changes only the
    mode row and Q8 itself, because the matrix runs both modes.
12. [m] §9 should say revision 11's chain is closed and round 12 covers D2.
    **Accepted** — §9 restated, with the round-12 ids and verdicts and an explicit
    "no approval is claimed".

Revision 13 is written. No production code, node, configuration or data directory is
touched. A round 13 re-run of both reviewers is required before any approval is
recorded; §9 says exactly that.

### Round 13 (revision 13) — both CHANGES_REQUIRED

Round 13 sent revision 13 plus this disposition record to both lanes:
Claude Code `93638aae5a1a`, Codex `4d5bc4df8cd0`. Both returned
**CHANGES_REQUIRED**. Claude closed 6 of its 10 round-12 blockers and raised 8 new
ones; Codex closed 2 of 8 and raised 4. Revision 14 answers all twelve.

Claude's new blockers, and what revision 14 does:

1. [B] The carrier test ignored the body, so media-type variants parked as
   `receipt_shape_invalid` while step 2 said a near-miss is inert. **Accepted.** The
   body form moved into the carrier (step 2): variants park as `non-human sender`,
   and only a body that fails after the carrier matched is `receipt_shape_invalid`.
   Cases 3 and 4 are now separate fixtures.
2. [B] In `marker+literal`, an empty content type made every ordinary agent
   `msg.text` a carrier, so `receipt_*` reasons would have meant "ordinary mail".
   **Accepted** — the same fix: the literal is part of the carrier. Case 14 asserts
   that ordinary text parks `non-human sender`.
3. [B] The identity rule admitted a name in both roster lists, did not say which
   field "sender" is, and compared a node peer with a sender name across namespaces.
   **Accepted in part.** `sender` is `from_agent`, which is inside the signed
   envelope and refused on the send path when it disagrees with the bearer
   (`local.go:353-357`); `peer` is compared with `from`, which is the authenticated
   sending node id, so both sides of the comparison are node ids. **Rejected:** the
   demand to park the both-lists case by re-reading the raw roster. `roster()`
   already resolves the overlap to agent (`humans - agents`, `a2a_mem.py:70-75`), the
   responder treats that name as non-human today, and a second reading of the roster
   file would be the D1 failure mode in another form. The design now states the
   resolver's precedence, tests it (case 6), and names it as a residual (§3.6.10). A
   raw-list overlap is an operator configuration error, visible in the roster itself.
4. [B] `payload_refs` is vetoed but was not in the classifiable inbox field set.
   **Accepted as a documentation defect, not a gap.** `blobs` is built by iterating
   the record's `BlobRefs` one for one (`opview/inbox.go:25-27`), so a row with
   `payload_refs` always has a `blobs` entry. §3.6.1 now cites that, and case 18
   asserts the veto.
5. [B] The L3-parent veto relied on S1's **sender-side** inheritance, which does not
   stop a hostile or pre-S1 peer from sending a marker reply to our L3 request.
   **Accepted, and this is the round's most important finding.** Revision 14 removes
   the dependency instead of documenting it: the status projection gains one
   read-only field, the parent's `content_type`, so D2 reads the **parent's** class
   from our own outbox row and parks as `receipt_l3_parent`. S1 becomes a file
   overlap on `StatusOf`, not a semantic precondition, and the "a node without S1 must
   not enable D2" clause is gone.
6. [B] The ack cutoff was not recorded locally: after the daemon ack and before the
   local `ACKED`, a restart with `off` could park a row whose processed receipt had
   already gone out. **Accepted.** Recovery now probes `ack --claim-only`
   (`local.go:690-694`, which never takes an AVAILABLE row): 404/NOT_TAKEN means the
   daemon never took it (park under `off`); 200 means it holds the row for our claim,
   so the close completes regardless of the flag. The crash table has the window and
   cases 11 and 16 assert it.
7. [B] §4.5's scanner park contradicted "no journal write", and the body would have
   been stored unscanned. **Accepted.** For a non-human sender the park writes the
   row with an **empty body** and reason `scan_unevaluable`; §4.5 and case 9 say so.
8. [B] (Bundle of M items) The repair pass was never exercised; a status failure was
   not a named link case; the L3 case ended at send refusal and never tested the
   receive veto; the guard-masking limit was missing from §3.6.10; the case-8 mapping
   was ambiguous; §1.2 said "structurally"; "17 cases" contradicted "bench 1–16"; the
   S9a wording was misleading; §4.6 did not extend the reason enum. **Accepted.** All
   nine are applied; A11 is now 19 bench cases plus the Go invariant, with six crash
   windows and an explicit expected outcome per fixture.

Codex's new blockers:

1. [B] Case 3 conflated media-type and body variants. **Accepted** — as Claude 1.
2. [B] "marker + L3 content type" cannot exist, and the send-side refusal does not
   exercise D2's receive veto. **Accepted.** Case 18 injects an inbound L3-typed row
   (parks `non-human sender`) and a marker reply whose parent outbox row is L3
   (parks `receipt_l3_parent`). The send-side refusal fixture is gone.
3. [B] Attachment visibility rested on an assertion. **Accepted** — as Claude 4, with
   the projection evidence.
4. [B] The A11 gate summary said "every other row PARKED", contradicting literal-mode
   successes, post-ack completion, the no-poll case and the no-delivery case.
   **Accepted.** The summary now requires each fixture's own expected result and both
   receipt counts for a close.

Codex's still-open items: identity overlap (resolved as Claude 3), L3 parent (fixed
as Claude 5), guard masking (now answered structurally plus the step-7 budget), the
audit repair needing the decision's inputs (the row now stores `carrier`,
`parent_msg_id`, `guard_rule`), and rollback reconciliation (claim-only).

Reviewer limitation, repeated in round 13 by both lanes: **neither reviewer had the
code tree**, so every file:line remains evidence for the implementer to re-verify.

Revision 14 is written and committed. No production code, node, configuration or data
directory is touched. A round 14 re-run is required before any approval is recorded.

### Round 14 (revision 14) — both CHANGES_REQUIRED

Round 14 sent revision 14 plus the record to the same lanes: Claude Code
`09946b558249`, Codex `e88fbc35bb30`. **Both CHANGES_REQUIRED** (4 and 8 blockers).
Revision 15 answers all twelve. Round 14 was the round where a reviewer's
implementation-time check turned into a scope finding: Claude asked whether the outbox
actually stores a content type, and it does not (`OutRecord` has no such field,
`store.go:62-90`; only `InRecord` does, `store.go:134`). The projection-only field of
revision 14 would have shipped a fail-open, so revision 15 adds the store field, a
migration and a send-path write, and grows the estimate by 0.3 d.

Claude's blockers:

1. [B] `Status.ContentType` omitted when empty made "no class" and "empty class" the
   same value, so a version-skewed or unfilled projection turned the L3 veto off.
   **Accepted.** The projection always emits `content_type` **and** `content_type_known`;
   a missing key, a wrong type or `known=false` parks as `receipt_link_unverified` /
   `receipt_l3_parent`. Cases 5 and 22 assert it, and the outbox now stores the class
   rather than inferring it.
2. [B] Step 2's carrier column and §3.6.5's bullet 6 disagreed for the marker arm: one
   said the body is part of the carrier, the other expected a bad body to reach
   step 4. An implementer could read the inconsistency as "marker + `ACK` closes".
   **Accepted.** The carrier is a **tagged variant**: `marker` (kind + media type, body
   checked at step 4) or `literal` (kind + empty type + literal body). Case 4 asserts
   that marker + `ACK` under `marker+literal` is `receipt_shape_invalid`.
3. [B] The watch joined the receipt pair to the parent, but the pair acknowledges the
   **closed** message. **Accepted.** The pair is keyed on the closed `msg_id`;
   `parent_msg_id` is audit context only; the outbox row in the table now says our
   outbox does not grow and the pair lands on the peer. Case 21 asserts two closes
   sharing a parent.
4. [B] The budget was "counted", not reserved, and its location, in-flight treatment
   and restart behaviour were unstated. **Accepted.** The reservation is the durable
   `ACKING` decision itself, in one transaction, counted over `ACKING`/`ACKED`/
   `COMPLETING`/`COMPLETED` in `[now-60m, now]`; recovery completions bypass it; one
   close per parent (step 6) removes the fresh-ID-per-parent case entirely. Case 19
   runs 21 distinct parents with delayed completions and a restart.

Claude's non-blocking items, all applied: msg-id grammar validated before the
subprocess and passed after `--`; a case against the **real** guard for an agent and for
`operator` (case 12); field-presence semantics defined; all six accepted states as
positive fixtures (case 6) and case 1 run under both modes and unset; the `IN_FLIGHT`
race named in §3.6.10; the export retried in `maintenance()`, not only at start-up; the
watch table's "not a receipt" wording corrected to "not recognised as a receipt by the
current mode"; the "authenticated" overstatement removed (the signature authenticates
the node, and `A2A_AGENT_NODES` supplies the authority); byte equality taken on the raw
payload before truncation; and one close per parent adopted as a tightening (step 6).

Codex's blockers:

1. [B] `from_agent` and `operator` have no receiver-side authority: a peer with a valid
   key can assert any name. **Accepted.** Step 3 now requires a declared `(node, agent)`
   pair in the operator-maintained `A2A_AGENT_NODES`, which ships **empty** so D2 closes
   nothing until the operator enables it. Case 7 covers an undeclared pair, `operator`,
   the roster overlap and an empty map.
2. [B] The marker body predicate was undefined (same defect as Claude 2). **Accepted** —
   tagged variant, as above.
3. [B] Class and delivery evidence had to be affirmative, and the transition table had
   to be checked. **Accepted.** `content_type_known` makes the class affirmative; the
   state allow-list stays, and the six transitions are positive fixtures. Which
   transitions produce `BLOB_WAITING` or `REJECTED` remains an implementation-time
   verification item, named in §3.6.9 rather than assumed.
4. [B] Non-human scanner exit 3 and L3 shape errors still reached `complete rejected`,
   conflicting with the park rule. **Accepted.** §4.5 routes both to `PARKED`
   `scan_refused`, empty body, zero ack, zero complete, audit and alert preserved; case
   10 asserts both. This also closes the same hole for exit 4, which never acked a
   non-human row.
5. [B] Guard parsing and the budget were underspecified (duplicate keys, exit 3 with
   ALLOW, pending decisions passing the cap). **Accepted.** Strict parse contract in
   §3.6.4; exit 3 + ALLOW, exit 0 + DENY, duplicate keys, wrong types and trailing
   garbage all park `receipt_guard_unevaluable`; the budget is reserved before ack and
   survives a restart.
6. [B] Recovery could not prove what the daemon committed: NOT_FOUND from expiry or
   pruning would be read as "never acked". **Accepted.** Only affirmative evidence
   completes (claim-only OK) or permits a park (NOT_TAKEN). NOT_FOUND, a conflict, a
   timeout or five failed cycles park `receipt_recovery_ambiguous` with an alert, never
   a completion. `ALREADY_COMPLETED` under our claim is treated as proof of our
   committed `done`, subject to implementation-time verification. Case 14.
7. [B] The audit could be lost between `COMPLETED` and the write, and a buffered append
   could still vanish. **Accepted.** An `audit_intent` row is written in the same
   transaction as the decision; export is retried by `maintenance()` until
   `audited=1`; the guarantee is one **logical** event per `msg_id`, with the reader
   de-duplicating raw lines. Case 13 exercises both losses and the reader.
8. [B] The watch's correlation and the gate's wording. **Accepted** — as Claude 3, plus
   per-fixture expectations in §3.3 and a human exit-4 fixture separated from the
   brain-call fixtures (case 9).

Codex's non-blocking items: the case cross-reference (now case 7), the §1.2 scope
wording and explicit per-fixture modes with an unset assertion, and consistent
file/test/watchdog locations (§3.6.9, §6.2a) — all applied. The watchdog lives in
`deploy/responder-watchdog.md`; no new script is added, and the entry says so.

Reviewer limitation, unchanged: neither lane had the code tree, so every file:line is
evidence for the implementer to re-verify. Two of those checks have already paid off in
this round — the missing outbox class and the scanner's `rejected` route.

Revision 15 is written. Still design only: no production code, node, configuration or
data directory is touched. A round 15 closure pass is the next step and no approval is
recorded until it returns clean.

### Round 15 (revision 15) — both CHANGES_REQUIRED

Round 15 sent revision 15 plus the record: Claude Code `16f0d060cff4` (9 blockers),
Codex `417cf0d7f897` (7 blockers). Both CHANGES_REQUIRED. Revision 16 answers sixteen of
the seventeen findings by changing the design; the seventeenth needs Captain.

The three that changed the design:

- **A close could park silently after the daemon had acked.** Revision 15 parked
  `receipt_recovery_ambiguous` after five failed probes, while the peer might already hold
  a processed receipt — a park contradicting an effect, and a lie in "after the daemon
  ack it always completes". **Accepted.** The row now enters a non-terminal
  `RECONCILING` state with an alert, is re-probed every maintenance cycle, completes when
  ownership is proven, parks only on `NOT_TAKEN` (proof the ack never committed), and
  never completes on a guess. `ALREADY_COMPLETED` counts only with outcome `done` and
  detail `receipt_auto_closed`, because another local principal may have completed the
  row differently.
- **The stored parent class had to be the class on the wire.** Revision 15 claimed S1 was
  a file overlap with no semantic dependency; if `apiSend` stored the caller's content
  type while S1's inheritance promoted the reply to L3, the veto would read "known,
  non-L3" for an L3 message. **Accepted.** The write moves to the envelope builder,
  after classification and inheritance; a Go test asserts stored equals wire for a
  promoted reply; §1.4, §3.6.9 and §6.4 now say plainly that **S9a depends on S1**.
- **The non-human scanner park is mode-independent and therefore narrows revision 11.**
  Revision 15 routed non-human exit 3 to `PARKED` without saying whether that held under
  `off`. **Accepted, and stated as a narrowing**: a secret-scan refusal is not a receipt
  decision, so it parks under `off` too. S7's tests change for non-human fixtures, the
  work is in §6.2a, and §9 records it as the only revision-11 behaviour D2 changes.

The mechanical findings, all applied: `known=false` parks `receipt_l3_parent` while a
missing or wrongly typed class field parks `receipt_link_unverified` (Claude 1, Codex 5);
a recovered pre-ack decision is re-validated against the current mode, the declared pair
and the roster before it acks (Claude 4, Codex 2); `parent_msg_id` uniqueness is a partial
unique index inside the decision transaction, so two carriers with one parent cannot both
pass a read-then-write (Codex 3); the audit append is synced before `audited=1` and
`maintenance()` reconciles in both directions (Claude 5, Codex 4); the budget counts with
an explicit `peer == from` predicate over a persisted `reserved_at` (Codex 3); every A11
case names its mode, and case 1d (empty-type `ACK`, unset mode) is the default-mode
discriminator (Claude 8, Codex 5); case 9 requires zero brain calls for the human exit-4
acknowledgement, matching §4.5 (Codex 5); case 20's L3 row is well-formed so it reaches
the veto rather than the scanner (Codex 5); case 14 asserts no **new** ack or complete on
ambiguous evidence, and a claim probe is not an ack (Codex 5); `kind` joins the §4.6
allow-list and a retried export reads its values from the intent row (Codex 2,
non-blocking); the alert list is rewritten because "four alerts" did not survive the new
state (Claude 12); `receipt_classify_error` and the two recovery reasons are in the reason
set with their own note (Claude 13); the deployment step (declare pairs, then set the mode
and restart) now exists in §5 (Claude 6); and the estimate is 2.1 d with the file list
reconciled, including `commands.go`, the `opview` receipt-filter test and the S7 test
updates (Claude 9, Codex 7).

The watch: revision 15 described a check that could not be run. It is now
`responder verify-receipts --since <ts> --json`, which does the local set comparison and
reports `pair_evidence: unverified`, because the receipt pair lands on the peer and this
node cannot read it. Case 21 runs the command and asserts the missing-event half; the
missing-pair half is asserted by the peer recorder. A11's summary was trimmed to what the
fixtures actually assert (Claude 8, Codex 6).

**The one finding not settled by design: daemon-side retention.** Codex asked for a
claim-bound daemon result that survives inbox expiry, including the committed outcome and
the receipt-enqueue state. D2 can wait, alert and never guess, but it cannot manufacture
evidence the daemon has pruned: a row whose daemon record is gone stays `RECONCILING`
with `receipt reconcile overdue` for as long as the operator leaves it. The choice between
"wait forever, visibly" and "terminal park after n days" relaxes the two-outcome rule, and
both reviewers said that relaxation is Captain's to make, not the design's. It is carried
as **Q9** (§7) and is the second question, with Q8, still open.

### Round 16 (revision 16) — CHANGES_REQUIRED from Claude; Codex re-dispatched

Round 16 sent revision 16 plus the record. Claude Code returned `d783e0e8e9c5` with 7
blockers. The Codex lane never reviewed: its sandbox return-scan gate stopped the run with
`REWRITE_REQUIRED` — "replace the single occurrence of 'Captain' with 'the lead reviewer'"
— because the new task file contained that role name once. That is a gate on the input
text, not a finding, and the lane was re-dispatched with the codename removed. It is
recorded here so the round's asymmetry is visible rather than implied.

Claude's blockers, and what revision 17 does:

1. [B] The step-6 index said "state is not terminal", so `COMPLETED` (terminal) did not
   block a second carrier for the same parent; only the concurrent case was covered.
   **Accepted.** The predicate is now `autoclose=1 AND state <> 'PARKED'`, which keeps
   `COMPLETED` and `RECONCILING` rows occupying their parent and releases it only on a
   park. Case 17 covers both the concurrent and the sequential order.
2. [B] The budget counted `ACKING/ACKED/COMPLETING/COMPLETED`, so a `RECONCILING` row left
   the count while its ack may already have landed; twenty reconciling rows freed twenty
   slots. **Accepted.** `RECONCILING` is counted, and case 20 includes a reconciling row.
3. [B] A claim conflict was routed to `RECONCILING` even though another claim is
   affirmative evidence that we do **not** own the row. **Accepted.** A foreign claim —
   and any 4xx other than NOT_FOUND — parks `receipt_claim_conflict` with an alert; only
   absence, expiry and 5xx keep waiting.
4. [B] `NOT_TAKEN` was treated as proof the ack never committed, but the code answers
   `NOT_FOUND` both for "AVAILABLE" (`takeClaim`, `local.go:697-700`) and for "missing,
   receipt-kind or rejected" (`findInbox`, `local.go:665-668`). **Accepted, and verified:
   the probe cannot carry the claim.** Recovery now reads the inbox row, the projection
   gains `taken_by`/`taken_claim`, and the design says plainly why claim-only is unusable
   instead of citing it as evidence (§3.6.1, §3.6.3).
5. [B] Nothing stopped `maintenance()` from reconciling a row whose original `ack()` was
   merely slow, so a late ack could land after a park and contradict a processed receipt.
   **Accepted.** Every transition is a compare-and-swap and recovery waits for an age gate
   of the ack timeout plus a margin; a park is only allowed on a read taken after the gate.
   Case 14(h) delays the ack past the gate.
6. [B] Case 12 stated no expectation, so a park would have counted as a pass, and case 1d's
   expectation depended on Q8. **Accepted.** Case 12 pins the expected verdict and outcome
   for three senders and says a park is a **FAIL**; 1d and 1e are explicit `marker` and
   `marker+literal` fixtures whose expectations do not depend on Q8.
7. [B] The revision-11 narrowing covered four non-human routes (exit 3, L3 shape error,
   unavailable scanner, exit 4's ack) and §9/§3.6.9 named one. **Accepted.** All four are
   enumerated in §4.5, §3.6.9 and §9; S7's tests change for each; A6 is scoped to a human
   sender, with the non-human variant pointing at A11 case 10.

Claude's non-blocking items, all applied: the guard-vs-duplicate precedence and the
index-vs-budget order inside the transaction; `receipt_classify_error` extended to every
step after the carrier match, including the transaction, with the failed-park behaviour
stated; a responder **downgrade now requires draining** `ACKING`/`RECONCILING` autoclose
rows, because an older `ack()` would reject-complete them; the alert list is a table with
cadences, including the budget, classify-error and scan alerts, and
`receipt reconcile overdue` re-fires every six hours; the fixture set gains
`ALREADY_COMPLETED` matching and non-matching, the overdue alert with an injected clock, a
conflict, and the operator verb, and the stale "five failed probes" line is gone, with the
`verify-receipts` exit code for an overdue row stated; the partial unique index moved from
the Go store row to the responder's own journal; the estimate is 2.5 d and says S8 must
supply clock and kill-point injection; the raw-payload requirement now names the
`opview`/CLI JSON path as a verification item.

**Q9:** Claude accepts recommendation (a), waiting indefinitely and visibly, subject to
four conditions, all adopted — a re-firing alert and visibility in `responder status`;
an operator verb (`responder reconcile --msg-id <id> --park <reason>`) with an audit
event, because "until a human acts" must not mean editing the database; the statement
that the population is wider than pruning, since the 20-hour inbox TTL is below the
24-hour alert; and the index and budget occupancy fixes from blockers 1 and 2.

Still design only. No production code, node, configuration or data directory is touched.
Revision 17 is committed and round 17 re-runs both lanes.

### Round 17 (revision 17) — both CHANGES_REQUIRED

Round 17 dispatched revision 17 to both lanes (Claude `30109da6a94b`, Codex
`998fb6e4ac70`); both returned CHANGES_REQUIRED, with 4 and 7 blockers. Revision 18
answers them. The important one:

**The claim must not be projected.** Revision 17 proposed exposing `taken_claim` in the
inbox view so recovery could read ownership in one call. Claude pointed out that the claim
is the capability which authorises `complete` (`local.go:708-714`) and that the inbox view
is readable by MCP clients (§2.3) — so any local reader could have completed a row the
responder held, with its own outcome and detail, and recovery would then have read that
foreign `done`/`receipt_auto_closed` as ours. **Accepted, and the field is gone.** Recovery
now combines the existing inbox read (`state`, presence) with `ack --claim-only` called
**only when the row reads `TAKEN`**: `OK` means ours, `CONFLICT` means another's, anything
else is unreadable and waits. No new field is needed, and case 23 asserts that no claim
value appears in the projection.

The rest, briefly:

- **Unverifiable recovery values** (Claude 2, Codex 2): any missing, mistyped or unknown
  inbox field goes to `RECONCILING`; `receipt_claim_conflict` only on a well-typed foreign
  claim; a `DONE` row counts only when the claim-authenticated `complete` retry answers
  `ALREADY_COMPLETED` with `done` and `receipt_auto_closed`.
- **Live calls had no mapping** (Claude 3): §3.6.3 now has a per-response table for the
  normal `ack`/`complete` path, and `maintenance()` owns stranded `ACKING`, `ACKED`,
  `COMPLETING` and `COMPLETED(audited=0)` rows past the gate.
- **The age gate cannot bound the daemon's handler** (Claude 4, Codex 1): a pre-ack park is
  followed by one further read after a margin; if it shows our `TAKEN`, the row moves
  `PARKED → ACKED` by CAS and completes, with an audited reversal. Case 14(h) now asserts
  the **end state**, not an alert.
- **Intent export before a close** (Codex 5, round-12 items 5 and 8): export is confined to
  rows that reached `COMPLETED`; an intent for a row that never closed is never exported.
- **`TAKEN` and the receipt enqueue must be one fact** (Codex 4): stated as an invariant with
  the code reference (`commitReceipt`, `local.go:735-750`) and a test that the close never
  runs on a row whose receipt enqueue did not commit.
- **Index and migration ownership** (Codex NB3): §6.5 now names two migrations — the
  responder journal (columns plus the partial unique index) and the Go outbox columns.
- **Reason enum** (Claude NB2): `receipt_claim_conflict` and `receipt_park_manual` added; the
  `--park` verb accepts only those or a ladder reason, never free text.
- **Step-6 ordering** (Claude NB1): §3.6.4 states once that step 6 is enforced by the same
  transaction as step 8 and therefore runs after the guard, and that §3.6.5's "first
  refusal" refers to checks 1–5 and 7.
- **Counts and references** (Claude NB3): the recovery fixture has eight situations, not
  nine; the watch fixture is case 22.
- **Case 18** (Claude NB4): the scan inputs are now listed (exit 3, exit 2, exit 4 under
  `off`) with the expectation for each.
- **Budget release** (Claude NB5): a `RECONCILING` row keeps its parent slot indefinitely and
  its budget slot for 60 minutes of `reserved_at`; a terminal park releases both.
- **Age gate** (Claude NB6): twice the ack timeout plus 30 s, on a monotonic clock, and case
  15's injected clock uses the same source.
- **Secret body in the inbox** (Claude NB7): added to §4.8 — under D2 a non-human scan
  refusal parks instead of completing as `rejected`, so the payload stays readable until
  the 20-hour TTL. Named, not hidden.
- **Estimate** (Claude NB8): 2.5 d stands; the claim redesign removes a field rather than
  adding one, and S8's injection is separate work in S8's own estimate.

Still design only. No production code, node, configuration or data directory is touched.
Revision 18 is committed and round 18 runs on it.
