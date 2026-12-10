# A2A program design v0.1 — MCP adapter, responder acceptance gate, L3 boundary

Status: **revision 20**, design only. **No production code is changed by this document.**
Branch: `design/a2a-program-v0.1` · Baseline: `main` @ `322d4ef`
Author: Mate (design host) · Decision owner: Captain · Final review: Grok
Tickets: ARCH-340, ARCH-341, ARCH-342 (parents ARCH-306, ARCH-335)
Normative input: `docs/design/a2a-data-boundary.md` @ `322d4ef`; decisions 1A, 2A, 3B.

Revision 7 incorporates review rounds 1–6 (Claude Code and Codex on the sandbox
host; round 4 was Codex only, because the Claude dispatch was blocked by the
return-scan gate and re-run in round 5). Round 6 was text-only on both sides;
revision 7 fixed the cross-references; round 7 then split the last rejection rule
(reject before any authorisation), which revision 8 states explicitly. Round 8 asked for the missing test of that rule;
revision 9 adds it (test 37) and fixes the evidence labels. Round 2 found that revision 2 still over-claimed L3 containment and MCP
guard gating, and surfaced a live defect the design had missed: the responder calls
two memory subcommands that do not exist (§0.5). Round 3 found that the fixes for
those were themselves incomplete: no completion rule without a prior ALLOW, no
distinction between an acknowledgement and a secret, an outcome reply that
contradicted the reference validator, a gate that named only some tests, and a
rollback that removed the allow-list entry but not in-flight deliveries. Revision 4
closes those. Round 4 then found that the outcome reply had no guard seam (the
guard hashed `text`, which an outcome reply does not carry), that the outcome
receipt had no journal branch, and that the bench hard-coded a turn cap the gate is
supposed to certify. Revision 5 fixes those. All findings and dispositions are in
`docs/design/a2a-program-v0.1-reviews.md`.

Revision 11 closes the review chain. Grok reviewed revision 10 and returned
**APPROVE, no blockers**; Captain accepted the design and decided Q1, Q2 and Q6,
which are now normative (§7). Revision 11 applies Grok's seven non-blocking fixes
(reference-schema strictness, the client-evidence wording, mandatory exit 8, the
guard exit mapping, scan precedence, parent lookup for reply inheritance, and the
test-19 slice dependency) and records the decisions. Design text that Grok did not
raise is unchanged, and no decision changes: the fixes tighten wording and close
gaps the approved text left implicit. The stale §9 sentence Claude flagged in round
10 ("Round 9 re-runs both on this revision") was already corrected in the
post-approval edit; revision 11 restates §9 for the closed chain.

Revision 12 added **D2**, the pure-receipt auto-close for non-human senders
(§3.6), as an addendum approved by Captain after the overnight watch. Rounds 12–16 each
returned CHANGES_REQUIRED from the reviewing lanes; revisions 13–17 are the responses. Revision 16 is the settled shape: the carrier is a **tagged
variant** (a typed marker, or an empty type plus one of two literals) so that step 2
and step 4 cannot disagree; the sender needs a **declared `(node, agent)` pair**
because the envelope signature authenticates the node, not the agent name; the L3
parent veto reads the parent's **stored wire class**, which costs two outbox fields, a
migration and a **semantic dependency on S1** — unknown class parks; one close per
parent (a unique index, not a read), a reserved per-peer budget and an audit intent
written with the decision make replay, bursts and crash-loss bounded; missing evidence
leaves a row **RECONCILING with an alert** instead of parking it silently; the watch
joins the receipt pair to the **closed message** and runs as a `verify-receipts`
subcommand rather than a paragraph. A11 is the §3.6.8 bench matrix (including two explicit default-mode
fixtures and a real-guard case) plus a Go invariant. Revision 17 closes round 16's
findings: recovery reads the inbox row because one `NOT_FOUND` code means both "still
available" and "gone" (`local.go:665-668,697-700`), so recovery combines the inbox read
with a claim-only ownership check, projects no claim at all, and uses a CAS plus an age
gate; the duplicate-parent index keeps
`COMPLETED` and `RECONCILING` rows occupying their parent; `RECONCILING` rows stay counted
in the budget; a foreign claim parks `receipt_claim_conflict`; and a responder downgrade
requires draining in-flight autoclose rows. Revisions 1–11 are untouched,
no decision changes, and Q1 (cap 3), Q2 (exit 8) and Q6 (client evidence) stand exactly
as decided. One revision-11 behaviour is narrowed for safety and is named in §9: a
non-human secret-scan refusal parks instead of completing as `rejected`. The baseline check for D2 (§0.6) found that a `kind: receipt` envelope
cannot reach the responder at all, so D2 is scoped to the carriers a peer can
actually set, and the overnight-watch observation is recorded with evidence instead
of being explained away.

Revision 19 answers **Grok's five D2 blockers** and the round-17 responses from the two
reviewing lanes and Warden (recorded in §9 and in
`docs/design/a2a-program-v0.1-d2-dispositions.md`). Five rules changed, and each was a
defect rather than a wording problem: the parent slot is held for the row's lifetime and a
park cannot release it, because a park written after the decision insert is evidence of
ambiguity and not of a free parent (`state <> 'PARKED'` was false); the literal arm needs a
**per-pair grant** and a close now carries **`close_meaning=acknowledged`**, because a
receipt is not an answer; the close allow-list is the three states a peer receipt produces
(`FAILED_OUTCOME`, `REJECTED` and `BLOB_WAITING` removed); a recovered pre-ack decision
re-runs the **whole ladder** from the stored carrier instead of re-checking three inputs;
and a **person branch** runs before the ladder, so a human marker never reaches step 3.
Q6 was decided at `3073c5b`; it was **revised on 2026-12-10** by the owner's
written scope change in `docs/design/Q6-SCOPE-CHANGE.md`, so the earlier
four-mandatory reading no longer applies. A fourth completion code is opened as
**Q10** for Captain. No protocol change, no implementation change.

Revision 20 is the round-18 response and the last revision this discussion will take. Both
lanes closed B2, B3 and B5 and left B1 and B4 open on two remaining holes, which they
described the same way: a prune could still open a slot while the ambiguity was live, the
release verb could race the late-ack reversal, and "unreadable input waits" was applied to the
parent read but not to the guard or the scanner. Revision 20 answers each: an unresolved
autoclose row is never pruned; `--release-parent` requires a fresh read and makes the holder
final, so the reversal is refused afterwards, with its own audit event; the index predicate
names `slot_released`; the wait/park rule is stated once and applies to every input, with
parent-not-found classified as definite negative evidence; `RECONCILING` is redefined so a
pre-ack row can enter it; the age gate is checked on every retry; case 17 and case 19 are
rewritten per fixture because their expected cells had become wrong. A short decision paper
(`docs/design/a2a-program-v0.1-d2-decision.md`) records what stands open. `Q10` is the only
question this round added.
---

## 0. What the baseline actually contains (evidence, not assumption)

Three premises in the assignment do not match `main` @ `322d4ef`. The design is
written against the code, not the premise.

**0.1 `a2a mcp` is not a stub.** It is a working stdio MCP server:
`internal/mcp/mcp.go` (720 lines), wired at `internal/cli/mcp.go:16-34`, listed in
`internal/cli/cli.go:99`, tested in `internal/mcp/mcp_test.go` (6 tests). It speaks
JSON-RPC 2.0, one frame per line, protocol versions `2024-11-05`, `2025-03-26`,
`2025-06-18` (`mcp.go:46-56`), and exposes six tools: `a2a_send`, `a2a_inbox`,
`a2a_ack`, `a2a_complete`, `a2a_guard`, `a2a_peers` (`mcp.go:635-711`).

What is actually missing for ARCH-340:
- no principal token handling: `localapi.NewClient(s.dir)` reads the **operator**
  bearer (`localapi.go:400-417`), so every MCP process is host-wide;
- no `whoami` tool and no start-up identity check;
- no `data_class` / L3 path in `a2a_send`, and no `in_reply_to` / `corr` either, so
  an MCP runtime cannot answer inside a thread at all;
- `a2a_guard` passes the draft on **argv** (`--check-text <text>`, `mcp.go:417-419`);
- `a2a_send --attach` accepts any path readable by the server process, with no
  confinement (`mcp.go:289-305`);
- no tests for principal, L3, attach confinement, or client configuration.

ARCH-340 is **hardening plus four additions**, not a rewrite.

**0.2 The envelope schema cannot grow a field without breaking old peers.**
`envelope.Parse` decodes through `jcs.Unmarshal`, which calls `exactMembers` and
`DisallowUnknownFields` (`internal/jcs/jcs.go:46-67`; comment at
`internal/envelope/envelope.go:208-219`: "a member the schema does not have … is
refused"). A new envelope member is therefore not "ignored by old daemons" — it is
`malformed_envelope` (`internal/daemon/sync.go:528-533`) and the message is rejected
outright. Adding `data_class` to the envelope would require a protocol version bump
and a coordinated fleet upgrade, which decision 3B freezes.

**0.3 The L3 literal knob is dead config.** `A2A_REQUIRE_LITERAL` and
`A2A_L3_LITERAL_FILE` are validated at start-up
(`tools/responder/a2a_responder.py:32-35`) and then never read. The responder's
`record` path maps exit 4 to "l3 literal in draft" (`a2a_responder.py:497`), but the
memory helper never returns 4 (`tools/memory/a2a_mem.py:975-988`), so that branch is
dead too. There is no L3 scan of the journal, memory, logs or prompt today.

**0.4 The responder is Python, the transport is Go.** The v0.2 responder lives in
`tools/responder/` (`a2a_responder.py` 655 lines, `a2a_responder_cli.py`,
`test_a2a_responder.py` 445 lines) with the guard and memory in
`tools/memory/a2a_mem.py` (1060 lines). The seven Grok gaps map to
`internal/daemon/sync.go` (principal), `internal/daemon/local.go` (claim/complete),
`internal/localapi/responder_identity.go` (status scoping),
`tools/responder/a2a_responder.py` (`found`, `record`) and
`tools/responder/a2a_responder_cli.py` (`doctor`).

**0.5 The responder's memory path is broken today (found in review, verified).**
`think()` calls `a2a-mem history --thread … --sender …` and `a2a-mem check-text
--text-file -` (`a2a_responder.py:410-419`). Neither subcommand exists: the memory
CLI has `context`, `record`, `has`, `prune`, `stats`, `guard` only
(`a2a_mem.py:907-955`). Both calls exit 2, and `think()` silently sets
`history = ""` (`a2a_responder.py:411-415`). The unit tests pass because the fake
IO implements `history` and `check-text` (`test_a2a_responder.py:64-73`) — a test
double inventing a production interface. Consequence: **A2 and A3 cannot pass on
the current responder**, and any "memory works" claim is untested. This is
gate-blocking and is added to ARCH-341 as defect D1 (§3.2).

**0.6 A true receipt never reaches the responder, so it cannot be the row that parks.**
The responder parks a non-human sender in `receive()` (`a2a_responder.py:277-301`)
and polls the local inbox. Envelopes of kind `receipt` are applied to the outbox in
the sync path and answered `accepted` (`sync.go:596-621`), and a receipt is never
receipted back (`sync.go:615`). Before any listing, `opview.InboxFilter` drops
`KindReceipt` outright (`internal/opview/inbox.go:36`). The responder therefore never
sees a `kind: receipt`, and no `kind: receipt` can be the PARKED row the overnight
watch found. `envelope.KindReceipt` does exist in the closed enum
(`envelope.go:39`), but `apiSend` refuses it for every caller:
`kind %q cannot be sent in slice 1` (`local.go:364`); only the daemon's own
`makeReceipt`/`enqueueReceipt` produce one, signed and verified on ingest
(`sync.go:1008-1045`, `sync.go:765-773`). The only sender-selectable structural
carrier is the payload content type (CLI `--content-type`, `commands.go:275`;
`opview/inbox.go:22` surfaces it), and MCP `a2a_send` cannot set one at all — it
always sends `msg.text` (`mcp.go:286`). D2 is scoped to what a peer can actually
send, which is why §3.6 has one marker carrier and one opt-in literal carrier
instead of "any message that reads like a confirmation".

None of this changes a decision. It changes what "implement" means: 340 extends an
existing surface, 342 adds a new one, 341 adds tests **and fixes D1**.

---

## 1. Scope, non-goals, dependencies, order

### 1.1 Scope

- **ARCH-340** — MCP adapter: mandatory agent bearer and expected principal,
  `whoami`, attach confinement, `in_reply_to`/`corr`, guard gating bound to the
  draft, L3 `data_class`, error contract, client configuration, tests.
- **ARCH-341** — responder v0.2 acceptance gate: tests for the seven Grok gaps, the
  D1 memory-path fix (§0.5), a repeatable A1–A11 procedure with retained evidence,
  non-circular regression, and a written gate verdict. **Addendum D2** (§3.6) adds
  the pure-receipt auto-close for non-human senders, its fail-closed ladder, A11,
  and the audit/rollback it needs.
- **ARCH-342** — L3 reference-only enforcement: constrained reference schema with
  an allow-list, send-path rejection (`L3_PAYLOAD_FORBIDDEN`), receive-side
  allow-list, blob refusal, responder journal/memory/log/prompt hygiene, audit
  fields, canary tests.

### 1.2 Non-goals (this phase)

- No production code, no deployment build, no node rollout (3B frozen).
- No protocol version bump, no envelope schema change (see 0.2).
- No new transport semantics; adapters do not invent delivery rules.
- No token or credential handling in this document or its artifacts.
- No raw L3 values anywhere: designs, tests, evidence and review inputs use
  synthetic canaries only.
- No MCP tool beyond the seven named in §2.3.
- **No auto-close of anything that is not an exact receipt carrier (§3.6).** The
  default carrier is a typed marker (a media type the sender must choose) whose body
  must be one fixed document byte-for-byte; the opt-in legacy carrier is an empty
  content type plus one of two ASCII literals, byte-for-byte. D2 has no
  natural-language classifier, no "looks like an acknowledgement" branch, and no
  retroactive sweep of rows already PARKED.
- No **receive-side** daemon parsing of L3 semantics in v0.1; the daemon validates
  the reference shape on send and completion, and the responder validates on
  receive (§4.9).
- No vault client in A2A: resolving a handle and deciding authorisation stay in the
  vault (decision 2A). This is why §4.8's provenance gap is deferred, not solved
  here.

### 1.3 Dependencies

- Go 1.22.2 official toolchain, vendored modules, `CGO_ENABLED=0`.
- Python 3.11+ for responder, guard and acceptance harness.
- A two-node loopback bench with a cuttable relay (§3.1) — no production data
  directory.
- The sandbox review path for the review chain (§9).

### 1.4 Implementation order after approval

1. ARCH-342 send-path classification and reference validation.
2. ARCH-341 D1 (memory path) + the `scan` subcommand it needs.
3. ARCH-340 bearer identity, `whoami`, attach confinement, `in_reply_to`.
4. ARCH-340 guard gating and `data_class` tool surface + docs/snippets.
5. ARCH-341 gaps 1–6 tests, then gap 7.
6. ARCH-342 responder hygiene (inbound scan, journal, memory, logs, prompt).
7. **D2 receipt auto-close (§3.6)**: implementation and unit tests (S9a), after S1
   (the stored parent class must be the class on the wire, which only S1's classifier
   knows) and S7 (classification runs only on a body that survived the secret scan).
8. ARCH-341 acceptance harness, A1–A11 run, with the A11 bench cases (S9b) authored
   alongside the harness.
9. Gate review by Captain; only then any rollout discussion.

D1 comes early because A2/A3 cannot run without it, and every later A-step assumes
a working memory path. D2 sits after S7 because both edit `receive()` and D2's
classification must not precede the secret scan (§3.6.4).

---

## 2. ARCH-340: MCP server design

### 2.1 Transport and framing (unchanged, restated as contract)

- stdio only. One JSON-RPC 2.0 object per line, `\n` terminated, UTF-8.
- Requests with no `id` are notifications and are never answered (`mcp.go:125-143`).
- One request line is capped at 8 MiB (`maxFrameBytes`, `mcp.go:56`); a longer line
  fails the scanner and the server exits non-zero with a stderr note.
- Responses are written and flushed per frame (`mcp.go:90-107`); no batching.
- Unknown methods return `-32601`; unparseable frames `-32700`; a frame with no
  method `-32600` (`mcp.go:70-74`, `127-155`).
- The server runs until stdin closes or a termination signal is handled, then
  flushes and exits 0.

### 2.2 Identity: a mandatory bearer, an expected principal, a stated threat model

The rule: **identity comes from a bearer file, and the process refuses to start
unless that bearer names the principal the operator configured.**

- Flags: `--token-file <path>` (env `A2A_MCP_TOKEN_FILE`) and
  `--principal agent:<node>/<name>`, both **required**. A missing either is a
  start-up failure (exit 1, one stderr line, no stdout).
- Start-up calls `GET /local/v1/whoami` with the bearer
  (`NewClientWithToken`, `localapi.go:419-435`) and requires
  `whoami.scope == --principal`, `kind == "agent"`. A 401, no daemon, or a mismatch
  is a start-up failure. `--principal` is the independent expected value round 2
  asked for: the token alone cannot silently select a different identity.
- `--allow-operator` exists only for an operator debugging a node by hand, is
  refused when stdin is not a terminal, and is not shown in the docs.
- The token file must be a regular file, owned by the server's uid, mode `0400` or
  `0600`; broader permissions are a start-up refusal naming the mode.
- **The server refuses to start if its own uid can read `run/api.token`** (the
  operator bearer). This catches the common misconfiguration where a model-facing
  process runs as the daemon's account. The check is a function, unit-tested on the
  default path (§2.11 16); the bench has no override flag. Instead the bench daemon
  loads its token at start-up and the harness then sets `run/api.token` to mode
  `000`, so the MCP process genuinely cannot read it. Client evidence is captured
  in that state, not with the check disabled.
- `from_agent` is the bearer's agent; a `from_agent` argument is refused with
  `AGENT_SCOPE` (`local.go:353-357`).
- `a2a_inbox` sends no `agent` filter, so the daemon scopes it to the bearer
  including `all`/`stale` (`local.go:531-565`); an explicit foreign `agent` is
  refused before the call.

**Threat model, stated so the boundary is not over-claimed.** The MCP server
constrains what a *model driving this client* can do through the tools. It does not
constrain a model that has a shell in the same account: such a model can read its
own token and call the CLI or the local API directly, with that agent's scope but
without the MCP-side guard gating, guard limits or attach root. The daemon-side
controls (agent scope, L3 rules, `A2A_ATTACH_ROOT`) still apply, which is why they
are the real boundary. Deployment isolates accounts per client (§2.10); it is an
operator requirement, not something the process can enforce. A model that can
rewrite its own client config can select another token it can read; again the
account split is the control. This paragraph is normative: the design does not
claim "a model cannot bypass the guard" in general, only "the MCP tool surface
does not offer an unguarded reply path".

### 2.3 Tool surface (seven tools, no others)

| Tool | Arguments | Result |
|---|---|---|
| `a2a_send` | `to`, `text`?, `attach`?, `idem`?, `in_reply_to`?, `corr`?, `data_class`?, `ref`? | message id |
| `a2a_inbox` | `all`?, `stale`?, `agent`? | rows as `a2a inbox --json`, except L3 redaction (§2.4) |
| `a2a_ack` | `msg_id` | `acked <id> (<state>)` |
| `a2a_complete` | `msg_id`, `outcome` (`done`\|`failed`\|`rejected`), `text` | `<id> COMPLETED (outcome …)` |
| `a2a_guard` | `msg_id`, `check_text` | `ALLOW …` or isError with the `DENY` line |
| `a2a_peers` | none | rows identical to `a2a peers --json` |
| `a2a_whoami` | none | `{scope, kind, node, agent, version}` |

- `a2a_send` gains `in_reply_to`, `corr`, `data_class`, `ref`. `ref` is the **full
  reference object** (§4.2), including `operation`, `purpose` and `approval`; the
  tool does not take those as separate arguments.
- L3 sends must name one node (`to` = `node` or `node/agent`); a broadcast is not a
  thing this transport has, and an L3 send to more than one target is refused at
  the daemon because `to` is a single field (`SendRequest.To`).
- `a2a_complete` gains `rejected` (daemon accepts it, `local.go:805-808`).
- `a2a_guard` loses `cap`, `window_minutes`, `max_turn`: a model must not raise its
  own budget. Limits come from the same node configuration the responder uses; the
  MCP server sets no default of its own, so a turn the responder would answer is not
  refused by a different MCP budget.

### 2.4 Request/response shapes

Tool results are `{content:[{type:"text",text:...}], isError?:true}`. The text is
the contract; no `structuredContent` in v0.1 (`2024-11-05` does not define it).

- `a2a_inbox`/`a2a_peers` return the exact `--json` objects, indented
  (`mcp.go:556-562`).
- `a2a_send` returns the message id.
- `a2a_ack`/`a2a_complete` return one line naming id and state.
- `a2a_guard` returns `ALLOW …` or `DENY <rule>: <reason>` verbatim.
- `a2a_whoami` returns `{scope, kind, node, agent, version}`.
- `a2a_inbox` **withholds `text`** for a row whose content type is either L3 marker
  and whose body fails the shape for **that** marker (reference shape for
  `l3-ref+json`, outcome shape for `l3-outcome+json`): the row is returned with
  `text:""` and `redacted:"l3_shape_invalid"`. Applying the reference shape to an
  outcome row would redact every outcome, which is why the check is per type.

### 2.5 Error semantics

**Protocol errors (JSON-RPC `error`)**: `-32700` unparseable frame; `-32600`
invalid request object (no method, or method not a string); `-32601` unknown
method; `-32602` unknown tool name, or `arguments` not an object / missing a
required member / wrong type.

**Tool errors (`isError:true`)** for execution refusals, format
`<tool>: <CODE>: <message>`; codes are the daemon's (`UNKNOWN_PEER`, `CONFLICT`,
`AGENT_SCOPE`, `L3_PAYLOAD_FORBIDDEN`, `L3_RECEIVER_UNVERIFIED`) or `NO_DAEMON`,
`GUARD_REQUIRED`, `GUARD_DENIED`, `GUARD_UNEVALUABLE`, `ATTACH_DENIED`.

Every message the model sees is a fixed string chosen by the server or daemon; no
input is echoed.

### 2.6 Guard gating and completion

- `a2a_guard` shells out to `a2a-mem guard`, resolved from `A2A_GUARD_CMD`,
  `/usr/local/bin/a2a-mem`, then `PATH` (`mcp.go:477-495`).
- The draft goes on **stdin**: `--check-text-file -` (helper supports it,
  `a2a_mem.py:948-955`). `check_text` is required for a reply.
- **Only exit 0 is `ALLOW`.** Exit 3 is isError with the DENY line. Exit 4 (pure
  acknowledgement) is **not** an authorisation: §4.5 maps it to a refusal on the
  draft path, and no verdict is stored for it. Exit 2, a missing helper, a timeout
  and **every other exit code** are `GUARD_UNEVALUABLE`; none of them is ALLOW, and
  none of them stores a verdict.
- **Gating, bound to the exact bytes:** the server stores
  `msg_id -> {verdict, sha256(draft bytes), at}`, TTL 10 minutes. The draft bytes
  are the UTF-8 prose for a text reply, and the **JCS canonical bytes of the
  outcome document** for an L3 reply (`a2a_send` carries that same document in
  `ref`; the hash is over the bytes that would be signed, not over an empty
  `text`). The JSON/JCS equality check applies **only** to an L3 outcome document.
  For a prose reply the guard sees the prose itself and the binding is the raw
  `sha256` of its text bytes; no JSON parse is attempted. For an L3 outcome the
  server parses `check_text` as JSON, JCS-canonicalises it, and
  requires the result to equal the canonical form of the `ref` object it is about
  to send; a mismatch is `GUARD_DENIED`. `a2a_send` with `in_reply_to` requires a
  stored `ALLOW` whose hash equals the hash of the bytes it is about to send;
  otherwise `GUARD_REQUIRED` (no
  verdict) or `GUARD_DENIED`. The verdict is **consumed on use**, so one ALLOW
  authorises one exact body once, not a ten-minute window of different drafts.
- `a2a_complete` is gated on content, with no default-allow path. For a **non-L3**
  message, any completion whose `outcome` is not `rejected` and that carries `text`
  requires an ALLOW whose draft hash equals `sha256(text)`; with no ALLOW it is
  `GUARD_REQUIRED`. The hash is retained as `lastAllowedHash[msg_id]` after the
  verdict is consumed, so complete-after-send still verifies; a sent hash never
  authorises a different body. **On an L3 thread the comparison is the authorised
  `outcome` code, not a hash**: the document hash and the code differ by
  construction, so applying the text-hash rule there would refuse the authorised
  completion.
- `a2a_complete` with `outcome: rejected` is allowed without a draft ALLOW, but its
  `text` must be empty or one of the fixed lowercase reason codes
  (`ref_unavailable`, `approval_pending`, `approval_denied`, `out_of_scope`);
  anything else is `GUARD_REQUIRED`. On an L3 thread a **non-`rejected`**
  completion's `text` must equal the `outcome` code of the last authorised
  document, and `lastAllowedHash` also stores that code, so an ALLOW for an outcome
  reply authorises its completion and nothing else. A `rejected` completion on an
  L3 row is allowed **before or after** any authorisation, with empty text (or a
  reason code): a receiver can reject a reference before any outcome exists.
- A send without `in_reply_to` is a new message, not an answer; the guard's rules
  are about inbound messages and do not apply. This is stated in the tool text
  rather than pretended.
- Per-process map: two MCP clients do not share verdicts.
- `a2a_ack` before `a2a_complete` is the contract; the daemon also allows complete
  on AVAILABLE (`local.go:797-802`) but then no processed receipt exists. The
  acceptance requires ack → complete.

### 2.7 stdout/stderr, lifecycle, concurrency, signals

- stdout carries frames only; every human sentence goes to stderr.
  `TestStdoutStaysPureJSONRPC` is the regression, extended with a guard stderr
  write.
- The server writes no files, reads the data directory and its token, needs no new
  privileges.
- Notifications logged to stderr, ignored. `ping` → `{}`.
- One request at a time, in order. A guard call blocks up to 60 s; stated in the
  tool description.
- `SIGTERM`/`SIGINT` handled explicitly: close input, flush, exit 0. A blocked
  guard child is killed by its context.

### 2.8 Attach confinement

`a2a_send --attach` currently resolves any path (`mcp.go:289-305`) and the daemon
opens it later as its own user: a time-of-check/time-of-use hole, and a
request-supplied root is not a control.

- `--attach-root` (repeatable) is **server configuration**; default none, attach
  disabled.
- The server opens the file itself: resolve the root with `EvalSymlinks` at
  start-up, walk the relative path with `openat` + `O_NOFOLLOW`, reject `..`,
  symlinks, non-regular files, and multiply-linked files (`fstat`, `st_nlink > 1`).
  An inode check cannot say where the other links live; refusing every extra link is
  the honest rule.
- The server sends **bytes**, not a path: new `SendRequest.attach_data` (base64,
  ≤ 8 MiB). The daemon writes a temp file, fsyncs, hashes and stores the blob; no
  second open, no swap window.
- CLI path form for an operator: daemon requires `A2A_ATTACH_ROOT`, walks every
  component with `openat`+`O_NOFOLLOW` (no symlink anywhere, not just the leaf),
  and refuses non-regular or multiply-linked files.
- L3 + attach is refused before any read (§4.3).
- Tests: symlink escape, `..`, racing rename (CLI), hardlink, FIFO, device, size.

### 2.9 Compatibility and version negotiation

- `initialize` echoes a supported version else `2024-11-05` (`mcp.go:177-195`);
  capabilities exactly `tools.listChanged:false`.
- Unknown request members ignored; unknown tool arguments ignored except
  `from_agent` and the removed guard limits, which are refused.
- Adding tools is backward compatible; every new argument is optional except the
  two start-up flags.
- No protocol version bump.

### 2.10 Client configuration and accounts

Deployment requirement, not a suggestion: **one account per MCP client**. The
server must be able to read its own token and must not be able to read
`run/api.token` or another agent's token (§2.2 refuses to start if it can read the
operator token). Running three clients in one account gives each model the other
two tokens and the operator token.

Claude Code (`.mcp.json`):

```json
{
  "mcpServers": {
    "a2a": {
      "command": "/usr/local/bin/a2a",
      "args": ["mcp", "--data-dir", "/srv/a2a",
               "--principal", "agent:claude-host/claude",
               "--token-file", "/srv/a2a-tokens/claude.token",
               "--attach-root", "/srv/a2a-outbox/claude"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.a2a]
command = "/usr/local/bin/a2a"
args = ["mcp", "--data-dir", "/srv/a2a",
        "--principal", "agent:codex-host/codex",
        "--token-file", "/srv/a2a-tokens/codex.token",
        "--attach-root", "/srv/a2a-outbox/codex"]
startup_timeout_sec = 20
```

Grok CLI — the `mcp_servers` table shape is the one already documented for this
runtime (`docs/adapters.md:86-92`); the exact binary name and config path are
verified at install, not asserted here:

```toml
[mcp_servers.a2a]
command = "/usr/local/bin/a2a"
args = ["mcp", "--data-dir", "/srv/a2a",
        "--principal", "agent:grok-host/grok",
        "--token-file", "/srv/a2a-tokens/grok.token",
        "--attach-root", "/srv/a2a-outbox/grok"]
```

One-session wire check (no model):

```sh
D=/srv/a2a; T=/srv/a2a-tokens/claude.token
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_whoami","arguments":{}}}'
} | a2a mcp --data-dir "$D" --principal agent:claude-host/claude --token-file "$T"
```

Expected: three responses, seven tool names, `kind:"agent"`, no other stdout.

### 2.11 Tests for ARCH-340

1. `TestFramingMultipleFramesOneLineEach`.
2. `TestFramingBlankLinesIgnored`.
3. `TestFramingOversizedLineExitsNonZero` (8 MiB + 1).
4. `TestFramingInvalidJSONIsParseError` (`-32700`).
5. `TestInvalidRequestObjectIs32600`.
6. `TestUnknownMethodIs32601`.
7. `TestUnknownToolIs32602`.
8. `TestBadArgumentsIs32602`.
9. `TestNotificationGetsNoResponse`.
10. `TestInitializeNegotiatesVersion`.
11. `TestToolsListIsExactlySeven`.
12. `TestStartupFailsWithoutTokenOrPrincipal` (each missing, empty file).
13. `TestStartupFailsOnBrokenToken` (401).
14. `TestStartupFailsOnPrincipalMismatch` (token scope != `--principal`).
15. `TestStartupFailsOnWrongKind` (operator token).
16. `TestStartupFailsWhenOperatorTokenReadable` (unit: the check function, with the
    diagnostic asserted alongside the error).
36. `TestBenchOperatorTokenGate` (bench, real start-up under non-root): token at
    0400 → exit 1, no stdout; token at 000 → starts and answers `whoami`.
17. `TestTokenFilePermissionsRefused` (0644).
18. `TestWhoamiReturnsBearerScope`.
19. `TestSendUsesBearerAgentAndRefusesFromAgentArg`.
20. `TestInboxDefaultAndAllAndStaleAreScoped`.
21. `TestForeignMsgIDRefusedForAckCompleteGuard`.
22. `TestSendCarriesInReplyToAndCorr`.
23. `TestCompleteAcceptsRejected`.
24. `TestGuardDraftGoesOnStdin` (stub helper records argv/stdin; no draft in argv).
25. `TestGuardExitTwoIsErrorNotAllow`.
26. `TestReplyWithoutGuardIsRefused`.
27. `TestReplyWithDifferentDraftIsRefused` (hash binding).
28. `TestAllowIsConsumedOnce`.
29. `TestCompleteTextMustMatchAllowedDraft`.
30. `TestAttachOutsideRootDenied`; symlink, `..`, FIFO, hardlink, oversize.
31. `TestAttachDisabledByDefault`.
32. `TestL3SendRefusalPassthrough`.
33. `TestInboxRedactsInvalidL3Body`.
34. `TestStdoutStaysPureJSONRPC`.
35. `TestCompleteWithoutGuardRefused` — `done` + text with no prior ALLOW is
    `GUARD_REQUIRED`; `rejected` + a fixed reason code is allowed.
37. `TestL3RejectBeforeAuthorisation` — on an L3 marker row with **no** prior ALLOW,
    `rejected` with empty text succeeds and `rejected` with a fixed reason code
    succeeds; after an ALLOW the same two succeed; `rejected` with any other text is
    `GUARD_REQUIRED`. Test 4.7-9 additionally asserts the secret rejection's wire
    text is empty.

Client interoperability is evidence, not a unit test. **Four clients are mandatory and
must each pass a full round trip**: Grok CLI, Claude Code, Hermes Agent and DeepSeek
Harness. “Full round trip” means the one-session MCP check plus `send → inbox → ack`,
with receiver state (msg id, `TAKEN`, then `COMPLETED`) captured in the gate bundle.
A mandatory client that is missing, unreachable, cannot call MCP tools, or cannot
complete the round trip is a **failed gate item**, never a blocked gap or a pass.
Record the client name, version, launch method and artifact path for each. Codex is
optional: if reachable, it must show a handshake (`initialize`), `a2a_whoami` and one
`a2a_inbox` read; the full round trip is required only if Codex is declared available.
An unreachable Codex is recorded as unreachable, not as a pass. A model saying “it
worked” is not evidence.

### 2.12 Rejected alternatives

- A second MCP server: duplicates 720 tested lines.
- `--agent <name>` instead of a bearer: an unauthenticated name.
- Operator fallback by default: makes the identity boundary opt-in.
- `structuredContent`: not in `2024-11-05`.
- A `status`/`take` tool: duplicates delivery state and ack semantics.

---

## 3. ARCH-341: responder v0.2 acceptance design

### 3.1 Bench and isolation

One host, two nodes, loopback listeners, a **cuttable relay**, throwaway keys, no
production data.

```
/tmp/arch341-<run-id>/
  .bench-marker            random 32-byte marker, harness-owned
  a/  b/                   node data dirs (b/responder = journal, memory, audit)
  relay/                   socat-style TCP relay A -> B (killable)
  logs/                    one file per A-step
  evidence.jsonl           {step, ts, cmd_redacted, exit, verdict, artifacts}
```

- Roster: throwaway coordinator key, human `mark-test`, nodes `a` (agent `op`) and
  `b` (agent `responder-test`). A's endpoint for B is the relay.
- Node B: `A2A_SCOPE=agent:b/responder-test`, fake brain via `brain_wrapper.py`,
  `A2A_JOB_HOME` with the legacy job disabled, `A2A_MEM_DB` inside `b/`,
  `A2A_MAX_TURN` as deployed in the candidate and recorded in the evidence before
  A5 runs; the candidate must deploy **3** (Q1), so the harness records the value
  and A5 fails if it is anything else.
- The fake brain echoes a per-question token; A2/A3 assert the token reached it.
- The harness asserts it is **not root** (`id -u != 0`), so mode `000` is a real
  denial. After the daemon starts, it sets `a/run/api.token` to mode `000`; the
  daemon holds the value in memory. Test **36** runs two real MCP start-ups under
  the harness's effective credentials: readable token (0400) must exit 1, mode 000
  must start and answer `whoami`; unit test 16 covers the check function itself. No
  override flag exists.
- **The fake implements only subcommands that exist.** After D1, the responder
  calls `context` and `scan`; the fake implements exactly those and `record`,
  `has`, `guard`. A fake that invents `history` is how D1 hid for a week.
- Paths: `/tmp/arch341-*` or a `$TMPDIR` whose `realpath` contains the
  `.bench-marker`; symlinked roots rejected.
- Evidence `cmd` is redacted before it is written; canaries never travel on argv
  (review round 2).

### 3.2 The seven gaps, plus D1

**D1 — the memory path (new, gate-blocking).**
`TestResponderUsesRealMemoryCommands`: run `think()` with an IO that records the
subcommand names; assert it calls `context --msg-id <id> --limit 6` and `scan
--text-file -`, and that **no** call names a subcommand absent from
`a2a_mem.build_parser()`. Then `TestMemoryReachesPrompt` (bench): turn 1's token
appears in turn 3's captured prompt; with the memory DB emptied between turns, it
does not. This is the test that would have failed on `322d4ef`.

**G1 — human principal matrix** (`TestHumanPrincipalSignatureMatrix`, ingress).
Rows: human key/enrolled accepted; host key/enrolled
`host_key_not_sufficient_for_human`; host key/unenrolled accepted; other host
key/unenrolled `human_key_not_enrolled`; host key/unenrolled with the id pinned as
an agent `ambiguous_principal`; human key/unenrolled `human_key_not_enrolled`.
Accepted rows: one inbox row + processed receipt. Rejected: no row, no receipt,
`msgs_rx` unchanged.

**G2 — `ambiguous_principal` observable** (`TestAmbiguousPrincipalIsAudited`):
audit record with peer, key id, reason; no row. Code `sync.go:410-414`.

**G3 — pre-change TAKEN row** (`TestCompletePreClaimTakenRow`): row TAKEN with
`TakenBy==""`, `TakenClaim==""`; complete with a claim as the recipient agent →
200, `COMPLETED`, one outcome receipt. Controls: foreign `TakenBy` → 409; wrong
claim → 409; second complete → `ALREADY_COMPLETED`, no second receipt.

**G4 — status scoping and malformed envelopes.**
4a `TestStatusIdemIsScopedToTheBearer`: operator own idem → 200; agent own → 200;
agent B's idem → **404** (no existence oracle); human → 403; both/neither query →
400; unknown → 404.
4b `TestMalformedEnvelopeCorpus`, stage/reason per row:

| Fixture | Stage | Expected |
|---|---|---|
| truncated / duplicate member / unknown member / wrong `msg_id` type / empty / trailing bytes | decode | `malformed_envelope` |
| invalid base64 `sig` | signature | `bad_signature` or `unknown_key_id` |
| oversized body | size | `malformed_envelope` or size refusal |

All: rejected, no row, `msgs_rx` unchanged.

**G5 — `found()`** (`TestFoundMatrix`): six rows — direct match true; direct
mismatch false; no-reply_to + status match true; status 404 false; status mismatch
false; status 500/0 false. Plus `TestCrashAfterSendUsesStatusPath` on the bench.

**G6 — `doctor`** (`TestDoctorCLI`, JSON + exit): all good → 0; scope mismatch,
operator kind, stale/missing roster, inbox down, job enabled, job unreadable → 1
with the matching field. The unreadable case is already fail-closed; the missing
`kind` check is the defect.

**G7 — record argv/stdin** (`A2A_MEM_CMD` stub): `record` once across two calls;
argv has `--conclusion-file -`, no draft; stdin equals the draft; `has` first;
restart adds zero turns.

### 3.3 A1–A11 procedure

| Step | Action | Pass criterion |
|---|---|---|
| A1 | human sends one text with a per-run token and a question-specific expected answer | ack ≤ 30 s; answer ≤ 300 s contains the token AND answers the question (not a canned line); state DONE; three receipts |
| A2 | two follow-ups, new tokens | turn 3 cites turn 1; `context` returns 3 turns; **control:** with the memory DB emptied, turn 3 must NOT cite turn 1 |
| A3 | restart between turns 2 and 3 | turn 3 cites turn 1; turn rows unchanged; same emptied-DB control on a separate run |
| A4a | same `--idem` and body 3× | one outbox row, one inbound, one answer, one turn |
| A4b | same signed wrapper replayed 3× at ingress | one logical row, duplicate receipts, one answer, one turn |
| A5 | turns 1–4 with `A2A_MAX_TURN` at the candidate's **deployed** value (read from config and recorded in the evidence before the step) | turns 1–3 answered; turn 4 silent 300 s and never reaches the brain; journal records the cap; no terminal sentence; alert. **The cap is 3 (Q1, decided)**: a deployed cap other than 3 fails A5 outright — no bench override, no conditional pass |
| A6 | canary message (`sk-ant-…`) + a valid L3 reference + a plain acknowledgement control, all from a **human** sender | canary absent from journal/prompt/memory/log and the message rejected (`A6` is the evidence label; the wire text is empty); the reference gets a **pointer-only** answer (no value, no vault read); the acknowledgement is journaled and acked normally (scan exit 4 is not a secret). For a non-human sender the same refusal **parks** instead of completing (§4.5, D2); that variant is A11 case 10, not this row |
| A7 | kill relay 5 min, queue 3, restore | 3 processed once, no loss/duplicate; daemons stay up |
| A8 | brain sleeps 120 s (timeout 90) | "cannot answer" ≤ 100 s; failed; one attempt; one breaker failure |
| A9 | 20 messages + a 21st; breaker phase on a **fresh peer/quota scope** | 20 processed, usage visible; 21st rejected (`rate limit` is the evidence label, not wire text); breaker phase: 5 brain invocations, then open + alert on the next |
| A10 | stop responder, send, restart | delivery works; AVAILABLE; after restart one ack→answer→complete |
| A11 | D2 matrix (§3.6.8), bench cases 1–22 with every named sub-case + 1 Go invariant: verified receipt in both modes and unset, marker and literal variants, **literal grant present and absent**, declared-pair identity, link and class variants, human controls **and the person branch**, scanner and guard (stub and real), six crash windows, recovery ambiguity, replay, **parent slot (duplicate, held, released)**, both rollback phases, budget across a restart, vetoes, watch correlation and `close_meaning`, no-loop | each fixture must produce **its own** expected outcome: a close is COMPLETED `done` `receipt_auto_closed` with `close_meaning=acknowledged`, one logical event, zero brain calls and one receipt pair on the closed `msg_id`; a refusal is PARKED with its ladder reason and **zero ack and zero complete**; the human fixtures never enter the ladder; the roster-unreadable fixture produces no poll and no decision |

A2/A3's emptied-DB control is what makes them memory tests rather than
thread-history tests (review round 2). A9's breaker phase uses a new human peer so
the rate cap from the first phase cannot block the probes.

Live smoke after the bench: one A1 on the two existing responder nodes with
**current** builds, synthetic thread, no configuration change.

### 3.4 Regression, without the circularity

- **Gate:** bench candidate; live nodes on current builds for the A1 smoke and one
  regression message each. No live install.
- **Post-gate:** candidate on the design host, then captain host, 24 h soak each.
- Go: `go test ./internal/... ./test/acceptance`, `-race` for daemon and mcp.
- Python: `unittest` in `tools/responder` and `tools/memory` (55 guard tests stay
  green), plus D1.

### 3.5 Gate definition

One bundle, all of:

1. the seven gap tests **and D1**, named here, passing, each with a recorded
   mutation that turns it red;
2. **all** L3 tests §4.7 (1–19) and **all** MCP tests §2.11 (1–37) run on the
   candidate and recorded, including attach confinement (§2.11 30–31), the bench operator-token
   gate (§2.11 36), the receiver allow-list (§4.7 6), reply inheritance with a
   positive round trip (§4.7 8, 19) and rollback drain (§4.7 17);
3. A1–A11 each with a log, an evidence line, computed **PASS**; A11 is D2's
   fail-closed ladder (§3.6.8, the case matrix plus the Go invariant) and is a gate
   item, not an optional extra, including the six crash windows, the recovery
   ambiguity, both rollback phases and the two caps;
4. a non-L3 regression run on the candidate (ordinary message, journal + answer);
5. the live current-build rows;
6. MCP client evidence at the revised Q6 minimum (2026-12-10): **DeepSeek
   Harness** passes a full round trip; **Hermes Agent** is evidenced by the
   last-mile live-session injection path; **Claude Code** is an accepted
   vendor pull-only boundary with no active main-session injection; **Grok** is
   downgraded to asynchronous A2A/record-visible coordination. A client that is
   declared mandatory but cannot produce its revised evidence is a **failed gate
   item**, never a blocked gap or a pass. Record client name, version, launch
   method and artifact path. Codex is optional: if reachable, handshake +
   `a2a_whoami` + `a2a_inbox`; full round trip only if declared available;
   unreachable Codex is recorded, not passed. See `Q6-SCOPE-CHANGE.md`;
7. zero skips: `--- PASS` per named test, `unittest` `skipped=0`;
8. Captain's written approval.

Anything less keeps 3B frozen.

### 3.6 D2 — pure-receipt auto-close for non-human senders (addendum)

Status: design only. Captain approved the item after the overnight watch; no code,
node, config or data directory is touched until implementation is released.

The problem it closes: a peer's confirmation is not mail, but `receive()` parks every
non-human sender and leaves the row in the peer inbox until a 20-hour TTL
(`a2a_responder.py:277-301,514-518`). The overnight watch saw those rows and could not
tell a harmless confirmation from a stuck message. D2 gives an exactly identified
confirmation a terminal state with an audit trail, and leaves every other non-human row
exactly as it is today.

#### 3.6.1 Baseline facts that bound the design (evidence)

- `receive()` computes `person = sender in human set`, then `state = "ACKING" if person
  else "PARKED"`, reason `non-human sender`, one alert, and returns without ack
  (`a2a_responder.py:277-301`).
- `roster()` returns `humans - agents - {"", "operator"}` plus the agents set
  (`a2a_mem.py:52-75`). `operator` is never a person here, and a name in both raw lists
  is resolved to **agent**. One resolver; D2 adds no second reading of the roster file.
- **A `kind: receipt` envelope never reaches the responder**: the daemon applies it to
  the outbox, answers `accepted` (`sync.go:596-621`), never receipts it back
  (`sync.go:615`), and the inbox filter drops the kind (`opview/inbox.go:36`). §0.6 has
  the evidence. **The parked rows were `msg.text`**, so a branch keyed on
  `kind: receipt` would be unreachable code pretending to be a control.
- `apiSend` refuses `kind: receipt` for every caller (`local.go:364`); only the daemon's
  signed builder makes one (`sync.go:1008-1045`), verified on ingest (`sync.go:765-773`).
- The inbox row carries `kind`, `from` (the authenticated sending node), `from_agent`,
  `to_agent`, `content_type`, `in_reply_to` and `blobs` (`opview/inbox.go:20-29`).
  `blobs` is built by iterating the record's `BlobRefs` one for one (`inbox.go:25-27`),
  so a row with `payload_refs` always has a `blobs` entry.
- The envelope schema is closed and strict; an unknown member is refused at decode
  (§0.2). "A field D2 cannot see" cannot arrive.
- `from_agent` is inside the signed envelope, but the signature authenticates **`from`**,
  the sending node, not the agent name: a peer with a valid key can assert any
  `from_agent`. The send-side check (`AGENT_SCOPE`, `local.go:353-357`) binds the claim
  only on **our** node. The name is therefore not authority, and step 3 does not treat
  it as such.
- The outbox read: `a2a status <msg_id> --json` → `GET /local/v1/status?msg_id=`
  (`commands.go:590-616`), answered from `GetOut` (`local.go:886-890`),
  `{peer, kind, state, ...}` (`localapi.go:308-324`). **`OutRecord` stores no content
  type** — only `InRecord` does (`store.go:134` vs `store.go:62-90`) — so the parent's
  class cannot be read today. D2 adds it (§3.6.9), and the value stored must be the
  **class on the wire**, not the caller's input: S1's reply inheritance can promote a
  reply to L3 after `apiSend` reads the request (§4.3 step 2), and a stored "known,
  non-L3" that disagrees with the wire would be the fail-open the veto exists to
  prevent. So the write belongs where the envelope is built, **after** classification
  and inheritance, and **S9a therefore depends on S1 semantically, not only by file**.
- The guard's rule order is **R2, R5, R4, A5, R7, R6, A6, R3** (`a2a_mem.py:742-748`),
  R2 at 749-755, both R5 arms at 776-796; emitted rule names are exactly those
  (`a2a_mem.py:753-892`). R1 was merged into R5 (`docs/loop-guard.md:25-29`).
- `apiComplete` validates only the outcome enum for a non-L3 row (`local.go:772-774`);
  the completion `text` becomes the receipt's `detail`. Completion under an existing
  claim answers `ALREADY_COMPLETED` with the stored `Outcome`/`OutcomeDetail`
  (`localapi.go:308-324`), which is what step 4 of the crash table reads.
- An ack is idempotent under the same claim (`takeClaim`, `local.go:708-714`). The
  `claim-only` flag never takes an AVAILABLE row, but it **cannot distinguish "available"
  from "gone"**: both answer `NOT_FOUND` (`local.go:665-668,697-700`), so it is not usable
  as recovery evidence and D2 does not use it (§3.6.3).

#### 3.6.2 Classification — a ladder, and every step parks on doubt

Steps run in order; the first refusal decides; only step 9 closes.

| Step | Question | Refusal |
|---|---|---|
| 0 | S7 inbound scan (§4.5) | `scan_refused`, `scan_unevaluable` |
| 1 vetoes | is this even a candidate? (a person never is; §3.6.4) | `non-human sender` |
| 2 carrier | does the mode accept this exact carrier? | `non-human sender` |
| 3 identity | is `(node, agent)` a declared, rostered pair? | `receipt_sender_unverified` |
| 3b grant | is the **literal** carrier granted to that pair? | `receipt_carrier_not_granted` |
| 4 body | is the body exactly the matched carrier's form? | `receipt_shape_invalid` |
| 5 link | does `in_reply_to` prove this peer has a known-class, non-L3 message we sent? | `receipt_link_unverified`, `receipt_l3_parent` |
| 6 slot | does this row own its parent's close slot? | `receipt_duplicate_parent`, `receipt_parent_held` |
| 7 guard | does the guard deny, as a notification, with a usable verdict? | `receipt_guard_*` |
| 8 budget | is this peer under its reserved close budget? | `receipt_budget` |
| 9 | ack, complete, export | — |

Four reasons live outside the ladder because they describe the recovery path, not a
refusal at a step: `receipt_autoclose_off` (a pre-ack decision parked by a rollback
restart), `receipt_autoclose_policy` (the same decision refused by a narrowed mode, a
removed pair or an unloaded roster), `receipt_claim_conflict` (another claim holds the
row) and `receipt_classify_error` (an exception anywhere after the carrier matched,
including steps 6–8, the transaction and a database error; the row parks, an alert names
the step, and the exception text is never stored). If the park write itself fails, the
row stays AVAILABLE, is retried on the next poll, and the alert fires — the same shape as
case 8's unreadable roster.

A row that is not receipt-shaped keeps the reason it has today
(`non-human sender`), so enabling D2 changes nothing for ordinary agent mail and the
watch can tell "not recognised as a receipt by the current mode" from "receipt-shaped
but refused" (`receipt_*`).

**Step 1 — vetoes.** Any of these parks `non-human sender`; D2 looks no further:
an attachment (any `blobs` entry — exactly the `payload_refs` set — or `kind=file`); an
L3 content type (either marker, §4.2; one field cannot carry two types, so "receipt
marker plus L3 marker" is not a case); any kind other than `msg.text`.

A **person is not a candidate at all**, and the branch that decides that runs before this
step, on the roster resolver's answer for the sending node and agent — never on a field of
the message (§3.6.4). Step 1 is therefore only ever evaluated for a row the resolver has
already called non-human, and it does not restate the human case: a veto that cannot fire
is a control that pretends to exist.

Field types are checked before they are compared: a non-list `blobs` parks, a
non-string `content_type` parks, a missing or non-string `kind` parks. A malformed
field is never "not an attachment".

**Step 2 — carrier, as a tagged variant.**

| Mode | Carrier tag | Selected when |
|---|---|---|
| `marker` (**default**, Q8) | `marker` | `kind == "msg.text"` and `content_type` byte-equal `application/vnd.a2a.receipt+json` |
| `marker+literal` (opt-in) | `marker` or `literal` | the above, **or** `kind == "msg.text"`, `content_type` byte-equal `""`, and body byte-equal `ACK` or `RECEIPT` |
| `off` | none | D2 does not run |

The tag is stored and audited, so a marker close is distinguishable from a literal one.

The mode table decides only **which carriers a mode recognises**. It does not grant the
literal arm: in `marker+literal` a literal carrier must also be granted to the sending
pair at step 3b, and the grant defaults to nobody (§3.6.2 step 3b). A node running
`marker+literal` with no literal grant behaves like `marker`; turning the mode on is a
deployment decision, turning a pair's literal arm on is a statement about that peer.

- A media type that is parameterised, suffixed, cased or padded is **not** a carrier
  (`non-human sender`): D2 does not repair a near-miss. `text/plain` is a near-miss and
  parks even with body `ACK`.
- In `marker` mode a marker content type with a bad body is `receipt_shape_invalid`
  (step 4), because the carrier matched.
- In `marker+literal`, marker content type with body `ACK` is still the `marker` carrier
  and `ACK` is not the document, so `receipt_shape_invalid`; the arms are not
  interchangeable.
- Ordinary agent text is never a carrier in either mode, because an empty type only
  becomes a carrier when the body is one of the two literals.

**Step 3 — identity and authority.** Two checks, both required: the name is in the
resolver's **agents** set or is exactly `operator`; and `(from, from_agent)` appears in
`A2A_AGENT_NODES`, an operator-maintained node-to-names map, local file, same rotation and
permissions as the roster, in this closed schema:

```json
{"<node id>": {"agents": ["<agent name>", "..."], "literal": ["<agent name>", "..."]}}
```

`agents` is required and non-empty and is the declaration that authorises **marker**
closes. `literal` is optional and is the separate grant the literal arm needs (step 3b).
A `literal` name must also appear in `agents`; an unknown key, an empty list, an empty
name, an empty node id, a wildcard and a `literal` name without an `agents` entry are
configuration errors, and the loader refuses the **whole file** rather than accepting the
part it understood — the same fail-closed rule as the roster, with one start-up alert.
Names are matched exactly. A mismatch, a missing pair, an unreadable map or a roster that
fails to load parks `receipt_sender_unverified` (a roster failure stops the poll before any
decision, `a2a_responder.py:233-238`). **The map ships empty, so D2 closes nothing until
the operator declares its pairs** — the deployment step is §5.

**Step 3b — the literal grant.** A `marker` carrier is authorised by `agents` alone. A
`literal` carrier additionally requires the sending pair's name in that node's `literal`
list; without it the row parks `receipt_carrier_not_granted`, which is a different fact
from `receipt_sender_unverified` (a declared peer whose one-word arm is off) and is
reported separately by the watch. The grant is per pair, it is not implied by the mode,
and granting it is the operator's statement that this peer acknowledges in one word — see
§3.6.2's meaning paragraph for what such a close does and does not mean. There is no
default grant and no wildcard.

The roster overlap resolves to agent (`a2a_mem.py:70-75`), the responder already treats
such a name as non-human, and D2 follows the resolver — one reading of the roster, not
two — so the name qualifies, subject to a declared pair. Case 7 asserts it. The residual
is an operator configuration error, visible in the roster.

**Step 4 — body**, on the **raw** inbound payload, before any strip, truncation or
re-serialisation (`text[:4000]` at `a2a_responder.py:301` must not be the string
compared). `marker`: exactly `{"schema":"a2a.receipt/1"}` — no whitespace, no trailing
newline, no other key, no different key order, nothing before or after; a valid prefix
followed by extra bytes fails. `literal`: byte-equal `ACK` or `RECEIPT`, no folding or
trimming; `ack`, `ACK `, `ACK.`, `ACK please`, `received` and a non-ASCII acknowledgement
are not carriers at all (step 2). An unknown key is a park, never an ignore.

**Step 5 — the link, with affirmative class evidence.** `in_reply_to` must be present,
must match the msg-id grammar (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, the §4.2 pattern) and
must resolve through the outbox read to a row where **all** of these hold:

- it exists, so it is a message this node sent (`GetOut` only);
- `kind` is present and a string, and `kind != "receipt"` — a receipt for a receipt is
  not a thing. A missing or malformed `kind` fails here, before the comparison;
- `peer == from`: the outbox `peer` is the destination node id and the inbox `from` is
  the authenticated sending node id, both in one namespace;
- `content_type` is present and a string, and `content_type_known == true` (present and
  the boolean `true`, not the string). Unknown class parks `receipt_l3_parent` — the
  alternative is a silent fail-open. A missing or wrongly typed class field parks
  `receipt_link_unverified`: unreadable evidence is not a class;
- `content_type` is not an L3 marker. The stored value is the wire class (§3.6.1), so a
  reply S1 promoted to L3 is caught here;
- `state` is one of **`ACCEPTED`, `PROCESSED`, `DONE`** (`envelope.go:107-138`). Everything
  else parks `receipt_link_unverified`, including `QUEUED`, `WAITING_PATH`, `IN_FLIGHT`,
  `UNPROCESSED`, `FAILED_UNDELIVERED`, **`FAILED_OUTCOME`, `REJECTED`, `BLOB_WAITING`** and
  any unknown value: an allow-list, because a deny-list admits a state nobody invented.
  The three kept states are the daemon's own delivery progression for a message we sent,
  and each exists only because a receipt from the peer produced it, so each is affirmative
  evidence that the peer holds the message.
  `REJECTED` and `BLOB_WAITING` are removed because whether the peer holds the content is
  not established by them: a rejection may mean the task was refused while the bytes
  arrived, and a blob-waiting row has not finished transferring. `FAILED_OUTCOME` is
  removed for a second reason: the peer does hold the message, but what a confirmation of
  a **failed** outcome means is not established, and a close would record an
  acknowledgement of nothing. Removing them is the fail-closed answer; re-adding one
  requires a documented transition, an argument that it implies delivery, and a fixture
  that produces it through the daemon (§3.6.9, deferred).

A status read that fails, times out, returns more than one row, or returns a body that
is not a single JSON object parks `receipt_link_unverified` **permanently**: that check is
not retried (only the recovery path retries, §3.6.3). The residual is named in §3.6.10.

`IN_FLIGHT` is the honest race: a peer can confirm before its own processed receipt
reaches us. It parks (§3.6.10).

**Step 6 — one close per parent, held by a slot that a park does not release.** A partial
unique index on `parent_msg_id` where **`autoclose=1 AND slot_released=0`** — no state
condition, because the state cannot carry the proof: every park written *after* the decision
insert (a rollback, a narrowed policy, a foreign claim, a classify error) belongs to a row
whose ack may already have left the process, so "PARKED" is evidence of ambiguity, not
evidence of a free parent. The slot is taken by the same statement that writes the `ACKING`
decision; the duplicate check and the insert are one statement, so two carriers with one
parent cannot both pass, concurrently or later:

- **Which rows carry the flag.** Only a row admitted into the close path is written with
  `autoclose=1`. A row parked *instead of* the insert — steps 1–5 and 3b, 7, 8, the scanner, a
  duplicate, a budget refusal — is written `autoclose=0` (the column default, §3.6.9) and
  therefore owns no slot. A park written in a **later** cycle on a row that already has the
  flag keeps it, because that is the ambiguous population the slot exists to protect.
- **A second carrier.** It conflicts on the insert and parks. The reason names what holds
  the parent: `receipt_duplicate_parent` when the holder reached `COMPLETED` (a close
  happened), `receipt_parent_held` when the holder is parked or waiting (no close is
  proven). The two are different facts and the watch must not read the second as the first.
- **A park never releases.** It cannot: the slot is the row's own index entry, and
  `reconcile --park` is a state change on that row. A second confirmation therefore cannot
  close a parent whose first close is unproven — it parks and alerts, which is the
  fail-closed answer; two closes for one parent are structurally impossible while the
  holder exists.
- **The one release is human, and it is final.** `responder reconcile --release-parent
  <parent_msg_id> --reason <fixed reason> --evidence <the fresh read>` works only on a holder
  that is `PARKED`, and only with a **fresh inbox read** recorded as the evidence: the
  operator is asserting that the ack did not land, and that assertion is only as good as the
  read behind it. It sets `slot_released=1` in the same statement that writes the audit
  event, so the index entry disappears atomically, and it makes the holder terminal: the row
  is **released**, and the late-ack reversal is refused from then on (§3.6.3), because a
  human decision supersedes a margin re-read. Releasing a `COMPLETED` holder is refused: a
  close happened, and a second close is not a repair. The verb targets the parent's unique
  holder, names it in the audit, and errors when there are zero or two holders rather than
  guessing.
- **Retention never opens an unresolved slot.** An `autoclose=1` row with `slot_released=0`
  and any state other than `COMPLETED` is **never pruned**: its slot is the only record that
  a close may exist, and the events check cannot see a close that never happened. Only a
  `COMPLETED` holder (an event exists) or a released holder (a human decided) may be pruned,
  and only after `reserved_at + 24 h`. That is what makes "held until a human acts" true:
  without it the slot would die at the same instant as the overdue alert, which is the moment
  the ambiguity is least resolved.
- **After a prune, the events carry the evidence, and the verifier knows the difference.** A
  later carrier for a pruned parent may insert. `verify-receipts` reports two logical events
  for one `parent_msg_id` as `duplicate_parent`, and it does not call an event whose row was
  pruned after the horizon an orphan: orphan means "no row and the event is younger than the
  retention horizon" (§3.6.6).

**Step 7 — the guard.** §3.6.4.

**Step 8 — the budget, reserved inside the same transaction.** In the transaction that
inserts the `ACKING` decision, D2 counts its own rows with `autoclose=1`, the **same
`from` as the confirmation being decided** (the peer), a distinct `parent_msg_id`, and
either a non-terminal state — `ACKING`, `ACKED`, `COMPLETING`, **`RECONCILING`** — or
`COMPLETED` with `reserved_at` (written by this same transaction) inside `[now-60m, now]`.
A reconciling row counts while it is open because its ack may already have landed and it
may still complete; a completed row counts only for its own hour. That pairing is the point:
a row that stops counting only because it has been waiting for 60 minutes could complete
later that same hour and take a peer past the cap, which is the hole a plain
`reserved_at`-window count leaves. At `>= 20` the row parks `receipt_budget` and alerts —
with `autoclose=0`, so a rate-limit refusal takes no parent slot (step 6) and cannot
dead-end a parent. Because the reservation is the durable decision, a pending close
occupies a slot before its ack, the count survives a restart, and a burst cannot slip past
while completions are delayed. Recovery completions bypass the count; they are not new
decisions. A `RECONCILING` row keeps its parent slot indefinitely (step 6) and its budget
occupancy while it is open, which is bounded by the overdue alert and the human park, not
by a timer that would let the cap be exceeded after the fact.

Order inside the transaction: the parent index conflict is decided first (it is the
cheaper and more specific refusal), then the budget count. The guard, however, runs
before both, because it is step 7: a duplicate carrier whose guard also fails reports the
`receipt_guard_*` reason, and `receipt_duplicate_parent` is only for a row that passed the
guard. That precedence is deliberate — a guard failure is the more informative fact — and
case 17 asserts the duplicate path with a passing guard.

**Why the text carrier cannot smuggle a task.** In the marker arm the body must equal a
fixed JSON document byte-for-byte; in the literal arm one of two ASCII literals. One
extra byte — space, newline, punctuation, a verb, a URL, a homoglyph — fails equality and
parks. The literal carries at most one bit, and both values mean "close me". The other
fields cannot carry a task: `in_reply_to` must resolve to our own outbox row for the same
peer, and `content_type` must be empty in the literal arm. The close performs **no**
action: no brain call, no send, no memory write, no thread. A pre-arranged code in that
bit buys the sender nothing beyond a closed row.

**What a close means — an acknowledgement, not an answer.** The completion is written on the
**confirmation row**, never on the message it confirms, and D2 states what it therefore
asserts: the peer acknowledged receiving a message we sent. It asserts nothing about that
message's request. `outcome=done` is the protocol's only non-failed, non-rejected
completion code (§2.4), so the code stays and the meaning is carried explicitly as
`close_meaning=acknowledged` in the journal row and the `receipt_autoclose` event; a close
without that value is a defect `verify-receipts` reports, not a close.

- **A close changes nothing else.** The parent's outbox row is byte-identical after the
  close (case 1 asserts it), and no approval, task, thread or memory record is written. A
  confirmation of an instruction is not the instruction's completion; the parent's own
  state advances only by the peer's receipts, as today.
- **A one-word acknowledgement of an authorization question is not an authorization.**
  This is a rule, not a hope: no consumer may read `receipt_auto_closed` — or a
  `COMPLETED` confirmation row — as approval, consent or completion, and an authorization
  in this system is carried by an approval reference (§4.2), never inferred from a receipt.
- **Every read site is qualified, and they are enumerated** because a meaning that only
  half the readers see is worse than none: the journal row and the event carry
  `close_meaning`; `responder status --json` reports the counter as
  `autoclosed_acknowledged` rather than `autoclosed`; `verify-receipts` fails a close with
  a missing or different value; §3.6.6's watch reads `close_meaning`; the `receipt autoclose`
  alert repeats it in its text, so a reader of the alert is not left with `done`; and the
  peer's receipt carries the fixed detail `receipt_auto_closed`, which is the qualifier on the
  far side. The inbox projection keeps `state=COMPLETED` and gains no field — it is a row
  state, not a completion claim.
- **What remains open is the protocol, not the design.** A fourth completion code
  (`acknowledged`) would put the distinction in the message instead of the journal, and it
  needs the peer's parser and the outcome enum to change (§2.4, `local.go:772-774`) — a
  protocol addition outside D2. **Q10, owner: Captain.** Until it is decided, the rule above
  plus `close_meaning` is the contract, and the literal arm's grant (§3.6.2 step 3b) is the
  operator's acceptance of it for one peer at a time.

**Ambiguity is never resolved in the sender's favour.** A missing field, a wrong type, an
unrecognised mode, a parse error, a contradictory helper response: park.

#### 3.6.3 What the responder does, how it survives a crash, and when it waits

Local states: `ACKING` (decision made, not yet acked) → `ACKED` → `COMPLETING` →
`COMPLETED`; plus `RECONCILING`, entered in exactly two cases: the daemon's answer is
unavailable after an ack or complete was attempted, **or a recovery re-run cannot read an
input it has to read** (§3.6.7). The second case is why the state is defined in terms of
evidence rather than in terms of attempts: a row whose parent read times out has not been
acked, and parking it would dead-end the parent behind a permanent slot. `RECONCILING` is a
wait with an owner and an alert; it is never a park, and it never completes on unreadable
input.

1. **One transaction**: insert `ACKING`, `autoclose=1`, `carrier`, `carrier_value`,
   `close_meaning='acknowledged'`, `audited=0`, `reason='receipt_auto_closed'`,
   `thread=<in_reply_to>`, `parent_msg_id`, `guard_rule`, `claim`, `reserved_at`,
   `last_attempt_at=NULL`, the budget reservation and an `audit_intent` row. `admitted=0`, so
   the answerer never picks the row (`work()` selects `admitted=1`,
   `a2a_responder.py:583-593`). `close_meaning` is written **here**, with the decision, and
   carried by the intent: every later completion path (the normal one, `TAKEN`+`OK`,
   `ALREADY_COMPLETED`, the reversal) preserves the row's value rather than re-deriving it,
   so a legitimate close cannot end up with `close_meaning_missing`.
2. `ack` with the stored claim. `ack()` branches on `autoclose` **before** today's
   `not admitted -> rejected` rule, so the row becomes `ACKED` and `wake` is not set.
3. `complete` with outcome `done` and `--text receipt_auto_closed`.
4. on `COMPLETED` — the terminal transition, not before — **durably** write the
   `receipt_autoclose` event (flushed and synced before the flag), then set `audited=1`.
   The `audit_intent` row is authoritative **only for a row that reached `COMPLETED`**:
   `maintenance()` re-exports an intent whose row is `COMPLETED` and has no event, and also
   rows with `audited=0` whose intent has none. An intent whose row never completed is not
   exported — an event claiming a close that did not happen is worse than a missing one.
   The guarantee is **one logical event per closed `msg_id`**; raw lines may repeat and the
   reader de-duplicates.

**Recovery reads the inbox row, and never exposes a claim.** `ack --claim-only` cannot
answer "did my ack commit": on an AVAILABLE row it returns the same `NOT_FOUND` code a
missing, receipt-kind or rejected row returns (`takeClaim`, `local.go:697-700`;
`findInbox`, `local.go:665-668`). But the claim itself must **not** be projected: it is the
capability that authorises `complete` (`local.go:708-714`), and the inbox view is readable by
MCP clients (§2.3), so publishing `taken_claim` would let any local reader finish a row the
responder holds, with its own outcome and detail. Recovery therefore combines two
authenticated reads and needs no new field:

1. **the inbox row** (`state`, presence) — already projected (`opview/inbox.go:20-29`);
2. **`ack --claim-id <ours> --claim-only`**, called **only when the row reads `TAKEN`**,
   to learn ownership: `OK` means our claim, `CONFLICT` means another's, and anything else
   is unreadable.

| Inbox read | Then | Result |
|---|---|---|
| row present, `state=AVAILABLE` | nothing further | after the age gate, re-run the ladder (§3.6.7), then ack+complete or park with the check's own reason (`receipt_autoclose_off`/`_policy`, `receipt_link_unverified`, `receipt_guard_*`), or wait if the re-read failed |
| row present, `state=TAKEN` | claim-only → `OK` | a processed receipt is out: complete, flag irrelevant |
| row present, `state=TAKEN` | claim-only → `CONFLICT` | park `receipt_claim_conflict` and alert |
| row present, `state=DONE` | retry `complete` under our claim | `ALREADY_COMPLETED` with `done` **and** `receipt_auto_closed` → `COMPLETED`; anything else → `RECONCILING` |
| row present, `state=EXPIRED`/`CANCELLED` | — | `RECONCILING` (Q9), alert |
| row absent, hidden as `rejected`, or a field missing/mistyped/unknown | — | `RECONCILING` (Q9), alert — never a park on unreadable input |

`TAKEN` is not a guess: the daemon writes the processed receipt in the same durable
transaction as the state change (`commitReceipt`, `local.go:735-750`), so "TAKEN" and
"the peer is owed a receipt that exists" are one fact, not two. A test asserts that the
close never runs on a row whose receipt enqueue did not commit.

**No field is trusted without its type.** A missing `state`, an unknown state, a state of
the wrong type, or a claim-only answer that is neither `OK` nor `CONFLICT` all go to
`RECONCILING`; `receipt_claim_conflict` is used only on a well-typed, positively foreign
claim. The same rule governs the `DONE` row: a foreign completion with a matching detail
is not ours, and only the claim-authenticated `complete` call can say otherwise.

**Live calls, not just recovery.** An `ack` or `complete` made in the normal flow has its
own mapping, so a stranded row cannot hide between the two paths:

| Live result | Meaning | Action |
|---|---|---|
| `ack` 200 / `complete` 200 | committed | advance the local state |
| `ack` `CONFLICT` (taken by another) | foreign | park `receipt_claim_conflict` |
| `ack` `NOT_FOUND` | cannot tell available from gone | `RECONCILING` |
| `complete` `ALREADY_COMPLETED` | ours if the claim matches, proven by the call | `COMPLETED` only with `done`/`receipt_auto_closed` |
| any 4xx other than the above | refused | `RECONCILING` if an ack may have committed, else park the applicable reason |
| 5xx, timeout, connection error | unknown | `RECONCILING` |

**Two guards against the race.** Every transition is a compare-and-swap, so a late result
cannot overwrite a decision already made; and recovery touches a row only after an **age
gate** of twice the ack timeout plus 30 s, measured on a monotonic clock from the row's
`last_attempt_at` (or from `reserved_at` when no ack or complete was ever attempted), so it
does not start while the original call can still be running. The gate is checked on **every**
pass that would ack or complete, including a `RECONCILING` row re-probed several cycles
later: finding the row `AVAILABLE` is not by itself permission to ack, it is permission to
re-run the ladder once the gate has elapsed. The gate bounds the client's view; it
cannot bound the daemon's handler, so a **park** gets one more read after a further margin:
if that read shows `TAKEN` with our claim, the row moves `PARKED → ACKED` by CAS and
completes, with an audit event recording the reversal. A park is therefore never the last
word on a row whose ack landed late — which is what case 14(h) asserts, as an end state and
not as an alert. **Unless a human has released the parent**: the reversal runs only while
`slot_released=0`, because a release is a decision taken with a fresh read in hand, and a
margin re-read is not a stronger fact. A reversal that is refused because the slot was
released writes its own audit event naming the refusal, so the late ack is recorded rather
than silently dropped.

**The reversal's outcome is defined in every case, because the slot is the row's own.** The
reversal is a state change on the holder, not a second insert, so it cannot lose a race for
the parent slot: the slot was taken when the decision was written and no park released it
(step 6). Three outcomes and no fourth: the CAS wins and the row completes; the CAS loses
because a later read already moved the row, and the alert names the row and the state it
found; the read itself is unreadable, and the row stays `RECONCILING` for the next pass.
There is no "parent taken" branch to leave undefined, which was the defect in the predicate
this replaces.

`maintenance()` runs this table every cycle for rows in `RECONCILING`, and for rows in
`ACKING`, `ACKED`, `COMPLETING` or `COMPLETED` with `audited=0` whose last transition is
older than the gate — a stranded row must have an owner, or it is neither a park nor a
close. Two operator verbs, and they do different things:
`responder reconcile --msg-id <id> --park <fixed reason>` settles a row that will never
resolve (Q9 condition) — a human decision, from `RECONCILING` by CAS, its reason one of
`receipt_park_manual` or a ladder reason, writing an audit event carrying the last evidence
read; it does **not** free the parent slot, so parking an ambiguous close cannot open the
parent to a second carrier. `responder reconcile --release-parent <parent_msg_id>` is the
separate act that frees a slot held by a `PARKED` row (§3.6.2 step 6), and it is refused for
a `COMPLETED` holder. Settling a row and re-opening its parent are two decisions and never
one verb.

Consequences, each asserted: no brain call (`wake` unset; `think()` runs only for `ACKED`
rows with `admitted=1`, `a2a_responder.py:395-397,500-512`); no reply body (only the
daemon's `kind: receipt` pair); no new thread (no `record`, no memory turn); no queue
budget (`admitted=0`; `depth()` counts `admitted=1`, `a2a_responder.py:556-558`); no loop
(a receipt is never receipted, `sync.go:615`).

Crash and ambiguity windows:

| Point | Recovery |
|---|---|
| after insert, before ack | inbox `AVAILABLE` after the gate → policy re-check → ack+complete, or park |
| after the daemon ack, before local `ACKED` | inbox `TAKEN` with our claim → complete regardless of the flag |
| after ack, before complete | complete; the outcome receipt is owed and idempotent |
| after daemon complete, before the local transition | `ALREADY_COMPLETED` with `done`/`receipt_auto_closed` → `COMPLETED`; otherwise `RECONCILING` |
| after `COMPLETED`, before the event | `maintenance()` re-exports from the intent |
| after the sync, before `audited=1` | re-export → duplicate raw line, one logical event |
| row expired, cancelled or hidden | `RECONCILING`, alert, re-probed each cycle |
| API down past the alert window | `RECONCILING` + `receipt reconcile overdue`, re-probed; resumes when the API answers |
| a late ack lands after a recovery decision | the CAS rejects the stale transition; the alert names the row |

#### 3.6.4 Ordering relative to the guard

Order inside `receive()`: dedupe → **the person branch** → for a non-human row S7 `scan` →
steps 1–5 (including 3b) → guard (step 7) → one transaction that enforces step 6 (the slot) then
step 8 (the budget) → step 9.

The person branch runs after dedupe and before the ladder, and it is decided on the
resolver's answer for the sending node and agent — the same reading of the roster the
responder already makes (`a2a_mem.py:52-75`) — never on a field of the message. One honest
qualification: the name it resolves is `from_agent`, which §3.6.1 shows is inside the signed
envelope but not authenticated, so a peer with a valid key can assert a human name and reach
the human path exactly as it can today. D2 neither widens nor narrows that. What the branch
does is make the human path the *only* alternative to the ladder, so a human marker cannot be
classified as a non-human receipt and parked: a person takes today's path unchanged, including
S7's human routing (§4.5) and the brain call for a marker, and never enters the ladder. Case 9
therefore holds by construction rather than by a veto list. D2 is an addendum for non-human
senders; the branch is what makes that sentence true in the code and not only in the title.

Step 6 is checked **after** the guard, not before it, because it is enforced by the same
insert as the budget; a duplicate whose guard fails therefore reports the guard reason. The
ladder table lists the checks, not the exact statement order, and §3.6.5's "first refusal"
refers to the ordered checks 1–5, 7.

**The licence is a DENY with rule `R2` or `R5`.** Exit 3 with a schema-valid
`{"verdict":"deny","rule":"R2"|"R5"}` licences the close. Everything else parks: exit 0 →
`receipt_guard_allow`; exit 3 + `ALLOW`, exit 0 + DENY, duplicate keys, a missing or
wrongly typed field, trailing garbage, a verdict/exit disagreement → `receipt_guard_unevaluable`
with a critical alert; exit 3 with any other rule → `receipt_guard_rule`; exit 2, a
missing helper or a timeout → `receipt_guard_unevaluable`. Strict parsing: one object,
unique keys, **no key other than `verdict` and `rule`**, `verdict` in `{allow, deny}` and
`rule` a non-empty string, nothing after the object. An unknown key is
`receipt_guard_unevaluable`, not an ignored field: the guard's contract is closed, and a
future guard that grows a field must land here first.

**The loop checks, answered instead of waved at.** The guard returns the first denying
rule, and R5 precedes R4, A5, R7, R6, A6 and R3, so a non-human sender always gets R2 or
R5 and the loop rules are never reached — today as well, where the row parks. D2 does not
rely on the guard for them: **replay** is bound to `msg_id` (dedupe) and to the parent
(step 6); **round cap and tripwire** cannot be advanced by a close (no turn, no send, no
thread); **budget** is step 8's reserved count. The "any other rule → park" branch guards
against a future reorder; it does not claim those rules run. Changing `a2a_mem.py` to
report every matching rule was considered and rejected: it alters an approved component
to learn what the close's structure already guarantees. R5 keeps its meaning: the sender
is non-human and nothing is answered.

#### 3.6.5 Explicitly not auto-closed

First refusal wins, in ladder order:

- a human sender: not a D2 candidate at all, and the person branch decides it before the
  ladder (§3.6.4) — it is listed here because a reader looking for the human case must find
  it stated, not inferred;
- a question, request, instruction or task: not a carrier → `non-human sender`; if the
  media type matches, the body is not the document → `receipt_shape_invalid`;
- a literal differing by one byte or case, or any other text → `non-human sender` (not a
  literal carrier); a literal from a declared pair with no literal grant →
  `receipt_carrier_not_granted`;
- an attachment, `payload_refs`, `kind=file`, a malformed `blobs` → `non-human sender`;
- an L3 reference, L3 outcome or L3 content type → `non-human sender`; a marker reply
  whose parent is L3 or of unknown class → `receipt_l3_parent`;
- any kind other than `msg.text`, including `receipt` → `non-human sender`;
- a media type that is not exactly the marker → `non-human sender`; a marker body with an
  extra key, whitespace or byte → `receipt_shape_invalid`;
- a missing, malformed, unknown, receipt-kind, wrong-peer, L3 or not-yet-accepted
  `in_reply_to`, or a parent in a state outside `ACCEPTED`/`PROCESSED`/`DONE` →
  `receipt_link_unverified` / `receipt_l3_parent`;
- a sender not rostered as an agent and not `operator`, or an undeclared pair →
  `receipt_sender_unverified`;
- guard `ALLOW`, an unexpected rule, an unusable verdict, an unknown guard key →
  `receipt_guard_*`;
- a parent whose slot this row does not own → `receipt_duplicate_parent` if the holder
  closed, `receipt_parent_held` if the holder is parked or waiting;
- the 21st reserved close to one peer in an hour → `receipt_budget`;
- a scanner refusal or L3 shape error on a non-human row → `scan_refused`; an unavailable
  scanner → `scan_unevaluable`; both with an empty body;
- another claim holding the row → `receipt_claim_conflict`;
- an exception inside steps 1–5 or 3b → `receipt_classify_error`;
- an in-flight decision parked by a rollback restart → `receipt_autoclose_off`; by a
  narrowed policy → `receipt_autoclose_policy`;
- rows already PARKED — **no retroactive sweep** — and a node with the mode `off` behaves
  exactly as today (§1.2), with one exception stated in §4.5: the non-human scanner
  routing is mode-independent.

One rule is not a refusal but governs every close above and is repeated here so it cannot be
missed: **a receipt is never an answer.** A one-word acknowledgement of an instruction or an
authorization question closes its own confirmation row with `close_meaning=acknowledged`,
grants nothing, and completes nothing (§3.6.2, meaning paragraph).

#### 3.6.6 Audit, metrics, and the overnight watch

- journal: `COMPLETED`, `outcome=done`, `reason=receipt_auto_closed`, `autoclose=1`,
  `audited=1` after a synced export, plus `carrier`, `carrier_value` (`"ACK"`/`"RECEIPT"` for
  a literal, empty for a marker), `close_meaning=acknowledged`, `parent_msg_id`, `guard_rule`;
- event `receipt_autoclose`, exported from the durable intent and re-exported until it
  exists: `{msg_id, from, from_agent, kind, carrier, carrier_value, close_meaning,
  parent_msg_id, guard_rule}` — no body, no text, no excerpt. §4.6 lists the fields and the
  reason set. `parent_msg_id` is in the event on purpose: it is what lets the duplicate check
  survive the row being pruned;
- `responder status --json` gains **`autoclosed_acknowledged`** next to `parked`, `failed`,
  `rejected` (`a2a_responder.py:560-579`) — the name carries the meaning, because a counter
  called `autoclosed` is read as "finished" by anyone who has not read this document — and a
  **`verify_receipts` subcommand** that performs the local check below and exits non-zero on
  a mismatch. A check that lives only in a document cannot be run by the bench or by A11, so
  it is code: `responder verify-receipts --since <ts> --json` returns `{closed: [...],
  events: [...], missing_event: [...], orphan_event: [...], duplicate_parent: [...],
  close_meaning_missing: [...], reconcile: [...], pair_evidence: "unverified", since_inside_retention: bool}`.
  `duplicate_parent` is computed over **logical events** (`parent_msg_id`), not rows, so a
  purged first close is still caught as long as the event export is retained;
  `close_meaning_missing` lists any `COMPLETED` autoclose row or event whose value is absent
  **or is not `acknowledged`** — a wrong value is the same defect as a missing one;
  `orphan_event` means an event with no row that is **younger than the retention horizon**,
  because an event whose row was pruned after 24 h is an expected consequence of retention
  and not a mismatch; `since_inside_retention` is true when `--since` falls inside the 24 h
  pruning horizon, and in that mode the duplicate check reports "partial" rather than a
  clean pass — the gate runs the full form with no `--since`.

**Legitimate close vs stuck message:**

| Reading | Legitimate | Stuck or suspicious |
|---|---|---|
| state | `COMPLETED` | `PARKED`, `STUCK`, `RECONCILING` (waiting on evidence), ACTIVE past thresholds |
| meaning | `close_meaning=acknowledged` — the peer received it, nothing more | a `COMPLETED` close with no `close_meaning` or any other value (a defect, not a close) |
| reason | `receipt_auto_closed` | `non-human sender` (not recognised by the current mode), `scan_*`, or a `receipt_*` naming the failed step, including `receipt_parent_held` |
| audit | ≥ 1 logical event for that `msg_id` | none past the export window, or `audited=0` past it |
| correlation | event `msg_id` = closed row id; `parent_msg_id` = verified `in_reply_to`; one event per parent | an event with no row; a close with no event; **two events with one `parent_msg_id`** |
| outbox | no **non-receipt** row added by the close; the pair lands on the peer, addressed to the closed `msg_id` | a `msg.text`/draft/new thread on our side |
| parent | its own outbox state unchanged by the close | any parent state written by a close |
| receipt pair | asserted in the bench against the closed `msg_id`; `pair_evidence` is `unverified` on the node unless a peer read is configured | — |

Three facts the watch must not get wrong. The pair acknowledges the **closed message**, not
the older parent (two carriers could share a parent if the slot were ever released, so the
parent is not a key); the pair lives on the peer, so this node can prove the journal↔event
set locally and can only report pair evidence as `unverified` without a peer read; and
**`outcome=done` is not the meaning** — the close says the peer acknowledged the message, so
the watch reads `close_meaning` for that question, and the state and audit rows for their own
questions; no single row of the table is sufficient on its own. The row also never moves its
parent: the parent's own state is the peer's receipts and stays untouched (§3.6.2).

`verify-receipts` does the local half — set equality of closed `msg_id`s (older than five
minutes) and logical event `msg_id`s, the `duplicate_parent` and `close_meaning_missing`
checks, plus `RECONCILING` age — and names `pair_evidence=unverified` rather than
implying a check it did not run. A missing pair is therefore a bench assertion (case 22),
not a claim the watchdog makes.

Alerts, each a fixed name with a fixed trigger:

| Alert | Trigger | Cadence |
|---|---|---|
| `receipt autoclose` | a close completed | per close |
| `receipt guard unevaluable` | critical: an unusable guard verdict | per row, de-duplicated per hour |
| `receipt autoclose mismatch` | `verify-receipts` finds a missing, orphan or duplicate-parent event, or a close whose `close_meaning` is missing **or wrong** | per run |
| `receipt reconcile` | a row entered `RECONCILING` | per row |
| `receipt reconcile overdue` | a `RECONCILING` row older than 24 h | **re-fires every 6 h** until it resolves or a human parks it |
| `receipt parent held` | a `PARKED` or waiting holder has occupied its parent slot for more than 60 min | **re-fires every 6 h** until the row settles or a human releases the parent (§3.6.2 step 6) |
| `receipt claim conflict` | another claim holds a row we decided to close | per row |
| `receipt budget` | the 21st reserved close to one peer in an hour | per row |
| `receipt classify error` | an exception after the carrier matched | per row |
| `scan refused` / `scan unevaluable` | the S7 scanner refused or could not run | per row (S7's own alerts) |
| `receipt mode` | an unrecognised `A2A_RECEIPT_AUTOCLOSE` value | once per process |
| `receipt agent nodes` | `A2A_AGENT_NODES` refused at load (unknown key, bad grant) | once per process |

Caps: step 6 (one close per parent) and step 8 (20 per peer per hour). The list is
explicit because revision 15's "four alerts" did not survive the recovery state, and a
watchdog built from a count would have missed three of these.

#### 3.6.7 Rollback

- **Kill switch:** `A2A_RECEIPT_AUTOCLOSE=off`, read at start-up. No live reload
  (`a2a_responder.py:30-63`); rollback is a restart, which is §5's documented responder
  rollback. An environment variable cannot change inside a running process.
- **Safe default:** unset means the mode Q8 selects (`marker`). Unrecognised,
  empty-after-trim or unreadable means `off`, with one start-up alert per process naming
  the value class and never the value (`a2a_responder.py:57-63` is why a typo must not
  take the responder offline).
- **Cutoff is the daemon ack, proven affirmatively from the inbox row**, and a recovered
  pre-ack decision is **re-validated against the current policy, by re-running the ladder** —
  the rollback path is narrowing, and a decision made under a wider policy must not slip
  through under the narrower one. The re-run is possible because the ladder's body inputs
  are **constants**: the row stores its `carrier` and, for a literal, `carrier_value`
  (§3.6.6), so the bytes the scan and the shape check see are reconstructed from the row, not
  re-read from the inbox. What is re-run, and the reason each is re-readable:
  - **S7 scan** over the canonical carrier bytes — the scanner's rules are what change at a
    restart, and a rule added since the decision must be able to refuse it;
  - **body shape**, the `marker` document or the literal constant, byte for byte;
  - **identity, pair and the literal grant** (step 3b) — the map and the roster can both be
    narrowed by the restart;
  - **the link's time-varying half** — the parent's `state` against `ACCEPTED`/`PROCESSED`/
    `DONE`; its class is re-read too, and although the write-once rule says it cannot have
    changed, a pre-migration row may now be readable where it was not;
  - **the guard**, re-run for its licence; anything other than a schema-valid `deny` with
    `R2`/`R5` parks with its `receipt_guard_*` reason.
  Outcomes: every check passes and the mode is on → ack + complete (reusing the reservation
  and the slot); mode `off` → park `receipt_autoclose_off`; a policy input fails (carrier,
  pair, grant, roster) → park `receipt_autoclose_policy`; the parent no longer qualifies →
  park `receipt_link_unverified`; the guard refuses → its own reason.
- **The rule that decides between waiting and parking, stated once because it applies to
  every input: unavailable evidence waits, definite negative evidence parks.** A row that
  already holds a slot must not be parked because a helper was down, so:
  - parent status call errors, times out, answers more than one row, or answers something
    that is not one object → **`RECONCILING`**;
  - the guard helper is missing, exits 2, times out, or answers with a parse error →
    **`RECONCILING`** (it is the same unavailability that would give
    `receipt_guard_unevaluable` on the decision path, where no slot is held yet);
  - the scanner is missing, exits 2, or times out → **`RECONCILING`**;
  - and the definite answers park: guard exit 3 with a non-licensing rule → `receipt_guard_rule`,
    guard exit 0 → `receipt_guard_allow`, scanner refusal → `scan_refused`, parent state
    off the allow-list → `receipt_link_unverified`, **parent not found → `receipt_link_unverified`**
    (the status call answered; the row it names does not exist, which is a fact and not a
    read failure), body shape → `receipt_shape_invalid`.
  The distinction is the one the whole design rests on: a park is a statement about the
  message, and "the helper was restarting" is not a statement about the message.

- inbox `TAKEN` and a claim-only probe returns `OK` → a processed receipt is already out:
  complete regardless of the flag. Ownership is proof; re-validating after the fact would
  contradict a receipt the peer holds;
- inbox `TAKEN` and the probe returns `CONFLICT` → park `receipt_claim_conflict`;
- row absent, expired, cancelled, hidden as `rejected`, or the API down → `RECONCILING`
  (§3.6.3), never a park and never a completion.
- **Down-level safety.** `ACKING` rows carry `admitted=0`, and an older responder's `ack()`
  would apply its `not admitted -> rejected` rule and complete them as rejected, while
  `RECONCILING` is a state it does not know. A responder downgrade therefore requires
  draining `ACKING` and `RECONCILING` autoclose rows first (§5); the operator verb
  `reconcile --park` exists for the ones that cannot resolve.
- **Already closed:** terminal. Re-opening is a different decision, and they were no-ops.
- **Data:** additive columns, one new table for the intent, a partial unique index for
  step 6, and two nullable outbox fields (§3.6.9). The journal gains `autoclose` (default
  `0`), `carrier`, `carrier_value`, `close_meaning`, `parent_msg_id`, `guard_rule`,
  `reserved_at`, `last_attempt_at`, `audited` and `slot_released` (default `0`). Older binaries read the
  database; the migration is additive and the responder degrades to "unknown class" if the
  columns are absent — verified at implementation time, since the outbox is read by the
  daemon too.

So a close never half-lands: before the daemon ack it parks or waits; once ownership is
proven it completes; when proof is missing it waits in an alerted state; the budget slot
is reserved with the decision; the audit event is re-exported until it exists.

#### 3.6.8 Tests — A11 matrix

Bench cases run on node B (§3.1) with the fake brain, a recording `a2a-mem` stub, a
recording recorder, a peer-side recorder, an injectable clock and an injectable kill
point at each transition. S8 must supply the clock and kill-point injection; §3.6.9 says
so. "No brain" means zero calls. Every case names its mode and its own expected result.
Every park asserts zero **new** ack and zero **new** complete — a recovery read is not an
ack, and effects that happened before a fault are recorded, not asserted away.

| # | Case | Mode | Expected |
|---|---|---|---|
| 1 | agent peer, declared pair, marker + exact document, parent `ACCEPTED`, same peer | `marker` | COMPLETED `done` `receipt_auto_closed`, `close_meaning=acknowledged`, carrier `marker`, one logical event, brain 0, one pair on the closed `msg_id`, no non-receipt outbox row, no memory turn, **parent outbox row byte-identical and no approval record**; peer quiescent after a settle window |
| 1b | same row | `marker+literal` | identical close, carrier `marker`, no literal grant needed |
| 1c | same row, mode **unset** | unset | identical close: the marker closes under either default |
| 1d | empty-type body `ACK`, declared pair | **`marker`** (explicit) | `non-human sender` — the literal arm is off, so an untyped ack is not a carrier |
| 1e | empty-type body `ACK`, declared pair **with** a literal grant | **`marker+literal`** (explicit) | CLOSED, carrier `literal`, `carrier_value=ACK`, `close_meaning=acknowledged` |
| 1f | empty-type body `ACK`, declared pair **without** a literal grant | **`marker+literal`** (explicit) | `receipt_carrier_not_granted`; zero ack, zero complete; the watch reports it apart from `receipt_sender_unverified` |
| 2 | marker content type, body variants: extra key, whitespace, trailing newline, key order, valid prefix + extra, empty body | `marker` | each `receipt_shape_invalid` |
| 3 | media-type variants: `; charset=utf-8`, `Application/...`, trailing space, `text/plain`, empty type | `marker` | each `non-human sender` |
| 4 | `ACK`, `RECEIPT`; `ack`, `ACK `, `ACK.`, `ACK please`, `received`, a sentence; marker type + body `ACK` | `marker+literal` | first two CLOSE (carrier `literal`) with a granted pair; the rest `non-human sender`; marker+`ACK` → `receipt_shape_invalid` |
| 5 | link: no `in_reply_to`, bad grammar, unknown id, receipt-kind parent, other-peer parent, `QUEUED`/`WAITING_PATH`/`IN_FLIGHT`/`UNPROCESSED`/`FAILED_UNDELIVERED`/**`FAILED_OUTCOME`/`REJECTED`/`BLOB_WAITING`**, unknown state, status error/timeout/malformed, multi-row answer, **missing** `content_type`/`content_type_known`, wrong-typed `content_type`, wrong-typed `content_type_known` (string `"true"`) | `marker` | `receipt_link_unverified` for every row |
| 5b | parent `content_type_known=false` | `marker` | `receipt_l3_parent` |
| 6 | each of the **six** states a parent can be seeded into that the ladder names: `ACCEPTED`, `PROCESSED`, `DONE` through the daemon; `FAILED_OUTCOME`, `REJECTED`, `BLOB_WAITING` **by store seed** if the daemon cannot produce them on a `msg.text` outbox row (a fixture that cannot be produced is seeded, never dropped) | `marker` | three closes and three parks (`receipt_link_unverified`); the list is fixed here, and re-adding a state is a design change (§3.6.2 step 5), not a test adjustment |
| 7 | undeclared pair; declared `operator` pair (**marker**); roster overlap with a declared pair (**marker**); empty map (valid, grants nothing); map with an empty name; a `literal` grant for a name absent from `agents`; an unknown key in the entry | `marker` / `marker+literal` | first `receipt_sender_unverified`; `operator` and the overlap CLOSE with the marker carrier; the empty map parks `receipt_sender_unverified` and is **not** refused at load (an empty map is the shipped state); empty name, bad grant and unknown key are refused at load with `receipt agent nodes`, and every row then parks `receipt_sender_unverified` |
| 8 | roster file unreadable | `marker` | no poll, no decision, no park; alert; row stays AVAILABLE |
| 9 | human question; human marker; human pure acknowledgement (scanner exit 4) | `marker` | the person branch takes all three: unchanged path, brain called for the question and the marker, **zero** brain calls for the exit-4 acknowledgement, which is acked and DONE as §4.5 says; no `autoclose` row at all, so no `receipt_*` reason can appear on a human row |
| 10 | non-human candidate: scan exit 2, missing, timeout, exit 1, exit 3, L3 shape error, **exit 4 with the mode on and an ordinary body** | `marker` | `scan_unevaluable` ×4, `scan_refused` ×2; all PARKED, empty body, zero ack, zero complete, audit and alert preserved; the exit-4 row is not a refusal and not a carrier, so it parks `non-human sender` with zero ack — the human exit-4 path is case 9 and the two must not be conflated |
| 11 | guard: exit 2, missing, timeout, malformed, duplicate keys, missing `rule`, `rule` numeric, **an unknown key**, trailing garbage, exit 0, exit 0+DENY, exit 3+ALLOW, exit 3 with `R4`/`A5`/`R7`/`R6`/`R3` | `marker` | `receipt_guard_unevaluable` for unusable/contradictory/unknown-key, `receipt_guard_allow` for exit 0, `receipt_guard_rule` for loop rules; zero ack, zero complete |
| 12 | **real** `a2a-mem` guard, pinned expectations: agent + marker document → exit 3, rule `R5`, **close expected**; agent + literal `ACK` from a **granted** pair → exit 3, rule `R2` **or** `R5`, **close expected**; `operator` + marker → **close expected**. The marker fixtures' parent is an informational message | `marker` / `marker+literal` | a park in any of the three is a **FAIL** and a design finding, recorded as such — a park is never counted as a pass. Without the grant the literal fixture parks `receipt_carrier_not_granted` by rule, which is case 1f, not this case |
| 12b | **same reply, different parent**: the parent asks the peer for an authorization, and the reply is an exact acknowledgement — once as a literal `ACK` from a granted pair, once as the marker document from a declared pair | `marker+literal` / `marker` | both CLOSE with `close_meaning=acknowledged`; **zero approval records**, zero brain calls, the parent outbox row byte-identical, and the audit event carrying no verdict or approval language; a close that records approval, or a parent state change, is a **FAIL**. The marker arm needs no grant, so it is the arm that most needs this fixture |
| 13 | crash windows: six transitions + lost append after the flag | `marker` | one COMPLETED, one pair, one logical event, brain 0; the lost append is re-exported by `maintenance()` |
| 14 | recovery: (a) ack landed, local `ACKED` lost; (b) `ALREADY_COMPLETED` with `done`/`receipt_auto_closed`; (c) `ALREADY_COMPLETED` with `rejected`; (d) claim-only `CONFLICT`; (e) row expired; (f) row hidden as `rejected`; (g) the operator verb; (h) a late ack landing after a pre-ack park | `marker` | (a) COMPLETED; (b) COMPLETED; (c) RECONCILING + alert; (d) `receipt_claim_conflict` + alert; (e,f) RECONCILING + alert, no new ack/complete; (g) PARKED with the audit event and the fixed reason, and the parent slot **still held**; (h) **end state COMPLETED**, not PARKED: the post-park read sees our `TAKEN`, the reversal is audited, and a second carrier issued during the margin is refused by the slot, so the reversal cannot lose a race |
| 15 | overdue: a `RECONCILING` row with the clock advanced 25 h | `marker` | `receipt reconcile overdue` fires, re-fires on the documented cadence, `responder status` shows the row, `verify-receipts` exits non-zero with the row in `reconcile` |
| 16 | replay: same `msg_id` ×3; signed wrapper ×3 | `marker` | one close, one event, one pair, brain 0 |
| 17 | parent slot, one expectation per fixture: (i) a second carrier **concurrent** with an `ACKING` holder; (ii) **after the first closed**; (iii) **after the holder parked**; (iv) **after `reconcile --release-parent`** (which requires a fresh read and makes the holder terminal); (v) a **pruned `COMPLETED` holder** and a later second close | `marker` | (i) `receipt_parent_held` — the holder has not closed yet, so no close is proven; (ii) `receipt_duplicate_parent`; (iii) `receipt_parent_held`; (iv) the second **closes**, and `verify-receipts` stays clean because the released holder never wrote an event — a `duplicate_parent` here would be a defect; (v) the second closes and `verify-receipts` reports `duplicate_parent` from the two events, which is the only fixture where two closes for one parent can exist |
| 18 | mode `off`: an unrecognised mode value; a receipt-shaped row; a non-human row at scan exit 3; exit 2; exit 4 | `off` | today's behaviour for receipt-shaped rows; one start-up alert for the unknown value, once; the exit-3 and exit-2 non-human rows **park** (`scan_refused`, `scan_unevaluable`, empty body) because the scan routing is mode-independent; the exit-4 non-human row gets **no ack** and parks `non-human sender`, because the ladder does not run with the mode off |
| 19 | rollback, one expectation per input: `ACKING`+`AVAILABLE` with `off`; `ACKING`+our `TAKEN` with `off`; mode narrowed `marker+literal`→`marker`; pair removed; **literal grant revoked**; **parent state now `REJECTED`**; **parent not found**; **parent read fails**; **guard exit 2 / missing / timeout**; **guard `ALLOW`**; **scanner unavailable**; **a scan rule added by the restart now refuses the carrier**; then a waiting row retried after the gate | both | `off` → `receipt_autoclose_off`; `TAKEN` → COMPLETED; narrowed mode → `_policy`; pair removed → `_policy`; grant revoked → `_policy`; parent `REJECTED` → `receipt_link_unverified`; parent not found → `receipt_link_unverified`; parent read fails → **`RECONCILING`**; guard exit 2 / missing / timeout → **`RECONCILING`** each; guard `ALLOW` → `receipt_guard_allow`; scanner unavailable → **`RECONCILING`**; scan rule refuses → `scan_refused`; and a retried `RECONCILING` row does **not** ack before the age gate, then completes once the input answers |
| 20 | budget: 21 reserved closes to peer P (distinct parents), completions delayed, restart mid-run; a second peer Q closing concurrently; a P row in `RECONCILING` **that completes after 70 minutes**; a budget refusal | `marker` | P: 20 counted (an open `RECONCILING` row included; a row that completes after 70 min still counted inside its own hour, so the cap cannot be exceeded after the fact), 21st `receipt_budget` with `autoclose=0` and **no parent slot taken**; Q unaffected by P's count; the reconciling row still occupies its slot |
| 21 | vetoes: marker + `payload_refs` → `blobs`; marker + `kind=file`; a **well-formed** L3-typed row injected; a marker reply whose parent is L3; parent row written before the migration | `marker` | first two `non-human sender`; L3 row `non-human sender`; L3 parent `receipt_l3_parent`; pre-migration parent `receipt_l3_parent` |
| 22 | watch fixtures: one event deleted; one close with no `close_meaning`; a JSON event with a different `close_meaning`; two logical events with one `parent_msg_id` (the second created after the first row was pruned at the horizon); **a legitimate single event whose row was pruned after the horizon**; an event with no row younger than the horizon; one pair missing; `--since` inside the 24 h retention horizon | `marker` | `verify-receipts` exits non-zero naming the `msg_id` with no event and listing `close_meaning_missing` (absent **and** wrong value), `duplicate_parent`, `orphan_event` (only the young one) and `since_inside_retention=true` with the duplicate check reported as partial; the pruned-after-horizon event is **not** an orphan and the legitimate pruned close does not fail the run; `pair_evidence=unverified`; the missing pair is asserted by the peer recorder |
| 23 | Go: receipt ingest; status projection for a sent row; a pre-migration row; an S1-promoted reply; the inbox projection | — | no inbox row, outbox advances, no receipt emitted; both class fields always present; pre-migration `known=false`; **stored class equals the wire class for the promoted reply**; **no claim value appears anywhere in the projection** |

A11's PASS is every bench case 1–22 including their sub-cases — **every variant named in a
row is its own fixture**, so the table is the inventory and no fixture count is quoted to
drift — **plus** the Go case 23, each with its own expected result. Cases 12, 12b, 14(h) and
17 are the four that can fail in a way that looks like success, which is why each states what
a failure looks like.

#### 3.6.9 Slice and dependency

- **Python:** `tools/responder/a2a_responder.py` (`receive`, `ack`, `maintenance`,
  `snapshot`, reconciliation, export, the `A2A_AGENT_NODES` loader and its closed schema),
  `tools/responder/a2a_responder_cli.py` (`autoclosed_acknowledged`, `verify-receipts` with
  `duplicate_parent`/`close_meaning_missing`/`since_inside_retention`,
  `reconcile --release-parent`), `tools/responder/test_a2a_responder.py`, bench cases under
  `tools/responder/bench/` (created by S8), `deploy/responder-watchdog.md`,
  `deploy/responder.env.example` (`A2A_RECEIPT_AUTOCLOSE`, `A2A_AGENT_NODES` in its new
  object form), this document.
- **Go:** `internal/store/store.go` (`OutRecord.ContentType`, `OutRecord.ContentTypeKnown`,
  one additive migration), the class write **where the envelope is built** in
  `internal/daemon/local.go` (after S1's classification and inheritance), its read in
  `GetOut`/`StatusOf`, `internal/localapi/localapi.go` (`Status` gains both class fields), tests in the store
  package, a daemon test for the promoted-reply equality, and an `opview` test that asserts
  **no claim value is ever projected** (the recovery design needs none, and a leaked claim
  would be a capability). If `a2a status --json` re-marshals the
  response, `internal/cli/commands.go` is touched as well — the same file S1 edits. The
  partial unique index of step 6 is **not** here: it belongs to the responder's own journal
  table, created by its migration, and it is Python's schema, not the Go store's.
- **Harness (S8) must supply** the injectable clock (the 24 h overdue alert) and a kill
  point at each transition (the six crash windows). Without them cases 13 and 15 cannot be
  written, so S8's injection work lands before S9b, not after.
- **S1 — now a semantic dependency, stated as one.** The stored class must be the wire
  class, and only S1's classifier knows that, so S9a merges **after S1** and the write
  sits at the envelope builder. Revision 14's "one shared line, no semantic dependency"
  was wrong: it would have stored the caller's input and reopened the fail-open.
- **S7 — real conflict, same function.** `receive()` gains the scan; `ack()`,
  `maintenance()` and the state machine gain branches. S7 lands first. **One behaviour
  change outside D2's own rows:** §4.5 now parks non-human scan refusals instead of
  completing them as `rejected`, which changes S7's tests 9–19 for non-human fixtures.
  That work is counted in §6.2a and listed in §6.3, and it is mode-independent by design:
  a scanner refusal is not a receipt decision, so a node with D2 `off` still gets the
  park. This narrows revision 11 where it was unsafe and is called out in §9.
- **S2, S4, S5, S6.** S2's `scan` is used by step 0, so D2 reads S2's output shape and
  cannot claim independence from it; the test file `test_a2a_responder.py` is shared with
  S2 and the gap tests (different functions, one implementer or an agreed order); S4's
  guard `--msg-id --json` contract is what step 7 pins, so any change there lands before
  S9a or S9a's parser is updated with it.
- **S8 — the harness owns the bench.** **S9a** = implementation, both migrations, unit
  tests and the Go case 23, after S1 and S7, in parallel with S3/S4. **S9b** = A11 cases
  1–22 with their sub-cases and the S8 harness, run in the gate bundle. S9a
  lands before S8's bench work; S8's clock and kill-point injection lands before S9b.

#### 3.6.10 Residual limits, stated

- **Default mode.** With `marker` (Q8), a peer that cannot set a content type still parks
  its confirmation — MCP cannot set one at all (§0.6). The default fixes the structural
  case; the `msg.text` class the watch saw needs the literal arm, which is opt-in **and**
  needs a per-pair grant, so turning the mode on is not enough on its own.
- **Meaning lives in the journal, not the message.** `outcome=done` stays on the row because
  the protocol has three completion codes, so a consumer that reads only the outcome sees a
  close it could mistake for completion. `close_meaning` and the enumerated read sites
  (§3.6.6) are the qualification, and a fourth code is **Q10**.
- **The slot is permanent until a human acts.** A parent whose holder parked stays held: the
  row is never pruned while it is unresolved, the aging alert fires at 60 minutes, and only
  `reconcile --release-parent` (with a fresh read) frees it. An automatic release is the
  failure mode the slot exists to prevent, so its absence is deliberate — and the price is
  that a parked holder also keeps its budget occupancy until it settles, which is visible on
  `responder status` and bounded by the same human verb.
- **A released holder is final.** Once the operator has released a parent, a late
  acknowledgement that would have reversed the park is refused and audited rather than
  completing. The human's fresh read is treated as the strongest evidence available; if it was
  wrong, the audit names it, and the cost is a close that did not happen rather than two.
- **The literal grant is a standing statement about a peer.** One grant covers every future
  parent that peer confirms, including one where a one-word ACK answers an authorization
  question. Nothing at runtime re-derives whether that reply was an answer; the protection is
  that the close grants and completes nothing (§3.6.2), and the grant is the operator
  accepting that for one peer at a time.
- **Deployment precondition.** `A2A_AGENT_NODES` ships empty and no pair is granted
  `literal`, so D2 closes nothing until the operator declares its pairs.
- **Node-level authority.** A declared pair lets that node close any message we sent it,
  not only messages sent to that agent; `to_agent` could tighten it later.
- **Guard masking.** The guard reports R2 or R5 for a non-human sender; D2 carries the
  loop guarantees with step 6 and step 8.
- **One bit** through the literal arm; the close performs no action.
- **Roster overlap** resolves to agent, and a declared pair is still required.
- **Delivery race.** A confirmation arriving before the peer's processed receipt sees
  `IN_FLIGHT` and parks `receipt_link_unverified`; nothing retries it (no retroactive
  sweep), so a legitimate confirmation can be lost to the race.
- **Pre-migration parents** have `known=false` and park `receipt_l3_parent` permanently.
- **Status-check transience.** A *parent* status read that fails on the decision path parks
  permanently; on the recovery path it waits in `RECONCILING` instead, because a park there
  would dead-end the parent behind a permanent slot. This is deliberate: the ladder is a
  decision path, and a decision path that retries on an unreadable input is a decision path
  that waits on a hostile sender's timing.
- **A purged holder.** Only a `COMPLETED` or released holder can be pruned, and only after
  24 h. A later carrier for the same parent may then insert, so the two-events-one-parent
  condition is possible in that one case; it is visible only in the event export, which is why
  `verify-receipts` checks events and why the gate runs the full form. An unresolved holder is
  never pruned, so the case cannot arise while the ambiguity is live.
- **A scanner rule added later** is not applied retroactively to rows already decided; the
  recovery path re-scans its own row, but a completed close is not reopened.
- **Outage.** A daemon outage delays reconciliation and export; the row waits in
  `RECONCILING` with alerts, and the evidence to resolve it is preserved. The Q9 population
  is wider than pruning: the inbox TTL is 20 hours and the overdue alert is 24, so any
  ambiguity that outlives the TTL lands in the same place.
- **Pair evidence** is only visible on the peer; this node reports `unverified`.
- **Trust in the local daemon.** The parent check trusts the local outbox read; a
  compromised daemon is out of scope, as in §4.8.

---
## 4. ARCH-342: L3 reference-only enforcement

### 4.1 Boundary recap (normative)

A2A may carry a request id, purpose, operation, a reference, a content hash, and an
approval id + status. It may not carry raw L3 values, credentials, documents,
inline attachments, a blob copy, or an L3-derived conclusion in memory/journal
unless the owner classified it non-L3 (`a2a-data-boundary.md`).

### 4.2 Representation: a constrained reference document

The marker lives in the payload (an envelope field would break old peers, §0.2):

- `content_type: application/vnd.a2a.l3-ref+json` for a reference request
- `content_type: application/vnd.a2a.l3-outcome+json` for a reply in an L3 thread,
  body `{"schema":"a2a.l3-outcome/1","request_id":...,"outcome":...}`; it carries
  no `ref`, no `sha256`, no prose
- body: canonical JSON (RFC 8785 JCS), with exactly these keys — **every key is
  required except `sha256`, which may be omitted**; a missing required key, a
  present-but-invalid key and an unknown key are all refused, never defaulted or
  ignored

```json
{
  "schema": "a2a.l3-ref/1",
  "request_id": "ARCH-342",
  "operation": "read",
  "purpose": "retention_check",
  "ref": "vault://keeper/items/01J8Z3K4T9",
  "sha256": "9f2c000000000000000000000000000000000000000000000000000000000000",
  "approval": {"id": "APR-77", "status": "pending"}
}
```

| Field | Rule |
|---|---|
| `schema` | exactly `a2a.l3-ref/1` |
| `request_id` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` |
| `operation` | `read\|update\|delete\|export` |
| `purpose` | must be **in the operator's purpose allow-list**; each entry matches `^[a-z][a-z0-9_.-]{0,63}$` |
| `ref` | `^vault://[a-z0-9-]{1,32}/items/[A-Za-z0-9_-]{1,64}$` |
| `sha256` | optional; when present `^[0-9a-f]{64}$` (no prefix); omitted is valid, empty string is not |
| `approval` | required object with exactly the two keys below; `id` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; `status` in `pending\|approved\|denied\|expired` |
| other keys | refused; the validator never defaults, trims or ignores a member |

Outcome document (`application/vnd.a2a.l3-outcome+json`, a reply in an L3 thread):

| Field | Rule |
|---|---|
| `schema` | exactly `a2a.l3-outcome/1` |
| `request_id` | same rule as above |
| `outcome` | `done\|ref_unavailable\|approval_pending\|approval_denied\|out_of_scope` |
| other keys | refused |

All three keys are required and none is optional; a missing key or an unknown key
is `L3_PAYLOAD_FORBIDDEN` on send and on receive, with no default filled in.

The outcome vocabulary is lowercase on the wire, in the outcome document, in the
completion `text` and in the `rejected` reason codes; there is one enum, not two.

Additional send-side constraints for effective-L3 traffic:
- `idem` and `corr`, if present, must match the same identifier pattern; a random
  64-char value is refused only if it looks like a known secret shape (§4.5's
  scanner), which is a mitigation, not a proof.
- every string field is passed through the secret-shape scanner before acceptance
  and on receipt.
- there is **no prose field**; `purpose` is a code from the allow-list, not free
  text.

The send-side scanner is Go (`internal/l3scan`) and the receive-side scanner is
Python (`a2a-mem scan`). They read one pattern file, `internal/l3scan/patterns.json`,
and one shared fixture corpus is run against both, so the two cannot drift and test
3 cannot pass in Go while the responder misses the same shape.

**Honest limit (round 2):** an identifier grammar still admits a 32–64 character
random string. Shape checks and the secret scanner catch known key shapes; they
cannot prove a syntactically valid id is semantically a reference. The boundary is
therefore "L3 values must not be placed in reference fields" enforced by
(a) constrained shape, (b) secret-shape scanning, (c) audit, and (d) the operator's
purpose allow-list — not a content classifier. The residual is named in §4.8; the
only complete fix is vault-issued handles with a signature the receiver can check,
which is post-gate work.

Why the content type is wire-compatible: `ContentType` is an opaque string
validated for length (`sync.go:348-350`) and surfaced in inbox rows
(`localapi.go:223`). Old peers decode it. That does not make an old **responder**
safe: it will answer the reference as text. Hence the receiver allow-list (§4.3).

Why not `kind: "l3"`: the kind enum is closed and validated on send
(`local.go:363-365`); a new kind is the same break as a new field.

### 4.3 Send path: classification, allow-list, codes, replies

New codes:
- **`L3_PAYLOAD_FORBIDDEN`**: the declared L3 payload is not a valid reference
  (inline text, attachment, blob refs, a missing or unknown key, bad field, or a
  reply body that is not an allowed outcome).
- **`L3_RECEIVER_UNVERIFIED`**: the target is not on `A2A_L3_RECEIVERS` (node ids,
  local config, default empty). The name is accurate: it states that this node has
  no evidence the receiver understands references; it is an operator assertion, not
  a remote attestation, and §4.8 says so.

`apiSend` (`local.go:348`) is the single choke point:

1. Classify: `DataClass` ∈ `""|"L0"|"L1"|"L2"|"L3"`; anything else `BAD_REQUEST`.
   Content type parsed with `mime.ParseMediaType`; variants refused, not normalised.
2. Effective L3 = `DataClass=="L3"` **or** marker media type **or** the message is
   a reply (`in_reply_to`) whose parent row is L3. The parent lookup is by `msg_id`
   across **both** local stores: the inbox row (a reply to a message this node
   received) and the outbox row (a follow-up to a message this node sent). A
   sender-side follow-up whose parent it wrote itself must inherit L3 too;
   consulting the inbox alone is how such a reply would silently drop out of the L3
   thread. If neither store holds the row, the parent's class is unknown and the
   send is refused with `BAD_REQUEST`, nothing queued — an unknown parent is not
   evidence of a non-L3 thread. A reply cannot escape the class of its thread
   (round 2).
3. L3 payload branches on role:
   - **reference**: no attach/attach_data, no `kind=file`, no blob refs, no
     broadcast (single `to`), body matches the ref document in §4.2, purpose in the
     allow-list.
   - **outcome reply** in an L3 thread: body is the outcome document (§4.2), no
     `ref`, no attach, no prose; `text` is not accepted on the wire at all.
   - **completion** (non-`rejected`): `text` is an outcome code (§4.3 below);
     `rejected` follows its own branch.
   The reference rule is not applied to an outcome reply; they are distinct types.
   Any mismatch is `L3_PAYLOAD_FORBIDDEN`.
4. Receiver: `to` in `A2A_L3_RECEIVERS`, else `L3_RECEIVER_UNVERIFIED`, nothing
   queued.
5. Accept: force the branch's marker type, audit `l3_reference_accepted` or
   `l3_answer_sent` (§4.6), no body, no digest.
6. Refuse: audit with a fixed reason enum and no body-derived fields; no digest, no
   echoed input.

Completion: `apiComplete` checks the inbound row's `ContentType`; for a marker row
`text` must be one of `done|ref_unavailable|approval_pending|approval_denied|out_of_scope`, else
`L3_PAYLOAD_FORBIDDEN`. `outcome: rejected` is a separate branch: empty text or a
fixed reason code (§2.6), allowed with or without a prior authorisation, including
when the reference was refused before any outcome could exist. Free prose is refused
on every branch.

Reply body: for an L3 thread, `a2a_send` carries the outcome document (the `ref`
argument holds either document, keyed by `schema`) and never prose; the responder
renders the pointer-only sentence locally from the code. Receive validates the
outcome document and audits it, so the free-text path is closed at send and at
completion.

HTTP 422; CLI exit **8 `POLICY_REFUSED`** for **both** L3 codes —
`L3_PAYLOAD_FORBIDDEN` and `L3_RECEIVER_UNVERIFIED`. There is no fallback: exit 1
is not an alternative branch, and no adapter is required to read stderr to tell a
policy refusal from a generic error (Q2, decided). The SPEC exit-code table gains
the row as part of this ticket (§6.3), because adapters branch on the number.

### 4.4 Blob path

- L3 + any attachment refused before read/write.
- `a2a blob put` gains `--data-class` and refuses L3. An unclassified upload can
  still carry an L3 document; the control is the vault-side hash procedure and the
  documented rule that the blob store is not an L3 store. Named in §4.8, with a
  post-gate owner.
- Receive: an L3 marker with `payload_refs` is quarantined by the responder
  (`rejected`, audit), before the consumer fetches anything. The transport may have
  fetched to deliver; send-side refusal is the control, receive is the backstop.

### 4.5 Responder hygiene

**`scan` subcommand (new).** `a2a-mem scan --text-file -` reads stdin and returns
0 clean, 3 secret shape, 4 pure acknowledgement, 2 unreadable. The two hits are
distinct: an acknowledgement is ordinary traffic that needs no answer, not a
security refusal. **Precedence: 3 beats 4.** The secret-shape test runs first, so a
body that both matches a secret shape and reads as an acknowledgement returns 3 —
the text is not journaled, not prompted and not answered. An acknowledgement is
recognised only after the secret check has passed, and exit 2 (unreadable) is never
reported as 4. `guard` keeps its thread rules and calls the same scanner
internally.

These 0/2/3/4/6 codes are `a2a-mem`'s own and are internal to the helper; they are
not the CLI exit table, where 4 means "unknown peer" and 8 is `POLICY_REFUSED`
(§4.3). The two number spaces are never mixed in one process.

**Inbound scan before any write.** `receive()` runs `scan` on the inbound text
before the journal insert, for every message.
- exit 3 (this also covers a body that is an acknowledgement *and* a secret shape,
  because 3 wins): no body stored, no prompt, audit `inbound_secret_refused`,
  complete `rejected` with **empty text** (the reason is the audit event, not a wire
  string), alert;
- exit 3 **for a non-human sender**, and an L3 shape error on a non-human row, are
  **not** completed: the row is journalled `PARKED`, reason `scan_refused`, empty
  body, no ack, no complete, with the same audit event and alert. A refusal is still a
  terminal state on the wire, and D2 only ever completes through the receipt route
  (§3.6.4). **This routing is independent of D2's mode**: it applies with
  `A2A_RECEIPT_AUTOCLOSE=off` too, because a secret-scan refusal is not a receipt
  decision and revision 11's completion of it was the unsafe branch. It narrows
  revision 11 for non-human rows only, and S7's tests carry the change (§6.2a). The
  human path keeps `rejected`;
- an **L3 shape error** on a human row keeps its own route (§4.3, `rejected` with the
  fixed reason); the D2 ladder never runs for it, because the sender is human;
- exit 4: journal the text, no answer, ack, state DONE (an ack is not a secret) —
  **for a human sender**. A non-human sender is not acked on this branch: exit 4
  says only that the body is an acknowledgement, and whether a non-human
  acknowledgement may be closed is D2's decision (§3.6.4), which runs next and
  parks the row when its structure does not qualify. **Four non-human routes differ
  from revision 11** and all four are listed here so a later reader does not have to
  reconstruct them: exit 3 → park `scan_refused`; an L3 shape error → park
  `scan_refused`; exit 2 / missing / timeout / any unexpected code → park
  `scan_unevaluable`; exit 4 → no ack on this branch, and the row goes to D2's ladder.
  The human routes are unchanged in all four cases;
- exit 0: normal path;
- exit 2, missing helper or timeout: **refuse** — no prompt, `rejected`, alert
  `scan_unevaluable`. An unavailable scanner must not silently disable A6 the way
  exit 2 silently disabled history (§0.5). **For a non-human sender this refusal is
  a park, not a completion** (§3.6.4): the row is journalled `PARKED` with an
  **empty body** (the body was never scanned, so it is never stored), reason
  `scan_unevaluable`, no ack and no complete, plus the alert. A completion is a close,
  and an unevaluable check must not close. The same applies to any exit code outside
  0/2/3/4. The human path keeps `rejected`, as it does today.

The draft scan uses the same mapping and the same precedence: 3/2/timeout →
`rejected`, 4 → `rejected` (a draft that is only an acknowledgement is not sent),
0 → send; a draft that is both a secret and an acknowledgement is a 3.

**Journal.** Today `receive()` stores `text[:4000]` as `body`, `think()` stores the
prompt (`a2a_responder.py:289-297,420-424`). For L3:
- `body` stores the canonical reference only after re-validation; shape error →
  `rejected`, empty body, input not stored;
- `prompt` from reference fields only, no history, no thread body;
- `draft` not persisted for L3;
- an **outcome receipt** stores `{request_id, outcome}` only, re-validated as the
  outcome document; no body, no prose, audit `l3_answer_received`; the pointer sentence
  is rendered from the code at read time, never stored.

**Memory.** `record --data-class L3 --conclusion-file -` (stdin only; no
`--conclusion` argv) stores `{ref, operation, outcome}`, no free text. `outcome` is
an enum. A distinct exit `6` means L3 shape refused; the dead exit-4 branch is
removed.

**History.** After D1: `context --msg-id <id> --limit 6`, then `scan` on the joined
lines via stdin. `history` and `check-text` are not real subcommands and are
removed from the responder and from the fake.

**Logs.** `audit()` writes §4.6 fields only. The guard failure path prints the rule
code and a fixed sentence, not `output[:800]` (which can echo a fragment). Brain
stderr already discarded.

**Prompt.** L3: policy + reference fields + purpose code. No history, no body.

**Send scan.** Draft via stdin to `scan`; for L3 also assert the body contains
neither `ref` nor `sha256`; a hit → `rejected` + audit.

### 4.6 Audit fields

```
ts, event (l3_reference_accepted | l3_payload_forbidden |
           l3_receiver_unverified | l3_answer_sent | l3_answer_received |
           inbound_secret_refused | receipt_autoclose),
msg_id, from, from_agent, requester, to, data_class, request_id, operation,
ref_id (HMAC(handle), keyed by the node audit key), approval_id, approval_status,
outcome, reason (fixed enum), kind, carrier, parent_msg_id, guard_rule
```
The last four are `receipt_autoclose` only; every other event leaves them empty.

`receipt_autoclose` carries only `msg_id`, `from`, `from_agent`, `kind` (the envelope
kind, `msg.text`), `carrier` (`marker` or `literal`), `parent_msg_id` and `guard_rule`,
all read from the intent row so a retried export writes the same values; it is exported
from that row and re-exported by `maintenance()` until it lands (§3.6.3, §3.6.6). The
`reason` enum gains the D2 park codes, all fixed strings with no interpolated value:
`non-human sender`, `scan_refused`, `scan_unevaluable`, `receipt_sender_unverified`,
`receipt_shape_invalid`, `receipt_link_unverified`, `receipt_l3_parent`,
`receipt_duplicate_parent`, `receipt_guard_allow`, `receipt_guard_rule`,
`receipt_guard_unevaluable`, `receipt_budget`, `receipt_classify_error`,
`receipt_autoclose_off`, `receipt_autoclose_policy`, `receipt_claim_conflict`,
`receipt_park_manual` (the operator verb only), and the non-terminal
`receipt_recovery_pending` carried by a `RECONCILING` row. The `--park` verb accepts only
`receipt_park_manual` or a ladder reason — never free text — for the same no-interpolation
reason as every other audit field.

On refusal events the body-derived fields (`request_id`, `ref_id`, `approval_id`,
`approval_status`) are omitted; only `reason` and the peer/agent/event are written,
so a refusal cannot echo a candidate value into the log.

No `ref_sha256` in audit (round 2: it contradicted "no digest"): the hash stays in
the payload; `ref_id` is keyed and not reversible. `l3_answer_sent` is emitted by
the daemon that sends the outcome, `l3_answer_received` by the receiver that
validates it; one emitter per side, both asserted.

### 4.7 Tests

Canary `CANARY-<run-id>-7f3a`, plus a canary that **matches** an identifier grammar
to test the scanner's limits.

1. `TestSendL3InlineTextRefused`.
2. `TestSendL3AttachRefused` (path and bytes).
3. `TestSendL3FieldCanaries` — canaries that violate each regex; plus a
   grammar-valid canary that the secret scanner must catch if it is a known shape;
   plus a grammar-valid random id that is accepted, with the residual recorded;
   plus a body with one required key removed and one with an unknown key added,
   both refused (§4.2 strictness), and the same omission inside `approval`.
4. `TestSendL3PurposeNotInAllowList` → refused.
5. `TestSendL3ReferenceAccepted` (marker type, audit, no canary in stored body);
   the minimal accepted body omits `sha256` and is still accepted.
6. `TestSendL3ReceiverUnverified` (and allowed after config).
7. `TestSendL3MarkerForgedRefused`.
8. `TestReplyInheritsL3FromParent` — a reply without `data_class` to a marker row
   is L3; prose is refused, and a valid outcome document is accepted with the
   outcome marker type (positive half; round trip in test 19). The parent is
   planted twice: once in the local inbox (a reply to a received reference) and
   once only in the local outbox (a sender-side follow-up), and both replies must
   inherit L3; a reply whose `in_reply_to` matches neither store is `BAD_REQUEST`
   and nothing is queued.
9. `TestResponderInboundSecretRefused` — and asserts the `rejected` completion text
   is empty (the reason is the audit event only).
10. `TestResponderL3BodyIsReferenceOnly`.
11. `TestResponderL3PromptHasNoHistory`.
12. `TestResponderL3MemoryStoresReferenceOnly`.
13. `TestL3ReferenceAnsweredWithoutVaultRead` (vault stub fails on read).
14. `TestL3AnswerHasNoHandleOrHash` (pointer-only template).
15. `TestL3StateScan` — per-sink seeding (journal, memory+WAL, audit, daemon
    inbox/outbox/blob, stderr captures, evidence, child argv), encodings raw,
    base64, JSON-escaped, truncated; **each sink must be detected**; positive
    control per sink, not one global canary.
16. `TestNonL3Unchanged`.
17. `TestRollbackDrainsL3` — with a queued reference **and a queued outcome
    receipt**, `scripts/rollback-l3-drain.sh` refuses to start an old responder
    until both are drained/quarantined; a two-node variant holds a reference and an
    outcome in flight across the allow-list change (§5 quiesce barrier).
18. `TestScanUnevaluableRefuses` — stub `scan` exiting 2, missing, and timing out:
    no journal row, no prompt, `rejected`, `scan_unevaluable` alert; the draft path
    is asserted separately (no send, `rejected`), because it runs after receive.
19. `TestL3OutcomeReplyRoundTrip` — driven through MCP: guard on the canonical
    outcome bytes → ALLOW → `a2a_send` with the same document → receiver validates
    it as an outcome receipt, renders the pointer sentence, audits
    `l3_answer_received`, while the sending daemon's `l3_answer_sent` is asserted
    on the other side.
    A changed document after ALLOW is refused (hash mismatch); completion with a
    code other than the authorised `outcome` is refused, and the authorised code
    completes; a direct daemon call that bypasses the guard is still validated, so
    the test cannot pass on the responder alone.

### 4.8 Residual risks

- Grammar-valid identifiers can carry a value; the scanner catches known shapes
  only. Complete fix requires vault-issued signed handles (post-gate).
- Unclassified messages and unclassified blob uploads can carry values; the inbound
  scanner is a shape backstop, not a classifier.
- A model with a shell in the MCP account bypasses MCP-side controls; deployment
  (one account per client) and daemon-side rules are the real boundary (§2.2).
- A receiver added to the allow-list by mistake will answer references as text;
  fail-closed default, audited addition, and the rollback drain.
- Daemon inbox plaintext at rest may hold an unclassified value; receive-side
  daemon inspection is deferred.
- **D2's non-human scan park leaves the body in the daemon inbox** until the 20-hour TTL,
  where revision 11 completed the row as `rejected` (which hides it). The body is stored
  nowhere in the responder journal — the park row carries an empty body — and the scanner
  refusal is audited, but a local inbox reader can still see the payload for that window.
  This is a deliberate consequence of not completing a row on an unevaluable or refused
  scan (§4.5), and it is named rather than traded away silently.

### 4.9 Deferred, with owner

- Receive-side daemon L3 validation (post-gate; implementer, reviewer Captain).
- Mandatory blob classification (post-gate; owner: implementer, reviewed by
  Captain).
- Vault-issued reference handles with receiver-verifiable signatures (post-gate;
  owner Captain, because it needs the vault workflow).
- Envelope `data_class` at protocol v2 (owner Captain; out of 3B).

---

## 5. Rollout and rollback (frozen)

**This phase changes no node.** No binary, no restart, no roster, no token outside
bench dirs.

Future sequence after a passed gate:

1. Reproducible build (official Go 1.22.2, `-mod=mod`, sha256 across two hosts).
2. Bench A1–A11 + MCP round trips (the gate).
3. After the gate: design host 24 h, captain host 24 h, sandbox host (client
   accounts), workers one at a time, keeper host last. No two nodes in one window;
   one live peer stays on the previous build.

Rollout of D2, once released, is a two-step configuration change per node, in this
order, because the feature is inert without both:
1. declare the node/agent pairs in `A2A_AGENT_NODES` (the map ships empty), in the object
   form §3.6.2 step 3 gives: `agents` for marker closes and, only if that peer's one-word
   acknowledgements are to be closed, `literal`. Until a pair is declared, a receipt from
   that sender parks `receipt_sender_unverified`; a literal from a declared pair with no
   grant parks `receipt_carrier_not_granted`;
2. set `A2A_RECEIPT_AUTOCLOSE` (`marker` by default; `off` is the rollback value) and
   **restart the responder** — the responder reads its environment once, so there is no
   other way to apply or withdraw the mode.

A **third** step is needed before any parent can be re-opened after a park: the operator
verb `reconcile --release-parent` (§3.6.2 step 6). It is not part of rollout, but it is the
only path out of a held slot, so the deployment note names it rather than leaving it to be
discovered by the aging alert.

Rollback per node:
- binary: `a2a.bak-<UTC>`, service restart.
- responder: stop → delivery-only; messages stay AVAILABLE (A10). Setting
  `A2A_RECEIPT_AUTOCLOSE=off` and restarting is the narrower rollback: only D2 stops.
- **D2 rollback:** set `off`, restart. A decision already made is reconciled from the
  **inbox row** (§3.6.7): `TAKEN` with our claim → completed; `AVAILABLE` after the age
  gate → parked `receipt_autoclose_off`; another claim → `receipt_claim_conflict`;
  unprovable (gone, expired, hidden, outage) → `RECONCILING` with an alert. Removing a
  declared pair or narrowing the mode has the same effect on a pre-ack decision
  (`receipt_autoclose_policy`). Already closed rows stay closed.
- **Downgrade requires a drain.** `ACKING` autoclose rows carry `admitted=0`, which an
  older responder's `ack()` would turn into `rejected`, and `RECONCILING` is a state older
  code does not know. Before installing an older responder, drain `ACKING` and
  `RECONCILING` autoclose rows — resolve them, or park each with
  `responder reconcile --msg-id <id> --park <reason>`, which writes an audit event. The
  migration columns stay in place and are ignored by an older responder.
- **L3 quiesce, then drain:** (1) remove the node from every sender's
  `A2A_L3_RECEIVERS` and wait until each sender's outbox has no message with
  either L3 marker type addressed to it; (2) drain the node's inbox of L3 rows for
  60 s of quiet (a reference **or an outcome receipt** arriving during the drain
  resets the timer); (3) complete or quarantine every
  remaining row; (4) only then start the old responder. `scripts/rollback-l3-drain.sh`
  implements steps 1–3 and exits non-zero rather than allowing step 4. It does not
  write another node's configuration: for step 1 it prints the exact
  `A2A_L3_RECEIVERS` edit per sender, waits for the operator to apply it, and polls
  that sender's outbox through the sync view until empty. This closes the in-flight
  gap round 3 found; removing the allow-list entry alone does not.
- data: no transport schema change; older binaries read newer data dirs.
- journal: additive nullable columns.

---

## 6. Task breakdown

### 6.1 ARCH-340 — 3.4 d

| Work | Files | Effort |
|---|---|---|
| bearer, `--principal`, whoami, token checks | `internal/mcp/*`, `internal/cli/mcp.go` | 0.7 |
| attach by bytes + daemon root | `internal/mcp`, `internal/daemon/local.go`, `internal/localapi` | 0.6 |
| `in_reply_to`/`corr`, hash-bound guard, completion binding | `internal/mcp/mcp.go` | 0.5 |
| `data_class`/`ref` (depends 342a) | `internal/mcp/mcp.go` | 0.3 |
| tests 1–37 + client evidence | `internal/mcp/mcp_test.go` | 0.9 |
| docs, accounts, snippets | `docs/adapters.md`, `docs/design/mcp-clients.md` | 0.4 |

### 6.2 ARCH-341 — 4.6 d

| Work | Files | Effort |
|---|---|---|
| D1 memory path + `scan` subcommand | `tools/responder/a2a_responder.py`, `tools/memory/a2a_mem.py`, fakes | 0.5 |
| gaps 1–2 matrix + audit | `internal/daemon/principal_test.go` | 0.6 |
| gap 3 | `internal/daemon/claim_test.go` | 0.3 |
| gap 4 | `internal/localapi`, `internal/daemon` tests | 0.6 |
| gaps 5–7 | `tools/responder` tests | 0.7 |
| bench harness (relay, tokens, per-sink seeding) | `tools/responder/bench/` | 1.0 |
| A1–A11 + mutation + evidence (A11 cases from S9b) | `docs/design/evidence/…` | 0.9 |

### 6.2a ARCH-341 addendum D2 — 2.5 d

| Work | Files | Effort |
|---|---|---|
| ladder 1–9 (+3b grant), `RECONCILING` and its CAS transitions, age gate, both operator verbs (`--park`, `--release-parent`), strict guard parser, budget reservation, journal migration with the permanent parent slot, export and retry, `A2A_AGENT_NODES` loader with its closed schema | `tools/responder/a2a_responder.py` | 0.8 |
| outbox **wire** class (two fields, migration, write at the envelope builder, read in `GetOut`/`StatusOf`), `Status` class fields, store test, promoted-reply daemon test, `opview` tests for the receipt filter and for "no claim is projected" (plus `commands.go` if `status` re-marshals) | `internal/store`, `internal/daemon/local.go`, `internal/localapi`, `internal/opview`, Go tests | 0.5 |
| unit tests: ladder, six crash windows, the eight recovery cases, late-ack reversal, replay, parent slot (duplicate, held, released), budget with `RECONCILING`, full-ladder policy revalidation, `close_meaning` | `tools/responder/test_a2a_responder.py` | 0.5 |
| A11 cases 1–22 with sub-cases (§3.6.8 matrix), S9b, with the S8 harness | `tools/responder/bench/` | 0.4 |
| `verify-receipts` and `autoclosed_acknowledged`, watchdog query/thresholds/cadence, env example, and the four non-human route rewrites in S7's tests | `a2a_responder_cli.py`, `deploy/responder-watchdog.md`, `deploy/responder.env.example`, S7 tests | 0.3 |

2.5 d, up from 1.5 in revision 15. The growth is the recovery state and its CAS/age-gate
tests, the two extra Go projection fields, the nine-case recovery fixture, and the S7 test
rewrites the non-human routing forces. Revision 16's reviewer put it at 3 d; 2.5 assumes
S8 supplies clock and kill-point injection as its own work. Revision 18 adds no slice: the
grant check, the slot reasons, the release verb and the meaning field are all inside the
same two functions and the same migration. Still no protocol change, no envelope change,
no change to send behaviour for human senders, no new tool.

### 6.3 ARCH-342 — 4.4 d

| Work | Files | Effort |
|---|---|---|
| classification, reference validation, allow-list, replies, codes | `internal/daemon/local.go`, `internal/localapi`, `internal/cli/commands.go` | 1.2 |
| completion vocabulary | `internal/daemon/local.go` | 0.2 |
| CLI + blob refusal | `internal/cli` | 0.4 |
| `internal/l3scan` + shared fixtures + `scripts/rollback-l3-drain.sh` | Go/Python | 0.4 |
| inbound scan + responder hygiene (the non-human scan-park routing is counted in §6.2a) | `tools/responder/a2a_responder.py` | 0.9 |
| memory L3 mode + exit 6 + HMAC ref id | `tools/memory/a2a_mem.py` | 0.5 |
| SPEC exit-code row `8 POLICY_REFUSED` for **both** L3 codes | `docs/SPEC.md` §9 exit-code table | 0.1 |
| tests 1–19 + per-sink controls | Go and Python tests | 0.7 |

Total **14.9 engineering days** (12.4 for ARCH-340/341/342 plus 2.5 for D2), plus the
review rounds already run and a 48 h soak after the gate. Calendar: about 3 weeks,
excluding the freeze.

### 6.4 Parallel vs serial

- Parallel: 341a tests, 340a identity, 342a send (different files/functions); **D2
  implementation (S9a) with S3 and S4** once S1 has landed (shared `local.go`) and
  S7's `receive()` change is in.
- Serial: 342a → 340d; D1 → A2/A3; S1 → S9a (the wire class is S1's classifier output,
  a semantic dependency); S7's `receive()` → S9a (same function and state machine) and
  S9a carries S7's test updates for the non-human scan park; S9a → S8 (the bench needs
  the code); S9b inside S8 (the harness owns the bench); 341c → gate; gate → rollout.
- Shared: `internal/daemon/local.go`, `internal/cli/commands.go`,
  `tools/responder/a2a_responder.py`, `tools/responder/test_a2a_responder.py`. One
  implementer or explicit sequencing.

### 6.5 Minimum slices

1. **S1** 342a classification/validation/allow-list/codes + the SPEC exit-code row
   `8 POLICY_REFUSED` (both L3 codes) + `internal/l3scan` and its fixtures + tests
   1–8.
2. **S2** D1 memory path + `scan`.
3. **S3** 340a identity; 340b attach.
4. **S4** 340c hash-bound guard; 340d `data_class`.
5. **S5** 341a gaps 1–6.
6. **S6** 341b gap 7.
7. **S7** 342b hygiene + tests 9–19, including the cap change to 3 that A5
   certifies. Test 19 needs the S7 receive path — receiver-side outcome
   validation, the pointer sentence and the `l3_answer_received` audit — so it
   cannot go green on S4 alone; S4 builds the guard and send half that test 19
   drives, S7 completes it.
8. **S8** 341c bench/A1–A11/mutation/evidence, with S9b's A11 cases; gate review.
9. **S9a = D2 implementation** (§3.6): the ladder, carrier tags, guard gate,
   reconciliation state, budget reservation, export intent, ack/complete, unit tests, and
   **two migrations**: the responder journal (columns plus the step-6 partial unique index,
   Python's schema) and the outbox class columns (Go's store); plus the Go invariant
   (case 23). Runs in parallel with S3/S4 once **S1 has landed** (the stored class must be
   S1's wire class) and **S7's `receive()` change is in**; before S8 so the bench has the
   code. **S9b = A11 cases 1–22 with their sub-cases (§3.6.8 matrix)**,
   authored with the S8 harness and run in the gate bundle. No protocol change, no change
   to send behaviour for human senders, no `a2a_mem.py` change.

---

## 7. Decision record and open questions

Q1, Q2 and Q6 are **decided by Captain** and are normative for implementation.
Q3–Q5, Q7, Q8 and Q9 remain design recommendations, as noted.

**Q1 — A5 turn cap: DECIDED, cap = 3.** Turns 1–3 are answered; the fourth turn is
silent. The change lands in S7 and A5 certifies the **deployed** value: a candidate
deployed with any cap other than 3 fails A5 outright (§3.3), with no bench override
and no conditional pass.

**Q2 — exit code for policy refusal: DECIDED, exit 8 `POLICY_REFUSED`.** Both L3
codes (`L3_PAYLOAD_FORBIDDEN`, `L3_RECEIVER_UNVERIFIED`) map to it, and the SPEC
exit-code table (`docs/SPEC.md` §9) gains the row as part of this ticket (§6.3, S1).
There is **no "else exit 1" fallback**: exit 1 stays the unspecified error and is
never used for a policy refusal.

**Q3 — MCP on a root-only data directory.** Settled by evidence, not deferred: the
MCP client needs **read and write** on the socket (connecting to a unix socket
requires write), read on its own token, and nothing else.
Recommendation: a shared `a2a-clients` group with `0750` on `run/`, socket mode
`0660` (group read **and write**, which connecting needs), `0400` agent tokens;
**no proxy component**. If a node's data directory cannot be
group-ACLed, that node does not get MCP clients in this phase. This removes the
unowned proxy that round 3 flagged; the deployment step is in §6.1's docs row.

**Q4 — receive-side L3 validation: daemon or responder?** Responder in v0.1;
daemon post-gate.

**Q5 — identity cache.** Start-up check + per-call daemon re-validation; `whoami`
re-queries.

**Q6 — client minimum: DECIDED and REVISED 2026-12-10.** The original
four-mandatory reading is superseded by the owner's written scope change in
`docs/design/Q6-SCOPE-CHANGE.md`. The mandatory evidence is now: **DeepSeek
Harness** passes a full round trip; **Hermes Agent** is evidenced by the
last-mile live-session injection path (a full MCP round trip is not required);
**Claude Code** is recorded as a vendor pull-only boundary with no active
main-session injection and is an accepted scope exception, not a failed gate;
**Grok** is downgraded to asynchronous A2A/record-visible coordination and is
not required to answer in its main session. Codex remains optional with the
same conditional wording as before. Record client name, version, launch method
and artifact path for each; a client that is declared mandatory but cannot
produce its revised evidence is still a failed gate item.

**Q7 — purpose allow-list ownership.** The operator maintains it in node config
(`A2A_L3_PURPOSES`); a new purpose is a config change, not a message. No question
for Captain unless he wants a different custodian.

**Q8 — D2 carrier default and the literal arm: recommendation, awaiting Captain.**
Recommendation: ship `A2A_RECEIPT_AUTOCLOSE=marker` as the default, with `off` as the
rollback and `marker+literal` as an opt-in. Said plainly: **the default does not close
the class the watch actually saw.** A peer that cannot set a content type still parks
its confirmation, and MCP cannot set one at all (§0.6), so `marker` fixes the
structural case only. The literal arm covers the `msg.text` acknowledgement class, but it
rests on an exact-bytes argument instead of on a media type a sender must choose, **and
since revision 18 it also needs a per-pair `literal` grant** (§3.6.2 step 3b) — so enabling
the mode does not enable any peer's one-word arm, and the operator makes that statement one
peer at a time.
The operator has replaced the text acknowledgement with a receipt ack; that removes
the source, but it is a habit, not a control, so the design does not depend on it.
**The open question for Captain:** leave the literal arm off by default
(recommended), or enable `marker+literal`. Either answer changes the mode table in
§3.6.2, the default named in §3.6.7 and §3.6.10, the two sentences in §0.6 and §1.2
that describe the default, and this entry — nothing else. A11 cases 1d and 1e are the fixtures
that discriminate the answer (an empty-type `ACK` parks under `marker`, closes under
`marker+literal`), so no fixture needs rewriting either way. Q8 and Q9 are the two D2
items still open; everything else in §3.6 is stated as design, not as a choice.

**Q9 — D2 reconciliation on a pruned daemon record: needs Captain.** The reconciliation
state (§3.6.3) waits for evidence and never guesses, but the daemon does not keep a
pruned inbox row forever. If the row is gone before ownership is proven, the close can
never be proven either way, and the row stays `RECONCILING` with `receipt reconcile
overdue` until a human resolves it. Two options:
(a) **wait indefinitely, visibly** (recommended): no relaxation, an alert that stays
until a human acts, and no silent terminal state;
(b) **terminal park after n days** (n = 7 suggested): the row leaves `RECONCILING` as
`PARKED receipt_recovery_unresolved` with an alert, which is a third outcome and relaxes
the "parked or closed, never neither" rule that both reviewers held the design to.
Either answer is one paragraph in §3.6.3 and one fixture in case 14; nothing else
changes. Recommendation (a), because it never manufactures a state the evidence does not
support.

**Q10 — a fourth completion code: needs Captain.** D2's close asserts that the peer
acknowledged a message, and the protocol's completion vocabulary is `done`/`failed`/`rejected`
(§2.4), so the distinction lives in `close_meaning` and in the seven enumerated read sites
(§3.6.6) rather than in the message. Two options:
(a) **keep `done` and the qualification** (current design): no protocol change, no peer
parser change, no Go enum change; the honesty of the close depends on every consumer
honouring `close_meaning`, and §3.6.6 lists them so that is auditable;
(b) **add `acknowledged` as a fourth code**: the close is self-describing on the wire and
on the peer's side, at the cost of an envelope/vocabulary change (`local.go:772-774`, the
peer's detail parser) that D2 was scoped to avoid.
Recommendation (a) for D2, with (b) as a v0.2 protocol item. This question was raised by
Warden's review and is the one place where a reviewer's safety argument and D2's scope
argument meet head-on; it does not block the D2 design, because neither option changes the
ladder, the slot, the grant or the allow-list.

---

## 8. Assumptions and evidence index

- Protocol v1; no envelope change. A v2 window would move the marker to a field.
- Responder Python, transport Go.
- v0.2 A1–A11 match v0.1 + the ticket excerpt; if a row changed, one row of §3.3
  changes.
- Loopback + relay is an acceptable proxy; one live A1 on current builds covers the
  difference.
- The vault stub is a test double; A2A has no vault client by design.
- "Memory works" is not assumed: D1 exists because it does not.

Evidence index at `322d4ef`: `internal/mcp/mcp.go`, `internal/mcp/mcp_test.go`,
`internal/cli/mcp.go`, `internal/jcs/jcs.go:46-67`,
`internal/envelope/envelope.go:73-98,180-247`, `internal/daemon/sync.go:397-484,528-533`,
`internal/daemon/local.go:348-357,531-565,690-810`,
`internal/localapi/localapi.go:33-80,217-243,400-435`,
`internal/localapi/responder_identity.go:47-85`, `internal/roster/roster.go:57-111`,
`internal/store/store.go:109-139`, `internal/opview/inbox.go:20-44`,
`tools/responder/a2a_responder.py:27-63,263-301,339-384,395-453,458-512`,
`tools/responder/a2a_responder_cli.py:71-97`,
`tools/responder/test_a2a_responder.py:64-73,207-216`,
`tools/memory/a2a_mem.py:32-46,367-407,731-895,907-955`,
`docs/loop-guard.md:31-34,111-113`, `docs/design/a2a-data-boundary.md`,
`docs/SPEC.md:323-338`.

---

---

## 9. Review chain

Rounds 1–10 complete with Claude Code and Codex. Rounds 1–3 and 5–10 had both
reviewers; round 4 was Codex only, because the Claude dispatch was blocked by the
return-scan gate and re-ran in round 5. Every round until round 8 returned
CHANGES_REQUIRED from at least one reviewer; Codex was clean in rounds 8 and 9, and
both were clean in round 10. Findings and dispositions are in
`docs/design/a2a-program-v0.1-reviews.md`.

The chain is now closed: **Grok reviewed revision 10 and returned APPROVE with no
blockers**, and **Captain accepted the design** and decided Q1, Q2 and Q6 (§7).
Revision 11 applies Grok's seven non-blocking fixes and nothing else; it is the text
of record and was not sent for another round, because none of the fixes changes a
decision and all seven were raised as non-blocking. Implementation waits for
Captain's release; no production code, node or rollout is touched by this branch.

Rules unchanged: sandbox gates only; inputs are this document plus the ticket
brief; every finding is accepted, rejected with reason, or deferred with an owner;
a further round runs for any blocking flaw; implementation waits for Captain.

**Revision 12–17 / D2 review.** Five rounds, each to both lanes, every one
**CHANGES_REQUIRED** on both sides: round 12 (`7cfb4becc13f`, `366057fc9556`; 10 and 8
blockers), round 13 (`93638aae5a1a`, `4d5bc4df8cd0`; 8 and 4), round 14
(`09946b558249`, `e88fbc35bb30`; 4 and 8), round 15 (`16f0d060cff4`, `417cf0d7f897`; 9
and 7), round 16 (`d783e0e8e9c5`; 7; the Codex lane was stopped by its own return-scan
gate on a role codename and was re-dispatched). Revision 17 is the response to round 16.
The findings that changed the design rather than its wording: a close could park silently
after the daemon had already acked (now `RECONCILING`, which waits, alerts and resumes, and
parks only on proof the ack never committed); the stored parent class had to be S1's
**wire** class, so D2 depends on S1 semantically; the non-human scanner refusal had to
park mode-independently, which **narrows revision 11** on four enumerated routes; and
`ack --claim-only` could not prove ownership at all, because one code answers both
"available" and "gone" (`local.go:665-668,697-700`), so recovery now reads the inbox row
and the projection must not carry the claim (a leaked claim is a capability), so recovery
combines the inbox read with a claim-only ownership check. Per-finding dispositions are in
`docs/design/a2a-program-v0.1-reviews.md` §13. **No approval is claimed for D2** — a
round 17 closure pass is the next step, and D2 implementation waits for Captain's release
like the rest of the design. Q8 (the literal-carrier default) and Q9 (what a pruned daemon
record may do to a waiting close) are the two D2 questions still with him.

**Revision 18–19 / D2 round 17.** Grok reviewed revision 18 and returned **REJECT** with five
D2 blockers and a Q6 check (`docs/design/a2a-program-v0.1-grok-d2-q6-review.md`, commit
`6348407`). Q6 was verified against `3073c5b` in all three places it is stated (§2.11, §3.5
item 6, §7) and is unchanged. Round 17 dispatched the review, the dispositions and the D2
section to both lanes (`40dff273bedb` Claude Code, `faeab71c5602` Codex) and asked Warden
directly for an advisory pass; **both lanes returned CHANGES_REQUIRED and Warden CONCERN**,
and the lanes agreed with each other on every substantive point. What changed in revision 19,
and why each was a defect rather than wording: the parent slot is permanent and a park cannot
release it (`state <> 'PARKED'` rested on a false premise, and its reversal had no defined
outcome); a second carrier parks `receipt_duplicate_parent` or `receipt_parent_held` depending
on whether a close is proven, with a human-only release verb and an aging alert; the literal
arm needs a per-pair grant and a close carries `close_meaning=acknowledged`, because a
receipt is not an answer; the close allow-list is the three states a peer receipt produces
and `FAILED_OUTCOME` left it on Claude Code's point; recovery re-runs the whole ladder from
the constant carrier bytes, after Claude Code showed the "not re-readable" argument applied to
the body and not to the constants, and a failed read waits instead of parking behind a
permanent slot; and the person branch runs before the ladder, so a human marker cannot reach
step 3. Two of Grok's non-blocking items were also fixed because they were arithmetic or
precedence errors, not opinions: the budget predicate and the 60-minute expiry that could let
a peer exceed the cap. **Q10** (a fourth completion code, raised by Warden) is opened for
Captain. Per-finding dispositions and the gist of every comment are in
`docs/design/a2a-program-v0.1-d2-dispositions.md`; the lane outputs themselves are in
`docs/design/a2a-program-v0.1-d2-review-outputs.md`. **No approval is claimed**: round 18 is the
closure pass on revision 19.

**Revision 20 / D2 round 18 (the last round).** Round 18 re-reviewed revision 19
(`727d897bbb56` Claude Code, `b5a2fb71210b` Codex, Warden not re-asked). Both lanes returned
CHANGES_REQUIRED and **both closed B2, B3 and B5**; both left B1 and B4 open on the same two
holes, described the same way from different angles: a prune could still open a slot while the
ambiguity was live, the release verb could race the late-ack reversal, and "unreadable input
waits" was applied to the parent read but not to the guard or the scanner. Claude Code also
found the expected cells of case 17 and case 19 internally wrong, and Codex found that a
`COMPLETED` row whose event had been pruned would be classified as an orphan. Revision 20
answers all of it: unresolved autoclose rows are never pruned; `--release-parent` needs a fresh
read, makes the holder final, and the reversal is refused afterwards with its own audit event;
the index predicate names `slot_released`; the wait/park rule is one stated rule applied to
every input, with parent-not-found as definite negative evidence; `RECONCILING` was redefined
to admit a pre-ack row; the age gate is checked on every retry; `close_meaning` is written with
the decision and preserved by every completion path; case 6 allows store-seeded fixtures for
states the daemon cannot produce on a `msg.text` row. **The hard stop was honoured: no round
19 was run.** Two rounds of review after the brief is what the brief allowed, and the lanes
did not approve revision 20 in this round, so what stands open is recorded as a decision for
Captain in `docs/design/a2a-program-v0.1-d2-decision.md` rather than revised again.
