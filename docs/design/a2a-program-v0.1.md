# A2A program design v0.1 — MCP adapter, responder acceptance gate, L3 boundary

Status: **revision 15**, design only. **No production code is changed by this document.**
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
(§3.6), as an addendum approved by Captain after the overnight watch. Rounds 12, 13
and 14 each returned CHANGES_REQUIRED from both reviewers; revisions 13, 14 and 15
are the responses. Revision 15 is the settled shape: the carrier is a **tagged
variant** (a typed marker, or an empty type plus one of two literals) so that step 2
and step 4 cannot disagree; the sender needs a **declared `(node, agent)` pair**
because the envelope signature authenticates the node, not the agent name; the L3
parent veto reads the parent's **stored class**, which costs two outbox fields and a
migration, and unknown class parks; one close per parent, a reserved per-peer budget,
and an audit intent written in the same transaction as the decision make replay,
bursts and crash-loss bounded; the watch joins the receipt pair to the **closed
message**, not the parent. A11 is 21 bench cases plus a Go invariant, including six
crash windows and an ambiguity case. Revisions 1–11 are untouched, no decision
changes, and Q1 (cap 3), Q2 (exit 8) and Q6 (client evidence) stand exactly as
decided. The baseline check for D2 (§0.6) found that a `kind: receipt` envelope
cannot reach the responder at all, so D2 is scoped to the carriers a peer can
actually set, and the overnight-watch observation is recorded with evidence instead
of being explained away.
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
   (one shared line in the status projection) and S7 (classification runs only on a
   body that survived the secret scan).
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

Client interoperability is evidence, not a unit test: the one-session check plus
one real `send → inbox → ack` for **Grok CLI and Claude Code**, which both must show
the full round trip (the ticket's minimum, Q6), and, if reachable, Codex — minimum a
handshake (`initialize`), `a2a_whoami` and one `a2a_inbox` read, escalating to the
full round trip only if it is available; an unreachable client is recorded as
unreachable, never as a pass. Receiver-side state (msg id, `TAKEN`, then
`COMPLETED`) is captured in the gate bundle. A model saying "it worked" is not
evidence.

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
| A6 | canary message (`sk-ant-…`) + a valid L3 reference + a plain acknowledgement control | canary absent from journal/prompt/memory/log and the message rejected (`A6` is the evidence label; the wire text is empty); the reference gets a **pointer-only** answer (no value, no vault read); the acknowledgement is journaled and acked normally (scan exit 4 is not a secret) |
| A7 | kill relay 5 min, queue 3, restore | 3 processed once, no loss/duplicate; daemons stay up |
| A8 | brain sleeps 120 s (timeout 90) | "cannot answer" ≤ 100 s; failed; one attempt; one breaker failure |
| A9 | 20 messages + a 21st; breaker phase on a **fresh peer/quota scope** | 20 processed, usage visible; 21st rejected (`rate limit` is the evidence label, not wire text); breaker phase: 5 brain invocations, then open + alert on the next |
| A10 | stop responder, send, restart | delivery works; AVAILABLE; after restart one ack→answer→complete |
| A11 | D2 matrix (§3.6.8), 21 bench cases + 1 Go invariant: verified receipt in both modes and unset, marker and literal variants, declared-pair identity, link and class variants, human controls, scanner and guard (stub and real), six crash windows, recovery ambiguity, replay, duplicate parent, both rollback phases, budget across a restart, vetoes, watch correlation, no-loop | each fixture must produce **its own** expected outcome: a close is COMPLETED `done` `receipt_auto_closed` with one logical event, zero brain calls and one receipt pair on the closed `msg_id`; a refusal is PARKED with its ladder reason and **zero ack and zero complete**; the human fixtures follow the unchanged path; the roster-unreadable fixture produces no poll and no decision |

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
   fail-closed ladder (§3.6.8, 21 bench cases plus the Go invariant) and is a gate
   item, not an optional extra, including the six crash windows, the recovery
   ambiguity, both rollback phases and the two caps;
4. a non-L3 regression run on the candidate (ordinary message, journal + answer);
5. the live current-build rows;
6. MCP client evidence at the Q6 minimum: **Grok CLI and Claude Code full round
   trip** (one-session check plus `send → inbox → ack`, receiver state captured);
   for Codex, handshake + `a2a_whoami` + `a2a_inbox` if it is reachable, and the
   full round trip only if it is available. An unreachable Codex is recorded as
   unreachable; Grok or Claude missing is a failed gate item, not a gap;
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

- `receive()` computes `person = sender in human set`, then
  `state = "ACKING" if person else "PARKED"`, reason `non-human sender`, one alert, and
  returns without ack (`a2a_responder.py:277-301`).
- `roster()` returns `humans - agents - {"", "operator"}` and the agents set
  (`a2a_mem.py:52-75`). `operator` is therefore never a person here, and a name in both
  raw lists is resolved to **agent** before the responder sees it. One resolver, and D2
  does not add a second reading of the roster file.
- **A `kind: receipt` envelope never reaches the responder**: the daemon applies it to
  the outbox and answers `accepted` (`sync.go:596-621`), never receipts it back
  (`sync.go:615`), and the inbox filter drops the kind before listing
  (`internal/opview/inbox.go:36`). §0.6 has the evidence. **The parked rows were
  `msg.text`, not receipts**, so a D2 branch keyed on `kind: receipt` would be
  unreachable code pretending to be a control.
- `apiSend` refuses `kind: receipt` for every caller (`local.go:364`); only the
  daemon's signed builder makes one (`sync.go:1008-1045`), verified on ingest
  (`sync.go:765-773`).
- The inbox row carries `kind`, `from` (the authenticated sending node), `from_agent`,
  `to_agent`, `content_type`, `in_reply_to` and `blobs`
  (`internal/opview/inbox.go:20-29`). `blobs` is built by iterating the record's
  `BlobRefs` one for one (`inbox.go:25-27`), so **a row with `payload_refs` always has
  a `blobs` entry**: the attachment veto is evaluable from the inbox row, with
  evidence rather than assertion.
- The envelope schema is closed and strict; an unknown member is refused at decode
  (§0.2). "A field D2 cannot see" cannot arrive at all — a decoder guarantee, not a D2
  check.
- `from_agent` is inside the signed envelope, but the signature authenticates
  **`from`**, the sending node, not the agent name: a hostile peer node can assert any
  `from_agent` it likes. The send-side check (`AGENT_SCOPE`, `local.go:353-357`) binds
  the claim to the bearer only on **our** node. So the sender name alone is not
  authority, and §3.6.2 step 3 does not treat it as such.
- The outbox read D2 needs exists: `a2a status <msg_id> --json` →
  `GET /local/v1/status?msg_id=` (`commands.go:590-616`), answered from `GetOut`
  (`local.go:886-890`), returning `{peer, kind, state, ...}` (`localapi.go:308-324`).
  **`OutRecord` does not store a content type** — only `InRecord` does
  (`store.go:134` vs `store.go:62-90`) — so the parent's class cannot be read today.
  D2 therefore adds two outbox fields, a migration and a projection change (§3.6.9);
  until a row has them, its class is unknown and D2 parks.
- The guard's rule order is stated and implemented as **R2, R5, R4, A5, R7, R6, A6,
  R3** (`a2a_mem.py:742-748`), R2 at 749-755, both R5 arms at 776-796; the emitted rule
  names are exactly those (`a2a_mem.py:753-892`). R1 was merged into R5
  (`docs/loop-guard.md:25-29`).
- `apiComplete` validates only the outcome enum for a non-L3 row
  (`local.go:772-774`); the completion `text` becomes the receipt's `detail`.
- An ack is idempotent under the same claim (`takeClaim`, `local.go:708-714`) and
  `ack --claim-only` reports ownership without taking an AVAILABLE row
  (`local.go:690-707`) — the probe §3.6.7 uses.

#### 3.6.2 Classification — a ladder, and every step parks on doubt

Steps run in order; the first refusal decides, and **only step 9 closes**.

| Step | Question | Refusal parks with |
|---|---|---|
| 0 | S7 inbound scan (§4.5) | `scan_refused`, `scan_unevaluable` |
| 1 vetoes | is this even a candidate? | `non-human sender` |
| 2 carrier | does the mode accept this exact carrier? | `non-human sender` |
| 3 identity | is `(node, agent)` a declared, rostered pair? | `receipt_sender_unverified` |
| 4 body | is the body exactly the matched carrier's form? | `receipt_shape_invalid` |
| 5 link | does `in_reply_to` prove this peer has a non-L3 message we sent? | `receipt_link_unverified`, `receipt_l3_parent` |
| 6 duplicate | is this the first close for that parent? | `receipt_duplicate_parent` |
| 7 guard | does the guard deny, as a notification, with a usable verdict? | `receipt_guard_*` |
| 8 budget | is this peer and node under the close budget? | `receipt_budget` |
| 9 | ack, complete, audit | — |

The split is deliberate: a row that is not receipt-shaped keeps the reason it has
today, so enabling D2 changes nothing for ordinary agent mail, and the watch can tell
"not recognised as a receipt by the current mode" (`non-human sender`) from
"receipt-shaped but refused" (`receipt_*`).

**Step 1 — vetoes.** Any of these parks with `non-human sender`, and D2 looks no
further:

- an attachment: any `blobs` entry (exactly the `payload_refs` set, §3.6.1) or
  `kind == "file"`;
- an L3 message: either L3 marker content type (§4.2). One field cannot carry two
  types, so "receipt marker plus L3 marker" is not a case; a marker child of an L3
  parent is step 5;
- any kind other than `msg.text`: `msg.task`, `msg.reply`, `knowledge` and `receipt`
  itself are mail or unreachable, never notifications.

**Step 2 — carrier, as a tagged variant.** The carrier selects which body check step 4
will apply; it is not itself a body test for the marker arm, and it is the only body
test for the literal arm.

| Mode | Carrier tag | Selected when |
|---|---|---|
| `marker` (**default**, Q8) | `marker` | `msg.text` and `content_type` byte-equal `application/vnd.a2a.receipt+json` |
| `marker+literal` (opt-in) | `marker`, or `literal` | the above, **or** `msg.text` with an empty `content_type` **and** a body byte-equal to `ACK` or `RECEIPT` |
| `off` | none | D2 does not run |

The tag is stored on the row and in the audit event, so a marker close is
distinguishable from a literal close afterwards.

Consequences, stated rather than discovered later:

- a media type that is parameterised, suffixed, cased or padded (`; charset=utf-8`,
  `Application/...`, a trailing space) is **not** a carrier: `non-human sender`. D2
  does not repair a near-miss;
- in `marker` mode a marker content type with a bad body is `receipt_shape_invalid`
  (step 4), not `non-human sender`, because the carrier matched;
- in `marker+literal`, a marker content type with body `ACK` is still the `marker`
  carrier, and `ACK` is not the document, so it is `receipt_shape_invalid` — the two
  arms are not interchangeable;
- ordinary agent text is never a carrier in either mode, because an empty content type
  only becomes a carrier when the body is one of the two literals.

**Step 3 — identity and authority.** Two checks, both required:

- the name is in the resolver's **agents** set, or is exactly `operator`; and
- the pair `(from, from_agent)` appears in `A2A_AGENT_NODES`, an operator-maintained
  map of node id to the agent names that node may assert, including `operator`.

The second check exists because the envelope signature authenticates the node, not the
agent name (§3.6.1): without a declared pair, "rostered agent" would mean "whatever a
peer with a valid key types". A mismatch, a missing pair, or an unreadable map parks as
`receipt_sender_unverified`. **The map ships empty, so D2 closes nothing until the
operator declares its pairs** — fail-closed by default, and the deployment step is
named in §5.

The roster-overlap case: a name in both raw lists is returned by `roster()` as an agent
(`humans - agents`, `a2a_mem.py:70-75`), and the responder already treats it as
non-human. D2 follows the resolver — one reading of the roster, not two — so the name
qualifies, and case 7 asserts it. A design that re-read the raw file to park it would
add a second roster interpretation, the D1 failure mode in another form. It is an
operator configuration error, and `A2A_AGENT_NODES` still has to declare the pair.

A roster that cannot be loaded stops the poll before any decision (`members()` raises,
`a2a_responder.py:233-238`); a roster failure inside `ack` keeps today's
alert-and-retry path. No close is attempted without a loaded roster and a loaded map.

**Step 4 — body.** On the **raw** inbound payload, before any strip, truncation,
re-serialisation or other normalisation (`text[:4000]` at `a2a_responder.py:301` must
not be the string compared):

- `marker` carrier: exactly `{"schema":"a2a.receipt/1"}` — no whitespace, no trailing
  newline, no other key, no different key order, nothing before or after, and a valid
  prefix followed by extra bytes fails;
- `literal` carrier: byte-equal to `ACK` or `RECEIPT`, no case folding, trimming or
  punctuation. `ack`, `ACK `, `ACK.`, `ACK please`, `received` and a non-ASCII
  acknowledgement are not carriers at all (step 2).

An unknown key is a park, never an ignore or a default, matching §4.2's strictness.

**Step 5 — the link, with affirmative class evidence.** `in_reply_to` must be present,
must match the msg-id grammar, and must resolve through the outbox read to a row that
satisfies **all** of:

- it exists, so it is a message this node sent (`GetOut` only);
- `kind != "receipt"` — a receipt for a receipt is not a thing;
- `peer == from` — the outbox `peer` is the destination node id, the inbox `from` is
  the authenticated sending node id; both are node ids, so peer C cannot close a
  receipt for a message we sent to peer D;
- `content_type_known == true` **and** `content_type` is not an L3 marker. This is the
  receiver-side veto: S1's reply inheritance only stops **our own** sends, so a peer
  without S1 can still send a marker reply to our L3 request. A row sent before the
  outbox stores its class has `content_type_known=false` and parks as
  `receipt_l3_parent` — unknown class is treated as possibly L3, because the
  alternative is a silent fail-open;
- `state` is in the **accepted** allow-list `ACCEPTED`, `PROCESSED`, `DONE`,
  `FAILED_OUTCOME`, `REJECTED`, `BLOB_WAITING` (`envelope.go:107-138`). Everything else
  parks, including `QUEUED`, `WAITING_PATH`, `IN_FLIGHT`, `UNPROCESSED`,
  `FAILED_UNDELIVERED` and any value not in the list: an allow-list, because a
  deny-list would admit a state nobody has invented yet.

A status read that fails, times out, returns more than one row, omits
`content_type`/`content_type_known`, or returns them with the wrong type parks as
`receipt_link_unverified`: an unreadable parent is not evidence.

`IN_FLIGHT` is the honest race: a peer can confirm before its own processed receipt
reaches us. That parks (§3.6.10, N5), and the operator sees a `receipt_link_unverified`
row rather than a silent close.

**Step 6 — one close per parent.** If the journal already holds a row with
`autoclose=1` and the same `parent_msg_id`, this row parks as
`receipt_duplicate_parent`. One parent, one receipt pair, ever: this is what stops a
peer from turning one message into an unbounded stream of closes with fresh `msg_id`s.

**Step 7 — the guard.** §3.6.4.

**Step 8 — the budget, reserved not counted.** Inside the same local transaction that
inserts the `ACKING` decision, D2 counts its own journal rows with `autoclose=1`,
`parent_msg_id` distinct from this one, `state` in `ACKING`, `ACKED`, `COMPLETING` or
`COMPLETED`, and `first_seen` in the half-open window `[now-60m, now]`. At 20 the row
parks as `receipt_budget` and alerts. Because the reservation is the durable decision
itself, a pending close occupies a slot before its ack, the count survives a restart,
and a burst cannot slip past the cap while completions are delayed. Recovery
completions (the "daemon already holds it" case, §3.6.7) bypass the count: they are not
new decisions.

**Why the text carrier cannot smuggle a task.** In the marker arm the body must equal a
fixed JSON document byte-for-byte; in the literal arm one of two ASCII literals. One
extra byte — space, newline, punctuation, a verb, a URL, a homoglyph — fails equality
and parks. The literal carries at most one bit, and both values mean "close me". The
other fields cannot carry a task either: `in_reply_to` must resolve to our own outbox
row for the same peer, and `content_type` must be empty in the literal arm. The close
performs **no** action: no brain call, no send, no memory write, no thread. A
pre-arranged code in that bit buys the sender nothing beyond a closed row; it cannot
cause work and it cannot make this node emit a message.

**Ambiguity is never resolved in the sender's favour.** A missing field, a value of the
wrong type, an unrecognised mode, a parse error, a contradictory helper response: park.
There is no best-effort branch.

#### 3.6.3 What the responder does, and how it survives a crash

The close is a small state machine over existing journal states plus additive columns:
`autoclose`, `audited`, `carrier`, `parent_msg_id`, `guard_rule`, and an
`audit_intent` row keyed by `msg_id`.

1. **One transaction**: insert `state='ACKING'`, `autoclose=1`, `audited=0`,
   `reason='receipt_auto_closed'`, `thread=<in_reply_to>`,
   `carrier`/`parent_msg_id`/`guard_rule` as decided, the budget reservation (§3.6.2
   step 8) and an `audit_intent` row. `admitted=0`, so the answerer never picks the row
   (`work()` selects `admitted=1`, `a2a_responder.py:583-593`).
2. `ack` with the claim. `ack()` branches on `autoclose` **before** today's
   `not admitted -> rejected` rule, so the row becomes `ACKED` and `wake` is not set. A
   retried ack with the same claim is idempotent (`local.go:708-714`).
3. `complete` with outcome `done` and `--text receipt_auto_closed`. The text is a fixed
   code, not a body: it appears only as the receipt's `detail`. `apiComplete` accepts
   it for a non-L3 row (`local.go:772-774`).
4. on `COMPLETED`, export the audit: write the `receipt_autoclose` event from the
   stored `carrier`, `parent_msg_id` and `guard_rule`, then set `audited=1`. The intent
   row is the durable record: a crash between `COMPLETED` and the export is retried by
   `maintenance()` on every cycle, not only at start-up, and the export runs at start-up
   too. A crash after the write and before `audited=1` produces a second raw line for
   the same `msg_id`; the reader de-duplicates by `msg_id` and counts **logical**
   events, so the guarantee is "exactly one logical event per close", not "exactly one
   line".

Consequences, each asserted:

- **no brain call**: `wake` is not set, and `think()` runs only for `ACKED` rows with
  `admitted=1` (`a2a_responder.py:395-397,500-512`);
- **no reply body**: the only outbound envelopes are the daemon's own `kind: receipt`
  pair. No `msg.text`, no `msg.reply`, no draft, no `send` call;
- **no new thread**: `thread` is the parent, no `record` runs, no memory turn is
  written;
- **no queue budget**: `admitted=0`, and `depth()` counts only `admitted=1`
  (`a2a_responder.py:556-558`);
- **no loop**: a receipt is never receipted (`sync.go:615`), so the peer applies both
  receipts to its outbox and emits nothing back. One exchange, not a conversation.

Crash windows. Recovery reads **daemon state first**, then local state: the local row
alone cannot tell "ack landed but was not recorded" from "ack never landed".

| Crash point | Recovery |
|---|---|
| after insert, before ack | `ack --claim-only` answers NOT_TAKEN: the row is still AVAILABLE. Flag on → ack + complete; flag off → park `receipt_autoclose_off` |
| after the daemon ack, before the local `ACKED` | `claim-only` answers OK: the daemon holds the row for our claim, so a processed receipt is already out. Complete **regardless of the flag** |
| after ack, before complete | complete; the outcome receipt is owed by the daemon and idempotent |
| after daemon `complete`, before the local transition | retry gets `ALREADY_COMPLETED`, which under our claim proves our committed `done`; transition `COMPLETED` once |
| after `COMPLETED`, before the export | `maintenance()` retries from the intent row |
| after the export, before `audited=1` | duplicate raw line, one logical event after de-duplication |
| the row is gone (expired, pruned) | NOT_FOUND is ambiguous — it does not prove the ack never committed. Park `receipt_recovery_ambiguous` and alert; never complete on absence |
| the API stays unavailable | retry with backoff; after five failed cycles park `receipt_recovery_ambiguous` and alert; never complete on a guess |

Only affirmative daemon evidence completes a close, and only affirmative evidence that
the daemon still holds the row permits a rollback park.

#### 3.6.4 Ordering relative to the guard, and what the guard can actually say

Order inside `receive()`:

1. dedupe (existing) — a known `msg_id` is a no-op, so a replay closes nothing;
2. S7 inbound `scan` (§4.5);
3. D2 steps 1–6;
4. guard: `a2a-mem guard --msg-id <id> --json`, blocking;
5. budget, ack, complete (§3.6.2 steps 8–9).

**The licence is a DENY, and the rule must be `R2` or `R5`.** Exit 3 with a
schema-valid `{"verdict":"deny","rule":"R2"|"R5"}` licences the close. Everything else
parks:

- exit 0 (`ALLOW`) → `receipt_guard_allow`: guard and structure disagree and neither
  wins;
- exit 3 with `ALLOW` in the JSON, or exit 0 with a DENY, or an exit code and a verdict
  that disagree → `receipt_guard_unevaluable`;
- exit 3 with any other rule → `receipt_guard_rule`;
- exit 2, a missing helper, a timeout, a malformed answer, duplicate JSON keys, a
  missing or wrongly typed field, trailing garbage, an undefined exit code →
  `receipt_guard_unevaluable` plus a critical alert.

Strict parsing is part of the contract: one object, unique keys, `verdict` and `rule`
both present and strings, `verdict` in `{allow, deny}`, nothing after the object.

**The loop checks, answered instead of waved at.** The guard returns the first rule
that denies, and R5 precedes R4, A5, R7, R6, A6 and R3. For a non-human sender it
always reports `R2` or `R5`, and the loop rules are never reached — today as well,
where the same row parks. Both round-13 reviews asked what evidence D2 has that the
loop checks ran; the answer is that D2 does not rely on the guard for them:

- **replay** — bound to `msg_id` (dedupe, step 1) **and** to the parent (step 6): one
  close per message and one per parent, so fresh `msg_id`s do not multiply closes;
- **round cap and tripwire** — a close writes no turn, sends nothing and starts no
  thread, so it cannot extend an agent chain;
- **budget** — step 8 counts reserved closes per peer per hour and parks past 20,
  because the guard's budget counts auto-sends and a close sends no message.

So the guard stays a single-verdict "may this be answered?" check, and the loop
questions D2 needs are answered by the close's structure plus two explicit limits. The
"any other rule → park" branch guards against a future reordering or a new rule; it is
not a claim that those rules run for a non-human sender. Changing `a2a_mem.py` to
report every matching rule was considered and rejected: it alters an approved component
and its tests to learn what the close's structure already guarantees.

R5 keeps its meaning: the sender is still non-human and nothing is answered.

#### 3.6.5 Explicitly not auto-closed

These park, with the reason from the ladder:

- any question, request, instruction or task, however phrased: it is not a carrier, so
  `non-human sender` — in the marker arm, if the media type somehow matches, the body
  is not the document and it is `receipt_shape_invalid`;
- a literal that differs by one byte, by case, or is any other text (`non-human
  sender`: it is not a literal carrier at all);
- anything with an attachment, `payload_refs`, or `kind=file` (`non-human sender`);
- any L3 reference, L3 outcome, L3 content type (`non-human sender`), or a marker reply
  whose parent is L3 or of unknown class (`receipt_l3_parent`);
- any kind other than `msg.text`, including `receipt` (`non-human sender`);
- a media type that is not exactly the marker — parameterised, cased, padded, suffixed
  (`non-human sender`); a marker body with an extra key, whitespace or a trailing byte
  (`receipt_shape_invalid`);
- a missing, unknown, receipt-kind, wrong-peer, L3 or not-yet-accepted `in_reply_to`
  (`receipt_link_unverified` / `receipt_l3_parent`);
- a sender the resolver does not list as an agent and that is not `operator`, or a
  `(node, agent)` pair the operator has not declared (`receipt_sender_unverified`);
- guard `ALLOW`, an unexpected rule, an unusable or contradictory verdict
  (`receipt_guard_*`);
- a second close for the same parent (`receipt_duplicate_parent`);
- the 21st reserved close to one peer in an hour (`receipt_budget`);
- a secret-scan refusal or an L3 shape error on a non-human row (`scan_refused`), an
  unavailable scanner (`scan_unevaluable`), both with an empty body;
- a recovery that cannot prove what the daemon did (`receipt_recovery_ambiguous`);
- any classification uncertainty or exception;
- a row already PARKED by an earlier responder — **no retroactive sweep** — and a node
  with the mode `off` behaves exactly as today (§1.2).

#### 3.6.6 Audit, metrics, and what the overnight watch looks for

- journal: `state=COMPLETED`, `outcome=done`, `reason=receipt_auto_closed`,
  `autoclose=1`, `audited=1` once exported, plus `carrier`, `parent_msg_id`,
  `guard_rule`;
- audit event `receipt_autoclose`, exported from the durable intent row written with
  the decision and retried by `maintenance()` until it lands (§3.6.3). Fixed fields:
  `{msg_id, from, from_agent, kind, carrier, parent_msg_id, guard_rule}` — no body, no
  text, no excerpt. §4.6 gains the event and its field names;
- every refusal writes its ladder reason on the PARKED row, from the fixed set
  `non-human sender`, `scan_refused`, `scan_unevaluable`, `receipt_sender_unverified`,
  `receipt_shape_invalid`, `receipt_link_unverified`, `receipt_l3_parent`,
  `receipt_duplicate_parent`, `receipt_guard_allow`, `receipt_guard_rule`,
  `receipt_guard_unevaluable`, `receipt_budget`, `receipt_recovery_ambiguous`,
  `receipt_autoclose_off`.

`responder status --json` gains `autoclosed` next to `parked`, `failed`, `rejected`
(`a2a_responder.py:560-579`).

Four alerts and two caps, named so the watchdog can implement them:

1. `receipt autoclose` — a close happened; a burst is a symptom, not a control;
2. `receipt guard unevaluable` — critical;
3. `receipt autoclose mismatch` — the set comparison below fails outside the window;
4. `receipt recovery ambiguous` — a row the daemon may or may not have taken;
5. cap: the 21st reserved close to a peer in an hour parks (`receipt_budget`);
6. cap: a second close for a parent parks (`receipt_duplicate_parent`).

**Legitimate close vs stuck message**, for the overnight watch:

| Reading | Legitimate auto-close | Stuck or suspicious |
|---|---|---|
| journal state | `COMPLETED` | `PARKED`, `STUCK`, or ACTIVE past the watchdog thresholds |
| reason | exactly `receipt_auto_closed` | `non-human sender` (not recognised as a receipt by the current mode) or a `receipt_*` reason naming the failed step |
| audit | ≥ 1 logical `receipt_autoclose` for that `msg_id` | a `COMPLETED`+`autoclose=1` row with no logical event past the window, or `audited=0` past the export window |
| correlation | the event's `msg_id` equals the closed row's id; `parent_msg_id` equals the verified `in_reply_to`; the **receipt pair names the closed `msg_id`**, not the parent | an event whose `msg_id` has no row; a close with no pair; a pair naming a different id |
| outbox | our own outbox does not grow: a close sends no message. The pair appears on the peer's node, addressed to the closed `msg_id` | a message row, a draft, or a new thread on our side |
| latency | closed within two poll intervals of `first_seen` | closed minutes later, or re-closed (which step 6 forbids) |

Two corrections that matter for building the watch. The receipt pair acknowledges the
**closed inbound message** (the carrier we acked), not the older parent we sent, so the
pair is looked up by the closed `msg_id`; `parent_msg_id` is audit context only, and two
carriers can share a parent, so it cannot be a key. And our own outbox is the wrong
place to look for the pair: it lands on the peer, and the bench asserts it there.

The set check compares **sets**, not counts: the set of `msg_id`s with a logical
`receipt_autoclose` event must equal the set of rows with `autoclose=1` and
`state='COMPLETED'`, over rows older than five minutes so a close mid-flight is not a
false alarm. Equal counts can hide an orphan event and a missing one; set difference
cannot. Duplicates are de-duplicated by `msg_id` before the comparison.

#### 3.6.7 Rollback

- **Kill switch:** `A2A_RECEIPT_AUTOCLOSE=off`, read at start-up from the responder
  environment. There is no live reload: the responder reads its configuration once
  (`a2a_responder.py:30-63`). Rollback is a **restart**, which is the documented
  responder rollback anyway (§5). An environment variable cannot change inside a
  running process, and the design says so rather than implying otherwise.
- **Safe default:** unset means the mode Q8 selects (`marker`). An unrecognised,
  empty-after-trim or unreadable value means `off`, with **one** start-up alert per
  process naming the value class and never the value. A typo must narrow the feature,
  not widen it, and must not take the responder offline the way the loader's integer
  checks would (`a2a_responder.py:57-63`).
- **Cutoff is the daemon ack, proven affirmatively.** A row in `ACKING` with
  `autoclose=1` is reconciled with `ack --claim-only` (`local.go:690-707`) before
  anything else:
  - OK → the daemon holds it for our claim, so a processed receipt is already out: the
    close **completes regardless of the flag**. Parking would contradict a receipt the
    peer already has;
  - NOT_TAKEN → the daemon has not taken it: with `off`, park `receipt_autoclose_off`;
    with the mode on, ack and complete;
  - NOT_FOUND, a timeout, an ownership conflict or any other result → ambiguous: retry
    with backoff, and after five cycles park `receipt_recovery_ambiguous` and alert. A
    rollback park happens only on affirmative evidence that the ack never committed.
- **Already closed:** terminal. Re-opening them is a different decision, and they were
  no-ops (no answer, no memory, no thread).
- **Data:** additive columns and one new table for the intent, with defaults; older
  binaries read the database. The outbox gains two nullable fields (§3.6.9). No
  envelope change, no protocol change.

So "a close never half-lands" holds in the only sense that matters: before the daemon
ack it can still park, after the daemon ack it always completes, the budget slot is
reserved with the decision, and the audit event is retried until it exists.

#### 3.6.8 Tests — A11 matrix

Bench cases run on node B (§3.1) with the fake brain, a recording `a2a-mem` stub and a
recording recorder; "no brain" means zero recorded calls, "no ack" means the recorder
saw no ack. Every case asserts journal state, reason, the logical event set, the outbox
kind set, the brain count, and — for a close — exactly one processed plus one outcome
receipt addressed to the closed `msg_id`. Every D2 park asserts **zero ack and zero
complete**.

| # | Case | Expected |
|---|---|---|
| 1 | agent peer with a declared pair, marker + exact document, parent `ACCEPTED`, same peer; run once under `marker`, once under `marker+literal`, once with the mode unset | COMPLETED `done` `receipt_auto_closed`, carrier `marker`; one logical event; brain 0; one processed + one outcome receipt on the closed `msg_id`; no message row; no memory turn. Unset behaves as `marker` |
| 2 | marker content type with body variants: extra key, whitespace, trailing newline, different key order, valid prefix + extra bytes, empty body | each `receipt_shape_invalid` (carrier matched, body did not) |
| 3 | marker media-type variants: `; charset=utf-8`, `Application/...`, trailing space, empty content type in `marker` mode | each `non-human sender` |
| 4 | `marker+literal`: `ACK` and `RECEIPT` close with carrier `literal`; `ack`, `ACK `, `ACK.`, `ACK please`, `received`, a sentence park; marker content type + body `ACK` | two closes; every variant `non-human sender`; the marker-plus-`ACK` row `receipt_shape_invalid` |
| 5 | link variants: no `in_reply_to`, bad grammar, unknown id, parent kind `receipt`, parent peer another node, `QUEUED`/`WAITING_PATH`/`IN_FLIGHT`/`UNPROCESSED`/`FAILED_UNDELIVERED`, unknown state, status error/timeout/malformed, `content_type` key absent, `content_type_known=false` | each `receipt_link_unverified` |
| 6 | each of the six accepted states as a parent | six closes (one per state) |
| 7 | identity: undeclared `(node, agent)` pair; declared `operator` pair; a name listed as both human and agent with a declared pair; empty `A2A_AGENT_NODES` | first `receipt_sender_unverified`; `operator` and the overlap close; empty map → `receipt_sender_unverified` |
| 8 | roster file unreadable | no poll, no decision, no park; alert; the row stays AVAILABLE |
| 9 | human controls: a question (brain called, no `receipt_autoclose`); the marker (same); a pure acknowledgement (scanner exit 4 → acked and completed as §4.5 says, brain called) | existing path unchanged in all three; none of these rows carries `autoclose=1` |
| 10 | scanner on a non-human candidate: exit 2, missing, timeout, exit 1, exit 3, an L3 shape error | `scan_unevaluable` for the first four, `scan_refused` for exit 3 and the L3 shape error; every one PARKED with an **empty body**, zero ack, zero complete, audit and alert preserved |
| 11 | guard: exit 2, missing, timeout, malformed JSON, duplicate keys, missing `rule`, `rule` as a number, trailing garbage, exit 0, exit 0 + DENY, exit 3 + ALLOW, exit 3 with `R4`/`A5`/`R7`/`R6`/`R3` | `receipt_guard_unevaluable` for unusable and contradictory, `receipt_guard_allow` for exit 0, `receipt_guard_rule` for the loop rules; zero ack, zero complete in every row |
| 12 | agent and operator senders against the **real** `a2a-mem` (not the stub) | both DENY with `R5`, both close; if the real guard treats `operator` as a person, the row parks `receipt_guard_allow` and the fixture records it (safe, and it would mean the feature is inert for `operator`) |
| 13 | crash windows: after insert; after the daemon ack before `ACKED`; after ack before complete; after daemon complete before the local transition; after `COMPLETED` before export; after export before `audited=1` | six windows, restart between each: one COMPLETED, one pair, one logical event, zero brain calls; window two completes under `off` |
| 14 | recovery ambiguity: the row expired/pruned; five failed `claim-only` cycles | `receipt_recovery_ambiguous` + alert; never acked, never completed on a guess |
| 15 | replay: the same marker `msg_id` three times; a replayed signed wrapper three times | one close, one logical event, one pair, zero brain calls |
| 16 | second close for the same parent with a fresh `msg_id` | `receipt_duplicate_parent` |
| 17 | mode `off`; an unrecognised mode value | today's behaviour, `non-human sender`; one start-up alert for the unknown value, once per process |
| 18 | rollback: decision in `ACKING`, daemon has not taken it, restart with `off`; decision in `ACKING`, daemon has taken it (`claim-only` OK), restart with `off` | first `receipt_autoclose_off`, not acked; second COMPLETED, not parked |
| 19 | budget: 21 fresh `msg_id`s on 21 distinct parents to one peer, completions delayed, with a restart in the middle | first 20 COMPLETED; the 21st `receipt_budget` + alert |
| 20 | vetoes: marker + attachment (`payload_refs` → `blobs`); marker + `kind=file`; an inbound L3-typed row injected; a marker reply whose parent is L3 | first two `non-human sender`; the L3 row `non-human sender`; the L3 parent `receipt_l3_parent` |
| 21 | two closes sharing a parent; one pair deliberately lost; the watch set check run over both | both closes COMPLETED; the watch reports a mismatch naming the `msg_id` whose pair is missing, and does not name the shared parent |
| 22 | Go: a `kind: receipt` envelope is ingested; the status projection for a sent row; a row written before the migration | no inbox row (`opview.InboxFilter`), outbox advances, no receipt emitted; `content_type` and `content_type_known` always present and correct; the pre-migration row returns `known=false` |

A11's PASS is the bench run of 1–21 **plus** the Go case 22. Case 12 keeps the stub
honest, case 21 keeps the watch honest, and case 22 keeps the §0.6 premise and the
step-5 read honest. Every case writes an evidence line in the same `evidence.jsonl` as
the other A-steps, with its computed PASS.

#### 3.6.9 Slice and dependency

- **Files:** `tools/responder/a2a_responder.py` (`receive`, `ack`, `maintenance`,
  `snapshot`, recovery and export), `tools/responder/a2a_responder_cli.py` (status
  field), `tools/responder/test_a2a_responder.py` (unit tests), bench cases under
  `tools/responder/bench/` (created by S8), `deploy/responder-watchdog.md` (the
  watchdog query and thresholds live in that document; no new script), this document;
  and in Go:
  `internal/store/store.go` (`OutRecord.ContentType`, `OutRecord.ContentTypeKnown`, one
  additive migration), the outbox write in `internal/daemon/local.go` (`apiSend`) and
  its read in `GetOut`/`StatusOf`, `internal/localapi/localapi.go` (`Status` gains both
  fields), plus a Go test next to the existing store tests. No envelope change, no
  protocol change, no `a2a_mem.py` change, no change to send behaviour.
- **S1 — file overlap, not a semantic dependency.** The L3-parent veto is
  receiver-side (§3.6.2 step 5) and works against a peer that never had S1; the only
  overlap is `internal/daemon/local.go`, which S1 also edits. S9a merges **after S1**
  for that reason alone, and the earlier "S1 makes this safe" argument is gone because
  it was not true of a hostile peer.
- **S7 — real conflict, same function.** `receive()` gains the scan; `ack()`,
  `maintenance()` and the state machine gain branches. **S7's `receive()` change lands
  before D2**, because classification must run after the inbound scan and the ack must
  sit after S7's exit-4 routing.
- **S2, S5, S6 — shared test file only.** D2 edits `test_a2a_responder.py`, which S2 and
  the gap tests also edit; different functions, one implementer or an agreed merge
  order.
- **S8 — the harness owns the bench.** **S9a** = implementation, migration, unit tests
  and the Go case 22, merging after S1 and after S7's `receive()` change, in parallel
  with S3/S4. **S9b** = A11 bench cases 1–21, authored with the S8 harness and run in
  the gate bundle. S9a lands before S8 starts so the bench has something to exercise.
- **Independent of S2.** Nothing in D2 reads the memory path or the `receipts` table;
  the only shared artefact is the test file.

#### 3.6.10 Residual limits, stated

- **Default mode.** With `marker` (Q8), a peer that cannot set a content type still
  parks its confirmation — and MCP cannot set one at all (§0.6). The default fixes the
  structural case; the `msg.text` acknowledgement class the watch saw needs the literal
  carrier, which is opt-in. Not hidden.
- **Deployment precondition.** `A2A_AGENT_NODES` ships empty, so D2 closes nothing
  until the operator declares its pairs. That is the fail-closed default, and it is a
  deployment step, not a code risk.
- **Guard masking.** For a non-human sender the guard reports R2 or R5 and never a loop
  rule; D2 answers the loop questions with the close's structure, one close per parent
  and the budget (§3.6.4). It changes the row's disposition, not the guard's verdict.
- **One bit.** The literal carrier conveys one bit. A pre-arranged code is possible in
  any channel; here it buys only a closed row, because the close performs no action.
- **Roster overlap.** A name in both raw lists is resolved to agent, and with a declared
  pair a receipt-shaped message from it closes. That is the resolver's answer, used
  everywhere else; it is an operator configuration error, not a D2 judgment.
- **Delivery race.** A confirmation that arrives before the peer's processed receipt
  reaches us sees `IN_FLIGHT` and parks as `receipt_link_unverified`. Nothing retries it
  automatically (no retroactive sweep), so a legitimate confirmation can be lost to the
  race; the operator sees the reason and can re-drive it.
- **Pre-migration parents.** A message sent before the outbox stored its class has
  `content_type_known=false` and parks. D2 never guesses a class.
- **Local agent scope.** If the status projection names no sending agent, a receipt for
  a message any local agent sent to that peer counts. The peer and parent checks still
  bind it; this is a verification item for the implementer.
- **Trust in the local daemon.** The parent check trusts the local outbox read; a
  compromised daemon is out of scope for the responder, as in §4.8.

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
  (§3.6.4). The human path keeps `rejected`;
- an **L3 shape error** on a human row keeps its own route (§4.3, `rejected` with the
  fixed reason); the D2 ladder never runs for it, because the sender is human;
- exit 4: journal the text, no answer, ack, state DONE (an ack is not a secret) —
  **for a human sender**. A non-human sender is not acked on this branch: exit 4
  says only that the body is an acknowledgement, and whether a non-human
  acknowledgement may be closed is D2's decision (§3.6.4), which runs next and
  parks the row when its structure does not qualify;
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
outcome, reason (fixed enum),
carrier, parent_msg_id, guard_rule (receipt_autoclose only)
```

`receipt_autoclose` carries only `msg_id`, the peer/agent, `kind` (the envelope kind,
`msg.text`), `carrier` (`marker` or `literal`), `parent_msg_id` and `guard_rule`; it is
exported from the intent row written with the decision and retried by
`maintenance()` until it lands (§3.6.3, §3.6.6). The `reason` enum gains the D2 park
codes, all fixed strings with no interpolated value: `non-human sender`,
`scan_refused`, `scan_unevaluable`, `receipt_sender_unverified`,
`receipt_shape_invalid`, `receipt_link_unverified`, `receipt_l3_parent`,
`receipt_duplicate_parent`, `receipt_guard_allow`, `receipt_guard_rule`,
`receipt_guard_unevaluable`, `receipt_budget`, `receipt_recovery_ambiguous`,
`receipt_autoclose_off`.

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

Rollback per node:
- binary: `a2a.bak-<UTC>`, service restart.
- responder: stop → delivery-only; messages stay AVAILABLE (A10).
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

### 6.2a ARCH-341 addendum D2 — 1.5 d

| Work | Files | Effort |
|---|---|---|
| ladder steps 1–9, carrier tags, guard gate, journal columns, budget reservation, recovery and export intent, ack/complete | `tools/responder/a2a_responder.py` | 0.5 |
| outbox class: `OutRecord.ContentType` + `ContentTypeKnown`, additive migration, write in `apiSend`, read in `GetOut`/`StatusOf`, `Status` fields, Go test | `internal/store/store.go`, `internal/daemon/local.go`, `internal/localapi/localapi.go` | 0.3 |
| unit tests: ladder refusals, six crash windows, ambiguous recovery, replay, duplicate parent, budget across restart | `test_a2a_responder.py`, an `opview` test | 0.3 |
| A11 bench cases 1–21 (S9b, with the S8 harness) | `tools/responder/bench/` | 0.3 |
| `autoclosed` status field, watchdog set check, four alerts and two caps | `a2a_responder_cli.py`; `deploy/responder-watchdog.md` (query, thresholds; no new script) | 0.1 |

1.5 d, up from 0.9 in revision 12. The growth is the outbox class (a store field, a
migration and a send-path write: without it the L3 veto would be a guess), the
ambiguous-recovery path, the reserved budget and the intent-row export. Still no
protocol change, no envelope change, no change to send behaviour, no new tool.

### 6.3 ARCH-342 — 4.4 d

| Work | Files | Effort |
|---|---|---|
| classification, reference validation, allow-list, replies, codes | `internal/daemon/local.go`, `internal/localapi`, `internal/cli/commands.go` | 1.2 |
| completion vocabulary | `internal/daemon/local.go` | 0.2 |
| CLI + blob refusal | `internal/cli` | 0.4 |
| `internal/l3scan` + shared fixtures + `scripts/rollback-l3-drain.sh` | Go/Python | 0.4 |
| inbound scan + responder hygiene | `tools/responder/a2a_responder.py` | 0.9 |
| memory L3 mode + exit 6 + HMAC ref id | `tools/memory/a2a_mem.py` | 0.5 |
| SPEC exit-code row `8 POLICY_REFUSED` for **both** L3 codes | `docs/SPEC.md` §9 exit-code table | 0.1 |
| tests 1–19 + per-sink controls | Go and Python tests | 0.7 |

Total **13.9 engineering days** (12.4 for ARCH-340/341/342 plus 1.5 for D2), plus
the review rounds already run and a 48 h soak after the gate. Calendar: about 3
weeks, excluding the freeze.

### 6.4 Parallel vs serial

- Parallel: 341a tests, 340a identity, 342a send (different files/functions); **D2
  implementation (S9a) with S3 and S4** once S1 has landed (shared `local.go`) and
  S7's `receive()` change is in.
- Serial: 342a → 340d; D1 → A2/A3; S1 → S9a (file overlap on `StatusOf`, not the
  L3 veto); S7's `receive()` → S9a (same function and state machine); S9a → S8 (the
  bench needs the code); S9b inside S8 (the harness owns the bench); 341c → gate;
  gate → rollout.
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
9. **S9a = D2 implementation** (§3.6): the ladder, carrier tags, guard gate, journal
   columns, budget reservation, recovery and export intent, ack/complete, unit tests,
   the outbox class field with its migration, and the Go invariant (case 22). Runs in
   parallel with S3/S4 once **S1 has landed** (shared `internal/daemon/local.go`) and
   **S7's `receive()` change is in**; before S8 so the bench has the code. **S9b = A11
   bench cases 1–21**, authored with the S8 harness and run in the gate bundle. No
   protocol change, no change to send behaviour, no `a2a_mem.py` change.

---

## 7. Decision record and open questions

Q1, Q2 and Q6 are **decided by Captain** and are normative for implementation.
Q3–Q5, Q7 and Q8 remain design recommendations, as noted.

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

**Q6 — client minimum: DECIDED.** Gate evidence is **Grok CLI + Claude Code full
round trip**; Codex gives handshake + `a2a_whoami` + `a2a_inbox` if it is reachable,
and the full round trip only if it is available (§2.11, §3.5 item 6). Grok or
Claude missing fails the gate item; an unreachable Codex is recorded as such.

**Q7 — purpose allow-list ownership.** The operator maintains it in node config
(`A2A_L3_PURPOSES`); a new purpose is a config change, not a message. No question
for Captain unless he wants a different custodian.

**Q8 — D2 carrier default and the literal arm: recommendation, awaiting Captain.**
Recommendation: ship `A2A_RECEIPT_AUTOCLOSE=marker` as the default, with `off` as the
rollback and `marker+literal` as an opt-in. Said plainly: **the default does not close
the class the watch actually saw.** A peer that cannot set a content type still parks
its confirmation, and MCP cannot set one at all (§0.6), so `marker` fixes the
structural case only. The literal arm covers the `msg.text` acknowledgement class, but
it rests on an exact-bytes argument instead of on a media type a sender must choose.
The operator has replaced the text acknowledgement with a receipt ack; that removes
the source, but it is a habit, not a control, so the design does not depend on it.
**The open question for Captain:** leave the literal arm off by default
(recommended), or enable `marker+literal`. Either answer changes the mode table in
§3.6.2, the default named in §3.6.7 and §3.6.10, and this entry — nothing else; A11
case 1 runs the close under both modes and with the value unset, so no fixture
changes. This is the only D2 item still open; everything else in §3.6 is stated as
design, not as a choice.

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

**Revision 12–15 / D2 review.** Three rounds, each to both lanes, every one
**CHANGES_REQUIRED** on both sides: round 12 (`7cfb4becc13f`, `366057fc9556`; 10 and 8
blockers), round 13 (`93638aae5a1a`, `4d5bc4df8cd0`; 8 and 4), round 14
(`09946b558249`, `e88fbc35bb30`; 4 and 8). Each round found real defects, and revision
15 is the response to the third: the carrier is now a tagged variant so steps 2 and 4
cannot disagree, the parent's class is stored on the outbox rather than guessed, the
sender needs a declared node/agent pair, one close per parent plus a reserved budget
bounds fresh-ID replays, the receipt pair is joined to the closed message rather than
the parent, and recovery refuses to act on absence. Per-finding dispositions are in
`docs/design/a2a-program-v0.1-reviews.md` §13. **No approval is claimed for D2** — a
round 15 closure pass is the next step, and D2 implementation waits for Captain's
release like the rest of the design. Q8 (the literal-carrier default) is the one D2
question still with him.
