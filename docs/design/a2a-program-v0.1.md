# A2A program design v0.1 — MCP adapter, responder acceptance gate, L3 boundary

Status: **revision 11**, design only. **No production code is changed by this document.**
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

None of this changes a decision. It changes what "implement" means: 340 extends an
existing surface, 342 adds a new one, 341 adds tests **and fixes D1**.

---

## 1. Scope, non-goals, dependencies, order

### 1.1 Scope

- **ARCH-340** — MCP adapter: mandatory agent bearer and expected principal,
  `whoami`, attach confinement, `in_reply_to`/`corr`, guard gating bound to the
  draft, L3 `data_class`, error contract, client configuration, tests.
- **ARCH-341** — responder v0.2 acceptance gate: tests for the seven Grok gaps, the
  D1 memory-path fix (§0.5), a repeatable A1–A10 procedure with retained evidence,
  non-circular regression, and a written gate verdict.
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
7. ARCH-341 acceptance harness and A1–A10 run.
8. Gate review by Captain; only then any rollout discussion.

D1 comes early because A2/A3 cannot run without it, and every later A-step assumes
a working memory path.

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

### 3.3 A1–A10 procedure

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
3. A1–A10 each with a log, an evidence line, computed **PASS**;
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
- exit 4: journal the text, no answer, ack, state DONE (an ack is not a secret);
- exit 0: normal path;
- exit 2, missing helper or timeout: **refuse** — no journal write, no prompt,
  `rejected`, alert `scan_unevaluable`. An unavailable scanner must not silently
  disable A6 the way exit 2 silently disabled history (§0.5).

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
           inbound_secret_refused),
msg_id, from, from_agent, requester, to, data_class, request_id, operation,
ref_id (HMAC(handle), keyed by the node audit key), approval_id, approval_status,
outcome, reason (fixed enum)
```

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
2. Bench A1–A10 + MCP round trips (the gate).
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
| A1–A10 + mutation + evidence | `docs/design/evidence/…` | 0.9 |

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

Total **12.4 engineering days**, plus two review rounds and a 48 h soak after the
gate. Calendar: about 3 weeks, excluding the freeze.

### 6.4 Parallel vs serial

- Parallel: 341a tests, 340a identity, 342a send (different files/functions).
- Serial: 342a → 340d; D1 → A2/A3; 341c → gate; gate → rollout.
- Shared: `internal/daemon/local.go`, `internal/cli/commands.go`,
  `tools/responder/a2a_responder.py`. One implementer or explicit sequencing.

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
8. **S8** 341c bench/A1–A10/mutation/evidence; gate review.

---

## 7. Decision record and open questions

Q1, Q2 and Q6 are **decided by Captain** and are normative for implementation.
Q3–Q5 and Q7 remain design recommendations, as noted.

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

---

## 8. Assumptions and evidence index

- Protocol v1; no envelope change. A v2 window would move the marker to a field.
- Responder Python, transport Go.
- v0.2 A1–A10 match v0.1 + the ticket excerpt; if a row changed, one row of §3.3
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
`internal/store/store.go:109-139`,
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
