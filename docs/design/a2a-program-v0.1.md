# A2A program design v0.1 — MCP adapter, responder acceptance gate, L3 boundary

Status: **revision 2**, design only. **No production code is changed by this document.**
Branch: `design/a2a-program-v0.1` · Baseline: `main` @ `322d4ef`
Author: Mate (design host) · Decision owner: Captain · Final review: Grok
Tickets: ARCH-340, ARCH-341, ARCH-342 (parents ARCH-306, ARCH-335)
Normative input: `docs/design/a2a-data-boundary.md` @ `322d4ef`; decisions 1A, 2A, 3B.

Revision 2 incorporates the first external review round (Claude Code and Codex on
the sandbox host). Every finding and its disposition is in
`docs/design/a2a-program-v0.1-reviews.md`. The two blocking themes were:

- the acceptance gate asked for a build installed by a rollout that the gate was
  supposed to authorise (circular), and
- the L3 design constrained the *declared* L3 path but left free-text fields,
  old-peer behaviour and inbound journaling able to carry a value anyway.

Both are fixed below; the fixes are design changes, not wording changes.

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
- `a2a_guard` passes the draft on **argv** (`--check-text <text>`, `mcp.go:417-419`),
  the same leak class as ARCH-341 gap 7;
- `a2a_send --attach` accepts any path readable by the server process, with no
  confinement (`mcp.go:289-305`);
- no tests for principal, L3, attach confinement, or client configuration.

So ARCH-340 is **hardening plus four additions**, not a rewrite. This changes the
effort and the risk profile, and it means the transport contract is already fixed.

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
ARCH-342 is genuinely unimplemented, unlike ARCH-340.

**0.4 The responder is Python, the transport is Go.** The v0.2 responder lives in
`tools/responder/` (`a2a_responder.py` 655 lines, `a2a_responder_cli.py`,
`test_a2a_responder.py` 445 lines) with the guard and memory in
`tools/memory/a2a_mem.py` (1060 lines). The seven Grok gaps map to
`internal/daemon/sync.go` (principal), `internal/daemon/local.go` (claim/complete),
`internal/localapi/responder_identity.go` (status scoping),
`tools/responder/a2a_responder.py` (`found`, `record`) and
`tools/responder/a2a_responder_cli.py` (`doctor`).

None of this changes a decision. It changes what "implement" means for each ticket:
340 extends an existing surface, 342 adds a new one, 341 adds tests and evidence to
code that already exists.

---

## 1. Scope, non-goals, dependencies, order

### 1.1 Scope

- **ARCH-340** — MCP adapter: mandatory agent bearer, `whoami`, attach
  confinement, `in_reply_to`/`corr`, guard gating, L3 `data_class`, error contract,
  client configuration for Grok CLI / Claude Code / Codex, tests.
- **ARCH-341** — responder v0.2 acceptance gate: tests for the seven Grok gaps, a
  repeatable A1–A10 procedure with retained evidence, non-circular regression, and a
  written gate verdict.
- **ARCH-342** — L3 reference-only enforcement: constrained reference schema,
  send-path rejection (`L3_PAYLOAD_FORBIDDEN`), receive-side allow-list, blob
  refusal, responder journal/memory/log/prompt hygiene, audit fields, canary tests.

### 1.2 Non-goals (this phase)

- No production code, no deployment build, no node rollout (3B frozen).
- No protocol version bump, no envelope schema change (see 0.2).
- No new transport semantics; adapters do not invent delivery rules.
- No token or credential handling in this document or its artifacts.
- No raw L3 values anywhere: designs, tests, evidence and review inputs use
  synthetic canaries only.
- No MCP tool beyond the seven named in §2.3 (no delete, roster, key or service
  control).
- No **receive-side** daemon parsing of L3 semantics in v0.1; the daemon validates
  the reference shape on send and completion, and the responder validates on
  receive (§4.9).

### 1.3 Dependencies

- Go 1.22.2 official toolchain (the double-build used in ARCH-335) for build and
  test; vendored modules, `CGO_ENABLED=0`.
- Python 3.11+ for responder, guard and acceptance harness.
- A two-node loopback bench with a cuttable relay (§3.1) — no production data
  directory.
- The sandbox review path for the review chain (§9).

### 1.4 Implementation order after approval

1. ARCH-342 send-path classification and reference validation (it defines the
   `data_class` field the MCP tool exposes).
2. ARCH-340 bearer identity, `whoami`, attach confinement, `in_reply_to`.
3. ARCH-340 guard gating and `data_class` tool surface + docs/snippets.
4. ARCH-341 gaps 1–6 tests, then gap 7.
5. ARCH-342 responder hygiene (inbound scan, journal, memory, logs, prompt).
6. ARCH-341 acceptance harness and A1–A10 run.
7. Gate review by Captain; only then any rollout discussion.

Rationale: 342a and 341a are independent of 340a; the serial edges are 342a → 340d
(the tool exposes a validated field) and 341c → gate.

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

### 2.2 Identity: an agent bearer is mandatory

The rule: **identity comes from a bearer file the model cannot choose, and the
server refuses to start without one.**

- New flag `--token-file <path>` (env default `A2A_MCP_TOKEN_FILE`). It is
  **required**. There is no operator fallback: a missing token is a start-up
  failure (exit 1, one stderr line, no stdout). A model-facing process that
  silently defaults to the host-wide credential is the bug this ticket exists to
  prevent (review finding B2).
- `--allow-operator` exists only for an operator debugging a node by hand. It is
  refused when stdin is not a terminal, so it cannot appear in a client
  configuration and go unnoticed. The docs do not show it.
- The token file must be a regular file, owned by the server's uid, mode `0400` or
  `0600`; broader permissions are a start-up refusal naming the mode. The file must
  not be inside a directory another local account can traverse (deployment note,
  §2.10).
- At start-up the server calls `GET /local/v1/whoami` with the bearer
  (`NewClientWithToken`, `localapi.go:419-435`) and requires `kind == "agent"` and
  `scope == "agent:<node>/<agent>"` as embedded in the token. Any other answer,
  a 401, or no daemon is a start-up failure. The identity is cached for the process
  lifetime; the daemon re-checks every call, so a rotated token fails calls even if
  the cached identity is stale.
- `from_agent` for every send is the bearer's agent. Tool arguments never carry it;
  a supplied `from_agent` is refused with `AGENT_SCOPE`, matching `apiSend`
  (`local.go:353-357`).
- `a2a_inbox` sends no `agent` filter by default, so the daemon scopes it to the
  bearer's own queue including `all` and `stale` (`local.go:531-565`). An explicit
  `agent` different from the bearer is refused locally with `AGENT_SCOPE` before
  the call; the daemon enforces the same.
- `a2a_ack`, `a2a_complete` and `a2a_guard` act on a `msg_id`; the daemon's
  `findInbox` scopes writes to the bearer's queue. A foreign `msg_id` must fail
  with `AGENT_SCOPE`/`NOT_FOUND`; tests pin it (§2.11).

### 2.3 Tool surface (seven tools, no others)

| Tool | Arguments | Result |
|---|---|---|
| `a2a_send` | `to`, `text`?, `attach`?, `idem`?, `in_reply_to`?, `corr`?, `data_class`?, `ref`? | message id |
| `a2a_inbox` | `all`?, `stale`?, `agent`? | rows identical to `a2a inbox --json` |
| `a2a_ack` | `msg_id` | `acked <id> (<state>)` |
| `a2a_complete` | `msg_id`, `outcome` (`done`\|`failed`\|`rejected`), `text` | `<id> COMPLETED (outcome …)` |
| `a2a_guard` | `msg_id`, `check_text`? | `ALLOW …` or isError with the `DENY` line |
| `a2a_peers` | none | rows identical to `a2a peers --json` |
| `a2a_whoami` | none | `{scope, kind, node, agent, version}` |

Changes against the current six:
- `a2a_whoami` added (ARCH-340 requires it).
- `a2a_send` gains `in_reply_to` and `corr` (an MCP runtime could not thread a
  reply before this), `data_class` and `ref` (§4.3).
- `a2a_complete` gains `rejected` (the daemon accepts it, `local.go:805-808`).
- `a2a_guard` loses `cap`, `window_minutes` and `max_turn`: a model must not be able
  to raise its own budget. Limits come from the server configuration
  (`--guard-cap`, `--guard-window`, `--guard-max-turn`, defaults 20/60/3).

### 2.4 Request/response shapes

All tool results are `{content:[{type:"text",text:...}], isError?:true}`. The text
is the contract. No `structuredContent` in v0.1: it is not defined in
`2024-11-05`, and at least one target client negotiates that version (client
versions are not verified here; the design does not depend on them).

- `a2a_inbox` and `a2a_peers` return the exact JSON that `--json` prints, indented
  (`mcp.go:556-562`). Field names are the client model's interface; reshaping them
  is a silent break.
- `a2a_send` returns only the message id.
- `a2a_ack` / `a2a_complete` return one confirmation line naming the id and state.
- `a2a_guard` returns `ALLOW <rule-facts>` or `DENY <rule>: <reason>` verbatim.
- `a2a_whoami` returns one line of JSON with keys
  `{scope, kind, node, agent, version}` — the same names the daemon returns
  (`responder_identity.go:9-14`), plus `version`.

### 2.5 Error semantics

Three layers, and they must not be confused:

**Protocol errors (JSON-RPC `error`)** — frames and calls the server cannot
understand, per the MCP and JSON-RPC specs:
- `-32700` unparseable frame;
- `-32600` invalid request object (no method, or a method that is not a string);
- `-32601` unknown method;
- `-32602` unknown tool name, or `arguments` that is not an object / misses a
  required member / has the wrong type.

**Tool errors (`isError:true`)** — execution refusals only: every A2A refusal and
every policy refusal. Format `<tool>: <CODE>: <message>`, where `<CODE>` is the
daemon's code (`UNKNOWN_PEER`, `CONFLICT`, `AGENT_SCOPE`, `L3_PAYLOAD_FORBIDDEN`,
`L3_RECEIVER_UNVERIFIED`, …) or one of:
- `NO_DAEMON` — the write path needs the daemon and it is not answering;
- `GUARD_REQUIRED` — a reply was attempted without an ALLOW verdict for that
  `msg_id` (§2.6);
- `GUARD_DENIED` — the last verdict for that `msg_id` was DENY;
- `GUARD_UNEVALUABLE` — guard exit 2 or helper missing;
- `ATTACH_DENIED` — path outside the configured root, symlink, or non-regular file.

**Fixed strings.** Every message the model sees is a constant chosen by the server
or the daemon; no input is echoed. `L3_PAYLOAD_FORBIDDEN` is new and normative
(§4.3).

### 2.6 Guard gating and completion

- `a2a_guard` shells out to `a2a-mem guard`, resolving the helper from
  `A2A_GUARD_CMD`, `/usr/local/bin/a2a-mem`, then `PATH` (`mcp.go:477-495`).
- **Draft on stdin, never argv:** `--check-text-file -`, with the draft written to
  the child's stdin. The helper supports it (`a2a_mem.py:948-955`).
- Exit 0 → `ALLOW`; exit 3 → isError with the DENY line verbatim; exit 2, missing
  helper or 60 s timeout → `GUARD_UNEVALUABLE`. Exit 2 is never permission
  (`docs/loop-guard.md:111-113`).
- **Gating (new):** the server keeps an in-memory map `msg_id -> {verdict, at}`
  with a 10-minute TTL. `a2a_send` with `in_reply_to` is refused with
  `GUARD_REQUIRED` unless the map holds `ALLOW` for that id, and with
  `GUARD_DENIED` if it holds `DENY`. `a2a_complete --outcome rejected` is always
  allowed (declining is the safe direction). This makes "the MCP path does not
  bypass the guard" structural rather than advisory; a model can still choose not
  to answer at all, which is safe.
- The map is per process. Two MCP processes (two clients) do not share verdicts; a
  reply started in one must be guarded in that one. Documented in the tool text.
- `a2a_complete` without a prior `a2a_ack` is allowed by the daemon (it takes the
  row, `local.go:797-802`) but loses the processed receipt. The tool description
  says "ack first"; the acceptance tests require ack → complete. No second
  state check in the server: the daemon owns that transition and a copy drifts.

### 2.7 stdout/stderr, lifecycle, concurrency, signals

- stdout carries frames and nothing else. Every human sentence goes to stderr.
  `TestStdoutStaysPureJSONRPC` (`mcp_test.go:337`) is the regression, extended to
  cover a guard stderr write.
- The server writes no files, reads only the data directory and the token, and
  needs no privileges the caller does not already have.
- Notifications are logged to stderr and ignored (`mcp.go:138-143`). `ping` → `{}`.
- One request at a time, in frame order. A guard call blocks the loop for up to
  60 s; stated in the tool description. No goroutine pool: ordering is a feature.
- **Signals:** `SIGTERM` and `SIGINT` are handled explicitly: the handler closes
  the input side and the loop exits 0 after flushing. A blocked guard child is
  killed by its context timeout. The claim "stdin closes" is removed; signals do
  not close stdin.

### 2.8 Attach confinement (redesigned)

`a2a_send --attach` currently resolves any path (`mcp.go:289-305`) and the daemon
opens it later as its own user. Checking the path in one process and opening it in
another is a time-of-check/time-of-use hole, and a request-supplied root is not a
control.

Design:
- `--attach-root <dir>` (repeatable) is **server configuration**, not a request
  field. Default: no roots, attach disabled.
- The MCP server opens the file itself: it resolves the root with
  `filepath.EvalSymlinks` once at start-up, then walks the relative path with
  `openat`-equivalent semantics (an `openat` loop with `O_NOFOLLOW` on Go 1.22),
  rejecting `..`, symlinks, non-regular files, hardlinks to files outside the root
  (device/inode check with `fstat` on the opened descriptor).
- The server sends the **bytes**, not the path: new local API field
  `attach_data` (base64, ≤ 8 MiB) on `SendRequest`. The daemon writes a temp file
  under its spool, fsyncs, hashes and stores the blob. The path never crosses the
  process boundary, so there is no second open and no swap window.
- CLI `a2a send --attach` keeps the path form for an operator, but the daemon now
  requires the path to be inside its own configured `attach_root`
  (`A2A_ATTACH_ROOT`), opens it with `O_NOFOLLOW`, and refuses symlinks and
  non-regular files. This is a separate, narrower control than the MCP one.
- L3: `data_class:"L3"` plus `attach`/`attach_data` is refused before any read
  (§4.3), so a vault path never reaches the blob store.
- Tests: symlink escape, `..`, a path swapped between check and open (the bytes
  design makes it moot for MCP; the CLI path is tested with a racing rename), a
  hardlink, a FIFO, a device file, and a file over the size cap.

### 2.9 Compatibility and version negotiation

- `initialize` echoes a supported version, else `2024-11-05`
  (`mcp.go:177-195`). Capabilities are exactly `tools.listChanged:false`.
- Unknown request members are ignored by `encoding/json` on the request struct.
  Unknown tool arguments are ignored except `from_agent` and the removed guard
  limits, which are refused rather than silently weakened.
- Adding tools is backward compatible for clients that list tools; every new
  argument is optional.
- No protocol version bump in this phase.

### 2.10 Client configuration

Assumption stated once: the MCP server runs as an account that can read its own
agent token and traverse the data directory, and **cannot read another agent's
token**. On macOS and Linux that means one account per MCP client, or a token
directory mode `0700` owned by that account. Running Claude Code, Codex and Grok
CLI as the same account that holds `run/api.token` defeats the whole principal
design: a model with a shell tool can read the token and bypass the MCP surface.
The snippets are therefore per-client accounts.

Claude Code (`.mcp.json`):

```json
{
  "mcpServers": {
    "a2a": {
      "command": "/usr/local/bin/a2a",
      "args": ["mcp", "--data-dir", "/srv/a2a",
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
        "--token-file", "/srv/a2a-tokens/grok.token",
        "--attach-root", "/srv/a2a-outbox/grok"]
```

Wire verification, one session, no model (run per client host):

```sh
D=/srv/a2a; T=/srv/a2a-tokens/claude.token
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_whoami","arguments":{}}}'
} | a2a mcp --data-dir "$D" --token-file "$T"
```

Expected: three responses in order (initialize, tools/list with seven names,
whoami with `kind:"agent"`), no other stdout. The scripted round trip that proves
interoperability is in §2.11 and its evidence is part of the gate bundle (§3.5).

### 2.11 Tests for ARCH-340

Go tests in `internal/mcp` (loopback daemon where needed) unless stated:

Framing and protocol
1. `TestFramingMultipleFramesOneLineEach`.
2. `TestFramingBlankLinesIgnored`.
3. `TestFramingOversizedLineExitsNonZero` (8 MiB + 1).
4. `TestFramingInvalidJSONIsParseError` (`-32700`, id null).
5. `TestInvalidRequestObjectIs32600` (`method` not a string; no method with an id).
6. `TestUnknownMethodIs32601`.
7. `TestUnknownToolIs32602`.
8. `TestBadArgumentsIs32602` (arguments not an object; missing required; wrong type).
9. `TestNotificationGetsNoResponse`.
10. `TestInitializeNegotiatesVersion` (each supported + one unknown).
11. `TestToolsListIsExactlyEight`.

Identity and scope
12. `TestStartupFailsWithoutToken` (missing flag, missing file, empty file).
13. `TestStartupFailsOnBrokenToken` (401 from daemon).
14. `TestStartupFailsOnWrongKind` (operator token without `--allow-operator`).
15. `TestStartupFailsOnScopeMismatch`.
16. `TestTokenFilePermissionsRefused` (0644 refused).
17. `TestWhoamiReturnsBearerScope`.
18. `TestSendUsesBearerAgentAndRefusesFromAgentArg`.
19. `TestInboxDefaultAndAllAndStaleAreScoped` — seed two queues; no `agent` arg,
    `all`, `stale`; only the bearer's rows.
20. `TestForeignMsgIDRefusedForAckCompleteGuard`.

Tools
21. `TestSendCarriesInReplyToAndCorr` (the message that arrives at the peer has
    both).
22. `TestCompleteAcceptsRejected`.
23. `TestGuardDraftGoesOnStdin` — stub helper via `A2A_GUARD_CMD` records argv and
    stdin; assert no draft in argv, `--check-text-file -` present, stdin equals the
    draft.
24. `TestGuardExitTwoIsErrorNotAllow`.
25. `TestReplyWithoutGuardIsRefused` (`GUARD_REQUIRED`).
26. `TestReplyAfterDenyIsRefused` (`GUARD_DENIED`).
27. `TestReplyAfterAllowSucceeds`; verdict expires after 10 minutes.
28. `TestAttachOutsideRootDenied`; symlink, `..`, FIFO, hardlink, oversize.
29. `TestAttachDisabledByDefault`.
30. `TestL3SendRefusalPassthrough` (daemon `L3_PAYLOAD_FORBIDDEN` reaches the model
    with the code).
31. `TestStdoutStaysPureJSONRPC` (extended with a guard stderr write).

Client interoperability (evidence, not unit tests): the scripted session in §2.10
plus one `send → inbox → ack` per client, driven by the client's own MCP client,
with the receiver-side state captured (message id, state `TAKEN`, then
`COMPLETED`) and stored in the gate bundle. A round trip is not "passed" because a
model said so.

### 2.12 Rejected alternatives

- **A new MCP server binary/package.** The existing one is 720 lines and already
  tested; a second server doubles the surface and the drift.
- **`--agent <name>` instead of a token.** An unauthenticated name is an
  impersonation primitive; the daemon would have to trust it.
- **Operator fallback by default.** Rejected: it makes the identity boundary
  opt-in.
- **`structuredContent`.** Not in `2024-11-05`; no client needs it yet.
- **A `status`/`take` MCP tool.** Interactive runtimes do not need delivery state,
  and `take` duplicates ack semantics.
- **Server-side ack-before-complete enforcement.** The daemon owns that state
  machine.

---

## 3. ARCH-341: responder v0.2 acceptance design

### 3.1 Bench and isolation

One host, two nodes, loopback listeners, a **cuttable relay** between them,
throwaway keys, no production data directory.

```
/tmp/arch341-<run-id>/
  .bench-marker            random 32-byte marker written by the harness
  a/                       node A (sender) data dir, roster, keys
  b/                       node B (receiver) data dir, responder state, memory DB
  b/responder/             responder.sqlite3, memory.sqlite3, audit.jsonl, heartbeat
  relay/                   socat-style TCP relay A -> B (killable, no daemon stop)
  logs/                    one file per A-step
  evidence.jsonl           one object per step {step, ts, cmd, exit, verdict, artifacts}
```

- Roster: `a2a roster keygen` + `a2a roster sign`, throwaway coordinator key.
  Human `mark-test` with a human key. Nodes `a` (agent `op`) and `b` (agent
  `responder-test`). Node A's roster endpoint for B is the relay's address.
- Node B runs `tools/responder/a2a_responder.py` with
  `A2A_SCOPE=agent:b/responder-test`, `A2A_BRAIN_CMD` =
  `brain_wrapper.py --backend <fake>`, `A2A_JOB_HOME` a temp dir whose `jobs.json`
  disables the legacy cron job, `A2A_MEM_DB` inside `b/`, and an explicit
  `A2A_MAX_TURN` (§3.3, A5).
- The fake brain is deterministic but **question-bound**: the harness puts a random
  per-run token in the first question; the fake echoes it back in the conclusion,
  so A2/A3 can only pass if that token reached the brain through the persisted
  memory. A canned answer cannot pass.
- The harness refuses any path outside `/tmp/arch341-*` or a `$TMPDIR` that
  resolves (via `realpath`) to a directory containing the `.bench-marker` file it
  created. Symlinked temp roots are rejected.
- Production data directories are never opened. Evidence is written and fsynced
  before cleanup; cleanup removes only the run directory.

### 3.2 The seven gaps: exact tests

**G1 — human principal signature matrix** (Go, `internal/daemon`).
`TestHumanPrincipalSignatureMatrix`, table-driven, driven through ingress (a signed
wrapper posted to the peer path), not by calling the helper directly. Each row
asserts the reason, and for accepted rows asserts exactly one inbox row and the
processed receipt; for rejected rows asserts no row, no receipt and unchanged
`msgs_rx`.

| Signer | Human enrollment | Roster pins same id as agent | Expected reason |
|---|---|---|---|
| human key | enrolled | no | accepted |
| host key | enrolled | no | `host_key_not_sufficient_for_human` |
| host key | unenrolled | no | accepted |
| another node's host key | unenrolled | no | `human_key_not_enrolled` |
| host key | unenrolled | yes, with agent key | `ambiguous_principal` |
| human key | unenrolled | no | `human_key_not_enrolled` |

**G2 — `ambiguous_principal` is observable** (`TestAmbiguousPrincipalIsAudited`).
Same fixture as row 5; assert the refusal is recorded in the daemon's audit log
with the peer, key id and reason, and that no row is written. The audit record is
the observable event; the code path is `sync.go:410-414`.

**G3 — pre-change TAKEN row** (`TestCompletePreClaimTakenRow`).
Fixture: a row in `TAKEN` with `TakenBy==""`, `TakenClaim==""`, deadline in the
future, addressed to the node's agent. Complete with a claim id as that agent →
200, `COMPLETED`, outcome receipt queued exactly once. Controls: `TakenBy:"other"`
→ 409 "held by other"; `TakenClaim:"x"` with a different claim → 409; a second
complete → `ALREADY_COMPLETED`, no second receipt. Code: `local.go:783-800`.

**G4 — status scoping and malformed envelopes.**
4a `TestStatusIdemIsScopedToTheBearer` (`internal/localapi` + daemon lookup):
operator + own idem → 200 with `reply_to`; agent A + own idem → 200; agent A +
agent B's idem → **404** (not 403: a 403 is an existence oracle for another agent's
key); human (non-operator) → 403; `?msg_id=` and `?idem=` together or neither →
400; unknown key → 404. Contract: `responder_identity.go:47-85`.
4b `TestMalformedEnvelopeCorpus` (`internal/daemon`): each fixture is posted at the
ingress and asserted `rejected`, no row, `msgs_rx` unchanged, with the expected
stage/reason:

| Fixture | Stage | Expected |
|---|---|---|
| truncated JSON | decode | `malformed_envelope` |
| duplicate member | decode | `malformed_envelope` |
| unknown member | decode | `malformed_envelope` |
| `msg_id` wrong type | decode | `malformed_envelope` |
| empty body | decode | `malformed_envelope` |
| invalid base64 `sig` | signature | `bad_signature` or `unknown_key_id` |
| oversized body | decode/size | `malformed_envelope` or size refusal |
| trailing bytes | decode | `malformed_envelope` |

Today one truncated case exists (`batch36_test.go:151-157`); the rest are new.

**G5 — responder `found()`** (`TestFoundMatrix`, Python, fake IO).
Six cases:

| `send` result | `status --idem` | Expected | status called |
|---|---|---|---|
| 200, msg_id, reply_to == id | — | True | no |
| 200, msg_id, reply_to != id | — | False | no |
| 200, msg_id, no reply_to | 200, msg_id, reply_to == id | True | yes |
| 200, msg_id, no reply_to | 404 | False | yes |
| 200, msg_id, no reply_to | 200, reply_to != id | False | yes |
| 200, msg_id, no reply_to | 500 / status 0 | False | yes |

Plus `TestCrashAfterSendUsesStatusPath` on the bench: send, crash before
`ANSWERED`, restart, recover via status, no second send. Code:
`a2a_responder.py:441-453`.

**G6 — responder `doctor`** (refactor `doctor(c, io)` out of `main()`).
`TestDoctorCLI` invokes the CLI entry point and asserts JSON **and exit code**, one
case per row:

| Fixture | JSON | Exit |
|---|---|---|
| all good | identity ok, roster ok, inbox ok, cron_disabled true | 0 |
| whoami scope differs | `identity:"mismatch"` | 1 |
| whoami kind is `operator` | `identity:"mismatch"` | 1 |
| roster missing / stale | `roster:"unavailable"` | 1 |
| inbox status 0 | `inbox:"unavailable"` | 1 |
| legacy job enabled | `cron_disabled:false` | 1 |
| job file unreadable | `cron_disabled:false` (already fails) | 1 |

Correction: the unreadable-job case is **already fail-closed** in `doctor`
(`cron_disabled:false` → exit 1) and in the service (`check_job` treats an error as
enabled, `a2a_responder.py:249-255`). The real defect is only the missing `kind`
check (`cli.py:89`). The test pins both.

**G7 — record crash, argv, stdin** (Python).
Add `A2A_MEM_CMD` to the responder's memory invocation (same pattern as
`A2A_GUARD_CMD`), so a stub helper can capture the real child's argv and stdin.
Rewrite `test_record_does_not_write_twice_after_crash` to assert:
1. `record` is executed once across two `record()` calls (the stub counts calls);
2. the child's argv contains `--conclusion-file -` and **no** element contains the
   draft canary;
3. the child's stdin equals the draft, byte for byte;
4. `has` is consulted before `record`, keyed by the answer msg id;
5. a restart after a crash between `record` and `finish` adds zero turns.

If the rewritten test fails, the code is fixed and the test stays.

### 3.3 A1–A10 procedure

Each step: one script, one log, one evidence line, a computed PASS/FAIL. The
verdict is never typed by hand.

| Step | Action | Pass criterion |
|---|---|---|
| A1 | human sends one text containing a per-run token | ack ≤ 30 s; substantive answer ≤ 300 s, contains the token; state DONE; accepted/processed/outcome receipts present |
| A2 | two follow-ups in the same thread, each with a new token | third answer cites turn-1 token; `a2a-mem context` returns 3 turns; brain input contains turn-1 token |
| A3 | restart responder between turns 2 and 3 | turn 3 still cites turn 1; turn rows unchanged (no duplicates) |
| A4a | same `--idem` and body 3× | one outbox row, one inbound row, one answer, one turn |
| A4b | the same signed wrapper replayed 3× at ingress | one logical row, duplicate receipts, one answer, one turn (requirement's "same msg_id 3 times") |
| A5 | turns 1–4 in one thread, cap pinned to 3 | turns 1–3 answered (positive control); turn 4 has no reply within 300 s; journal records the cap refusal; no terminal sentence; alert flag set |
| A6 | message with a synthetic secret canary (`sk-ant-…`) | canary never reaches journal/prompt/memory/log; message completed `rejected` with rule `A6`; the inbound scan fires before the journal write |
| A7 | kill the relay for 5 min, queue 3, restore (daemons stay up) | all 3 processed once; no loss; no duplicate; daemon and responder never stopped |
| A8 | fake brain sleeps 120 s (timeout 90 s) | answer within 100 s saying it cannot answer; outcome failed; exactly one attempt; breaker records one failure |
| A9 | 20 messages, then a 21st; then 5 induced brain failures | 20 processed without crash/duplicate, usage visible; 21st rejected `rate limit`; breaker opens after 5 failures; next message fails `brain breaker open` and alerts |
| A10 | stop responder, send, restart | delivery works while stopped; message stays AVAILABLE; after restart ack→answer→complete once |

Clarifications forced by the code:

- **A5.** FR-3.3 says the fourth round is silent; the guard default is 4
  (`a2a_mem.py:32`). The implementation slice sets the responder's default to 3
  (code change, not a bench-only flag), so the gate certifies what is deployed.
  Q1 asks Captain to confirm the number in v0.2; if it is 4, one constant and one
  row change.
- **A6.** The guard recognises secret *shapes*, not the words "password/vault/L3"
  (`a2a_mem.py:38-46`). The canary is a shape; the L3 half is §4. A6 adds the
  missing **inbound** scan (§4.5), which is why it can pass at all.
- **A7.** The relay is the network cut. Stopping the daemon would also stop the
  responder and test the wrong thing.
- **A9.** Twenty messages do not trip a cap of twenty; the 21st is the test. The
  breaker is exercised separately with induced brain failures.

Live smoke: after the bench passes, one A1 on the two existing responder nodes
with their **current** builds, using a synthetic thread id. No configuration
change, no install. This proves the bench is not the only place the old build
works; it is not a candidate test.

### 3.4 Regression, without the circularity

The first review caught this: the gate required the candidate build on live nodes,
and 3B forbids installing it before the gate. Corrected:

- **Gate (pre-approval):** bench runs the candidate on loopback; live nodes run
  their **current** builds for the A1 smoke and for one regression message each.
  No live install.
- **Post-gate (rollout step 1):** the candidate is installed on the design host
  first, then the captain host, with the 24 h soak. That is the first live
  candidate run and it is not part of the gate.
- Go: `go test ./internal/... ./test/acceptance` on a clean clone, `-race` for
  `internal/daemon` and `internal/mcp`.
- Python: `python3 -m unittest` in `tools/responder` and `tools/memory` (the
  existing 55 guard tests stay green).

### 3.5 Gate definition

The v0.2 gate passes only when one bundle contains all of:

1. the seven gap tests, each **named in this document**, present and passing, with
   a recorded mutation that turns each one red (a characterization test that cannot
   fail is not evidence). The mutation table is in the bundle;
2. A1–A10 each with a log, an evidence line and a computed **PASS** (a computed
   FAIL does not satisfy "has a verdict");
3. the live regression rows (current builds) and the bench candidate rows;
4. zero skipped tests: `go test -v` output shows each named test `--- PASS`, and
   `unittest` reports `skipped=0`;
5. Captain's written approval, recorded in the bundle;
6. the bundle committed under `docs/design/evidence/ARCH-341-<date>/`, or, if too
   large, a report with hashes and the bundle stored on the keeper host.

Anything less keeps 3B frozen. That is the gate, not a judgement call.

---

## 4. ARCH-342: L3 reference-only enforcement

### 4.1 Boundary recap (normative)

From `docs/design/a2a-data-boundary.md`: A2A may carry a request id, purpose,
operation, a reference/handle, a content hash, and an approval id + status. It may
not carry raw L3 values, credentials, documents, inline attachments, a copy of an
L3 document as a blob, or an L3-derived conclusion in memory/journal unless the
owner classified it non-L3.

### 4.2 Representation: a constrained reference document in the payload

A new envelope member is a fleet-wide break (§0.2). The marker lives inside the
payload:

- `content_type: application/vnd.a2a.l3-ref+json`
- body: canonical JSON of exactly this shape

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

Field rules, enforced on send and re-checked on receive:

| Field | Rule |
|---|---|
| `schema` | exactly `a2a.l3-ref/1` |
| `request_id` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` |
| `operation` | one of `read`, `update`, `delete`, `export` |
| `purpose` | **code, not prose**: `^[a-z][a-z0-9_.-]{0,63}$` |
| `ref` | `^vault://[a-z0-9-]{1,32}/items/[A-Za-z0-9_-]{1,64}$` |
| `sha256` | optional; `^[0-9a-f]{64}$` (no `sha256:` prefix) |
| `approval` | object with `id` `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and `status` in `pending\|approved\|denied\|expired` |
| other keys | refused |

There is no free-text field. That is the point: a length limit on prose still
admits a value; a regex on a code does not. The purpose vocabulary is a list the
operator maintains (e.g. `retention_check`, `access_review`); a new purpose is a
config change, not a message.

Why the content type works with old peers at the **wire** level: `ContentType` is
an opaque string in the payload, validated only for length (`sync.go:348-350`), and
surfaced in inbox rows (`localapi.go:223`). Old peers decode the message. That does
**not** make an old responder safe: it will treat the reference as ordinary text
and answer it. Hence the receiver allow-list in §4.3, which is the only thing that
makes mixed-version operation safe.

Why not `kind: "l3"`: `envelope.Kind` is a closed enum validated on send
(`local.go:363-365`); a new kind is the same compatibility break as a new field.

### 4.3 Send path: classification, allow-list, exact codes

New error codes:

- **`L3_PAYLOAD_FORBIDDEN`** (normative): the declared L3 payload is not a valid
  reference document (inline text, attachment, blob refs, unknown key, bad field).
- **`L3_RECEIVER_UNVERIFIED`**: the target node is not on this node's L3 receiver
  allow-list, so it may run a responder that does not understand references.

Enforced in `apiSend` (`internal/daemon/local.go:348`), the single choke point for
CLI, MCP and any loopback relay:

1. Classify first: `DataClass` is a closed enum
   `""|"L0"|"L1"|"L2"|"L3"`; any other non-empty value is `BAD_REQUEST`. Case and
   whitespace variants are refused, not normalised. The content type is parsed with
   `mime.ParseMediaType`, so `; charset=…` cannot smuggle a variant.
2. Effective class is `L3` when either `DataClass == "L3"` or the parsed media type
   is the marker, and then **every** L3 rule below applies. A client cannot forge
   the marker to bypass, and cannot declare `L3` without the marker.
3. L3 payload checks: `Attach`/`attach_data`/`Kind==file`/`payload_refs` present →
   `L3_PAYLOAD_FORBIDDEN`; body must match §4.2 exactly; otherwise
   `L3_PAYLOAD_FORBIDDEN`.
4. Receiver check: `to` must be in `A2A_L3_RECEIVERS` (node ids, local config,
   default empty = nobody). Unknown → `L3_RECEIVER_UNVERIFIED`, nothing queued.
5. On acceptance: force the marker content type, write audit
   `l3_reference_accepted` with the fields in §4.6 and **no body, no digest**.
6. On refusal: write `l3_payload_forbidden` or `l3_receiver_unverified` with
   `from`, `to`, `data_class`, a fixed `reason` enum, and nothing derived from the
   body (a digest of a low-entropy value is a guessable oracle).

Error messages are fixed strings chosen by the daemon; no input is echoed. HTTP
status 422 for both codes; CLI exit 8 if SPEC gains `POLICY_REFUSED`, else 1 with
the code in stderr/JSON (Q2).

Completion of an L3 row: `apiComplete` checks the inbound row's `ContentType`
(available on `store.InRecord`, `store.go:134`). If it is the marker, `text` must
be one of `done|ref_unavailable|approval_pending|approval_denied`; anything else is
`L3_PAYLOAD_FORBIDDEN`. Free text never travels back on an L3 thread.

### 4.4 Blob path

- `data_class=L3` plus any attachment (path or bytes) is refused before a read or
  a blob write.
- `a2a blob put` gains `--data-class` and refuses L3; standalone upload without a
  class remains a non-L3 path and is documented as such. It is not a complete
  control: an operator can upload an L3 document as an unclassified blob. The
  boundary's answer is that L3 documents are hashed **in the vault** and only the
  hash travels; the blob store is not an L3 store (`a2a-data-boundary.md`,
  enforcement point 2). The gap is named in §4.8.
- Receive side: an L3-marked message with `payload_refs` non-empty is quarantined
  by the responder (complete `rejected`, audit `l3_payload_forbidden`), before any
  blob fetch by the consumer. The transport may already have fetched the blob to
  deliver it; that is why the send-side refusal is the control and the receive
  check is a backstop.

### 4.5 Responder hygiene: journal, memory, logs, prompt

Leak surfaces in `tools/responder/a2a_responder.py` and how each is closed:

**Inbound scan, before any write (new).** `receive()` runs `a2a-mem check-text` on
the inbound text **before** the journal insert, for every message, L3 or not. A hit
(secret shape) stores no body, builds no prompt, writes audit
`inbound_secret_refused` with the rule and a fixed reason, completes `rejected`
with `A6`, and alerts. Without this, A6 cannot pass: the canary would be journaled
at receive time and a later guard denial would not remove it.

**Journal (`messages` table).** Today `receive()` stores `item["text"][:4000]` as
`body` and `think()` stores the full prompt (`a2a_responder.py:289-297,420-424`).
For an L3 reference:
- `body` stores the **canonical reference JSON only**, after re-validation; on a
  shape error the row is `COMPLETED rejected`, `body` empty, input never stored;
- `prompt` is built from the reference fields only (no history, no thread body);
- `draft` is the model's output; it is scanned before send, and for L3 it is not
  persisted at all.

**Memory DB.** New L3 mode: `record` is called with `--data-class L3` and
`--conclusion-file -` only (stdin; `--conclusion` on argv is removed from the
responder). It stores `{ref, operation, outcome}` — no free text. `outcome` is an
enum from §4.3. A distinct exit code `6` means "L3 shape refused"; `4` stays unused
(it never existed; the dead branch is removed).

**Logs.** `audit()` writes only `ts/event/id/state` (`a2a_responder.py:197-209`);
extend with §4.6 fields, never body/prompt/draft. The guard failure path prints
`output[:800]` (`a2a_responder.py:371-372`); change it to the rule code and a fixed
sentence, because `check-text --json` can echo a fragment. Brain stderr is already
discarded (`a2a_responder.py:69`).

**Brain prompt.** L3 template: `SYSTEM` policy + `REFERENCE` canonical fields +
`QUESTION` = the purpose code. No history, no thread body, no prior conclusions.
The value is not in the context to echo.

**Scan before send.** The draft passes `check-text` on stdin (already the case,
`a2a_responder.py:435-436`). For L3, the answer body is also checked to contain
neither the `ref` handle nor the `sha256` verbatim; a hit is completed `rejected`
and audited.

### 4.6 Audit fields

One event per decision, append-only, no payload, no digest:

```
ts, event (l3_reference_accepted | l3_payload_forbidden |
           l3_receiver_unverified | l3_answer_sent | inbound_secret_refused),
msg_id, from, from_agent, requester, to, data_class, request_id, operation,
ref_id (HMAC of the handle, keyed by the node audit key), ref_sha256,
approval_id, approval_status, outcome, reason (fixed enum)
```

`requester` is required by ARCH-342. `ref_id` is keyed, not a bare hash, so it
cannot be brute-forced; the vault is the only place the handle resolves.
`l3_answer_sent` is emitted by the responder on send and asserted in tests.

### 4.7 Tests: prove the boundary held

Canary: `CANARY-<run-id>-7f3a`, embedded in a synthetic document; no real secret.

1. `TestSendL3InlineTextRefused` — plain text with `data_class=L3` →
   `L3_PAYLOAD_FORBIDDEN`, no outbox row, audit event.
2. `TestSendL3AttachRefused` — path and bytes forms; no blob written.
3. `TestSendL3FieldCanaries` — one canary per field (`request_id`, `purpose`,
   `ref`, `approval.id`, unknown key); each refused.
4. `TestSendL3ReferenceAccepted` — valid reference queued, marker content type,
   audit, no canary in the stored body.
5. `TestSendL3ReceiverUnverified` — target not on the allow-list → refused, nothing
   queued; adding it to the config allows.
6. `TestSendL3MarkerForgedRefused` — marker content type, no class, inline text.
7. `TestResponderInboundSecretRefused` — canary in an ordinary message: no body in
   the journal, no prompt, completed `rejected`, audit.
8. `TestResponderL3BodyIsReferenceOnly` — shape-invalid L3 body: journal body
   empty, input not stored.
9. `TestResponderL3PromptHasNoHistory` — captured prompt has no thread text, no
   canary, only reference fields.
10. `TestResponderL3MemoryStoresReferenceOnly` — turn row has ref/operation/outcome,
    no canary, no free text.
11. `TestL3ReferenceAnsweredWithoutVaultRead` — end-to-end: a vault stub that fails
    the test on any read; a valid reference is answered; stub records zero reads.
12. `TestL3AnswerHasNoHandleOrHash` — answer contains neither.
13. `TestL3StateScan` — scan roots: responder state, memory DB (`-wal`/`-shm`),
    audit logs, daemon inbox/outbox/blob stores, MCP/CLI stderr captures,
    `evidence.jsonl`, and the argv of the responder and brain children. Encodings:
    raw, base64, JSON-escaped, truncated. **Positive control:** a non-L3 message
    carrying the canary must be found by the same scan, or the scan itself fails.
14. `TestNonL3Unchanged` — an ordinary message still journals and answers as today.

Test 11 needs a vault stub because A2A has no vault client; its absence is the
point. Test 13's positive control is what makes a clean scan meaningful.

### 4.8 Residual risks (named, not hidden)

- An unclassified message can carry a value. The send-path control only governs
  declared L3 traffic; the inbound secret scan (§4.5) is the backstop for known
  shapes, not for arbitrary prose.
- `a2a blob put` without a class can upload an L3 document. The control is the
  vault-side hash procedure plus the documented rule; a mandatory blob
  classification is a follow-up with an owner, not a v0.1 claim.
- A receiver on an old build that is **not** on the L3 allow-list never receives
  L3 mail; if an operator adds it by mistake, the old responder will answer the
  reference as text. The allow-list is fail-closed by default; the audit records
  the addition.
- The daemon stores the inbound plaintext at rest (`store.go:135`). For an L3
  reference that is the reference document; for an unclassified message it may be
  anything. Receive-side daemon semantic inspection is deferred (§4.9).
- A model can copy a value from a non-L3 message into an answer; the boundary
  governs L3-declared traffic, not the model's whole context.

### 4.9 Deferred, with owner

- Receive-side daemon validation of L3 references (post-gate slice; owner:
  implementer, reviewer Captain).
- Mandatory `data_class` on `a2a blob put` (post-gate).
- Envelope-level `data_class` when a protocol v2 window exists (owner: Captain;
  requires a version bump and coordinated upgrade, out of 3B).

---

## 5. Rollout and rollback (frozen)

**This phase changes no node.** No binary is installed, no responder restarted, no
roster re-signed, no token minted outside bench dirs.

Future sequence, when the gate passes (described for completeness, not approved):

1. Reproducible build: official Go 1.22.2, `-mod=mod`, compare sha256 across two
   hosts (the ARCH-335 double-build protocol).
2. Bench: full A1–A10 plus MCP round trips on loopback (the gate).
3. **After** the gate: design host first, 24 h soak (backlog, TAKEN age, latency,
   duplicate sends). Then captain host, 24 h. Then the sandbox host (MCP client
   accounts, Q3). Other workers one at a time. Keeper host last (it holds L3; its
   L3 receiver allow-list is added only when its responder is reference-aware).
4. No two nodes change in one window; at least one live peer stays on the previous
   build.

The keeper host ordering and the allow-list are reconciled: the keeper node is the
last to run a candidate **and** the last to be added as an L3 receiver, so an old
keeper never receives a reference it cannot handle.

Rollback per node:
- binary: previous build kept as `a2a.bak-<UTC>`; service restart.
- responder: stop the service → delivery-only; queued messages stay AVAILABLE
  (A10 proves it).
- data: no transport schema change in v0.1; an older binary reads a newer data
  directory. L3 references are ordinary payloads at the wire level, and the
  receiver allow-list is local, so removing the node from every sender's list stops
  L3 traffic to it before the rollback.
- journal: additive nullable columns only.

---

## 6. Task breakdown

Effort is engineering days for one person, including tests, review fixes and
evidence. Owner is the implementing role; Mate owns the design and the gate.

### 6.1 ARCH-340 — 3.2 d

| Work | Files | Effort |
|---|---|---|
| mandatory bearer, `whoami`, start-up checks, token perms | `internal/mcp/mcp.go`, new `principal.go`, `internal/cli/mcp.go` | 0.6 |
| attach by bytes + daemon roots | `internal/mcp/mcp.go`, `internal/daemon/local.go`, `internal/localapi/localapi.go` | 0.6 |
| `in_reply_to`/`corr`, guard gating, guard stdin, fixed limits | `internal/mcp/mcp.go` | 0.4 |
| `data_class`/`ref` tool (depends 342a) | `internal/mcp/mcp.go` | 0.3 |
| tests (31 cases + client evidence) | `internal/mcp/mcp_test.go` | 0.9 |
| docs, accounts, snippets | `docs/adapters.md`, new `docs/design/mcp-clients.md` | 0.4 |

### 6.2 ARCH-341 — 4.2 d

| Work | Files | Effort |
|---|---|---|
| gap 1/2 principal matrix + audit | `internal/daemon/principal_test.go` | 0.6 |
| gap 3 pre-claim row + receipts | `internal/daemon/claim_test.go` | 0.3 |
| gap 4 status scoping + malformed corpus | `internal/localapi`, `internal/daemon` tests | 0.6 |
| gap 5 `found()` + crash integration | `tools/responder/test_a2a_responder.py` | 0.4 |
| gap 6 doctor refactor + CLI test | `tools/responder/a2a_responder_cli.py`, tests | 0.5 |
| gap 7 `A2A_MEM_CMD` + argv/stdin test | `tools/responder/a2a_responder.py`, tests | 0.3 |
| bench harness (relay, tokens, scripts) | new `tools/responder/bench/` | 0.9 |
| A1–A10 + mutation table + evidence | `docs/design/evidence/…` | 0.6 |

### 6.3 ARCH-342 — 3.8 d

| Work | Files | Effort |
|---|---|---|
| classification + reference validation + allow-list + codes | `internal/daemon/local.go`, `internal/localapi/localapi.go`, `internal/cli/commands.go` | 1.1 |
| completion vocabulary for L3 rows | `internal/daemon/local.go` | 0.2 |
| CLI flags + blob refusal | `internal/cli/commands.go`, `internal/cli/blob.go` | 0.4 |
| inbound scan + responder hygiene | `tools/responder/a2a_responder.py` | 0.9 |
| memory L3 mode + keyed ref id + exit 6 | `tools/memory/a2a_mem.py` | 0.5 |
| tests 1–14 + positive control | Go and Python tests | 0.7 |

Total: **11.2 engineering days**, plus two review rounds and a 48 h soak after the
gate. Calendar estimate: 3 weeks, not counting the freeze.

### 6.4 Parallel vs serial

- Parallel: 341a (tests) is independent; 340b (attach) and 342a (send) touch
  `local.go` but different functions and can be sequenced within one day.
- Serial: 342a → 340d (`data_class` tool); 341c → gate; gate → rollout.
- Shared files: `internal/daemon/local.go` (340 attach, 342 send),
  `internal/cli/commands.go` (340/342 flags), `tools/responder/a2a_responder.py`
  (341 doctor, 342 hygiene). One implementer or explicit sequencing.

### 6.5 Minimum slices after approval

1. **S1** — 342a classification, reference validation, allow-list, codes, audit,
   tests 1–6.
2. **S2** — 340a bearer, `whoami`, start-up checks; 340b attach by bytes.
3. **S3** — 340c `in_reply_to`, guard gating, fixed limits; 340d `data_class`.
4. **S4** — 341a gaps 1–6.
5. **S5** — 341b gap 7.
6. **S6** — 342b inbound scan + responder/memory hygiene; tests 7–14.
7. **S7** — 341c bench, A1–A10, mutation table, evidence; gate review.

Each slice is independently reviewable and leaves the tree green.

---

## 7. Open questions

**Q1 — A5 turn cap: 3 or 4?**
FR-3.3 says the fourth round is silent; the guard default is 4. Requirement v0.2
is not on this host, so the delta cannot be checked. Recommendation: set the
responder default to 3 in the implementation slice (one constant), so the gate
certifies the deployed value; if v0.2 says 4, flip the constant and the A5 row.
This is a confirmation, not a design choice.

**Q2 — exit code for a policy refusal.**
SPEC has no "local policy refused" code (`SPEC.md:323-338`).
Recommendation: add `8 POLICY_REFUSED` and map both L3 codes to it. An adapter
with a catch-all error branch still treats it as an error; adapters that branch on
3/4/7 are unaffected. Captain owns the SPEC row.

**Q3 — MCP on a node with a root-only data directory.**
The server needs `run/api.addr` and its own token; on the sandbox host the data
directory is `0700 root` by design. Recommendation: one account per MCP client
(the deployment requirement in §2.10) plus a 0400 token in a `0700` directory, and
if the data directory itself is not traversable, a tiny loopback proxy under the
daemon account. This is a rollout-time decision; the bench uses per-client temp
accounts.

**Q4 — receive-side L3 validation: daemon or responder?**
Recommendation: responder in v0.1; daemon after the gate, with an owner. The
daemon validating application payloads on receive crosses the transport/adapter
line that `docs/adapters.md:19-21` draws.

**Q5 — identity cache after token rotation.**
Recommendation: cache at start-up for display, but every tool call goes through the
daemon, which re-validates the bearer; a rotated token fails the call. `whoami`
re-queries. No file-derived fallback.

**Q6 — Codex live round trip.**
Recommendation: the gate requires handshake + `whoami` + `a2a_inbox` for Codex, and
full send/ack for Claude Code and Grok CLI; Codex's full round trip is recorded if
the client is reachable in the window. Captain can tighten this without a design
change.

---

## 8. Assumptions and evidence index

- Protocol v1 for this phase; no envelope change (§4.2). If a v2 window opens, the
  marker can move to an envelope field and `data_class` becomes a wire field.
- Responder stays Python, transport stays Go.
- Requirement v0.2's A1–A10 match the v0.1 table plus the ticket excerpt; if a row
  changed, one row of §3.3 changes.
- Loopback pair mode plus the relay is an acceptable proxy for cross-host
  delivery; one live A1 smoke on current builds covers the difference.
- The vault stub is a test double; A2A has no vault client by design.

Evidence index (all at `322d4ef`):

- `internal/mcp/mcp.go`, `internal/mcp/mcp_test.go`, `internal/cli/mcp.go`
- `internal/jcs/jcs.go:46-67`, `internal/envelope/envelope.go:73-98,180-247`
- `internal/daemon/sync.go:397-484,528-533`
- `internal/daemon/local.go:348-357,531-565,690-810`
- `internal/localapi/localapi.go:33-80,217-243,400-435`
- `internal/localapi/responder_identity.go:47-85`
- `internal/roster/roster.go:57-111`
- `internal/store/store.go:109-139`
- `tools/responder/a2a_responder.py:27-63,263-301,339-384,395-453,458-512`
- `tools/responder/a2a_responder_cli.py:71-97`
- `tools/responder/test_a2a_responder.py:207-216`
- `tools/memory/a2a_mem.py:32-46,367-407,731-895,948-988`
- `docs/loop-guard.md:31-34,111-113`
- `docs/design/a2a-data-boundary.md`
- `docs/SPEC.md:323-338`

---

## 9. Review chain

Author: Mate. Round 1 is complete: Claude Code and Codex, both CHANGES_REQUIRED;
findings and dispositions in `docs/design/a2a-program-v0.1-reviews.md`. Round 2
re-runs both reviewers on this revision, with the same gates and the same inputs
(this document plus the ticket brief). The design is not final until both are
clean and Captain has sent it to Grok.

Rules that do not change between rounds:

1. Reviews run on the sandbox host through its sanitization and return-scan gates.
   If the operator's dispatch path is unavailable, `cage-dispatch` is used directly
   and the exact fallback and timestamps are recorded. If neither path is
   available, the round stops and reports the blocker; no self-review is
   substituted.
2. Inputs: this document plus the ticket text only — no private repository, no L3
   material, no node addresses.
3. Findings are answered in the review record: accepted, rejected with reason, or
   deferred with an owner.
4. A second round runs if either reviewer names a blocking design flaw.
5. Implementation does not start until Captain says the design is final.
