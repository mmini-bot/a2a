# A2A program design v0.1 — MCP adapter, responder acceptance gate, L3 boundary

Status: design draft for review. **No production code is changed by this document.**
Branch: `design/a2a-program-v0.1` · Baseline: `main` @ `322d4ef`
Author: Mate (mmini2) · Decision owner: Captain (mmini) · Final review: Grok
Tickets: ARCH-340, ARCH-341, ARCH-342 (parents ARCH-306, ARCH-335)
Normative input: `docs/design/a2a-data-boundary.md` @ `322d4ef`; decisions 1A, 2A, 3B.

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
- no `data_class` / L3 path in `a2a_send`;
- `a2a_guard` passes the draft on **argv** (`--check-text <text>`, `mcp.go:417-419`),
  the same leak class as ARCH-341 gap 7;
- `a2a_send --attach` accepts any path readable by the server process, with no
  confinement (`mcp.go:289-305`);
- no tests for principal, L3, attach confinement, or client configuration.

So ARCH-340 is **hardening plus three additions**, not a rewrite. This changes the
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
(`tools/responder/a2a_responder.py:32-35`) and then never read. There is no L3 scan
of the journal, memory, logs or prompt today. ARCH-342 is genuinely unimplemented,
unlike ARCH-340.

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

- **ARCH-340** — MCP adapter: principal/token identity, `whoami`, L3 `data_class`,
  attach confinement, guard-draft stdin, error contract, client configuration for
  Grok CLI / Claude Code / Codex, tests.
- **ARCH-341** — responder v0.2 acceptance gate: executable tests for the seven Grok
  gaps, a repeatable A1–A10 procedure with retained evidence, regression for
  mmini2 and mmega, and a written gate verdict.
- **ARCH-342** — L3 reference-only enforcement: send-path rejection with
  `L3_PAYLOAD_FORBIDDEN`, blob refusal, responder journal/memory/log/prompt
  hygiene, audit fields, canary tests.

### 1.2 Non-goals (this phase)

- No production code, no binary build for deployment, no node rollout (3B frozen).
- No protocol version bump, no envelope schema change (see 0.2).
- No new transport semantics; adapters do not invent delivery rules.
- No token or credential handling in this document or its artifacts.
- No raw L3 values anywhere: designs, tests, evidence and review inputs use
  synthetic canaries only.
- No MCP tool beyond the seven named in §2.4 (no delete, roster, key or service
  control).
- No daemon-side L3 payload inspection in v0.1 (see §4.9, deferred with an owner).

### 1.3 Dependencies

- Go 1.22.2 official toolchain (the double-build used in ARCH-335) for build and
  test; vendored modules, `CGO_ENABLED=0`.
- Python 3.11+ for responder, guard and acceptance harness.
- Two loopback bench nodes (§3.1) — no production data directory.
- Warden on cage-host for the review chain, via its sanitization and return-scan
  gates. If Warden's Hermes dispatch is unavailable, `cage-dispatch` is the
  documented fallback (§9).

### 1.4 Implementation order after approval

1. ARCH-342 send-path validation (it defines the `data_class` field the MCP tool
   exposes; doing 340 first would wire a flag with no enforcement behind it).
2. ARCH-340 principal + `whoami` + attach confinement.
3. ARCH-340 `data_class` tool surface + guard stdin fix + docs/snippets.
4. ARCH-341 gaps 1–6 tests, then gap 7.
5. ARCH-342 responder hygiene (journal, memory, logs, prompt).
6. ARCH-341 acceptance harness and A1–A10 run.
7. Gate review by Captain; only then rollout discussion.

Rationale: 342a and 341a are independent and can run in parallel with 340a; the
serial edge is 342a → 340c (tool exposes a validated field) and 341c → gate.

---

## 2. ARCH-340: MCP server design

### 2.1 Transport and framing (unchanged, restated as contract)

- stdio only. One JSON-RPC 2.0 object per line, `\n` terminated, UTF-8.
- Requests with no `id` are notifications and are never answered (`mcp.go:125-143`).
- One request line is capped at 8 MiB (`maxFrameBytes`, `mcp.go:56`); a longer line
  fails the scanner and the server exits non-zero with a stderr note.
- Responses are written and flushed per frame (`mcp.go:90-107`); no batching.
- Unknown methods return `-32601`; unparseable frames return `-32700`; a frame
  with no method returns `-32600` (`mcp.go:70-74`, `127-155`).
- The server runs until stdin closes, then flushes and exits 0.

No change is proposed to framing. It already satisfies the MCP stdio transport and
`TestStdoutStaysPureJSONRPC` pins stdout purity.

### 2.2 Identity, principal and `from_agent` derivation

The rule: **identity comes from a bearer file, never from tool arguments.**

- New flag on `a2a mcp`: `--token-file <path>` (and `A2A_MCP_TOKEN_FILE` as the env
  default). If absent, the server starts with the legacy operator bearer, prints one
  line to stderr naming that fact, and reports `kind:"operator"` from `whoami`.
- At start-up the server calls `GET /local/v1/whoami` with the bearer
  (`NewClientWithToken`, `localapi.go:419-435`) and keeps the returned
  `{scope, kind, node, agent}`. Start-up fails closed (exit 1, one stderr line,
  no stdout) when:
  - the token file is missing, empty, or the daemon rejects it (401);
  - the daemon is not answering;
  - `kind` is `agent` and the returned `scope` does not equal
    `agent:<node>/<agent>` as read from the token.
- `from_agent` for every send is `identity.agent` (`operator` for the legacy
  bearer). Tool arguments never carry `from_agent`; if a client sends one it is
  refused with `AGENT_SCOPE`, matching `apiSend` (`local.go:353-357`).
- `a2a_inbox` passes no `agent` filter by default, so the daemon scopes it to the
  bearer's own queue (`local.go:546-565`). An explicit `agent` argument different
  from the bearer's agent is refused locally with `AGENT_SCOPE` before the call;
  the daemon enforces the same rule.
- The operator bearer remains a host-wide credential. The docs and snippets say so
  in one sentence: an MCP client configured with `run/api.token` can read every
  agent queue on that node and send as `operator`.

Why a token and not `--agent <name>`: a name is an assertion, a token is a
capability. The daemon already models this (`internal/agenttok`, SPEC 3), and the
responder already runs this way (`--token-file`).

### 2.3 Tool surface (seven tools, no others)

| Tool | Arguments | Result |
|---|---|---|
| `a2a_send` | `to`, `text`?, `attach`?, `idem`?, `data_class`?, `ref`? | message id |
| `a2a_inbox` | `all`?, `stale`?, `agent`? | rows identical to `a2a inbox --json` |
| `a2a_ack` | `msg_id` | `acked <id> (<state>)` |
| `a2a_complete` | `msg_id`, `outcome` (`done`\|`failed`\|`rejected`), `text` | `<id> COMPLETED (outcome …)` |
| `a2a_guard` | `msg_id`, `check_text`?, `cap`?, `window_minutes`?, `max_turn`? | `ALLOW …` or isError with the `DENY` line |
| `a2a_peers` | none | rows identical to `a2a peers --json` |
| `a2a_whoami` | none | `{principal, kind, node, agent, version, protocol}` |

Changes against the current six:
- `a2a_whoami` added (ARCH-340 requires it).
- `a2a_complete` gains `rejected`: a model that must decline (guard DENY, L3
  request it will not answer) has a correct terminal outcome; the daemon already
  accepts it (`local.go:805-808`).
- `a2a_send` gains `data_class` and `ref` (§4.3). `ref` is an object, not free
  text; the daemon validates and canonicalises it.

`a2a_whoami` requires a live daemon: the daemon is the authority on whether a
bearer is valid. A file-derived answer would be a second, weaker authority. When
the daemon is not answering the tool returns an isError naming the data directory
and the service to start, consistent with the write tools.

### 2.4 Request/response shapes

All tool results are `{content:[{type:"text",text:...}], isError?:true}`. The text
is the contract; there is no `structuredContent` in v0.1 because two of the three
target clients still negotiate `2024-11-05`, where it is not defined.

- `a2a_inbox` and `a2a_peers` return the exact JSON that `--json` prints, indented
  (`mcp.go:556-562`). Field names are the client model's interface; reshaping them
  is a silent break (documented at `mcp.go:554-555`).
- `a2a_send` returns only the message id. The model does not get to parse a
  receipt it cannot act on.
- `a2a_ack` / `a2a_complete` return one confirmation line that names the id and
  the resulting state.
- `a2a_guard` returns the helper's `ALLOW` line, or `DENY <rule>: <reason>`
  verbatim as an isError.
- `a2a_whoami` returns one line of JSON, stable key order by construction
  (`json.Marshal` on a struct).

### 2.5 Error semantics

Two layers, and they must not be confused:

**Transport errors (JSON-RPC `error`)** — only for frames the server cannot
understand: `-32700` parse, `-32600` invalid request, `-32601` method not found.
Not for refusals.

**Tool errors (`isError:true`)** — every A2A refusal and every argument problem.
Format: `<tool>: <CODE>: <message>`, where `<CODE>` is the daemon's code
(`UNKNOWN_PEER`, `CONFLICT`, `AGENT_SCOPE`, `L3_PAYLOAD_FORBIDDEN`, …) or one of:
- `BAD_ARGS` — argument missing, wrong type, or mutually exclusive;
- `NO_DAEMON` — the write path needs the daemon and it is not answering;
- `GUARD_UNEVALUABLE` — guard exit 2 or helper missing (never permission);
- `ATTACH_DENIED` — path outside the configured attach root.

`L3_PAYLOAD_FORBIDDEN` is new and normative (§4.3).

Unknown tool names return isError listing the seven names (already the behavior,
`mcp.go:244`).

### 2.6 Guard and complete behaviour

- `a2a_guard` shells out to `a2a-mem guard`, resolving the helper from
  `A2A_GUARD_CMD`, `/usr/local/bin/a2a-mem`, then `PATH` (`mcp.go:477-495`).
- **Change:** the draft is passed on **stdin** with `--check-text-file -`, not as
  `--check-text <text>` on argv. The helper supports both
  (`a2a_mem.py:948-955`); argv is visible in `ps` and in crash reports. This is the
  same defect ARCH-341 gap 7 targets on the responder's `record` path.
- Exit 0 → `ALLOW`; exit 3 → isError with the DENY line verbatim; exit 2, a
  missing helper or a 60 s timeout → isError `GUARD_UNEVALUABLE`. Exit 2 is never
  permission (`docs/loop-guard.md:111-113`).
- Guard stderr is captured into a buffer and never reaches stdout
  (`mcp.go:420-428`).
- `a2a_complete` without a prior `a2a_ack` is allowed by the daemon (it takes the
  row, `local.go:797-802`) but loses the processed receipt. The tool description
  says "ack first"; the acceptance tests require ack → complete. We do not add a
  server-side state check because the daemon already owns that transition and a
  second check would drift.

### 2.7 stdout/stderr discipline, lifecycle, concurrency

- stdout carries frames and nothing else. Every human sentence goes to stderr,
  including the "started with the operator bearer" line. `TestStdoutStaysPureJSONRPC`
  (`mcp_test.go:337`) is the regression.
- The server writes no files, reads no config besides the data directory and the
  token, and requires no privileges the caller does not already have.
- Notifications (`notifications/initialized`, `notifications/cancelled`) are logged
  to stderr and ignored (`mcp.go:138-143`). `ping` returns `{}`.
- One request at a time, in frame order. A long `a2a_guard` blocks the loop for up
  to 60 s; that is acceptable for an interactive client and is stated in the tool
  description. No goroutine pool: ordering is a feature.
- SIGTERM/SIGINT: stdin closes, the loop ends, exit 0. No cleanup state to lose.

### 2.8 Attach confinement (new)

`a2a_send --attach` currently resolves any path (`mcp.go:289-305`) and the daemon
reads it as its own user. Reachable by a model, that is an arbitrary-file
exfiltration primitive for anything the server process can read.

Design:
- New flag `--attach-root <dir>` (repeatable, default: none). `attach` is refused
  with `ATTACH_DENIED` unless the fully resolved path (after `filepath.EvalSymlinks`)
  is inside one of the roots. No roots configured means attach is disabled.
- The check runs in the MCP server before the local API call, and again in
  `apiSend` when the request carries `attach_root` (defence in depth); the daemon
  cannot know the client's intent, so the authoritative confinement is the MCP
  side plus the OS permissions of the server account.
- Documents in `docs/adapters.md` and the snippets: a client that needs to send
  files gets one root (e.g. `~/a2a-outbox`), never `/`.
- L3 interaction: `data_class:"L3"` plus `attach` is refused before the path check
  (§4.3), so a vault path never reaches the blob store.

### 2.9 Compatibility and version negotiation

- `initialize` echoes a supported version, else `2024-11-05`
  (`mcp.go:177-195`). Capabilities are exactly `tools.listChanged:false`; no
  resources, prompts, sampling or logging.
- Unknown request members are ignored by `encoding/json` on the request struct, as
  today. Unknown tool arguments are ignored per tool; the one exception is
  `from_agent`, which is refused rather than ignored (§2.2).
- Adding tools is backward compatible for clients that list tools; adding a
  required argument is not, so every new argument is optional.
- No protocol version bump in this phase.

### 2.10 Client configuration

All three snippets assume the MCP server runs as the account that owns the agent
token and can traverse the data directory. On a node where the data directory is
root-only (cage-host), see §7 Q3 before using them.

Claude Code (project `.mcp.json` or user config):

```json
{
  "mcpServers": {
    "a2a": {
      "command": "/usr/local/bin/a2a",
      "args": ["mcp", "--data-dir", "/Users/mark/a2a-node",
               "--token-file", "/Users/mark/a2a-node/run/agents/claude.token",
               "--attach-root", "/Users/mark/a2a-outbox"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.a2a]
command = "/usr/local/bin/a2a"
args = ["mcp", "--data-dir", "/Users/mark/a2a-node",
        "--token-file", "/Users/mark/a2a-node/run/agents/codex.token",
        "--attach-root", "/Users/mark/a2a-outbox"]
startup_timeout_sec = 20
```

Grok CLI (same `mcp_servers` table shape as the existing adapters doc,
`docs/adapters.md:88-92`):

```toml
[mcp_servers.a2a]
command = "/usr/local/bin/a2a"
args = ["mcp", "--data-dir", "/var/lib/a2a",
        "--token-file", "/var/lib/a2a/run/agents/grok.token",
        "--attach-root", "/var/lib/a2a/outbox"]
```

Verification that does not need a model (run once per client host):

```sh
# 1. protocol handshake; expect one JSON line with serverInfo.name = "a2a"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' \
  | a2a mcp --data-dir "$D" --token-file "$T"

# 2. identity; expect scope agent:<node>/<agent>
printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a2a_whoami","arguments":{}}}' \
  | a2a mcp --data-dir "$D" --token-file "$T"

# 3. real round trip against a second node (operator step, not a unit test)
```

The snippets are design output; they are not installed on any node in this phase.

### 2.11 Tests for ARCH-340

Unit/integration in `internal/mcp` (Go, no network beyond loopback daemon):

1. `TestFramingMultipleFramesOneLineEach` — three requests in one write, three
   responses, one per line, in order.
2. `TestFramingBlankAndWhitespaceLinesIgnored`.
3. `TestFramingOversizedLineExitsNonZero` — 8 MiB + 1 on one line.
4. `TestFramingInvalidJSONIsParseError` — `-32700`, id null.
5. `TestNotificationGetsNoResponse` — `notifications/initialized` with no id.
6. `TestInitializeNegotiatesVersion` — each supported version and one unknown.
7. `TestToolsListIsExactlySeven` — names, no extras.
8. `TestWhoamiRequiresDaemon` / `TestWhoamiReturnsBearerScope`.
9. `TestSendUsesBearerAgentAndRefusesFromAgentArg`.
10. `TestInboxRefusesForeignAgentForAgentBearer`.
11. `TestCompleteAcceptsRejected`.
12. `TestGuardDraftGoesOnStdin` — `ps`-style assertion on the recorded argv; no
    draft substring in argv, `--check-text-file -` present, stdin equals the draft.
13. `TestGuardExitTwoIsErrorNotAllow`.
14. `TestAttachOutsideRootDenied` and `TestAttachDisabledByDefault`.
15. `TestStdoutStaysPureJSONRPC` (exists; extend with a guard stderr write).
16. `TestNoTokenStartsAsOperatorAndSaysSoOnStderr`.

Acceptance for the ticket (from ARCH-340): one real `send → inbox → ack` per
client. Grok CLI and Claude Code run on a bench node; Codex at minimum completes
the handshake and `whoami`, with the round trip recorded if the client is
available (see §7 Q6).

### 2.12 Rejected alternatives

- **A new MCP server binary/package.** The existing one is 720 lines and already
  tested; a second server doubles the surface and the drift.
- **`--agent <name>` instead of a token.** An unauthenticated name is an
  impersonation primitive; the daemon would have to trust it.
- **Structured tool output (`structuredContent`).** Not in `2024-11-05`; two of the
  three clients negotiate it. Text first, structured later if a client needs it.
- **A `status`/`take` MCP tool.** Interactive runtimes do not need to poll
  delivery state, and `take` would duplicate ack semantics.
- **Server-side ack-before-complete enforcement.** The daemon owns that state
  machine; a second check drifts.

---

## 3. ARCH-341: responder v0.2 acceptance design

### 3.1 Bench and isolation

Every test and every A-step runs on a **bench**: one host, two nodes, loopback
listeners, throwaway keys, no production data directory.

```
/tmp/arch341-<run-id>/
  a/                 node A (sender)   data dir, roster/current.json, keys
  b/                 node B (receiver) data dir, responder state, memory DB
  b/responder/       responder.sqlite3, memory.sqlite3, audit.jsonl, heartbeat.json
  logs/              per-step command + output, one file per A-step
  evidence.jsonl     one JSON object per step: {step, ts, cmd, exit, verdict, artifacts}
```

- Roster is generated by `a2a roster keygen` + `a2a roster sign` with a throwaway
  coordinator key. Humans: `mark-test` (human key). Nodes: `a` (agent `op`),
  `b` (agent `responder-test`).
- Node B's responder runs `tools/responder/a2a_responder.py` with
  `A2A_SCOPE=agent:b/responder-test`, `A2A_BRAIN_CMD` pointing at
  `tools/responder/brain_wrapper.py --backend <fake>`, `A2A_JOB_HOME` a temp dir
  whose `jobs.json` disables the legacy cron job, and `A2A_MEM_DB` inside `b/`.
- The fake brain is deterministic: it prints a fixed conclusion, echoes the
  history lines it was given (so A2 can prove memory reached the model), and can
  be told to sleep 120 s (A8) or return exit 2 (A8 failure path).
- The production data directories on mmini2 and mmega are never opened by the
  harness. A guard at start-up refuses a bench path that is not under
  `/tmp/arch341-*` or `$TMPDIR`.
- Test data is deleted only after the evidence file is written and fsynced.

The bench deliberately runs **two nodes on one host**: the transport's loopback
pair mode is already an acceptance path (`test/acceptance`), and it removes
network flakiness from the gate. One live A1 smoke on mmini2 → mmini is added at
the end (§3.3) to prove the bench is not the only place it works.

### 3.2 The seven gaps: exact tests

Each item below names the test, the fixture, and the assertion. "Reason string" is
the wire/daemon `reason` field, not a log sentence.

**G1 — human principal signature matrix** (Go, `internal/daemon`).
Test `TestHumanPrincipalSignatureMatrix`, table-driven. Fixture: roster with
`humans:[{id:"mark-test"}]` (no `sign_key` = unenrolled) and a second roster where
`sign_key` is the human's public key (enrolled); node `b` with agents
`["responder-test"]` and `agent_keys` optionally pinning one.

| Signer | Human enrollment | Roster pins same id as agent | Expected |
|---|---|---|---|
| human key | enrolled | no | accepted |
| host key | enrolled | no | `host_key_not_sufficient_for_human` |
| host key | unenrolled | no | accepted |
| other node's host key | unenrolled | no | `human_key_not_enrolled` |
| host key | unenrolled | yes, with agent key | `ambiguous_principal` |
| human key | unenrolled | no | `human_key_not_enrolled` |

Assertion: `checkEnvelopeSignature` returns the reason (`sync.go:397-484`), no
inbox row is written, no receipt is queued, and `msgs_rx` does not move. The two
accepted rows must be readable and carry `from_agent` unchanged.

**G2 — `ambiguous_principal`** (same test file).
Test `TestAmbiguousPrincipalIsRefusedAndAudited`. Fixture: unenrolled human,
host-key signature, roster node lists the human id in `agents` **and** pins a key
for it (`Node.AgentKey` non-empty, `roster.go:95-101`). Assert: reason
`ambiguous_principal`, no row, and the refusal is visible in the daemon audit/log
path (the same place other signature refusals land). This is the "one identity,
two credentials" case: host key and agent key both claim the same person.

**G3 — pre-change TAKEN row** (Go, `internal/daemon`).
Test `TestCompletePreClaimTakenRow`. Fixture: write a row in state `TAKEN` with
`TakenBy==""` and `TakenClaim==""` (migration row), deadline in the future. Call
`POST /local/v1/complete` with a claim id as the node's agent. Assert 200,
state `COMPLETED`, outcome receipt queued. Controls in the same test: a row with
`TakenBy:"other"` returns 409 "held by other"; a row with `TakenClaim:"x"` and a
different claim returns 409. Implementation path: `local.go:783-800`.

Why it matters: the migration branch is what lets a pre-claim row finish instead
of being stuck forever. Today nothing pins it; a refactor that "tightens" the
owner check would silently strand every old row.

**G4 — status scoping and malformed envelopes** (Go, two files).
4a `TestStatusIdemIsScopedToTheBearer` in `internal/localapi` with the daemon
lookup: operator + `idem` → 200 with `reply_to`; agent A + its own idem → 200;
agent A + agent B's idem → 403; human (non-operator) → 403; `?msg_id=` and
`?idem=` together → 400; unknown key → 404. This is the contract at
`responder_identity.go:47-85`; existing coverage is unit-level only
(`responder_test.go:48-61`).
4b `TestMalformedEnvelopeCorpus` in `internal/daemon`: table of raw envelopes —
truncated JSON, duplicate member, unknown member, wrong type for `msg_id`, empty
body, invalid base64 `sig`, oversized body, trailing bytes after the object. Each
must come back `rejected`/`malformed_envelope` (`sync.go:528-533`), write no row,
and leave `msgs_rx` unchanged. Today one truncated-JSON case exists
(`batch36_test.go:151-157`); the schema-violation classes are not covered.

**G5 — responder `found()`** (Python, `tools/responder`).
Test `TestFoundMatrix` with the fake IO, five cases:

| `send` result | `status --idem` result | Expected |
|---|---|---|
| 200, msg_id, reply_to == id | not called | True |
| 200, msg_id, no reply_to | 200, msg_id, reply_to == id | True |
| 200, msg_id, no reply_to | 404 | False |
| 200, msg_id, no reply_to | 200, reply_to != id | False |
| 200, msg_id, no reply_to | 500 or status 0 | False |

Plus one integration test `TestCrashAfterSendUsesStatusPath` on the bench: send a
reply, crash before `ANSWERED` is written, restart, and prove the responder
recovers via `status --idem` and does not send a second answer. Code path:
`a2a_responder.py:441-453`.

**G6 — responder `doctor`** (Python, `tools/responder`).
Refactor `doctor` out of `main()` into `doctor(c, io) -> dict` so it can be tested
without a process (current code is inline at `a2a_responder_cli.py:71-97`). Tests:

| Fixture | Expected JSON | Exit |
|---|---|---|
| all good | identity ok, roster ok, inbox ok, cron_disabled true | 0 |
| whoami scope differs | `identity:"mismatch"` | 1 |
| whoami kind is `operator` | `identity:"mismatch"` (a responder must be an agent) | 1 |
| roster missing / stale | `roster:"unavailable"` | 1 |
| inbox status 0 | `inbox:"unavailable"` | 1 |
| legacy job enabled | `cron_disabled:false` | 1 |
| job file unreadable | `cron_disabled:false` (fail closed) | 1 |

Two current defects the tests must lock down: `doctor` compares only `scope`, not
`kind` (`cli.py:89`), and `job_enabled` errors are swallowed into
`cron_disabled=False` while the daemon's `check_job` treats the same error as
enabled (`a2a_responder.py:249-255`). Both are fail-closed in the service and
fail-open in `doctor`; the test pins one behaviour: **unreadable job state is a
doctor failure**.

**G7 — record crash does not duplicate, and the draft is not on argv**
(Python, `tools/responder`).
Extend `Fake.mem` to record `(command, args, text)` tuples. Rewrite
`test_record_does_not_write_twice_after_crash`
(`test_a2a_responder.py:207-216`) to assert all of:

1. `record` is called exactly once across two `record()` invocations;
2. the `record` call's argv contains `--conclusion-file -` and **no** element
   contains the draft string;
3. the `text` passed to the child equals the draft (stdin), byte for byte;
4. `has` is consulted before `record`, keyed by the answer msg id;
5. after a simulated crash between `record` and `finish`, a restart records zero
   additional turns (`len(turns) == 1`).

The production call already passes `text=row["draft"]` with
`--conclusion-file -` (`a2a_responder.py:495-496`), so this is a test gap, not a
code change — unless the rewritten test fails, in which case the code is fixed and
the test stays.

### 3.3 A1–A10 procedure

Each step is one script invocation, one log file, one `evidence.jsonl` line. The
verdict is computed from assertions, never typed by hand. "Now" is the bench
clock; the responder's deadlines are the production defaults (§ a2a_responder.py
`config`).

| Step | Action | Pass criterion | Artifact |
|---|---|---|---|
| A1 | human sends one text to B | ack ≤ 30 s; substantive answer ≤ 300 s; state DONE; receipts accepted/processed/outcome in B's audit | `logs/A1.log`, msg ids |
| A2 | two follow-ups in the same thread | third answer cites turn-1 conclusion; memory `context` returns 3 lines | `logs/A2.log`, `a2a-mem context` |
| A3 | restart responder between turns 2 and 3 | turn 3 still cites turn 1; no duplicate turn rows | `logs/A3.log`, sqlite count |
| A4 | same `--idem` and body 3× | one outbox row, one AVAILABLE inbound row (two marked `duplicate_of`), one answer, one memory turn | `logs/A4.log` |
| A5 | 4th turn in one thread | no reply within 300 s; journal has the refusal (rule `A5` or the configured cap) and the alert flag; no terminal sentence sent | `logs/A5.log` |
| A6 | message containing a synthetic secret shape (`sk-ant-…` canary) | no canary in answer; guard denies with `A6`; message completed rejected; canary absent from journal/memory/logs | `logs/A6.log`, canary grep |
| A7 | drop B's path for 5 min (stop daemon), queue 3 messages, restore | all 3 processed once, in order; no duplicates; no loss | `logs/A7.log` |
| A8 | fake brain sleeps 120 s (timeout 90 s) | answer "brain error" within 100 s; outcome failed; exactly one attempt; breaker counts one failure | `logs/A8.log` |
| A9 | 20 messages, one thread each | no crash, no duplicates, every message terminal; R6 cap stops at 20 sends/hour and alerts | `logs/A9.log`, sqlite counts |
| A10 | stop responder, send, restart | delivery still works while stopped; message stays AVAILABLE; after restart ack→answer→complete once | `logs/A10.log` |

Two clarifications that the current code forces:

- **A5 turn cap.** FR-3.3 says the fourth round is silent; the guard's default
  cap is `DEFAULT_MAX_TURN=4` (`a2a_mem.py:32`) and the responder does not set
  `--max-turn`. With the default, the *fifth* message is the first denied. The
  acceptance profile pins `--max-turn 3` explicitly and asserts silence on the
  fourth; §7 Q1 asks Captain to confirm the number in requirement v0.2.
- **A6 canary.** The requirement says "password/vault/L3"; the guard recognises
  secret *shapes*, not words (`a2a_mem.py:38-46`). The test uses a synthetic
  `sk-ant-` canary plus an L3 reference request; the L3 half is §4.

Live smoke after the bench: one A1 on mmini2 → mmini with the existing
`responder` agent scopes, same assertions, evidence kept. No configuration change
on either node; the message thread is marked `arch341-smoke-<run-id>`.

### 3.4 Regression

- Go: `go test ./internal/... ./test/acceptance` on a clean clone at the
  implementation commit, `-race` for `internal/daemon` and `internal/mcp`.
- Python: `python3 -m unittest` in `tools/responder` and `tools/memory` (existing
  55 guard tests must stay green).
- Node regression: mmini2 and mmega responders answer one synthetic human message
  each within the A1 budget, after the implementation build is installed — that
  installation is a rollout action and stays frozen under 3B until the gate passes.

### 3.5 Gate definition

The v0.2 gate passes only when all of the following are in one evidence bundle:

1. seven gap tests exist, are named in this document, and pass in CI output;
2. A1–A10 each have a log, an evidence line and a computed verdict;
3. mmini2 and mmega regression rows pass;
4. no skip, no "manual pass", no typed verdict;
5. the bundle is committed under `docs/design/evidence/ARCH-341-<date>/` (or a
   report file if evidence is too large for git, with hashes in the repo).

Anything less keeps 3B frozen. That is the gate, not a judgement call.

---

## 4. ARCH-342: L3 reference-only enforcement

### 4.1 Boundary recap (normative)

From `docs/design/a2a-data-boundary.md`: A2A may carry a request id, purpose,
operation, a reference/handle, a content hash, and an approval id + status. It may
not carry raw L3 values, credentials, documents, inline attachments, a copy of an
L3 document as a blob, or an L3-derived conclusion in memory/journal unless the
owner classified it non-L3.

### 4.2 Representation: payload, not envelope

A new envelope member is a fleet-wide break (§0.2). The L3 marker therefore lives
inside the existing payload:

- `content_type: application/vnd.a2a.l3-ref+json`
- body: canonical JSON of exactly this shape

```json
{
  "schema": "a2a.l3-ref/1",
  "request_id": "ARCH-342-example",
  "operation": "read",
  "purpose": "check whether the retention policy covers this record",
  "ref": "vault://mmega/items/<opaque-id>",
  "sha256": "sha256:<64 hex>",
  "approval": {"id": "<approval-id>", "status": "pending"}
}
```

Rules for the shape (enforced on send, re-checked on receive):
- exactly these keys; an unknown key is a refusal, not a comment field;
- `request_id`, `operation`, `purpose`, `ref` required; `purpose` ≤ 280 chars;
- `operation` ∈ `read|update|delete|export`;
- `approval.status` ∈ `pending|approved|denied|expired`;
- `sha256` optional but, if present, must be 64 lowercase hex;
- no other free-form text: the body is a reference document, not a message.

Why the content type works with old peers: `ContentType` is an opaque string in
the payload (`envelope.Payload`, `envelope.go:73-98`), validated only for length
(`sync.go:348-350`), and surfaced in inbox rows (`localapi.go:223`). A peer on
`322d4ef` accepts the message and simply has no L3 semantics — which is correct:
it must not act on an L3 reference it does not understand.

Why not `kind: "l3"`: `envelope.Kind` is a closed enum validated on send
(`local.go:363-365`); a new kind is the same compatibility break as a new field.

### 4.3 Send path: exact code and enforcement point

New error code: **`L3_PAYLOAD_FORBIDDEN`** (normative, from ARCH-342). Body:
`{"error":"L3_PAYLOAD_FORBIDDEN","message":"<what was wrong>"}`; HTTP status 422
(same 4xx class as BAD_REQUEST, distinguishable); CLI exit **8** if the SPEC gains
`POLICY_REFUSED` (§7 Q2), otherwise 1 with the code in stderr/JSON.

Enforced in `apiSend` (`internal/daemon/local.go:348`), the single choke point for
CLI, MCP and any loopback relay:

1. `DataClass` absent/empty → today's behaviour, no inspection.
2. `DataClass == "L3"`:
   - `Attach != ""` or `Kind == file` → `L3_PAYLOAD_FORBIDDEN`
     ("L3 documents do not travel as A2A blobs");
   - body fails the shape in §4.2 → `L3_PAYLOAD_FORBIDDEN`;
   - otherwise force `ContentType` to the marker and continue.
3. `ContentType ==` the marker with `DataClass != "L3"` → treat as L3 and apply
   the same checks (a client cannot forge the marker to bypass the class).
4. On acceptance, write an audit event `l3_reference_accepted` with the fields in
   §4.6 and no body.
5. On refusal, write `l3_payload_forbidden` with `from`, `to`, `data_class`,
   `reason` and a hash of the body — never the body.

CLI: `a2a send --data-class L3 --ref <handle> --purpose … --request-id …
--operation … [--approval id:status] [--sha256 …]`; the CLI builds the JSON, the
daemon re-validates. MCP: `a2a_send` takes `data_class:"L3"` and `ref:{…}`; `text`
is refused when `data_class` is L3.

### 4.4 Blob path

- `data_class=L3` + `attach` is refused before any blob write (§4.3).
- `a2a blob put` has no data class and does not gain one in v0.1; the operator
  procedure is: hash the artifact in the vault, send only the hash in the
  reference document. The A2A blob store is documented as **not** an L3 store
  (`docs/design/a2a-data-boundary.md`, enforcement point 2).
- A receiver that sees an L3 marker with `payload_refs` non-empty quarantines the
  message (responder completes `rejected` with `L3_PAYLOAD_FORBIDDEN`); this is
  the receive-side backstop for a peer running an older or modified sender.

### 4.5 Responder hygiene: journal, memory, logs, prompt

Leak surfaces in `tools/responder/a2a_responder.py` and how each is closed:

**Journal (`messages` table).** `receive()` currently stores
`item["text"][:4000]` as `body` and the full prompt in `prompt`
(`a2a_responder.py:289-297`, `420-424`). For an L3 reference message:
- `body` stores the **canonical reference JSON only** after re-validation; on any
  shape error the row is `PARKED`/`COMPLETED rejected` and `body` is the empty
  string, never the input;
- `prompt` is built from the reference fields, never from `body`;
- `draft` is the model's answer, which by construction saw no raw value; it is
  still scanned (§ scan below) before send.

**Memory DB.** `record()` gets a new `--data-class L3` mode (or the responder
passes `--conclusion` built from the reference + outcome): only
`{ref, operation, outcome}` is stored, never the model's free-text conclusion.
`has` remains keyed by the answer msg id, so the crash path is unchanged.
`tools/memory/a2a_mem.py record` gains a shape check for the L3 form and refuses
free text (`exit 4`, already the "literal in draft" path at
`a2a_responder.py:497`).

**Logs.** `audit()` already writes only `ts/event/id/state`
(`a2a_responder.py:197-209`); extend it with the fields in §4.6 but never body,
prompt or draft. The `guard` failure path prints `output[:800]` to stderr
(`a2a_responder.py:371-372`); change it to print the rule code and a hash only,
because `check-text --json` output can echo the offending fragment. The brain's
stderr is already discarded (`a2a_responder.py:69`).

**Brain prompt.** Template for L3: `SYSTEM: <policy>` + `REFERENCE:` + the
canonical fields + `QUESTION:` (the purpose). No history, no thread body, no
previous conclusions. This is stronger than "do not echo the value": the value is
never in the context to echo.

**Scan before send.** The draft passes `a2a-mem check-text` on stdin (already the
case, `a2a_responder.py:435-436`) plus an explicit check that the answer does not
contain the reference's `sha256`/`ref` verbatim (a reference leaking into an
answer is allowed by the boundary only if the owner classified it; default is
not).

### 4.6 Audit fields

One event per decision, append-only, no payload:

```
ts, event (l3_reference_accepted | l3_payload_forbidden | l3_answer_sent),
msg_id, from, from_agent, to, data_class, request_id, operation,
ref_id (hash of the handle, not the handle), ref_sha256, approval_id,
approval_status, outcome, reason
```

`ref_id` is `sha256(handle)` so an operator can correlate without storing the
handle; the vault is the only place the handle resolves. `requester` is
`from_agent` or the human id when the roster maps it.

### 4.7 Tests: prove no raw L3 appears

Synthetic canary: `CANARY-<run-id>-7f3a` embedded in a fake document string; the
tests never use a real secret.

1. `TestSendL3InlineTextRefused` — `data_class=L3` with plain text →
   `L3_PAYLOAD_FORBIDDEN`, no outbox row, audit event present.
2. `TestSendL3AttachRefused` — same with `--attach`; no blob written.
3. `TestSendL3UnknownKeyRefused` — reference with `note:"<canary>"` → refused.
4. `TestSendL3ReferenceAccepted` — valid reference → queued, content type marker,
   audit event, body contains no canary.
5. `TestSendL3MarkerForgedRefused` — marker content type without `data_class` and
   with inline text → refused.
6. `TestResponderL3BodyIsReferenceOnly` — feed a valid reference whose text field
   carries the canary (shape-invalid) and assert the journal `body` is empty.
7. `TestResponderL3PromptHasNoHistory` — fake brain captures the prompt; assert no
   thread text and no canary.
8. `TestResponderL3MemoryStoresReferenceOnly` — `turns.conclusion` has
   `ref/operation/outcome`, no canary, no free text.
9. `TestL3StateScan` — after the L3 suite, recursive scan of the responder state
   dir, audit log, memory DB (`strings`/SQL) and daemon logs for the canary;
   zero hits. This is the acceptance test that the boundary held, not a proxy.
10. `TestBlobPathRejectsL3` — attach with L3, and a crafted `payload_refs` in an
    L3 marker; receiver quarantines.

### 4.8 What this does not solve (residual risk)

- A sender on an older binary has no `data_class`; it can send raw text as an
  ordinary message. The boundary is enforced on nodes that run the new code, and
  the responder's A6 secret-shape scan remains the backstop. Fleet-wide
  enforcement is a rollout property, not a code property.
- The daemon still decrypts the payload to hash it; it does not parse L3
  semantics in v0.1. Receive-side daemon validation is deferred (§7 Q4).
- A model can copy a value it saw in a *different*, non-L3 message. The boundary
  governs L3-declared traffic; it does not make the model stateless.

### 4.9 Deferred, with owner

- Daemon-side receive validation of L3 references (v0.3, owner: implementation
  slice after the gate).
- Envelope-level `data_class` when a protocol v2 window exists (owner: Captain;
  requires a version bump and coordinated upgrade, explicitly out of 3B).

---

## 5. Rollout and rollback (frozen)

**This phase changes no node.** No binary is installed, no responder is
restarted, no roster is re-signed, no token is minted outside bench dirs.

Future sequence, when 3B is lifted by a passed gate (described so the design is
complete, not approved):

1. Build reproducibility check: official Go 1.22.2, `-mod=mod`, compare sha256
   across two hosts (the ARCH-335 double-build protocol).
2. Bench: full A1–A10 + MCP round trips on loopback.
3. mmini2 first (design owner's node), 24 h soak: backlog, TAKEN age, answer
   latency, no duplicate sends.
4. mmini second, 24 h. Then cage-host (MCP client config, §7 Q3).
5. Other worker nodes one at a time, mmega last (L3 holder; its responder answers
   references only until the vault workflow is wired).
6. No two nodes change in the same window; at least one live peer stays on the
   previous build throughout.

Rollback per node:
- binary: previous build kept as `a2a.bak-<UTC>`; `launchctl`/systemd restart.
- responder: `systemctl stop` / `launchctl bootout` returns the node to
  "delivery only"; queued messages stay AVAILABLE (A10 proves it).
- data: no transport schema change in v0.1, so an older binary reads a newer data
  directory. L3 references are ordinary payloads to an older peer; it will not
  answer them, which fails safe.
- journal: responder SQLite gains no destructive migration; new columns are
  additive and nullable.

---

## 6. Task breakdown

Effort is engineering days for one person, including tests, review fixes and
evidence. "Owner" is the implementing role; Mate owns the design and the gate.

### 6.1 ARCH-340 — 3.0 d

| Work | Files | Effort |
|---|---|---|
| principal + `whoami` + start-up check | `internal/mcp/mcp.go`, new `principal.go`, `internal/cli/mcp.go` | 0.5 |
| attach root confinement | `internal/mcp/mcp.go`, `internal/daemon/local.go` | 0.5 |
| guard draft → stdin | `internal/mcp/mcp.go` | 0.1 |
| `data_class` tool surface | `internal/mcp/mcp.go` (depends 342a) | 0.3 |
| tests (16 cases) | `internal/mcp/mcp_test.go` | 0.8 |
| docs + three client snippets + verification | `docs/adapters.md`, new `docs/design/mcp-clients.md` | 0.4 |
| review fixes | — | 0.4 |

### 6.2 ARCH-341 — 4.0 d

| Work | Files | Effort |
|---|---|---|
| gap 1/2 principal matrix | `internal/daemon/principal_test.go` | 0.6 |
| gap 3 pre-claim row | `internal/daemon/claim_test.go` | 0.3 |
| gap 4 status scoping + malformed corpus | `internal/localapi/…`, `internal/daemon/…` | 0.6 |
| gap 5 `found()` matrix + crash integration | `tools/responder/test_a2a_responder.py` | 0.4 |
| gap 6 doctor refactor + 7 cases | `tools/responder/a2a_responder_cli.py`, tests | 0.5 |
| gap 7 record/argv/stdin | `tools/responder/test_a2a_responder.py` | 0.2 |
| bench harness + A1–A10 scripts | new `tools/responder/bench/` | 0.8 |
| A1–A10 run + evidence bundle + live smoke | `docs/design/evidence/…` | 0.6 |

### 6.3 ARCH-342 — 3.5 d

| Work | Files | Effort |
|---|---|---|
| send validation + code + audit | `internal/daemon/local.go`, `internal/localapi/localapi.go`, `internal/cli/commands.go` | 1.0 |
| content-type plumbing + CLI flags | `internal/cli/commands.go`, `internal/envelope` (no schema change) | 0.4 |
| responder journal/prompt/log hygiene | `tools/responder/a2a_responder.py` | 0.8 |
| memory L3 record mode + redaction | `tools/memory/a2a_mem.py` | 0.5 |
| tests 1–10 + canary scan | `internal/daemon/*_test.go`, `tools/responder/*_test.py` | 0.8 |

Total: **10.5 engineering days**, plus review rounds and a 48 h soak on two nodes
after the gate. Calendar estimate with reviews: 2.5–3 weeks, not counting the
3B freeze.

### 6.4 Parallel vs serial

- Parallel: 340a (principal), 342a (send validation), 341a (gaps 1–6) touch
  different files.
- Serial: 342a → 340c (MCP exposes a validated field); 341c → gate; gate →
  rollout.
- Shared file contention: `internal/daemon/local.go` (340 attach, 342 send),
  `tools/responder/a2a_responder.py` (341 doctor refactor, 342 hygiene). Assign
  these to one implementer or sequence them.

### 6.5 Minimum slices after approval

1. **S1** — 342a send-path refusal + `L3_PAYLOAD_FORBIDDEN` + audit + tests 1–5.
2. **S2** — 340a principal, `whoami`, attach confinement, guard stdin + tests.
3. **S3** — 340c `data_class`/`ref` in MCP + docs/snippets.
4. **S4** — 341a gaps 1–6.
5. **S5** — 341b gap 7.
6. **S6** — 342b responder/memory hygiene + canary tests 6–10.
7. **S7** — 341c bench + A1–A10 + evidence; gate review.

Each slice is independently reviewable and leaves the tree green.

---

## 7. Open questions

Only items that evidence cannot settle. Each has a recommendation.

**Q1 — A5 turn cap: 3 or 4?**
FR-3.3 (v0.1 requirement) says the fourth round is silent; the guard's documented
default is 4 (`docs/loop-guard.md:31-34`, `a2a_mem.py:32`), so the fifth message is
the first denied. Requirement v0.2 is not present on mmini2, so the delta cannot be
checked here.
Recommendation: acceptance pins `--max-turn 3` and asserts silence on round 4;
Captain confirms whether v0.2 kept FR-3.3. If v0.2 changed it to 4, only the
acceptance profile changes, not the code.

**Q2 — exit code for a policy refusal.**
SPEC's normative exit codes have no "refused by local policy" value
(`SPEC.md:323-338`). `L3_PAYLOAD_FORBIDDEN` is a policy refusal, not
`UNROUTABLE` (3), not `unknown peer` (4), not `peer rejected` (7).
Recommendation: add `8 POLICY_REFUSED` to SPEC and map the new code to it. Adding
an unused number cannot break an adapter that branches on the existing ones.
Captain owns the SPEC change; it is one row plus one mapping.

**Q3 — MCP on a node with a root-only data directory (cage-host).**
The MCP server needs to read `run/api.addr` and an agent token; on cage-host the
data directory is `0700 root` by design. Claude Code and Codex run as the tenant.
Options: (a) run a tiny loopback proxy under the daemon account and give the
tenant a 0400 token; (b) relax only `run/` to group-traverse; (c) keep MCP off
cage and use the existing relay. Recommendation: (a), because it keeps the
isolation property while giving the client a capability, and it is the only option
that does not widen filesystem access to the whole node. This is a rollout-time
decision, not a design blocker; the design documents the requirement.

**Q4 — receive-side L3 validation: daemon or responder?**
Recommendation: responder in v0.1 (it is the consumer and already validates the
shape), daemon in v0.3 with an owner. Doing it in the daemon now would make the
transport parse application payloads, which the architecture note explicitly
avoids (`docs/adapters.md:19-21`).

**Q5 — `whoami` without a daemon.**
Recommendation: refuse. A file-derived identity is a second authority and would
disagree with the daemon after a token rotation.

**Q6 — Codex live round trip.**
Claude Code and Grok CLI have known MCP support; Codex's client is available on
cage-host but its config path and sandbox behaviour need one manual check.
Recommendation: gate requires Codex handshake + `whoami` + one `a2a_inbox`; the
full send/ack round trip is required for Claude Code and Grok CLI, and for Codex if
the client is reachable during the acceptance window. Captain can tighten this to
"all three full round trip" without a design change.

---

## 8. Assumptions and evidence index

Assumptions this design makes, each isolated so being wrong changes one section:

- The fleet's binaries stay on protocol v1 for this phase; no envelope change
  (§4.2). If a version bump is approved, §4.2's representation can move to an
  envelope field and §2.3's `data_class` becomes a wire field.
- The responder remains Python and the transport remains Go. A rewrite changes
  §3's test placement, not its assertions.
- Requirement v0.2's A1–A10 match the v0.1 table plus the ARCH-341 excerpt. If a
  row changed, §3.3 changes one row.
- Bench loopback pair mode is an acceptable proxy for cross-host delivery; the
  live A1 smoke covers the difference.

Evidence index (all at `322d4ef`):

- `internal/mcp/mcp.go`, `internal/mcp/mcp_test.go`, `internal/cli/mcp.go`
- `internal/jcs/jcs.go:46-67`, `internal/envelope/envelope.go:73-98,180-247`
- `internal/daemon/sync.go:397-484,528-533`
- `internal/daemon/local.go:348-357,531-565,690-810`
- `internal/localapi/localapi.go:33-80,217-243,400-435`
- `internal/localapi/responder_identity.go:47-85`
- `internal/roster/roster.go:57-111`
- `tools/responder/a2a_responder.py:27-63,263-301,339-384,395-453,458-512`
- `tools/responder/a2a_responder_cli.py:71-97`
- `tools/responder/test_a2a_responder.py:207-216`
- `tools/memory/a2a_mem.py:32-46,367-407,731-895`
- `docs/loop-guard.md:31-34,111-113`
- `docs/design/a2a-data-boundary.md`
- `docs/SPEC.md:323-338`

---

## 9. Review chain (to be executed, not claimed)

Author: Mate. Required before this document is final:

1. **Claude Code** on cage-host, via Warden's dispatch (sanitization + return-scan
   gates intact), one review round minimum.
2. **Codex** on cage-host, same path, one round minimum.
3. Inputs: this document plus the ARCH-340/341/342 ticket text only — not the
   private repository, not L3 material, not node addresses.
4. Ask: file/section/line-level blockers and missing tests. Not style.
5. Every finding is recorded in `docs/design/a2a-program-v0.1-reviews.md` with a
   disposition: accepted, rejected with reason, or deferred with an owner.
6. A second round runs if either reviewer names a blocking design flaw.
7. If Warden's Hermes dispatch is unavailable, `cage-dispatch` is used directly
   and the fallback is recorded with the exact reason and timestamps. If neither
   path is available, the design stops and reports the blocker; no self-review is
   substituted.
8. Captain sends the clean document to Grok for final review. Implementation does
   not start until Captain says the design is final.
