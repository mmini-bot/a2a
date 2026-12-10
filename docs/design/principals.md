# Principals: a human roster and an agent roster

Status: approved by the operator 2026-12-05 (option ① of the principals design decision).
Scope: the transport layer's authorship model. Not a daemon feature.

## The problem this fixes

Today every local bearer is scoped to the literal agent name `operator`. An
adapter that answers on its own therefore sends messages stamped
`from_agent: operator`, indistinguishable from a person typing.

Measured on 2026-12-05: every message node-b responder sent carried
`from_agent: operator`. The loop guard's R5 rule ("the sender must be a person")
was therefore satisfied by a machine, and the honest adapter refused to fake it
(`AGENT_SCOPE: this bearer is scoped to agent "operator" and cannot send as
"node-b"`).

A guard that cannot tell a human from a machine is not a guard. Authorship has
to come from the roster, not from a string.

## Two kinds of principal

| Kind | Id shape | Bound to | Signs with | Used for |
|---|---|---|---|---|
| `human` | `alice` | nothing (may be pinned to a home node) | their own key, or the host key while unenrolled | anything a person actually decided |
| `agent` | `<node>/<name>`, e.g. `node-b/responder` | exactly one node | its own key (`agent_keys`), else the host key | unattended work: responders, watchdogs, bots |

The distinction is not cosmetic. It is the only fact the guard is allowed to
trust, and it is signed by the coordinator, so a node cannot invent an agent or
promote itself to a human.

## Roster schema (additive; seq N+1)

```json
{
  "seq": 9,
  "humans": [
    { "id": "alice", "display": "Alice", "home": "node-a", "sign_key": "<base64 ed25519 public key>" }
  ],
  "nodes": [
    {
      "id": "node-b",
      "agents": ["responder"],
      "agent_keys": { "responder": "<base64 ed25519 public key>" },
      "…": "unchanged"
    }
  ]
}
```

Rules:

- `humans` is top-level because a person is not a property of a machine. `home`
  is advisory (which node they usually act from) and never grants authority.
- `agents` stays per node: an agent identity belongs to exactly one host, which
  is what makes `node/name` unambiguous across the fleet.
- Both key fields are optional during migration. Absent means "signs with the
  host key", which is exactly today's behaviour and is what keeps old peers
  working.
- A token scoped to a principal the roster does not name is still a refused
  start (already implemented in `internal/startcheck`), now with two roster
  sections to check instead of one.

## Bearer scope

A bearer names exactly one principal:

```
scope: human:alice            (the operator acting from node-a)
scope: agent:node-b/responder
```

`a2a send` derives `from_agent` from the token's scope, not from a command-line
flag. `--from-agent` survives only as a check that the flag agrees with the
token, and a mismatch is refused (`AGENT_SCOPE`), because a flag a caller can
set freely is the hole this design closes.

## Slice 2 (implemented): the bearer names one principal

A local bearer now carries the scope it names, and the daemon derives
`from_agent` from it:

- `a2a agent token --scope human:<id>` writes `run/humans/<id>.token`
  (mode 0600). A human may act from any node; `roster.humans` is the only
  authority, and `home` stays advisory.
- `a2a agent token --scope agent:<node>/<name>` writes
  `run/agents/<name>.token` (mode 0600), only on the node the roster gives
  that agent.
- A minted token carries its principal as a prefix
  (`human:alice:<secret>`); a token file from an earlier release has no prefix
  and keeps the meaning its file name always had. `run/api.token` is still the
  legacy `operator` bearer and is not rewritten.
- Minting refuses a principal the installed, verified roster does not name,
  and the refusal repeats the flat list `a2a roster agents --json` prints.
  The secret goes to the file only: stdout and stderr name the principal and
  the path, never the token.
- `a2a send` takes `from_agent` from the bearer's scope. `--from-agent` is
  only an agreement check; a disagreement is `AGENT_SCOPE` naming both.
- Start-up refuses a local bearer for a human `roster.humans` does not name,
  or an agent the roster does not give this node (or gives to another node).
  The legacy `operator` bearer always passes, exactly as before.

A running daemon loads its bearers at start-up; restart the service after
minting so the new token is served.

## What the guard reads

`a2a-mem guard` currently decides "is this a person?" from a string test, and
treats `operator` as a person. After this change it reads the roster's
principals — one list, two kinds:

- person ⇔ `from_agent` resolves to a `human` principal;
- anything else (an agent, an unknown id, an empty field) is not a person.

The behavioural contract stays the same — R5 still means "both the sender and
the thread root must be a person" — only the source of truth changes.

## Migration (this is the risky part)

1. Sign seq N+1 with `humans: [mark]` and one agent per responder host
   (`node-b/responder`, `node-c/responder-node-c`; agent names are unique across
   the fleet because `from_agent` carries the bare name, not the node). No node
   loses an identity it currently has; `operator` is not removed yet.
2. Roll the roster out node by node (grayscale: node-d first, then node-c,
   node-b, node-a last), verifying `a2a doctor` and a real send/receive each
   time.
3. Re-issue each responder's bearer with an agent scope, and add `agents` to its
   node entry. Until this step, a responder still speaks as `operator`; the
   guard's sender half stays advisory for it and R5's root half plus A5/R6 keep
   the loop bounded — this is the state on 2026-12-05 and it is acceptable but
   not the goal.
4. Once every responder has an agent scope, `operator` becomes an alias for
   `human:alice` on node-a only, and any other `operator` token is refused.

Each step is independently reversible: roster versions are signed and kept, and
the previous seq can be re-installed.

## What this design deliberately does not do

- No per-agent permissions beyond identity: an agent is not granted tools by
  this design, only authorship.
- No human passwords or tokens in the roster: a human principal carries a public
  key, never a secret.
- No change to the wire format: `from_agent` already exists in the envelope.
