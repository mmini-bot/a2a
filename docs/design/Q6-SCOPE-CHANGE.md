# Q6 scope change: client evidence minimum

Status: **accepted by the owner on 2026-12-10**.
Supersedes: the four-mandatory-client wording in §2.11, §3.5 item 6 and §7 Q6
of `a2a-program-v0.1.md`.

## Decision

The v0.2 gate no longer requires all four clients to complete a full MCP round
trip. The accepted evidence per client is:

| Client | Accepted evidence | Gate treatment |
|---|---|---|
| DeepSeek Harness | full round trip: `send → inbox → ack`, receiver state captured | required, must pass |
| Hermes Agent | last-mile live-session injection: the injected message is visible in the live session and the session replies with the `msg_id` | required, must pass |
| Claude Code | vendor pull-only boundary: no active main-session injection API; the documented MCP pull path is the evidence | accepted scope exception, not a failed item |
| Grok | asynchronous A2A / record-visible coordination; no main-session injection requirement | downgraded, not a failed item |

Codex remains optional with the original conditional wording: if reachable,
handshake plus `a2a_whoami` and `a2a_inbox`; a full round trip only if declared
available; unreachable Codex is recorded, not passed.

A client that is declared mandatory but cannot produce the evidence in this
table is still a **failed gate item**. This change narrows what counts as
mandatory evidence; it does not create a conditional pass.

## Why

The original Q6 wording assumed every client exposed a way to inject an A2A
message into a running main session. That assumption does not hold:

- Claude Code is a vendor boundary: no supported API reaches a running main
  session; MCP is pull-only and a new process or a resumed copy is not the live
  session.
- Grok's main-session injection is not available at the required reliability;
  the owner limited the downgrade to Grok, not to all harnesses.
- Hermes Agent's supported path is the last-mile plugin's
  `post_llm_call`/`inject_message` hook; it joins the live session and is
  stronger evidence for the product claim than a synthetic MCP round trip.

Keeping the old wording would either fail the gate for vendor facts that cannot
be changed from this repository, or invite a scripted JSON-RPC stand-in that
does not prove live-session visibility. Both outcomes are worse than an explicit
scope decision.

## Consequences

- The gate evidence package must contain the DeepSeek Harness round trip and
  the Hermes last-mile record (message id, session key, injected text, reply).
- Claude Code and Grok are recorded with their boundary evidence and are not
  counted as full round trips.
- The four-client claim is removed from the release notes and gate checklist.
- This file is the decision record; future revisions should update it rather
  than silently reinterpreting Q6.
