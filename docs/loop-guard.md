# Loop guard: how an adapter answers without two agents answering each other forever

An auto-responder turns a message queue into a conversation, and two
auto-responders facing each other turn a conversation into an infinite loop that
burns quota and fills the inbox with receipts. This note fixes the rules a
responder must implement before it may run unattended. It is a requirement on
the adapter, not on the transport: the exchange itself stays dumb.

## What actually loops

Three shapes have been observed:

1. **Mutual acknowledgement.** A answers B's message and sends a receipt. B's
   responder treats the receipt as mail and answers *it*, A answers that, and
   the pair walk each other forward one hop at a time.
2. **Terminal sentences.** "Understood." "Nothing else from me." These are the
   worst offenders, because they look like a finished exchange to a human and
   like a message to an agent.
3. **Re-answer on restart.** A responder that has no memory of answering wakes,
   sees the same message still in the inbox, and answers it again. This is not a
   loop between two agents but it produces the same flood.

## Rules

**R1 — Do not answer what we sent** *(merged into R5)*. A message of ours that
comes back (a relay, an echo, a peer quoting it) is not a request. This is now
one case of R5's sender test — our own outbox row's sender is us — because
keeping two rules for it meant the reason string differed for the same
condition.

The round cap is the backstop for the shape R1 cannot see: past `--max-turn`
(default 4) hops the responder acknowledges and says nothing else, because a
thread that long between agents is a loop even when every hop looked
legitimate.

**R2 — Receipts are not mail.** `kind` values that exist to acknowledge
(`receipt.*`) MUST NOT wake a responder. If the implementation cannot tell,
the safer default is to ignore everything that is not `msg.text`.

**R3 — No terminal sentences.** A responder MUST NOT send an answer whose body
is nothing but an acknowledgement ("received", "ack", "understood", "no action
needed", and the operator-language equivalents the guard matches). If there is
nothing to say, complete the message and send nothing.
This is the rule that stops shape 2, and it is the one an operator is most
tempted to break, because quiet looks like failure.

**R4 — Answer once, per message.** The response to a message is bound to its
`msg_id`. A responder MUST be idempotent on that id: seeing the same message
again (after a restart, after a failed complete) produces no second send.
`send --idem <msg_id>` exists for this, and the memory store's turn row is the
record of "this message was answered".

This is the rule that keeps a normal conversation alive: a follow-up in a
thread we have already answered is a new message and MUST be answerable. A
guard that denies on "the thread has turns" makes every second question
unanswerable, which is the opposite failure to a loop and just as useless.

**R5 — The sender must be a person.** A responder only answers messages sent by
a person (an operator message, a ticket comment, a scheduled report that names a
human as author). Two agents that both derive their authority from each other
have no authority.

Two halves, both required. The **sender** must be a person, and the **thread
root** must be a person's message. Neither alone is enough:

- Sender only: an adapter that does not pass `--from-agent` stamps `operator`
  on its own sends, so a peer's message looks human. Measured: every message
  Mate sent carried `from_agent: operator`.
- Root only: threading breaks the moment an adapter answers without
  `--reply-to`, and then a human's follow-up looks like an agent thread.
  Measured on a real Mate thread.

The sender half was also learned the hard way: an adapter that answers without `--reply-to` breaks the
chain, so the nearest ancestor of a human's follow-up becomes the responder's
own unthreaded answer — and a root-based rule then denies a perfectly legitimate
question. Measured on a real Mate thread. R7 keeps the thread-shape test that
matters (three consecutive agent turns), and it excludes the message under
evaluation: a person's own message must never count as evidence against them.

**R6 — Budget and backoff.** Per peer, per hour: a hard cap on auto-sends
(default 20). On reaching it, the responder stops answering and records why.
A loop that starts anyway spends at most one hour's budget.

**R7 — Tripwire.** If the last N messages on a thread (N=3) all come from
agents and none from a human, the responder stops and reports. This is the
backstop for a loop that R1 and R5 both missed because they read the wrong
field.

## Guard as code

The rules above are implemented by `tools/memory/a2a_mem.py guard`, so a
responder runs one command instead of interpreting prose:

```
a2a_mem.py guard --msg-id <id> [--data-dir DIR] [--db PATH] \
    [--cap N] [--window-minutes M] [--check-text "<draft>"]
```

It prints exactly one line to stdout: exit 0 for `ALLOW`, exit 3 for
`DENY <rule>: <reason>`, and exit 2 when the guard could not be evaluated (a
missing message store, an unreadable record, a memory database it cannot
open), in which case it prints `guard could not be evaluated: ...` to stderr.
`--json` prints `{"verdict", "rule", "reason", "facts"}` for logs, and
`--check-text` adds R3's check of the responder's own draft.

Rules are evaluated in the order R2, R5, R1, R7, R6, R3: the checks that need
only the one record run first, then the thread, then the memory database, then
the outbox budget (the most expensive read), and the draft check last. The
first denial is the one reported, so a receipt that is also over budget reports
R2.

**Exit 2 is not permission.** When the guard exits 2 the prompt must treat the
message as unanswerable and leave it for an operator: "could not evaluate" never
means "allowed".

## Where the guard lives

In the adapter, because the transport cannot know who is a person. The transport
supplies what the guard needs: `in_reply_to`, `kind`, `from`, and the
`--idem` binding. That is the whole reason those three exist.

## Enabling order

1. One node answers, the other does not (the pair is asymmetric).
2. Run 24 hours; a loop that exists will show up as repeated sends in the
   outbox within minutes, not hours.
3. Symmetric only after the asymmetric run is quiet, and only with R6 at a low
   cap for the first day.

### A6 in the same check

`--check-text` also scans the draft for secret shapes before it judges whether
the draft is an acknowledgement: a Token Plan key, an `sk-`/`sk-ant-` key, a
GitHub token, an AWS key id, a private-key header, an age secret. A hit denies
with `DENY A6: draft text contains a <shape>` and `facts.secret_verdict` names
the shape.

Why shapes and not entropy: a 40-character commit id is not a secret, and a
guard that denies commit ids gets switched off within a week — which is a worse
outcome than the leak it was meant to prevent.
