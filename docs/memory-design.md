# Adapter memory: what a responder must remember, and why not in the transport

Status: design, 2026-12-05. Applies to any harness that answers A2A mail
unattended (the first two are an agent on two hosts; the rules do not name them).

## The gap

A responder that wakes per message has no context: the third question on a
thread cannot cite the first answer, and a restart loses even that much. The
transport cannot fix this. `context_id` is minted per message by some senders
and is not a conversation key; the only stable link is `in_reply_to`, which
points at one message, not at a thread.

## Key

`(peer, thread_root)` where `thread_root` is the message id at the end of the
`in_reply_to` chain. The transport already carries everything needed; nothing
in the wire format changes.

## What is stored

Per entry, one turn:

| field | why |
|---|---|
| `thread_root`, `peer` | the key |
| `turn` | order, and the round cap the loop guard needs |
| `msg_id` | idempotency: one entry per inbound message |
| `conclusion` | ≤ 500 chars, the answer's substance, written by the responder |
| `created_at` | retention and the "what did we settle" question |

Not stored: the message bodies (they are in the inbox store already), and never
anything the responder would not say aloud — a conclusion that quotes a secret
is a leak that outlives the conversation. The prompt says: pointers, not values.

## Reading

`context --msg-id <id>` walks `in_reply_to` to the root, then prints the last N
turns (default 8) oldest-first, each as `[turn 3, peer X, 12-05 14:22] text`.
If the thread is unknown, it prints nothing and exits 0: an empty thread is the
normal case, not an error.

## Writing

`record --msg-id <id> --conclusion "<text>"` derives the key and the turn number
from the message itself, so a responder cannot put a turn in the wrong thread by
typing the wrong id. Recording the same message twice replaces its conclusion
rather than appending: the answer is one fact about one message.

## Retention

30 days or 200 turns per thread, whichever comes first; the oldest turns are
dropped. A thread that old is no longer a conversation, and an unbounded store
on a responder that answers every tick is a disk problem waiting to happen.

## Where it lives

`tools/memory/a2a_mem.py`, one file, stdlib only, SQLite in the user's state
directory. Harness-agnostic on purpose: the same script is usable from a Hermes
cron prompt, a shell loop, or another agent runtime, which is the whole point of
keeping delivery semantics out of the adapters and in this tool.

## How the responder uses it

Before answering: `context --msg-id <id>`; if non-empty, the answer may cite it.
After answering: `record --msg-id <id> --conclusion "<one or two sentences>"`,
then `complete`. The memory write is not allowed to be the reason a message
stays TAKEN: if the record fails, log it and complete anyway.

## Acceptance

1. Three questions on one thread: the third answer cites a fact from the first.
2. Restart the responder process (not the machine): a fourth question still
   cites the first.
3. Two different peers on two threads: no cross-contamination.
4. A message with no `in_reply_to` starts a thread and works.
5. Same message recorded twice: one entry, last conclusion wins.
6. 210 turns: the store holds 200.
