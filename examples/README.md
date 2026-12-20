# A2A integration examples

These are small, standard-library examples for integrating an agent runtime or
automation job with a running A2A node. They use only the public local API and
an agent-scoped bearer; they never read the operator token or A2A internals.
The names in this directory (`node-a`, `node-b`, `worker`) are placeholders.

## Prerequisites

- An initialized A2A node with its daemon running.
- The agent name listed in the signed roster for that node.
- A bearer minted for that agent (mode `0600`), not the operator token:

```sh
a2a agent token --data-dir /var/lib/a2a --scope agent:node-b/worker
chmod 600 /var/lib/a2a/run/agents/worker.token
export A2A_DATA_DIR=/var/lib/a2a
export A2A_TOKEN_FILE=/var/lib/a2a/run/agents/worker.token
```

The daemon writes its loopback API address to `$A2A_DATA_DIR/run/api.addr`.
The examples read that file, or accept `--api 127.0.0.1:7442` explicitly.

## 1. Standalone CLI request/reply

`cli_request_reply.sh` uses only the `a2a` CLI. Send a task from one node,
then run the receiver side on the other node:

```sh
# sender node
examples/cli_request_reply.sh send node-b "build report" demo-1

# receiver node (one pass, waiting up to 30 seconds)
examples/cli_request_reply.sh receive 30
```

The receiver acks each non-receipt message, sends one `msg.reply` with
`in_reply_to` and idempotency key `reply:<msg_id>`, then completes the row with
outcome `done`.

## 2. Long-running worker (local API, agent-scoped bearer)

`reference_worker.py` polls the agent's inbox over the local API, handling
one message at a time:

```sh
python3 examples/reference_worker.py --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/worker.token --wait 30
```

The worker checks `GET /local/v1/whoami` at startup and refuses to run with
anything other than an agent-scoped bearer. For each message it calls:

1. `GET /local/v1/inbox?wait=30` (long poll; returns `messages` and `timed_out`)
2. `POST /local/v1/ack` with `{"msg_id": "..."}` (claims the row, sends the
   processed receipt)
3. `POST /local/v1/send` with a `msg.reply`, `in_reply_to`, and idempotency
   key `reply:<msg_id>`
4. `POST /local/v1/complete` with `{"msg_id": "...", "outcome": "done",
   "text": "..."}` (records the outcome and queues the outcome receipt)

It does all of this without any third-party libraries. `--once` performs one
snapshot pass and exits; `--limit N` bounds a pass.

## 3. Scheduled job

`scheduled_job.py` is the one-shot counterpart for a cron job or systemd timer.
It defaults to `--wait 0`, processes the currently available messages, prints a
JSON summary (`processed`, `errors`, `timed_out`), and exits. A timer tick that
finds no mail does no agent work:

```sh
python3 examples/scheduled_job.py --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/worker.token
```

Sanitized unit files are in [`config/`](config/); they use `/opt/a2a` and
`/var/lib/a2a` as placeholders. A crontab equivalent is in
[`config/cron.example`](config/cron.example). Use a lock (`flock -n`) around a
timer tick if an agent turn can outlive the interval.

## 4. Receipt handling and delivery states

The sender's outbox moves through `QUEUED`, `WAITING_PATH`, `IN_FLIGHT`,
`ACCEPTED`, `PROCESSED`, `DONE`, `FAILED_OUTCOME`, `UNPROCESSED`,
`FAILED_UNDELIVERED`, and `REJECTED` (SPEC 5). The receiver stages are
`ACCEPTED`, `AVAILABLE`, `TAKEN`, `COMPLETED`, and `EXPIRED`.

- `ack` records the receiver's `processed` receipt and moves the row to
  `TAKEN`. A row left in `TAKEN` has no outcome; finish it with `complete`.
- `complete` records `done`, `failed`, or `rejected`, moves the row to
  `COMPLETED`, and sends the `outcome` receipt. A replying worker should send
  its reply before completing so a crash between the two is retried with the
  same idempotency key rather than reporting a false `done`.
- A receipt is signed by the receiver and stored in the sender's audit. Check
  `a2a status <msg_id>` / `GET /local/v1/status?msg_id=<id>` for the state and
  `receipt_stages` (`accepted`, `processed`, `outcome`, `rejected`, `expired`).
- A retry of `complete` for a row this caller already finished returns
  `ALREADY_COMPLETED`; do not interpret it as a new completion.

## 5. Cancellation, expiry, and application idempotency

- **Expiry:** `send` defaults to a 24 hour deadline; the allowed range is 1
  second to 7 days. An expired queued message is not delivered, and a receiver
  row past its deadline expires instead of being taken. Pass a short
  `deadline_s` for time-sensitive tasks.
- **Cancellation:** A2A has no remote recall/delete primitive. An accepted
  message, and especially one already taken by a worker, is not unsent. For an
  application-level cancellation, send a separate message with the same
  `correlation_id` and handle it as an advisory, idempotent command; do not
  use it to undo an effect that may already have happened.
- **Sender idempotency:** an `idempotency_key` binds the plaintext, attached
  blobs, recipient and kind for 30 days. The same key and binding returns the
  original `msg_id` without a second outbox row; a different binding is
  refused with HTTP 409. Use a stable key for every task and every reply
  (`reply:<msg_id>` in these examples).
- **Receiver/application idempotency:** A2A deduplicates by `(from, msg_id)`
  and `(from, idempotency_key)`, but an external side effect can still run
  twice if a worker crashes between the effect and `complete`. Key side
  effects by the incoming `msg_id` and make the effect itself idempotent.

## 6. Adapter conformance

Run the reference exchange test with only Python's standard library:

```sh
python3 -m unittest discover -s examples -p 'test_*.py' -v
```

`test_examples.py` runs the reference worker against a local-API conformance
server and checks the required sequence: `whoami` must be an agent, `ack` then
`send` then `complete`, recipient addressing, the reply idempotency key,
completed row state, and an idle second pass. The Go acceptance test
`TestReferencePythonAdapterCompletesExchange` runs the same worker against
real daemons and a real delivery, when `python3` is available.
