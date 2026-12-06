# Resident responder

Install Python 3.11 or newer and copy the tools directories together. Install
the transport prerequisites before enabling the service. The Go wiring is
reference material for a reviewer to apply against the real tree. Only new
files apply mechanically. Integrate the memory changes with the existing
memory CLI before replacing its entry point.

Use the dedicated account and grant roster read access. Keep the state
directory private. Copy the environment example, resolve its placeholders,
and launch the service with that environment. Use absolute executable and
file paths. The roster is the daemon-installed signed snapshot. The wrapper
backend must implement stdin prompt, stdout answer, and an empty tool set.
Enforce the backend's file and network restrictions in its deployment
sandbox. A remote backend needs provider-only egress and a private key file
owned by the wrapper account with mode 0400.

Before answering, the responder reads the thread with
`a2a-mem context --msg-id <id> --limit 6` and runs `a2a-mem scan` on the joined
turns before they enter the prompt. A scan that cannot be evaluated drops the
history and raises the alert rather than answering with an unscanned prompt.
Deploy `tools/memory` and `internal/l3scan/patterns.json` together: the scanner
reads that file at run time and fails closed without it.

`A2A_MEM_CMD` names the memory CLI when it is not the bundled
`tools/memory/a2a_mem.py`, exactly as `A2A_BIN` names the transport. The value
is a command line, split like a shell word list; the subcommand and its
arguments are appended. The acceptance tests set it to a stub, so the argv and
the stdin asserted there are the ones production builds.

| State | Resume action |
| --- | --- |
| ACKING | Reuse stored claim. At TTL check ownership without acquiring. |
| ACKED | Process admitted requests or complete rejection. |
| THINKING | Fail without rerunning the brain. |
| DRAFTED | Guard the persisted draft and journal send intent. |
| SENDING | Resolve sender-bound idempotency key before retrying. |
| ANSWERED | Persist record intent. |
| RECORDING | Check for the turn before recording it. |
| COMPLETING | Retry the stored outcome and claim. |
| PARKED | Leave peer row available and dismiss after 20 hours. |
| DISMISSED | Retain journal entry. |
| FAILED | Ack expired without taking ownership. |
| CONFLICT | Operator resolves the foreign claim. |
| STUCK | Operator resolves within 24 hours with a reason. |
| QUARANTINED | Daemon released the row. Retain journal entry. |
| COMPLETED | Daemon accepted the stored outcome. |

Run the companion CLI with status, doctor, watchdog, reconcile, or dismiss.
Stop the service before reconcile or dismiss. Pipe the dismissal reason on
stdin. Investigate an alert before removing the flag. Keep the journal and
outbox idempotency index until every active claim is resolved.

For rollback, stop the service and run reconcile --rollback until it settles.
Resolve STUCK entries with the operator before re-enabling the disabled job.
Run doctor and a cron canary. The responder accepts one active instance,
admits two requests, and runs one brain. Keep receipt accounting separate
from the hourly sent-answer cap. See the operations and wiring notes.
