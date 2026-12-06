# Responder watchdog

Run every five minutes in the existing watchdog job with agent execution
disabled. Load the responder environment and run the operator CLI watchdog
command. Compare heartbeat age to two minutes, managed TAKEN and ACKING age
to 15 minutes, and PARKED age to 24 hours. Also check daemon TAKEN rows for
ownerless claims and STUCK entries whose 24-hour deadline expired.

On a nonzero result or a set flag, send one aggregate notification through
the existing chat gateway to RECIPIENT_A. Deduplicate repeated observations
in watchdog state. Clear the flag only after the alert has been handled.
Update the adapter watchdog threshold to 15 minutes before deployment.

For D2, the same pass also runs `verify-receipts`, which is read-only and safe
while the service is up: a nonzero exit names a close with no event, a close
with no `close_meaning`, a parent with two closes, an orphan event, or a
`RECONCILING` row older than the retention horizon. A `RECONCILING` row is
settled by the operator, never by waiting: `reconcile --msg-id <id> --park
<reason>` when the ack is presumed lost, or `reconcile --release-parent <parent>
--reason <reason> --evidence <fresh read>` when a fresh read proves the parent
free. A release is the only act that frees a slot, and it leaves the holder
terminal.
