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
