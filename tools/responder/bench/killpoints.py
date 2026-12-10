"""Injectable kill points for the six D2 crash windows.

A kill point is not a random fault: it is a named transition the design says
must be recoverable.  The harness installs one wrapper around the responder's
three effectful collaborators (the daemon API, the journal CAS, the audit
export) and raises :class:`Crash` exactly once at the named point.  The caller
then closes the object, which is the process death, and opens a fresh responder
on the same data directory, which is the restart.

Windows (design 3.6.8 case 13):

``after-insert-before-ack``        the ACKING row exists, the daemon has not acked
``after-ack-before-local``         the daemon acked, the journal still says ACKING
``after-ack-before-complete``      the journal is COMPLETING, the daemon has not completed
``after-daemon-complete``          the daemon completed, the journal still says COMPLETING
``after-completed-before-event``   the journal says COMPLETED, the audit line is absent
``lost-append-after-flag``         the flag says audited, the audit line was lost
"""
import json


class Crash(Exception):
    """A process death injected at a named point."""


WINDOWS = (
    "after-insert-before-ack",
    "after-ack-before-local",
    "after-ack-before-complete",
    "after-daemon-complete",
    "after-completed-before-event",
    "after-sync-before-flag",
)


class KillPoint:
    """Arm one named transition on one responder instance."""

    def __init__(self, window):
        if window not in WINDOWS:
            raise ValueError("unknown kill point: %s" % window)
        self.window = window
        self.fired = 0
        self._saved = None
        self._responder = None

    def install(self, responder):
        self._responder = responder
        io, cas, export = responder.io, responder.cas, responder.export
        real_api = io.api
        real_audit = responder.audit
        window = self.window

        def api(command, *args, **kwargs):
            if window == "after-insert-before-ack" and command == "ack":
                self._fire()
            if window == "after-ack-before-complete" and command == "complete":
                self._fire()
            return real_api(command, *args, **kwargs)

        def audit(event, msg="", state="", **fields):
            if window == "after-sync-before-flag" and event == "receipt_autoclose":
                real_audit(event, msg, state, **fields)
                self._fire()
            return real_audit(event, msg, state, **fields)

        def crash_cas(row, expect, state, **fields):
            if window == "after-ack-before-local" and state == "ACKED":
                self._fire()
            if window == "after-daemon-complete" and state == "COMPLETED":
                self._fire()
            return cas(row, expect, state, **fields)

        def crash_export(row):
            if window == "after-completed-before-event":
                self._fire()
            return export(row)

        self._saved = (real_api, cas, export)
        responder.io.api = api
        responder.cas = crash_cas
        responder.export = crash_export
        responder._bench_audit = real_audit
        responder.audit = audit
        return self

    def _fire(self):
        self.fired += 1
        raise Crash(self.window)

    def remove(self):
        if self._saved is not None and self._responder is not None:
            io_api, cas, export = self._saved
            self._responder.io.api = io_api
            self._responder.cas = cas
            self._responder.export = export
            if hasattr(self._responder, "_bench_audit"):
                self._responder.audit = self._responder._bench_audit
                del self._responder._bench_audit
        self._saved = None
        self._responder = None


def lost_append(responder, msg_id):
    """Remove a close's audit line after the flag said it was exported.

    The design's rule is that the audit intent is authority: maintenance must
    re-export the missing line.  This helper loses the line on purpose and
    returns how many lines were removed, so a fixture can assert the loss
    happened.
    """
    path = responder.c["state"] / "audit.jsonl"
    removed = 0
    keep = []
    for line in path.read_text(encoding="ascii").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            keep.append(line)
            continue
        if entry.get("event") == "receipt_autoclose" and entry.get("msg_id") == msg_id:
            removed += 1
            continue
        keep.append(line)
    path.write_text("\n".join(keep) + ("\n" if keep else ""), encoding="ascii")
    return removed
