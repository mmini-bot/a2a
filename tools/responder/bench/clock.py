"""The bench's injected clock (design 3.1, 3.6.9).

Time is data on this bench.  The D2 age gate (90 s), the overdue alert (24 h)
and the budget window (1 h) are decisions about elapsed time, so a fixture must
be able to move the clock without sleeping and without depending on the wall
clock of the host.
"""
import time


class Clock:
    """A monotonic clock the harness owns and the responder reads.

    ``now`` returns the injected value; ``advance`` moves it.  ``sleep`` is a
    no-op by default because no bench step waits in real time, and a fixture
    that needs a wait asks for it explicitly.
    """

    def __init__(self, start=None):
        self._now = float(time.time() if start is None else start)
        self.sleeps = []

    def now(self):
        return self._now

    def advance(self, seconds):
        if seconds < 0:
            raise ValueError("the bench clock does not run backwards")
        self._now += float(seconds)
        return self._now

    def sleep(self, seconds):
        """Record a requested sleep and move the clock, never actually sleep."""
        self.sleeps.append(float(seconds))
        self.advance(seconds)

    def set(self, value):
        value = float(value)
        if value < self._now:
            raise ValueError("the bench clock does not run backwards")
        self._now = value
        return self._now
