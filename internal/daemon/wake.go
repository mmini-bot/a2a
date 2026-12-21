package daemon

import (
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// wakeThreshold is how far the wall clock must jump ahead of the monotonic
// clock before the sweeper treats the gap as a wake from sleep. The sweeper
// ticks once a second, so a live process does not trip this. A restart is a
// different path: it requeues IN_FLIGHT. This path runs in the same process.
const wakeThreshold = 15 * time.Second

// wallAhead reports how far the wall clock ran ahead of the monotonic clock
// between prev and now. A machine sleep pauses the monotonic clock and moves
// the wall clock. A test that has only wall times (no monotonic reading) is
// treated as a wake when the wall gap itself passes the threshold, which is
// how the sweeper is driven without stopping the process.
func wallAhead(prev, now time.Time) time.Duration {
	if prev.IsZero() {
		return 0
	}
	wall := now.Round(0).Sub(prev.Round(0))
	if wall < wakeThreshold {
		return 0
	}
	if !hasMonotonic(prev) || !hasMonotonic(now) {
		return wall
	}
	mono := now.Sub(prev)
	if mono < 0 {
		mono = 0
	}
	if excess := wall - mono; excess >= wakeThreshold {
		return excess
	}
	return 0
}

// hasMonotonic reports whether t carries a monotonic reading. Round(0) strips
// it, and time.Time equality includes it, so a time with a monotonic reading
// does not equal its wall-only form.
func hasMonotonic(t time.Time) bool { return t != t.Round(0) }

// wallClock strips the monotonic reading. Deadlines are wall times: after a
// machine sleep the monotonic clock has not reached a wall deadline that has
// already passed, and a comparison that keeps the monotonic reading would
// retry an expired message.
func wallClock(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.Round(0).UTC()
}

// noteSweeper records one sweeper tick. A wake clears backoff and makes
// unexpired queued and waiting messages due immediately. IN_FLIGHT rows are
// left alone: a restart is what returns those to QUEUED, and this process
// may still be inside the exchange that marked them.
func (n *Node) noteSweeper(now time.Time) bool {
	gap := wallAhead(n.lastSweep, now)
	n.lastSweep = now
	if gap <= 0 {
		return false
	}
	n.retryUnexpiredAfterWake(now)
	if n.log != nil {
		n.log.Warn("woke from sleep; retrying unexpired outbox messages now",
			"slept", gap.Round(time.Second).String(),
			"detail", "while this process was asleep nobody delivered those messages")
	}
	return true
}

// retryUnexpiredAfterWake makes every unexpired QUEUED or WAITING_PATH message
// due now and wakes its peer. Messages past their deadline are left for the
// sweeper to fail. IN_FLIGHT is not changed.
func (n *Node) retryUnexpiredAfterWake(now time.Time) {
	n.mu.Lock()
	ids := make([]string, 0, len(n.peers))
	for id, p := range n.peers {
		p.notBefore = time.Time{}
		for _, ep := range p.eps {
			if ep != nil {
				ep.notBefore = time.Time{}
			}
		}
		ids = append(ids, id)
	}
	n.mu.Unlock()
	if n.st != nil {
		w := wallClock(now)
		for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
			return ordinaryOut(o) && w.Before(wallClock(o.Deadline)) && (o.State == envelope.Queued || o.State == envelope.WaitingPath) && !o.NextAttempt.IsZero()
		}) {
			n.outboxWritten(o.MsgID, "wake from sleep", n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
				if !ordinaryOut(r) {
					return envelope.ErrProtectedNotEnabled
				}

				if r.State == envelope.Queued || r.State == envelope.WaitingPath {
					r.NextAttempt = time.Time{}
				}
				return nil
			}))
		}
	}
	for _, id := range ids {
		n.wakePeer(id)
	}
}
