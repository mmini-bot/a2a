package daemon

import (
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// errOutMoved tells UpdateOut to leave the row alone. A receipt may have
// advanced it after the sweeper took its snapshot.
var errOutMoved = errors.New("outbox row moved")

// waitingForPeer is the operator-facing reason for WAITING_PATH. It names the
// peer, the deadline, and whether the optional relay hub can also hold the
// sealed envelope; without a relay this outbox is the only queue.
func (n *Node) waitingForPeer(peer string, deadline time.Time) string {
	why := fmt.Sprintf("waiting for %s to come online: no measured path; this message stays in this sender's outbox until %s",
		peer, ids.Format(deadline))
	if n.relayOn() {
		why += "; relay is configured, so the sealed envelope can also be deposited at hub " + n.cfg.Relay.Hub +
			"; while this sender is asleep the hub cannot receive new deposits, but mail already deposited can still be fetched"
	} else {
		why += "; while this sender is asleep nobody delivers it; relay is not configured"
	}
	if p, ok := n.peer(peer); ok {
		n.mu.Lock()
		last := p.lastErr
		n.mu.Unlock()
		if last != "" {
			why += "; last error: " + last
		}
	}
	return why
}

// updateOutIf persists fn when it returns nil. errOutMoved and a missing row
// are not failures: the snapshot the caller held is no longer the row.
func (n *Node) updateOutIf(id, what string, fn func(*store.OutRecord) error) bool {
	err := n.st.UpdateOut(id, func(o *store.OutRecord) error {
		if !ordinaryOut(o) {
			return errOutMoved
		}
		return fn(o)
	})
	if errors.Is(err, errOutMoved) || errors.Is(err, store.ErrNotFound) {
		return false
	}
	return n.outboxWritten(id, what, err)
}

// markWaiting records WAITING_PATH only while the row is still queued or
// already waiting, and only while its wall deadline has not passed.
func (n *Node) markWaiting(id, why string) bool {
	return n.updateOutIf(id, "waiting for peer", func(o *store.OutRecord) error {
		if o.State != envelope.Queued && o.State != envelope.WaitingPath {
			return errOutMoved
		}
		if !wallClock(time.Now()).Before(wallClock(o.Deadline)) {
			return errOutMoved
		}
		o.Reason = why
		o.SetState(envelope.WaitingPath, why)
		return nil
	})
}

// markQueued returns a WAITING_PATH row to QUEUED only if it is still waiting.
func (n *Node) markQueued(id, why string) bool {
	return n.updateOutIf(id, "path back", func(o *store.OutRecord) error {
		if o.State != envelope.WaitingPath {
			return errOutMoved
		}
		o.SetState(envelope.Queued, why)
		return nil
	})
}
