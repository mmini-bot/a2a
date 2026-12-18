package daemon

import (
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// waitingForPeer is the operator-facing reason for WAITING_PATH. It names the
// peer, the deadline, and the fact that this outbox is the only queue: while
// the sender is asleep, nobody delivers the message.
func (n *Node) waitingForPeer(peer string, deadline time.Time) string {
	why := fmt.Sprintf("waiting for %s to come online: no measured path; this message stays in this sender's outbox until %s; while this sender is asleep nobody delivers it",
		peer, ids.Format(deadline))
	if p, ok := n.peer(peer); ok {
		n.mu.Lock()
		last := p.lastErr
		n.mu.Unlock()
		if last != "" {
			why += "; last error: " + last
		}
	}
	if n.relayOn() {
		why += "; relay is configured, so the sealed envelope can also be deposited at hub " + n.cfg.Relay.Hub
	} else {
		why += "; relay is not configured"
	}
	return why
}

// markWaiting records WAITING_PATH and the operator-facing reason together.
func (n *Node) markWaiting(id, why string) {
	n.outboxWritten(id, "waiting for peer", n.st.UpdateOut(id, func(o *store.OutRecord) error {
		o.Reason = why
		o.SetState(envelope.WaitingPath, why)
		return nil
	}))
}
