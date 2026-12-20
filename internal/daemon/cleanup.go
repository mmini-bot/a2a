package daemon

import (
	"net/http"
	"time"
)

// apiCleanup runs one explicit cleanup pass over expired queue records. It is
// operator-only because it removes state; the same pass runs automatically in
// the sweeper, and this endpoint only makes it immediate and observable.
func (n *Node) apiCleanup(r *http.Request) (any, error) {
	if err := operatorOnly(r, "cleanup"); err != nil {
		return nil, err
	}
	res := n.st.Purge(wallClock(time.Now()))
	return map[string]any{
		"inbox_removed":  res.Inbox,
		"outbox_removed": res.Outbox,
		"idem_removed":   res.Idem,
	}, nil
}
