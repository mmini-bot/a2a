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
	now := wallClock(time.Now())
	res := n.st.Purge(now)
	partials, tmps := n.cleanupStaleBlobs(now, false)
	return map[string]any{
		"inbox_removed":         res.Inbox,
		"outbox_removed":        res.Outbox,
		"idem_removed":          res.Idem,
		"blob_partials_removed": partials,
		"blob_tmp_removed":      tmps,
	}, nil
}
