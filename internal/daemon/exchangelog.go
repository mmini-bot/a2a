package daemon

import (
	"strings"
	"sync"
	"time"
)

// Failed peer exchanges are reported once per streak, on the side that gave
// up: the first failure is a WARN "peer exchange failed" with the peer, the
// direction, the exchange kind, how long it hung and the error. Further
// failures of the same (peer, exchange) are counted and summarised at most
// every exchangeSummaryEvery; the first success after a streak logs
// "peer exchange recovered" with the count.

const exchangeSummaryEvery = 5 * time.Minute

type failStreak struct {
	first, lastSummary time.Time
	count              int
	lastErr            string
}

type exchangeLog struct {
	mu      sync.Mutex
	streaks map[string]*failStreak
}

func newExchangeLog() *exchangeLog { return &exchangeLog{streaks: map[string]*failStreak{}} }

// exchangeKind names an exchange from its method and path.
func exchangeKind(method, path string) string {
	switch {
	case path == "/v1/sync":
		return "sync"
	case path == "/v1/probe":
		return "probe"
	case strings.HasPrefix(path, "/v1/roster/"):
		return "roster"
	case path == "/v1/blob/session":
		return "blob-session"
	case path == "/v1/blob/push":
		return "blob-push-session"
	case strings.HasPrefix(path, "/v1/blob/") && method == "PUT":
		return "blob-put"
	case strings.HasPrefix(path, "/v1/blob/"):
		return "blob-get"
	}
	return path
}

// exchangeFailed records one failed outbound exchange that began at began.
func (n *Node) exchangeFailed(peer, kind string, began time.Time, err error) {
	if err == nil || n.ctx != nil && n.ctx.Err() != nil {
		return // shutting down: not a peer failure
	}
	now := time.Now()
	hung := now.Sub(began).Seconds()
	key := peer + "|" + kind
	n.xlog.mu.Lock()
	s, ok := n.xlog.streaks[key]
	if !ok {
		s = &failStreak{first: now, lastSummary: now}
		n.xlog.streaks[key] = s
	}
	s.count++
	s.lastErr = err.Error()
	count, since := s.count, now.Sub(s.first).Seconds()
	summary := ok && now.Sub(s.lastSummary) >= exchangeSummaryEvery
	if summary {
		s.lastSummary = now
	}
	n.xlog.mu.Unlock()
	switch {
	case !ok:
		n.log.Warn("peer exchange failed", "peer", peer, "direction", "outbound", "exchange", kind,
			"hung_s", round3(hung), "err", err.Error())
	case summary:
		n.log.Warn("peer exchange still failing", "peer", peer, "direction", "outbound", "exchange", kind,
			"failures", count, "failing_for_s", round3(since), "last_hung_s", round3(hung), "last_err", err.Error())
	}
}

// exchangeOK closes a failure streak, if any.
func (n *Node) exchangeOK(peer, kind string) {
	key := peer + "|" + kind
	n.xlog.mu.Lock()
	s, ok := n.xlog.streaks[key]
	if ok {
		delete(n.xlog.streaks, key)
	}
	n.xlog.mu.Unlock()
	if ok {
		n.log.Info("peer exchange recovered", "peer", peer, "direction", "outbound", "exchange", kind,
			"failures", s.count, "failed_for_s", round3(time.Since(s.first).Seconds()), "last_err", s.lastErr)
	}
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }
