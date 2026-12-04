// Package probe defines the liveness probe (SPEC 3): POST /v1/probe every
// 60 s on a fixed schedule, never retried early. A host is judged by what
// others observed, never by its own report.
package probe

// IntervalSec is fixed; a failed probe is never retried early.
const IntervalSec = 60

// Verdict is an observer's view of a peer.
type Verdict string

const (
	Up           Verdict = "UP"
	Stale        Verdict = "STALE"
	Silent       Verdict = "SILENT"
	ExpectedAway Verdict = "EXPECTED_AWAY"
)

// VerdictFor maps the age of the last signal from a peer (-1 never) to a verdict.
func VerdictFor(ageS int64) Verdict {
	switch {
	case ageS < 0:
		return Silent
	case ageS <= 3*IntervalSec:
		return Up
	case ageS <= 10*IntervalSec:
		return Stale
	default:
		return Silent
	}
}

// Request is the probe body.
type Request struct {
	From      string `json:"from"`
	RosterSeq uint64 `json:"roster_seq"`
}

// Response is the signed probe answer.
type Response struct {
	Node          string            `json:"node"`
	Incarnation   string            `json:"incarnation"`
	Version       string            `json:"version"`
	Now           string            `json:"now"`
	UptimeS       int64             `json:"uptime_s"`
	RosterSeq     uint64            `json:"roster_seq"`
	RosterFork    bool              `json:"roster_fork"`
	OutboxDepth   map[string]int    `json:"outbox_depth_by_peer"`
	OldestPending int64             `json:"oldest_pending_age_s"`
	SeenBy        map[string]string `json:"seen_by"`
}
