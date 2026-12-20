package daemon

import (
	"time"

	"github.com/mmini-bot/a2a/internal/doctor"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

// queueObservability summarizes local queues and lifetime counters for the
// health endpoint. It deliberately reads only local state and in-memory
// counters; it does no network work and collects no payload content.
func (n *Node) queueObservability(now time.Time) map[string]any {
	outByState := map[string]int{}
	outBytesByState := map[string]int64{}
	inByState := map[string]int{}
	inBytesByState := map[string]int64{}
	oldestOut := int64(-1)
	oldestIn := int64(-1)
	retries := 0
	for _, o := range n.st.ListOut(nil) {
		state := string(o.State)
		if state == "" {
			state = "UNKNOWN"
		}
		outByState[state]++
		outBytesByState[state] += int64(len(o.Envelope))
		retries += o.RetryCount
		if !o.State.Final() {
			if age := ageSinceString(o.CreatedAt, now); age > oldestOut {
				oldestOut = age
			}
		}
	}
	rejected, expired, duplicates := 0, 0, 0
	for _, r := range n.st.ListIn(nil) {
		state := string(r.State)
		if r.Rejected {
			state = "REJECTED"
			rejected++
		} else if state == "" {
			state = "UNKNOWN"
		}
		inByState[state]++
		inBytesByState[state] += int64(len(r.Envelope))
		if r.DuplicateOf != "" {
			duplicates++
		}
		if r.State == envelope.RxExpired {
			expired++
		}
		if !r.Rejected && r.State != envelope.RxCompleted && r.State != envelope.RxExpired {
			if age := ageSinceString(r.CreatedAt, now); age > oldestIn {
				oldestIn = age
			}
		}
	}
	n.mu.Lock()
	var quotaRefused int64
	for _, p := range n.peers {
		quotaRefused += p.quotaRefused
	}
	n.mu.Unlock()
	openConns := 0
	if n.conns != nil {
		openConns = n.conns.OpenCount()
	}
	diskFree, diskErr := doctor.FreeBytes(n.dataDir)
	if diskErr != nil {
		diskFree = -1
	}
	return map[string]any{
		"disk_free_bytes":             diskFree,
		"disk_low":                    diskLow(diskFree),
		"outbox_by_state":             outByState,
		"outbox_bytes_by_state":       outBytesByState,
		"inbox_by_state":              inByState,
		"inbox_bytes_by_state":        inBytesByState,
		"oldest_outbox_pending_age_s": oldestOut,
		"oldest_inbox_pending_age_s":  oldestIn,
		"outbox_retries_total":        retries,
		"outbox_rejected_total":       outByState[string(envelope.Rejected)],
		"inbox_rejected_total":        rejected,
		"inbox_expired_total":         expired,
		"inbox_duplicates_total":      duplicates,
		"quota_refused_total":         quotaRefused,
		"connections_open":            openConns,
		"outbound_sessions_in_use":    len(n.outSem),
		"inbound_sessions_in_use":     len(n.inSem),
		"store_problems":              len(n.st.Problems()),
	}
}

func diskLow(free int64) bool { return free >= 0 && free < doctor.DiskReserve }

func ageSinceString(s string, now time.Time) int64 {
	t, err := ids.Parse(s)
	if err != nil {
		return -1
	}
	age := int64(now.Sub(t) / time.Second)
	if age < 0 {
		return 0
	}
	return age
}
