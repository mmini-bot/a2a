// Package peerview reads the time and delivery path of the newest accepted
// mail from a peer. The daemon and the file view share this evidence.
package peerview

import (
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// PathPull identifies inbox mail collected on this node's own dial.
const PathPull = "pull"

// Reception keeps the time and delivery path of an accepted envelope together.
type Reception struct {
	At     time.Time
	Pulled bool
}

// Observe keeps the newest acceptance. FirstSeen has millisecond precision.
// If paths disagree at the same time, neither view can safely claim a pull.
func (rx *Reception) Observe(next Reception) {
	if next.At.After(rx.At) || (next.At.Equal(rx.At) && !next.Pulled) {
		*rx = next
	}
}

// LastRx returns the newest retained acceptance from peer, or the zero value
// if there is none. Both the file view and a new daemon peer start here.
func LastRx(rows []*store.InRecord, peer string) Reception {
	var last Reception
	for _, r := range rows {
		if !envelope.OrdinaryStored(r.Envelope, r.Kind) || r.From != peer || r.Rejected || r.Answer.Status != store.AnswerAccepted {
			continue
		}
		if t, err := ids.Parse(r.FirstSeen); err == nil {
			last.Observe(Reception{At: t, Pulled: r.Path == PathPull})
		}
	}
	return last
}

// FromFiles answers the peer list from the roster and the store, for a caller
// whose daemon is not running. It is the declaration, not the measurement:
// with no daemon nobody has observed anything, so every row says so (-1 age,
// SILENT) instead of inventing liveness. The one measured fact the files do
// hold is the mail itself: last_rx comes from the inbox rows (LastRx), and
// msgs_rx is 0, because it counts what a running daemon accepted since it
// started and none is running.
func FromFiles(dir string) ([]localapi.PathInfo, error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return nil, ReadFailure(dir, err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, fmt.Errorf("the pinned keys cannot be read: %v", err)
	}
	rs, err := roster.OpenStoreReadOnly(dir, kr)
	if err != nil {
		return nil, ReadFailure(dir, err)
	}
	cur, _ := rs.Current()
	if cur == nil {
		return nil, fmt.Errorf("no roster is installed in %s: install one (a2a roster install)", dir)
	}
	st, err := store.ReadOnly(dir)
	if err != nil {
		return nil, ReadFailure(dir, err)
	}
	self, _ := cur.Lookup(cfg.NodeID)
	now := time.Now()
	inbox := st.ListIn(nil)
	rows := []localapi.PathInfo{}
	for i := range cur.Nodes {
		rn := &cur.Nodes[i]
		if rn.ID == cfg.NodeID {
			continue
		}
		lastRx := LastRx(inbox, rn.ID)
		ev := pairmode.Evidence{
			PeerListens:      len(rn.Listen) > 0,
			SelfListens:      self != nil && len(self.Listen) > 0,
			LastDialOKAgeS:   -1,
			LastDialFailAgeS: -1,
			LastContactAgeS:  -1,
			LastRefusedAgeS:  -1,
			LastRxAgeS:       AgeS(lastRx.At, now),
			LastRxPulled:     lastRx.Pulled,
		}
		mode, reason := pairmode.Decide(ev)
		row := localapi.PathInfo{
			Peer: rn.ID, Mode: string(mode), Reason: reason,
			PeerListens: ev.PeerListens, SelfListens: ev.SelfListens,
			EvidenceAgeS: -1, Verdict: string(probe.Silent), Durability: st.Durability(),
			Endpoints: []localapi.EndpointInfo{},
		}
		if !lastRx.At.IsZero() {
			row.LastRx = ids.Format(lastRx.At)
		}
		for _, listen := range rn.Listen {
			row.Endpoints = append(row.Endpoints, localapi.EndpointInfo{Endpoint: listen})
		}
		row.OutboxPending = len(st.ListOut(func(o *store.OutRecord) bool {
			if !o.Ordinary() || o.Peer != rn.ID || !now.Before(o.Deadline) {
				return false
			}
			return o.State == envelope.Queued || o.State == envelope.WaitingPath || o.State == envelope.InFlight
		}))
		rows = append(rows, row)
	}
	return rows, nil
}

// ReadFailure is the one sentence an operator can act on when the files are
// unreadable: which directory, and the platform's own reason.
func ReadFailure(dir string, err error) error {
	return fmt.Errorf("cannot read the data directory %s: %v", dir, err)
}

// AgeS returns the reception age in whole seconds, or -1 for the zero time.
// A clock rollback can put a recorded reception in the future.
func AgeS(t, now time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return max(0, int64(now.Sub(t)/time.Second))
}
