// Package peerview holds the parts of a peer row that are read from the files
// rather than measured by a running daemon (batch thirty-six): when mail from a
// peer was last accepted, and the whole row as the daemonless file view gives
// it. The daemon and the MCP adapter's file fallback both use it, so the field
// has one definition.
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

// LastRx is when the newest envelope from peer was accepted, as the inbox rows
// those acceptances wrote record it (first_seen of a row that was accepted and
// not rejected), or the zero time when no such row is retained. It is the
// stored half of a peer row's last_rx: the daemon starts from it, and the
// daemonless file view reads it. After that the running daemon's Node.noteRx
// is the only writer, and it writes the same time the row records, so the two
// never disagree. A row removed by inbox retention takes its time with it.
func LastRx(rows []*store.InRecord, peer string) time.Time {
	var last time.Time
	for _, r := range rows {
		if r.From != peer || r.Rejected || r.Answer.Status != store.AnswerAccepted {
			continue
		}
		if t, err := ids.Parse(r.FirstSeen); err == nil && t.After(last) {
			last = t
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
		}
		mode, reason := pairmode.Decide(ev)
		row := localapi.PathInfo{
			Peer: rn.ID, Mode: string(mode), Reason: reason,
			PeerListens: ev.PeerListens, SelfListens: ev.SelfListens,
			EvidenceAgeS: -1, Verdict: string(probe.Silent), Durability: st.Durability(),
			Endpoints: []localapi.EndpointInfo{},
		}
		if !lastRx.IsZero() {
			row.LastRx = ids.Format(lastRx)
		}
		for _, listen := range rn.Listen {
			row.Endpoints = append(row.Endpoints, localapi.EndpointInfo{Endpoint: listen})
		}
		row.OutboxPending = len(st.ListOut(func(o *store.OutRecord) bool {
			if o.Peer != rn.ID || !now.Before(o.Deadline) {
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

// AgeS is the age of t in whole seconds, -1 for the zero time (never).
func AgeS(t, now time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return int64(now.Sub(t) / time.Second)
}
