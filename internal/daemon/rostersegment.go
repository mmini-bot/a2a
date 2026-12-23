package daemon

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Roster carriage over the sync exchange (review finding 5).
//
// Either side of a sync can attach the next window of roster versions to the
// peer it knows to be behind: the initiator in its request, the responder in
// its response. This is how a host that cannot be dialled back still catches
// up. Dialling for a roster (maybeFetchRoster) is kept for peers that do
// listen; the two paths can run side by side because roster.Install and
// roster.InstallSegment serialise on the store lock and re-check their base.

// rosterSegmentFor builds the segment for a peer whose roster seq is peerSeq:
// the versions peerSeq+1, peerSeq+2, ... lowest first, read from this node's
// own roster history, which only ever holds versions that were verified when
// installed. It stops at the first version it does not hold, so it never sends
// what it cannot vouch for, and at the caps in package exchange, so a segment
// over the version count or the byte cap is never built. It returns nil when
// the peer's seq is unknown (zero) or not behind.
func (n *Node) rosterSegmentFor(peerSeq uint64) *exchange.RosterSegment {
	cur := n.rs.Seq()
	if peerSeq == 0 || peerSeq >= cur {
		return nil
	}
	seg := &exchange.RosterSegment{FromSeq: peerSeq + 1}
	size := 0
	for seq := peerSeq + 1; seq <= cur && len(seg.Versions) < exchange.MaxRosterSegmentVersions; seq++ {
		b, err := n.rs.Get(seq)
		if err != nil || !json.Valid(b) {
			break
		}
		if size+len(b) > exchange.MaxRosterSegmentBytes {
			break
		}
		size += len(b)
		seg.Versions = append(seg.Versions, json.RawMessage(b))
	}
	if len(seg.Versions) == 0 {
		return nil
	}
	return seg
}

// applyRosterSegment installs a segment carried by an authenticated peer. It
// never fails the exchange: a segment that is oversized, unlinked, badly
// signed or out of order is dropped whole, nothing is written, and the roster
// and the fork record stay as they were. All checks are made by
// roster.InstallSegment against the pinned coordinator key; the peer's word is
// worth nothing here.
func (n *Node) applyRosterSegment(peerID string, seg *exchange.RosterSegment) {
	if seg == nil {
		return
	}
	if seg.Dropped || len(seg.Versions) == 0 || len(seg.Versions) > exchange.MaxRosterSegmentVersions {
		if seg.Dropped || len(seg.Versions) > exchange.MaxRosterSegmentVersions {
			n.log.Warn("carried roster segment discarded: over the cap or malformed", "peer", peerID)
		}
		return
	}
	size := 0
	versions := make([][]byte, 0, len(seg.Versions))
	for _, v := range seg.Versions {
		size += len(v)
		versions = append(versions, []byte(v))
	}
	if size > exchange.MaxRosterSegmentBytes {
		n.log.Warn("carried roster segment discarded: over the byte cap", "peer", peerID, "bytes", size)
		return
	}
	n.delegationAuthMu.Lock()
	installed, err := n.rs.InstallSegment(versions)
	n.delegationAuthMu.Unlock()
	switch {
	case errors.Is(err, roster.ErrNotDurable):
		// The versions are in history and the last is current, as a restart
		// will load it: act on it as on a clean install, with a warning.
		n.log.Warn("carried roster segment installed, but its durability could not be confirmed", "peer", peerID,
			"versions", installed, "seq", n.rs.Seq(), "err", err.Error())
	case err != nil:
		n.log.Warn("carried roster segment refused", "peer", peerID, "from_seq", seg.FromSeq, "err", err.Error())
		return
	}
	if installed > 0 {
		r, _ := n.rs.Current()
		n.log.Info("roster advanced by a carried segment", "peer", peerID, "versions", installed, "seq", n.rs.Seq(),
			"roster_v", r.RosterV, "epoch", r.Epoch, "recovery", r.Recovery, "signers", strings.Join(r.Signers, ","))
		if n.ctx != nil {
			n.ensurePeers()
		}
	}
}
