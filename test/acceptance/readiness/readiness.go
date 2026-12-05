// Package readiness holds the pure parts of the acceptance bench's wait for
// start-up: how long to wait and why that long, what counts as ready, and what
// to print while waiting and when the wait runs out. Nothing here starts a
// process or reads a file, so it can be unit tested on its own.
package readiness

import (
	"fmt"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/probe"
)

// The bound on the wait for start-up, from the spec's timing rules, not from a
// guess:
//
//	Jitter  30 s  first contact after start-up is delayed by a random 0 to 30 s
//	              (SPEC 3, exchange.StartupJitterMaxSec);
//	Probe   60 s  a probe that fails (for example because the peer's listener
//	              is not up yet at the instant of the first probe) is never
//	              retried early; the next one is a full interval later
//	              (SPEC 3, probe.IntervalSec);
//	Sync    30 s  the sync that also records a successful dial runs on the
//	              30 s initiator interval (SPEC 4, pairmode.SyncIntervalSec);
//	Slack   30 s  headroom for a loaded host: twelve benches and a packet
//	              capture starving the two daemons of CPU, which the spec's
//	              timings do not account for. It is the same size as the
//	              start-up jitter, the other term that depends on the scheduler.
//
//	Bound = 30 + 60 + 30 + 30 = 150 s (the old fixed wait was 50 s).
//
// The bound only decides when to give up. It does not change what is asserted:
// every listening side must have been dialled successfully by the other.
const (
	Jitter = exchange.StartupJitterMaxSec * time.Second
	Probe  = probe.IntervalSec * time.Second
	Sync   = pairmode.SyncIntervalSec * time.Second
	Slack  = 30 * time.Second
	Bound  = Jitter + Probe + Sync + Slack

	// Poll is how often readiness is checked; LogEvery how often progress is
	// logged while waiting.
	Poll     = 250 * time.Millisecond
	LogEvery = 5 * time.Second
)

// Peer mirrors the fields of the daemon's peers answer (localapi.PathInfo)
// that the bench reads or prints.
type Peer struct {
	Peer          string `json:"peer"`
	Mode          string `json:"mode"`
	Reason        string `json:"reason"`
	LastDialOK    string `json:"last_dial_ok"`
	LastDialFail  string `json:"last_dial_fail"`
	LastRefused   string `json:"last_refused"`
	LastError     string `json:"last_error"`
	LastErrorKind string `json:"last_error_kind"`
	LastContact   string `json:"last_contact"`
	EvidenceAgeS  int64  `json:"evidence_age_s"`
	PeerRosterSeq uint64 `json:"peer_roster_seq"`
	FirstContact  bool   `json:"first_contact_done"`
	Durability    string `json:"durability"`
}

// Side is what the bench knows about one host at one moment.
type Side struct {
	Name      string
	Alive     bool   // the daemon process is running
	Peers     []Peer // the daemon's peers answer
	PeersErr  string // why the peers answer is missing, if it is
	RosterSeq string // this host's roster seq, read from its data directory
	LogTail   string // last log lines (filled only for the final report)
}

// SideReady is the readiness predicate for one host: it has exactly one peer,
// and if that peer listens, this host has dialled it successfully at least
// once.
func SideReady(s Side, peerListens bool) bool {
	if s.PeersErr != "" || len(s.Peers) != 1 {
		return false
	}
	return !peerListens || s.Peers[0].LastDialOK != ""
}

// Ready reports whether the whole bench is ready. aListens and bListens say
// whether host a and host b listen.
func Ready(a, b Side, aListens, bListens bool) bool {
	return SideReady(a, bListens) && SideReady(b, aListens)
}

func or(s, none string) string {
	if s == "" {
		return none
	}
	return s
}

// Summary is one line about a side: its mode and the evidence behind it.
func Summary(s Side) string {
	if s.PeersErr != "" || len(s.Peers) == 0 {
		return fmt.Sprintf("%s: no peers answer (%s)", s.Name, or(s.PeersErr, "empty"))
	}
	p := s.Peers[0]
	return fmt.Sprintf("%s: mode=%s evidence=%q last_dial_ok=%s first_contact=%v",
		s.Name, or(p.Mode, "?"), p.Reason, or(p.LastDialOK, "never"), p.FirstContact)
}

// Progress is the line logged while waiting.
func Progress(elapsed time.Duration, a, b Side) string {
	return fmt.Sprintf("waiting for the bench: %s of at most %s; %s; %s",
		elapsed.Round(time.Second), Bound, Summary(a), Summary(b))
}

func alive(b bool) string {
	if b {
		return "alive"
	}
	return "NOT RUNNING"
}

// detail is the full report on one side, for the failure message.
func detail(s Side) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "  %s: process %s, roster seq %s\n", s.Name, alive(s.Alive), or(s.RosterSeq, "unknown"))
	if s.PeersErr != "" || len(s.Peers) == 0 {
		fmt.Fprintf(&sb, "    peers: unavailable (%s)\n", or(s.PeersErr, "empty answer"))
	}
	for _, p := range s.Peers {
		fmt.Fprintf(&sb, "    peer %s: mode %s (%s)\n", p.Peer, or(p.Mode, "?"), or(p.Reason, "no reason given"))
		fmt.Fprintf(&sb, "      last dial ok: %s; last dial fail: %s; last refused: %s; last contact: %s\n",
			or(p.LastDialOK, "never"), or(p.LastDialFail, "never"), or(p.LastRefused, "never"), or(p.LastContact, "never"))
		fmt.Fprintf(&sb, "      last error: %s [%s]; first contact done: %v; peer's roster seq: %d\n",
			or(p.LastError, "none"), or(p.LastErrorKind, "-"), p.FirstContact, p.PeerRosterSeq)
	}
	if s.LogTail != "" {
		sb.WriteString("    ")
		sb.WriteString(strings.ReplaceAll(strings.TrimRight(s.LogTail, "\n"), "\n", "\n    "))
		sb.WriteString("\n")
	}
	return sb.String()
}

// Timeout is the failure message when the bound runs out. It is a test
// failure, not a skip, and it carries enough to tell a slow host from a fault.
func Timeout(elapsed time.Duration, a, b Side) string {
	return fmt.Sprintf("bench not ready after %s (bound %s = start-up jitter %s + probe interval %s + sync interval %s + load slack %s).\n"+
		"How to read this: a side with 'first contact done: false' and no error is still waiting for its first contact, "+
		"which points to a loaded host; a side whose process is not running, or with a last error, is a real fault.\n%s%s",
		elapsed.Round(time.Millisecond), Bound, Jitter, Probe, Sync, Slack, detail(a), detail(b))
}
