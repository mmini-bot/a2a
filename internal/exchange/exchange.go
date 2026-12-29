// Package exchange defines the POST /v1/sync wire format and the load limits
// of SPEC 3. The client and server sides live in package daemon, which owns
// the store they commit to. Named exchange to avoid clashing with package sync.
package exchange

import (
	"encoding/json"
	"math/rand"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// Roster carriage limits (review finding 5). One exchange carries at most
// MaxRosterSegmentVersions consecutive roster versions whose raw documents
// total at most MaxRosterSegmentBytes. They bound what a sender builds and
// what a receiver is willing to read; they are separate from, and in addition
// to, the batch limits below, which apply to envelopes.
const (
	MaxRosterSegmentVersions = 8
	MaxRosterSegmentBytes    = 32 << 10
	// rosterSegmentWireSlack covers the JSON around the documents: braces,
	// field names, commas. A segment whose encoded form is larger than the
	// byte cap plus this is discarded unread.
	rosterSegmentWireSlack = 1024
)

// RosterSegment is a run of consecutive signed roster versions, lowest seq
// first, taken from the sender's own verified history. It is carriage, not
// authority: the receiver checks every version against the pinned coordinator
// key and its prev-hash link before any of it is used (roster.InstallSegment).
//
// Backward compatibility: the field is optional on both Request and Response.
// A peer that does not know it ignores it (encoding/json drops unknown
// fields, and this code base never turns that off), and never sends it.
type RosterSegment struct {
	FromSeq  uint64            `json:"from_seq"`
	Versions []json.RawMessage `json:"versions"`
	// Dropped is set on receipt when the segment was discarded because it
	// broke a cap or was malformed. A dropped segment has no versions and does
	// not fail the exchange.
	Dropped bool `json:"-"`
}

// UnmarshalJSON enforces the caps while decoding. An oversized or malformed
// segment is replaced by an empty, Dropped one instead of failing the whole
// request: the envelopes and acks in the same exchange are unaffected.
func (s *RosterSegment) UnmarshalJSON(data []byte) error {
	if len(data) > MaxRosterSegmentBytes+rosterSegmentWireSlack {
		*s = RosterSegment{Dropped: true} // too big: not decoded at all
		return nil
	}
	type plain RosterSegment // no methods, so no recursion
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		*s = RosterSegment{Dropped: true}
		return nil
	}
	total := 0
	for _, v := range p.Versions {
		total += len(v)
	}
	if len(p.Versions) > MaxRosterSegmentVersions || total > MaxRosterSegmentBytes {
		*s = RosterSegment{Dropped: true}
		return nil
	}
	*s = RosterSegment(p)
	return nil
}

// Limits are normative (SPEC 3).
const (
	StartupJitterMaxSec   = 30
	BackoffBaseSec        = 2
	BackoffCapSec         = 300
	MaxOutboundSessions   = 4
	MaxInboundSessions    = 8
	RetryAfterMinSec      = 5
	RetryAfterMaxSec      = 30
	FirstSyncMaxEnvelopes = 64
	FirstSyncMaxBytes     = 1 << 20
	AuthSkewToleranceSec  = 15 * 60
	NonceMemorySec        = 30 * 60
	// Steady-state batch limits (not normative).
	BatchMaxEnvelopes = 256
	BatchMaxBytes     = 8 << 20
	MaxBodyBytes      = 32 << 20
	// SessionTimeout bounds every peer HTTP session; T8 requires no
	// connection to stay open longer than 30 s.
	SessionTimeout  = 20 * time.Second
	IdleConnTimeout = 5 * time.Second
)

// Request is the initiator's half of one exchange.
type Request struct {
	From      string             `json:"from"`
	To        string             `json:"to"`
	RosterSeq uint64             `json:"roster_seq"`
	Envelopes []envelope.Wrapper `json:"envelopes"`
	// Acks answers envelopes the responder handed out in an earlier response.
	Acks []store.Answer `json:"acks"`
	// RosterSegment carries roster versions the initiator knows the responder
	// lacks. Optional.
	RosterSegment *RosterSegment `json:"roster_segment,omitempty"`
}

// Response is the responder's half: answers for the request's envelopes,
// committed before the response is written, plus envelopes for the initiator.
type Response struct {
	From       string             `json:"from"`
	To         string             `json:"to"`
	RosterSeq  uint64             `json:"roster_seq"`
	RosterFork bool               `json:"roster_fork,omitempty"`
	Results    []store.Answer     `json:"results"`
	Envelopes  []envelope.Wrapper `json:"envelopes"`
	// RosterSegment carries roster versions the request showed the initiator
	// lacks. Optional.
	RosterSegment *RosterSegment `json:"roster_segment,omitempty"`
}

// Backoff returns random(0, min(300 s, 2 s x 2^n)) for n consecutive failures.
func Backoff(n int) time.Duration {
	return BackoffWithCap(n, BackoffCapSec)
}

// MaxBackoffCapSec is the largest configured backoff ceiling allowed by SPEC 3.
const MaxBackoffCapSec = BackoffCapSec

// BackoffWithCap is Backoff with an optional operator ceiling between 1 and
// MaxBackoffCapSec seconds. A non-positive or oversized value uses the SPEC
// default (BackoffCapSec).
func BackoffWithCap(n, capSec int) time.Duration {
	if capSec <= 0 || capSec > BackoffCapSec {
		capSec = BackoffCapSec
	}
	if n > 20 {
		n = 20
	}
	max := float64(BackoffBaseSec) * float64(int64(1)<<n)
	if max > float64(capSec) {
		max = float64(capSec)
	}
	return time.Duration(rand.Float64() * max * float64(time.Second))
}

// RetryAfter returns the random 5-30 s value a full listener answers with.
func RetryAfter() int {
	return RetryAfterMinSec + rand.Intn(RetryAfterMaxSec-RetryAfterMinSec+1)
}

// Test seam: nothing in production installs it. A test that runs several real
// daemons in one process can shorten the first-contact delay so peer setup is
// deterministic.
var startupJitter = func() time.Duration {
	return time.Duration(rand.Int63n(int64(StartupJitterMaxSec) * int64(time.Second)))
}

// SetStartupJitterForTest replaces the first-contact jitter function and
// returns a restore function.
func SetStartupJitterForTest(fn func() time.Duration) func() {
	prev := startupJitter
	if fn != nil {
		startupJitter = fn
	}
	return func() { startupJitter = prev }
}

// StartupJitter is the random 0-30 s delay before first contact.
func StartupJitter() time.Duration { return startupJitter() }
