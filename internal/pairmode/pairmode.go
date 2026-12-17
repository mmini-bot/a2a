// Package pairmode computes the per-peer pair mode and who initiates (SPEC 4).
package pairmode

import "fmt"

// Mode is the pair mode. NoPathDeclared violates the D1 precondition and makes
// send return UNROUTABLE; NoPathMeasured keeps the message as WAITING_PATH in
// the sender's own outbox and never hands it to another host.
type Mode string

// Pair modes.
const (
	Duplex         Mode = "DUPLEX"
	IDial          Mode = "I_DIAL"
	TheyDial       Mode = "THEY_DIAL"
	NoPathDeclared Mode = "NO_PATH_DECLARED"
	NoPathMeasured Mode = "NO_PATH_MEASURED"
)

// Timing defaults (SPEC 4).
const (
	SyncIntervalSec  = 30
	SafetySyncSec    = 300
	DefaultDeadlineS = 86400
	MaxDeadlineS     = 7 * 86400
	// ContactFreshSec: a peer that can dial me probes me every 60 s on a fixed
	// schedule, so two missed probes plus slack means it is not dialling me.
	ContactFreshSec = 150
	// ReachFreshSec: how long a successful dial keeps counting while the
	// peer's service only refuses me (503, 401, bad signature). It is three
	// probe intervals, the same age at which a silent peer stops being UP, so
	// a host that answers but never serves cannot hold DUPLEX for ever.
	ReachFreshSec = 180
)

// Evidence is what this node has observed about a peer. Ages are in seconds,
// -1 meaning never. Dial evidence comes from my probes and syncs to the peer;
// contact evidence from authenticated requests the peer made to me.
// LastRxAgeS and LastRxPulled describe the newest accepted envelope. They
// inform only the reason. Mail can outlast dial history and does not count
// as inbound contact.
//
// Two kinds of negative dial evidence are kept apart:
//   - LastDialFailAgeS: I could not reach any advertised endpoint (refused,
//     timed out, TLS pin mismatch). The peer's host is not answering.
//   - LastRefusedAgeS: an endpoint answered but the service said no (503,
//     401, or a response that failed authentication). The host is reachable.
type Evidence struct {
	PeerListens      bool
	SelfListens      bool
	LastDialOKAgeS   int64
	LastDialFailAgeS int64
	LastContactAgeS  int64
	LastRefusedAgeS  int64
	LastRxAgeS       int64
	LastRxPulled     bool
}

// ICanDial: the peer declares a listener and my dials work. With no evidence
// at all the declaration is trusted. A refusal never counts as a working dial,
// but it also does not erase a recent success the way a failure does.
func (ev Evidence) ICanDial() bool {
	if !ev.PeerListens {
		return false
	}
	ok := ev.LastDialOKAgeS
	if ok < 0 {
		return ev.LastDialFailAgeS < 0 && ev.LastRefusedAgeS < 0
	}
	if ev.LastDialFailAgeS >= 0 && ev.LastDialFailAgeS < ok {
		return false // cannot-reach evidence newer than my last success
	}
	if ev.LastRefusedAgeS >= 0 && ev.LastRefusedAgeS < ok && ok > ReachFreshSec {
		return false // only refusals since a success that is no longer fresh
	}
	return true
}

// negative describes my newest negative dial evidence for a reason string.
func (ev Evidence) negative() string {
	switch {
	case ev.LastRefusedAgeS >= 0 && (ev.LastDialFailAgeS < 0 || ev.LastRefusedAgeS < ev.LastDialFailAgeS):
		return fmt.Sprintf("the peer answers but its service refused me (last refusal %s ago)", age(ev.LastRefusedAgeS))
	default:
		return fmt.Sprintf("my dials fail (last failure %s ago)", age(ev.LastDialFailAgeS))
	}
}

// TheyDialMe: I declare a listener and the peer has dialled me recently. This
// half is learnt only by being dialled (never assumed symmetric).
func (ev Evidence) TheyDialMe() bool {
	return ev.SelfListens && ev.LastContactAgeS >= 0 && ev.LastContactAgeS <= ContactFreshSec
}

// Decide returns the mode for a peer and a one-line reason.
func Decide(ev Evidence) (Mode, string) {
	if !ev.PeerListens && !ev.SelfListens {
		return NoPathDeclared, "neither side has a listen address"
	}
	i, they := ev.ICanDial(), ev.TheyDialMe()
	mailWithoutContact := ev.LastContactAgeS < 0 && ev.LastRxAgeS >= 0
	switch {
	case i && they:
		return Duplex, "my dials succeed and the peer dialled me recently"
	case i:
		if mailWithoutContact {
			if ev.LastRxPulled {
				return IDial, fmt.Sprintf("I receive mail from the peer on my dials (last received %s ago). No inbound dial recorded", age(ev.LastRxAgeS))
			}
			return IDial, fmt.Sprintf("I last received mail from the peer %s ago. No inbound dial recorded", age(ev.LastRxAgeS))
		}
		if ev.SelfListens {
			return IDial, fmt.Sprintf("my dials succeed; no contact from the peer for %s", age(ev.LastContactAgeS))
		}
		return IDial, "my dials succeed; I have no listener"
	case !ev.PeerListens:
		return TheyDial, "peer has no listen address; it collects from me"
	case they:
		return TheyDial, fmt.Sprintf("%s; the peer dials me", ev.negative())
	default:
		if mailWithoutContact {
			return NoPathMeasured, fmt.Sprintf("%s. No inbound dial recorded. Last mail from the peer arrived %s ago",
				ev.negative(), age(ev.LastRxAgeS))
		}
		return NoPathMeasured, fmt.Sprintf("%s and no contact from the peer for %s",
			ev.negative(), age(ev.LastContactAgeS))
	}
}

func age(s int64) string {
	if s < 0 {
		return "ever"
	}
	return fmt.Sprintf("%ds", s)
}
