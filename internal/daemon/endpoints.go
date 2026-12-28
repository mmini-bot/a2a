package daemon

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/exchange"
)

// Per-endpoint reachability (review finding 13).
//
// A peer may advertise several listen endpoints. State is kept for each one so
// that a bad endpoint is skipped until its own backoff expires without ever
// blocking a good one, and so that evidence about endpoints that are no longer
// advertised is dropped.
//
// Two kinds of negative evidence are kept apart:
//   - cannot reach: no HTTP answer at all (refused, timed out, TLS pin
//     mismatch). Recorded as the peer's lastDialFail.
//   - service refused: an endpoint answered but the answer was a 503, another
//     non-200 status such as 401, or a response that failed authentication.
//     The host is reachable. Recorded as the peer's lastRefused.

const (
	// An endpoint that just failed is left alone for at least this long, so a
	// probe and a sync that start together do not both hit it.
	endpointBackoffMin = time.Second
	// The per-endpoint backoff is exchange.Backoff, capped at half the probe
	// interval (60 s, SPEC 3). With the cap below the probe interval, every
	// endpoint is tried again by the next probe, so a recovered endpoint is
	// found within one probe interval. The peer-level sync backoff keeps its
	// full 300 s cap and still limits how often a sync is attempted.
	endpointBackoffCap = 30 * time.Second
	// A Retry-After from an endpoint is honoured for that endpoint, but a
	// hostile or broken value cannot park it for longer than the sync cap.
	endpointRetryAfterCap = time.Duration(exchange.BackoffCapSec) * time.Second
)

// Kinds of error, as reported by the local API.
const (
	kindUnreachable = "cannot_reach"
	kindRefused     = "service_refused"
)

// endpointState is what this node knows about one advertised endpoint.
// Guarded by Node.mu.
type endpointState struct {
	failures  int
	notBefore time.Time
	okAt      time.Time
	lastErr   string
	// failingSince is when the current run of failures began (zero while
	// failures is 0). It is only reported, in the recovery log line.
	failingSince time.Time
}

// serviceError marks an error from an endpoint that answered: the host is
// reachable but its service said no (503, 401, a bad response signature).
type serviceError struct{ err error }

func (e *serviceError) Error() string { return e.err.Error() }
func (e *serviceError) Unwrap() error { return e.err }

// backedOffError means no request was sent because every endpoint of the peer
// is still inside its own backoff. It is not evidence about the peer.
type backedOffError struct{ until time.Time }

func (e *backedOffError) Error() string {
	return fmt.Sprintf("every endpoint of the peer is backing off until %s", e.until.Format(time.RFC3339))
}

// NotSent marks that no request was dispatched to any endpoint.
func (e *backedOffError) NotSent() bool { return true }

// notSentError marks a call that failed before any request could go out: the
// peer has no address, or the caller gave up while waiting for one of the
// outbound session slots. Nothing was on the wire, so the caller must not count
// an attempt for it. (backedOffError is the other such case.)
type notSentError struct{ err error }

func (e *notSentError) Error() string { return e.err.Error() }
func (e *notSentError) Unwrap() error { return e.err }

// NotSent marks that no request was dispatched to any endpoint.
func (e *notSentError) NotSent() bool { return true }

// errorKind classifies a call error for logs.
func errorKind(err error) string {
	if _, ok := err.(*serviceError); ok {
		return kindRefused
	}
	if _, ok := err.(*deniedError); ok {
		return kindRefused
	}
	return kindUnreachable
}

// endpointSetKey identifies a set of advertised endpoints, ignoring order.
func endpointSetKey(listen []string) string {
	s := append([]string(nil), listen...)
	sort.Strings(s)
	return strings.Join(s, "\n")
}

// endpointBackoff is the wait after the failures-th consecutive failure
// (counting from 1) of one endpoint.
func endpointBackoff(failures int) time.Duration {
	return endpointBackoffWithCap(failures, exchange.BackoffCapSec)
}

func endpointBackoffWithCap(failures, capSec int) time.Duration {
	d := exchange.BackoffWithCap(failures-1, capSec)
	if d < endpointBackoffMin {
		d = endpointBackoffMin
	}
	if d > endpointBackoffCap {
		d = endpointBackoffCap
	}
	if cap := time.Duration(capSec) * time.Second; d > cap {
		d = cap
	}
	return d
}

// syncEndpointsLocked ties the peer's evidence to the endpoint set now
// advertised. When the set has changed, dial evidence gathered under the old
// set (successes, failures and refusals alike) no longer says anything about
// the new one and is cleared, and state for endpoints that are gone is
// dropped. State for endpoints that remain, including their backoff, is kept
// so a bad endpoint is not retried early just because the list changed.
// Caller holds n.mu.
func (n *Node) syncEndpointsLocked(p *peer, listen []string) {
	key := endpointSetKey(listen)
	if p.eps == nil {
		p.eps = map[string]*endpointState{}
	}
	if !p.evKeySet {
		p.evKey, p.evKeySet = key, true
		return
	}
	if key == p.evKey {
		return
	}
	p.evKey = key
	p.lastDialOK, p.lastDialFail, p.lastRefused = time.Time{}, time.Time{}, time.Time{}
	p.lastErr, p.lastErrKind = "", ""
	keep := map[string]bool{}
	for _, l := range listen {
		keep[l] = true
	}
	for u := range p.eps {
		if !keep[u] {
			delete(p.eps, u)
		}
	}
	n.log.Info("peer endpoint set changed; dial evidence reset", "peer", p.id, "endpoints", len(listen))
}

// epLocked returns the state for one endpoint, creating it. Caller holds n.mu.
func (p *peer) epLocked(base string) *endpointState {
	if p.eps == nil {
		p.eps = map[string]*endpointState{}
	}
	st := p.eps[base]
	if st == nil {
		st = &endpointState{}
		p.eps[base] = st
	}
	return st
}

// endpointsToTry returns the endpoints that are not backing off at now,
// the one that answered most recently first, and when the earliest backed-off
// endpoint is due again (zero if none is backing off).
func (n *Node) endpointsToTry(p *peer, listen []string, now time.Time) (try []string, earliest time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.syncEndpointsLocked(p, listen)
	for _, base := range listen {
		if st := p.eps[base]; st != nil && now.Before(st.notBefore) {
			if earliest.IsZero() || st.notBefore.Before(earliest) {
				earliest = st.notBefore
			}
			continue
		}
		try = append(try, base)
	}
	okAt := func(u string) time.Time {
		if st := p.eps[u]; st != nil {
			return st.okAt
		}
		return time.Time{}
	}
	sort.SliceStable(try, func(i, j int) bool { return okAt(try[i]).After(okAt(try[j])) })
	return try, earliest
}

// endpointOK records a verified answer from one endpoint. The first success
// after a run of failures is logged once, at INFO; further successes are not.
func (n *Node) endpointOK(p *peer, base string) {
	n.mu.Lock()
	st := p.epLocked(base)
	prev, since := st.failures, st.failingSince
	st.failures, st.notBefore, st.lastErr, st.okAt = 0, time.Time{}, "", time.Now()
	st.failingSince = time.Time{}
	n.mu.Unlock()
	if prev > 0 {
		n.log.Info("peer endpoint recovered", "peer", p.id, "endpoint", base, "failures", prev,
			"failing_for", time.Since(since).Round(time.Millisecond).String())
	}
	n.dialOK(p)
}

// endpointFailed records a failed attempt on one endpoint: its own backoff
// (at least floor, the endpoint's Retry-After) and, when evidence is true, the
// peer-level evidence of the right kind. Only probes produce negative
// evidence, as before: a sync that dies after the receiver committed (the T6
// fault) is a lost response, not proof the path is gone, and must not flip the
// pair mode. Backoff applies on every path.
func (n *Node) endpointFailed(p *peer, base string, err error, refused, evidence bool, floor time.Duration) {
	n.mu.Lock()
	st := p.epLocked(base)
	first := st.failures == 0
	st.failures++
	cap := n.backoffCap()
	d := endpointBackoffWithCap(st.failures, int(cap/time.Second))
	if floor > endpointRetryAfterCap {
		floor = endpointRetryAfterCap
	}
	if floor > cap {
		floor = cap
	}
	if floor > d {
		d = floor
	}
	now := time.Now()
	st.notBefore = now.Add(d)
	st.lastErr = err.Error()
	if first {
		st.failingSince = now
	}
	due := st.notBefore
	n.mu.Unlock()
	// Logged once, when the endpoint enters backoff; the failures after it
	// only show in the peers view, or the log would grow with every probe.
	if first {
		n.log.Warn("peer endpoint backing off", "peer", p.id, "endpoint", base, "failures", 1,
			"next_due", due.UTC().Format(time.RFC3339), "err", err.Error())
	}
	switch {
	case !evidence:
	case refused:
		n.dialRefused(p, err)
	default:
		n.dialFailed(p, err)
	}
}
