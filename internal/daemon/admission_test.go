package daemon

// Item 1 of batch eight: admission order and per-sender quotas.
//
// Round one, finding 6, confirmed: admit took an inbound slot before
// readAuthed read the body, so an unauthenticated connection could occupy one
// of the eight slots for as long as it liked, and there was no per-sender
// limit at all.
//
// The tests drive real TLS listeners and real signed requests, so they measure
// the listener, not a helper.

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/quota"
	"github.com/mmini-bot/a2a/internal/roster"
)

// signedProbe sends a correctly signed probe from -> to and returns the answer.
// Each call signs afresh, so every request carries a new nonce.
func signedProbe(t *testing.T, from, to *reachNode) *http.Response {
	t.Helper()
	body := []byte("{}")
	h, _ := auth.SignRequest(from.keys, http.MethodPost, "/v1/probe", body, to.cfg.NodeID)
	rn, ok := from.rosterNode(to.cfg.NodeID)
	if !ok || len(rn.Listen) == 0 {
		t.Fatalf("%s has no listen address for %s", from.cfg.NodeID, to.cfg.NodeID)
	}
	req, err := http.NewRequest(http.MethodPost, rn.Listen[0]+"/v1/probe", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(auth.HeaderName, h)
	req.Header.Set("Content-Type", "application/json")
	resp, err := probeClient.Do(req)
	if err != nil {
		t.Fatalf("probe %s -> %s: %v", from.cfg.NodeID, to.cfg.NodeID, err)
	}
	return resp
}

var probeClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		MaxIdleConnsPerHost: 4,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
	},
}

// A connection that has not proved who it is may not hold a processing slot.
//
// Eight connections open a sync request and stop in the middle of the body, so
// each one is inside the listener with nothing proven yet. Every inbound
// session is then either free (fixed: the body is read before any slot is
// taken) or held by unauthenticated connections (before the fix), in which
// case a properly signed request is answered 503 busy.
func TestUnauthenticatedRequestCannotHoldASlot(t *testing.T) {
	a, b := batch5Cluster(t)
	hold := make([]net.Conn, 0, exchange.MaxInboundSessions)
	for i := 0; i < exchange.MaxInboundSessions; i++ {
		c, err := tls.Dial("tcp", b.listen, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		// Headers complete, body one byte of 4096: the handler is entered and
		// blocks reading a body it will never get.
		if _, err := fmt.Fprintf(c, "POST /v1/sync HTTP/1.1\r\nHost: %s\r\nContent-Length: 4096\r\n\r\n{", b.listen); err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		hold = append(hold, c)
	}
	defer func() {
		for _, c := range hold {
			c.Close()
		}
	}()
	// Let the server enter those handlers and reach the body read.
	time.Sleep(300 * time.Millisecond)

	resp := signedProbe(t, a, b)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		t.Fatalf("an authenticated request was answered 503 busy: %d unauthenticated connections each held an inbound slot",
			exchange.MaxInboundSessions)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("authenticated request answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

// The 201st request of one burst is refused with a reason code that says "slow
// down", not "broken".
func TestTwoHundredthFirstRequestInABurstIsRefusedWithTheQuotaCode(t *testing.T) {
	a, b := batch5Cluster(t)
	frozen := time.Unix(1_700_000_000, 0)
	b.quota = quota.NewWithClock(quota.Default(), func() time.Time { return frozen })

	for i := 1; i <= quota.DefaultBurst; i++ {
		resp := signedProbe(t, a, b)
		code := resp.StatusCode
		resp.Body.Close()
		if code != http.StatusOK {
			t.Fatalf("request %d of the burst was answered %d, want 200: the burst is %d",
				i, code, quota.DefaultBurst)
		}
	}
	resp := signedProbe(t, a, b)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("request %d was answered %d (%s), want 429 with the quota code",
			quota.DefaultBurst+1, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if got := resp.Header.Get("A2A-Reason"); got != ReasonSenderQuota {
		t.Fatalf("A2A-Reason is %q, want %q: a sender must be able to tell slow down from broken", got, ReasonSenderQuota)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("the quota refusal carries no Retry-After")
	}
	if !strings.Contains(string(body), ReasonSenderQuota) {
		t.Fatalf("refusal body does not name the quota code: %s", strings.TrimSpace(string(body)))
	}
}

// One peer spending its whole budget does not touch another peer's: the
// buckets are per sender, and a refusal costs no slot that a well-behaved peer
// would need.
func TestPeerAtQuotaDoesNotAffectAnotherPeersThroughput(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	c := newReachNode(t, "c", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
		withListen(c.pub, "https://"+c.listen),
	}, a, b, c)
	frozen := time.Unix(1_700_000_000, 0)
	b.quota = quota.NewWithClock(quota.Default(), func() time.Time { return frozen })

	for i := 0; i < quota.DefaultBurst; i++ {
		resp := signedProbe(t, a, b)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d from a was answered %d inside a's burst", i+1, resp.StatusCode)
		}
	}
	if resp := signedProbe(t, a, b); resp.StatusCode != http.StatusTooManyRequests {
		resp.Body.Close()
		t.Fatalf("a was not refused after its burst: %d", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	resp := signedProbe(t, c, b)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("a second peer was answered %d while another peer was at quota: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

// The budget comes from signed configuration: the roster's limits block. It is
// applied when the roster is installed and at start-up, and an unusable block
// is refused by the verifier rather than clamped.
func TestBudgetComesFromTheSignedRosterLimits(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)

	// A roster carrying a budget of 2/s burst 3.
	raw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, Limits: &roster.Limits{SenderRPS: 2, SenderBurst: 3}}, rs.sk, rs.prev, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs.prev = raw
	for _, n := range []*reachNode{a, b} {
		// The production route, not applyRosterBudget directly: installRoster
		// is what sync and start-up call, and it is what installs the budget.
		n.installRoster(raw, nil, "test")
	}
	if got := b.limiter().Limits(); got != (quota.Limits{Rate: 2, Burst: 3}) {
		t.Fatalf("budget after the roster install is %+v, want 2/s burst 3 from the signed limits block", got)
	}

	// An unusable block is refused by the verifier: it must not be installed
	// and silently replaced with a budget nobody signed.
	badRaw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, Limits: &roster.Limits{SenderRPS: -1, SenderBurst: 0}}, rs.sk, raw, nil)
	if err == nil && badRaw != nil {
		// SignV1 does not validate; the install does.
		if ok, err := b.rs.Install(badRaw, nil); ok || err == nil {
			t.Fatalf("a roster with an unusable limits block was installed: ok=%v err=%v", ok, err)
		}
	}
}

func mustCurrent(t *testing.T, n *reachNode) *roster.Roster {
	t.Helper()
	r, raw := n.rs.Current()
	if r == nil || raw == nil {
		t.Fatalf("%s has no current roster", n.cfg.NodeID)
	}
	return r
}

// The sender's half: a 429 with the quota code is "slow down", not "broken". It
// backs off for the window it was given and records no failure against the
// peer's endpoint, so a healthy peer that is merely busy does not drift towards
// being marked unreachable.
func TestSenderTreatsAQuotaRefusalAsSlowDownNotAFailure(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	throttled := newFakeEndpoint(t, b, http.StatusTooManyRequests, "3")
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, throttled.URL),
	}, a, b)

	peer, ok := a.peer("b")
	if !ok {
		t.Fatalf("a has no peer b")
	}
	// The whole exchange, so the backoff policy is exercised where a real
	// sender applies it (syncOnce), not only inside the transport.
	err := a.syncOnce(context.Background(), peer)
	if err == nil {
		t.Fatalf("a sync against a throttling peer reported success")
	}
	if RefusedAsQuota(err) != ReasonSenderQuota {
		t.Fatalf("the refusal is %v, not a quota refusal: a sender cannot tell slow down from broken", err)
	}
	a.mu.Lock()
	failures, notBefore, lastErr := peer.failures, peer.notBefore, peer.lastErr
	a.mu.Unlock()
	if failures != 0 {
		t.Fatalf("a quota refusal was counted as a failure (%d); a working peer would drift towards unreachable", failures)
	}
	if !notBefore.After(time.Now().Add(time.Second)) {
		t.Fatalf("the sender did not back off for the window it was given: notBefore %v", notBefore)
	}
	if !strings.Contains(lastErr, "slow") && !strings.Contains(lastErr, "budget") {
		t.Fatalf("the peer's recorded last error does not say it was asked to slow down: %q", lastErr)
	}
}

// unsignedProbe sends a probe with no signature and returns the status code.
// It reaches the listener, reads a body, and is refused at authentication.
func unsignedProbe(t *testing.T, to *reachNode) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://"+to.listen+"/v1/probe", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := probeClient.Do(req)
	if err != nil {
		t.Fatalf("unsigned probe: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Authentication comes before spending a token: an unauthenticated request
// costs no slot and no budget. A sender that proves itself still has its whole
// burst after a flood of unsigned requests.
func TestUnauthenticatedRequestsSpendNoBudgetToken(t *testing.T) {
	a, b := batch5Cluster(t)
	frozen := time.Unix(1_700_000_000, 0)
	b.quota = quota.NewWithClock(quota.Limits{Rate: 1, Burst: 2}, func() time.Time { return frozen })

	for i := 0; i < 20; i++ {
		if code := unsignedProbe(t, b); code != http.StatusUnauthorized {
			t.Fatalf("unsigned request %d was answered %d, want 401", i+1, code)
		}
	}
	// The authenticated sender's burst of two is untouched.
	for i := 1; i <= 2; i++ {
		resp := signedProbe(t, a, b)
		code := resp.StatusCode
		resp.Body.Close()
		if code != http.StatusOK {
			t.Fatalf("signed request %d after 20 unsigned ones was answered %d: an unsigned request spent a token", i, code)
		}
	}
	if resp := signedProbe(t, a, b); resp.StatusCode != http.StatusTooManyRequests {
		code := resp.StatusCode
		resp.Body.Close()
		t.Fatalf("the third signed request was answered %d, want 429: the burst of two was not exhausted as expected", code)
	} else {
		resp.Body.Close()
	}
}

// A burst lowered by a signed roster takes effect at once through the
// production install path, even at the same clock instant.
func TestLoweredBurstFromTheRosterTakesEffectAtOnceThroughTheRoute(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)

	frozen := time.Unix(1_700_000_000, 0)
	b.quota = quota.NewWithClock(quota.Default(), func() time.Time { return frozen })
	// Establish a full bucket: one request spends one token of the 200 burst.
	if resp := signedProbe(t, a, b); resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		resp.Body.Close()
		t.Fatalf("the first probe was answered %d", code)
	} else {
		resp.Body.Close()
	}

	// Lower the burst to 2 through a signed roster, installed by the production
	// path, without advancing the clock.
	raw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, Limits: &roster.Limits{SenderRPS: 1, SenderBurst: 2}}, rs.sk, rs.prev, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs.prev = raw
	b.installRoster(raw, nil, "test")

	allowed := 0
	for i := 0; i < 10; i++ {
		resp := signedProbe(t, a, b)
		if resp.StatusCode == http.StatusOK {
			allowed++
		}
		resp.Body.Close()
	}
	if allowed != 2 {
		t.Fatalf("after the roster lowered the burst to 2 at the same instant, %d request(s) were allowed; want exactly 2", allowed)
	}
}
