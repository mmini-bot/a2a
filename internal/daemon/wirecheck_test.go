package daemon

// Tests for review findings 11 and 12 on the wire.
//
// Finding 11: a signed envelope is trusted for its signature, not for its
// shape. One whose required parts are missing or unusable must be rejected
// with a clear reason before any side effect, and must never panic the
// receiver's handler.
//
// Finding 12: a peer's advertised endpoint is where requests go and nowhere
// else. The client must not follow a redirect out of it, because a redirect to
// a cleartext http:// address would carry the signed request and its body past
// the TLS pin.

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// craftOutbound queues, in a's outbox, an envelope that a signs correctly
// after mutate has changed it, exactly as a real sender with a bug (or a
// hostile one) could produce. The signature is valid; only the shape is wrong.
func craftOutbound(t *testing.T, a *reachNode, mutate func(e *envelope.Envelope)) string {
	t.Helper()
	e, _, err := a.makeEnvelope("b", envelope.KindText, []byte("some text"), "text/plain",
		envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	mutate(e)
	raw, err := envelope.Sign(e, a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: "b", Kind: e.Kind, CreatedAt: e.CreatedAt,
		Deadline: time.Now().Add(time.Hour), PayloadHash: e.PayloadHash, Envelope: raw}
	o.SetState(envelope.Queued, "crafted by the test")
	if err := a.st.PutOut(o); err != nil {
		t.Fatal(err)
	}
	return e.MsgID
}

// A correctly signed envelope with a bad shape: the receiver answers a
// rejection with a clear reason, creates nothing an agent could see, does not
// panic, and serves the next exchange, where an ordinary message is accepted.
//
// The envelope with no payload carries the digest of empty plaintext, so it
// passes the signature check, Open (which returns nothing for a missing
// payload) and the hash check.
//
// Expected to fail on the current code:
//   - missing payload: fillAccepted reads e.Payload.ContentType on a nil
//     pointer (sync.go, fillAccepted), the handler panics, net/http closes the
//     connection, and the sender's sync fails. The envelope is then offered
//     again with the next exchange and panics again, so the ordinary message
//     queued behind it is never accepted either.
//   - empty content type: validateInbound (sync.go) checks neither the
//     content type nor the payload's presence, so the envelope is accepted and
//     becomes a runnable task.
//
// The two deadline cases already get "bad_deadline" from validateInbound and
// are expected to pass; they pin that behaviour.
func TestWireBadShapeIsRejectedWithoutPanicAndNextExchangeWorks(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		mutate func(e *envelope.Envelope)
	}{
		{"payload missing, hash of empty plaintext", "missing_payload", func(e *envelope.Envelope) {
			e.Payload = nil
			e.PayloadHash = envelope.PayloadHash(nil)
		}},
		{"content type empty", "bad_content_type", func(e *envelope.Envelope) {
			e.Payload.ContentType = ""
		}},
		{"deadline is not a timestamp", "bad_deadline", func(e *envelope.Envelope) {
			e.Deadline = "next tuesday"
		}},
		{"deadline empty", "bad_deadline", func(e *envelope.Envelope) {
			e.Deadline = ""
		}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			pr := newSyncPair(t)
			a, b := pr.a, pr.b
			ctx, cancel := syncCtx()
			defer cancel()

			bad := craftOutbound(t, a, c.mutate)
			if err := a.syncOnce(ctx, pr.pb); err != nil {
				t.Errorf("the exchange carrying the bad envelope failed: %v (a handler panic aborts the exchange)", err)
			}
			o, _ := a.st.GetOut(bad)
			if o.State != envelope.Rejected || o.Reason != c.reason {
				t.Errorf("the bad envelope is %s (reason %q) on the sender, want REJECTED with reason %q", o.State, o.Reason, c.reason)
			}
			if rows := runnableFrom(b, "a"); len(rows) != 0 {
				t.Errorf("the receiver holds %d runnable record(s) from a bad envelope", len(rows))
			}
			if n := agentVisible(t, b); n != 0 {
				t.Errorf("the local API offers %d message(s) to agents from a bad envelope", n)
			}

			// The next exchange must work: an ordinary message is accepted.
			good := sendText(t, a, "b", "an ordinary message after the bad one")
			advanceRetry(a, pr.pb)
			if err := a.syncOnce(ctx, pr.pb); err != nil {
				t.Errorf("the exchange after the bad envelope failed: %v", err)
			}
			if o, _ = a.st.GetOut(good); o.State != envelope.Accepted {
				t.Errorf("the ordinary message after the bad one is %s, want ACCEPTED", o.State)
			}
			if rows := runnableFrom(b, "a"); len(rows) != 1 {
				t.Errorf("the receiver holds %d runnable record(s), want exactly the ordinary message", len(rows))
			}
		})
	}
}

// counter is a server that counts what reaches it.
type counter struct {
	URL   string
	hits  atomic.Int64
	bytes atomic.Int64
}

func newCounter(t *testing.T, tlsAs *reachNode) *counter {
	t.Helper()
	c := &counter{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		c.bytes.Add(n)
		w.WriteHeader(http.StatusOK)
	})
	var srv *httptest.Server
	if tlsAs == nil {
		srv = httptest.NewServer(h) // plain http://
	} else {
		srv = httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsAs.keys.TLS}, MinVersion: tls.VersionTLS13}
		srv.StartTLS()
	}
	t.Cleanup(srv.Close)
	c.URL = srv.URL
	return c
}

// A peer's endpoint answers 307 with a Location pointing at a second server it
// controls. A request to it must not be followed there: the call fails, and
// the second server sees nothing, not even body bytes. 307 keeps the method
// and the body, so a followed redirect would replay the whole signed request.
//
// Expected to fail on the current code: httpClient (net.go) builds an
// http.Client with no CheckRedirect, so net/http follows up to ten redirects
// and callEndpoint (net.go) gets the second server's 200 as the answer. For a
// cleartext target the redirect also skips the TLS pin entirely.
func TestWireRedirectIsNotFollowed(t *testing.T) {
	targets := []struct {
		name string
		tls  bool
	}{
		{"to a plain http server", false},
		{"to an https server presenting the same pinned certificate", true},
	}
	for _, tc := range targets {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rs := newRosterSigner(t)
			a := newReachNode(t, "a", rs.pub)
			b := newReachNode(t, "b", rs.pub)
			var second *counter
			if tc.tls {
				second = newCounter(t, b)
			} else {
				second = newCounter(t, nil)
			}
			var redirected atomic.Int64
			redirector := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirected.Add(1)
				io.Copy(io.Discard, r.Body)
				http.Redirect(w, r, second.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			redirector.TLS = &tls.Config{Certificates: []tls.Certificate{b.keys.TLS}, MinVersion: tls.VersionTLS13}
			redirector.StartTLS()
			t.Cleanup(redirector.Close)

			rs.publish([]roster.Node{
				withListen(a.pub, "https://"+a.listen),
				withListen(b.pub, redirector.URL),
			}, a, b)
			pb, _ := a.peer("b")
			body := bytes.Repeat([]byte("signed request body "), 100)
			ctx, cancel := syncCtx()
			defer cancel()
			_, err := a.call(ctx, pb, http.MethodPost, "/v1/sync", body)

			if redirected.Load() != 1 {
				t.Fatalf("the redirecting endpoint saw %d request(s), want 1: the test did not reach it", redirected.Load())
			}
			if err == nil {
				t.Errorf("the call succeeded; a redirect answer must be an error, not followed")
			}
			if hits, n := second.hits.Load(), second.bytes.Load(); hits != 0 || n != 0 {
				t.Errorf("the second server received %d request(s) and %d body byte(s); a redirect must not be followed", hits, n)
			}
		})
	}
}
