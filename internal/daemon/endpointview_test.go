package daemon

// Per-endpoint state made visible (batch 3, item 4). `a2a peers --json` shows,
// for each endpoint the roster advertises for a peer, in roster order, its last
// error, its consecutive failures, its last success and its backoff expiry; and
// the log says once when an endpoint starts failing and once when it recovers.
// Observation only: nothing here changes dial order, backoff or pair modes.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/roster"
)

// The JSON for a peer with two endpoints, the first dead and the second
// working, after one probe round: both endpoints are listed in roster order,
// each with exactly the five fields, the dead one failing and backing off and
// the working one with a success and no error.
func TestPeersJSONReportsEachEndpointInRosterOrder(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	dead, live := nothingListening(t), "https://"+b.listen
	rs.publish([]roster.Node{withListen(a.pub, "https://"+a.listen), withListen(b.pub, dead, live)}, a, b)
	probeRound(t, a, b)

	pi := a.pathInfo("b")
	out, _ := json.MarshalIndent(pi, "", "  ")
	t.Logf("a2a peers --json, peer b:\n%s", out)

	if len(pi.Endpoints) != 2 {
		t.Fatalf("want 2 endpoints in the peers view, got %d", len(pi.Endpoints))
	}
	d, l := pi.Endpoints[0], pi.Endpoints[1]
	if d.Endpoint != dead || l.Endpoint != live {
		t.Errorf("endpoints are not in roster order: %q, %q; want %q, %q", d.Endpoint, l.Endpoint, dead, live)
	}
	if d.Failures != 1 || d.LastError == "" || d.LastOK != "" || d.BackoffUntil == "" {
		t.Errorf("the dead endpoint should show 1 failure, its error, no success and a backoff expiry: %+v", d)
	}
	if l.Failures != 0 || l.LastError != "" || l.LastOK == "" || l.BackoffUntil != "" {
		t.Errorf("the working endpoint should show no failure, no error, a success and no backoff: %+v", l)
	}

	// The wire shape: exactly these five fields on every endpoint.
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	list, _ := m["endpoints"].([]any)
	want := []string{"backoff_until", "endpoint", "failures", "last_error", "last_ok"}
	for i, e := range list {
		obj, _ := e.(map[string]any)
		var keys []string
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != strings.Join(want, ",") {
			t.Errorf("endpoint %d has the fields %v, want %v", i, keys, want)
		}
	}
	if len(list) != 2 {
		t.Errorf(`the JSON "endpoints" array has %d entries, want 2`, len(list))
	}
}

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) lines(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			out = append(out, line)
		}
	}
	return out
}

// switchableEndpoint forwards to a real node's listener while up, and answers
// every request with 502 while down, so one endpoint can fail and recover on
// demand. It presents the node's TLS certificate, so the roster's pin holds.
type switchableEndpoint struct {
	URL  string
	down atomic.Bool
}

func newSwitchableEndpoint(t *testing.T, target *reachNode) *switchableEndpoint {
	t.Helper()
	s := &switchableEndpoint{}
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if s.down.Load() {
			http.Error(w, "switched off by the test", http.StatusBadGateway)
			return
		}
		req, _ := http.NewRequest(r.Method, "https://"+target.listen+r.URL.Path, bytes.NewReader(body))
		req.Header.Set(auth.HeaderName, r.Header.Get(auth.HeaderName))
		req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(resp.Body)
		w.Header().Set(auth.HeaderName, resp.Header.Get(auth.HeaderName))
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		w.Write(rb)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{target.keys.TLS}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// One WARN when an endpoint enters backoff (failures 0 to 1) and one INFO when
// it recovers (failures back to 0); nothing for the failures and successes in
// between. Each probe here is a real probeOnce; between probes the test clears
// the endpoint's backoff instead of waiting it out, so no step sleeps.
func TestEndpointBackoffAndRecoveryAreLoggedOncePerTransition(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	ep := newSwitchableEndpoint(t, b)
	rs.publish([]roster.Node{withListen(a.pub, "https://"+a.listen), withListen(b.pub, ep.URL)}, a, b)
	logs := &lockedBuffer{}
	a.log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	pb, _ := a.peer("b")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	probe := func() {
		a.mu.Lock()
		for _, st := range pb.eps {
			st.notBefore = time.Time{} // stands for the backoff having passed
		}
		a.mu.Unlock()
		a.probeOnce(ctx, pb)
	}
	const backing, recovered = "peer endpoint backing off", "peer endpoint recovered"
	count := func(when string, wantBacking, wantRecovered int) {
		t.Helper()
		if n := len(logs.lines(backing)); n != wantBacking {
			t.Errorf("%s: %d %q line(s), want %d", when, n, backing, wantBacking)
		}
		if n := len(logs.lines(recovered)); n != wantRecovered {
			t.Errorf("%s: %d %q line(s), want %d", when, n, recovered, wantRecovered)
		}
	}

	ep.down.Store(true)
	for i := 0; i < 3; i++ {
		probe()
	}
	a.mu.Lock()
	failures := 0
	if st := pb.eps[ep.URL]; st != nil {
		failures = st.failures
	}
	a.mu.Unlock()
	if failures != 3 {
		t.Fatalf("after three failed probes the endpoint has %d failures, want 3", failures)
	}
	count("after three failed probes", 1, 0)

	ep.down.Store(false)
	probe()
	probe()
	count("after two good probes", 1, 1)

	ep.down.Store(true)
	probe()
	count("after the endpoint failed again", 2, 1)

	if w := logs.lines(backing); len(w) > 0 {
		t.Logf("entering backoff: %s", w[0])
	}
	if r := logs.lines(recovered); len(r) > 0 {
		t.Logf("recovering:       %s", r[0])
	}
	for _, line := range logs.lines(backing) {
		for _, field := range []string{"level=WARN", "peer=b", "endpoint=" + ep.URL, "failures=1", "next_due="} {
			if !strings.Contains(line, field) {
				t.Errorf("the backoff line lacks %q: %s", field, line)
			}
		}
	}
	for _, line := range logs.lines(recovered) {
		for _, field := range []string{"level=INFO", "peer=b", "endpoint=" + ep.URL, "failures=3", "failing_for="} {
			if !strings.Contains(line, field) {
				t.Errorf("the recovery line lacks %q: %s", field, line)
			}
		}
	}
}
