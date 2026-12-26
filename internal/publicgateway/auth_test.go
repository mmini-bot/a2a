package publicgateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

type authFixture struct {
	*fixture
	doc    RegistryFile
	signer ed25519.PrivateKey
}

func newAuthFixture(t *testing.T) *authFixture {
	f := &authFixture{fixture: newFixture(t)}
	f.now = f.now.Truncate(time.Millisecond)
	dest := Destination{Node: f.cfg.GatewayID}
	key, priv := f.newKey("k1")
	f.signer = priv
	f.doc = RegistryFile{SchemaVersion: 1, Revision: 1, Callers: []RegistryCaller{{
		CallerID: "c1", GatewayAgent: f.cfg.GatewayAgent, Enabled: true, Keys: []RegistryKey{key},
		AllowedDestinations: []Destination{dest}, DefaultDestination: &dest,
		Limits: CallerLimits{RatePerMinute: 10, Burst: 2, MaxInflight: 1, MaxTextBytes: 32, MaxPending: 2, MaxDeadlineSeconds: 60},
	}}}
	f.writeRegistry()
	return f
}

func (f *authFixture) newKey(id string) (RegistryKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return RegistryKey{KeyID: id, PublicKey: base64.StdEncoding.EncodeToString(pub), Enabled: true,
		NotBefore: f.now.Add(-time.Hour).Format(timestampLayout), NotAfter: f.now.Add(time.Hour).Format(timestampLayout)}, priv
}

func (f *authFixture) clock() time.Time { return f.now }

func (f *authFixture) path() string { return filepath.Join(f.dir, f.cfg.Auth.CallerRegistryFile) }

func (f *authFixture) writeRegistry() {
	data, err := json.Marshal(f.doc)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := fsutil.WriteFileAtomic(f.path(), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *authFixture) closeOnCleanup(c io.Closer) {
	f.t.Cleanup(func() {
		if err := c.Close(); err != nil {
			f.t.Errorf("close %T: %v", c, err)
		}
	})
}

func (f *authFixture) openAuth(cfg config.PublicGatewayConfig) (*Authenticator, error) {
	a, err := NewAuthenticator(f.dir, cfg, f.clock)
	if err == nil {
		f.closeOnCleanup(a)
	}
	return a, err
}

func (f *authFixture) openStore(cfg config.PublicGatewayConfig) (*ReplayStore, error) {
	s, err := OpenReplayStore(f.dir, cfg, f.clock)
	if err == nil {
		f.closeOnCleanup(s)
	}
	return s, err
}

func (f *authFixture) openRegistry(now func() time.Time) (*Registry, error) {
	r, err := NewRegistry(f.dir, f.cfg, now)
	if err == nil {
		f.closeOnCleanup(r)
	}
	return r, err
}

func requireReplay(t *testing.T) {
	t.Helper()
	if !replaySupported() {
		t.Skip("replay admission requires file locking and full directory durability")
	}
}

func (f *authFixture) auth() *Authenticator {
	f.t.Helper()
	requireReplay(f.t)
	a, err := f.openAuth(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func (f *fixture) request(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(body))
	r.Host = f.cfg.AllowedHosts[0]
	r.RemoteAddr = netip.AddrPortFrom(netip.IPv6Loopback(), 1).String()
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	r.Header.Set("Content-Type", "application/json")
	return r
}

// Construct the wire input independently, including the exact final byte.
func (f *authFixture) signed(n int, at time.Time, body string) *http.Request {
	r := f.request(body)
	stamp := at.UTC().Format("2006-01-02T15:04:05.000Z")
	nonce := fmt.Sprintf("%032x", n)
	id := f.doc.Callers[0].Keys[0].KeyID
	input := fmt.Sprintf("a2a-gateway-auth-v1\nPOST\n/rpc\n%s\n%s\n%s\n%s\nsha256:%x", f.cfg.GatewayID, id, stamp, nonce, sha256.Sum256([]byte(body)))
	r.Header.Set("X-A2A-Gateway-Key", id)
	r.Header.Set("X-A2A-Gateway-Timestamp", stamp)
	r.Header.Set("X-A2A-Gateway-Nonce", nonce)
	r.Header.Set("X-A2A-Gateway-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(f.signer, []byte(input))))
	return r
}

func TestAuthenticationBindingAndReplay(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	const body = " \ninvalid JSON\x00"
	request := func() *http.Request { return f.signed(1, f.now, body) }
	for name, mutate := range map[string]func(*http.Request){
		"method":          func(r *http.Request) { r.Method = "GET" },
		"path":            func(r *http.Request) { r.URL.Path += "/" },
		"escaped path":    func(r *http.Request) { r.URL.RawPath = "/%72pc" },
		"target":          func(r *http.Request) { r.RequestURI += "?" },
		"query":           func(r *http.Request) { r.URL.RawQuery = "a" },
		"empty query":     func(r *http.Request) { r.URL.ForceQuery = true },
		"body":            func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(strings.ToUpper(body))) },
		"declared length": func(r *http.Request) { r.ContentLength++ },
		"timestamp": func(r *http.Request) {
			r.Header.Set(HeaderTimestamp, f.now.Add(time.Millisecond).Format(timestampLayout))
		},
		"nonce":       func(r *http.Request) { r.Header.Set(HeaderNonce, fmt.Sprintf("%032x", 2)) },
		"unknown key": func(r *http.Request) { r.Header.Set(HeaderKey, "k2") },
		"wrong case":  func(r *http.Request) { r.Header.Set(HeaderKey, "K1") },
		"signature": func(r *http.Request) {
			r.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(make([]byte, 64)))
		},
		"encoding":           func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"ambiguous encoding": func(r *http.Request) { r.Header["Content-Encoding"] = []string{"identity", "identity"} },
		"transfer":           func(r *http.Request) { r.TransferEncoding = []string{"gzip"} },
		"trailer":            func(r *http.Request) { r.Trailer = http.Header{HeaderKey: nil} },
		"alternative":        func(r *http.Request) { r.Header.Set("Authorization", "invalid") },
		"extra":              func(r *http.Request) { r.Header.Set("X-A2A-Gateway-User", "invalid") },
		"media":              func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		t.Run(name, func(t *testing.T) {
			r := request()
			mutate(r)
			if result, err := a.Authenticate(r); err == nil || result != nil {
				t.Fatal("accepted modified request")
			}
		})
	}
	r := request()
	f.cfg.GatewayID += "x"
	if _, err := f.auth().Authenticate(r); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("wrong audience accepted")
	}
	f.cfg.GatewayID = a.gateway
	r = request()
	r.Header.Set("Content-Encoding", "identity")
	got, err := a.Authenticate(r)
	if err != nil || string(got.Body) != body || got.Caller.Principal != "gateway-caller:c1" || got.Caller.GatewayAgent != f.cfg.GatewayAgent || got.Caller.Revision != 1 {
		t.Fatalf("valid signed bytes refused: %v", err)
	}
	got.Caller.AllowedDestinations[0] = Destination{}
	*got.Caller.DefaultDestination = Destination{}
	next, err := a.Authenticate(f.signed(2, f.now, body))
	if err != nil || next.Caller.AllowedDestinations[0].Node == "" || next.Caller.DefaultDestination.Node == "" {
		t.Fatal("caller mutated the snapshot")
	}
	for _, verifier := range []*Authenticator{a, f.auth()} {
		if _, err := verifier.Authenticate(request()); !errors.Is(err, ErrReplay) {
			t.Fatalf("replay: %v", err)
		}
	}
}

func TestCheapHeaderRejection(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	for _, header := range []string{HeaderKey, HeaderTimestamp, HeaderNonce, HeaderSignature} {
		for name, mutation := range map[string]func(http.Header){
			"missing":    func(h http.Header) { h.Del(header) },
			"empty":      func(h http.Header) { h.Set(header, "") },
			"duplicate":  func(h http.Header) { h.Add(header, h.Get(header)) },
			"mixed case": func(h http.Header) { h[strings.ToLower(header)] = []string{h.Get(header)} },
			"joined":     func(h http.Header) { h.Set(header, h.Get(header)+","+h.Get(header)) },
			"oversized":  func(h http.Header) { h.Set(header, strings.Repeat("a", a.policy.maxHeaders+1)) },
			"space":      func(h http.Header) { h.Set(header, " "+h.Get(header)) },
		} {
			t.Run(header+"/"+name, func(t *testing.T) {
				r := f.signed(1, f.now, "a")
				mutation(r.Header)
				data := bytes.NewBufferString("a")
				r.Body = io.NopCloser(data)
				if _, err := a.Authenticate(r); err == nil || data.Len() != 1 {
					t.Fatal("malformed request reached body")
				}
			})
		}
	}
	stamp := f.now.Format(timestampLayout)
	for header, values := range map[string][]string{
		HeaderTimestamp: {stamp[:19] + "Z", stamp[:19] + ",000Z", stamp[:23] + "0Z", stamp[:23] + "+00:00", stamp[:23] + "z"},
		HeaderNonce:     {strings.Repeat("A", 32), strings.Repeat("a", 31), strings.Repeat("g", 32)},
		HeaderKey:       {"*", "a\nb", strings.Repeat("k", 65)},
		HeaderSignature: {strings.Repeat("!", 88), strings.Repeat("a", 88)},
	} {
		for _, value := range values {
			r := f.signed(1, f.now, "a")
			r.Header.Set(header, value)
			if _, ok := requestEvidence(r); ok {
				t.Errorf("accepted malformed %s", header)
			}
		}
	}
}

func TestAcceptHeaderBeforeBody(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	if _, ok := requestEvidence(f.signed(1, f.now, "a")); !ok {
		t.Fatal("absent Accept was rejected")
	}
	for _, value := range []string{
		"application/json",
		"APPLICATION/JSON",
		"application/json; charset=utf-8",
		"application/json;q=0.5",
		"application/*",
		"*/*",
		"*/*;charset=UTF-8",
		"text/html, application/json",
		"text/html; level=1, application/json; q=0.8",
	} {
		r := f.signed(1, f.now, "a")
		r.Header.Set("Accept", value)
		if _, ok := requestEvidence(r); !ok {
			t.Errorf("requestEvidence rejected Accept %q", value)
		}
	}
	for i, value := range []string{
		"text/html",
		"application/json;q=0",
		"*/*;q=0",
		"application/*;q=0",
		"application/json;q=0, */*",
		"application/json;q=2",
		"application/json;q=abc",
		"application/json;level=1",
		"application/json, ",
		"application",
		"*/json",
		"application/json; charset=iso-8859-1",
		"application/*;charset=iso-8859-1",
		"*/*;charset=iso-8859-1",
		"",
	} {
		r := f.signed(i+1, f.now, "a")
		r.Header.Set("Accept", value)
		data := bytes.NewBufferString("a")
		r.Body = io.NopCloser(data)
		if _, err := a.Authenticate(r); !errors.Is(err, ErrUnauthorized) || data.Len() != 1 {
			t.Errorf("Accept %q: err=%v remaining=%d", value, err, data.Len())
		}
	}
}

func TestAuthClockAndBodyBounds(t *testing.T) {
	f := newAuthFixture(t)
	f.cfg.Limits.MaxBodyBytes = 32
	f.cfg.Limits.MaxTextBytes = 32
	a := f.auth()
	for i, delta := range []time.Duration{-a.skew - time.Millisecond, -a.skew, a.skew, a.skew + time.Millisecond} {
		r := f.signed(i, f.now.Add(delta), strings.Repeat("a", 32))
		_, err := a.Authenticate(r)
		if (err == nil) != (i == 1 || i == 2) {
			t.Fatalf("skew %v: %v", delta, err)
		}
	}
	for _, length := range []int64{-1, 33} {
		r := f.signed(7, f.now, "a")
		data := bytes.NewBuffer(make([]byte, 128))
		r.Body = io.NopCloser(data)
		r.ContentLength = length
		_, err := a.Authenticate(r)
		want := 128
		if length < 0 {
			want -= 33
		}
		if !errors.Is(err, ErrBodyTooLarge) || data.Len() != want {
			t.Fatalf("length %d remaining %d: %v", length, data.Len(), err)
		}
	}
}

func TestConcurrentSignedReplay(t *testing.T) {
	f := newAuthFixture(t)
	verifiers := []*Authenticator{f.auth(), f.auth()}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		r := f.signed(1, f.now, "a")
		wg.Go(func() {
			<-start
			_, err := verifiers[i%2].Authenticate(r)
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrReplay) && !errors.Is(err, ErrReplayUnavailable) {
				t.Errorf("unexpected denial: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("admitted %d copies", accepted.Load())
	}
}

func TestGatewayClose(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	r, err := f.openRegistry(f.clock)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.openStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	dirs := []*os.File{a.replay.dirFile, s.dirFile}
	for _, c := range []io.Closer{a, r, s} {
		for range 2 {
			if err := c.Close(); err != nil {
				t.Fatalf("close %T: %v", c, err)
			}
		}
	}
	for _, dir := range dirs {
		if _, err := dir.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("replay directory still open: %v", err)
		}
	}
	for _, root := range []*os.Root{a.pinned.root, r.root.root, s.root} {
		if _, err := root.Stat("."); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("data root still open: %v", err)
		}
	}
	if got, err := a.Authenticate(f.signed(1, f.now, "a")); got != nil || !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("authenticate after close: %v", err)
	}
	for _, registry := range []*Registry{a.Registry, r} {
		if err := registry.Ready(); !errors.Is(err, ErrRegistryUnavailable) {
			t.Fatalf("ready after close: %v", err)
		}
		if _, err := registry.lookup("k1", f.now); !errors.Is(err, ErrRegistryUnavailable) {
			t.Fatalf("lookup after close: %v", err)
		}
		if err := registry.Reload(); !errors.Is(err, ErrRegistryUnavailable) {
			t.Fatalf("reload after close: %v", err)
		}
	}
	for _, store := range []*ReplayStore{a.replay, s} {
		if err := store.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1)); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("reserve after close: %v", err)
		}
	}
}
