package vaultpickup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

const canary = "canary-password-9f3a"

type fixture struct {
	holderPub  ed25519.PublicKey
	holderPriv ed25519.PrivateKey
	reqPub     ed25519.PublicKey
	reqPriv    ed25519.PrivateKey
	srv        *Server
	audit      []map[string]any
	auditMu    *sync.Mutex
}

func newFixture(t *testing.T, consumeDir string) *fixture {
	t.Helper()
	f := &fixture{auditMu: &sync.Mutex{}}
	hp, hs, _ := ed25519.GenerateKey(rand.Reader)
	rp, rs, _ := ed25519.GenerateKey(rand.Reader)
	f.holderPub, f.holderPriv, f.reqPub, f.reqPriv = hp, hs, rp, rs
	f.srv = newServerFor(t, f, consumeDir)
	return f
}

// newServerFor builds a fresh vault server using f's keys and audit sink, so a
// restart test can keep the same identities while dropping in-memory challenges.
func newServerFor(t *testing.T, f *fixture, consumeDir string) *Server {
	t.Helper()
	s, err := NewServer(Options{
		Aud: "vault-test", ConsumeDir: consumeDir,
		Authority: Authority{
			HolderKey: func(holder string) (ed25519.PublicKey, bool) {
				return f.holderPub, holder == "holder"
			},
			RequesterKey: func(node string) (ed25519.PublicKey, bool) {
				return f.reqPub, node == "nuc10"
			},
			GrantCheck: func(access.ExportTicket, time.Time) string { return "" },
			ReadDataset: func(dataset string) ([]byte, bool) {
				if dataset != "nuc10-zs-login" {
					return nil, false
				}
				return []byte(canary), true
			},
		},
		Audit: func(ev map[string]any) {
			f.auditMu.Lock()
			f.audit = append(f.audit, ev)
			f.auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) ticket(t *testing.T) access.ExportTicket {
	t.Helper()
	now := time.Now().UTC()
	tk := access.ExportTicket{
		ExportID: ids.UUIDv7(), RequestID: ids.UUIDv7(), GrantID: ids.UUIDv7(),
		Holder: "holder", Requester: access.Principal{Node: "nuc10"},
		Dataset: "nuc10-zs-login", ScopeHash: "sha256:" + strings.Repeat("ab", 32),
		Size: 0, ContentType: "text/plain; charset=utf-8",
		GrantNotAfter: ids.Format(now.Add(time.Hour)),
		IssuedAt:      ids.Format(now),
		ExpiresAt:     ids.Format(now.Add(10 * time.Minute)),
		Aud:           "vault-test", KID: identity.Fingerprint(f.holderPub), Nonce: "nonce-1",
	}
	if err := tk.Sign(f.holderPriv); err != nil {
		t.Fatal(err)
	}
	return tk
}

func pinOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(srv.Certificate().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (f *fixture) client(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := NewClient(srv.URL, "nuc10", f.reqPriv, pinOf(t, srv), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func asPickupError(t *testing.T, err error) *PickupError {
	t.Helper()
	var pe *PickupError
	if !errors.As(err, &pe) {
		t.Fatalf("error = %v (%T), want *PickupError", err, err)
	}
	return pe
}

func TestPickupHappyPathDigestAndNoContentInAudit(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	tk := f.ticket(t)
	dest := filepath.Join(t.TempDir(), "secret.txt")
	digest, n, err := c.Fetch(context.Background(), tk, dest)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(canary)) {
		t.Fatalf("size %d, want %d", n, len(canary))
	}
	if digest != "sha256:"+hex.EncodeToString(sha256Sum([]byte(canary))) {
		t.Fatalf("digest %s", digest)
	}
	raw, err := os.ReadFile(dest)
	if err != nil || string(raw) != canary {
		t.Fatalf("downloaded %q err=%v", raw, err)
	}
	canaryHash := hex.EncodeToString(sha256Sum([]byte(canary)))
	for _, ev := range f.audit {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), canary) {
			t.Fatalf("audit contains dataset content: %s", b)
		}
		if strings.Contains(string(b), canaryHash) {
			t.Fatalf("audit contains the low-entropy content digest: %s", b)
		}
	}
	// The consume record is durable on disk and holds metadata only.
	cr, err := os.ReadFile(filepath.Join(consume, tk.ExportID+".json"))
	if err != nil {
		t.Fatalf("consume record missing: %v", err)
	}
	if strings.Contains(string(cr), canary) {
		t.Fatal("consume record contains dataset content")
	}
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func TestPickupReplayRefusedAndSurvivesRestart(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	tk := f.ticket(t)
	dest1 := filepath.Join(t.TempDir(), "one.txt")
	if _, _, err := c.Fetch(context.Background(), tk, dest1); err != nil {
		t.Fatal(err)
	}
	dest2 := filepath.Join(t.TempDir(), "two.txt")
	_, _, err := c.Fetch(context.Background(), tk, dest2)
	if pe := asPickupError(t, err); pe.Code != "export_consumed" {
		t.Fatalf("second pickup code=%q, want export_consumed", pe.Code)
	}
	if _, err := os.Stat(dest2); !os.IsNotExist(err) {
		t.Fatalf("replay left a file: %v", err)
	}
	// A fresh server on the same consume directory (simulating restart) must still
	// refuse the consumed export id. Same keys/audience, fresh in-memory challenges.
	srv.Close()
	f.srv = newServerFor(t, f, consume)
	srv2 := httptest.NewTLSServer(f.srv.Handler())
	defer srv2.Close()
	c2 := f.client(t, srv2)
	dest3 := filepath.Join(t.TempDir(), "three.txt")
	_, _, err = c2.Fetch(context.Background(), tk, dest3)
	if pe := asPickupError(t, err); pe.Code != "export_consumed" {
		t.Fatalf("after restart code=%q, want export_consumed", pe.Code)
	}
}

func TestPickupWrongAudienceAndTamperedTicket(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)

	tk := f.ticket(t)
	tk.Aud = "another-vault"
	if err := tk.Sign(f.holderPriv); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.Fetch(context.Background(), tk, filepath.Join(t.TempDir(), "a"))
	if pe := asPickupError(t, err); pe.Code != "audience_mismatch" {
		t.Fatalf("audience code=%q", pe.Code)
	}

	tk2 := f.ticket(t)
	tk2.Dataset = "other-dataset" // signature no longer covers the document
	_, _, err = c.Fetch(context.Background(), tk2, filepath.Join(t.TempDir(), "b"))
	if pe := asPickupError(t, err); pe.Code != "holder_signature_invalid" {
		t.Fatalf("tamper code=%q", pe.Code)
	}
	if entries, _ := os.ReadDir(consume); len(entries) != 0 {
		t.Fatalf("refused pickups consumed exports: %v", entries)
	}
}

func TestPickupWrongRequesterKeyAndRevokedGrant(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()

	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = otherPub
	bad, err := NewClient(srv.URL, "nuc10", otherPriv, pinOf(t, srv), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tk := f.ticket(t)
	_, _, err = bad.Fetch(context.Background(), tk, filepath.Join(t.TempDir(), "x"))
	if pe := asPickupError(t, err); pe.Code != "requester_signature_invalid" {
		t.Fatalf("wrong requester code=%q", pe.Code)
	}

	// Revoked grant: authority refuses before consume; the ticket stays unused and
	// no bytes are read.
	revoked := &fixture{}
	hp, hs, _ := ed25519.GenerateKey(rand.Reader)
	rp, rs, _ := ed25519.GenerateKey(rand.Reader)
	revoked.holderPub, revoked.holderPriv, revoked.reqPub, revoked.reqPriv = hp, hs, rp, rs
	revoked.auditMu = &sync.Mutex{}
	readCalled := false
	srv2, err := NewServer(Options{
		Aud: "vault-test", ConsumeDir: t.TempDir(),
		Authority: Authority{
			HolderKey:    func(string) (ed25519.PublicKey, bool) { return hp, true },
			RequesterKey: func(string) (ed25519.PublicKey, bool) { return rp, true },
			GrantCheck:   func(access.ExportTicket, time.Time) string { return "grant_revoked" },
			ReadDataset:  func(string) ([]byte, bool) { readCalled = true; return []byte(canary), true },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv2.Handler())
	defer ts.Close()
	revoked.srv = srv2
	rc := revoked.client(t, ts)
	tkr := revoked.ticket(t)
	_, _, err = rc.Fetch(context.Background(), tkr, filepath.Join(t.TempDir(), "y"))
	if pe := asPickupError(t, err); pe.Code != "grant_revoked" {
		t.Fatalf("revoked code=%q", pe.Code)
	}
	if readCalled {
		t.Fatal("ReadDataset called for a revoked grant")
	}
}

func TestPickupFakeVaultRejectedByPin(t *testing.T) {
	f := newFixture(t, t.TempDir())
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	// A client that pins a different SPKI must reject this server at the TLS
	// handshake, before the vault handler can see the ticket.
	wrongPin := "sha256:" + strings.Repeat("00", 32)
	c, err := NewClient(srv.URL, "nuc10", f.reqPriv, wrongPin, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tk := f.ticket(t)
	dest := filepath.Join(t.TempDir(), "z")
	_, _, err = c.Fetch(context.Background(), tk, dest)
	if err == nil {
		t.Fatal("client accepted a vault with the wrong SPKI")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("fake vault left a destination file: %v", statErr)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 0 {
		t.Fatalf("rejected vault left partial files: %v", entries)
	}
}

func TestPickupRejectsHolderKeyIDMismatch(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	tk := f.ticket(t)
	tk.KID = "sha256:" + strings.Repeat("00", 16)
	if err := tk.Sign(f.holderPriv); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.Fetch(context.Background(), tk, filepath.Join(t.TempDir(), "kid"))
	if pe := asPickupError(t, err); pe.Code != "holder_key_id_mismatch" {
		t.Fatalf("kid mismatch code=%q, want holder_key_id_mismatch", pe.Code)
	}
	if entries, _ := os.ReadDir(consume); len(entries) != 0 {
		t.Fatalf("kid-mismatched ticket consumed export: %v", entries)
	}
}

func TestPickupRejectsAgentBoundTicket(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	tk := f.ticket(t)
	tk.Requester.Agent = "treasurer"
	if err := tk.Sign(f.holderPriv); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.Fetch(context.Background(), tk, filepath.Join(t.TempDir(), "agent"))
	if pe := asPickupError(t, err); pe.Code != "agent_binding_unsupported" {
		t.Fatalf("agent-bound code=%q, want agent_binding_unsupported", pe.Code)
	}
	if entries, _ := os.ReadDir(consume); len(entries) != 0 {
		t.Fatalf("agent-bound ticket consumed export: %v", entries)
	}
}

func TestPickupRejectsExpiredTicket(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	now := time.Now().UTC()
	tk := f.ticket(t)
	tk.IssuedAt = ids.Format(now.Add(-30 * time.Minute))
	tk.ExpiresAt = ids.Format(now.Add(-20 * time.Minute))
	if err := tk.Sign(f.holderPriv); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.Fetch(context.Background(), tk, filepath.Join(t.TempDir(), "expired"))
	if pe := asPickupError(t, err); pe.Code != "ticket_expired" {
		t.Fatalf("expired code=%q, want ticket_expired", pe.Code)
	}
	if entries, _ := os.ReadDir(consume); len(entries) != 0 {
		t.Fatalf("expired ticket consumed export: %v", entries)
	}
}

func TestPickupChallengeIsSingleUse(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	hc := srv.Client()
	tk := f.ticket(t)

	chBody, _ := json.Marshal(challengeRequest{ExportID: tk.ExportID, RequesterNode: "nuc10"})
	resp, err := hc.Post(srv.URL+"/v1/challenge", "application/json", strings.NewReader(string(chBody)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge status=%d", resp.StatusCode)
	}
	var cr challengeResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(f.reqPriv, ProofBytes(tk.ExportID, tk.Nonce, cr.Challenge, tk.HolderSig)))
	body, _ := json.Marshal(pickupRequest{Ticket: tk, Challenge: cr.Challenge, RequesterSig: sig})
	post := func() *http.Response {
		r, err := hc.Post(srv.URL+"/v1/pickup", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := post()
	_, _ = io.Copy(io.Discard, first.Body)
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first pickup status=%d", first.StatusCode)
	}
	second := post()
	defer second.Body.Close()
	if second.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed challenge status=%d, want 403", second.StatusCode)
	}
	var er apiError
	if err := json.NewDecoder(second.Body).Decode(&er); err != nil {
		t.Fatal(err)
	}
	if er.Error.Code != "challenge_invalid" {
		t.Fatalf("replayed challenge code=%q, want challenge_invalid", er.Error.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPickupDigestMismatchDeletesPartialFile(t *testing.T) {
	f := newFixture(t, t.TempDir())
	var tk access.ExportTicket
	c := &Client{
		BaseURL: "https://vault.test", RequesterNode: "nuc10", Key: f.reqPriv,
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/v1/challenge") {
				raw, _ := json.Marshal(challengeResponse{Challenge: "ch", ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)})
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(string(raw))), Request: r}, nil
			}
			bad := "sha256:" + strings.Repeat("00", 32)
			h := http.Header{}
			h.Set("X-A2A-Export-Id", tk.ExportID)
			h.Set("X-A2A-Export-Size", "6")
			h.Set("X-A2A-Export-Sha256", bad)
			h.Set("Content-Type", "text/plain")
			return &http.Response{StatusCode: 200, Header: h,
				Body: io.NopCloser(strings.NewReader("secret")), Request: r}, nil
		})},
	}
	tk = f.ticket(t)
	dest := filepath.Join(t.TempDir(), "bad.txt")
	_, _, err := c.Fetch(context.Background(), tk, dest)
	if pe := asPickupError(t, err); pe.Code != "digest_mismatch" {
		t.Fatalf("digest mismatch code=%q, want digest_mismatch", pe.Code)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 0 {
		t.Fatalf("digest mismatch left partial files: %v", entries)
	}
}

func TestPickupConcurrentExactlyOneWinner(t *testing.T) {
	consume := t.TempDir()
	f := newFixture(t, consume)
	srv := httptest.NewTLSServer(f.srv.Handler())
	defer srv.Close()
	c := f.client(t, srv)
	tk := f.ticket(t)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			dest := filepath.Join(t.TempDir(), "c.txt")
			_, _, err := c.Fetch(context.Background(), tk, dest)
			errs <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	ok, consumed := 0, 0
	for err := range errs {
		if err == nil {
			ok++
			continue
		}
		pe := asPickupError(t, err)
		if pe.Code == "export_consumed" {
			consumed++
		} else {
			t.Fatalf("unexpected error: %v", pe)
		}
	}
	if ok != 1 || consumed != 3 {
		t.Fatalf("winners=%d consumed=%d, want 1/3", ok, consumed)
	}
}
