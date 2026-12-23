package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/ids"
)

func authorityQueries() (*dx.StatusQuery, *dx.SnapshotQuery) {
	digest := func(pair string) string { return "sha256:" + strings.Repeat(pair, 32) }
	s := &dx.SnapshotQuery{V: 1, Type: dx.SnapshotQueryType, Domain: "example",
		ReceiverNode: "a", StatusNode: "b", Issuer: "hub", RuleID: "text",
		RosterSeq: 3, RosterDigest: digest("aa"),
		PolicySeq: 4, PolicyDigest: digest("bb"),
		Challenge: strings.Repeat("cd", 32), CreatedAt: ids.Now()}
	return &dx.StatusQuery{V: 1, Type: dx.StatusQueryType, Domain: s.Domain,
		ReceiverNode: s.ReceiverNode, StatusNode: s.StatusNode, Issuer: s.Issuer, RuleID: s.RuleID,
		RosterSeq: s.RosterSeq, RosterDigest: s.RosterDigest,
		PolicySeq: s.PolicySeq, PolicyDigest: s.PolicyDigest,
		Challenge: s.Challenge, CreatedAt: s.CreatedAt,
		ID: ids.UUIDv7(), RequestID: ids.UUIDv7(), CredentialDigest: digest("11"), ActionDigest: digest("22")}, s
}

type fakeStatusAuthority struct {
	kid, decision, fault string
	enabled              bool
	status               *dx.StatusResponse
	snapshot             *dx.SnapshotResponse
}

func (a *fakeStatusAuthority) alter(node, receiver, domain, kid, challenge *string) {
	switch a.fault {
	case "node":
		*node = "other"
	case "receiver":
		*receiver = "other"
	case "domain":
		*domain = "other"
	case "kid":
		*kid = "sha256:" + strings.Repeat("00", 16)
	case "binding":
		*challenge = strings.Repeat("ff", 32)
	}
}

func (a *fakeStatusAuthority) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	if a.fault == "error" {
		return nil, errors.New("private detail")
	}
	if a.fault == "nil" {
		return nil, nil
	}
	digest, err := q.Digest()
	r := &dx.StatusResponse{V: 1, Type: dx.StatusType, Domain: q.Domain,
		ReceiverNode: q.ReceiverNode, StatusNode: q.StatusNode, StatusKID: a.kid, Issuer: q.Issuer, RuleID: q.RuleID,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest,
		PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		Challenge: q.Challenge, RequestDigest: digest,
		ID: q.ID, CredentialDigest: q.CredentialDigest, RequestID: q.RequestID, ActionDigest: q.ActionDigest,
		RevocationSequence: 8, Decision: a.decision,
		IssuedAt: ids.Format(now), NotAfter: ids.Format(now.Add(dx.MaxStatusLifetime))}
	a.alter(&r.StatusNode, &r.ReceiverNode, &r.Domain, &r.StatusKID, &r.Challenge)
	a.status = r
	return r, err
}

func (a *fakeStatusAuthority) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	if a.fault == "error" {
		return nil, errors.New("private detail")
	}
	if a.fault == "nil" {
		return nil, nil
	}
	digest, err := q.Digest()
	c, _ := authorityQueries()
	r := &dx.SnapshotResponse{V: 1, Type: dx.SnapshotType, Domain: q.Domain,
		ReceiverNode: q.ReceiverNode, StatusNode: q.StatusNode, StatusKID: a.kid, Issuer: q.Issuer, RuleID: q.RuleID,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest,
		PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		Challenge: q.Challenge, RequestDigest: digest,
		RevocationSequence: 8, Complete: a.fault != "incomplete", RuleEnabled: a.enabled,
		ActiveCredentials: []dx.ActiveCredential{{ID: c.ID, CredentialDigest: c.CredentialDigest, RequestID: c.RequestID, ActionDigest: c.ActionDigest, NotAfter: ids.Format(now.Add(time.Minute))}},
		RevokedIDs:        []string{ids.UUIDv7()},
		RevokedKIDs:       []string{"sha256:" + strings.Repeat("ab", 16)},
		DisabledAgents:    []string{"worker"},
		IssuedAt:          ids.Format(now), NotAfter: ids.Format(now.Add(dx.MaxSnapshotLifetime))}
	a.alter(&r.StatusNode, &r.ReceiverNode, &r.Domain, &r.StatusKID, &r.Challenge)
	a.snapshot = r
	return r, err
}

func TestDelegationStatusExchange(t *testing.T) {
	a, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	f := &fakeStatusAuthority{kid: b.keys.KeyID()}
	b.delegationStatus = f
	pub := b.keys.Sign.Public().(ed25519.PublicKey)
	for _, decision := range []string{dx.DecisionActive, dx.DecisionRevoked, dx.DecisionUnknown} {
		f.decision = decision
		q, _ := authorityQueries()
		raw, r, err := a.fetchDelegationStatus(t.Context(), "b", q)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := dx.VerifyStatusResponse(raw, pub)
		if err != nil || verified.CheckBindings(q) != nil || !reflect.DeepEqual(verified, r) || r.Decision != decision {
			t.Fatal("status verification", err)
		}
		want, err := dx.SignStatusResponse(f.status, b.keys.Sign)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatal("status bytes changed", err)
		}
	}
}

func TestDelegationSnapshotExchange(t *testing.T) {
	a, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredBounded)
	f := &fakeStatusAuthority{kid: b.keys.KeyID()}
	b.delegationStatus = f
	for _, enabled := range []bool{true, false} {
		f.enabled = enabled
		_, q := authorityQueries()
		raw, r, err := a.fetchDelegationSnapshot(t.Context(), "b", q)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := dx.VerifySnapshotResponse(raw, b.keys.Sign.Public().(ed25519.PublicKey))
		if err != nil || verified.CheckBindings(q) != nil || !reflect.DeepEqual(verified, r) || !r.Complete || r.RuleEnabled != enabled {
			t.Fatal("snapshot verification", err)
		}
		want, err := dx.SignSnapshotResponse(f.snapshot, b.keys.Sign)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatal("snapshot bytes changed", err)
		}
	}
}

func TestDelegationStatusRefusals(t *testing.T) {
	for _, path := range []string{delegationStatusPath, delegationSnapshotPath} {
		t.Run(path, func(t *testing.T) {
			a, b := capabilityPair(t, nil)
			f := &fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive}
			q, s := authorityQueries()
			var query any = q
			if path == delegationSnapshotPath {
				query = s
			}
			body, err := json.Marshal(query)
			if err != nil {
				t.Fatal(err)
			}
			mux := b.peerMux()
			check := func(data []byte, status int, reason string) {
				t.Helper()
				req := httptest.NewRequest("POST", path, bytes.NewReader(data))
				header, _ := auth.SignRequest(a.keys, "POST", path, data, "b")
				req.Header.Set(auth.HeaderName, header)
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, req)
				if w.Code != status || w.Body.String() != reason+"\n" {
					t.Fatalf("fault %q: got %d %q", f.fault, w.Code, w.Body)
				}
			}
			b.delegationStatus = f
			check(body, 503, "delegation_unavailable")
			installProtection(t, b, dp.RequiredFresh)
			b.delegationStatus = nil
			check(body, 503, "delegation_unavailable")
			b.delegationStatus = f
			check([]byte("{"), 400, "bad_query")
			check(append([]byte(`{"extra":1,`), body[1:]...), 400, "bad_query")
			for _, id := range []string{`"a"`, `"b"`} {
				check(bytes.Replace(body, []byte(id), []byte(`"other"`), 1), 400, "bad_query")
			}
			for _, fault := range []string{"nil", "error"} {
				f.fault = fault
				check(body, 503, "delegation_unavailable")
			}
			for _, fault := range []string{"node", "receiver", "domain", "kid", "binding"} {
				f.fault = fault
				check(body, 503, "authority_invalid")
			}
			f.fault = "incomplete"
			f.decision = "invalid"
			check(body, 503, "authority_invalid")
		})
	}
}

func TestDelegationStatusClientErrors(t *testing.T) {
	a, _ := capabilityPair(t, nil)
	q, s := authorityQueries()
	var busy *busyError
	if _, _, err := a.fetchDelegationStatus(t.Context(), "b", q); !errors.As(err, &busy) {
		t.Fatal(err)
	}
	// A 503 starts peer-wide backoff, so exercise the second route independently.
	a, _ = capabilityPair(t, nil)
	if _, _, err := a.fetchDelegationSnapshot(t.Context(), "b", s); !errors.As(err, &busy) {
		t.Fatal(err)
	}
	a, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	f := &fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive}
	b.delegationStatus = f
	for _, tc := range []string{"nil", "unknown", "status", "receiver", "digest"} {
		peer := "b"
		q, s := authorityQueries()
		switch tc {
		case "nil":
			q, s = nil, nil
		case "unknown":
			peer = "unknown"
			q.StatusNode, s.StatusNode = peer, peer
		case "status":
			q.StatusNode, s.StatusNode = "other", "other"
		case "receiver":
			q.ReceiverNode, s.ReceiverNode = "other", "other"
		case "digest":
			q.Challenge, s.Challenge = "", ""
		}
		if raw, r, err := a.fetchDelegationStatus(t.Context(), peer, q); err == nil || raw != nil || r != nil {
			t.Fatal(tc)
		}
		if raw, r, err := a.fetchDelegationSnapshot(t.Context(), peer, s); err == nil || raw != nil || r != nil {
			t.Fatal(tc)
		}
	}
	if f.status != nil || f.snapshot != nil {
		t.Fatal("invalid query reached authority")
	}
}

func TestDelegationStatusClientRejectsSignedTransport(t *testing.T) {
	for _, want := range []string{"bad signature", "challenge does not match"} {
		t.Run(want, func(t *testing.T) {
			a, _ := capabilityPair(t, func(b *reachNode, srv *http.Server) {
				f := &fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive, fault: "binding"}
				srv.Handler = b.admit(func(w http.ResponseWriter, r *http.Request, peer string, body []byte, fields *auth.Fields) {
					var raw []byte
					var err error
					if r.URL.Path == delegationStatusPath {
						q, e := dx.ParseStatusQuery(body)
						if e != nil {
							t.Fatal(e)
						}
						resp, e := f.StatusResponse(r.Context(), q, time.Now())
						if e != nil {
							t.Fatal(e)
						}
						raw, err = dx.SignStatusResponse(resp, b.keys.Sign)
					} else {
						q, e := dx.ParseSnapshotQuery(body)
						if e != nil {
							t.Fatal(e)
						}
						resp, e := f.SnapshotResponse(r.Context(), q, time.Now())
						if e != nil {
							t.Fatal(e)
						}
						raw, err = dx.SignSnapshotResponse(resp, b.keys.Sign)
					}
					if err != nil {
						t.Fatal(err)
					}
					if want == "bad signature" {
						raw = bytes.Replace(raw, []byte(strings.Repeat("ff", 32)), []byte(strings.Repeat("cd", 32)), 1)
					}
					b.writeSigned(w, r, peer, fields.Nonce, raw)
				})
			})
			q, s := authorityQueries()
			if _, _, err := a.fetchDelegationStatus(t.Context(), "b", q); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatal(err)
			}
			if _, _, err := a.fetchDelegationSnapshot(t.Context(), "b", s); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatal(err)
			}
		})
	}
}

// This authority reuses both its response structs and snapshot backing array.
type recyclingAuthority struct {
	fakeStatusAuthority
	sharedStatus   dx.StatusResponse
	sharedSnapshot dx.SnapshotResponse
	entries        [1]dx.ActiveCredential
}

func (a *recyclingAuthority) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	r, err := a.fakeStatusAuthority.StatusResponse(ctx, q, now)
	a.sharedStatus = *r
	return &a.sharedStatus, err
}

func (a *recyclingAuthority) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	r, err := a.fakeStatusAuthority.SnapshotResponse(ctx, q, now)
	a.sharedSnapshot = *r
	a.entries[0] = r.ActiveCredentials[0]
	a.entries[0].ActionDigest = "sha256:" + q.Challenge
	a.sharedSnapshot.ActiveCredentials = a.entries[:]
	a.sharedSnapshot.DisabledAgents = nil
	return &a.sharedSnapshot, err
}

func TestDelegationStatusConcurrentCopies(t *testing.T) {
	a, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	f := &recyclingAuthority{fakeStatusAuthority: fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive, enabled: true}}
	b.delegationStatus = f
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			q, s := authorityQueries()
			s.Challenge = strings.Repeat(string(rune('1'+i)), 64)
			if _, _, err := a.fetchDelegationStatus(t.Context(), "b", q); err != nil {
				t.Error(err)
			}
			_, got, err := a.fetchDelegationSnapshot(t.Context(), "b", s)
			if err != nil || len(got.ActiveCredentials) != 1 || got.ActiveCredentials[0].ActionDigest != "sha256:"+s.Challenge {
				t.Errorf("incorrect snapshot for request %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if f.sharedStatus.Sig != "" || f.sharedSnapshot.Sig != "" || f.sharedSnapshot.DisabledAgents != nil {
		t.Fatal("signing mutated authority state")
	}
}

type waitingAuthority struct{ t *testing.T }

func (a waitingAuthority) wait(ctx context.Context) error {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 3*time.Second {
		a.t.Error("missing authority timeout")
		return errors.New("unbounded")
	}
	<-ctx.Done()
	return ctx.Err()
}
func (a waitingAuthority) StatusResponse(ctx context.Context, _ *dx.StatusQuery, _ time.Time) (*dx.StatusResponse, error) {
	return nil, a.wait(ctx)
}
func (a waitingAuthority) SnapshotResponse(ctx context.Context, _ *dx.SnapshotQuery, _ time.Time) (*dx.SnapshotResponse, error) {
	return nil, a.wait(ctx)
}

func TestDelegationStatusTimeout(t *testing.T) {
	for _, path := range []string{delegationStatusPath, delegationSnapshotPath} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			_, b := capabilityPair(t, nil)
			installProtection(t, b, dp.RequiredFresh)
			b.delegationStatus = waitingAuthority{t}
			q, s := authorityQueries()
			var query any = q
			handler := b.handleDelegationStatus
			if path == delegationSnapshotPath {
				query = s
				handler = b.handleDelegationSnapshot
			}
			body, err := json.Marshal(query)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			handler(w, httptest.NewRequest("POST", path, nil), "a", body, &auth.Fields{})
			if w.Code != 503 || w.Body.String() != "delegation_unavailable\n" {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

type blockedStatusAuthority struct {
	fakeStatusAuthority
	entered chan struct{}
	release chan struct{}
}

func (a *blockedStatusAuthority) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	close(a.entered)
	select {
	case <-a.release:
	case <-ctx.Done():
	}
	return nil, errors.New("unavailable")
}

func TestDelegationStatusCanceledWaiter(t *testing.T) {
	_, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	f := &blockedStatusAuthority{entered: make(chan struct{}), release: make(chan struct{})}
	b.delegationStatus = f
	q, s := authorityQueries()
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	check := func(ctx context.Context) {
		t.Helper()
		w := httptest.NewRecorder()
		b.handleDelegationSnapshot(w, httptest.NewRequestWithContext(ctx, "POST", delegationSnapshotPath, nil), "a", snap, &auth.Fields{})
		if w.Code != 503 || w.Body.String() != "delegation_unavailable\n" || f.snapshot != nil {
			t.Fatal("canceled request reached authority or returned wrong response", w.Code, w.Body.String())
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	check(canceled)
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.handleDelegationStatus(httptest.NewRecorder(), httptest.NewRequest("POST", delegationStatusPath, nil), "a", body, &auth.Fields{})
	}()
	defer func() { close(f.release); <-done }()
	select {
	case <-f.entered:
	case <-done:
		t.Fatal("first request skipped authority")
	}
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	start := time.Now()
	check(ctx)
	if ctx.Err() == nil || time.Since(start) > time.Second {
		t.Fatal("waiter did not return promptly on timeout")
	}
}

type slowAuthority struct {
	fakeStatusAuthority
	once sync.Once
}

func (a *slowAuthority) delay() {
	a.once.Do(func() { time.Sleep(4 * time.Second) })
}

func (a *slowAuthority) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	a.delay()
	return a.fakeStatusAuthority.StatusResponse(ctx, q, now)
}

func (a *slowAuthority) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	a.delay()
	return a.fakeStatusAuthority.SnapshotResponse(ctx, q, now)
}

func TestDelegationStatusUncooperativeAuthority(t *testing.T) {
	for _, path := range []string{delegationStatusPath, delegationSnapshotPath} {
		t.Run(path, func(t *testing.T) {
			_, b := capabilityPair(t, nil)
			installProtection(t, b, dp.RequiredFresh)
			b.delegationStatus = &slowAuthority{fakeStatusAuthority: fakeStatusAuthority{
				kid: b.keys.KeyID(), decision: dx.DecisionActive, enabled: true,
			}}
			synctest.Test(t, func(t *testing.T) {
				q, s := authorityQueries()
				var query any = q
				handler := b.handleDelegationStatus
				if path == delegationSnapshotPath {
					query, handler = s, b.handleDelegationSnapshot
				}
				body, err := json.Marshal(query)
				if err != nil {
					t.Fatal(err)
				}
				request := func() *httptest.ResponseRecorder {
					w := httptest.NewRecorder()
					handler(w, httptest.NewRequest("POST", path, nil), "a", body, &auth.Fields{})
					return w
				}
				start := time.Now()
				w := request()
				if w.Code != 503 || w.Body.String() != "delegation_unavailable\n" || time.Since(start) != 3*time.Second {
					t.Fatal(time.Since(start), w.Code, w.Body.String())
				}
				if len(b.authoritySem) != 1 {
					t.Fatal("released semaphore while authority still running")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if w := request(); w.Code != 200 {
					t.Fatal(w.Code, w.Body.String())
				}
			})
		})
	}
}
