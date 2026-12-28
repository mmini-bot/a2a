package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	client "github.com/mmini-bot/a2a/internal/delegationissuanceclient"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func verifyIssuerRefusal(t *testing.T, b *reachNode, rec *httptest.ResponseRecorder, method, path, peer, nonce, domain, digest string) *dx.DelegationError {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	lookup := func(id string) (string, bool) {
		rn, ok := b.rosterNode(id)
		if !ok {
			return "", false
		}
		return rn.SignKey, true
	}
	if err := auth.VerifyResponse(rec.Header().Get(auth.HeaderName), method, path, rec.Body.Bytes(), peer, b.cfg.NodeID, nonce, lookup); err != nil {
		t.Fatalf("403 response signature: %v", err)
	}
	e, err := dx.ParseDelegationError(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("delegation.error parse: %v", err)
	}
	if e.Code != dx.ErrorCodeRevoked || e.Retryable || e.Domain != domain || e.From != b.cfg.NodeID || e.To != peer || e.RequestDigest != digest {
		t.Fatalf("delegation.error = %+v", e)
	}
	return e
}

func issuanceJournal(t *testing.T, b *reachNode) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(b.dataDir, "state", "delegation-issuance", "issuance.journal"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

func challengeRecorder(t *testing.T, b *reachNode, q dx.IssueQuery) *httptest.ResponseRecorder {
	t.Helper()
	body, err := jsonMarshal(q)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), q.Action.SubjectNode, body, &auth.Fields{})
	return w
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func TestChallengeRefusalSignedWithoutChallenge(t *testing.T) {
	for _, tc := range []struct {
		name string
		kill func(t *testing.T, q dx.IssueQuery, status *ds.Store)
	}{
		{"rule disabled", func(t *testing.T, _ dx.IssueQuery, status *ds.Store) {
			if err := status.SetRuleEnabled(false); err != nil {
				t.Fatal(err)
			}
		}},
		{"kid revoked", func(t *testing.T, q dx.IssueQuery, status *ds.Store) {
			if err := status.RevokeKID(q.CallerKID); err != nil {
				t.Fatal(err)
			}
		}},
		{"agent disabled", func(t *testing.T, q dx.IssueQuery, status *ds.Store) {
			if err := status.DisableAgent(q.Action.SubjectAgent); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, b, _, status := issuePair(t, dp.RequiredFresh, false)
			q := issueChallengeQuery(t, b.delegationPolicy)
			qd, err := q.Digest()
			if err != nil {
				t.Fatal(err)
			}
			tc.kill(t, q, status)
			w := challengeRecorder(t, b, q)
			verifyIssuerRefusal(t, b, w, "POST", delegationIssueChallengePath, q.Action.SubjectNode, "", q.Domain, qd)
			if journal := issuanceJournal(t, b); journal != "" {
				t.Fatalf("challenge recorded on refusal: %s", journal)
			}
			if n, err := status.RecordCount(); err != nil || n != 0 {
				t.Fatalf("status records = %d, %v", n, err)
			}
		})
	}
}

func TestIssueRefusalSignedAndChallengeUnusable(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	req, body := signedIssue(t, b, caller)
	digest, err := req.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rule := b.delegationPolicy.Rules[0]
	if err := status.DisableAgent(rule.SubjectAgent); err != nil {
		t.Fatal(err)
	}
	w := issuePost(b, "a", body)
	verifyIssuerRefusal(t, b, w, "POST", delegationIssuePath, "a", "", b.delegationPolicy.Domain, digest)
	firstBody := bytes.Clone(w.Body.Bytes())
	// The refusal is durable and re-served byte for byte on retry.
	w2 := issuePost(b, "a", body)
	if w2.Code != http.StatusForbidden || !bytes.Equal(w2.Body.Bytes(), firstBody) {
		t.Fatalf("replayed refusal = %d %q", w2.Code, w2.Body.String())
	}
	ch, _ := dx.ParseIssueChallenge(req.Challenge)
	if err := b.delegationIssuance.ConsumeChallenge(ch.Challenge, ch.RequestID, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("refused challenge consume = %v", err)
	}
	if _, _, err := delegationissuance.Issue(b.delegationIssuance, req, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("refused challenge issue = %v", err)
	}
	rec, err := b.delegationIssuance.LookupRefusal(ch.RequestID)
	if err != nil || rec == nil || rec.Cause != ds.CauseAgentDisabled || rec.RequestDigest != digest {
		t.Fatalf("refusal record = %+v, %v", rec, err)
	}
	// A signed request with another digest for the same request id is 400.
	alt := *req
	alt.CreatedAt = ids.Format(time.Now().UTC().Add(time.Millisecond))
	altRaw, err := dx.SignIssueRequest(&alt, caller)
	if err != nil {
		t.Fatal(err)
	}
	if altRaw == nil {
		t.Fatal("missing alt request")
	}
	if w := issuePost(b, "a", altRaw); w.Code != http.StatusBadRequest {
		t.Fatalf("other request digest = %d: %s", w.Code, w.Body.String())
	}
}

func TestEligibilityOrderOnStaleOrOutsideWithDisabledRule(t *testing.T) {
	for _, condition := range []string{"stale_heads", "outside_validity"} {
		for _, stage := range []string{"challenge", "issue"} {
			t.Run(condition+"/"+stage, func(t *testing.T) {
				b, caller, status := issueNode(t, dp.RequiredFresh, false)
				q := issueChallengeQuery(t, b.delegationPolicy)
				var req *dx.IssueRequest
				var raw []byte
				if stage == "issue" {
					req, raw = signedIssue(t, b, caller)
				}
				if err := status.SetRuleEnabled(false); err != nil {
					t.Fatal(err)
				}
				p := b.delegationPolicy
				if condition == "stale_heads" {
					pd, derr := p.Digest()
					if derr != nil {
						t.Fatal(derr)
					}
					h := ds.Heads{RosterSeq: p.RosterSeq + 1, RosterDigest: "sha256:" + strings.Repeat("aa", 32), PolicySeq: p.Seq, PolicyDigest: pd}
					if err := status.SetHeads(h); err != nil {
						t.Fatal(err)
					}
				} else {
					p.IssuedAt = ids.Format(time.Now().UTC().Add(time.Minute))
				}
				var w *httptest.ResponseRecorder
				if stage == "challenge" {
					w = challengeRecorder(t, b, q)
				} else {
					w = issuePost(b, "a", raw)
				}
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want unsigned 503: %s", w.Code, w.Body.String())
				}
				if h := w.Header().Get(auth.HeaderName); h != "" {
					t.Fatalf("503 carried a response signature: %q", h)
				}
				if strings.Contains(w.Body.String(), "delegation.error") {
					t.Fatalf("503 carried signed refusal body: %s", w.Body.String())
				}
				if journal := issuanceJournal(t, b); strings.Contains(journal, `"kind":"refused"`) {
					t.Fatalf("refusal persisted despite stale/outside precedence: %s", journal)
				}
				if stage == "issue" {
					ch, _ := dx.ParseIssueChallenge(req.Challenge)
					if rec, err := b.delegationIssuance.LookupRefusal(ch.RequestID); err != nil || rec != nil {
						t.Fatalf("refusal entry present: %+v %v", rec, err)
					}
				}
			})
		}
	}
}

func TestPersistedRefusalRestartReplayAndErrConsumed(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	req, raw := signedIssue(t, b, caller)
	ch, _ := dx.ParseIssueChallenge(req.Challenge)
	digest, _ := req.Digest()
	if err := status.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	w := issuePost(b, "a", raw)
	verifyIssuerRefusal(t, b, w, "POST", delegationIssuePath, "a", "", b.delegationPolicy.Domain, digest)
	body := bytes.Clone(w.Body.Bytes())
	// Restart the issuer store.
	dir := filepath.Join(b.dataDir, "state", "delegation-issuance")
	cp := filepath.Join(b.dataDir, "protected", "delegation-issuance.head")
	if err := b.delegationIssuance.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := delegationissuance.OpenStore(dir, cp, b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	b.delegationIssuance = reopened
	w = issuePost(b, "a", raw)
	if w.Code != http.StatusForbidden || !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("after restart = %d %q, want same 403 %q", w.Code, w.Body.String(), string(body))
	}
	verifyIssuerRefusal(t, b, w, "POST", delegationIssuePath, "a", "", b.delegationPolicy.Domain, digest)
	if _, _, err := delegationissuance.Issue(reopened, req, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("Issue after restart = %v, want ErrConsumed", err)
	}
	if err := reopened.ConsumeChallenge(ch.Challenge, ch.RequestID, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("ConsumeChallenge after restart = %v", err)
	}
	if _, _, err := reopened.RecordIssuance(ch.RequestID, digest, ch.Challenge, ch.ActionDigest, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("RecordIssuance after restart = %v", err)
	}
}

func TestRefuseChallengeSyncFailure503AndSenderUnknown(t *testing.T) {
	t.Run("handler 503 unsigned and entry survives", func(t *testing.T) {
		b, caller, status := issueNode(t, dp.RequiredFresh, false)
		req, raw := signedIssue(t, b, caller)
		ch, _ := dx.ParseIssueChallenge(req.Challenge)
		if err := status.SetRuleEnabled(false); err != nil {
			t.Fatal(err)
		}
		restore := fsutil.InjectFileSyncFailure(filepath.Join(b.dataDir, "protected"), errors.New("refusal sync failure"))
		w := issuePost(b, "a", raw)
		restore()
		if w.Code != http.StatusServiceUnavailable || w.Header().Get(auth.HeaderName) != "" || !strings.Contains(w.Body.String(), "verification_unavailable") {
			t.Fatalf("sync failure response = %d header=%q body=%q", w.Code, w.Header().Get(auth.HeaderName), w.Body.String())
		}
		if err := b.delegationIssuance.ConsumeChallenge(ch.Challenge, ch.RequestID, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
			t.Fatalf("surviving refusal challenge = %v", err)
		}
		rec, err := b.delegationIssuance.LookupRefusal(ch.RequestID)
		if err != nil || rec == nil || rec.Cause != ds.CauseRuleDisabled {
			t.Fatalf("surviving refusal = %+v, %v", rec, err)
		}
	})
	t.Run("sender classifies unknown", func(t *testing.T) {
		a, b, caller, status := issuePair(t, dp.RequiredFresh, false)
		p := b.delegationPolicy
		r := &p.Rules[0]
		now := time.Now().UTC()
		action := issueChallengeQuery(t, p).Action
		q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), now)
		if err != nil {
			t.Fatal(err)
		}
		issuerKey := issueSigningKey(t, b).Public().(ed25519.PublicKey)
		transport := a.issueTransport("b")
		var restore func()
		call := func(ctx context.Context, path string, body []byte) ([]byte, error) {
			if path == delegationIssueChallengePath {
				raw, err := transport(ctx, path, body)
				if err == nil {
					if serr := status.SetRuleEnabled(false); serr != nil {
						t.Errorf("disable status rule: %v", serr)
					}
				}
				return raw, err
			}
			if path == delegationIssuePath {
				restore = fsutil.InjectFileSyncFailure(filepath.Join(b.dataDir, "protected"), errors.New("refusal sync failure"))
			}
			raw, err := transport(ctx, path, body)
			if restore != nil {
				restore()
				restore = nil
			}
			return raw, err
		}
		res, err := client.Issue(t.Context(), q, p, r, caller, issuerKey, func() time.Time { return time.Now().UTC() }, call)
		if res != nil || err == nil || errors.Is(err, client.ErrRefused) || !errors.Is(err, client.ErrOutcomeUnknown) || client.Classify(err) != "issuance_outcome_unknown" {
			t.Fatalf("result=%v err=%v class=%q", res, err, client.Classify(err))
		}
		if restore != nil {
			restore()
		}
	})
}

func TestConcurrentIssueRequestsOneOutcome(t *testing.T) {
	t.Run("eligible", func(t *testing.T) {
		b, caller, status := issueNode(t, dp.RequiredFresh, false)
		req, body := signedIssue(t, b, caller)
		results := make([]*httptest.ResponseRecorder, 8)
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = issuePost(b, "a", body)
			}(i)
		}
		wg.Wait()
		first := results[0]
		if first.Code != http.StatusOK {
			t.Fatalf("first = %d %s", first.Code, first.Body.String())
		}
		issuerPub := issueSigningKey(t, b).Public().(ed25519.PublicKey)
		firstResp, err := dx.VerifyIssueResponse(first.Body.Bytes(), issuerPub)
		if err != nil {
			t.Fatalf("first response verify: %v", err)
		}
		for _, w := range results[1:] {
			if w.Code != first.Code {
				t.Fatalf("concurrent outcome status %d, want %d", w.Code, first.Code)
			}
			resp, err := dx.VerifyIssueResponse(w.Body.Bytes(), issuerPub)
			if err != nil {
				t.Fatalf("concurrent response verify: %v", err)
			}
			if !bytes.Equal(resp.Credential, firstResp.Credential) || resp.RequestDigest != firstResp.RequestDigest || resp.Challenge != firstResp.Challenge {
				t.Fatalf("concurrent outcomes differ: %+v vs %+v", resp, firstResp)
			}
		}
		if n, err := status.RecordCount(); err != nil || n != 1 {
			t.Fatalf("status records = %d, %v", n, err)
		}
		if got := strings.Count(issuanceJournal(t, b), `"kind":"issuance"`); got != 1 {
			t.Fatalf("issuance entries = %d", got)
		}
		_ = req
	})
	t.Run("refused", func(t *testing.T) {
		b, caller, status := issueNode(t, dp.RequiredFresh, false)
		_, body := signedIssue(t, b, caller)
		if err := status.SetRuleEnabled(false); err != nil {
			t.Fatal(err)
		}
		results := make([]*httptest.ResponseRecorder, 8)
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = issuePost(b, "a", body)
			}(i)
		}
		wg.Wait()
		first := results[0]
		if first.Code != http.StatusForbidden {
			t.Fatalf("first = %d %s", first.Code, first.Body.String())
		}
		for _, w := range results[1:] {
			if w.Code != first.Code || !bytes.Equal(w.Body.Bytes(), first.Body.Bytes()) {
				t.Fatalf("concurrent refusal outcomes differ: %d %s", w.Code, w.Body.String())
			}
		}
		if got := strings.Count(issuanceJournal(t, b), `"kind":"refused"`); got != 1 {
			t.Fatalf("refused entries = %d", got)
		}
		if n, err := status.RecordCount(); err != nil || n != 0 {
			t.Fatalf("status records = %d, %v", n, err)
		}
	})
}

func TestSenderUnsigned403Classification(t *testing.T) {
	for _, stage := range []string{"challenge", "issue"} {
		t.Run(stage, func(t *testing.T) {
			a, b, caller, _ := issuePair(t, dp.RequiredFresh, false)
			p := b.delegationPolicy
			r := &p.Rules[0]
			now := time.Now().UTC()
			action := issueChallengeQuery(t, p).Action
			q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), now)
			if err != nil {
				t.Fatal(err)
			}
			pb, ok := a.peer("b")
			if !ok {
				t.Fatal("missing peer")
			}
			a.mu.Lock()
			orig := pb.client.Transport
			pb.client = &http.Client{Transport: relayRoundTrip(func(req *http.Request) (*http.Response, error) {
				if stage == "challenge" && req.URL.Path == delegationIssueChallengePath ||
					stage == "issue" && req.URL.Path == delegationIssuePath {
					return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{},
						Body: io.NopCloser(strings.NewReader("unsigned forbidden")), Request: req}, nil
				}
				return orig.RoundTrip(req)
			})}
			a.mu.Unlock()
			res, err := a.issueDelegationCredentialClock(t.Context(), "b", q, caller, func() time.Time { return time.Now().UTC() })
			if res != nil || err == nil || errors.Is(err, client.ErrRefused) {
				t.Fatalf("res=%v err=%v", res, err)
			}
			wantClass := "not_sent"
			if stage == "issue" {
				wantClass = "issuance_outcome_unknown"
			}
			if client.Classify(err) != wantClass {
				t.Fatalf("class=%q err=%v want %s", client.Classify(err), err, wantClass)
			}
		})
	}
}

func TestIssuanceTimingAcceptance(t *testing.T) {
	t.Run("issuer ahead 800ms waits", func(t *testing.T) {
		a, b, caller, _ := issuePair(t, dp.RequiredFresh, false)
		p := b.delegationPolicy
		r := &p.Rules[0]
		skew := 800 * time.Millisecond
		now := time.Now().UTC().Add(-skew)
		action := issueChallengeQuery(t, p).Action
		q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), now)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		res, err := a.issueDelegationCredentialClock(t.Context(), "b", q, caller, func() time.Time { return time.Now().UTC().Add(-skew) })
		elapsed := time.Since(started)
		if err != nil || res == nil {
			t.Fatalf("Issue: %v", err)
		}
		start, err := ids.Parse(res.Credential.NotBefore)
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().UTC().Before(start) {
			t.Fatalf("returned before NotBefore: now=%s start=%s", ids.Format(time.Now()), res.Credential.NotBefore)
		}
		if elapsed < skew-150*time.Millisecond {
			t.Fatalf("returned too early: %v", elapsed)
		}
	})
	t.Run("plus 6s is not_sent", func(t *testing.T) {
		a, b, caller, _ := issuePair(t, dp.RequiredFresh, false)
		p := b.delegationPolicy
		r := &p.Rules[0]
		future := time.Now().UTC().Add(6 * time.Second)
		action := issueChallengeQuery(t, p).Action
		q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), future)
		if err != nil {
			t.Fatal(err)
		}
		res, err := a.issueDelegationCredentialClock(t.Context(), "b", q, caller, func() time.Time { return future })
		if res != nil || err == nil || errors.Is(err, client.ErrRefused) || !errors.Is(err, client.ErrNotSent) || client.Classify(err) != "not_sent" {
			t.Fatalf("res=%v err=%v class=%q", res, err, client.Classify(err))
		}
		if journal := issuanceJournal(t, b); journal != "" {
			t.Fatalf("rejected query recorded a challenge: %s", journal)
		}
	})
}

func TestSenderSignedRefusalThroughPeer(t *testing.T) {
	t.Run("challenge stage refused without challenge", func(t *testing.T) {
		a, b, caller, status := issuePair(t, dp.RequiredFresh, false)
		p := b.delegationPolicy
		r := &p.Rules[0]
		now := time.Now().UTC()
		action := issueChallengeQuery(t, p).Action
		q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), now)
		if err != nil {
			t.Fatal(err)
		}
		if err := status.SetRuleEnabled(false); err != nil {
			t.Fatal(err)
		}
		res, err := a.issueDelegationCredentialClock(t.Context(), "b", q, caller, func() time.Time { return time.Now().UTC() })
		if res != nil || !errors.Is(err, client.ErrRefused) || client.Classify(err) != "refused" {
			t.Fatalf("res=%v err=%v class=%q", res, err, client.Classify(err))
		}
		if journal := issuanceJournal(t, b); journal != "" {
			t.Fatalf("challenge recorded on refused challenge: %s", journal)
		}
	})
	t.Run("issue stage refused after challenge", func(t *testing.T) {
		a, b, caller, status := issuePair(t, dp.RequiredFresh, false)
		p := b.delegationPolicy
		r := &p.Rules[0]
		now := time.Now().UTC()
		action := issueChallengeQuery(t, p).Action
		q, err := client.NewQuery(p, r, caller, action, "", strings.Repeat("ab", 32), now)
		if err != nil {
			t.Fatal(err)
		}
		transport := a.issueTransport("b")
		call := func(ctx context.Context, path string, body []byte) ([]byte, error) {
			raw, err := transport(ctx, path, body)
			if path == delegationIssueChallengePath && err == nil {
				if serr := status.DisableAgent(r.SubjectAgent); serr != nil {
					t.Errorf("disable agent: %v", serr)
				}
			}
			return raw, err
		}
		issuerKey := issueSigningKey(t, b).Public().(ed25519.PublicKey)
		res, err := client.Issue(t.Context(), q, p, r, caller, issuerKey, func() time.Time { return time.Now().UTC() }, call)
		if res != nil || !errors.Is(err, client.ErrRefused) || client.Classify(err) != "refused" {
			t.Fatalf("res=%v err=%v class=%q", res, err, client.Classify(err))
		}
		if !strings.Contains(issuanceJournal(t, b), `"kind":"refused"`) {
			t.Fatalf("refused entry missing: %s", issuanceJournal(t, b))
		}
	})
}
