package delegationissuanceclient

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestIssueTimingWaitsForNotBefore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"50ms", 50 * time.Millisecond},
		{"1500ms", 1500 * time.Millisecond},
		{"issuer ahead 800ms", 800 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newIssueFixture(t)
			tr := newIssueTransport(t, fx)
			tr.response = func(body []byte) ([]byte, error) {
				return tr.respond(body, fx.issuer, func(c *credential.CredentialV2) {
					c.NotBefore = ids.Format(fx.now.Add(tc.delay))
				}, nil)
			}
			startAt := time.Now()
			res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
				func() time.Time { return fx.now }, tr.call)
			elapsed := time.Since(startAt)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			want := ids.Format(fx.now.Add(tc.delay))
			if res.Credential.NotBefore != want {
				t.Fatalf("NotBefore = %s, want %s", res.Credential.NotBefore, want)
			}
			if elapsed < tc.delay-20*time.Millisecond {
				t.Fatalf("returned in %v before NotBefore wait %v", elapsed, tc.delay)
			}
			if elapsed > tc.delay+2*time.Second {
				t.Fatalf("waited too long: %v for %v", elapsed, tc.delay)
			}
		})
	}
}

func TestIssueNotBeforeTooFarIsUnknown(t *testing.T) {
	fx := newIssueFixture(t)
	tr := newIssueTransport(t, fx)
	tr.response = func(body []byte) ([]byte, error) {
		return tr.respond(body, fx.issuer, func(c *credential.CredentialV2) {
			c.NotBefore = ids.Format(fx.now.Add(6 * time.Second))
		}, nil)
	}
	res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
		func() time.Time { return fx.now }, tr.call)
	if res != nil || err == nil || !errors.Is(err, ErrInvalid) || !errors.Is(err, ErrOutcomeUnknown) || errors.Is(err, ErrRefused) {
		t.Fatalf("result=%v err=%v classify=%q", res, err, Classify(err))
	}
	if Classify(err) != "issuance_outcome_unknown" || len(tr.paths) != 2 {
		t.Fatalf("class=%q paths=%v", Classify(err), tr.paths)
	}
}

func refusedDoc(fx *issueFixture, digest string) *dx.DelegationError {
	return &dx.DelegationError{V: 1, Type: dx.DelegationErrorType, Domain: fx.policy.Domain,
		From: fx.rule.Issuer, To: fx.rule.SubjectNode, RequestDigest: digest,
		Code: dx.ErrorCodeRevoked, Retryable: false, At: ids.Format(fx.now)}
}

func TestIssueSignedRefusalClassification(t *testing.T) {
	t.Run("signed revoked at challenge is refused", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.challenge = func(body []byte) ([]byte, error) {
			q, err := dx.ParseIssueQuery(body)
			if err != nil {
				return nil, err
			}
			d, err := q.Digest()
			if err != nil {
				return nil, err
			}
			return nil, refusedDoc(fx, d)
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || !errors.Is(err, ErrRefused) || errors.Is(err, ErrNotSent) || Classify(err) != "refused" || len(tr.paths) != 1 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("wrong digest at challenge is not refused", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.challenge = func([]byte) ([]byte, error) {
			return nil, refusedDoc(fx, "sha256:"+strings.Repeat("00", 32))
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || errors.Is(err, ErrRefused) || !errors.Is(err, ErrNotSent) || Classify(err) != "not_sent" || len(tr.paths) != 1 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("signed revoked at issue is refused", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.response = func(body []byte) ([]byte, error) {
			req, err := dx.ParseIssueRequest(body)
			if err != nil {
				return nil, err
			}
			d, err := req.Digest()
			if err != nil {
				return nil, err
			}
			return nil, refusedDoc(fx, d)
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || !errors.Is(err, ErrRefused) || errors.Is(err, ErrOutcomeUnknown) || Classify(err) != "refused" || len(tr.paths) != 2 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("wrong digest at issue is unknown", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.response = func([]byte) ([]byte, error) {
			return nil, refusedDoc(fx, "sha256:"+strings.Repeat("00", 32))
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || errors.Is(err, ErrRefused) || !errors.Is(err, ErrOutcomeUnknown) || Classify(err) != "issuance_outcome_unknown" || len(tr.paths) != 2 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("unsigned 403 at challenge is not sent", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.challenge = func([]byte) ([]byte, error) { return nil, errors.New("HTTP 403: forbidden") }
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || errors.Is(err, ErrRefused) || !errors.Is(err, ErrNotSent) || Classify(err) != "not_sent" || len(tr.paths) != 1 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("unsigned 403 at issue is unknown", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.response = func([]byte) ([]byte, error) { return nil, errors.New("HTTP 403: forbidden") }
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub,
			func() time.Time { return fx.now }, tr.call)
		if res != nil || errors.Is(err, ErrRefused) || !errors.Is(err, ErrOutcomeUnknown) || Classify(err) != "issuance_outcome_unknown" || len(tr.paths) != 2 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
}

type notSentTransportError struct{ err error }

func (e notSentTransportError) Error() string { return e.err.Error() }
func (e notSentTransportError) Unwrap() error { return e.err }
func (notSentTransportError) NotSent() bool   { return true }

func TestIssueTimingScriptedAdvancingClock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"50ms", 50 * time.Millisecond},
		{"1500ms", 1500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newIssueFixture(t)
			tr := newIssueTransport(t, fx)
			base := fx.now
			readings := []time.Time{base, base.Add(4 * time.Second), base.Add(9 * time.Second)}
			reads := 0
			clock := func() time.Time {
				if reads >= len(readings) {
					t.Fatalf("unexpected extra clock read %d", reads+1)
				}
				v := readings[reads]
				reads++
				return v
			}
			t1, t2 := readings[1], readings[2]
			tr.response = func(body []byte) ([]byte, error) {
				return tr.respond(body, fx.issuer, func(c *credential.CredentialV2) {
					c.IssuedAt = ids.Format(t2)
					c.NotBefore = ids.Format(t2.Add(tc.delay))
					c.NotAfter = ids.Format(t2.Add(30 * time.Second))
				}, func(resp *dx.IssueResponse) {
					resp.IssuedAt = ids.Format(t2)
				})
			}
			startAt := time.Now()
			res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, clock, tr.call)
			elapsed := time.Since(startAt)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if reads != 3 {
				t.Fatalf("clock reads = %d, want t0/t1/t2", reads)
			}
			if len(tr.bodies) != 2 {
				t.Fatalf("transport calls = %d, want 2", len(tr.bodies))
			}
			req, err := dx.ParseIssueRequest(tr.bodies[1])
			if err != nil {
				t.Fatal(err)
			}
			if req.CreatedAt != ids.Format(t1) {
				t.Fatalf("request created_at = %s, want fresh t1 %s", req.CreatedAt, ids.Format(t1))
			}
			if res.Response.IssuedAt != ids.Format(t2) {
				t.Fatalf("response issued_at = %s, want fresh t2 %s", res.Response.IssuedAt, ids.Format(t2))
			}
			want := ids.Format(t2.Add(tc.delay))
			if res.Credential.NotBefore != want {
				t.Fatalf("NotBefore = %s, want %s", res.Credential.NotBefore, want)
			}
			if elapsed < tc.delay-20*time.Millisecond {
				t.Fatalf("returned in %v before NotBefore wait %v", elapsed, tc.delay)
			}
			if elapsed > tc.delay+2*time.Second {
				t.Fatalf("waited too long: %v for %v", elapsed, tc.delay)
			}
		})
	}
}

func TestIssuePreDispatchFailureIsNotSent(t *testing.T) {
	t.Run("canceled before challenge", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		res, err := Issue(ctx, fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, tr.call)
		if res != nil || !errors.Is(err, ErrNotSent) || errors.Is(err, ErrOutcomeUnknown) || Classify(err) != "not_sent" || len(tr.paths) != 0 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("canceled before issue transport", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		call := func(c context.Context, path string, body []byte) ([]byte, error) {
			raw, err := tr.call(c, path, body)
			if path == issueChallengePath && err == nil {
				cancel()
			}
			return raw, err
		}
		res, err := Issue(ctx, fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, call)
		if res != nil || !errors.Is(err, ErrNotSent) || errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || Classify(err) != "not_sent" || len(tr.paths) != 1 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("transport skips issue call", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		call := func(c context.Context, path string, body []byte) ([]byte, error) {
			if path == issuePath {
				return nil, notSentTransportError{context.Canceled}
			}
			return tr.call(c, path, body)
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, call)
		if res != nil || !errors.Is(err, ErrNotSent) || errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || Classify(err) != "not_sent" || len(tr.paths) != 1 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("pre-dispatch marker outranks unrelated signed refusal", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.response = func([]byte) ([]byte, error) {
			return nil, errors.Join(notSentTransportError{context.Canceled},
				refusedDoc(fx, "sha256:"+strings.Repeat("00", 32)))
		}
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, tr.call)
		if res != nil || !errors.Is(err, ErrNotSent) || errors.Is(err, ErrOutcomeUnknown) || errors.Is(err, ErrRefused) || Classify(err) != "not_sent" || len(tr.paths) != 2 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
	t.Run("canceled during issue transport stays unknown", func(t *testing.T) {
		fx := newIssueFixture(t)
		tr := newIssueTransport(t, fx)
		tr.response = func([]byte) ([]byte, error) { return nil, context.Canceled }
		res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, tr.call)
		if res != nil || !errors.Is(err, ErrOutcomeUnknown) || errors.Is(err, ErrNotSent) || Classify(err) != "issuance_outcome_unknown" || len(tr.paths) != 2 {
			t.Fatalf("res=%v err=%v class=%q paths=%v", res, err, Classify(err), tr.paths)
		}
	})
}
