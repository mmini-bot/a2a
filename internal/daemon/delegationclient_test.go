package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	av "github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationchallenge"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	client "github.com/mmini-bot/a2a/internal/delegationissuanceclient"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestDelegationClientIssue(t *testing.T) {
	a, b, caller, _ := issuePair(t, dp.RequiredFresh, false)
	p := a.delegationPolicy
	r := &p.Rules[0]
	// Use a verification instant after the fixture's live issuance clock.
	now := time.Now().Add(2 * time.Second)
	q, err := client.NewQuery(p, r, caller, issueChallengeQuery(t, p).Action, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := a.issueDelegationCredential(t.Context(), "b", q, caller, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.CredentialRaw, first.Response.Credential) || !bytes.Equal(first.ChallengeRaw, first.Request.Challenge) {
		t.Fatal("signed bytes changed")
	}
	if _, _, err := a.fetchDelegationIssueChallenge(t.Context(), "b", q); err != nil {
		t.Fatal(err)
	}
	if _, resp, err := a.fetchDelegationIssue(t.Context(), "b", first.Request); err != nil || !bytes.Equal(resp.Credential, first.CredentialRaw) {
		t.Fatal("replay", err)
	}
	if _, _, err := a.fetchDelegationIssueChallenge(t.Context(), "a", q); err == nil {
		t.Fatal("wrong issuer")
	}
	if _, _, err := a.fetchDelegationIssue(t.Context(), "a", first.Request); err == nil {
		t.Fatal("wrong peer")
	}

	issuerKey := issueSigningKey(t, b)
	key := issuerKey.Public().(ed25519.PublicKey)
	for _, fault := range []string{"signature", "binding", "expired", "future", "response", "stale", "credential", "lifetime", "not yet valid"} {
		t.Run(fault, func(t *testing.T) {
			now := time.Now().Add(2 * time.Second)
			q := issueChallengeQuery(t, p)
			calls := 0
			transport := func(ctx context.Context, path string, body []byte) ([]byte, error) {
				calls++
				raw, err := a.issueTransport("b")(ctx, path, body)
				if err != nil {
					t.Fatal(err)
				}
				if path == delegationIssueChallengePath {
					ch, err := dx.ParseIssueChallenge(raw)
					if err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "signature":
						return bytes.Replace(raw, []byte(ch.Challenge), []byte(strings.Repeat("0", 64)), 1), nil
					case "binding":
						ch.ClientNonce = strings.Repeat("1", 64)
					case "expired":
						ch.IssuedAt = ids.Format(now.Add(-time.Second))
						ch.NotAfter = ids.Format(now)
					case "future":
						ch.IssuedAt = ids.Format(now.Add(6 * time.Second))
						ch.NotAfter = ids.Format(now.Add(8 * time.Second))
					default:
						return raw, nil
					}
					return dx.SignIssueChallenge(ch, issuerKey)
				}
				resp, err := dx.ParseIssueResponse(raw)
				if err != nil {
					t.Fatal(err)
				}
				c, err := credential.ParseV2(resp.Credential)
				if err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "response":
					resp.Challenge = strings.Repeat("0", 64)
				case "stale":
					resp.IssuedAt = ids.Format(now.Add(-6 * time.Second))
				case "credential":
					c.DestinationAgent = "other"
				case "lifetime":
					c.NotAfter = ids.Format(now.Add(65 * time.Second))
				case "not yet valid":
					c.NotBefore = ids.Format(now.Add(6 * time.Second))
				default:
					t.Fatal("signed an invalid challenge")
				}
				resp.Credential, err = credential.SignV2(c, issuerKey)
				if err != nil {
					t.Fatal(err)
				}
				return dx.SignIssueResponse(resp, issuerKey)
			}
			if result, err := client.Issue(t.Context(), &q, p, r, caller, key, func() time.Time { return now }, transport); result != nil || !errors.Is(err, client.ErrInvalid) || calls == 0 {
				t.Fatal(fault, calls, err)
			}
		})
	}
	// A new challenge changes the signed request digest for this request ID.
	// Keep this last: the 409 puts the issue endpoint in backoff.
	if _, err := a.issueDelegationCredential(t.Context(), "b", q, caller, now); !errors.Is(err, client.ErrTransport) || !strings.Contains(err.Error(), "409") {
		t.Fatal("expected conflict", err)
	}
}

type clientAuthority struct {
	*fakeStatusAuthority
	active dx.ActiveCredential
}

func (f *clientAuthority) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	resp, err := f.fakeStatusAuthority.SnapshotResponse(ctx, q, now)
	if err == nil {
		resp.ActiveCredentials[0] = f.active
		resp.DisabledAgents = []string{}
	}
	return resp, err
}

func TestDelegationClientFreshness(t *testing.T) {
	for _, state := range []dp.State{dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			a, b := capabilityPair(t, nil)
			installProtection(t, b, state)
			p := installCapabilityPolicy(t, a, func(p *delegationpolicy.Policy) {
				r := &p.Rules[0]
				r.SubjectNode, r.AudienceNode = "b", "a"
				r.StatusNode, r.StatusKey = "b", b.pub.SignKey
				if state == dp.RequiredBounded {
					r.Freshness = "bounded"
				}
			})
			r := &p.Rules[0]
			digest, _ := p.Digest()
			q, _ := authorityQueries()
			now := time.Now().UTC()
			c := &credential.CredentialV2{ID: q.ID, RequestID: q.RequestID, Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID, AudienceNode: "a",
				RosterSeq: uint64(p.RosterSeq), RosterDigest: p.RosterDigest, PolicySeq: uint64(p.Seq), PolicyDigest: digest, NotAfter: ids.Format(now.Add(time.Minute))}
			b.delegationStatus = &clientAuthority{&fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive, enabled: true}, dx.ActiveCredential{ID: c.ID, CredentialDigest: q.CredentialDigest, RequestID: c.RequestID, ActionDigest: q.ActionDigest, NotAfter: c.NotAfter}}
			prepared := &receiver.Prepared{Policy: p, Rule: r, PolicyDigest: digest, RequiredFreshness: r.Freshness, CredentialDigest: q.CredentialDigest, ActionDigest: q.ActionDigest,
				Decision:  delegationpath.Decision{Action: delegationpath.ProtectedAdmission, Enforced: true, State: state},
				Protected: &delegationpayload.Protected{Credential: c, Action: &dx.Action{Operation: r.Operation}, Proof: &delegationpayload.Proof{}}}
			root := t.TempDir()
			store, err := av.CreateStore(filepath.Join(root, "state"), filepath.Join(root, "protected", "head"), a.keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			req := receiver.ExchangeRequest{Prepared: prepared, Online: true, Availability: store, Challenges: delegationchallenge.New(), StatusKey: b.keys.Sign.Public().(ed25519.PublicKey), Trusted: delegationclock.TrustedTime{Now: now, Uncertainty: time.Second}}
			refuse := func(bad receiver.ExchangeRequest) {
				t.Helper()
				if _, err := a.acquireDelegationFreshness(t.Context(), bad); !errors.Is(err, receiver.ErrFreshness) {
					t.Fatal("expected refusal", err)
				}
			}
			refuse(receiver.ExchangeRequest{})
			bad := req
			bad.StatusKey = a.keys.Sign.Public().(ed25519.PublicKey)
			refuse(bad)
			c.AudienceNode = "b"
			refuse(req)
			c.AudienceNode = "a"
			prepared.PolicyDigest = q.PolicyDigest
			refuse(req)
			prepared.PolicyDigest = digest
			result, err := a.acquireDelegationFreshness(t.Context(), req)
			if err != nil || result.FreshnessClass != r.Freshness || result.RevocationSequence != 8 {
				t.Fatal(result, err)
			}
			key, err := a.issuerVerificationKey("hub", p.Domain, "hub", r.RuleID)
			if err != nil || identity.SignKeyString(key) != r.IssuerKey {
				t.Fatal("independent issuer key", err)
			}
		})
	}
}

func TestDelegationClientFetchValidation(t *testing.T) {
	a, b, caller, _ := issuePair(t, dp.RequiredFresh, false)
	p := a.delegationPolicy
	r := &p.Rules[0]
	now := time.Now().UTC().Add(2 * time.Second)
	q, err := client.NewQuery(p, r, caller, issueChallengeQuery(t, p).Action, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := a.issueDelegationCredential(t.Context(), "b", q, caller, now)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey := issueSigningKey(t, b)
	key := issuerKey.Public().(ed25519.PublicKey)
	policyEnd, err := ids.Parse(p.NotAfter)
	if err != nil {
		t.Fatal(err)
	}

	// Challenge validity checks on fetched challenge bytes.
	for _, tc := range []struct {
		name string
		edit func(*dx.IssueChallenge)
	}{
		{"expired challenge", func(ch *dx.IssueChallenge) {
			ch.IssuedAt = ids.Format(now.Add(-2 * time.Second))
			ch.NotAfter = ids.Format(now)
		}},
		{"future challenge", func(ch *dx.IssueChallenge) {
			ch.IssuedAt = ids.Format(now.Add(6 * time.Second))
			ch.NotAfter = ids.Format(now.Add(16 * time.Second))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := dx.ParseIssueChallenge(first.ChallengeRaw)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(ch)
			raw, err := dx.SignIssueChallenge(ch, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifyFetchedIssueChallenge(raw, q, key, now); !errors.Is(err, client.ErrInvalid) {
				t.Fatalf("expected invalid challenge, got %v", err)
			}
		})
	}

	// Response and credential validity checks on fetched issuance response bytes.
	for _, tc := range []struct {
		name string
		edit func(*dx.IssueResponse, *credential.CredentialV2)
	}{
		{"stale response", func(resp *dx.IssueResponse, _ *credential.CredentialV2) {
			resp.IssuedAt = ids.Format(now.Add(-6 * time.Second))
		}},
		{"future response", func(resp *dx.IssueResponse, _ *credential.CredentialV2) {
			resp.IssuedAt = ids.Format(now.Add(6 * time.Second))
		}},
		{"credential not yet valid", func(_ *dx.IssueResponse, c *credential.CredentialV2) {
			c.NotBefore = ids.Format(now.Add(6 * time.Second))
		}},
		{"credential expired", func(_ *dx.IssueResponse, c *credential.CredentialV2) {
			c.IssuedAt = ids.Format(now.Add(-10 * time.Second))
			c.NotBefore = ids.Format(now.Add(-10 * time.Second))
			c.NotAfter = ids.Format(now)
		}},
		{"credential exceeds rule lifetime", func(_ *dx.IssueResponse, c *credential.CredentialV2) {
			c.NotAfter = ids.Format(now.Add(time.Duration(r.MaxLifetimeSeconds+5) * time.Second))
		}},
		{"credential exceeds policy expiry", func(_ *dx.IssueResponse, c *credential.CredentialV2) {
			c.IssuedAt = ids.Format(policyEnd.Add(-10 * time.Second))
			c.NotBefore = ids.Format(policyEnd.Add(-10 * time.Second))
			c.NotAfter = ids.Format(policyEnd.Add(time.Second))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := dx.ParseIssueResponse(first.ResponseRaw)
			if err != nil {
				t.Fatal(err)
			}
			c, err := credential.ParseV2(resp.Credential)
			if err != nil {
				t.Fatal(err)
			}
			checkNow := now
			if tc.name == "credential exceeds policy expiry" {
				checkNow = policyEnd.Add(-5 * time.Second)
				resp.IssuedAt = ids.Format(checkNow)
			}
			tc.edit(resp, c)
			resp.Credential, err = credential.SignV2(c, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := dx.SignIssueResponse(resp, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifyFetchedIssueResponse(raw, first.Request, key, *r, policyEnd, checkNow); !errors.Is(err, client.ErrInvalid) {
				t.Fatalf("expected invalid response, got %v", err)
			}
		})
	}

	// Fetch helpers reject queries/requests bound to a different subject, stale policy head, or expired policy.
	badQuery := *q
	badQuery.PolicySeq++
	if _, _, err := a.fetchDelegationIssueChallengeAt(t.Context(), "b", &badQuery, now); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("expected policy head mismatch rejection, got %v", err)
	}
	badSubject := *q
	badSubject.Action.SubjectNode = "b"
	if _, _, err := a.fetchDelegationIssueChallengeAt(t.Context(), "b", &badSubject, now); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("expected subject mismatch rejection, got %v", err)
	}
	if _, _, err := a.fetchDelegationIssueChallengeAt(t.Context(), "b", q, policyEnd); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("expected expired policy rejection on challenge fetch, got %v", err)
	}
	if _, _, err := a.fetchDelegationIssueAt(t.Context(), "b", first.Request, policyEnd); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("expected expired policy rejection on issue fetch, got %v", err)
	}
}

func TestDelegationClientFreshnessPolicyExpired(t *testing.T) {
	for _, state := range []dp.State{dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			a, b := capabilityPair(t, nil)
			installProtection(t, b, state)
			p := installCapabilityPolicy(t, a, func(p *delegationpolicy.Policy) {
				r := &p.Rules[0]
				r.SubjectNode, r.AudienceNode = "b", "a"
				r.StatusNode, r.StatusKey = "b", b.pub.SignKey
				if state == dp.RequiredBounded {
					r.Freshness = "bounded"
				}
			})
			r := &p.Rules[0]
			digest, _ := p.Digest()
			q, _ := authorityQueries()
			policyEnd, err := ids.Parse(p.NotAfter)
			if err != nil {
				t.Fatal(err)
			}
			c := &credential.CredentialV2{ID: q.ID, RequestID: q.RequestID, Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID, AudienceNode: "a",
				RosterSeq: uint64(p.RosterSeq), RosterDigest: p.RosterDigest, PolicySeq: uint64(p.Seq), PolicyDigest: digest, NotAfter: ids.Format(policyEnd.Add(time.Minute))}
			b.delegationStatus = &clientAuthority{&fakeStatusAuthority{kid: b.keys.KeyID(), decision: dx.DecisionActive, enabled: true}, dx.ActiveCredential{ID: c.ID, CredentialDigest: q.CredentialDigest, RequestID: c.RequestID, ActionDigest: q.ActionDigest, NotAfter: c.NotAfter}}
			prepared := &receiver.Prepared{Policy: p, Rule: r, PolicyDigest: digest, RequiredFreshness: r.Freshness, CredentialDigest: q.CredentialDigest, ActionDigest: q.ActionDigest,
				Decision:  delegationpath.Decision{Action: delegationpath.ProtectedAdmission, Enforced: true, State: state},
				Protected: &delegationpayload.Protected{Credential: c, Action: &dx.Action{Operation: r.Operation}, Proof: &delegationpayload.Proof{}}}
			root := t.TempDir()
			store, err := av.CreateStore(filepath.Join(root, "state"), filepath.Join(root, "protected", "head"), a.keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			for _, tc := range []struct {
				name string
				now  time.Time
			}{
				// T + U == policy.NotAfter must fail closed (no grace period).
				{"at uncertainty boundary", policyEnd.Add(-time.Second)},
				{"after policy expiry", policyEnd.Add(time.Second)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req := receiver.ExchangeRequest{
						Prepared: prepared, Online: true, Availability: store, Challenges: delegationchallenge.New(),
						StatusKey: b.keys.Sign.Public().(ed25519.PublicKey),
						Trusted:   delegationclock.TrustedTime{Now: tc.now, Uncertainty: time.Second},
					}
					if _, err := a.acquireDelegationFreshness(t.Context(), req); !errors.Is(err, receiver.ErrFreshness) || !errors.Is(err, delegationclock.ErrPolicyExpired) {
						t.Fatalf("expected ErrFreshness+ErrPolicyExpired, got %v", err)
					}
					seq, err := store.HighWater(p.Domain, r.Issuer)
					if err != nil || seq != 0 {
						t.Fatalf("expired policy advanced high-water mark: seq=%d err=%v", seq, err)
					}
				})
			}
		})
	}
}
