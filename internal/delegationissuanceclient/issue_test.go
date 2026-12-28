package delegationissuanceclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

const (
	issueChallengePath = "/v1/delegation/issue/challenge"
	issuePath          = "/v1/delegation/issue"
)

// issueFixture holds the signed inputs and keys for one Issue exchange at a
// fixed verification instant. maxLifetime is the rule's lifetime limit and
// policyWindow the remaining policy validity.
type issueFixture struct {
	now       time.Time
	caller    ed25519.PrivateKey
	callerPub ed25519.PublicKey
	issuer    ed25519.PrivateKey
	issuerPub ed25519.PublicKey
	other     ed25519.PrivateKey
	otherPub  ed25519.PublicKey
	policy    delegationpolicy.Policy
	rule      delegationpolicy.Rule
	query     *dx.IssueQuery
}

func newIssueFixture(t *testing.T) *issueFixture {
	t.Helper()
	return newIssueFixtureWindow(t, 2*time.Minute)
}

func newIssueFixtureWindow(t *testing.T, policyWindow time.Duration) *issueFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	callerPub, caller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := delegationpolicy.Rule{RuleID: "text", Enabled: true, Issuer: "b", IssuerKey: identity.SignKeyString(issuerPub),
		CallerKey: identity.SignKeyString(callerPub), SubjectNode: "a", SubjectAgent: "caller", RepresentedAgent: "operator",
		AudienceNode: "b", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh"}
	digest := "sha256:" + strings.Repeat("ab", 32)
	p := delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example", Seq: 1, RosterSeq: 1, RosterDigest: digest,
		IssuedAt: ids.Format(now.Add(-time.Minute)), NotAfter: ids.Format(now.Add(policyWindow)), Rules: []delegationpolicy.Rule{r}}
	id := ids.UUIDv7()
	a := dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: id, IdempotencyKey: id, SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
		Operation: r.Operation, MessageKind: r.MessageKind, PayloadDigest: digest, Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}}
	q, err := NewQuery(&p, &r, caller, a, "", strings.Repeat("7c", 32), now)
	if err != nil {
		t.Fatal(err)
	}
	return &issueFixture{now: now, caller: caller, callerPub: callerPub, issuer: issuer, issuerPub: issuerPub, other: other, otherPub: otherPub,
		policy: p, rule: r, query: q}
}

// issueTransport is a table-driven fake transport that signs real challenges
// and responses. The per-test overrides replace or mutate the server side while
// Issue still verifies genuine signatures.
type issueTransport struct {
	t    *testing.T
	fx   *issueFixture
	call func(context.Context, string, []byte) ([]byte, error)

	// challenge and response override the default handlers when non-nil.
	challenge func(body []byte) ([]byte, error)
	response  func(body []byte) ([]byte, error)
	// mutateBody zeroes each request body after the handler has consumed it.
	mutateBody bool

	paths   []string
	bodies  [][]byte // copies of the exact bodies passed to Call
	replies [][]byte // exact buffers returned by Call
	credRaw []byte   // most recently signed credential bytes
}

func newIssueTransport(t *testing.T, fx *issueFixture) *issueTransport {
	tr := &issueTransport{t: t, fx: fx}
	tr.call = func(_ context.Context, path string, body []byte) ([]byte, error) {
		t.Helper()
		tr.paths = append(tr.paths, path)
		tr.bodies = append(tr.bodies, bytes.Clone(body))
		var out []byte
		var err error
		switch path {
		case issueChallengePath:
			if tr.challenge != nil {
				out, err = tr.challenge(body)
			} else {
				out, err = tr.defaultChallenge(body)
			}
		case issuePath:
			if tr.response != nil {
				out, err = tr.response(body)
			} else {
				out, err = tr.defaultResponse(body)
			}
		default:
			t.Fatalf("unexpected issuance path %q", path)
		}
		if err == nil {
			tr.replies = append(tr.replies, out)
			if tr.mutateBody {
				for i := range body {
					body[i] = 0xff
				}
			}
		}
		return out, err
	}
	return tr
}

func issueChallengeFor(t *testing.T, fx *issueFixture, q *dx.IssueQuery) *dx.IssueChallenge {
	t.Helper()
	d, err := q.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ad, err := q.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return &dx.IssueChallenge{V: 1, Type: dx.IssueChallengeType, Domain: q.Domain, Issuer: q.Issuer,
		IssuerKID: identity.Fingerprint(fx.issuerPub), SubjectNode: q.Action.SubjectNode, SubjectAgent: q.Action.SubjectAgent,
		CallerKID: q.CallerKID, RuleID: q.RuleID, RequestDigest: d, RequestID: q.Action.RequestID, ActionDigest: ad,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		ClientNonce: q.ClientNonce, Challenge: strings.Repeat("12", 32),
		IssuedAt: ids.Format(fx.now), NotAfter: ids.Format(fx.now.Add(30 * time.Second))}
}

func (tr *issueTransport) defaultChallenge(body []byte) ([]byte, error) {
	q, err := dx.ParseIssueQuery(body)
	if err != nil {
		return nil, err
	}
	return dx.SignIssueChallenge(issueChallengeFor(tr.t, tr.fx, q), tr.fx.issuer)
}

func (tr *issueTransport) defaultResponse(body []byte) ([]byte, error) {
	return tr.respond(body, tr.fx.issuer, nil, nil)
}

// respond verifies the caller request and signs a genuine credential and
// response with signKey. mutateCred and mutateResp edit the documents before
// signing so the server-side documents remain validly signed.
func (tr *issueTransport) respond(body []byte, signKey ed25519.PrivateKey, mutateCred func(*credential.CredentialV2), mutateResp func(*dx.IssueResponse)) ([]byte, error) {
	fx := tr.fx
	req, err := dx.VerifyIssueRequest(body, fx.callerPub, fx.issuerPub)
	if err != nil {
		return nil, err
	}
	digest, err := req.Digest()
	if err != nil {
		return nil, err
	}
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		return nil, err
	}
	ch, err := dx.ParseIssueChallenge(req.Challenge)
	if err != nil {
		return nil, err
	}
	ad, err := q.Action.Digest()
	if err != nil {
		return nil, err
	}
	pub := signKey.Public().(ed25519.PublicKey)
	c := &credential.CredentialV2{V: 2, Type: "delegation.credential", ID: ids.UUIDv7(),
		Issuer: q.Issuer, IssuerKID: identity.Fingerprint(pub), Domain: q.Domain, RuleID: q.RuleID,
		RosterSeq: uint64(q.RosterSeq), RosterDigest: q.RosterDigest, PolicySeq: uint64(q.PolicySeq), PolicyDigest: q.PolicyDigest,
		SubjectNode: ch.SubjectNode, SubjectAgent: ch.SubjectAgent, CallerKID: q.CallerKID,
		RepresentedAgent: q.Action.RepresentedAgent, AudienceNode: q.Action.AudienceNode,
		DestinationNode: q.Action.DestinationNode, DestinationAgent: q.Action.DestinationAgent,
		Scope: []string{q.Action.Operation}, Operation: q.Action.Operation, MessageKind: q.Action.MessageKind,
		RequestID: q.Action.RequestID, ActionDigest: ad,
		IssuedAt: ids.Format(fx.now), NotBefore: ids.Format(fx.now), NotAfter: ids.Format(fx.now.Add(30 * time.Second)), SingleUse: true}
	if mutateCred != nil {
		mutateCred(c)
	}
	credRaw, err := credential.SignV2(c, signKey)
	if err != nil {
		return nil, err
	}
	tr.credRaw = credRaw
	resp := &dx.IssueResponse{V: 1, Type: dx.IssueResponseType, Domain: req.Domain, Issuer: req.Issuer,
		IssuerKID: identity.Fingerprint(pub), RequestDigest: digest, Challenge: ch.Challenge, Credential: credRaw,
		IssuedAt: ids.Format(fx.now)}
	if mutateResp != nil {
		mutateResp(resp)
	}
	return dx.SignIssueResponse(resp, signKey)
}

func TestIssueHappyPath(t *testing.T) {
	fx := newIssueFixture(t)
	tr := newIssueTransport(t, fx)
	tr.mutateBody = true // the transport must receive cloned request bodies

	res, err := Issue(t.Context(), fx.query, &fx.policy, &fx.rule, fx.caller, fx.issuerPub, func() time.Time { return fx.now }, tr.call)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if res == nil {
		t.Fatal("nil result on success")
	}
	if !slices.Equal(tr.paths, []string{issueChallengePath, issuePath}) {
		t.Fatalf("transport paths = %v", tr.paths)
	}
	if len(tr.bodies) != 2 || len(tr.replies) != 2 {
		t.Fatalf("transport bodies/replies = %d/%d", len(tr.bodies), len(tr.replies))
	}
	if res.Query != fx.query {
		t.Fatal("result query is not the input query")
	}
	if !bytes.Equal(res.ChallengeRaw, tr.replies[0]) {
		t.Fatal("challenge raw is not the signed challenge bytes")
	}
	ch, err := dx.VerifyIssueChallenge(res.ChallengeRaw, fx.issuerPub)
	if err != nil {
		t.Fatalf("verify challenge: %v", err)
	}
	if res.Challenge == nil || res.Challenge.Challenge != ch.Challenge || res.Challenge.IssuedAt != ch.IssuedAt || res.Challenge.NotAfter != ch.NotAfter {
		t.Fatalf("challenge field mismatch: %+v", res.Challenge)
	}
	if !bytes.Equal(res.RequestRaw, tr.bodies[1]) {
		t.Fatal("request raw is not the request body sent to the issuer")
	}
	req, err := dx.VerifyIssueRequest(res.RequestRaw, fx.callerPub, fx.issuerPub)
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	if res.Request == nil || res.Request.Sig != req.Sig || !bytes.Equal(res.Request.Query, req.Query) || !bytes.Equal(res.Request.Challenge, req.Challenge) {
		t.Fatalf("request field mismatch: %+v", res.Request)
	}
	if !bytes.Equal(res.ResponseRaw, tr.replies[1]) {
		t.Fatal("response raw is not the signed response bytes")
	}
	resp, err := dx.VerifyIssueResponse(res.ResponseRaw, fx.issuerPub)
	if err != nil {
		t.Fatalf("verify response: %v", err)
	}
	if err := resp.CheckBindings(req); err != nil {
		t.Fatalf("response bindings: %v", err)
	}
	if res.Response == nil || res.Response.IssuedAt != ids.Format(fx.now) || res.Response.Challenge != ch.Challenge {
		t.Fatalf("response field mismatch: %+v", res.Response)
	}
	if !bytes.Equal(res.Response.Credential, res.CredentialRaw) {
		t.Fatal("response credential does not carry the original signed credential bytes")
	}
	if tr.credRaw == nil || !bytes.Equal(res.CredentialRaw, tr.credRaw) {
		t.Fatal("credential raw is not the signed credential bytes")
	}
	if res.Credential == nil {
		t.Fatal("nil credential")
	}
	c, err := credential.VerifyV2(res.CredentialRaw, fx.issuerPub)
	if err != nil {
		t.Fatalf("verify credential: %v", err)
	}
	if res.Credential.ID != c.ID || res.Credential.IssuedAt != ids.Format(fx.now) || res.Credential.NotAfter != ids.Format(fx.now.Add(30*time.Second)) {
		t.Fatalf("credential field mismatch: %+v", res.Credential)
	}
	if res.Credential.RequestID != fx.query.Action.RequestID || res.Credential.Operation != fx.rule.Operation {
		t.Fatalf("credential binding mismatch: %+v", res.Credential)
	}

	// The result must not alias buffers owned by the transport. Overwriting the
	// exact buffers Call returned after Issue returns must leave every field.
	heldChallenge := bytes.Clone(res.ChallengeRaw)
	heldRequest := bytes.Clone(res.RequestRaw)
	heldResponse := bytes.Clone(res.ResponseRaw)
	heldCredential := bytes.Clone(res.CredentialRaw)
	heldResponseCred := bytes.Clone(res.Response.Credential)
	for _, reply := range tr.replies {
		for i := range reply {
			reply[i] = 0xff
		}
	}
	if !bytes.Equal(res.ChallengeRaw, heldChallenge) || !bytes.Equal(res.RequestRaw, heldRequest) ||
		!bytes.Equal(res.ResponseRaw, heldResponse) || !bytes.Equal(res.CredentialRaw, heldCredential) {
		t.Fatal("result bytes alias transport buffers")
	}
	if !bytes.Equal(res.Response.Credential, heldResponseCred) {
		t.Fatal("response credential aliases transport buffers")
	}
}

func TestIssueRefusals(t *testing.T) {
	base := newIssueFixture(t)
	boom := errors.New("transport boom")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	type transportSetup func(t *testing.T, tr *issueTransport)
	type testCase struct {
		name    string
		window  time.Duration // policy validity window override when nonzero
		setup   transportSetup
		ctx     func(t *testing.T) context.Context // nil means t.Context()
		nilCtx  bool
		nilCall bool
		key     func(fx *issueFixture) ed25519.PublicKey
		want    error
		also    error
		substr  []string
		calls   int
	}

	issuerKey := func(fx *issueFixture) ed25519.PublicKey { return fx.issuerPub }

	cases := []testCase{
		{
			name: "nil context", want: ErrInvalid, substr: []string{"missing context or transport"},
			nilCtx: true, key: issuerKey,
		},
		{
			name: "nil call", want: ErrInvalid, substr: []string{"missing context or transport"},
			nilCall: true, key: issuerKey,
		},
		{
			name: "context already canceled", want: ErrTransport, also: context.Canceled,
			substr: []string{issueChallengePath, context.Canceled.Error()}, calls: 0, key: issuerKey,
			ctx: func(*testing.T) context.Context { return canceled },
		},
		{
			name: "issuer key mismatch", want: ErrInvalid, substr: []string{"issuer key"}, calls: 0,
			key: func(fx *issueFixture) ed25519.PublicKey { return fx.otherPub },
		},
		{
			name: "challenge transport error", want: ErrTransport, also: boom, calls: 1, key: issuerKey,
			substr: []string{issueChallengePath + ": transport boom"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func([]byte) ([]byte, error) { return nil, boom }
			},
		},
		{
			name: "malformed challenge bytes", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge:"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func([]byte) ([]byte, error) { return []byte("{"), nil }
			},
		},
		{
			name: "challenge signed by another key", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge:", "issuer_kid must match the issuer signing key"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func(body []byte) ([]byte, error) {
					q, err := dx.ParseIssueQuery(body)
					if err != nil {
						return nil, err
					}
					ch := issueChallengeFor(t, tr.fx, q)
					ch.IssuerKID = identity.Fingerprint(tr.fx.otherPub)
					return dx.SignIssueChallenge(ch, tr.fx.other)
				}
			},
		},
		{
			name: "challenge wrong client nonce", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge:", "client_nonce does not match the issue query"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func(body []byte) ([]byte, error) {
					q, err := dx.ParseIssueQuery(body)
					if err != nil {
						return nil, err
					}
					ch := issueChallengeFor(t, tr.fx, q)
					ch.ClientNonce = strings.Repeat("aa", 32)
					return dx.SignIssueChallenge(ch, tr.fx.issuer)
				}
			},
		},
		{
			name: "challenge wrong request id", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge:", "request_id does not match the issue query"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func(body []byte) ([]byte, error) {
					q, err := dx.ParseIssueQuery(body)
					if err != nil {
						return nil, err
					}
					ch := issueChallengeFor(t, tr.fx, q)
					ch.RequestID = ids.UUIDv7()
					return dx.SignIssueChallenge(ch, tr.fx.issuer)
				}
			},
		},
		{
			name: "challenge issued too far in the future", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func(body []byte) ([]byte, error) {
					q, err := dx.ParseIssueQuery(body)
					if err != nil {
						return nil, err
					}
					ch := issueChallengeFor(t, tr.fx, q)
					ch.IssuedAt = ids.Format(tr.fx.now.Add(6 * time.Second))
					ch.NotAfter = ids.Format(tr.fx.now.Add(10 * time.Second))
					return dx.SignIssueChallenge(ch, tr.fx.issuer)
				}
			},
		},
		{
			name: "challenge expired", want: ErrInvalid, calls: 1, key: issuerKey,
			substr: []string{"challenge validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.challenge = func(body []byte) ([]byte, error) {
					q, err := dx.ParseIssueQuery(body)
					if err != nil {
						return nil, err
					}
					ch := issueChallengeFor(t, tr.fx, q)
					ch.IssuedAt = ids.Format(tr.fx.now.Add(-20 * time.Second))
					ch.NotAfter = ids.Format(tr.fx.now.Add(-10 * time.Second))
					return dx.SignIssueChallenge(ch, tr.fx.issuer)
				}
			},
		},
		{
			name: "request transport error", want: ErrTransport, also: boom, calls: 2, key: issuerKey,
			substr: []string{issuePath + ": transport boom"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func([]byte) ([]byte, error) { return nil, boom }
			},
		},
		{
			name: "malformed response bytes", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response:"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func([]byte) ([]byte, error) { return []byte("{"), nil }
			},
		},
		{
			name: "response signed by another key", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response:", "issuer_kid must match the issuer signing key"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) { return tr.respond(body, tr.fx.other, nil, nil) }
			},
		},
		{
			name: "response challenge binding mismatch", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response:", "challenge does not match the issuer challenge"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, nil, func(resp *dx.IssueResponse) {
						resp.Challenge = strings.Repeat("fe", 32)
					})
				}
			},
		},
		{
			name: "response credential binding mismatch", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response:", "credential destination_agent mismatch"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, func(c *credential.CredentialV2) {
						c.DestinationAgent = "other"
					}, nil)
				}
			},
		},
		{
			name: "response issued too far in the future", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response time"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, nil, func(resp *dx.IssueResponse) {
						resp.IssuedAt = ids.Format(tr.fx.now.Add(6 * time.Second))
					})
				}
			},
		},
		{
			name: "response issued too far in the past", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response time"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, nil, func(resp *dx.IssueResponse) {
						resp.IssuedAt = ids.Format(tr.fx.now.Add(-6 * time.Second))
					})
				}
			},
		},
		{
			name: "credential not yet valid", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"credential validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, func(c *credential.CredentialV2) {
						c.NotBefore = ids.Format(tr.fx.now.Add(6 * time.Second))
					}, nil)
				}
			},
		},
		{
			name: "credential expired", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"credential validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, func(c *credential.CredentialV2) {
						c.IssuedAt = ids.Format(tr.fx.now.Add(-10 * time.Second))
						c.NotBefore = ids.Format(tr.fx.now.Add(-10 * time.Second))
						c.NotAfter = ids.Format(tr.fx.now)
					}, nil)
				}
			},
		},
		{
			name: "credential outlives policy", window: 20 * time.Second, want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"credential validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, func(c *credential.CredentialV2) {
						c.NotAfter = ids.Format(tr.fx.now.Add(25 * time.Second))
					}, nil)
				}
			},
		},
		{
			name: "credential exceeds rule lifetime", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"credential validity"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					return tr.respond(body, tr.fx.issuer, func(c *credential.CredentialV2) {
						c.NotAfter = ids.Format(tr.fx.now.Add(time.Duration(tr.fx.rule.MaxLifetimeSeconds+5) * time.Second))
					}, nil)
				}
			},
		},
		{
			name: "response credential not version 2", want: ErrInvalid, calls: 2, key: issuerKey,
			substr: []string{"response:", "expected delegation.credential version 2"},
			setup: func(t *testing.T, tr *issueTransport) {
				tr.response = func(body []byte) ([]byte, error) {
					raw, err := tr.respond(body, tr.fx.issuer, nil, nil)
					if err != nil {
						return nil, err
					}
					if !bytes.Contains(raw, []byte(`"v":2`)) {
						t.Fatal("response does not contain the v2 marker")
					}
					return bytes.Replace(raw, []byte(`"v":2`), []byte(`"v":3`), 1), nil
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := base
			if tc.window > 0 {
				fx = newIssueFixtureWindow(t, tc.window)
			}
			tr := newIssueTransport(t, fx)
			if tc.setup != nil {
				tc.setup(t, tr)
			}
			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(t)
			}
			if tc.nilCtx {
				ctx = nil
			}
			call := tr.call
			if tc.nilCall {
				call = nil
			}
			key := issuerKey(fx)
			if tc.key != nil {
				key = tc.key(fx)
			}
			res, err := Issue(ctx, fx.query, &fx.policy, &fx.rule, fx.caller, key, func() time.Time { return fx.now }, call)
			if res != nil {
				t.Fatalf("refusal returned a result: %+v", res)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.also != nil && !errors.Is(err, tc.also) {
				t.Fatalf("error = %v, want also %v", err, tc.also)
			}
			for _, s := range tc.substr {
				if !strings.Contains(err.Error(), s) {
					t.Fatalf("error %q does not contain %q", err, s)
				}
			}
			if len(tr.paths) != tc.calls {
				t.Fatalf("transport calls = %v, want %d", tr.paths, tc.calls)
			}
		})
	}
}
