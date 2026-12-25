package delegationsender

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	requestID = "0192f1a0-0001-7000-8000-000000000001"
	messageID = "0192f1a0-0001-7000-8000-000000000002"
	proofID   = "0192f1a0-0001-7000-8000-000000000003"
	replyTo   = "0192f1a0-0001-7000-8000-000000000005"
)

var (
	caller    = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	issuer    = ed25519.NewKeyFromSeed(make([]byte, 32))
	policyKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	agentKey  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	otherKey  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	now       = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	rcptPriv  *ecdh.PrivateKey
	lowRcpt   *ecdh.PublicKey
)

func init() {
	k, err := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
	if err != nil {
		panic(err)
	}
	rcptPriv = k
	z, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	if err != nil {
		panic(err)
	}
	lowRcpt = z
}

func at(ms int) string { return ids.Format(now.Add(time.Duration(ms) * time.Millisecond)) }

func input(schema string) (ActionInput, []byte) {
	params := delegationexchange.Parameters{V: 1, Schema: schema, ContentType: delegationexchange.TextContentType}
	if schema == "reply" {
		empty := ""
		params.InReplyTo, params.CorrelationID = replyTo, &empty
	}
	return ActionInput{Domain: "lab&test", RequestID: requestID,
		SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver", DestinationAgent: "inbox",
		Operation: "send." + schema, Parameters: params}, []byte("hello protected")
}

type fixture struct {
	req  Request
	cred credential.CredentialV2
}

func newFixture(t *testing.T, schema string, editCred func(*credential.CredentialV2), editPolicy func(*delegationpolicy.Policy)) fixture {
	t.Helper()
	in, data := input(schema)
	action, err := BuildAction(in, data)
	if err != nil {
		t.Fatal(err)
	}
	ad, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cp := caller.Public().(ed25519.PublicKey)
	ip := issuer.Public().(ed25519.PublicKey)
	c := credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: "0192f1a0-0001-7000-8000-000000000004",
		Issuer: "issuer", IssuerKID: identity.Fingerprint(ip), Domain: "lab&test", RuleID: "one",
		RosterSeq: 3, RosterDigest: digest(nil), PolicySeq: 1,
		SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver", DestinationAgent: "inbox",
		CallerKID: identity.Fingerprint(cp), Operation: action.Operation, MessageKind: action.MessageKind,
		Scope: []string{action.Operation}, RequestID: requestID, ActionDigest: ad,
		IssuedAt: at(-40000), NotBefore: at(-40000), NotAfter: at(20000), SingleUse: true,
	}
	p := delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: c.Domain, Seq: 1,
		RosterSeq: 3, RosterDigest: c.RosterDigest, IssuedAt: at(-60000), NotAfter: at(90000),
		KeyID: identity.Fingerprint(policyKey.Public().(ed25519.PublicKey)),
		Rules: []delegationpolicy.Rule{{RuleID: "one", Enabled: true, Issuer: "issuer",
			IssuerKey: identity.SignKeyString(ip), SubjectNode: "origin", SubjectAgent: "caller",
			CallerKey: identity.SignKeyString(cp), RepresentedAgent: "sender", AudienceNode: "receiver",
			DestinationAgent: "inbox", Operation: action.Operation, MessageKind: action.MessageKind,
			MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "status",
			StatusKey: identity.SignKeyString(bytes.Repeat([]byte{3}, 32))}}}
	if editPolicy != nil {
		editPolicy(&p)
	}
	praw, err := delegationpolicy.Sign(&p, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	pd, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c.PolicyDigest = pd
	if editCred != nil {
		editCred(&c)
	}
	craw, err := credential.SignV2(&c, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{cred: c, req: Request{
		LocalNode: "origin", Action: *action, Data: data, CredentialRaw: craw, PolicyRaw: praw,
		PolicyKey: policyKey.Public().(ed25519.PublicKey), Caller: caller,
		MsgID: messageID, ProofID: proofID, CreatedAt: at(0), Deadline: at(10000),
		RecipientKey: rcptPriv.PublicKey(), EnvelopeSigner: agentKey,
		Trusted: delegationclock.TrustedTime{Now: now},
	}}
}

func expect(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestPrepareRoundTrip(t *testing.T) {
	for _, schema := range []string{"text", "task", "reply"} {
		t.Run(schema, func(t *testing.T) {
			f := newFixture(t, schema, nil, nil)
			wantCorr := ""
			if schema == "reply" {
				corr := "thread-1"
				f.req.Action.Parameters.CorrelationID = &corr
				wantCorr = corr
				ad, err := f.req.Action.Digest()
				if err != nil {
					t.Fatal(err)
				}
				c := f.cred
				c.ActionDigest = ad
				raw, err := credential.SignV2(&c, issuer)
				if err != nil {
					t.Fatal(err)
				}
				f.req.CredentialRaw = raw
			}
			out, err := Prepare(f.req)
			if err != nil {
				t.Fatal(err)
			}
			if err := envelope.ValidateProtectedOuter(out.Envelope); err != nil {
				t.Fatal(err)
			}
			if err := envelope.VerifySignature(out.Envelope, agentKey.Public().(ed25519.PublicKey)); err != nil {
				t.Fatal(err)
			}
			if _, err := envelope.VerifyRaw(out.Envelope, agentKey.Public().(ed25519.PublicKey)); !errors.Is(err, envelope.ErrProtectedNotEnabled) {
				t.Fatalf("ordinary verification accepted protected envelope: %v", err)
			}
			e, err := envelope.Parse(out.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			if e.Kind != envelope.KindProtected || e.From != "origin" || e.FromAgent != "sender" || e.To != "receiver" ||
				e.ToAgent != "inbox" || e.IdempotencyKey != requestID || e.MsgID != messageID || e.RosterSeq != 3 ||
				e.CreatedAt != at(0) || e.Deadline != at(10000) || e.Delegation != "" || len(e.PayloadRefs) != 0 ||
				e.Payload.ContentType != ProtectedContentType || e.KeyID != identity.Fingerprint(agentKey.Public().(ed25519.PublicKey)) {
				t.Fatalf("outer fields: %+v", e)
			}
			if schema == "reply" {
				if e.InReplyTo != replyTo || e.CorrelationID != wantCorr {
					t.Fatalf("reply fields %q %q", e.InReplyTo, e.CorrelationID)
				}
			} else if e.InReplyTo != "" || e.CorrelationID != "" {
				t.Fatal("unexpected reply fields")
			}
			plain, err := envelope.Open(e.Payload, rcptPriv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(plain, out.Plaintext) || envelope.PayloadHash(plain) != e.PayloadHash || int64(len(plain)) != e.Payload.Size {
				t.Fatal("plaintext binding")
			}
			canon, err := jcs.Transform(plain)
			if err != nil || !bytes.Equal(canon, plain) {
				t.Fatal("plaintext is not JCS")
			}
			p, err := delegationpayload.VerifyProtected(plain, caller.Public().(ed25519.PublicKey), issuer.Public().(ed25519.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(p.Data, f.req.Data) || p.Proof.MsgID != messageID || p.Proof.ProofID != proofID ||
				p.Proof.CredentialDigest != out.CredentialDigest || p.Proof.ActionDigest != out.ActionDigest {
				t.Fatal("protected document contents")
			}
			var members map[string]json.RawMessage
			if err := json.Unmarshal(out.Envelope, &members); err != nil {
				t.Fatal(err)
			}
			if _, ok := members["delegation"]; ok {
				t.Fatal("delegation present")
			}
			if _, ok := members["payload_refs"]; ok {
				t.Fatal("payload_refs present")
			}
			doc, _ := jcs.Transform(out.Envelope)
			if digest(doc) != out.EnvelopeDigest {
				t.Fatal("envelope digest")
			}
		})
	}
}

func TestGeneratedIdentifiers(t *testing.T) {
	f := newFixture(t, "text", nil, nil)
	f.req.MsgID, f.req.ProofID = "", ""
	out, err := Prepare(f.req)
	if err != nil {
		t.Fatal(err)
	}
	if !uuid(out.MsgID) || !uuid(out.ProofID) || out.MsgID == requestID {
		t.Fatalf("ids %q %q", out.MsgID, out.ProofID)
	}
	again, err := Prepare(f.req)
	if err != nil {
		t.Fatal(err)
	}
	if again.MsgID == out.MsgID || again.ProofID == out.ProofID {
		t.Fatal("identifiers reused")
	}
}

func TestReplyEmptyCorrelationAbsent(t *testing.T) {
	f := newFixture(t, "reply", nil, nil)
	out, err := Prepare(f.req)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(out.Envelope, &members); err != nil {
		t.Fatal(err)
	}
	_, corr := members["correlation_id"]
	var inReply string
	_ = json.Unmarshal(members["in_reply_to"], &inReply)
	if corr || inReply != replyTo {
		t.Fatalf("reply members correlation=%v in_reply_to=%q", corr, inReply)
	}
}

func TestPrepareRejections(t *testing.T) {
	cases := []struct {
		name string
		edit func(*fixture)
		want error
	}{
		{"local node", func(f *fixture) { f.req.LocalNode = "elsewhere" }, ErrBinding},
		{"invalid local node uppercase", func(f *fixture) { f.req.LocalNode = "ORIGIN" }, ErrInvalid},
		{"invalid local node space", func(f *fixture) { f.req.LocalNode = "bad node" }, ErrInvalid},
		{"payload changed", func(f *fixture) { f.req.Data = []byte("other") }, ErrBinding},
		{"empty payload", func(f *fixture) { f.req.Data = nil }, ErrInvalid},
		{"zero byte payload", func(f *fixture) { f.req.Data = []byte{'a', 0} }, ErrInvalid},
		{"invalid utf8", func(f *fixture) { f.req.Data = []byte{0xff} }, ErrInvalid},
		{"oversize payload", func(f *fixture) { f.req.Data = bytes.Repeat([]byte{'a'}, 8193) }, ErrInvalid},
		{"msg id equals request", func(f *fixture) { f.req.MsgID = requestID }, ErrInvalid},
		{"bad msg id", func(f *fixture) { f.req.MsgID = "nope" }, ErrInvalid},
		{"uppercase msg id", func(f *fixture) { f.req.MsgID = strings.ToUpper(messageID) }, ErrInvalid},
		{"bad proof id", func(f *fixture) { f.req.ProofID = "x" }, ErrInvalid},
		{"wrong caller", func(f *fixture) { f.req.Caller = otherKey }, ErrKey},
		{"nil recipient", func(f *fixture) { f.req.RecipientKey = nil }, ErrInvalid},
		{"nil signer", func(f *fixture) { f.req.EnvelopeSigner = nil }, ErrInvalid},
		{"deadline after credential", func(f *fixture) { f.req.Deadline = at(30000) }, ErrTime},
		{"deadline before creation", func(f *fixture) { f.req.Deadline = at(-1) }, ErrTime},
		{"stale proof", func(f *fixture) { f.req.CreatedAt = at(-31000) }, ErrTime},
		{"noncanonical time", func(f *fixture) { f.req.CreatedAt = "2026-12-12T12:00:00Z" }, ErrTime},
		{"malformed created time", func(f *fixture) { f.req.CreatedAt = "not-a-time" }, ErrTime},
		{"malformed deadline", func(f *fixture) { f.req.Deadline = "not-a-time" }, ErrTime},
		{"expired credential", func(f *fixture) { f.req.Trusted.Now = now.Add(25 * time.Second) }, ErrTime},
		{"zero trusted time", func(f *fixture) { f.req.Trusted = delegationclock.TrustedTime{} }, ErrTime},
		{"action domain", func(f *fixture) { f.req.Action.Domain = "other" }, ErrBinding},
		{"action destination agent", func(f *fixture) { f.req.Action.DestinationAgent = "other" }, ErrRule},
		{"action request id", func(f *fixture) {
			f.req.Action.RequestID = proofID
			f.req.Action.IdempotencyKey = proofID
		}, ErrBinding},
		{"bad policy key", func(f *fixture) { f.req.PolicyKey = otherKey.Public().(ed25519.PublicKey) }, ErrPolicy},
		{"unparseable credential", func(f *fixture) { f.req.CredentialRaw = []byte("{") }, ErrInvalid},
		{"structurally invalid credential", func(f *fixture) { f.req.CredentialRaw = []byte(`{"v":2,"type":"x"}`) }, ErrInvalid},
		{"low order recipient key", func(f *fixture) { f.req.RecipientKey = lowRcpt }, ErrInvalid},
		{"tampered credential", func(f *fixture) {
			f.req.CredentialRaw = bytes.Replace(f.req.CredentialRaw, []byte(`"rule_id":"one"`), []byte(`"rule_id":"two"`), 1)
		}, ErrRule},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "text", nil, nil)
			tc.edit(&f)
			out, err := Prepare(f.req)
			if err == nil || out != nil {
				t.Fatalf("accepted: %v", err)
			}
			if tc.want != nil {
				expect(t, err, tc.want)
			}
		})
	}
}

func TestCredentialAndRuleBindings(t *testing.T) {
	cases := []struct {
		name       string
		cred       func(*credential.CredentialV2)
		pol        func(*delegationpolicy.Policy)
		want       error
		resignWith ed25519.PrivateKey
	}{
		{name: "credential action digest", cred: func(c *credential.CredentialV2) { c.ActionDigest = digest([]byte("x")) }, want: ErrBinding},
		{name: "credential policy digest", cred: func(c *credential.CredentialV2) { c.PolicyDigest = digest([]byte("x")) }, want: ErrBinding},
		{name: "credential roster seq", cred: func(c *credential.CredentialV2) { c.RosterSeq = 4 }, want: ErrBinding},
		{name: "unknown rule", cred: func(c *credential.CredentialV2) { c.RuleID = "missing" }, want: ErrRule},
		{name: "disabled rule", pol: func(p *delegationpolicy.Policy) { p.Rules[0].Enabled = false }, want: ErrRule},
		{name: "lifetime over rule", cred: func(c *credential.CredentialV2) { c.IssuedAt = at(-41000); c.NotBefore = at(-41000) },
			pol: func(p *delegationpolicy.Policy) { p.Rules[0].MaxLifetimeSeconds = 30 }, want: ErrTime},
		{name: "other issuer signature", resignWith: otherKey, want: ErrKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "text", tc.cred, tc.pol)
			if tc.resignWith != nil {
				c := f.cred
				c.IssuerKID = identity.Fingerprint(tc.resignWith.Public().(ed25519.PublicKey))
				raw, err := credential.SignV2(&c, tc.resignWith)
				if err != nil {
					t.Fatal(err)
				}
				f.req.CredentialRaw = raw
			}
			out, err := Prepare(f.req)
			if err == nil || out != nil {
				t.Fatalf("accepted")
			}
			expect(t, err, tc.want)
		})
	}
}

func TestBuildAction(t *testing.T) {
	in, data := input("text")
	a, err := BuildAction(in, data)
	if err != nil {
		t.Fatal(err)
	}
	if a.MessageKind != "msg.text" || a.IdempotencyKey != requestID || a.PayloadDigest != digest(data) {
		t.Fatalf("%+v", a)
	}
	in.Operation = "send.file"
	if _, err := BuildAction(in, data); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	in, _ = input("text")
	if _, err := BuildAction(in, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	in, data = input("reply")
	in.Parameters.CorrelationID = nil
	if _, err := BuildAction(in, data); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reply without correlation accepted: %v", err)
	}
	in, data = input("text")
	in.DestinationNode = "other"
	if _, err := BuildAction(in, data); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	in, data = input("text")
	if _, err := BuildAction(in, bytes.Repeat([]byte{'a'}, 8192)); err != nil {
		t.Fatalf("8192 byte payload refused: %v", err)
	}
}

func TestPayloadLimitBoundaryAccepted(t *testing.T) {
	f := newFixture(t, "text", nil, nil)
	data := bytes.Repeat([]byte{'b'}, 8192)
	f.req.Data = data
	f.req.Action.PayloadDigest = digest(data)
	ad, err := f.req.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c := f.cred
	c.ActionDigest = ad
	raw, err := credential.SignV2(&c, issuer)
	if err != nil {
		t.Fatal(err)
	}
	f.req.CredentialRaw = raw
	if _, err := Prepare(f.req); err != nil {
		t.Fatal(err)
	}
}

// signPolicyRaw signs a policy body without the policy package's structural
// checks. It lets Prepare show which gate rejects a malformed policy.
func signPolicyRaw(t *testing.T, p *delegationpolicy.Policy, priv ed25519.PrivateKey) []byte {
	t.Helper()
	unsigned := *p
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	p.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	raw, err := jcs.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicyGuardsRejectBeforeMatchRule(t *testing.T) {
	cases := []struct {
		name   string
		schema string
		edit   func(*delegationpolicy.Policy)
	}{
		{"bounded freshness on reply", "reply", func(p *delegationpolicy.Policy) { p.Rules[0].Freshness = "bounded" }},
		{"invalid freshness", "text", func(p *delegationpolicy.Policy) { p.Rules[0].Freshness = "loose" }},
		{"malformed caller key", "text", func(p *delegationpolicy.Policy) { p.Rules[0].CallerKey = "ed25519:nothex" }},
		{"malformed issuer key", "text", func(p *delegationpolicy.Policy) { p.Rules[0].IssuerKey = "not-a-key" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.schema, nil, nil)
			p, err := delegationpolicy.Parse(f.req.PolicyRaw)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(p)
			if _, err := delegationpolicy.Sign(p, policyKey); !errors.Is(err, delegationpolicy.ErrInvalid) {
				t.Fatalf("policy sign accepted malformed policy: %v", err)
			}
			f.req.PolicyRaw = signPolicyRaw(t, p, policyKey)
			out, err := Prepare(f.req)
			if err == nil || out != nil {
				t.Fatal("accepted")
			}
			expect(t, err, ErrPolicy)
		})
	}
}

func TestMatchRuleRejections(t *testing.T) {
	rule := func(operation, kind, freshness string) *delegationpolicy.Policy {
		return &delegationpolicy.Policy{Rules: []delegationpolicy.Rule{{RuleID: "one", Enabled: true, Issuer: "issuer",
			SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
			AudienceNode: "receiver", DestinationAgent: "inbox",
			Operation: operation, MessageKind: kind, Freshness: freshness}}}
	}
	cred := &credential.CredentialV2{RuleID: "one", Issuer: "issuer"}
	cases := []struct {
		name      string
		operation string
		kind      string
		freshness string
		want      error
	}{
		{"bounded freshness on reply", "send.reply", "msg.reply", "bounded", ErrRule},
		{"invalid freshness", "send.text", "msg.text", "loose", ErrRule},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &delegationexchange.Action{SubjectNode: "origin", SubjectAgent: "caller",
				RepresentedAgent: "sender", AudienceNode: "receiver", DestinationAgent: "inbox",
				Operation: tc.operation, MessageKind: tc.kind}
			_, err := matchRule(rule(tc.operation, tc.kind, tc.freshness), cred, a)
			expect(t, err, tc.want)
		})
	}
}
