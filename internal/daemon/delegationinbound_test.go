package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestPrepareDelegationInboundUnavailable(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	if _, err := b.beginInbound().prepareDelegationInbound(receiver.Inbound{Plaintext: []byte("{")}); err == nil || errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("malformed should reach parser: %v", err)
	}
	b.cfg.DelegationReceiverEnabled = false
	if _, err := b.beginInbound().prepareDelegationInbound(receiver.Inbound{}); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("disabled: %v", err)
	}
	b.cfg.DelegationReceiverEnabled = true
	policy := b.delegationPolicy
	b.delegationPolicy = nil
	if _, err := b.beginInbound().prepareDelegationInbound(receiver.Inbound{}); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("missing policy: %v", err)
	}
	b.delegationPolicy = policy
}

func protectedOuterFixture(t *testing.T) ([]byte, receiver.Inbound, envelope.Envelope) {
	t.Helper()
	plain := []byte(`{"v":1}`)
	now := time.Now().UTC()
	e := envelope.Envelope{
		V: envelope.Version, Kind: envelope.KindProtected, From: "a", FromAgent: "sender", To: "b", ToAgent: "inbox",
		MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(), CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)),
		RosterSeq: 1, PayloadHash: envelope.PayloadHash(plain),
		Payload: &envelope.Payload{Enc: envelope.EncScheme, RcptKey: "b", CT: "opaque", Size: 4, ContentType: "application/vnd.a2a.delegation.v1+json"},
		KeyID:   "k1", Sig: "opaque",
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	in := receiver.Inbound{Plaintext: plain, Envelope: delegationpayload.EnvelopeBinding{
		MsgID: e.MsgID, From: e.From, FromAgent: e.FromAgent, To: e.To, ToAgent: e.ToAgent,
		IdempotencyKey: e.IdempotencyKey, CreatedAt: e.CreatedAt, Deadline: e.Deadline, RosterSeq: e.RosterSeq,
	}}
	return raw, in, e
}

func TestDelegationEnvelopeDigest(t *testing.T) {
	raw, in, e := protectedOuterFixture(t)
	a, err := delegationEnvelopeDigest(raw, in)
	if err != nil {
		t.Fatal(err)
	}
	j, err := jcs.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	b, err := delegationEnvelopeDigest(j, in)
	if err != nil || a != b || len(a) != len("sha256:")+64 || a[:7] != "sha256:" {
		t.Fatalf("not canonical: %q %q %v", a, b, err)
	}
	for name, bad := range map[string][]byte{
		"empty": []byte(`{}`), "array": []byte(`[]`), "string": []byte(`"x"`),
		"wrapper": json.RawMessage(`{"attempt":1,"sent_at":"x","envelope":` + string(raw) + `}`),
	} {
		if _, err := delegationEnvelopeDigest(bad, in); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	bad := in
	bad.Envelope.MsgID = ids.UUIDv7()
	if _, err := delegationEnvelopeDigest(raw, bad); err == nil {
		t.Fatal("mismatched binding accepted")
	}
	bad = in
	bad.Plaintext = []byte("other")
	if _, err := delegationEnvelopeDigest(raw, bad); err == nil {
		t.Fatal("wrong payload hash accepted")
	}
}
func TestAdmitDelegationInboundUnavailable(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	if _, _, err := b.beginInbound().admitDelegationInbound(nil, receiver.Inbound{}, nil, delegationclock.TrustedTime{}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("nil ctx: %v", err)
	}
	if _, _, err := b.beginInbound().admitDelegationInbound(context.Background(), receiver.Inbound{Plaintext: []byte("{")}, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); err == nil || errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("malformed should reach parser: %v", err)
	}
}

func TestVerifyProtectedEnvelopeSignature(t *testing.T) {
	a, b, _, _, _, _, _ := receiverFixture(t)
	plain := []byte(`{"v":1}`)
	now := time.Now().UTC()
	e := envelope.Envelope{
		V: envelope.Version, Kind: envelope.KindProtected, From: a.cfg.NodeID, FromAgent: agenttok.OperatorAgent,
		To: b.cfg.NodeID, ToAgent: "inbox", MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(),
		CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)), RosterSeq: 1,
		PayloadHash: envelope.PayloadHash(plain),
		Payload:     &envelope.Payload{Enc: envelope.EncScheme, RcptKey: b.cfg.NodeID, CT: "opaque", Size: 4, ContentType: "application/vnd.a2a.delegation.v1+json"},
		KeyID:       a.keys.KeyID(),
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := envelope.CanonicalRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(a.keys.Sign, canonical))
	raw, err = json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.verifyProtectedEnvelopeSignature(&e, raw); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	bad := e
	bad.Sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	badRaw, _ := json.Marshal(bad)
	if err := b.verifyProtectedEnvelopeSignature(&bad, badRaw); err == nil {
		t.Fatal("zero signature accepted")
	}
	bad = e
	bad.KeyID = b.keys.KeyID()
	badRaw, _ = json.Marshal(bad)
	if err := b.verifyProtectedEnvelopeSignature(&bad, badRaw); err == nil {
		t.Fatal("wrong key id accepted")
	}
}

func TestAdmitDelegationInboundRejectsBadOuterSignatureBeforePrepare(t *testing.T) {
	a, b, _, _, _, _, _ := receiverFixture(t)
	plain := []byte(`{"v":1}`)
	now := time.Now().UTC()
	e := envelope.Envelope{
		V: envelope.Version, Kind: envelope.KindProtected, From: a.cfg.NodeID, FromAgent: agenttok.OperatorAgent,
		To: b.cfg.NodeID, ToAgent: "inbox", MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(),
		CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)), RosterSeq: 1,
		PayloadHash: envelope.PayloadHash(plain),
		Payload:     &envelope.Payload{Enc: envelope.EncScheme, RcptKey: b.cfg.NodeID, CT: "opaque", Size: 4, ContentType: "application/vnd.a2a.delegation.v1+json"},
		KeyID:       a.keys.KeyID(), Sig: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	in := receiver.Inbound{Plaintext: []byte("{"), Envelope: delegationpayload.EnvelopeBinding{
		MsgID: e.MsgID, From: e.From, FromAgent: e.FromAgent, To: e.To, ToAgent: e.ToAgent,
		IdempotencyKey: e.IdempotencyKey, CreatedAt: e.CreatedAt, Deadline: e.Deadline, RosterSeq: e.RosterSeq,
	}}
	if _, _, err := b.beginInbound().admitDelegationInbound(context.Background(), in, raw, delegationclock.TrustedTime{Now: now}, true, false, nil, nil); err == nil || err.Error() != "bad_signature" {
		t.Fatalf("want bad_signature before prepare: %v", err)
	}
}

func TestAdmitDelegationInboundValidOuterReachesPrepare(t *testing.T) {
	a, b, _, _, _, _, _ := receiverFixture(t)
	plain := []byte("{")
	now := time.Now().UTC()
	e := envelope.Envelope{
		V: envelope.Version, Kind: envelope.KindProtected, From: a.cfg.NodeID, FromAgent: agenttok.OperatorAgent,
		To: b.cfg.NodeID, ToAgent: "inbox", MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(),
		CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)), RosterSeq: 1,
		PayloadHash: envelope.PayloadHash(plain),
		Payload:     &envelope.Payload{Enc: envelope.EncScheme, RcptKey: b.cfg.NodeID, CT: "opaque", Size: 1, ContentType: "application/vnd.a2a.delegation.v1+json"},
		KeyID:       a.keys.KeyID(),
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := envelope.CanonicalRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(a.keys.Sign, canonical))
	raw, _ = json.Marshal(e)
	in := receiver.Inbound{Plaintext: plain, Envelope: delegationpayload.EnvelopeBinding{
		MsgID: e.MsgID, From: e.From, FromAgent: e.FromAgent, To: e.To, ToAgent: e.ToAgent,
		IdempotencyKey: e.IdempotencyKey, CreatedAt: e.CreatedAt, Deadline: e.Deadline, RosterSeq: e.RosterSeq,
	}}
	if _, _, err := b.beginInbound().admitDelegationInbound(context.Background(), in, raw, delegationclock.TrustedTime{Now: now}, true, false, nil, nil); err == nil || err.Error() == "bad_signature" {
		t.Fatalf("valid outer should reach prepare: %v", err)
	}
}

func TestAdmitDelegationInboundFailsClosedWhenComponentsUnavailable(t *testing.T) {
	cases := []struct {
		name string
		kill func(*Node)
	}{
		{"receiver disabled", func(n *Node) { n.cfg.DelegationReceiverEnabled = false }},
		{"challenges unavailable", func(n *Node) { n.delegationChallenges = nil }},
		{"admission unavailable", func(n *Node) { n.delegationAdmission = nil }},
		{"availability unavailable", func(n *Node) { n.delegationAvailability = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, b, _, _, _, _, _ := receiverFixture(t)
			tc.kill(b.Node)
			if _, _, err := b.beginInbound().admitDelegationInbound(context.Background(), receiver.Inbound{}, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
				t.Fatalf("want unavailable: %v", err)
			}
		})
	}
	t.Run("missing trusted time", func(t *testing.T) {
		_, b, _, _, _, _, _ := receiverFixture(t)
		if _, _, err := b.beginInbound().admitDelegationInbound(context.Background(), receiver.Inbound{}, nil, delegationclock.TrustedTime{}, true, false, nil, nil); err == nil || err.Error() != "missing trusted time" {
			t.Fatalf("want missing trusted time: %v", err)
		}
	})
}

func TestProtectedInboundForEnvelope(t *testing.T) {
	reply := "0192f1a0-0001-7000-8000-000000000005"
	corr := "c"
	e := &envelope.Envelope{Kind: envelope.KindProtected, MsgID: "msg", From: "origin", FromAgent: "sender", To: "receiver", ToAgent: "inbox",
		IdempotencyKey: "idem", CreatedAt: "t0", Deadline: "t1", RosterSeq: 9, InReplyTo: reply, CorrelationID: corr}
	in := protectedInboundForEnvelope(e, delegationpath.SyncRequest, []byte("data"))
	if in.OuterKind != "delegation.protected" || in.Path != delegationpath.SyncRequest || in.NodeID != "" || in.Selector != nil ||
		in.PolicyRaw != nil || in.PolicyKey != nil || !in.Trusted.Now.IsZero() || string(in.Plaintext) != "data" {
		t.Fatalf("bad inbound: %+v", in)
	}
	b := in.Envelope
	if b.MsgID != "msg" || b.From != "origin" || b.FromAgent != "sender" || b.To != "receiver" || b.ToAgent != "inbox" ||
		b.IdempotencyKey != "idem" || b.CreatedAt != "t0" || b.Deadline != "t1" || b.RosterSeq != 9 ||
		b.InReplyTo == nil || *b.InReplyTo != reply || b.CorrelationID == nil || *b.CorrelationID != corr {
		t.Fatalf("bad binding: %+v", b)
	}
	if in2 := protectedInboundForEnvelope(nil, delegationpath.SyncRequest, nil); in2.OuterKind != "" || in2.Envelope.InReplyTo != nil {
		t.Fatalf("nil envelope: %+v", in2)
	}
}

func TestAdmitProtectedEnvelopeEntry(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	if _, _, err := b.beginInbound().admitProtectedEnvelope(context.Background(), nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); err == nil || errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("malformed should fail at parse: %v", err)
	}
	if _, _, err := b.beginInbound().admitProtectedEnvelope(context.Background(), nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{}, true, false, nil, nil); err == nil || err.Error() != "missing trusted time" {
		t.Fatalf("want missing trusted time: %v", err)
	}
	_, c, _, _, _, _, _ := receiverFixture(t)
	c.cfg.DelegationReceiverEnabled = false
	if _, _, err := c.beginInbound().admitProtectedEnvelope(context.Background(), nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("want unavailable: %v", err)
	}
}

func TestAdmitProtectedEnvelopeEntryHardening(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	now := time.Now().UTC()
	if _, _, err := b.beginInbound().admitProtectedEnvelope(nil, nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{Now: now}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("nil ctx: %v", err)
	}
	for _, kill := range []func(*Node){
		func(n *Node) { n.delegationChallenges = nil },
		func(n *Node) { n.delegationAdmission = nil },
		func(n *Node) { n.delegationAvailability = nil },
	} {
		_, n, _, _, _, _, _ := receiverFixture(t)
		kill(n.Node)
		if _, _, err := n.beginInbound().admitProtectedEnvelope(context.Background(), nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{Now: now}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
			t.Fatalf("missing component: %v", err)
		}
	}
	_, c, _, _, _, _, _ := receiverFixture(t)
	outer := envelope.Envelope{V: envelope.Version, Kind: envelope.KindText, From: c.cfg.NodeID, FromAgent: agenttok.OperatorAgent,
		To: c.cfg.NodeID, ToAgent: "inbox", MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(),
		CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)), RosterSeq: 1,
		PayloadHash: envelope.PayloadHash([]byte("x")), Payload: &envelope.Payload{Enc: envelope.EncScheme, RcptKey: c.cfg.NodeID, CT: "opaque", Size: 1, ContentType: "text/plain"}}
	raw, err := json.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.beginInbound().admitProtectedEnvelope(context.Background(), raw, delegationpath.SyncRequest, []byte("x"), delegationclock.TrustedTime{Now: now}, true, false, nil, nil); err == nil || err.Error() != "not a protected envelope" {
		t.Fatalf("ordinary kind: %v", err)
	}
}

func TestNilNodeProtectedEntries(t *testing.T) {
	var n *Node
	if _, err := n.beginInbound().prepareDelegationInbound(receiver.Inbound{}); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("prepare: %v", err)
	}
	if _, _, err := n.beginInbound().admitDelegationInbound(context.Background(), receiver.Inbound{}, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("admit: %v", err)
	}
	if _, _, err := n.beginInbound().admitProtectedEnvelope(context.Background(), nil, delegationpath.SyncRequest, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("entry: %v", err)
	}
}

func TestPrepareDelegationInboundSuccess(t *testing.T) {
	a, b := capabilityPair(t, nil)
	installProtection(t, a, dp.RequiredFresh)
	installProtection(t, b, dp.RequiredFresh)
	callerPub, caller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		r := &p.Rules[0]
		r.CallerKey = identity.SignKeyString(callerPub)
		r.Issuer, r.IssuerKey = "hub", identity.SignKeyString(issuerPub)
		r.SubjectNode, r.AudienceNode = "b", "a"
		r.StatusNode, r.StatusKey = "b", b.pub.SignKey
	})
	a.delegationPolicy = p
	a.cfg.DelegationPolicyEnabled, a.cfg.DelegationPolicyKey = b.cfg.DelegationPolicyEnabled, b.cfg.DelegationPolicyKey
	status, err := ds.CreateStore(filepath.Join(b.dataDir, "state", "delegation-status"),
		filepath.Join(b.dataDir, "protected", "delegation-status.head"), b.keys.Sign,
		ds.Config{Domain: p.Domain, Issuer: "hub", RuleID: "text", StatusNode: "b", StatusKID: identity.Fingerprint(b.keys.Sign.Public().(ed25519.PublicKey))})
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationStatusEnabled = true
	b.cfg.DelegationStatusRuleID = "text"
	status, err = b.loadDelegationStatus()
	if err != nil {
		t.Fatal(err)
	}
	b.delegationStatus = status
	t.Cleanup(func() { _ = status.Close() })
	a.cfg.DelegationReceiverEnabled = true
	r := &p.Rules[0]
	now := time.Now().UTC().Truncate(time.Millisecond)
	msgID, requestID, proofID := ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
	data := []byte("hello")
	created, deadline := ids.Format(now), ids.Format(now.Add(10*time.Second))
	notBefore, notAfter := ids.Format(now.Add(-5*time.Second)), ids.Format(now.Add(30*time.Second))
	action := &dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: requestID, IdempotencyKey: requestID,
		SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, RepresentedAgent: r.RepresentedAgent,
		AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
		Operation: r.Operation, MessageKind: r.MessageKind,
		PayloadDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(data)),
		Parameters:    dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}}
	actionDigest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cred := &credential.CredentialV2{V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: r.Issuer,
		IssuerKID: identity.Fingerprint(issuerPub), Domain: p.Domain, RuleID: r.RuleID,
		RosterSeq: uint64(p.RosterSeq), RosterDigest: p.RosterDigest, PolicySeq: uint64(p.Seq), PolicyDigest: policyDigest,
		SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, CallerKID: identity.Fingerprint(callerPub),
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode,
		DestinationAgent: r.DestinationAgent, Scope: []string{r.Operation}, Operation: r.Operation, MessageKind: r.MessageKind,
		RequestID: requestID, ActionDigest: actionDigest, SingleUse: true, IssuedAt: notBefore, NotBefore: notBefore, NotAfter: notAfter}
	credRaw, err := credential.SignV2(cred, issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	proof := &delegationpayload.Proof{V: 1, Type: delegationpayload.ProofType, Domain: p.Domain,
		CallerKID: identity.Fingerprint(callerPub), SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode,
		CredentialDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(credRaw)), ActionDigest: actionDigest,
		RequestID: requestID, MsgID: msgID, IdempotencyKey: requestID, ProofID: proofID,
		CreatedAt: created, Deadline: deadline}
	proofRaw, err := delegationpayload.SignProof(proof, caller)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(map[string]any{"v": 1, "type": delegationpayload.ProtectedType, "action": action,
		"credential": json.RawMessage(credRaw), "proof": json.RawMessage(proofRaw), "data": base64.StdEncoding.EncodeToString(data)})
	if err != nil {
		t.Fatal(err)
	}
	in := receiver.Inbound{Path: delegationpath.SyncRequest, OuterKind: string(envelope.KindProtected), Plaintext: plain,
		Trusted: delegationclock.TrustedTime{Now: now.Add(time.Second), Uncertainty: time.Second},
		Envelope: delegationpayload.EnvelopeBinding{MsgID: msgID, From: r.SubjectNode, FromAgent: r.RepresentedAgent,
			To: r.AudienceNode, ToAgent: r.DestinationAgent, IdempotencyKey: requestID, CreatedAt: created, Deadline: deadline, RosterSeq: uint64(p.RosterSeq)}}
	prepared, err := a.beginInbound().prepareDelegationInbound(in)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Protected == nil || prepared.Rule == nil || prepared.Policy == nil ||
		prepared.Protected.Credential.ID != cred.ID || prepared.Protected.Action.Operation != r.Operation ||
		prepared.Rule.RuleID != r.RuleID || prepared.PolicyDigest != policyDigest || prepared.RequiredFreshness != "fresh" ||
		prepared.ActionDigest != actionDigest || prepared.CredentialDigest != proof.CredentialDigest {
		t.Fatalf("unexpected prepared: %+v", prepared)
	}
	app, err := prepared.Application()
	if err != nil || app.MessageKind != "msg.text" || app.ContentType != dx.TextContentType ||
		string(app.Data) != "hello" || app.RepresentedAgent != r.RepresentedAgent || app.DestinationAgent != r.DestinationAgent ||
		app.Operation != "send.text" || app.Schema != "text" || app.DestinationNode != r.AudienceNode {
		t.Fatalf("application view: %+v, %v", app, err)
	}
	target, ok := b.rosterNode("a")
	if !ok {
		t.Fatal("receiver missing from sender roster")
	}
	encPub, err := identity.ParseEncKey(target.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.Seal(plain, "application/vnd.a2a.delegation.v1+json", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	outer := envelope.Envelope{V: envelope.Version, Kind: envelope.KindProtected,
		From: r.SubjectNode, FromAgent: r.RepresentedAgent, To: r.AudienceNode, ToAgent: r.DestinationAgent,
		MsgID: msgID, IdempotencyKey: requestID, CreatedAt: created, Deadline: deadline, RosterSeq: uint64(p.RosterSeq),
		PayloadHash: envelope.PayloadHash(plain), Payload: sealed, KeyID: b.keys.KeyID()}
	outerRaw, err := envelope.Sign(&outer, b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.verifyProtectedEnvelopeSignature(&outer, outerRaw); err != nil {
		t.Fatalf("outer signature: %v", err)
	}
	digest, err := delegationEnvelopeDigest(outerRaw, in)
	if err != nil || len(digest) != len("sha256:")+64 {
		t.Fatalf("envelope digest: %q, %v", digest, err)
	}
	audit, err := delegationaudit.Create(filepath.Join(a.dataDir, "state", "delegation-audit"),
		filepath.Join(a.dataDir, "protected", "delegation-audit.head"), a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegationavailability.CreateStore(filepath.Join(a.dataDir, "state", "delegation-availability"),
		filepath.Join(a.dataDir, "protected", "delegation-availability.head"), a.keys.Sign); err != nil {
		t.Fatal(err)
	}
	adm, err := delegationadmission.Create(filepath.Join(a.dataDir, "state", "delegation-admission"),
		filepath.Join(a.dataDir, "protected", "delegation-admission.head"), a.keys.Sign, audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := adm.Close(); err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.loadDelegationReceiver(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.delegationAdmission != nil {
			_ = a.delegationAdmission.Close()
		}
		if a.delegationAvailability != nil {
			_ = a.delegationAvailability.Close()
		}
		if a.delegationAudit != nil {
			_ = a.delegationAudit.Close()
		}
	})
	trusted := delegationclock.TrustedTime{Now: now, Uncertainty: time.Second}
	if _, err := a.beginInbound().admitProtectedInbound(context.Background(), &outer, outerRaw, delegationpath.SyncRequest, trusted, true, false, nil, nil); err == nil {
		t.Fatal("unknown credential admitted protected envelope")
	}
	if _, err := status.RegisterCredential(credRaw); err != nil {
		t.Fatal(err)
	}
	missing := a.acceptInbound("b", envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: outerRaw}, pathPushedByPeer)
	if missing.Status != store.AnswerRejected || missing.Reason != "protected_unavailable" || len(missing.Receipt) == 0 {
		t.Fatalf("missing clock answer: %+v", missing)
	}
	if rc := a.storedReceipt("b", msgID, missing.Receipt); rc == nil || rc.CorrelationID != envelope.StageRejected {
		t.Fatalf("missing clock rejection receipt: %+v", rc)
	}
	createDelegationClockForTest(t, a)
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 1000
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	ans := a.acceptInbound("b", envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: outerRaw}, pathPushedByPeer)
	if ans.MsgID != msgID || ans.Status != store.AnswerAccepted || len(ans.Receipt) == 0 {
		t.Fatalf("sync answer status=%q reason=%q receipt=%d", ans.Status, ans.Reason, len(ans.Receipt))
	}
	rcEnvelope := a.storedReceipt("b", msgID, ans.Receipt)
	if rcEnvelope == nil {
		t.Fatal("receipt does not verify")
	}
	key, _, ok := b.encryptionKey(rcEnvelope.Payload.RcptKey)
	if !ok {
		t.Fatal("receipt key missing")
	}
	rcPlain, err := envelope.Open(rcEnvelope.Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	var rc envelope.Receipt
	if err := json.Unmarshal(rcPlain, &rc); err != nil {
		t.Fatal(err)
	}
	receiptAt, err := ids.Parse(rc.At)
	if err != nil || receiptAt.Before(now) || receiptAt.After(now.Add(2*time.Second)) {
		t.Fatalf("receipt time: %+v, %v", rc, err)
	}
	if rc.For != msgID || rc.Stage != envelope.StageAccepted || rc.Detail != "delegation.v1 "+digest {
		t.Fatalf("receipt binding: %+v", rc)
	}
	retry, err := a.beginInbound().admitProtectedInbound(context.Background(), &outer, outerRaw, delegationpath.SyncRequest, trusted, true, false, nil, nil)
	if err != nil || retry == nil || retry.Created || string(retry.Receipt) != string(ans.Receipt) {
		t.Fatalf("retry: %+v, %v", retry, err)
	}
	if _, ok := a.st.GetIn("b", msgID); ok {
		t.Fatal("protected admission stored an inbox row")
	}
	bad := outer
	bad.Sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	badRaw, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.beginInbound().admitProtectedInbound(context.Background(), &bad, badRaw, delegationpath.SyncRequest, trusted, true, false, nil, nil); err == nil || err.Error() != "bad_signature" {
		t.Fatalf("tampered outer signature: %v", err)
	}
	badHash := outer
	badHash.PayloadHash = envelope.PayloadHash([]byte("different"))
	badHashRaw, err := envelope.Sign(&badHash, b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.beginInbound().admitProtectedInbound(context.Background(), &badHash, badHashRaw, delegationpath.SyncRequest, trusted, true, false, nil, nil); err == nil || err.Error() != "payload binding mismatch" {
		t.Fatalf("mismatched payload hash: %v", err)
	}
	noKey := outer
	payloadCopy := *sealed
	payloadCopy.RcptKey = "sha256:" + strings.Repeat("00", 32)
	noKey.Payload = &payloadCopy
	noKeyRaw, err := envelope.Sign(&noKey, b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.beginInbound().admitProtectedInbound(context.Background(), &noKey, noKeyRaw, delegationpath.SyncRequest, trusted, true, false, nil, nil); err == nil || err.Error() != "payload key unavailable" {
		t.Fatalf("unknown payload key: %v", err)
	}

	// A protected operation also pins its selector before opening the
	// envelope. The identical input must fail a new preparation after a downgrade.
	initAdminAudit(t, a)
	api := newProtectionAPI(t, a)
	inFlight := a.beginInbound()
	api.post(api.operator, protectionBody(t, protectionNext(t, a, dp.Observe), a.keys.Sign, "observe_rule"), 200)
	if _, err := inFlight.prepareDelegationInbound(in); err != nil {
		t.Fatalf("in-flight preparation lost protection: %v", err)
	}
	if _, err := a.beginInbound().prepareDelegationInbound(in); !errors.Is(err, delegationpath.ErrNotEnforced) {
		t.Fatalf("new protected preparation ignored downgrade: %v", err)
	}
}

func TestLoadDelegationClock(t *testing.T) {
	_, a := capabilityPair(t, nil)
	a.cfg.DelegationReceiverEnabled = false
	if err := a.loadDelegationClock(); err != nil || a.delegationClock != nil {
		t.Fatalf("disabled receiver clock: %v", err)
	}
	a.cfg.DelegationReceiverEnabled = true
	if err := a.loadDelegationClock(); err == nil || a.delegationClock != nil {
		t.Fatalf("missing clock storage: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.dataDir, "state", "delegation-clock")); !os.IsNotExist(err) {
		t.Fatalf("missing clock store was auto-created: %v", err)
	}
	m, err := delegationclock.Create(filepath.Join(a.dataDir, "state", "delegation-clock"),
		filepath.Join(a.dataDir, "protected", "delegation-clock.head"), a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.loadDelegationClock(); err != nil || a.delegationClock == nil {
		t.Fatalf("existing clock storage: %v", err)
	}
	if err := a.delegationClock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDelegationClockSampling(t *testing.T) {
	_, a := capabilityPair(t, nil)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationReceiverEnabled = true
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 1000
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	trusted, err := a.trustedDelegationTime()
	if err != nil || trusted.Now.IsZero() || trusted.Uncertainty != time.Second {
		t.Fatalf("trusted time: %+v, %v", trusted, err)
	}
	if rechecked, err := a.recheckDelegationTime(trusted); err != nil || rechecked.Now.IsZero() {
		t.Fatalf("recheck: %+v, %v", rechecked, err)
	}
	if err := a.delegationClock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.recheckDelegationTime(trusted); err == nil {
		t.Fatal("closed clock monitor recheck succeeded")
	}
}
