package delegationreceiver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	clock "github.com/mmini-bot/a2a/internal/delegationclock"
	path "github.com/mmini-bot/a2a/internal/delegationpath"
	payload "github.com/mmini-bot/a2a/internal/delegationpayload"
	policy "github.com/mmini-bot/a2a/internal/delegationpolicy"
	p "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type object = map[string]any

const (
	request = "0192f1a0-0001-7000-8000-000000000001"
	message = "0192f1a0-0001-7000-8000-000000000002"
	other   = "0192f1a0-0001-7000-8000-000000000003"
)

var (
	caller = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	issuer = ed25519.NewKeyFromSeed(make([]byte, 32))
	cp     = caller.Public().(ed25519.PublicKey)
	ip     = issuer.Public().(ed25519.PublicKey)
	now    = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
)

func at(ms int) string { return ids.Format(now.Add(time.Duration(ms) * time.Millisecond)) }

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hash(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func expect(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func selector(t *testing.T, state p.State) *p.Selector {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.Sign(&p.Change{
		V: 1, Type: p.ChangeType, Domain: "lab&test", ReceiverNode: "receiver", Revision: 1,
		PrevDigest: p.GenesisDigest, DefaultState: state, Rules: []p.Rule{},
		IssuedAt: "2026-12-01T12:00:00.000Z", KeyID: identity.Fingerprint(pub),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := p.CreateStore(filepath.Join(dir, "state"), filepath.Join(dir, "protected", "head"), key, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, s, err := store.Current()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var signer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
var pk = signer.Public().(ed25519.PublicKey)

func fixture(t *testing.T, schema string, state p.State, edit func(*policy.Policy, *credential.CredentialV2)) Request {
	t.Helper()
	return fixtureWithSubject(t, schema, state, "caller", edit)
}

func fixtureWithSubject(t *testing.T, schema string, state p.State, subject string, edit func(*policy.Policy, *credential.CredentialV2)) Request {
	t.Helper()
	data := []byte("a")
	op, kind := "send."+schema, "msg."+schema
	params := object{"v": 1, "schema": schema, "content_type": "text/plain; charset=utf-8"}
	env := payload.EnvelopeBinding{MsgID: message,
		From:           "origin",
		FromAgent:      "sender",
		To:             "receiver",
		ToAgent:        "inbox",
		IdempotencyKey: request,
		CreatedAt:      at(0),
		Deadline:       at(10000),
		RosterSeq:      3}
	if schema == "reply" {
		id := "0192f1a0-0001-7000-8000-000000000005"
		params["in_reply_to"], params["correlation_id"] = id, ""
		env.InReplyTo = &id
	}

	a := object{
		"v": 1, "type": "delegation.action",
		"domain": "lab&test", "subject_node": "origin",
		"subject_agent": subject, "represented_agent": "sender",
		"audience_node": "receiver", "destination_node": "receiver",
		"destination_agent": "inbox", "request_id": request,
		"idempotency_key": request, "operation": op,
		"message_kind": kind, "parameters": params,
		"payload_digest": hash(data),
	}
	ad := hash(encode(t, a))
	c := credential.CredentialV2{
		V: 2, Type: "delegation.credential",
		ID: "0192f1a0-0001-7000-8000-000000000004", Issuer: "issuer",
		IssuerKID: identity.Fingerprint(ip), Domain: "lab&test",
		RuleID: "one", RosterSeq: 3,
		RosterDigest: hash(nil), PolicySeq: 1,
		SubjectNode:  "origin",
		SubjectAgent: subject, RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver",
		DestinationAgent: "inbox", CallerKID: identity.Fingerprint(cp),
		Operation: op, MessageKind: kind,
		Scope: []string{op}, RequestID: request,
		ActionDigest: ad, IssuedAt: at(-40000),
		NotBefore: at(-40000), NotAfter: at(20000),
		SingleUse: true,
	}
	freshness := "fresh"
	if state == p.RequiredBounded {
		freshness = "bounded"
	}
	doc := policy.Policy{V: 1,
		Type:         policy.DocType,
		Domain:       c.Domain,
		Seq:          1,
		RosterSeq:    3,
		RosterDigest: c.RosterDigest,
		IssuedAt:     at(-60000),
		NotAfter:     at(90000),
		KeyID:        identity.Fingerprint(pk),
		Rules: []policy.Rule{{RuleID: c.RuleID,
			Enabled:            true,
			Issuer:             c.Issuer,
			IssuerKey:          identity.SignKeyString(ip),
			SubjectNode:        c.SubjectNode,
			SubjectAgent:       c.SubjectAgent,
			CallerKey:          identity.SignKeyString(cp),
			RepresentedAgent:   c.RepresentedAgent,
			AudienceNode:       c.AudienceNode,
			DestinationAgent:   c.DestinationAgent,
			Operation:          op,
			MessageKind:        kind,
			MaxLifetimeSeconds: 60,
			Freshness:          freshness,
			StatusNode:         "status",
			StatusKey:          identity.SignKeyString(bytes.Repeat([]byte{3}, 32))}}}
	if edit != nil {
		edit(&doc, &c)
	}
	raw, err := policy.Sign(&doc, signer)
	expect(t, err, nil)
	if c.PolicyDigest == "" {
		c.PolicyDigest, err = doc.Digest()
		expect(t, err, nil)
	}
	cr, err := credential.SignV2(&c, issuer)
	expect(t, err, nil)
	q := payload.Proof{
		V: 1, Type: payload.ProofType,
		Domain: c.Domain, CallerKID: c.CallerKID,
		SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
		RepresentedAgent: c.RepresentedAgent, AudienceNode: c.AudienceNode,
		CredentialDigest: hash(cr), ActionDigest: ad,
		RequestID: request, MsgID: message,
		ProofID: other, IdempotencyKey: request,
		CreatedAt: at(0), Deadline: at(10000),
	}
	pr, err := payload.SignProof(&q, caller)
	expect(t, err, nil)
	var cred, proof object
	expect(t, json.Unmarshal(cr, &cred), nil)
	expect(t, json.Unmarshal(pr, &proof), nil)
	plain := object{"v": 1,
		"type":       payload.ProtectedType,
		"action":     a,
		"credential": cred,
		"proof":      proof,
		"data":       base64.StdEncoding.EncodeToString(data)}

	return Request{Gate: path.Request{Path: path.SyncRequest,
		ProtectedKind:    true,
		OuterKind:        payload.ProtectedType,
		Operation:        op,
		MessageKind:      kind,
		RepresentedAgent: "sender",
		DestinationAgent: "inbox",
		Selector:         selector(t, state)},
		Plaintext: encode(t, plain),
		CallerKey: cp,
		IssuerKey: ip,
		PolicyRaw: raw,
		PolicyKey: pk,
		Trusted:   clock.TrustedTime{Now: now},
		Envelope:  env}
}

func reject(t *testing.T, r Request, wants ...error) {
	t.Helper()
	got, err := Prepare(r)
	if got != nil || err == nil {
		t.Fatalf("unexpected result: %v, %v", got, err)
	}
	for _, want := range wants {
		expect(t, err, want)
	}
}

func TestPrepare(t *testing.T) {
	for _, schema := range []string{"text", "task", "reply"} {
		for _, state := range []p.State{p.RequiredFresh, p.RequiredBounded} {
			if state == p.RequiredBounded && schema != "text" {
				continue
			}
			t.Run(schema+"/"+string(state), func(t *testing.T) {
				t.Parallel()
				r := fixture(t, schema, state, nil)
				before := encode(t, r)
				got, err := Prepare(r)
				expect(t, err, nil)
				d, err := got.Policy.Digest()
				expect(t, err, nil)
				if !got.Decision.ClaimsEnforcement() ||
					got.Decision.State != state ||
					got.RequiredFreshness != strings.TrimPrefix(string(state), "required-") ||
					got.Rule != &got.Policy.Rules[0] ||
					got.Rule.RuleID != "one" ||
					got.PolicyDigest != d ||
					got.ActionDigest != hash(got.Protected.ActionRaw) ||
					got.CredentialDigest != hash(got.Protected.CredentialRaw) {
					t.Fatalf("%+v", got)
				}
				got.Protected.ActionRaw[0] = 0
				got.Rule.Enabled = false
				if !bytes.Equal(before, encode(t, r)) {
					t.Fatal("input changed")
				}
			})
		}
	}
}
func TestBindings(t *testing.T) {
	type rule = policy.Rule
	for name, edit := range map[string]func(*rule){
		"missing":            func(r *rule) { r.RuleID = "other" },
		"disabled":           func(r *rule) { r.Enabled = false },
		"issuer":             func(r *rule) { r.Issuer = "other" },
		"subject node":       func(r *rule) { r.SubjectNode = "other" },
		"subject agent":      func(r *rule) { r.SubjectAgent = "other" },
		"represented":        func(r *rule) { r.RepresentedAgent = "other" },
		"audience":           func(r *rule) { r.AudienceNode = "other" },
		"destination":        func(r *rule) { r.DestinationAgent = "other" },
		"operation and kind": func(r *rule) { r.Operation, r.MessageKind = "send.task", "msg.task" },
		"bounded":            func(r *rule) { r.Freshness = "bounded" },
		"short limit":        func(r *rule) { r.MaxLifetimeSeconds = 59 },
		"caller key":         func(r *rule) { r.CallerKey = identity.SignKeyString(pk) },
		"issuer key":         func(r *rule) { r.IssuerKey = identity.SignKeyString(bytes.Repeat([]byte{5}, 32)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, _ *credential.CredentialV2) { edit(&doc.Rules[0]) })
			want := ErrRule
			if strings.HasSuffix(name, " key") {
				want = ErrKey
			}
			reject(t, r, want)
		})
	}
	reject(t, fixture(t, "text", p.RequiredBounded, func(doc *policy.Policy, _ *credential.CredentialV2) { doc.Rules[0].Freshness = "fresh" }), ErrRule)
	reject(t, fixture(t, "text", p.RequiredFresh, func(_ *policy.Policy, c *credential.CredentialV2) { c.NotAfter = at(20001) }), ErrRule)
	for name, edit := range map[string]func(*policy.Policy, *credential.CredentialV2){
		"domain":        func(doc *policy.Policy, _ *credential.CredentialV2) { doc.Domain = "other" },
		"policy seq":    func(_ *policy.Policy, c *credential.CredentialV2) { c.PolicySeq++ },
		"policy digest": func(_ *policy.Policy, c *credential.CredentialV2) { c.PolicyDigest = hash(cp) },
		"roster seq":    func(doc *policy.Policy, _ *credential.CredentialV2) { doc.RosterSeq++ },
		"roster digest": func(doc *policy.Policy, _ *credential.CredentialV2) { doc.RosterDigest = hash(cp) },
	} {
		t.Run(name, func(t *testing.T) { reject(t, fixture(t, "text", p.RequiredFresh, edit), ErrPolicy) })
	}
}

func TestGate(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	for route, want := range map[path.Path]error{path.BroadcastExpansion: path.ErrBroadcastForbidden,
		path.RelayDeposit:   path.ErrRelayForbidden,
		path.RelayRetrieval: path.ErrRelayForbidden,
		path.DirectInbox:    path.ErrProtectedKindRejected,
		"unknown":           path.ErrInvalid} {
		x := r
		x.Gate.Path = route
		reject(t, x, want)
	}
	for _, state := range []p.State{p.Disabled, p.Observe} {
		x := r
		x.Gate.Selector = selector(t, state)
		reject(t, x, path.ErrNotEnforced)
		x.Gate.ProtectedKind, x.Gate.OuterKind = false, "msg.text"
		reject(t, x, ErrNotProtected)
	}
	for _, schema := range []string{"task", "reply"} {
		x := fixture(t, schema, p.RequiredFresh, nil)
		x.Gate.Selector = selector(t, p.RequiredBounded)
		reject(t, x, path.ErrInvalid, p.ErrInvalid)
	}
	x := r
	x.Gate.Operation, x.Gate.MessageKind = "send.task", "msg.task"
	reject(t, x, ErrRule)
	x = r
	x.Gate.DestinationAgent = "other"
	reject(t, x, ErrRule)
	x = r
	x.Gate.RepresentedAgent = "other"
	reject(t, x, ErrRule)
}

func TestTime(t *testing.T) {
	for _, tc := range []struct {
		duration time.Duration
		valid    bool
	}{{time.Minute, true}, {time.Minute + 1, false}, {0, false}, {-1, false}} {
		if validLifetime(tc.duration, 60) != tc.valid {
			t.Fatal(tc)
		}
	}
	for _, tc := range []struct {
		issued, end string
		want        error
	}{
		{at(-60000), at(0), clock.ErrPolicyExpired},
		{at(2001), at(90000), clock.ErrFuture},
		{"0001-01-01T00:00:00.000Z", at(90000), clock.ErrInvalid},
		{at(2000), at(90000), nil},
	} {
		r := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, _ *credential.CredentialV2) { doc.IssuedAt, doc.NotAfter = tc.issued, tc.end })
		if tc.want != nil {
			reject(t, r, ErrPolicy, tc.want)
		} else {
			_, err := Prepare(r)
			expect(t, err, nil)
		}
	}
	r := fixture(t, "text", p.RequiredFresh, nil)
	r.Trusted.Now = now.Add(10*time.Second - time.Nanosecond)
	_, err := Prepare(r)
	expect(t, err, nil)
	r.Trusted.Uncertainty = time.Nanosecond
	reject(t, r, payload.ErrTime, clock.ErrDeadline)
	r.Trusted.Now = now.Add(20 * time.Second)
	reject(t, r, payload.ErrTime, clock.ErrExpired)
	r.Trusted.Uncertainty = clock.MaxUncertainty + 1
	reject(t, r, ErrPolicy, clock.ErrInvalid)
}

func TestInputs(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	for _, key := range []ed25519.PublicKey{nil, {}, cp[:31]} {
		x := r
		x.CallerKey = key
		reject(t, x, ErrKey)
		x = r
		x.IssuerKey = key
		reject(t, x, ErrKey)
		x = r
		x.PolicyKey = key
		reject(t, x, ErrPolicy, policy.ErrInvalid)
	}
	x := r
	x.PolicyRaw = nil
	reject(t, x, ErrPolicy, policy.ErrInvalid)
	x = r
	x.CallerKey = ip
	reject(t, x, ErrKey, payload.ErrSignature)
	x = r
	x.IssuerKey = cp
	reject(t, x, ErrKey, payload.ErrSignature)
	x = r
	x.Envelope.ToAgent = "other"
	reject(t, x, payload.ErrBinding)
	x = r
	x.Plaintext = bytes.Replace(r.Plaintext, []byte("YQ=="), []byte("Yg=="), 1)
	reject(t, x, payload.ErrBinding)
}

func TestInvalidDocuments(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	for name, edit := range map[string]func(object){
		"signature":     func(m object) { m["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
		"zero seq":      func(m object) { m["seq"] = 0 },
		"zero roster":   func(m object) { m["roster_seq"] = 0 },
		"unsafe seq":    func(m object) { m["seq"], m["prev"] = 1<<53, hash(nil) },
		"unsafe roster": func(m object) { m["roster_seq"] = 1 << 53 },
		"duplicate":     func(m object) { rules := m["rules"].([]any); m["rules"] = append(rules, rules[0]) },
		"encoding": func(m object) {
			m["rules"].([]any)[0].(object)["caller_key"] = strings.ToUpper(identity.SignKeyString(cp))
		},
		"kind": func(m object) { m["rules"].([]any)[0].(object)["message_kind"] = "msg.reply" },
	} {
		t.Run(name, func(t *testing.T) {
			var m object
			expect(t, json.Unmarshal(r.PolicyRaw, &m), nil)
			edit(m)
			x := r
			var err error
			x.PolicyRaw, err = json.Marshal(m)
			expect(t, err, nil)
			reject(t, x, ErrPolicy, policy.ErrInvalid)
		})
	}
	for field, value := range (object{"scope": []string{"send.task"},
		"single_use":       false,
		"depth":            1,
		"parent_id":        other,
		"not_after":        at(-40000),
		"not_before":       at(21000),
		"message_kind":     "msg.task",
		"destination_node": "other"}) {
		t.Run(field, func(t *testing.T) {
			var m object
			expect(t, json.Unmarshal(r.Plaintext, &m), nil)
			m["credential"].(object)[field] = value
			x := r
			x.Plaintext = encode(t, m)
			reject(t, x, payload.ErrInvalid)
		})
	}
}

func TestProofTampering(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	var m object
	expect(t, json.Unmarshal(r.Plaintext, &m), nil)
	proof := m["proof"].(object)
	proof["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	r.Plaintext = encode(t, m)
	reject(t, r, payload.ErrSignature)
	proof["caller_kid"] = identity.Fingerprint(ip)
	r.Plaintext = encode(t, m)
	reject(t, r, payload.ErrBinding)
}

func TestConcurrentPreparation(t *testing.T) {
	r := fixture(t, "reply", p.RequiredFresh, nil)
	for range 8 {
		t.Run("shared", func(t *testing.T) {
			t.Parallel()
			got, err := Prepare(r)
			expect(t, err, nil)
			got.Rule.Enabled = false
			got.Protected.Data[0] = 0
		})
	}
}

func TestLifetimeMeasuredFromIssuedAt(t *testing.T) {
	// Delayed NotBefore must not shorten the measured credential lifetime.
	_, err := Prepare(fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, c *credential.CredentialV2) {
		c.NotBefore = at(-39000)
		doc.Rules[0].MaxLifetimeSeconds = 59
	}))
	expect(t, err, ErrRule)
	// Exact policy lifetime with delayed NotBefore is accepted.
	r := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, c *credential.CredentialV2) {
		c.NotBefore = at(-39000)
	})
	_, err = Prepare(r)
	expect(t, err, nil)
	// One millisecond over the policy lifetime is rejected.
	r = fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, c *credential.CredentialV2) {
		c.NotAfter = at(20001)
	})
	_, err = Prepare(r)
	expect(t, err, ErrRule)
}

func TestPrepareInbound(t *testing.T) {
	for _, state := range []p.State{p.RequiredFresh, p.RequiredBounded} {
		schema := "text"
		r := fixture(t, schema, state, nil)
		in := Inbound{
			NodeID: "receiver", Path: r.Gate.Path, OuterKind: r.Gate.OuterKind, Selector: r.Gate.Selector,
			Plaintext: r.Plaintext, PolicyRaw: r.PolicyRaw, PolicyKey: r.PolicyKey,
			Trusted: r.Trusted, Envelope: r.Envelope,
		}
		got, err := PrepareInbound(in)
		if err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		want, err := Prepare(r)
		if err != nil {
			t.Fatal(err)
		}
		if got.PolicyDigest != want.PolicyDigest || got.CredentialDigest != want.CredentialDigest ||
			got.ActionDigest != want.ActionDigest || got.RequiredFreshness != want.RequiredFreshness ||
			got.Rule.RuleID != want.Rule.RuleID || !bytes.Equal(got.Protected.Data, want.Protected.Data) {
			t.Fatalf("mismatch %s", state)
		}
	}

	base := fixture(t, "text", p.RequiredFresh, nil)
	refuse := func(name string, mutate func(*Inbound)) {
		t.Helper()
		in := Inbound{
			NodeID: "receiver", Path: base.Gate.Path, OuterKind: base.Gate.OuterKind, Selector: base.Gate.Selector,
			Plaintext: base.Plaintext, PolicyRaw: base.PolicyRaw, PolicyKey: base.PolicyKey,
			Trusted: base.Trusted, Envelope: base.Envelope,
		}
		mutate(&in)
		if got, err := PrepareInbound(in); got != nil || err == nil {
			t.Fatalf("%s: got %v err %v", name, got, err)
		}
	}
	refuse("malformed plaintext", func(in *Inbound) { in.Plaintext = []byte("{") })
	refuse("empty local node", func(in *Inbound) { in.NodeID = "" })
	refuse("wrong local node", func(in *Inbound) { in.NodeID = "other" })
	refuse("wrong envelope recipient", func(in *Inbound) { in.Envelope.To = "other" })
	refuse("wrong policy key", func(in *Inbound) {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		in.PolicyKey = pub
	})
	refuse("wrong policy", func(in *Inbound) {
		in.PolicyRaw = append([]byte(nil), in.PolicyRaw...)
		in.PolicyRaw[len(in.PolicyRaw)-1] ^= 1
	})

	disabled := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, _ *credential.CredentialV2) {
		doc.Rules[0].Enabled = false
	})
	if got, err := PrepareInbound(Inbound{
		NodeID: "receiver", Path: disabled.Gate.Path, OuterKind: disabled.Gate.OuterKind, Selector: disabled.Gate.Selector,
		Plaintext: disabled.Plaintext, PolicyRaw: disabled.PolicyRaw, PolicyKey: disabled.PolicyKey,
		Trusted: disabled.Trusted, Envelope: disabled.Envelope,
	}); got != nil || err == nil {
		t.Fatalf("disabled rule: %v %v", got, err)
	}
	missing := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, _ *credential.CredentialV2) {
		doc.Rules[0].RuleID = "two"
	})
	if got, err := PrepareInbound(Inbound{
		NodeID: "receiver", Path: missing.Gate.Path, OuterKind: missing.Gate.OuterKind, Selector: missing.Gate.Selector,
		Plaintext: missing.Plaintext, PolicyRaw: missing.PolicyRaw, PolicyKey: missing.PolicyKey,
		Trusted: missing.Trusted, Envelope: missing.Envelope,
	}); got != nil || !errors.Is(err, ErrRule) {
		t.Fatalf("missing rule: %v %v", got, err)
	}
}

func TestApplication(t *testing.T) {
	for _, schema := range []string{"text", "task", "reply"} {
		r := fixture(t, schema, p.RequiredFresh, nil)
		prepared, err := Prepare(r)
		if err != nil {
			t.Fatal(err)
		}
		app, err := prepared.Application()
		if err != nil {
			t.Fatalf("%s: %v", schema, err)
		}
		if app.Operation != "send."+schema || app.MessageKind != "msg."+schema || app.Schema != schema ||
			app.ContentType != "text/plain; charset=utf-8" || string(app.Data) != "a" ||
			app.RepresentedAgent != "sender" || app.DestinationAgent != "inbox" || app.DestinationNode != "receiver" {
			t.Fatalf("%s: %+v", schema, app)
		}
		if schema == "reply" && (app.InReplyTo != "0192f1a0-0001-7000-8000-000000000005" || app.CorrelationID != "") {
			t.Fatalf("reply metadata: %+v", app)
		}
		if schema != "reply" && (app.InReplyTo != "" || app.CorrelationID != "") {
			t.Fatalf("unexpected reply metadata: %+v", app)
		}
		app.Data[0] = 'z'
		if string(prepared.Protected.Data) != "a" {
			t.Fatal("application data aliases protected data")
		}
	}
	var nilPrepared *Prepared
	if _, err := nilPrepared.Application(); !errors.Is(err, ErrNotProtected) {
		t.Fatalf("nil: %v", err)
	}
	notEnforced := &Prepared{Protected: &payload.Protected{}, Decision: path.Decision{Enforced: false}}
	if _, err := notEnforced.Application(); !errors.Is(err, ErrNotProtected) {
		t.Fatalf("not enforced: %v", err)
	}
	r := fixture(t, "text", p.RequiredFresh, nil)
	prepared, err := Prepare(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Prepared){
		func(x *Prepared) { x.Rule = nil },
		func(x *Prepared) { x.Policy = nil },
		func(x *Prepared) { x.Protected.Data = nil },
		func(x *Prepared) { x.Protected.Data = []byte("a\x00b") },
		func(x *Prepared) { x.Protected.Data = []byte("a\x00") },
		func(x *Prepared) { x.Protected.Data = bytes.Repeat([]byte("a"), 8193) },
		func(x *Prepared) { x.Protected.Data = []byte{0xff} },
	} {
		x := *prepared
		cp := x.Protected
		protectedCopy := *cp
		protectedCopy.Data = bytes.Clone(cp.Data)
		x.Protected = &protectedCopy
		mutate(&x)
		if _, err := x.Application(); err == nil {
			t.Fatal("invalid application snapshot accepted")
		}
	}
}

func TestApplicationErrors(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	prepared, err := Prepare(r)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() *Prepared {
		x := *prepared
		rule := *prepared.Rule
		protectedCopy := *prepared.Protected
		protectedCopy.Data = bytes.Clone(prepared.Protected.Data)
		actionCopy := *prepared.Protected.Action
		protectedCopy.Action = &actionCopy
		x.Rule = &rule
		x.Protected = &protectedCopy
		return &x
	}
	cases := []struct {
		name string
		kill func(*Prepared)
		want string
	}{
		{"nil rule", func(x *Prepared) { x.Rule = nil }, ErrNotProtected.Error()},
		{"nil policy", func(x *Prepared) { x.Policy = nil }, ErrNotProtected.Error()},
		{"empty data", func(x *Prepared) { x.Protected.Data = nil }, "invalid application data"},
		{"trailing nul", func(x *Prepared) { x.Protected.Data = []byte("a\x00") }, "invalid application data"},
		{"invalid utf8", func(x *Prepared) { x.Protected.Data = []byte{0xff} }, "invalid application data"},
		{"oversized data", func(x *Prepared) { x.Protected.Data = bytes.Repeat([]byte("a"), 8193) }, "invalid application data"},
		{"rule mismatch", func(x *Prepared) { x.Rule.Operation = "send.task" }, "application does not match rule"},
		{"unsupported schema", func(x *Prepared) { x.Protected.Action.Parameters.Schema = "bogus" }, "unsupported application schema"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := clone()
			tc.kill(x)
			if _, err := x.Application(); err == nil || err.Error() != tc.want {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	x := clone()
	x.Protected.Data = bytes.Repeat([]byte("a"), 8192)
	app, err := x.Application()
	if err != nil || len(app.Data) != 8192 {
		t.Fatalf("8192-byte application rejected: %v", err)
	}
}
