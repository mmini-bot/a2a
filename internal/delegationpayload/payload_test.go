package delegationpayload

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	clock "github.com/mmini-bot/a2a/internal/delegationclock"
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

func fixture(t *testing.T, data []byte) object {
	t.Helper()
	a := object{
		"v": 1, "type": "delegation.action",
		"domain": "lab&test", "subject_node": "origin",
		"subject_agent": "caller", "represented_agent": "sender",
		"audience_node": "receiver", "destination_node": "receiver",
		"destination_agent": "inbox", "request_id": request,
		"idempotency_key": request, "operation": "send.text",
		"message_kind": "msg.text", "parameters": object{"v": 1,
			"schema": "text", "content_type": "text/plain; charset=utf-8"},
		"payload_digest": hash(data),
	}
	ad := hash(encode(t, a))
	c := credential.CredentialV2{
		V: 2, Type: "delegation.credential",
		ID: "0192f1a0-0001-7000-8000-000000000004", Issuer: "issuer",
		IssuerKID: identity.Fingerprint(ip), Domain: "lab&test",
		RuleID: "one", RosterSeq: 3,
		RosterDigest: hash(nil), PolicySeq: 1,
		PolicyDigest: hash(nil), SubjectNode: "origin",
		SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver",
		DestinationAgent: "inbox", CallerKID: identity.Fingerprint(cp),
		Operation: "send.text", MessageKind: "msg.text",
		Scope: []string{"send.text"}, RequestID: request,
		ActionDigest: ad, IssuedAt: at(-40000),
		NotBefore: at(-40000), NotAfter: at(80000),
		SingleUse: true,
	}
	cr, err := credential.SignV2(&c, issuer)
	expect(t, err, nil)
	q := Proof{
		V: 1, Type: ProofType,
		Domain: c.Domain, CallerKID: c.CallerKID,
		SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
		RepresentedAgent: c.RepresentedAgent, AudienceNode: c.AudienceNode,
		CredentialDigest: hash(cr), ActionDigest: ad,
		RequestID: request, MsgID: message,
		ProofID: other, IdempotencyKey: request,
		CreatedAt: at(0), Deadline: at(10000),
	}
	pr, err := SignProof(&q, caller)
	expect(t, err, nil)
	var cred, proof object
	expect(t, json.Unmarshal(cr, &cred), nil)
	expect(t, json.Unmarshal(pr, &proof), nil)
	return object{"v": 1, "type": ProtectedType, "action": a, "credential": cred, "proof": proof, "data": base64.StdEncoding.EncodeToString(data)}
}

func strict(t *testing.T, m object, limit int, parse func([]byte) error) {
	t.Helper()
	raw := encode(t, m)
	exact := append(raw, bytes.Repeat([]byte(" "), limit-len(raw))...)
	expect(t, parse(exact), nil)
	expect(t, parse(append(exact, ' ')), ErrInvalid)
	for k := range m {
		t.Run(k, func(t *testing.T) {
			x := maps.Clone(m)
			delete(x, k)
			expect(t, parse(encode(t, x)), ErrInvalid)
			x[strings.ToUpper(k)] = m[k]
			expect(t, parse(encode(t, x)), ErrInvalid)
			for _, bad := range []any{nil, false} {
				x = maps.Clone(m)
				x[k] = bad
				expect(t, parse(encode(t, x)), ErrInvalid)
			}
			expect(t, parse([]byte(fmt.Sprintf("{%q:null,%s", k, raw[1:]))), ErrInvalid)
		})
	}
	m["extra"] = 1
	expect(t, parse(encode(t, m)), ErrInvalid)
	delete(m, "extra")
}

func TestProof(t *testing.T) {
	t.Parallel()
	m := fixture(t, []byte("a"))["proof"].(object)
	strict(t, m, 4096, func(b []byte) error { _, err := ParseProof(b); return err })
	raw := encode(t, m)
	p, err := VerifyProof(raw, cp)
	expect(t, err, nil)
	unsigned := maps.Clone(m)
	delete(unsigned, "sig")
	body := encode(t, unsigned)
	d, err := p.Digest()
	expect(t, err, nil)
	if d != hash(body) || p.Sig != base64.StdEncoding.EncodeToString(ed25519.Sign(caller, body)) {
		t.Fatal("incorrect signing input")
	}
	for _, key := range []ed25519.PublicKey{ip, nil} {
		_, err = VerifyProof(raw, key)
		expect(t, err, ErrSignature)
	}
	_, err = SignProof(p, issuer)
	expect(t, err, ErrBinding)
	_, err = SignProof(p, nil)
	expect(t, err, ErrInvalid)
	for key, values := range map[string][]any{
		"v": {2}, "type": {"delegation.credential"}, "domain": {"", "a b", "a\u2003b", "x\x00", strings.Repeat("x", 129)},
		"subject_node": {"*"}, "audience_node": {"bad node"}, "subject_agent": {"*"}, "represented_agent": {"bad name"},
		"request_id": {strings.ToUpper(request), message}, "msg_id": {strings.ToUpper(message), request}, "proof_id": {strings.ToUpper(other), "invalid"}, "idempotency_key": {other},
		"caller_kid": {hash(nil), strings.ToUpper(p.CallerKID)}, "credential_digest": {p.CallerKID}, "action_digest": {strings.ToUpper(p.ActionDigest)},
		"created_at": {"2026-12-12T12:00:00Z", ids.Format(time.Time{})}, "deadline": {at(0), at(-1), "bad"},
		"sig": {p.Sig + "\n", p.Sig[:86], "YQ==", p.Sig[:85] + "B==", "!!!!"},
	} {
		for _, v := range values {
			x := maps.Clone(m)
			x[key] = v
			_, err = ParseProof(encode(t, x))
			expect(t, err, ErrInvalid)
			if key != "sig" {
				var bad Proof
				expect(t, json.Unmarshal(encode(t, x), &bad), nil)
				_, err = SignProof(&bad, caller)
				expect(t, err, ErrInvalid)
			}
		}
	}
	m["domain"] = "another"
	_, err = VerifyProof(encode(t, m), cp)
	expect(t, err, ErrSignature)
}

func TestProtected(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte("a\r\n "), 2048)
	m := fixture(t, data)
	strict(t, m, 32768, func(b []byte) error { _, err := ParseProtected(b); return err })
	raw, err := json.MarshalIndent(m, "", " ")
	expect(t, err, nil)
	p, err := VerifyProtected(raw, cp, ip)
	expect(t, err, nil)
	if !bytes.Equal(data, p.Data) || !bytes.Contains(raw, p.CredentialRaw) || !bytes.Contains(raw, p.ActionRaw) || !bytes.Contains(raw, p.ProofRaw) {
		t.Fatal("lost original bytes")
	}
	_, err = VerifyProtected(raw, ip, ip)
	expect(t, err, ErrSignature)
	_, err = VerifyProtected(raw, cp, cp)
	expect(t, err, ErrSignature)
	for _, b := range [][]byte{nil, {0}, []byte("a\x00b"), []byte("a\x00"), {0xff}, {0xc3}} {
		_, err = ParseProtected(encode(t, fixture(t, b)))
		expect(t, err, ErrInvalid)
	}
	_, err = ParseProtected(encode(t, fixture(t, []byte("\u4f60\u597d"))))
	expect(t, err, nil)
	_, err = ParseProtected(encode(t, fixture(t, bytes.Repeat([]byte("\u00e9"), 4096))))
	expect(t, err, nil)
	_, err = ParseProtected(encode(t, fixture(t, append(data, 'a'))))
	expect(t, err, ErrInvalid)
	for _, s := range []string{"YQ", "YR==", "YQ==\n", "_w==", "!!!!"} {
		m["data"] = s
		_, err = ParseProtected(encode(t, m))
		expect(t, err, ErrInvalid)
	}
	for _, k := range []string{"action", "credential", "proof"} {
		x := fixture(t, data)
		x[k].(object)["extra"] = true
		_, err = ParseProtected(encode(t, x))
		expect(t, err, ErrInvalid)
	}
}

func TestBindings(t *testing.T) {
	t.Parallel()
	for _, part := range []string{"action", "proof"} {
		for _, key := range []string{"domain", "subject_node", "subject_agent", "represented_agent", "audience_node", "request_id", "destination_agent", "operation", "caller_kid"} {
			if part == "proof" && (key == "destination_agent" || key == "operation") || part == "action" && key == "caller_kid" {
				continue
			}
			t.Run(part+"/"+key, func(t *testing.T) {
				m := fixture(t, []byte("a"))
				x := m[part].(object)
				switch key {
				case "caller_kid":
					x[key] = identity.Fingerprint(ip)
				case "request_id":
					x[key], x["idempotency_key"] = other, other
				case "audience_node":
					x[key] = "another"
					if part == "action" {
						x["destination_node"] = "another"
					}
				case "operation":
					x[key], x["message_kind"] = "send.task", "msg.task"
					x["parameters"].(object)["schema"] = "task"
				default:
					x[key] = "another"
				}
				// Keep the digest chain consistent to isolate identity and scope comparisons.
				q, c := m["proof"].(object), m["credential"].(object)
				ad := hash(encode(t, m["action"]))
				q["action_digest"], c["action_digest"] = ad, ad
				q["credential_digest"] = hash(encode(t, c))
				_, err := ParseProtected(encode(t, m))
				expect(t, err, ErrBinding)
			})
		}
	}
	zero := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, key := range []string{"data", "credential_digest", "proof_action", "credential_action", "both_actions", "credential_sig", "bad_issuer", "bad_caller", "issuer_kid", "caller_kid"} {
		t.Run(key, func(t *testing.T) {
			m := fixture(t, []byte("a"))
			q, c := m["proof"].(object), m["credential"].(object)
			want := ErrBinding
			switch key {
			case "data":
				m["data"] = "Yg=="
			case "credential_digest":
				q[key] = hash(nil)
			case "proof_action":
				q["action_digest"] = hash(nil)
			case "credential_action":
				c["action_digest"] = hash(nil)
			case "both_actions":
				c["action_digest"], q["action_digest"] = hash(nil), hash(nil)
			case "credential_sig":
				c["sig"] = zero
			case "bad_issuer":
				c["sig"] = zero
				want = ErrSignature
			case "bad_caller":
				q["sig"] = zero
				want = ErrSignature
			case "issuer_kid":
				c[key] = identity.Fingerprint(cp)
				want = ErrSignature
			case "caller_kid":
				c[key], q[key] = identity.Fingerprint(ip), identity.Fingerprint(ip)
				want = ErrSignature
			}
			if key != "credential_sig" && key != "credential_digest" {
				q["credential_digest"] = hash(encode(t, c))
			}
			raw := encode(t, m)
			if want == ErrSignature {
				_, err := ParseProtected(raw)
				expect(t, err, nil)
			}
			_, err := VerifyProtected(raw, cp, ip)
			expect(t, err, want)
		})
	}
}

func TestEnvelope(t *testing.T) {
	t.Parallel()
	p, err := ParseProtected(encode(t, fixture(t, []byte("a"))))
	expect(t, err, nil)
	env := EnvelopeBinding{message, "origin", "sender", "receiver", "inbox", request, at(0), at(10000), 3, nil, nil}
	expect(t, CheckEnvelope(p, env), nil)
	for _, change := range []func(*EnvelopeBinding, bool){
		func(e *EnvelopeBinding, b bool) {
			e.MsgID = other
			if b {
				e.MsgID = strings.ToUpper(message)
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.From = "another"
			if b {
				e.From = "*"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.FromAgent = "caller"
			if b {
				e.FromAgent = "*"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.To = "another"
			if b {
				e.To = "*"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.ToAgent = "another"
			if b {
				e.ToAgent = "*"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.IdempotencyKey = other
			if b {
				e.IdempotencyKey = "bad"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.CreatedAt = at(1)
			if b {
				e.CreatedAt = "2026-12-12T12:00:00Z"
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.Deadline = at(1)
			if b {
				e.Deadline = at(0)
			}
		},
		func(e *EnvelopeBinding, b bool) {
			e.RosterSeq++
			if b {
				e.RosterSeq = 0
			}
		},
	} {
		e := env
		change(&e, false)
		expect(t, CheckEnvelope(p, e), ErrBinding)
		change(&e, true)
		expect(t, CheckEnvelope(p, e), ErrInvalid)
	}
}

func TestTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		issued, start, end, created, deadline, uncertainty int
		want                                               error
	}{
		{-40000, -40000, 80000, 0, 80000, 0, nil},
		{-40001, -40000, 80000, 0, 80000, 0, clock.ErrLifetime},
		{-1, -2, 10000, 0, 10000, 0, clock.ErrInvalid},
		{-2000, -2000, 10000, -2000, 10000, 2000, nil},
		{-2000, -1999, 10000, 0, 10000, 2000, clock.ErrNotYetValid},
		{-2000, -2000, 2000, 0, 2000, 2000, clock.ErrExpired},
		{-2000, -2000, 2001, 0, 2001, 2000, nil},
		{-2000, -2000, 10000, 4000, 10000, 2000, nil},
		{-2000, -2000, 10000, 4001, 10000, 2000, clock.ErrFuture},
		{-40000, -40000, 10000, -28000, 10000, 2000, nil},
		{-40000, -40000, 10000, -28001, 10000, 2000, clock.ErrTooOld},
		{-40000, -40000, 10000, 0, 2000, 2000, clock.ErrDeadline},
		{-40000, -40000, 10000, 0, 10001, 0, clock.ErrDeadline},
		{-40000, -40000, 10000, 0, 0, 0, clock.ErrDeadline},
		{-40000, -2000, 10000, -2001, 10000, 0, clock.ErrInvalid},
		{-40000, -2000, 10000, 10000, 10001, 0, clock.ErrInvalid},
		{-40000, -40000, 10000, 0, 10000, 2001, clock.ErrInvalid},
	} {
		p := &Protected{Credential: &credential.CredentialV2{IssuedAt: at(tc.issued), NotBefore: at(tc.start), NotAfter: at(tc.end)}, Proof: &Proof{CreatedAt: at(tc.created), Deadline: at(tc.deadline)}}
		tm := clock.TrustedTime{Now: now, Uncertainty: time.Duration(tc.uncertainty) * time.Millisecond}
		err := CheckTime(p, tm)
		expect(t, err, tc.want)
		if tc.want != nil {
			expect(t, err, ErrTime)
		}
		p.Proof.CreatedAt = "2026-12-12T12:00:00Z"
		expect(t, CheckTime(p, tm), ErrTime)
	}
}

func TestNestedValidation(t *testing.T) {
	t.Parallel()
	for _, part := range []string{"credential", "action"} {
		for _, field := range []string{"destination_node", "audience_node", "operation", "message_kind"} {
			t.Run(part+"/"+field, func(t *testing.T) {
				m := fixture(t, []byte("text"))
				m[part].(object)[field] = map[string]string{"destination_node": "another", "audience_node": "another", "operation": "send.task", "message_kind": "msg.task"}[field]
				_, err := ParseProtected(encode(t, m))
				expect(t, err, ErrInvalid)
			})
		}
	}
	m := fixture(t, []byte("text"))
	raw := encode(t, m)
	proof := encode(t, m["proof"])
	padded := append([]byte("{"+strings.Repeat(" ", 16385-len(proof))), proof[1:]...)
	_, err := ParseProtected(bytes.Replace(raw, proof, padded, 1))
	expect(t, err, ErrInvalid)
	for _, field := range []string{"action", "credential"} {
		x := maps.Clone(m)
		x[field] = m["proof"]
		_, err := ParseProtected(encode(t, x))
		expect(t, err, ErrInvalid)
	}
	for key, value := range (object{"v": 2, "type": ProofType}) {
		x := maps.Clone(m)
		x[key] = value
		_, err := ParseProtected(encode(t, x))
		expect(t, err, ErrInvalid)
	}
}

func operationFixture(t *testing.T, operation, kind, schema string, params object) object {
	t.Helper()
	data := []byte("a")
	m := fixture(t, data)
	a := m["action"].(object)
	a["operation"], a["message_kind"] = operation, kind
	a["parameters"] = params
	ad := hash(encode(t, a))
	var c credential.CredentialV2
	rawC := encode(t, m["credential"])
	expect(t, json.Unmarshal(rawC, &c), nil)
	c.Operation, c.MessageKind, c.ActionDigest, c.Scope = operation, kind, ad, []string{operation}
	cr, err := credential.SignV2(&c, issuer)
	expect(t, err, nil)
	var cred object
	expect(t, json.Unmarshal(cr, &cred), nil)
	m["credential"] = cred
	var q Proof
	rawQ := encode(t, m["proof"])
	expect(t, json.Unmarshal(rawQ, &q), nil)
	q.ActionDigest, q.CredentialDigest = ad, hash(cr)
	pr, err := SignProof(&q, caller)
	expect(t, err, nil)
	var proof object
	expect(t, json.Unmarshal(pr, &proof), nil)
	m["proof"] = proof
	return m
}

func TestReplyCorrelationEnvelope(t *testing.T) {
	t.Parallel()
	text := EnvelopeBinding{message, "origin", "sender", "receiver", "inbox", request, at(0), at(10000), 3, nil, nil}
	for _, tc := range []struct {
		op, kind, schema string
		params           object
	}{
		{"send.text", "msg.text", "text", object{"v": 1, "schema": "text", "content_type": "text/plain; charset=utf-8"}},
		{"send.task", "msg.task", "task", object{"v": 1, "schema": "task", "content_type": "text/plain; charset=utf-8"}},
	} {
		m := operationFixture(t, tc.op, tc.kind, tc.schema, tc.params)
		p, err := ParseProtected(encode(t, m))
		expect(t, err, nil)
		expect(t, CheckEnvelope(p, text), nil)
		for _, edit := range []func(*EnvelopeBinding){
			func(e *EnvelopeBinding) { v := other; e.InReplyTo = &v },
			func(e *EnvelopeBinding) { v := ""; e.InReplyTo = &v },
			func(e *EnvelopeBinding) { v := ""; e.CorrelationID = &v },
			func(e *EnvelopeBinding) { v := "corr"; e.CorrelationID = &v },
		} {
			x := text
			edit(&x)
			expect(t, CheckEnvelope(p, x), ErrBinding)
		}
	}
	reply := func(correlation string) (*Protected, EnvelopeBinding) {
		m := operationFixture(t, "send.reply", "msg.reply", "reply", object{
			"v": 1, "schema": "reply", "content_type": "text/plain; charset=utf-8",
			"in_reply_to": other, "correlation_id": correlation,
		})
		p, err := ParseProtected(encode(t, m))
		expect(t, err, nil)
		env := text
		in := other
		env.InReplyTo = &in
		if correlation != "" {
			corr := correlation
			env.CorrelationID = &corr
		}
		return p, env
	}
	p, env := reply("corr")
	expect(t, CheckEnvelope(p, env), nil)
	bad := env
	expect(t, CheckEnvelope(p, EnvelopeBinding{message, "origin", "sender", "receiver", "inbox", request, at(0), at(10000), 3, nil, nil}), ErrBinding)
	w := "0192f1a0-0001-7000-8000-000000000099"
	bad.InReplyTo = &w
	expect(t, CheckEnvelope(p, bad), ErrBinding)
	bad = env
	c := "wrong"
	bad.CorrelationID = &c
	expect(t, CheckEnvelope(p, bad), ErrBinding)
	bad = env
	bad.CorrelationID = nil
	expect(t, CheckEnvelope(p, bad), ErrBinding)
	bad = env
	empty := ""
	bad.CorrelationID = &empty
	expect(t, CheckEnvelope(p, bad), ErrBinding)

	p, env = reply("")
	expect(t, CheckEnvelope(p, env), nil)
	bad = env
	bad.CorrelationID = &empty
	expect(t, CheckEnvelope(p, bad), ErrBinding)
	bad = env
	c = "unexpected"
	bad.CorrelationID = &c
	expect(t, CheckEnvelope(p, bad), ErrBinding)
}
