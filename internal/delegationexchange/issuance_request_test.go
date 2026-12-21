package delegationexchange

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type kfixture struct {
	issuerPub  ed25519.PublicKey
	issuerPriv ed25519.PrivateKey
	callerPub  ed25519.PublicKey
	callerPriv ed25519.PrivateKey
	qs         IssueQuery
	qraw       []byte
	ch         IssueChallenge
	chRaw      []byte
	req        IssueRequest
	reqRaw     []byte
	credRaw    []byte
	resp       IssueResponse
	respRaw    []byte
}

func signedCredential(t *testing.T, issuerPub ed25519.PublicKey, issuerKey ed25519.PrivateKey,
	callerPub ed25519.PublicKey, q *IssueQuery) []byte {
	t.Helper()
	ad, err := q.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c := &credential.CredentialV2{
		V:                2,
		Type:             "delegation.credential",
		ID:               ids.UUIDv7(),
		Issuer:           q.Issuer,
		IssuerKID:        identity.Fingerprint(issuerPub),
		Domain:           q.Domain,
		RuleID:           q.RuleID,
		RosterSeq:        uint64(q.RosterSeq),
		RosterDigest:     q.RosterDigest,
		PolicySeq:        uint64(q.PolicySeq),
		PolicyDigest:     q.PolicyDigest,
		SubjectNode:      q.Action.SubjectNode,
		SubjectAgent:     q.Action.SubjectAgent,
		CallerKID:        identity.Fingerprint(callerPub),
		RepresentedAgent: q.Action.RepresentedAgent,
		AudienceNode:     q.Action.AudienceNode,
		DestinationNode:  q.Action.DestinationNode,
		DestinationAgent: q.Action.DestinationAgent,
		Scope:            []string{"send.text"},
		Operation:        "send.text",
		MessageKind:      "msg.text",
		RequestID:        q.Action.RequestID,
		ActionDigest:     ad,
		IssuedAt:         "2026-12-20T10:00:07.000Z",
		NotBefore:        "2026-12-20T10:00:07.000Z",
		NotAfter:         "2026-12-20T10:01:00.000Z",
		Depth:            0,
		ParentID:         nil,
		SingleUse:        true,
	}
	raw, err := credential.SignV2(c, issuerKey)
	if err != nil {
		t.Fatalf("sign credential: %v", err)
	}
	return raw
}

func newKFixture(t *testing.T) kfixture {
	t.Helper()
	issuerPub, issuerPriv := newKey(t)
	callerPub, callerPriv := newKey(t)
	act := newTextAction(t)
	act.RepresentedAgent = "agent-d"
	q := IssueQuery{
		V:            Version,
		Type:         IssueQueryType,
		Domain:       act.Domain,
		Issuer:       "hub",
		RuleID:       "rule-text",
		CallerKID:    identity.Fingerprint(callerPub),
		Action:       act,
		RosterSeq:    7,
		RosterDigest: hexDigest("ab"),
		PolicySeq:    3,
		PolicyDigest: hexDigest("cd"),
		ClientNonce:  strings.Repeat("ef", 32),
		CreatedAt:    "2026-12-20T10:00:00.000Z",
	}
	qraw := mustJSON(t, q)
	qs, err := ParseIssueQuery(qraw)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	qd, err := qs.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ad, err := qs.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ch := IssueChallenge{
		V:             Version,
		Type:          IssueChallengeType,
		Domain:        q.Domain,
		Issuer:        q.Issuer,
		IssuerKID:     identity.Fingerprint(issuerPub),
		SubjectNode:   act.SubjectNode,
		SubjectAgent:  act.SubjectAgent,
		CallerKID:     q.CallerKID,
		RuleID:        q.RuleID,
		RequestDigest: qd,
		RequestID:     act.RequestID,
		ActionDigest:  ad,
		RosterSeq:     q.RosterSeq,
		RosterDigest:  q.RosterDigest,
		PolicySeq:     q.PolicySeq,
		PolicyDigest:  q.PolicyDigest,
		ClientNonce:   q.ClientNonce,
		Challenge:     strings.Repeat("12", 32),
		IssuedAt:      "2026-12-20T10:00:05.000Z",
		NotAfter:      "2026-12-20T10:00:30.000Z",
	}
	chRaw, err := SignIssueChallenge(&ch, issuerPriv)
	if err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	req := IssueRequest{
		V:         Version,
		Type:      IssueRequestType,
		Domain:    q.Domain,
		Issuer:    q.Issuer,
		RuleID:    q.RuleID,
		CallerKID: q.CallerKID,
		Query:     json.RawMessage(qraw),
		Challenge: json.RawMessage(chRaw),
		CreatedAt: "2026-12-20T10:00:06.000Z",
	}
	reqRaw, err := SignIssueRequest(&req, callerPriv)
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	reqParsed, err := ParseIssueRequest(reqRaw)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	rd, err := reqParsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	credRaw := signedCredential(t, issuerPub, issuerPriv, callerPub, qs)
	resp := IssueResponse{
		V:             Version,
		Type:          IssueResponseType,
		Domain:        q.Domain,
		Issuer:        q.Issuer,
		IssuerKID:     identity.Fingerprint(issuerPub),
		RequestDigest: rd,
		Challenge:     ch.Challenge,
		Credential:    json.RawMessage(credRaw),
		IssuedAt:      "2026-12-20T10:00:07.000Z",
	}
	respRaw, err := SignIssueResponse(&resp, issuerPriv)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	return kfixture{
		issuerPub: issuerPub, issuerPriv: issuerPriv,
		callerPub: callerPub, callerPriv: callerPriv,
		qs: *qs, qraw: qraw, ch: ch, chRaw: chRaw, req: req, reqRaw: reqRaw,
		credRaw: credRaw, resp: resp, respRaw: respRaw,
	}
}

func TestIssueRequestDigestRequiresSignature(t *testing.T) {
	req := newKFixture(t).req
	for _, sig := range []string{"", strings.Repeat("!", 88), strings.Repeat("A", 88), strings.Repeat("A", 85) + "B=="} {
		req.Sig = sig
		if _, err := req.Digest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("digest with signature %q: %v", sig, err)
		}
	}
}

func TestIssueRequestAndResponseHappy(t *testing.T) {
	f := newKFixture(t)
	req, err := VerifyIssueRequest(f.reqRaw, f.callerPub, f.issuerPub)
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	// request_digest is the digest of the complete signed request.
	want := sha256Hex(t, f.reqRaw)
	if got, err := req.Digest(); err != nil || got != want {
		t.Fatalf("request digest: %v %s != %s", err, got, want)
	}
	resp, err := VerifyIssueResponse(f.respRaw, f.issuerPub)
	if err != nil {
		t.Fatalf("verify response: %v", err)
	}
	if err := resp.CheckBindings(req); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	// Wrong keys are refused everywhere.
	_, otherPriv := newKey(t)
	otherPub := otherPriv.Public().(ed25519.PublicKey)
	if _, err := VerifyIssueRequest(f.reqRaw, otherPub, f.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("request with wrong caller key: %v", err)
	}
	if _, err := VerifyIssueRequest(f.reqRaw, f.callerPub, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("request with wrong issuer key: %v", err)
	}
	if _, err := VerifyIssueResponse(f.respRaw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("response with wrong issuer key: %v", err)
	}
	if _, err := SignIssueRequest(&f.req, otherPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("request signed with foreign caller key: %v", err)
	}
	if _, err := SignIssueResponse(&f.resp, otherPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("response signed with foreign issuer key: %v", err)
	}
	// Tampering with the signed members breaks verification.
	var doc map[string]any
	if err := json.Unmarshal(f.reqRaw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["created_at"] = "2026-12-20T10:00:09.000Z"
	if _, err := VerifyIssueRequest(mustJSON(t, doc), f.callerPub, f.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered request accepted: %v", err)
	}
	var rdoc map[string]any
	if err := json.Unmarshal(f.respRaw, &rdoc); err != nil {
		t.Fatal(err)
	}
	rdoc["request_digest"] = hexDigest("77")
	if _, err := VerifyIssueResponse(mustJSON(t, rdoc), f.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered response accepted: %v", err)
	}
}

func TestIssueRequestBindings(t *testing.T) {
	f := newKFixture(t)
	// A request whose rule differs from the query is refused at signing.
	req := f.req
	req.RuleID = "rule-other"
	if _, err := SignIssueRequest(&req, f.callerPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched rule accepted: %v", err)
	}
	// A request carrying a challenge for another query is refused.
	other := newKFixture(t)
	req = f.req
	req.Challenge = json.RawMessage(other.chRaw)
	if _, err := SignIssueRequest(&req, f.callerPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign challenge accepted: %v", err)
	}
	// Response digest binding.
	resp, err := VerifyIssueResponse(f.respRaw, f.issuerPub)
	if err != nil {
		t.Fatal(err)
	}
	reqParsed, err := VerifyIssueRequest(f.reqRaw, f.callerPub, f.issuerPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.CheckBindings(reqParsed); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if err := resp.CheckBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil request accepted: %v", err)
	}
	bad := *resp
	bad.RequestDigest = hexDigest("76")
	if err := bad.CheckBindings(reqParsed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong request_digest accepted: %v", err)
	}
	bad = *resp
	bad.Challenge = strings.Repeat("34", 32)
	if err := bad.CheckBindings(reqParsed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong challenge accepted: %v", err)
	}
}

func TestIssueResponseBindings(t *testing.T) {
	f := newKFixture(t)
	for _, tc := range []struct {
		member string
		mutate func(*IssueResponse)
	}{
		{"domain", func(r *IssueResponse) { r.Domain = "other.test" }},
		{"issuer", func(r *IssueResponse) { r.Issuer = "other" }},
		{"issuer_kid", func(r *IssueResponse) { r.IssuerKID = f.req.CallerKID }},
	} {
		t.Run("response "+tc.member, func(t *testing.T) {
			r := f.resp
			tc.mutate(&r)
			if err := r.CheckBindings(&f.req); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "response "+tc.member+" ") {
				t.Fatalf("binding error: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		member string
		mutate func(*credential.CredentialV2)
	}{
		{"domain", func(c *credential.CredentialV2) { c.Domain = "other.test" }},
		{"issuer", func(c *credential.CredentialV2) { c.Issuer = "other" }},
		{"issuer_kid", func(c *credential.CredentialV2) { c.IssuerKID = f.req.CallerKID }},
		{"rule_id", func(c *credential.CredentialV2) { c.RuleID = "rule-other" }},
		{"caller_kid", func(c *credential.CredentialV2) { c.CallerKID = f.ch.IssuerKID }},
		{"request_id", func(c *credential.CredentialV2) { c.RequestID = ids.UUIDv7() }},
		{"action_digest", func(c *credential.CredentialV2) { c.ActionDigest = hexDigest("99") }},
		{"roster_seq", func(c *credential.CredentialV2) { c.RosterSeq++ }},
		{"roster_digest", func(c *credential.CredentialV2) { c.RosterDigest = hexDigest("99") }},
		{"policy_seq", func(c *credential.CredentialV2) { c.PolicySeq++ }},
		{"policy_digest", func(c *credential.CredentialV2) { c.PolicyDigest = hexDigest("99") }},
		{"subject_node", func(c *credential.CredentialV2) { c.SubjectNode = "node-c" }},
		{"subject_agent", func(c *credential.CredentialV2) { c.SubjectAgent = "agent-c" }},
		{"represented_agent", func(c *credential.CredentialV2) { c.RepresentedAgent = "agent-c" }},
		{"audience_node", func(c *credential.CredentialV2) { c.AudienceNode, c.DestinationNode = "node-c", "node-c" }},
		{"destination_agent", func(c *credential.CredentialV2) { c.DestinationAgent = "agent-c" }},
		{"operation", func(c *credential.CredentialV2) {
			c.Operation, c.MessageKind, c.Scope = "send.task", "msg.task", []string{"send.task"}
		}},
	} {
		t.Run("credential "+tc.member, func(t *testing.T) {
			c, err := credential.ParseV2(f.credRaw)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(c)
			r := f.resp
			r.Credential = mustJSON(t, c)
			if err := r.CheckBindings(&f.req); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "credential "+tc.member+" ") {
				t.Fatalf("binding error: %v", err)
			}
		})
	}
}

func TestIssueRequestStrictShape(t *testing.T) {
	f := newKFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(f.reqRaw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectReqRefused(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = f.req.Domain
	delete(bad, "domain")
	expectReqRefused(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range issueReqMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectReqRefused(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectReqRefused(t, "null "+name, mustJSON(t, bad))
	}
	// Nested query and challenge are strictly parsed too.
	bad = clone(t, doc)
	q := clone(t, doc["query"].(map[string]any))
	delete(q, "client_nonce")
	bad["query"] = q
	expectReqRefused(t, "nested query missing member", mustJSON(t, bad))

	bad = clone(t, doc)
	c := clone(t, doc["challenge"].(map[string]any))
	c["challenge"] = strings.Repeat("ZZ", 32)
	bad["challenge"] = c
	expectReqRefused(t, "nested challenge bad", mustJSON(t, bad))

	dup := strings.Replace(string(f.reqRaw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectReqRefused(t, "duplicate member", []byte(dup))
	expectReqRefused(t, "trailing data", append(append([]byte{}, f.reqRaw...), []byte("{}")...))
}

func TestIssueResponseStrictShape(t *testing.T) {
	f := newKFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(f.respRaw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectRespRefused2(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = f.resp.Domain
	delete(bad, "domain")
	expectRespRefused2(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range issueRespMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectRespRefused2(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectRespRefused2(t, "null "+name, mustJSON(t, bad))
	}
	bad = clone(t, doc)
	bad["challenge"] = strings.Repeat("ZZ", 32)
	expectRespRefused2(t, "bad challenge", mustJSON(t, bad))

	dup := strings.Replace(string(f.respRaw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectRespRefused2(t, "duplicate member", []byte(dup))
	expectRespRefused2(t, "trailing data", append(append([]byte{}, f.respRaw...), []byte("{}")...))
}

func TestIssueResponseCredentialBinding(t *testing.T) {
	f := newKFixture(t)
	// A credential issued by another key does not match the response issuer.
	otherPub, otherPriv := newKey(t)
	cred := signedCredential(t, otherPub, otherPriv, f.callerPub, &f.qs)
	r := f.resp
	r.Credential = json.RawMessage(cred)
	if _, err := SignIssueResponse(&r, f.issuerPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("credential of another issuer accepted: %v", err)
	}
	// A credential whose signature does not verify is refused on Verify.
	var cdoc map[string]any
	if err := json.Unmarshal(f.credRaw, &cdoc); err != nil {
		t.Fatal(err)
	}
	cdoc["request_id"] = ids.UUIDv7()
	tamperedCred := mustJSON(t, cdoc)
	r = f.resp
	r.Credential = json.RawMessage(tamperedCred)
	raw, err := SignIssueResponse(&r, f.issuerPriv)
	if err != nil {
		t.Fatalf("sign response with tampered credential: %v", err)
	}
	if _, err := VerifyIssueResponse(raw, f.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered credential accepted: %v", err)
	}
}

func sha256Hex(t *testing.T, raw []byte) string {
	t.Helper()
	body, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func expectReqRefused(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseIssueRequest(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: wrong error: %v", name, err)
	}
}

func expectRespRefused2(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseIssueResponse(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: accepted or wrong error: %v", name, err)
	}
}
