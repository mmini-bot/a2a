package access

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// goodPayloads returns one well-formed document per kind, built from the same
// helpers the tests above use, so Validate is exercised through the entry point
// the receive path actually calls.
func goodPayloads(t *testing.T) map[string][]byte {
	t.Helper()
	scope := Scope{Fields: []string{"amount"}}
	hash, err := ScopeHash(scope)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{RequestID: realID, Dataset: "ledger", Purpose: "read", Scope: scope, ScopeHash: hash}
	grant := &Grant{
		GrantID: "01a27037-bb50-742c-ae80-5b2b62b0bcee", Holder: "holder-1",
		Requester: Principal{Node: "node-b", Agent: "helper"},
		NotBefore: "2026-12-14T00:00:00Z", NotAfter: "2026-12-14T01:00:00Z",
	}
	docs := map[string]any{
		KindRequest: req,
		KindRedirect: Redirect{
			RequestID: realID, RedirectedBy: "keeper-1", RedirectReason: "not_holder",
			Request: req, RequestEnvelope: []byte(`{"v":1}`), RequestFrom: "node-b",
		},
		KindDecision: Decision{
			RequestID: realID, Decision: "grant", DecidedBy: "holder-1",
			Dataset: "ledger", ScopeHash: hash, Grant: grant,
		},
		KindEscalation: Escalation{
			RequestID: realID, EscalatedBy: "holder-1", Recommendation: "grant", Request: req,
		},
		KindApproval: ApprovalSigned{
			ApprovalID: "01a27037-bb50-742c-ae80-5b2b62b0bcef", RequestID: realID,
			Requester: Principal{Node: "node-b"}, Dataset: "ledger", ScopeHash: hash,
			Holder: "holder-1", DecidedByHost: "holder-1", Decision: "grant",
			NotBefore: "2026-12-14T00:00:00Z", NotAfter: "2026-12-14T01:00:00Z",
			Sig: "c2ln",
		},
		KindRedeem: Redeem{RequestID: realID, GrantID: grant.GrantID, RedeemedBy: Principal{Node: "node-b"}},
		KindResult: Result{RequestID: realID, Outcome: "granted", Grant: grant, Delivered: true},
		KindStatus: Status{RequestID: realID, State: "REDIRECTED", At: "2026-12-14T00:00:00Z"},
	}
	out := map[string][]byte{}
	for k, v := range docs {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: marshal: %v", k, err)
		}
		out[k] = raw
	}
	return out
}

func TestValidateAcceptsEveryKind(t *testing.T) {
	for kind, raw := range goodPayloads(t) {
		if err := Validate(kind, raw); err != nil {
			t.Errorf("%s: well-formed document refused: %v", kind, err)
		}
	}
}

func TestValidateRefusesUnknownMember(t *testing.T) {
	// A member the receiver does not read is a disagreement between sender and
	// receiver about what the signed document says. Adding one is a protocol
	// change, so it has to fail loudly here rather than be silently dropped.
	raw := goodPayloads(t)[KindRequest]
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["admin"] = true
	withExtra, _ := json.Marshal(m)
	if err := Validate(KindRequest, withExtra); !errors.Is(err, ErrBadJSON) {
		t.Fatalf("unknown member accepted: %v", err)
	}
}

func TestValidateRefusesTrailingData(t *testing.T) {
	raw := goodPayloads(t)[KindStatus]
	two := append(append([]byte{}, raw...), []byte(` {"request_id":"x"}`)...)
	if err := Validate(KindStatus, two); !errors.Is(err, ErrBadJSON) {
		t.Fatalf("trailing document accepted: %v", err)
	}
}

func TestValidateRefusesGarbage(t *testing.T) {
	for _, raw := range []string{``, `not json`, `{}`, `[]`, `null`, `{"request_id":`} {
		if err := Validate(KindRequest, []byte(raw)); err == nil {
			t.Errorf("garbage accepted: %q", raw)
		}
	}
}

func TestValidateRefusesNonAccessKind(t *testing.T) {
	err := Validate("msg.text", []byte(`{}`))
	if !errors.Is(err, ErrNotAccessKind) {
		t.Fatalf("non-access kind: got %v want %v", err, ErrNotAccessKind)
	}
}

func TestValidateRefusesCaseVariantKind(t *testing.T) {
	// Kinds are exact strings. "Access.Request" is a different kind, and a receiver
	// that folded case would accept two spellings of one message.
	if err := Validate("Access.Request", goodPayloads(t)[KindRequest]); err == nil {
		t.Fatal("a case-variant kind was accepted")
	}
}

func TestValidatedPayloadsRoundTrip(t *testing.T) {
	// What Validate accepts must survive a decode by the recipient: the point of
	// accepting it is that something downstream can read it.
	for kind, raw := range goodPayloads(t) {
		if err := Validate(kind, raw); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s: accepted but not decodable: %v", kind, err)
		}
	}
}

func TestScopeHashInPayloadIsTheOneValidateChecks(t *testing.T) {
	// A caller that builds a request must be able to compute the hash with the same
	// function Validate uses; otherwise every correctly built request is refused.
	scope := Scope{Fields: []string{"a", "b"}, Rows: []RowRange{{From: 5, To: 9}}}
	hash, err := ScopeHash(scope)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{RequestID: realID, Dataset: "d", Purpose: "custom:whatever-x", Scope: scope, ScopeHash: hash}
	raw, _ := json.Marshal(req)
	if err := Validate(KindRequest, raw); err != nil {
		t.Fatalf("a request built with our own ScopeHash was refused: %v", err)
	}
	if strings.Contains(hash, " ") {
		t.Fatal("hash contains a space")
	}
}
