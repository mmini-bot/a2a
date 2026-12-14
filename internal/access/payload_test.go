package access

import (
	"errors"
	"strings"
	"testing"
)

// A real UUIDv7 from this fleet's own traffic, so the fixture is not invented.
const realID = "01a27037-bb50-742c-ae80-5b2b62b0bceb"

func TestValidPurpose(t *testing.T) {
	ok := []string{"read", "export", "share", "backup", "audit", "debug",
		"custom:vendor-export", "custom:x", "custom:legacy-report-2024"}
	for _, p := range ok {
		if !ValidPurpose(p) {
			t.Errorf("expected %q to be a valid purpose", p)
		}
	}
	// Every one of these would otherwise be silently treated as "read" by a
	// policy that matches on the vocabulary.
	bad := []string{"", "Read", "READ", "custom:", "custom:Bad Slug", "custom:UPPER",
		"read ", " read", "whatever", "read,export", "*"}
	for _, p := range bad {
		if ValidPurpose(p) {
			t.Errorf("expected %q to be rejected", p)
		}
	}
}

func TestValidRequestID(t *testing.T) {
	if !ValidRequestID(realID) {
		t.Fatalf("a real id from our own traffic was rejected: %s", realID)
	}
	bad := []string{
		"",
		"m-0001",                                // the shape our old fuzz used
		"01a27037-bb50-442c-ae80-5b2b62b0bceb",  // version 4, not 7
		"01A27037-BB50-742C-AE80-5B2B62B0BCEB",  // uppercase
		"01a27037-bb50-742c-ce80-5b2b62b0bceb",  // variant bits not 10xx
		"01a27037bb50742cae805b2b62b0bceb",      // no dashes
		"01a27037-bb50-742c-ae80-5b2b62b0bce",   // one short
		"01a27037-bb50-742c-ae80-5b2b62b0bcebb", // one long
		"01a27037-bb50-742c-ae80-5b2b62b0bceg",  // non-hex
	}
	for _, id := range bad {
		if ValidRequestID(id) {
			t.Errorf("expected %q to be rejected", id)
		}
	}
}

func TestScopeHashIsStableAndSensitive(t *testing.T) {
	s := Scope{Fields: []string{"amount", "currency"}, Rows: []RowRange{{From: 0, To: 100}}}
	h1, err := ScopeHash(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("unexpected hash shape: %q", h1)
	}
	// Same scope, same hash - otherwise every retry looks like a different request.
	h2, _ := ScopeHash(Scope{Fields: []string{"amount", "currency"}, Rows: []RowRange{{From: 0, To: 100}}})
	if h1 != h2 {
		t.Errorf("identical scopes hashed differently: %s vs %s", h1, h2)
	}
	// One row wider must change the hash, or a caller can widen the scope and keep
	// the hash every later check agrees with.
	wider := Scope{Fields: []string{"amount", "currency"}, Rows: []RowRange{{From: 0, To: 101}}}
	h3, _ := ScopeHash(wider)
	if h1 == h3 {
		t.Error("widening the row range did not change the scope hash")
	}
	// Field order matters to JCS only in the sense of key ordering; a set of fields
	// is not a sequence, but the hash still has to change when the set changes.
	other := Scope{Fields: []string{"amount"}, Rows: []RowRange{{From: 0, To: 100}}}
	h4, _ := ScopeHash(other)
	if h1 == h4 {
		t.Error("removing a field did not change the scope hash")
	}
}

func TestRequestValidate(t *testing.T) {
	scope := Scope{Fields: []string{"amount"}}
	hash, _ := ScopeHash(scope)
	good := Request{
		RequestID: realID,
		Dataset:   "ledger",
		Purpose:   "read",
		Scope:     scope,
		ScopeHash: hash,
	}
	if err := good.ValidateRequest(); err != nil {
		t.Fatalf("well-formed request rejected: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*Request)
		want error
	}{
		{"bad id", func(r *Request) { r.RequestID = "req-1" }, ErrBadRequestID},
		{"empty dataset", func(r *Request) { r.Dataset = "" }, ErrNoDataset},
		{"bad purpose", func(r *Request) { r.Purpose = "need it for work" }, ErrBadPurpose},
		{"hash mismatch", func(r *Request) { r.ScopeHash = "sha256:" + strings.Repeat("0", 64) }, ErrScopeHash},
		// The dangerous one: keep the old hash, widen the scope.
		{"widened scope, old hash", func(r *Request) { r.Scope.Fields = []string{"amount", "card_number"} }, ErrScopeHash},
	}
	for _, c := range cases {
		r := good
		c.mut(&r)
		err := r.ValidateRequest()
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
}

func TestRedirectCarriesTheOriginal(t *testing.T) {
	scope := Scope{Fields: []string{"amount"}}
	hash, _ := ScopeHash(scope)
	req := Request{RequestID: realID, Dataset: "ledger", Purpose: "read", Scope: scope, ScopeHash: hash}

	good := Redirect{
		RequestID:       realID,
		RedirectedBy:    "keeper-1",
		RedirectReason:  "not_holder",
		Request:         req,
		RequestEnvelope: []byte(`{"v":1,"kind":"access.request"}`),
		RequestFrom:     "node-b",
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("well-formed redirect rejected: %v", err)
	}
	// Without the original envelope a redirector could speak as the requester: a
	// signature alone cannot be checked, because there is nothing to check it over.
	noEnv := good
	noEnv.RequestEnvelope = nil
	if err := noEnv.Validate(); !errors.Is(err, ErrNoSignature) {
		t.Errorf("redirect without an envelope: got %v want %v", err, ErrNoSignature)
	}
	// A redirect naming one request but carrying another is two different stories in
	// one message; the Keeper would verify the signature over the wrong one.
	mismatch := good
	mismatch.RequestID = "01a27037-bb50-742c-ae80-5b2b62b0bced"
	if err := mismatch.Validate(); !errors.Is(err, ErrNotRequest) {
		t.Errorf("id mismatch: got %v want %v", err, ErrNotRequest)
	}
	// A malformed original is caught here so the failure names the redirect.
	badInner := good
	badInner.Request.Purpose = "Read"
	if err := badInner.Validate(); !errors.Is(err, ErrBadPurpose) {
		t.Errorf("malformed original: got %v want %v", err, ErrBadPurpose)
	}
}

func TestDecisionGrantAgreement(t *testing.T) {
	g := &Grant{
		GrantID:   "01a27037-bb50-742c-ae80-5b2b62b0bcee",
		Holder:    "holder-1",
		Requester: Principal{Node: "node-b", Agent: "helper"},
		NotBefore: "2026-12-14T00:00:00Z",
		NotAfter:  "2026-12-14T01:00:00Z",
	}
	good := Decision{
		RequestID: realID, Decision: "grant", DecidedBy: "holder-1",
		Dataset: "ledger", ScopeHash: "sha256:whatever", Grant: g,
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("well-formed grant decision rejected: %v", err)
	}
	// "grant" with no grant, and "refuse" carrying one, are both sender bugs.
	noGrant := good
	noGrant.Grant = nil
	if err := noGrant.Validate(); !errors.Is(err, ErrNoGrant) {
		t.Errorf("grant without grant: got %v want %v", err, ErrNoGrant)
	}
	stray := good
	stray.Decision = "refuse"
	if err := stray.Validate(); !errors.Is(err, ErrStrayGrant) {
		t.Errorf("refuse carrying a grant: got %v want %v", err, ErrStrayGrant)
	}
	if err := (Decision{RequestID: realID, Decision: "maybe", DecidedBy: "x", Dataset: "d"}).Validate(); !errors.Is(err, ErrBadDecision) {
		t.Errorf("unknown decision: got %v want %v", err, ErrBadDecision)
	}
	// A grant with no window is not a grant anyone can honour.
	noWindow := good
	noWindow.Grant = &Grant{GrantID: g.GrantID, Holder: g.Holder, Requester: g.Requester}
	if err := noWindow.Validate(); !errors.Is(err, ErrBadGrant) {
		t.Errorf("grant without window: got %v want %v", err, ErrBadGrant)
	}
}

func TestApprovalAndResult(t *testing.T) {
	a := Approval{
		ApprovalID: "01a27037-bb50-742c-ae80-5b2b62b0bcef", RequestID: realID,
		Requester: Principal{Node: "node-b"}, Dataset: "ledger", ScopeHash: "sha256:x",
		Holder: "holder-1", DecidedByHost: "holder-1", Decision: "grant",
		NotBefore: "2026-12-14T00:00:00Z", NotAfter: "2026-12-14T01:00:00Z",
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("well-formed approval rejected: %v", err)
	}
	// An approval that grants without a window cannot be honoured by the holder.
	a2 := a
	a2.NotAfter = ""
	if err := a2.Validate(); !errors.Is(err, ErrBadGrant) {
		t.Errorf("approval grant without window: got %v want %v", err, ErrBadGrant)
	}
	r := Result{RequestID: realID, Outcome: "refused", Delivered: false}
	if err := r.Validate(); err != nil {
		t.Errorf("refused result rejected: %v", err)
	}
	r2 := Result{RequestID: realID, Outcome: "granted"} // granted but no grant
	if err := r2.Validate(); !errors.Is(err, ErrNoGrant) {
		t.Errorf("granted result without grant: got %v want %v", err, ErrNoGrant)
	}
}

func TestValidateNeverPanicsOnZeroValues(t *testing.T) {
	// Every validator must answer, not panic, on a payload that arrived empty. A
	// panic in the receive path is a remote crash trigger.
	_ = Request{}.ValidateRequest()
	_ = Redirect{}.Validate()
	_ = Decision{}.Validate()
	_ = Escalation{}.Validate()
	_ = Approval{}.Validate()
	_ = Redeem{}.Validate()
	_ = Result{}.Validate()
	_ = Status{}.Validate()
}
