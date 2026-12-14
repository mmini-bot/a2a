package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func newApprover(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, sk
}

func goodApproval() ApprovalSigned {
	now := time.Now().UTC()
	return ApprovalSigned{
		ApprovalID:    "01a27037-bb50-742c-ae80-5b2b62b0bce1",
		RequestID:     "01a27037-bb50-742c-ae80-5b2b62b0bceb",
		Requester:     Principal{Node: "node-a"},
		Dataset:       "ledger",
		ScopeHash:     "sha256:abc",
		Holder:        "node-b",
		DecidedByHost: "node-b",
		Decision:      "grant",
		NotBefore:     now.Add(-time.Minute).Format(time.RFC3339Nano),
		NotAfter:      now.Add(time.Hour).Format(time.RFC3339Nano),
	}
}

// TestApprovalSignsAndVerifies is the round trip: an approval signed by the approver
// key verifies against the same key and nothing else.
func TestApprovalSignsAndVerifies(t *testing.T) {
	pub, sk := newApprover(t)
	a := goodApproval()
	if err := a.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if !a.Verify(pub) {
		t.Fatal("a freshly signed approval did not verify")
	}
	_, other := newApprover(t)
	if a.Verify(pubFrom(other)) {
		t.Error("an approval verified under a different approver key")
	}
}

// TestApprovalSignatureCoversEveryField: changing any field after signing must break
// it, or the signature is decoration.
func TestApprovalSignatureCoversEveryField(t *testing.T) {
	pub, sk := newApprover(t)
	a := goodApproval()
	if err := a.Sign(sk); err != nil {
		t.Fatal(err)
	}
	muts := []struct {
		name string
		mut  func(*ApprovalSigned)
	}{
		{"decision", func(x *ApprovalSigned) { x.Decision = "refuse" }},
		{"dataset", func(x *ApprovalSigned) { x.Dataset = "other" }},
		{"scope_hash", func(x *ApprovalSigned) { x.ScopeHash = "sha256:def" }},
		{"requester", func(x *ApprovalSigned) { x.Requester = Principal{Node: "node-z"} }},
		{"not_after", func(x *ApprovalSigned) { x.NotAfter = "2030-01-01T00:00:00Z" }},
		{"holder", func(x *ApprovalSigned) { x.Holder = "node-c" }},
	}
	for _, m := range muts {
		b := a
		m.mut(&b)
		if b.Verify(pub) {
			t.Errorf("changing %s left the signature valid", m.name)
		}
	}
}

// TestApprovalNeedsAWindowToGrant: "grant" with no window is not a grant.
func TestApprovalNeedsAWindowToGrant(t *testing.T) {
	now := time.Now().UTC()
	a := goodApproval()
	a.NotAfter = ""
	if err := a.ValidWindow(now); err == nil {
		t.Error("a granting approval with no not_after passed")
	}
	// A refusal needs no window: it authorises nothing.
	r := goodApproval()
	r.Decision = "refuse"
	r.NotBefore, r.NotAfter = "", ""
	if err := r.ValidWindow(now); err != nil {
		t.Errorf("a refusal with no window was rejected: %v", err)
	}
}

// TestApprovalWindowMustBeOpenNow: before not_before and after not_after are both out.
func TestApprovalWindowMustBeOpenNow(t *testing.T) {
	now := time.Now().UTC()
	a := goodApproval()
	a.NotBefore = now.Add(time.Hour).Format(time.RFC3339Nano)
	a.NotAfter = now.Add(2 * time.Hour).Format(time.RFC3339Nano)
	if err := a.ValidWindow(now); err == nil {
		t.Error("a window that has not opened yet was accepted")
	}
	b := goodApproval()
	b.NotBefore = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	b.NotAfter = now.Add(-time.Hour).Format(time.RFC3339Nano)
	if err := b.ValidWindow(now); err == nil {
		t.Error("a window that has closed was accepted")
	}
	c := goodApproval()
	c.NotAfter = c.NotBefore
	if err := c.ValidWindow(now); err == nil {
		t.Error("an empty window was accepted")
	}
	if err := goodApproval().ValidWindow(now); err != nil {
		t.Errorf("a valid approval window was rejected: %v", err)
	}
}

func pubFrom(sk ed25519.PrivateKey) ed25519.PublicKey {
	return sk.Public().(ed25519.PublicKey)
}
