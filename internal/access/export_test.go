package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func signedTicket(t *testing.T) (ExportTicket, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ticket := ExportTicket{
		ExportID:      "018f0000-0000-7000-8000-000000000001",
		RequestID:     "018f0000-0000-7000-8000-000000000002",
		GrantID:       "018f0000-0000-7000-8000-000000000003",
		Holder:        "holder-a",
		Requester:     Principal{Node: "requester-b"},
		Dataset:       "dataset-x",
		ScopeHash:     "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Size:          42,
		ContentType:   "application/octet-stream",
		GrantNotAfter: now.Add(24 * time.Hour).Format(time.RFC3339Nano),
		IssuedAt:      now.Format(time.RFC3339Nano),
		ExpiresAt:     now.Add(10 * time.Minute).Format(time.RFC3339Nano),
		Aud:           "vault-a",
		KID:           "holder-a/1",
		Nonce:         "nonce-1",
	}
	if err := ticket.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return ticket, pub
}

func TestExportTicketSignVerifyAndValidate(t *testing.T) {
	ticket, pub := signedTicket(t)
	if err := ticket.Validate(); err != nil {
		t.Fatalf("signed ticket should validate: %v", err)
	}
	if !ticket.Verify(pub) {
		t.Fatal("signature should verify")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if ticket.Verify(otherPub) {
		t.Fatal("signature should not verify under another key")
	}
	bad := ticket
	bad.Dataset = "dataset-y"
	if bad.Verify(pub) {
		t.Fatal("tampering dataset must invalidate the signature")
	}
	bad = ticket
	bad.HolderSig = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("unsigned ticket must not validate")
	}
}

func TestExportTicketRejectsExpiryAfterGrant(t *testing.T) {
	ticket, _ := signedTicket(t)
	ticket.ExpiresAt = time.Now().UTC().Add(25 * time.Hour).Format(time.RFC3339Nano)
	if err := ticket.Validate(); err == nil || !strings.Contains(err.Error(), "grant_not_after") {
		t.Fatalf("ticket expiring after grant must be refused, got %v", err)
	}
}

func TestExportTicketHasNoContentHashField(t *testing.T) {
	raw := `{"export_id":"018f0000-0000-7000-8000-000000000001","request_id":"018f0000-0000-7000-8000-000000000002","grant_id":"018f0000-0000-7000-8000-000000000003","holder":"holder-a","requester":{"node":"requester-b"},"dataset":"dataset-x","scope_hash":"sha256:00","size":42,"content_type":"text/plain","grant_not_after":"2026-12-19T00:00:00Z","issued_at":"2026-12-18T00:00:00Z","expires_at":"2026-12-18T00:10:00Z","aud":"vault-a","kid":"holder-a/1","nonce":"n","sha256":"deadbeef","holder_sig":"sig"}`
	doc := `{"request_id":"018f0000-0000-7000-8000-000000000002","outcome":"granted","grant":{"grant_id":"018f0000-0000-7000-8000-000000000003","holder":"holder-a","requester":{"node":"requester-b"},"not_before":"2026-12-18T00:00:00Z","not_after":"2026-12-19T00:00:00Z"},"delivered":false,"export":` + raw + `}`
	if err := Validate(KindResult, []byte(doc)); err == nil {
		t.Fatal("export ticket with an unlisted sha256 field must be refused")
	}
}

func TestExportResultRefusesInlineData(t *testing.T) {
	doc := `{"request_id":"018f0000-0000-7000-8000-000000000002","outcome":"granted","delivered":false,"data":"secret"}`
	err := Validate(KindResult, []byte(doc))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("inline data member must be refused as an unknown field, got %v", err)
	}
}
