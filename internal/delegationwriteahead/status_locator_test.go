package delegationwriteahead

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestStatusLocatorValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "sha256:" + strings.Repeat("a", 32)
	_ = pub
	digest := "sha256:" + strings.Repeat("b", 64)
	ev, err := delegationadminaudit.NewStatusChangeEvent("node-a", kid, "example.test", "", "", "status:store",
		"set_heads", 1, digest, ids.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := Locator{Type: LocatorStatus, Kind: ev.Kind, PolicySeq: ev.PolicySeq, EntryDigest: digest}
	if _, _, err := NewRecord(raw, loc, priv); err != nil {
		t.Fatalf("valid status locator rejected: %v", err)
	}
	bad := loc
	bad.EntryDigest = ""
	if _, _, err := NewRecord(raw, bad, priv); err == nil {
		t.Fatal("status locator without entry digest accepted")
	}
	bad = loc
	bad.Kind = "credential_issuance"
	if _, _, err := NewRecord(raw, bad, priv); err == nil {
		t.Fatal("status locator kind mismatch accepted")
	}
	bad = loc
	bad.PolicySeq = 2
	if _, _, err := NewRecord(raw, bad, priv); err == nil {
		t.Fatal("status locator policy mismatch accepted")
	}
}
