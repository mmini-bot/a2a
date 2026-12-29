package delegationfirstprofile

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/roster"
)

func seedV1Store(t *testing.T, pub ed25519.PublicKey, raws ...[]byte) *roster.Store {
	t.Helper()
	dir := t.TempDir()
	hist := filepath.Join(dir, "roster", "history")
	if err := os.MkdirAll(hist, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		r, err := roster.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hist, fmt.Sprintf("%06d.json", r.Seq)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "current.json"), raws[len(raws)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, roster.Keyring{Captain: pub})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestCheckRosterPinsWithStoreRefusesRenewalUnderFork(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parentRaw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{{ID: "a"}}}, priv, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	renewalRaw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{{ID: "a"}}}, priv, parentRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := seedV1Store(t, pub, parentRaw, renewalRaw)
	parent, err := roster.Parse(parentRaw)
	if err != nil {
		t.Fatal(err)
	}
	renewal, err := roster.Parse(renewalRaw)
	if err != nil {
		t.Fatal(err)
	}
	parentDigest, err := roster.Hash(parentRaw)
	if err != nil {
		t.Fatal(err)
	}
	renewalDigest, err := roster.Hash(renewalRaw)
	if err != nil {
		t.Fatal(err)
	}
	pPinned := &delegationpolicy.Policy{RosterSeq: int64(parent.Seq), RosterDigest: parentDigest}
	pExact := &delegationpolicy.Policy{RosterSeq: int64(renewal.Seq), RosterDigest: renewalDigest}

	if err := CheckRosterPinsWithStore(pPinned, renewalRaw, renewal, rs); err != nil {
		t.Fatalf("pure renewal without a fork refused: %v", err)
	}
	if err := CheckRosterPinsWithStore(pExact, renewalRaw, renewal, rs); err != nil {
		t.Fatalf("exact pin without a fork refused: %v", err)
	}
	rivalRaw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{{ID: "b"}}}, priv, parentRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(rivalRaw, nil); ok || !errors.Is(err, roster.ErrFork) {
		t.Fatalf("recording competing seq %d: ok=%v err=%v", renewal.Seq, ok, err)
	}
	if rs.Fork() == nil {
		t.Fatal("no unresolved fork recorded")
	}
	err = CheckRosterPinsWithStore(pPinned, renewalRaw, renewal, rs)
	if err == nil || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("pure renewal under a fork = %v, want a fork refusal", err)
	}
	// Exact pin behavior is unchanged even while the fork stands.
	if err := CheckRosterPinsWithStore(pExact, renewalRaw, renewal, rs); err != nil {
		t.Fatalf("exact pin under a fork refused: %v", err)
	}
}
