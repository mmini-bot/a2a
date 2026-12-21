package opview

// Batch twenty-two, items 14 and 15: the operator views show what cannot be
// read instead of dropping it, and a roster document is shown only with the
// result of verifying it.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/store"
)

// A queued ciphertext whose envelope lacks a payload, or which is sealed to a
// key this node does not hold, is exactly the row that needs attention. It used
// to become an empty key id and vanish from the view (item 14).
func TestQueuedCiphertextThatCannotBeReadIsShown(t *testing.T) {
	dir := t.TempDir()
	if _, err := identity.Init(dir, "alpha"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rows := []*store.OutRecord{
		{MsgID: "unsafe", Peer: "beta", Kind: envelope.KindText, State: envelope.WaitingPath, Envelope: []byte(`{"msg_id":"unsafe","from":"alpha","to":"beta","kind":"msg.task","delegation":"fake","payload":{"rcpt_key":"untrusted"}}`)},
		{MsgID: "broken", Peer: "beta", Kind: envelope.KindText, State: envelope.WaitingPath,
			Deadline: time.Now().Add(time.Hour), Envelope: []byte(`{"msg_id":"broken","from":"alpha","to":"beta","kind":"msg.text"}`)},
		{MsgID: "foreign", Peer: "beta", Kind: envelope.KindText, State: envelope.WaitingPath,
			Deadline: time.Now().Add(time.Hour),
			Envelope: []byte(`{"msg_id":"foreign","from":"alpha","to":"beta","kind":"msg.text","payload":{"rcpt_key":"x25519:aa11bb22cc33dd44"}}`)},
	}
	for _, r := range rows {
		if err := st.PutOut(r); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, link, err := messageDelegation(dir, "unsafe"); err == nil || link != "" {
		t.Fatal("mismatched row supplied delegation")
	}
	rep, err := Keys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.NeedsAttention != 2 {
		t.Fatalf("needs attention = %d, want 2 (%+v)", rep.NeedsAttention, rep.Queued)
	}
	seen := map[string]QueuedView{}
	for _, q := range rep.Queued {
		seen[q.MsgID] = q
	}
	if q, ok := seen["broken"]; !ok || !strings.Contains(q.Problem, "no payload") {
		t.Fatalf("the row with an unreadable envelope is missing or unexplained: %+v", seen)
	}
	if q, ok := seen["foreign"]; !ok || !strings.Contains(q.Problem, "does not hold") {
		t.Fatalf("the row sealed to a key this node does not hold is missing or unexplained: %+v", seen)
	}
	for _, id := range []string{"broken", "foreign"} {
		if seen[id].KeyID != "" && !strings.HasPrefix(seen[id].KeyID, "x25519:") {
			t.Fatalf("row %s names a key id %q that is neither empty nor a key", id, seen[id].KeyID)
		}
	}
}

// A roster document that does not verify is not shown as verified: the view
// carries the result and the reason (item 15). The node has pinned keys, so the
// verification actually runs.
func TestRosterDocumentCarriesItsVerificationResult(t *testing.T) {
	dir := t.TempDir()
	pk, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mate, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{NodeID: "alpha", Listen: "127.0.0.1:1", Advertise: "https://127.0.0.1:1",
		APIAddr:        "127.0.0.1:7442",
		CoordinatorKey: "ed25519:" + hex.EncodeToString(pk), MateKey: "ed25519:" + hex.EncodeToString(mate)}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "current.json"), []byte(`{"seq":1,"nodes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := Roster(dir)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Verified {
		t.Fatal("a document this node cannot verify is reported verified")
	}
	if doc.VerifyError == "" {
		t.Fatal("the view does not say why the document does not verify")
	}
	if len(doc.Document) == 0 {
		t.Fatal("the view dropped the bytes it was asked to show")
	}
}
