package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/store"
)

// initDataDir creates a node in a fresh directory, the way an operator does.
func initDataDir(t *testing.T) string {
	t.Helper()
	dd := t.TempDir()
	var out, errb bytes.Buffer
	if code := Run([]string{"init", "--data-dir", dd, "--node", "a"}, &out, &errb); code != ExitOK {
		t.Fatalf("init: exit %d, stderr %q", code, errb.String())
	}
	return dd
}

// queuedEnvelope is the signed-envelope shape the key command reads: it only
// needs the payload's named key and the message id.
func queuedEnvelope(t *testing.T, msgID, keyID string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"v": 1, "msg_id": msgID, "from": "b", "to": "a", "kind": "msg.text",
		"payload": map[string]any{"enc": "x25519", "rcpt_key": keyID, "ct": "AAAA", "size": 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The operator's question: which keys can still open ciphertext, until when,
// and is anything queued riding on a key that is nearly gone.
func TestKeysRetainedListsKeysAndFlagsShortLivedCiphertext(t *testing.T) {
	dd := initDataDir(t)
	keys, err := identity.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(dd, keys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// Retired 10 days ago: twenty days of life left, above the seven-day flag.
	// Retired 27 days ago: three days left, inside it.
	plenty, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nearly, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Retain(plenty, now.Add(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := h.Retain(nearly, now.Add(-27*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	plentyID, nearlyID := enckeys.KeyID(plenty.PublicKey()), enckeys.KeyID(nearly.PublicKey())
	currentID := enckeys.KeyID(keys.Enc.PublicKey())

	st, err := store.Open(dd)
	if err != nil {
		t.Fatal(err)
	}
	// One queued outbox message sealed to the key with twenty days left, and one
	// received message still in the queue sealed to the key with three.
	if err := st.PutOut(&store.OutRecord{MsgID: "0190a", Peer: "b", Kind: envelope.KindText,
		State: envelope.Queued, PayloadHash: "sha256:aaaa", Envelope: queuedEnvelope(t, "0190a", plentyID)}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "b", MsgID: "0190b", Kind: envelope.KindText,
			State: envelope.RxAccepted, Answer: store.Answer{MsgID: "0190b", Status: store.AnswerAccepted},
			Deadline: now.Add(24 * time.Hour), Envelope: queuedEnvelope(t, "0190b", nearlyID)})
	}); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if code := Run([]string{"keys", "retained", "--data-dir", dd, "--json"}, &out, &errb); code != ExitOK {
		t.Fatalf("keys retained --json: exit %d, stderr %q", code, errb.String())
	}
	var rep struct {
		Current string `json:"current"`
		Keys    []struct {
			KeyID     string   `json:"key_id"`
			State     string   `json:"state"`
			ExpiresAt string   `json:"expires_at"`
			DaysLeft  *float64 `json:"days_left"`
		} `json:"keys"`
		Queued []struct {
			Side     string  `json:"side"`
			MsgID    string  `json:"msg_id"`
			KeyID    string  `json:"key_id"`
			DaysLeft float64 `json:"days_left"`
			Short    bool    `json:"short_lived"`
		} `json:"queued"`
		ShortLived int `json:"short_lived_ciphertext"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("--json is not JSON: %v\n%s", err, out.String())
	}
	if rep.Current != currentID {
		t.Errorf("current key = %q, want %q", rep.Current, currentID)
	}
	if len(rep.Keys) != 3 {
		t.Fatalf("%d key rows, want 3 (current + two retained): %s", len(rep.Keys), out.String())
	}
	seen := map[string]string{}
	for _, k := range rep.Keys {
		seen[k.KeyID] = k.State
	}
	if seen[currentID] != "current" || seen[plentyID] != "retained" || seen[nearlyID] != "retained" {
		t.Errorf("key states are %v, want current + two retained", seen)
	}
	if len(rep.Queued) != 2 {
		t.Fatalf("%d queued ciphertext rows, want 2: %s", len(rep.Queued), out.String())
	}
	if rep.ShortLived != 1 {
		t.Errorf("short_lived_ciphertext = %d, want 1", rep.ShortLived)
	}
	for _, q := range rep.Queued {
		switch q.MsgID {
		case "0190b":
			if !q.Short || q.KeyID != nearlyID || q.DaysLeft > 7 || q.DaysLeft < 2.5 {
				t.Errorf("the three-day key's message is not flagged correctly: %+v", q)
			}
		case "0190a":
			if q.Short {
				t.Errorf("a message on a key with twenty days left was flagged as short-lived: %+v", q)
			}
		default:
			t.Errorf("unexpected queued row %+v", q)
		}
	}

	// The terminal form names the message an operator has to act on.
	out.Reset()
	errb.Reset()
	if code := Run([]string{"keys", "retained", "--data-dir", dd}, &out, &errb); code != ExitOK {
		t.Fatalf("keys retained: exit %d, stderr %q", code, errb.String())
	}
	text := out.String()
	t.Logf("a2a keys retained:\n%s", text)
	if !bytes.Contains(out.Bytes(), []byte("0190b")) {
		t.Errorf("the short-lived message is not named in the table output:\n%s", text)
	}
	if !bytes.Contains(out.Bytes(), []byte("LESS THAN 7 DAYS")) {
		t.Errorf("the table does not say why 0190b is named:\n%s", text)
	}
}
