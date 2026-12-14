package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// signAccess builds a signed envelope of an arbitrary kind carrying plain as its
// payload. Unlike fakeSignedPlain it does not fix the kind, because the whole
// question here is what the node does with kind-specific payloads.
func signAccess(t *testing.T, from, to *wireNode, kind envelope.Kind, plain []byte) []byte {
	t.Helper()
	target, ok := from.rosterNode(to.cfg.NodeID)
	if !ok {
		t.Fatalf("%s is not in %s's roster", to.cfg.NodeID, from.cfg.NodeID)
	}
	encPub, err := identity.ParseEncKey(target.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := envelope.Seal(plain, "application/json", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: from.cfg.NodeID,
		To: to.cfg.NodeID, Kind: kind, CreatedAt: ids.Now(),
		Deadline: ids.Format(time.Now().Add(time.Hour)), RosterSeq: from.rs.Seq(),
		Payload: p, PayloadHash: envelope.PayloadHash(plain)}
	e.KeyID = identity.Fingerprint(from.keys.Sign.Public().(ed25519.PublicKey))
	raw, err := envelope.Sign(&e, from.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestAccessPayloadIsCheckedAtTheDoor is the slice-2 receive rule: an access.*
// payload is a document the node acts on, so a malformed one is refused before it
// is stored, and the refusal names the kind.
func TestAccessPayloadIsCheckedAtTheDoor(t *testing.T) {
	a, b, _, _ := newWirePair(t)

	// A request whose request_id is not a UUIDv7. Everything else about it is
	// well-formed, so the only thing that can refuse it is the id check.
	badID := []byte(`{"request_id":"req-1","dataset":"ledger","purpose":"read",` +
		`"scope":{"fields":["amount"]},"scope_hash":"sha256:` + strings.Repeat("0", 64) + `"}`)
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, badID))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if !strings.Contains(ans.Reason, "bad_access_payload") {
		t.Fatalf("malformed access payload was not refused by name: reason=%q", ans.Reason)
	}

	// A purpose outside the vocabulary must not be quietly treated as "read".
	badPurpose := []byte(`{"request_id":"01a27037-bb50-742c-ae80-5b2b62b0bceb",` +
		`"dataset":"ledger","purpose":"need it for work",` +
		`"scope":{"fields":["amount"]},"scope_hash":"sha256:` + strings.Repeat("0", 64) + `"}`)
	status, ans = principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, badPurpose))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if !strings.Contains(ans.Reason, "bad_access_payload") {
		t.Fatalf("a free-text purpose was accepted: reason=%q", ans.Reason)
	}

	// Garbage is refused, not stored.
	status, ans = principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessDecision, []byte(`not json`)))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if !strings.Contains(ans.Reason, "bad_access_payload") {
		t.Fatalf("non-JSON access payload was accepted: reason=%q", ans.Reason)
	}
}

// TestWellFormedAccessPayloadIsStored is the other half: a good document must get
// through, or the check above would be satisfied by refusing everything.
func TestWellFormedAccessPayloadIsStored(t *testing.T) {
	a, b, _, _ := newWirePair(t)

	scope := access.Scope{Fields: []string{"amount"}}
	hash, err := access.ScopeHash(scope)
	if err != nil {
		t.Fatal(err)
	}
	req := access.Request{
		RequestID: "01a27037-bb50-742c-ae80-5b2b62b0bceb",
		Dataset:   "ledger", Purpose: "read", Scope: scope, ScopeHash: hash,
	}
	doc, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, doc))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if ans.Reason != "" {
		t.Fatalf("a well-formed access.request was refused: %q", ans.Reason)
	}
}

// TestSlice1KindIsNotTreatedAsAccess guards the boundary in the other direction: the
// access check must not run for ordinary messages, or every msg.text carrying
// non-JSON would be refused.
func TestSlice1KindIsNotTreatedAsAccess(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindText, []byte("just prose, not json")))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if ans.Reason != "" {
		t.Fatalf("a plain text message was refused: %q", ans.Reason)
	}
}
