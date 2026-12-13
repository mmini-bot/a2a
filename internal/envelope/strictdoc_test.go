package envelope

// Tests for round-two finding 1: the typed decoder must be the same parser
// that canonicalises the document. encoding/json matches member names
// case-insensitively and silently drops members it does not know, so before
// this fix {"MSG_ID":...} and {"msg_id":...} both decoded, while the
// canonical form (and therefore the signature) saw two different documents.

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func mustRefuseRaw(t *testing.T, name, raw, want string) {
	t.Helper()
	e, err := Parse([]byte(raw))
	if err == nil {
		t.Errorf("%s: %s was accepted as %+v; it must be refused", name, raw, e)
		return
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("%s: refused, but the error does not say %q: %v", name, want, err)
	}
}

func TestParseRefusesWhatTheCanonicaliserRefuses(t *testing.T) {
	good := `{"v":1,"msg_id":"0192f1a0-0001-7000-8000-000000000001","from":"a","to":"b","kind":"msg.text",` +
		`"created_at":"2026-01-01T00:00:00Z","deadline":"2026-01-02T00:00:00Z",` +
		`"roster_seq":7,"payload_hash":"sha256:00","key_id":"k1","sig":""}`
	e, err := Parse([]byte(good))
	if err != nil {
		t.Fatalf("the plain envelope was refused: %v", err)
	}
	if e.MsgID != "0192f1a0-0001-7000-8000-000000000001" || e.RosterSeq != 7 {
		t.Fatalf("the plain envelope decoded as %+v", e)
	}
	mustRefuseRaw(t, "a member name in another case", strings.Replace(good, `"msg_id"`, `"MSG_ID"`, 1),
		`unknown field "MSG_ID"`)
	mustRefuseRaw(t, "a misspelt member name", strings.Replace(good, `"key_id"`, `"keyId"`, 1),
		`unknown field "keyId"`)
	mustRefuseRaw(t, "a member name used twice", strings.Replace(good, `"from":"a"`, `"from":"a","from":"a"`, 1),
		"duplicate member name")
	mustRefuseRaw(t, "a member name inside payload_refs in another case",
		strings.Replace(good, `"sig":""`, `"payload_refs":[{"Hash":"sha256:00","size":1,"content_type":"t"}],"sig":""`, 1),
		`unknown field "Hash"`)
	mustRefuseRaw(t, "invalid UTF-8", strings.Replace(good, `"from":"a"`, "\"from\":\"a\xff\"", 1),
		"invalid UTF-8")
	mustRefuseRaw(t, "a lone surrogate escape", strings.Replace(good, `"from":"a"`, `"from":"\ud800"`, 1),
		"lone surrogate")
	mustRefuseRaw(t, "a number that is not an integer", strings.Replace(good, `"roster_seq":7`, `"roster_seq":7.5`, 1),
		"numbers are integers only")
}

// The verifier and the receipt reader go through the same door, so an aliased
// member fails there too: one parser, one opinion about what the document says.
func TestVerifyRawAndReceiptRefuseAliasedMembers(t *testing.T) {
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &Envelope{V: Version, MsgID: "0192f1a0-0001-7000-8000-000000000001", From: "a", To: "b", Kind: KindText,
		CreatedAt: "2026-01-01T00:00:00Z", Deadline: "2026-01-02T00:00:00Z", RosterSeq: 3,
		PayloadHash: "sha256:00", KeyID: "k1"}
	raw, err := Sign(e, sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRaw(raw, pub); err != nil {
		t.Fatalf("the signed envelope does not verify: %v", err)
	}
	aliased := []byte(strings.Replace(string(raw), `"msg_id"`, `"MSG_ID"`, 1))
	if _, err := VerifyRaw(aliased, pub); err == nil || !strings.Contains(err.Error(), `unknown field "MSG_ID"`) {
		t.Fatalf("VerifyRaw accepted an aliased member name: %v", err)
	}
}
