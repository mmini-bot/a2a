package envelope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// This test builds an envelope's signature from the SPEC's Appendix B.6.1 wording
// alone - the JCS encoding of the document with the member "sig" removed and
// nothing else removed - and asserts this package accepts it.
//
// The envelope signature is the one every message carries, so it is the worst
// place for the document and the implementation to drift apart: the failure would
// appear as "the signature does not verify" on every message at once, with no
// indication that the two sides disagreed about which bytes were signed.
func TestSpecAppendixB6SignsTheDocumentMinusSig(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "sha256:0102030405060708090a0b0c0d0e0f10"

	// A document with the members Appendix B.6 lists. Written as raw JSON so the
	// test does not depend on this package's own encoder: the point is to feed it
	// what the document describes.
	// Numbers are float64 because JCS encodes JSON numbers as IEEE 754 doubles
	// (RFC 8785); an int here is a Go type the canonicaliser does not accept, and
	// that rejection is itself correct behaviour.
	doc := map[string]any{
		"v":            float64(1),
		"msg_id":       "0192f1a0-0001-7000-8000-000000000001",
		"from":         "node-a",
		"to":           "node-b",
		"kind":         "msg.text",
		"created_at":   "2026-12-13T12:00:00.000Z",
		"deadline":     "2026-12-14T12:00:00.000Z",
		"roster_seq":   float64(1),
		"payload_hash": "sha256:00",
		"key_id":       keyID,
		"sig":          "",
	}

	// Appendix B.6.1: the signature covers the JCS encoding with "sig" removed.
	unsigned := map[string]any{}
	for k, v := range doc {
		if k == "sig" {
			continue
		}
		unsigned[k] = v
	}
	signingInput, err := jcs.Encode(unsigned)
	if err != nil {
		t.Fatalf("jcs.Encode: %v", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signingInput))

	// Now put the signature back and hand the whole document to the verifier.
	doc["sig"] = sig
	raw, err := jcs.Encode(doc)
	if err != nil {
		t.Fatalf("jcs.Encode: %v", err)
	}

	got, err := VerifyRaw(raw, pub)
	if err != nil {
		t.Fatalf("an envelope signed exactly as Appendix B.6.1 says was refused: %v", err)
	}
	if got.MsgID != doc["msg_id"] {
		t.Fatalf("verified as msg_id %q", got.MsgID)
	}
}

// Signing a document that still contains "sig" must not verify: if the
// implementation had signed the whole document including the field, this test
// would fail, which is the drift it exists to catch.
func TestSpecAppendixB6DoesNotSignTheSigMember(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"v": float64(1), "msg_id": "0192f1a0-0002-7000-8000-000000000002",
		"from": "node-a", "to": "node-b", "kind": "msg.text",
		"created_at": "2026-12-13T12:00:00.000Z", "deadline": "2026-12-14T12:00:00.000Z",
		"roster_seq": float64(1), "payload_hash": "sha256:00",
		"key_id": "sha256:0102030405060708090a0b0c0d0e0f10",
		"sig":    "",
	}
	// Deliberately the wrong input: everything, sig included.
	withSig, err := jcs.Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	doc["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, withSig))
	raw, err := jcs.Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRaw(raw, pub); err == nil {
		t.Fatal(`a signature over the document INCLUDING "sig" verified: the implementation is not signing what Appendix B.6.1 says`)
	}
}
