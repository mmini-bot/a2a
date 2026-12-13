package envelope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

// knownDoc is a document the fuzz key really signed. Nothing else can verify,
// because the fuzzer has no way to forge an Ed25519 signature.
type knownDoc struct {
	raw   []byte // exact signed wire bytes (output of Sign)
	canon []byte // CanonicalRaw(raw): the bytes the signature covers
	norm  []byte // json.Marshal of the parsed Envelope: every field, sig included
}

func fuzzKeys() (ed25519.PrivateKey, ed25519.PublicKey) {
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize))
	return sk, sk.Public().(ed25519.PublicKey)
}

func minimalEnvelope() *Envelope {
	return &Envelope{
		V: Version, MsgID: "0192f1a0-0001-7000-8000-000000000001", From: "node-a", To: "node-b", Kind: KindText,
		CreatedAt: "2026-01-01T00:00:00Z", Deadline: "2026-01-02T00:00:00Z",
		RosterSeq: 7, PayloadHash: PayloadHash([]byte("hi")), KeyID: "k1",
	}
}

// extendedEnvelope sets every optional member the schema has.
func extendedEnvelope() *Envelope {
	e := minimalEnvelope()
	e.MsgID = "0192f1a0-0002-7000-8000-000000000002"
	e.Kind = KindTask
	e.FromAgent, e.ToAgent = "agent-x", "agent-y"
	e.CorrelationID, e.InReplyTo = "c-1", "0192f1a0-0001-7000-8000-000000000001"
	e.IdempotencyKey, e.Delegation = "idem-1", "deleg-1"
	e.Payload = &Payload{Enc: EncScheme, RcptKey: "k2", CT: "AAECAwQFBgcICQoLDA0ODw==",
		Size: 16, ContentType: "text/plain"}
	e.PayloadRefs = []BlobRef{{Hash: "sha256:00ff", Size: 12, ContentType: "image/png", Name: "a.png"}}
	return e
}

func fuzzCorpus(tb testing.TB) (ed25519.PublicKey, []knownDoc) {
	tb.Helper()
	sk, pk := fuzzKeys()
	var docs []knownDoc
	for _, e := range []*Envelope{minimalEnvelope(), extendedEnvelope()} {
		raw, err := Sign(e, sk)
		if err != nil {
			tb.Fatalf("Sign: %v", err)
		}
		canon, err := CanonicalRaw(raw)
		if err != nil {
			tb.Fatalf("CanonicalRaw: %v", err)
		}
		p, err := Parse(raw)
		if err != nil {
			tb.Fatalf("Parse of a freshly signed envelope: %v", err)
		}
		norm, err := json.Marshal(p)
		if err != nil {
			tb.Fatalf("Marshal: %v", err)
		}
		docs = append(docs, knownDoc{raw: append([]byte(nil), raw...), canon: canon, norm: norm})
	}
	return pk, docs
}

// FuzzVerify: VerifyRaw never panics, fails cleanly, and can only succeed on a
// document whose canonical form was signed AND whose parsed value is exactly
// the signed one (decoder and signature agree on every field).
func FuzzVerify(f *testing.F) {
	_, docs := fuzzCorpus(f)
	min, ext := docs[0].raw, docs[1].raw
	f.Add(min)                                                                     // minimal valid
	f.Add(ext)                                                                     // every optional member set
	f.Add(min[:len(min)/2])                                                        // truncated
	f.Add(append(append([]byte(nil), min[:len(min)-1]...), []byte(`,"zz":1}`)...)) // unknown member
	f.Add([]byte(`{}`))

	pk, docs := fuzzCorpus(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		e, err := VerifyRaw(data, pk)
		if err != nil {
			if e != nil {
				t.Fatalf("error with a non-nil envelope")
			}
			return
		}
		if e == nil || e.MsgID == "" || e.From == "" || e.To == "" {
			t.Fatalf("success with a missing envelope or empty required field")
		}
		canon, cerr := CanonicalRaw(data)
		if cerr != nil {
			t.Fatalf("verified a document CanonicalRaw refuses: %v", cerr)
		}
		norm, merr := json.Marshal(e)
		if merr != nil {
			t.Fatalf("verified envelope does not marshal: %v", merr)
		}
		for _, k := range docs {
			if bytes.Equal(canon, k.canon) {
				if !bytes.Equal(norm, k.norm) {
					t.Fatalf("verified, but parsed value differs from the signed one:\n got %s\nwant %s", norm, k.norm)
				}
				return
			}
		}
		t.Fatalf("verified a document whose canonical form was never signed: %q", data)
	})
}

// FuzzEnvelopeRoundTrip: flip bits of one byte of a signed envelope. Parse must
// fail cleanly, or the result must survive marshal/unmarshal unchanged, and if
// it still verifies it must be field-for-field the original.
func FuzzEnvelopeRoundTrip(f *testing.F) {
	_, docs := fuzzCorpus(f)
	n0, n1 := len(docs[0].raw), len(docs[1].raw)
	f.Add(uint8(0), uint32(10), byte(0x01))   // inside a member name
	f.Add(uint8(1), uint32(n1/2), byte(0x20)) // middle of the extended doc
	f.Add(uint8(0), uint32(n0-8), byte(0x01)) // inside the signature
	f.Add(uint8(0), uint32(n0-5), byte(0x01)) // last base64 char of the signature

	pk, docs := fuzzCorpus(f)
	f.Fuzz(func(t *testing.T, which uint8, pos uint32, delta byte) {
		if delta == 0 {
			delta = 1
		}
		k := docs[int(which)%len(docs)]
		mut := append([]byte(nil), k.raw...)
		mut[int(pos)%len(mut)] ^= delta

		e, err := Parse(mut)
		if err != nil {
			if e != nil {
				t.Fatalf("Parse error with a non-nil envelope")
			}
			return
		}
		m1, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("a parsed envelope does not marshal: %v", err)
		}
		e2, err := Parse(m1)
		if err != nil {
			t.Fatalf("marshal output of a parsed envelope does not parse: %v", err)
		}
		m2, err := json.Marshal(e2)
		if err != nil || !bytes.Equal(m1, m2) {
			t.Fatalf("marshal/unmarshal is not stable:\n%s\n%s", m1, m2)
		}

		v, verr := VerifyRaw(mut, pk)
		if verr != nil {
			return
		}
		if v == nil || !bytes.Equal(m1, k.norm) {
			t.Fatalf("mutated document verifies but differs from the original in a field the signature does not cover:\n got %s\nwant %s", m1, k.norm)
		}
	})
}
