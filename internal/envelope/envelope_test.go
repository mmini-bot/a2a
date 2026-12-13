package envelope

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSlice1HasNoAccessKinds(t *testing.T) {
	for _, k := range Slice1Kinds {
		if strings.HasPrefix(string(k), "access.") {
			t.Fatalf("access kind %q leaked into slice 1", k)
		}
	}
	if len(Slice1Kinds) != 6 {
		t.Fatalf("slice-1 kinds = %d, want 6 (SPEC 5)", len(Slice1Kinds))
	}
	// A slice-1 build accepted exactly Slice1Kinds. This build accepts slice 2 as
	// well, so ValidKind("access.request") is now true - that is the difference
	// between a slice-1 and a slice-2 node, and the reason a mixed fleet refuses
	// access traffic instead of pretending to carry it.
	//
	// What still has to hold is the boundary itself: Slice1Kinds is the set an old
	// peer's behaviour is defined by, so no access kind may appear in it, and every
	// slice-2 kind must be both accepted and identified as an access kind.
	for _, k := range Slice2Kinds {
		for _, s := range Slice1Kinds {
			if s == k {
				t.Fatalf("slice-2 kind %q also appears in slice 1", k)
			}
		}
		if !ValidKind(k) {
			t.Fatalf("this build must accept slice-2 kind %q", k)
		}
		if !IsAccessKind(k) {
			t.Fatalf("%q must be reported as an access kind", k)
		}
	}
	if len(Slice2Kinds) != 8 {
		t.Fatalf("slice-2 kinds = %d, want 8 (appendix B.8)", len(Slice2Kinds))
	}
	if IsAccessKind(KindText) {
		t.Fatal("msg.text must not be an access kind")
	}
	if !ValidKind("access.request") {
		t.Fatal("this build must accept access.request")
	}
}

func TestSignVerifySealOpen(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	rk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	plain := []byte("hello B")
	p, err := Seal(plain, "text/plain", rk.PublicKey(), "k")
	if err != nil {
		t.Fatal(err)
	}
	e := &Envelope{V: Version, MsgID: "0192f1a0-0001-7000-8000-000000000001", From: "a", To: "b", Kind: KindText,
		CreatedAt: "2026-11-26T00:00:00.000Z", Deadline: "2026-11-27T00:00:00.000Z",
		Payload: p, PayloadHash: PayloadHash(plain), KeyID: "x"}
	raw, err := Sign(e, sk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyRaw(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Open(got.Payload, rk)
	if err != nil || string(out) != string(plain) {
		t.Fatalf("open = %q, %v", out, err)
	}
	bad := []byte(strings.Replace(string(raw), `"to":"b"`, `"to":"c"`, 1))
	if _, err := VerifyRaw(bad, pub); err == nil {
		t.Fatal("tampered envelope verified")
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := Open(got.Payload, other); err == nil {
		t.Fatal("payload opened with the wrong key")
	}
}
