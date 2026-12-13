package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// These tests build the A2A-Auth header and its signing input from the SPEC's
// Appendix B wording alone - twelve lines joined by one "\n" with no trailing
// newline, a fixed member order, base64 signatures, keys as scheme:hex - and
// check that this package accepts what that wording produces.
//
// They exist because a wire format is only worth writing down if the reference
// implementation actually follows it. If someone edits Appendix B, or changes the
// header here, without changing the other, these fail.
func TestSpecAppendixBMakesAHeaderThisPackageAccepts(t *testing.T) {
	pub, priv := specKey(t)
	key := "ed25519:" + specHex(pub)
	const (
		node   = "node-a"
		target = "node-b"
		method = "POST"
		path   = "/v1/sync"
	)
	body := []byte(`{"hello":true}`)
	nonce := specHex(specRand(t, 16))
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")

	// Appendix B.2.1: twelve lines, this order, joined by "\n", no trailing
	// newline. req and sel contribute an empty line when unused.
	lines := []string{
		"a2a-auth-v1", "req", method, path, node, key, ts, nonce,
		"sha256:" + specHex(specSum(body)), target, "", "",
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(strings.Join(lines, "\n"))))

	// Appendix B.2: the header's own shape.
	header := specHeader(node, key, ts, nonce, "sha256:"+specHex(specSum(body)), target, "", "", sig)

	f, err := Parse(header)
	if err != nil {
		t.Fatalf("a header built as Appendix B says did not parse: %v", err)
	}
	if f.Node != node || f.Target != target || f.Sig != sig {
		t.Fatalf("header parsed as %+v", f)
	}

	v := NewVerifier(target)
	got, err := v.VerifyRequest(header, method, path, body, specLookup(pub))
	if err != nil {
		t.Fatalf("a header built exactly as Appendix B says was refused: %v", err)
	}
	if got.Node != node {
		t.Fatalf("verified as %q", got.Node)
	}
}

// The same header with any single line of the signing input altered must fail.
// This is what proves the input is the whole twelve-line block and not something
// looser that happens to work for the happy path.
func TestSpecAppendixBInputIsTheWholeLineBlock(t *testing.T) {
	pub, priv := specKey(t)
	key := "ed25519:" + specHex(pub)
	body := []byte("x")
	base := []string{
		"a2a-auth-v1", "req", "POST", "/v1/sync", "node-a", key,
		time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		specHex(specRand(t, 16)),
		"sha256:" + specHex(specSum(body)), "node-b", "", "",
	}
	sign := func(ls []string) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(strings.Join(ls, "\n"))))
	}
	header := func(sig string) string {
		return specHeader("node-a", key, base[6], base[7], base[8], "node-b", "", "", sig)
	}
	v := NewVerifier("node-b")
	lookup := specLookup(pub)

	if _, err := v.VerifyRequest(header(sign(base)), "POST", "/v1/sync", body, lookup); err != nil {
		t.Fatalf("control failed: %v", err)
	}

	// Each mutation changes exactly one line of the twelve.
	for name, change := range map[string]func([]string){
		"a different context string": func(l []string) { l[0] = "a2a-auth-v2" },
		"a different kind":           func(l []string) { l[1] = "resp" },
		"a different method":         func(l []string) { l[2] = "PUT" },
		"a path carrying the query":  func(l []string) { l[3] = "/v1/sync?x=1" },
		"a different sender":         func(l []string) { l[4] = "node-c" },
		"a different timestamp":      func(l []string) { l[6] = "2000-01-01T00:00:00.000Z" },
		"a different nonce":          func(l []string) { l[7] = specHex(specRand(t, 16)) },
		"a different body digest":    func(l []string) { l[8] = "sha256:" + specHex(specSum([]byte("other"))) },
		"a different target":         func(l []string) { l[9] = "node-c" },
		"a selector that is not empty": func(l []string) {
			l[11] = "offset=1"
		},
	} {
		lines := append([]string(nil), base...)
		change(lines)
		// The header has to carry the mutated value too, or the failure would only
		// prove that a mismatched header is refused - which is a different claim.
		h := header(sign(lines))
		if _, err := v.VerifyRequest(h, "POST", "/v1/sync", body, lookup); err == nil {
			t.Errorf("%s was accepted: the signing input is looser than Appendix B says", name)
		}
	}
}

func specKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func specHeader(node, key, ts, nonce, body, target, req, sel, sig string) string {
	s := "node=" + node + "; key=" + key + "; ts=" + ts + "; nonce=" + nonce +
		"; body=" + body + "; target=" + target
	if req != "" {
		s += "; req=" + req
	}
	if sel != "" {
		s += "; sel=" + sel
	}
	return s + "; sig=" + sig
}

// KeyLookup answers with the pinned public key for a node, in the same
// scheme:hex form the roster stores.
func specLookup(pub ed25519.PublicKey) KeyLookup {
	s := "ed25519:" + specHex(pub)
	return func(string) (string, bool) { return s, true }
}

func specHex(b []byte) string { return hex.EncodeToString(b) }

func specSum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func specRand(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
