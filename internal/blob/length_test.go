package blob

import (
	"bytes"
	"strings"
	"testing"
)

// sealDeclaring seals plain for chunk idx with associated data that declares
// declaredLen as the plaintext length, whatever the real length is. This is
// what a sender holding the transfer key can do; SealChunk always declares the
// true length.
func (c *Cipher) sealDeclaring(idx int64, declaredLen int, plain []byte) []byte {
	nonce, ad := c.nonceAD(idx, declaredLen)
	return c.aead.Seal(nil, nonce, plain, ad)
}

// OpenChunk is given the plaintext length the receiver expects. The associated
// data binds the length the sender declared, but that only proves what was
// declared, not what was sealed: OpenChunk must compare the length itself.
//
// Expected to fail on the code before the fix: OpenChunk (blob.go, OpenChunk)
// returned whatever plaintext authenticated.
func TestOpenChunkRejectsAPlaintextOfTheWrongLength(t *testing.T) {
	h := "sha256:" + strings.Repeat("cd", 32)
	c, err := NewCipher(NewKey(), h)
	if err != nil {
		t.Fatal(err)
	}
	const declared = 1000
	if !bytes.Equal(c.sealDeclaring(5, declared, bytes.Repeat([]byte{1}, declared)), c.SealChunk(5, bytes.Repeat([]byte{1}, declared))) {
		t.Fatal("test helper does not seal the way SealChunk does; the cases below would prove nothing")
	}
	cases := []struct {
		name string
		real int
	}{
		{"one byte short", declared - 1},
		{"empty", 0},
		{"one byte long", declared + 1},
		{"much longer", declared * 3},
	}
	for _, tc := range cases {
		ct := c.sealDeclaring(5, declared, bytes.Repeat([]byte{2}, tc.real))
		p, err := c.OpenChunk(5, declared, ct)
		if err == nil {
			t.Errorf("%s: OpenChunk returned %d bytes for a chunk declared as %d", tc.name, len(p), declared)
			continue
		}
		if !strings.Contains(err.Error(), "plaintext length") {
			t.Errorf("%s: the error does not say the length is wrong: %v", tc.name, err)
		}
	}
	// A chunk sealed correctly is still accepted.
	good := bytes.Repeat([]byte{3}, declared)
	if p, err := c.OpenChunk(5, declared, c.SealChunk(5, good)); err != nil || !bytes.Equal(p, good) {
		t.Fatalf("a correctly sealed chunk was refused: %v", err)
	}
}
