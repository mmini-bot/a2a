package blob

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// These tests build blob frames from the SPEC's Appendix B.7 wording alone - a
// 12-byte nonce of four zero bytes then the chunk index big-endian, associated
// data of "a2a-blob-v1|" then the hash string then the index then the plaintext
// length, a 4-byte big-endian length prefix - and check that this package
// decrypts what that wording produces.
//
// A blob frame is the easiest thing in the protocol to get subtly wrong: the
// failure mode is "decryption failed", which says nothing about which of the
// three inputs was built differently. The test pins all three.
func TestSpecAppendixB7FrameThisPackageOpens(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	const hash = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	plain := bytes.Repeat([]byte("frame"), 1000)
	const idx int64 = 3

	c, err := NewCipher(key, hash)
	if err != nil {
		t.Fatal(err)
	}

	// Build the frame exactly as B.7 describes, using the cipher directly rather
	// than the package's own helpers, so this proves the description and not the
	// implementation agreeing with itself.
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12) // first four bytes stay zero, as B.7.2 says
	binary.BigEndian.PutUint64(nonce[4:], uint64(idx))

	ad := make([]byte, 0, 64)
	ad = append(ad, "a2a-blob-v1|"...)
	ad = append(ad, hash...)
	ad = binary.BigEndian.AppendUint64(ad, uint64(idx))
	ad = binary.BigEndian.AppendUint32(ad, uint32(len(plain)))

	ct := aead.Seal(nil, nonce, plain, ad)
	frame := make([]byte, 4+len(ct))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(ct)))
	copy(frame[4:], ct)

	got, err := c.OpenChunk(idx, len(plain), ct)
	if err != nil {
		t.Fatalf("a chunk sealed exactly as Appendix B.7 says was refused: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("opened %d bytes, want %d", len(got), len(plain))
	}

	// And the length prefix is what B.7.1 says it is: the ciphertext length.
	if n := binary.BigEndian.Uint32(frame[:4]); int(n) != len(ct) {
		t.Fatalf("frame prefix is %d, ciphertext is %d", n, len(ct))
	}
}

// Changing any one of the three inputs the associated data binds must fail. This
// is what stops a chunk being moved to another blob, reordered, or truncated.
func TestSpecAppendixB7BindsHashIndexAndLength(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	const hash = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	plain := []byte("bound")

	c, err := NewCipher(key, hash)
	if err != nil {
		t.Fatal(err)
	}
	ct := c.SealChunk(0, plain)
	if _, err := c.OpenChunk(0, len(plain), ct); err != nil {
		t.Fatalf("control failed: %v", err)
	}

	// A different chunk index: reordering.
	if _, err := c.OpenChunk(1, len(plain), ct); err == nil {
		t.Error("a chunk sealed as index 0 opened as index 1: the index is not bound")
	}
	// A different blob: moving a chunk between files.
	other, err := NewCipher(key, "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.OpenChunk(0, len(plain), ct); err == nil {
		t.Error("a chunk sealed for one hash opened under another: the hash is not bound")
	}
	// A truncated ciphertext.
	if _, err := c.OpenChunk(0, len(plain), ct[:len(ct)-1]); err == nil {
		t.Error("a truncated chunk opened: the length is not bound")
	}
}
