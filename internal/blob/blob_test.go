package blob

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestChunkAuthentication(t *testing.T) {
	h := "sha256:" + string(bytes.Repeat([]byte("ab"), 32))
	c, err := NewCipher(NewKey(), h)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{7}, 1000)
	ct := c.SealChunk(3, plain)
	if p, err := c.OpenChunk(3, len(plain), ct); err != nil || !bytes.Equal(p, plain) {
		t.Fatalf("round trip: %v", err)
	}
	bad := append([]byte(nil), ct...)
	bad[10] ^= 1
	if _, err := c.OpenChunk(3, len(plain), bad); err == nil {
		t.Fatal("tampered chunk accepted")
	}
	if _, err := c.OpenChunk(4, len(plain), ct); err == nil {
		t.Fatal("chunk accepted at another index")
	}
	other, _ := NewCipher(NewKey(), h)
	if _, err := other.OpenChunk(3, len(plain), ct); err == nil {
		t.Fatal("chunk accepted under another transfer key")
	}
}

func TestPutFinishMismatch(t *testing.T) {
	dd := t.TempDir()
	src := filepath.Join(dd, "src")
	os.WriteFile(src, []byte("hello blob"), 0o600)
	hash, n, err := Put(dd, src)
	if err != nil || n != 10 || !Has(dd, hash) {
		t.Fatalf("put: %v %d", err, n)
	}
	os.MkdirAll(filepath.Dir(PartPath(dd, hash)), 0o700)
	os.WriteFile(PartPath(dd, hash), []byte("hellO blob"), 0o600)
	if err := Finish(dd, hash, 10); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("finish on corrupt partial: %v", err)
	}
	if _, err := os.Stat(PartPath(dd, hash)); !os.IsNotExist(err) {
		t.Fatal("corrupt partial not deleted")
	}
}
