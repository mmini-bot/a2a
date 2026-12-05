package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEncryptedCoordinatorKeyRoundTrip pins the at-rest contract of SPEC 1:
// the file is passphrase-encrypted, carries no PEM marker, and loads back to
// the same key with the right passphrase.
func TestEncryptedCoordinatorKeyRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captain.key")
	pass := []byte("correct horse battery staple")
	pubStr, err := GenerateCoordinatorKeyEncrypted(path, pass)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	pub, err := ParseSignKey(pubStr)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("PRIVATE KEY")) {
		t.Fatal("the encrypted key file contains a PEM private-key marker")
	}
	if !encryptedKeyBytes(b) {
		t.Fatalf("the file does not carry the encrypted-key header: %q", firstLine(b))
	}
	sk, err := LoadEd25519WithPassphrase(path, pass)
	if err != nil {
		t.Fatalf("load with passphrase: %v", err)
	}
	if !sk.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("the loaded private key does not match the returned public key")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, want 0600", fi.Mode().Perm())
	}
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// TestEncryptedCoordinatorKeyRequiresTheRightPassphrase pins the hard error:
// a wrong passphrase never falls back to reading the file as PEM.
func TestEncryptedCoordinatorKeyRequiresTheRightPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captain.key")
	if _, err := GenerateCoordinatorKeyEncrypted(path, []byte("right")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519WithPassphrase(path, []byte("wrong")); err == nil {
		t.Fatal("a wrong passphrase decrypted the key")
	}
	if _, err := LoadEd25519WithPassphrase(path, nil); err == nil {
		t.Fatal("an encrypted key loaded without a passphrase")
	}
	if _, err := LoadEd25519(path); err == nil {
		t.Fatal("the plaintext-only loader read an encrypted key")
	}
}

// TestEncryptedCoordinatorKeyRefusesOverwrite is the behaviour keygen already
// had, kept for the encrypted path.
func TestEncryptedCoordinatorKeyRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captain.key")
	if _, err := GenerateCoordinatorKeyEncrypted(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateCoordinatorKeyEncrypted(path, []byte("two")); err == nil {
		t.Fatal("an existing key file was overwritten")
	}
}

// TestPlaintextCoordinatorKeyStillLoadsWithTheFlag pins the migration path: a
// plaintext PEM key keeps working, and a passphrase supplied for it is ignored
// rather than making it unreadable.
func TestPlaintextCoordinatorKeyStillLoadsWithTheFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captain.key")
	pubStr, err := GenerateCoordinatorKey(path)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSignKey(pubStr)
	for _, pass := range [][]byte{nil, []byte("ignored")} {
		sk, err := LoadEd25519WithPassphrase(path, pass)
		if err != nil {
			t.Fatalf("plaintext key with passphrase %q: %v", pass, err)
		}
		if !sk.Public().(ed25519.PublicKey).Equal(pub) {
			t.Fatal("the plaintext key loaded as a different key")
		}
	}
}

// TestEncryptedCoordinatorKeyHeaderIsAuthenticated pins the header's role as
// additional data: changing the declared salt must not silently derive a
// second key from the same ciphertext.
func TestEncryptedCoordinatorKeyHeaderIsAuthenticated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captain.key")
	pass := []byte("pass")
	if _, err := GenerateCoordinatorKeyEncrypted(path, pass); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(b, []byte("n=32768"), []byte("n=65536"), 1)
	if bytes.Equal(tampered, b) {
		t.Fatal("test did not change the header")
	}
	if _, err := openEncryptedKey(tampered, pass); err == nil {
		t.Fatal("a tampered header still decrypted")
	}
}

// fakeEncryptedKey builds a file whose header parses: the parameter fields are
// what the test controls, the salt, nonce and body are well formed.
func fakeEncryptedKey(n, r, p int) []byte {
	salt := bytes.Repeat([]byte{1}, saltSize)
	nonce := bytes.Repeat([]byte{2}, nonceSize)
	body := bytes.Repeat([]byte{3}, 32)
	enc := base64.RawStdEncoding
	header := fmt.Sprintf("a2a-encrypted-key v1 kdf=scrypt n=%d r=%d p=%d salt=%s aead=xchacha20poly1305 nonce=%s",
		n, r, p, enc.EncodeToString(salt), enc.EncodeToString(nonce))
	return []byte(header + "\n" + enc.EncodeToString(body) + "\n")
}

// The scrypt bounds have to bound the work, not each field on its own: at the
// field maxima a header asks for 4 GiB of memory, and p is a multiplier on
// top of it. The maxima are refused with the bound that was exceeded named, and
// a header just inside every bound still parses.
func TestEncryptedKeyBoundsTheScryptWork(t *testing.T) {
	cases := []struct {
		n, r, p int
		wantErr string // the bound the error must name, "" for no error
	}{
		{1 << 20, 32, 16, "p=16 is outside 1..4"},
		{1 << 20, 32, 5, "p=5 is outside 1..4"},
		{1 << 20, 33, 4, "r=33 is outside 1..32"},
		{1 << 20, 32, 4, ""}, // just inside every bound
		{32768, 8, 1, ""},    // what the v1 writer emits
	}
	for _, c := range cases {
		_, err := parseEncryptedKey(fakeEncryptedKey(c.n, c.r, c.p))
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("n=%d r=%d p=%d: %v, want it to parse", c.n, c.r, c.p, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("n=%d r=%d p=%d parsed, want a refusal naming %q", c.n, c.r, c.p, c.wantErr)
			continue
		}
		if !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("n=%d r=%d p=%d: error %q does not name %q", c.n, c.r, c.p, err, c.wantErr)
		}
	}
}
