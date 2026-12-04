package identity

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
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
