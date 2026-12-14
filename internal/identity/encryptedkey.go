package identity

// Passphrase-encrypted private keys (SPEC 1). The Mate's copy of the
// coordinator key is the only key that must be at rest encrypted, and it is
// loaded by one command; the format is kept here so the writer and the reader
// cannot drift.
//
// The file is one self-describing header line followed by the ciphertext:
//
//	a2a-encrypted-key v1 kdf=scrypt n=32768 r=8 p=1 salt=<b64> aead=xchacha20poly1305 nonce=<b64>
//	<base64 ciphertext>
//
// The header is the additional authenticated data, so changing a parameter
// name, the salt or the nonce makes decryption fail rather than silently
// derive a different key. Everything the reader needs is in the file; nothing
// about the passphrase is.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"

	"github.com/mmini-bot/a2a/internal/secretfile"
)

const (
	encryptedKeyPrefix = "a2a-encrypted-key v1"

	// The v1 parameters are fixed by SPEC 1. The reader parses them from the
	// header so a file says what it needs, but refuses a set outside these
	// bounds instead of asking scrypt for an unbounded amount of work.
	scryptN = 1 << 15
	scryptR = 8
	scryptP = 1

	saltSize  = 32
	nonceSize = chacha20poly1305.NonceSizeX
	keySize   = 32
)

// encryptedKeyBytes reports whether b is in the passphrase-encrypted format.
// The magic is ASCII and the plaintext PEM never is, so a plaintext key is
// never mistaken for an encrypted one.
func encryptedKeyBytes(b []byte) bool {
	return bytes.HasPrefix(b, []byte(encryptedKeyPrefix+" "))
}

// EncryptedKeyFile reports whether the file at path is in the
// passphrase-encrypted format. The command line asks before it loads anything:
// SPEC 1 lets the stand-by copy of the coordinator key be loaded only by
// `roster sign --failover`, so whether a signer file is encrypted decides
// whether the command may read it at all.
func EncryptedKeyFile(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return encryptedKeyBytes(b), nil
}

// GenerateCoordinatorKeyEncrypted writes a new Ed25519 coordinator key, PKCS8
// encrypted under passphrase, and returns its public key string. The plaintext
// PKCS8 bytes exist only in memory: they are sealed before anything is
// written, and the file is created exclusively so an existing key is never
// replaced.
func GenerateCoordinatorKeyEncrypted(path string, passphrase []byte) (string, error) {
	return generateEncryptedKey(path, passphrase)
}

// GenerateApproverKeyEncrypted writes a new Ed25519 approver key, encrypted under a
// passphrase in the same format. The approver key is the human's (SPEC 8), not the
// node's, and the file is the only place the private half ever lives.
func GenerateApproverKeyEncrypted(path string, passphrase []byte) (string, error) {
	return generateEncryptedKey(path, passphrase)
}

func generateEncryptedKey(path string, passphrase []byte) (string, error) {
	if len(passphrase) == 0 {
		return "", errors.New("an empty passphrase is not a passphrase")
	}
	if _, err := os.Stat(path); err == nil {
		return "", errors.New("key file exists; refusing to overwrite")
	}
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return "", err
	}
	sealed, err := sealEncryptedKey(der, passphrase)
	if err != nil {
		return "", err
	}
	if _, err := secretfile.CreateExclusive(path, sealed, 0o600, secretfile.Key); err != nil {
		return "", err
	}
	return SignKeyString(pub), nil
}

// sealEncryptedKey produces the header line plus ciphertext described above.
func sealEncryptedKey(plain, passphrase []byte) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := scrypt.Key(passphrase, salt, scryptN, scryptR, scryptP, keySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	header := fmt.Sprintf("%s kdf=scrypt n=%d r=%d p=%d salt=%s aead=xchacha20poly1305 nonce=%s",
		encryptedKeyPrefix, scryptN, scryptR, scryptP,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(nonce))
	ct := aead.Seal(nil, nonce, plain, []byte(header))
	return []byte(header + "\n" + base64.RawStdEncoding.EncodeToString(ct) + "\n"), nil
}

// encryptedKeyHeader is the parsed, authenticated header of an encrypted key.
type encryptedKeyHeader struct {
	n, r, p int
	salt    []byte
	nonce   []byte
	aad     []byte
	body    []byte
}

// parseEncryptedKey reads the header without deriving anything. Every field
// the format names is required; an unknown field, a duplicate or a parameter
// outside the bound is a refusal, never a default.
func parseEncryptedKey(b []byte) (*encryptedKeyHeader, error) {
	nl := bytes.IndexByte(b, '\n')
	if nl < 0 {
		return nil, errors.New("encrypted key: no header line")
	}
	header, body := b[:nl], b[nl+1:]
	tokens := strings.Fields(string(header))
	if len(tokens) < 2 || tokens[0] != "a2a-encrypted-key" || tokens[1] != "v1" {
		return nil, errors.New("encrypted key: not an a2a-encrypted-key v1 file")
	}
	vals := map[string]string{}
	for _, tok := range tokens[2:] {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("encrypted key: bad header field %q", tok)
		}
		if _, dup := vals[k]; dup {
			return nil, fmt.Errorf("encrypted key: header field %q appears twice", k)
		}
		vals[k] = v
	}
	for _, k := range []string{"kdf", "n", "r", "p", "salt", "aead", "nonce"} {
		if vals[k] == "" {
			return nil, fmt.Errorf("encrypted key: header is missing %q", k)
		}
	}
	if len(vals) != 7 {
		return nil, fmt.Errorf("encrypted key: header carries %d fields, want 7", len(vals))
	}
	if vals["kdf"] != "scrypt" {
		return nil, fmt.Errorf("encrypted key: kdf %q is not supported (only scrypt)", vals["kdf"])
	}
	if vals["aead"] != "xchacha20poly1305" {
		return nil, fmt.Errorf("encrypted key: aead %q is not supported (only xchacha20poly1305)", vals["aead"])
	}
	n, err := strconv.Atoi(vals["n"])
	if err != nil {
		return nil, fmt.Errorf("encrypted key: n %q is not an integer", vals["n"])
	}
	r, err := strconv.Atoi(vals["r"])
	if err != nil {
		return nil, fmt.Errorf("encrypted key: r %q is not an integer", vals["r"])
	}
	p, err := strconv.Atoi(vals["p"])
	if err != nil {
		return nil, fmt.Errorf("encrypted key: p %q is not an integer", vals["p"])
	}
	// Bounds, not a default: a file is read with the work it asks for, but a
	// header cannot make this process derive for minutes (a denial of service
	// written into a key file). The v1 writer always emits the SPEC values.
	// The caps are per field and the work is the product: 128*n*r bytes at the
	// field maxima is 4 GiB before the p rounds, so the product and the round
	// count are bounded too, not just each field.
	if n < 1<<10 || n > 1<<20 || n&(n-1) != 0 {
		return nil, fmt.Errorf("encrypted key: scrypt n=%d is outside 1024..1048576 or not a power of two", n)
	}
	if r < 1 || r > 32 {
		return nil, fmt.Errorf("encrypted key: scrypt r=%d is outside 1..32", r)
	}
	if p < 1 || p > 4 {
		return nil, fmt.Errorf("encrypted key: scrypt p=%d is outside 1..4", p)
	}
	if nr := n * r; nr > 1<<30 {
		return nil, fmt.Errorf("encrypted key: scrypt n*r = %d (%d x %d) exceeds the 1073741824 bound", nr, n, r)
	}
	salt, err := base64.RawStdEncoding.DecodeString(vals["salt"])
	if err != nil || len(salt) != saltSize {
		return nil, fmt.Errorf("encrypted key: salt is not %d base64 bytes", saltSize)
	}
	nonce, err := base64.RawStdEncoding.DecodeString(vals["nonce"])
	if err != nil || len(nonce) != nonceSize {
		return nil, fmt.Errorf("encrypted key: nonce is not %d base64 bytes", nonceSize)
	}
	ct, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(body)))
	if err != nil || len(ct) == 0 {
		return nil, errors.New("encrypted key: ciphertext is not base64")
	}
	return &encryptedKeyHeader{n: n, r: r, p: p, salt: salt, nonce: nonce, aad: header, body: ct}, nil
}

// openEncryptedKey decrypts and returns the PKCS8 bytes. A wrong passphrase and
// a damaged file both fail the AEAD check, and there is no other way in.
func openEncryptedKey(b, passphrase []byte) ([]byte, error) {
	h, err := parseEncryptedKey(b)
	if err != nil {
		return nil, err
	}
	key, err := scrypt.Key(passphrase, h.salt, h.n, h.r, h.p, keySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, h.nonce, h.body, h.aad)
	if err != nil {
		return nil, errors.New("wrong passphrase or the key file is corrupted")
	}
	return plain, nil
}

// LoadEd25519WithPassphrase reads an Ed25519 private key that may be either
// passphrase-encrypted or a plaintext PKCS8 PEM. A plaintext file keeps its old
// behaviour and ignores passphrase; an encrypted file requires one and never
// falls back to reading it as PEM.
func LoadEd25519WithPassphrase(path string, passphrase []byte) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if encryptedKeyBytes(b) {
		if len(passphrase) == 0 {
			return nil, fmt.Errorf("%s is passphrase-encrypted; a passphrase is required", path)
		}
		der, err := openEncryptedKey(b, passphrase)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("%s: decrypted key is not PKCS8: %w", path, err)
		}
		sk, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s: decrypted key is not an Ed25519 key", path)
		}
		return sk, nil
	}
	return parseEd25519PEM(b, path)
}
