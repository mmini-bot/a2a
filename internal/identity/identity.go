// Package identity creates and loads node keys (SPEC 1). Private keys never
// leave the host. Coordinator and approver keys are not handled here.
package identity

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// Node is the public identity of this node, in roster string form.
type Node struct {
	ID      string `json:"id"`
	SignKey string `json:"sign_key"` // ed25519:<hex>
	EncKey  string `json:"enc_key"`  // x25519:<hex>
	TLSSPKI string `json:"tls_spki"` // sha256:<hex>
}

// Keys holds this node's private keys.
type Keys struct {
	NodeID string
	Sign   ed25519.PrivateKey
	Enc    *ecdh.PrivateKey
	TLS    tls.Certificate
	SPKI   string
}

var nodeIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidNodeID reports whether id is a short lowercase node name.
func ValidNodeID(id string) bool { return nodeIDRe.MatchString(id) }

func keyDir(dataDir string) string { return filepath.Join(dataDir, "keys") }

// Init generates node keys in dataDir/keys. It refuses if keys already exist.
func Init(dataDir, nodeID string) (*Keys, error) {
	if !ValidNodeID(nodeID) {
		return nil, fmt.Errorf("invalid node id %q", nodeID)
	}
	dir := keyDir(dataDir)
	if _, err := os.Stat(filepath.Join(dir, "node.ed25519")); err == nil {
		return nil, errors.New("keys already exist; refusing to overwrite")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "a2a-" + nodeID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"a2a-" + nodeID},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &tk.PublicKey, tk)
	if err != nil {
		return nil, err
	}
	if err := writePKCS8(filepath.Join(dir, "node.ed25519"), sk); err != nil {
		return nil, err
	}
	if err := writePKCS8(filepath.Join(dir, "node.x25519"), ek); err != nil {
		return nil, err
	}
	tkDER, err := x509.MarshalPKCS8PrivateKey(tk)
	if err != nil {
		return nil, err
	}
	tlsPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: tkDER})...)
	if _, err := secretfile.Write(filepath.Join(dir, "tls.pem"), tlsPEM, 0o600, secretfile.Key); err != nil {
		return nil, err
	}
	if _, err := fsutil.WriteFileAtomic(filepath.Join(dir, "node.id"), []byte(nodeID+"\n"), 0o644); err != nil {
		return nil, err
	}
	return Load(dataDir)
}

func writePKCS8(path string, key any) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	_, err = secretfile.Write(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600, secretfile.Key)
	return err
}

// writePKCS8Exclusive writes a private key only if no file is there yet, and
// makes the file appear whole or not at all. Two callers creating the same key
// at once get exactly one success; the other gets os.ErrExist (batch twenty,
// item 10).
func writePKCS8Exclusive(path string, key any) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	_, err = secretfile.CreateExclusive(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600, secretfile.Key)
	return err
}

func readPKCS8(path string) (any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	return x509.ParsePKCS8PrivateKey(blk.Bytes)
}

// parseEd25519PEM reads a plaintext PKCS8 PEM Ed25519 key. It is the one
// decoder both LoadEd25519 and the encrypted-or-plaintext loader use, so a
// plaintext key is read exactly as it was before passphrase support existed.
func parseEd25519PEM(b []byte, path string) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	sk, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return sk, nil
}

// Load reads this node's keys from dataDir/keys.
func Load(dataDir string) (*Keys, error) {
	dir := keyDir(dataDir)
	idb, err := os.ReadFile(filepath.Join(dir, "node.id"))
	if err != nil {
		return nil, err
	}
	sk, err := readPKCS8(filepath.Join(dir, "node.ed25519"))
	if err != nil {
		return nil, err
	}
	ek, err := readPKCS8(filepath.Join(dir, "node.x25519"))
	if err != nil {
		return nil, err
	}
	sign, ok1 := sk.(ed25519.PrivateKey)
	enc, ok2 := ek.(*ecdh.PrivateKey)
	if !ok1 || !ok2 {
		return nil, errors.New("unexpected key types in keys/")
	}
	tlsPEM, err := os.ReadFile(filepath.Join(dir, "tls.pem"))
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(tlsPEM, tlsPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	return &Keys{NodeID: strings.TrimSpace(string(idb)), Sign: sign, Enc: enc, TLS: cert, SPKI: SPKIHash(leaf)}, nil
}

// Public returns the roster-form public identity.
func (k *Keys) Public() Node {
	return Node{
		ID:      k.NodeID,
		SignKey: SignKeyString(k.Sign.Public().(ed25519.PublicKey)),
		EncKey:  EncKeyString(k.Enc.PublicKey()),
		TLSSPKI: k.SPKI,
	}
}

// KeyID is the fingerprint of this node's signing key.
func (k *Keys) KeyID() string { return Fingerprint(k.Sign.Public().(ed25519.PublicKey)) }

// SignKeyString renders an Ed25519 public key as "ed25519:<hex>".
func SignKeyString(pub ed25519.PublicKey) string { return "ed25519:" + hex.EncodeToString(pub) }

// EncKeyString renders an X25519 public key as "x25519:<hex>".
func EncKeyString(pub *ecdh.PublicKey) string { return "x25519:" + hex.EncodeToString(pub.Bytes()) }

// ParseSignKey parses "ed25519:<hex>".
func ParseSignKey(s string) (ed25519.PublicKey, error) {
	h, ok := strings.CutPrefix(s, "ed25519:")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad ed25519 key %q", s)
	}
	return ed25519.PublicKey(b), nil
}

// ParseEncKey parses "x25519:<hex>".
func ParseEncKey(s string) (*ecdh.PublicKey, error) {
	h, ok := strings.CutPrefix(s, "x25519:")
	b, err := hex.DecodeString(h)
	if !ok || err != nil {
		return nil, fmt.Errorf("bad x25519 key %q", s)
	}
	return ecdh.X25519().NewPublicKey(b)
}

// Fingerprint is "sha256:" plus the first 32 hex digits of the key hash.
func Fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(h[:16])
}

// SPKIHash is the pin of a certificate's public key.
func SPKIHash(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(h[:])
}

// GenerateCoordinatorKey writes a new Ed25519 coordinator key (PKCS8 PEM) and
// returns its public key string.
func GenerateCoordinatorKey(path string) (string, error) {
	if _, err := os.Stat(path); err == nil {
		return "", errors.New("key file exists; refusing to overwrite")
	}
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if err := writePKCS8(path, sk); err != nil {
		return "", err
	}
	return SignKeyString(pub), nil
}

// LoadEd25519 reads a PKCS8 PEM Ed25519 private key.
func LoadEd25519(path string) (ed25519.PrivateKey, error) {
	k, err := readPKCS8(path)
	if err != nil {
		return nil, err
	}
	sk, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return sk, nil
}
