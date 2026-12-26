package publicgateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

type certificate struct {
	pair       tls.Certificate
	start, end time.Time
}

// ServerTLS publishes immutable certificate chains. Reload after rotating
// the key pair or trust roots. A failed reload preserves the old validity gate.
type ServerTLS struct {
	root    string
	cfg     config.PublicGatewayConfig
	now     func() time.Time
	mu      sync.Mutex
	current atomic.Pointer[certificate]
}

func NewServerTLS(root string, cfg config.PublicGatewayConfig, now func() time.Time) (*ServerTLS, error) {
	s := &ServerTLS{root: root, cfg: cfg, now: clockOrDefault(now)}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ServerTLS) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.cfg.TLS
	if !s.cfg.Enabled || t.Mode != "gateway" || (t.MinVersion != "" && t.MinVersion != "1.2" && t.MinVersion != "1.3") {
		return errors.New("public_gateway.tls: direct TLS is disabled or invalid")
	}
	v := validator{cfg: &s.cfg, deps: Deps{DataDir: s.root}, now: s.now()}
	c := v.loadTLS(t)
	if c == nil {
		return &ValidationError{Problems: v.problems}
	}
	s.current.Store(c)
	return nil
}

func (s *ServerTLS) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := s.current.Load()
	if now := s.now(); c == nil || now.Before(c.start) || !now.Before(c.end) {
		return nil, errors.New("public_gateway.tls: no currently valid certificate")
	}
	return &c.pair, nil
}

// Config disables resumption so even resumed connections cannot skip expiry
// checks. TLS 1.3 uses the standard library's preferred AEAD suites.
func (s *ServerTLS) Config() *tls.Config {
	return &tls.Config{
		MinVersion:             tlsFloor(s.cfg.TLS.MinVersion),
		SessionTicketsDisabled: true,
		GetCertificate:         s.getCertificate,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

func tlsFloor(version string) uint16 {
	if version == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

func readTLSFile(root, p string, kind fileKind, limit int64) ([]byte, os.FileInfo, error) {
	if p == "" || p != strings.TrimSpace(p) || strings.ContainsRune(p, 0) {
		return nil, nil, errors.New("must be a non-empty file path")
	}
	if filepath.IsAbs(p) {
		return readRegular(filepath.Clean(p), kind, limit)
	}
	rel, _, err := confinedRelative(root, p)
	if err != nil {
		return nil, nil, err
	}
	dataRoot, _, err := openDataRoot(root)
	if err != nil {
		return nil, nil, errUnsafeFile
	}
	defer dataRoot.Close()
	return readRegularAtWithInfo(dataRoot, rel, kind, limit)
}

func parseTrustRoots(data []byte) (*x509.CertPool, bool) {
	roots := x509.NewCertPool()
	rest := bytes.TrimSpace(data)
	count := 0
	for len(rest) > 0 {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, false
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		roots.AddCert(cert)
		count++
		rest = next
	}
	if count == 0 {
		return nil, false
	}
	return roots, true
}

func (v *validator) loadTLS(t config.PublicGatewayTLSConfig) *certificate {
	certData, certInfo, cerr := readTLSFile(v.deps.DataDir, t.CertFile, publicCertificate, 1<<20)
	keyData, keyInfo, keyErr := readTLSFile(v.deps.DataDir, t.KeyFile, privateKey, 64<<10)
	if cerr != nil {
		v.add("tls.cert_file", "invalid_tls_cert_file", "certificate chain must be a readable regular file")
	}
	if keyErr != nil {
		v.add("tls.key_file", "invalid_tls_key_file", "private key must be a readable, protected regular file")
	}
	if cerr != nil || keyErr != nil {
		return nil
	}
	invalid := func() *certificate {
		v.add("tls.cert_file", "tls_material_invalid", "certificate chain and key must match and be usable for the advertised HTTPS endpoint")
		return nil
	}
	u, err := url.Parse(v.cfg.AdvertiseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return invalid()
	}
	keyData = bytes.TrimSpace(keyData)
	keyBlock, rest := pem.Decode(keyData)
	if keyBlock == nil || !bytes.HasPrefix(keyData, []byte("-----BEGIN "+keyBlock.Type+"-----")) || len(bytes.TrimSpace(rest)) != 0 {
		return invalid()
	}
	pair, err := tls.X509KeyPair(certData, keyData)
	if err != nil || len(pair.Certificate) > 16 {
		return invalid()
	}
	// X509KeyPair silently skips unrelated PEM blocks and trailing junk.
	for _, der := range pair.Certificate {
		certData = bytes.TrimSpace(certData)
		block, rest := pem.Decode(certData)
		if !bytes.HasPrefix(certData, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || !bytes.Equal(block.Bytes, der) {
			return invalid()
		}
		certData = rest
	}
	if len(bytes.TrimSpace(certData)) != 0 {
		return invalid()
	}
	c := &certificate{pair: pair}
	certs := make([]*x509.Certificate, 0, len(pair.Certificate))
	var previous *x509.Certificate
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil || len(cert.UnhandledCriticalExtensions) != 0 {
			return invalid()
		}
		if v.now.Before(cert.NotBefore) {
			v.add("tls.cert_file", "tls_cert_not_yet_valid", "certificate chain is not yet valid")
			return nil
		}
		if !v.now.Before(cert.NotAfter) {
			v.add("tls.cert_file", "tls_cert_expired", "certificate chain has expired")
			return nil
		}
		if i == 0 {
			if cert.IsCA || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
				return invalid()
			}
			switch k := cert.PublicKey.(type) {
			case *rsa.PublicKey:
				if k.N.BitLen() < 2048 {
					return invalid()
				}
			case *ecdsa.PublicKey:
				if k.Curve == elliptic.P224() {
					return invalid()
				}
			}
			c.pair.Leaf = cert
		} else if previous.CheckSignatureFrom(cert) != nil {
			return invalid()
		}
		certs = append(certs, cert)
		previous = cert
	}
	roots := x509.NewCertPool()
	if t.TrustRootsFile != "" {
		rootData, rootInfo, err := readTLSFile(v.deps.DataDir, t.TrustRootsFile, trustRoots, 1<<20)
		if err != nil {
			v.add("tls.trust_roots_file", "invalid_tls_trust_roots_file", "trust roots must be a readable, protected regular file containing PEM certificates")
			return nil
		}
		if os.SameFile(rootInfo, certInfo) || os.SameFile(rootInfo, keyInfo) {
			v.add("tls.trust_roots_file", "invalid_tls_trust_roots_file", "trust roots must be stored separately from the served certificate chain and private key")
			return nil
		}
		parsed, ok := parseTrustRoots(rootData)
		if !ok {
			v.add("tls.trust_roots_file", "invalid_tls_trust_roots_file", "trust roots must contain only valid PEM certificates")
			return nil
		}
		roots = parsed
	} else {
		system, err := x509.SystemCertPool()
		if err != nil || system == nil {
			v.add("tls.cert_file", "tls_trust_unavailable", "system trust roots are unavailable; configure tls.trust_roots_file")
			return nil
		}
		roots = system
	}
	// Trust comes only from the configured roots (or system roots by default),
	// never from the certificate chain being validated. Supplying a private
	// root or explicitly pinning a self-signed certificate requires listing it
	// in tls.trust_roots_file.
	opts := x509.VerifyOptions{CurrentTime: v.now, DNSName: u.Hostname(),
		Roots: roots, Intermediates: x509.NewCertPool()}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	chains, err := c.pair.Leaf.Verify(opts)
	if err != nil || len(chains) == 0 {
		return invalid()
	}
	// A one-certificate path trusts the leaf directly. System roots can
	// include the served file itself, so only an explicit pin may do this.
	if t.TrustRootsFile == "" && len(chains[0]) == 1 {
		return invalid()
	}
	// Bound the served material by the selected verification path, including
	// any issuer present only in the trust pool. Keep the wire chain unchanged.
	c.start, c.end = c.pair.Leaf.NotBefore, c.pair.Leaf.NotAfter
	for _, chain := range [][]*x509.Certificate{certs, chains[0]} {
		for _, cert := range chain {
			if cert.NotBefore.After(c.start) {
				c.start = cert.NotBefore
			}
			if cert.NotAfter.Before(c.end) {
				c.end = cert.NotAfter
			}
		}
	}
	// Verify accepts the exact NotAfter instant. Serving stops at that instant.
	if !v.now.Before(c.end) {
		return invalid()
	}
	return c
}
