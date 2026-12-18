package vaultpickup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// PickupError is a stable vault refusal returned over the pickup channel.
type PickupError struct {
	Status  int
	Code    string
	Message string
}

func (e *PickupError) Error() string {
	return fmt.Sprintf("vaultpickup: %s: %s", e.Code, e.Message)
}

// Client speaks the pickup contract with a pinned vault TLS SPKI.
type Client struct {
	BaseURL       string
	RequesterNode string
	Key           ed25519.PrivateKey
	HTTP          *http.Client
}

// NewClient builds a client that authenticates the vault by the pinned base64 or
// hex SHA-256 of the vault certificate's SubjectPublicKeyInfo (the same value is
// normally rendered as "sha256:<hex>").
func NewClient(baseURL, requesterNode string, key ed25519.PrivateKey, pinSPKI string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("vaultpickup: base URL must be an https:// URL with a host")
	}
	pin, err := parsePin(pinSPKI)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("vaultpickup: requester key must be an Ed25519 private key")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// The vault is authenticated by the SPKI pin below, not by the system
			// trust store. A fake vault with a different key fails before any
			// request is sent with the ticket.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("vaultpickup: vault presented no certificate")
				}
				spki, err := x509.MarshalPKIXPublicKey(cs.PeerCertificates[0].PublicKey)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(spki)
				if !bytes.Equal(sum[:], pin) {
					return errors.New("vaultpickup: vault SPKI does not match the pinned key")
				}
				return nil
			},
		},
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"), RequesterNode: requesterNode,
		Key: key, HTTP: &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func parsePin(pin string) ([]byte, error) {
	p := strings.TrimSpace(pin)
	p = strings.TrimPrefix(p, "sha256:")
	p = strings.TrimPrefix(p, "SHA256:")
	if b, err := hex.DecodeString(p); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(p); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	return nil, errors.New("vaultpickup: pin must be a 32-byte sha256 SPKI in hex or base64")
}

// Health calls the vault /health endpoint. The holder uses the same path before
// issuing a ticket.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vaultpickup: health status %d", resp.StatusCode)
	}
	return nil
}

type challengeReply struct {
	Challenge string `json:"challenge"`
	ExpiresAt string `json:"expires_at"`
}

func (c *Client) challenge(ctx context.Context, exportID string) (string, error) {
	body, _ := json.Marshal(map[string]string{"export_id": exportID, "requester_node": c.RequesterNode})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/challenge", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", decodePickupError(resp)
	}
	var out challengeReply
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Challenge == "" {
		return "", errors.New("vaultpickup: empty challenge")
	}
	return out.Challenge, nil
}

// Fetch performs challenge -> signed pickup -> verified download. Bytes are
// streamed to a temporary file beside dest, verified against the vault-supplied
// size and sha256, and atomically renamed into dest only on match. Any failure or
// mismatch deletes the partial file. dest is created with mode 0600.
func (c *Client) Fetch(ctx context.Context, t access.ExportTicket, dest string) (digest string, n int64, err error) {
	if t.Requester.Node != c.RequesterNode {
		return "", 0, fmt.Errorf("vaultpickup: ticket names requester %q, client is %q", t.Requester.Node, c.RequesterNode)
	}
	ch, err := c.challenge(ctx, t.ExportID)
	if err != nil {
		return "", 0, err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(c.Key, ProofBytes(t.ExportID, t.Nonce, ch, t.HolderSig)))
	body, _ := json.Marshal(pickupRequest{Ticket: t, Challenge: ch, RequesterSig: sig})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/pickup", bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, decodePickupError(resp)
	}
	wantDigest := resp.Header.Get("X-A2A-Export-Sha256")
	wantSize := resp.Header.Get("X-A2A-Export-Size")
	wantID := resp.Header.Get("X-A2A-Export-Id")
	if wantID != t.ExportID {
		return "", 0, &PickupError{Code: "wrong_export_id", Message: "vault did not name this export id"}
	}
	if !strings.HasPrefix(wantDigest, "sha256:") {
		return "", 0, &PickupError{Code: "missing_digest", Message: "vault did not supply a sha256 digest"}
	}
	if wantSize == "" {
		return "", 0, &PickupError{Code: "missing_size", Message: "vault did not supply a size"}
	}
	if t.Size > 0 && wantSize != fmt.Sprintf("%d", t.Size) {
		return "", 0, &PickupError{Code: "size_mismatch", Message: "vault size does not match the signed ticket size"}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", 0, err
	}
	tmp := dest + ".part-" + fmt.Sprintf("%d", time.Now().UnixNano())
	if _, err := secretfile.CreateExclusive(tmp, nil, 0o600, secretfile.Key); err != nil {
		return "", 0, err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY, 0)
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	h := sha256.New()
	n, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if err != nil {
		return "", 0, err
	}
	if err := f.Sync(); err != nil {
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	gotDigest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if wantSize != fmt.Sprintf("%d", n) {
		return "", 0, &PickupError{Code: "size_mismatch", Message: "streamed size does not match the vault header"}
	}
	if gotDigest != wantDigest {
		return "", 0, &PickupError{Code: "digest_mismatch", Message: "streamed digest does not match the vault header"}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", 0, err
	}
	cleanup = false
	return gotDigest, n, nil
}

func decodePickupError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var e apiError
	if json.Unmarshal(raw, &e) == nil && e.Error.Code != "" {
		return &PickupError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	return &PickupError{Status: resp.StatusCode, Code: "http_error", Message: fmt.Sprintf("vault returned HTTP %d", resp.StatusCode)}
}
