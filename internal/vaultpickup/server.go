// Package vaultpickup is the slice-2 vault pickup contract (ARCH-392):
// a short-lived, single-use, node-bound signed export ticket is exchanged at the
// secrets host for bytes. A2A itself never resolves the ticket and never stores
// the bytes; this package is the vault side and a small pinned-TLS client.
//
// Wire contract (v1):
//
//	GET  /health        -> 200 {"status":"ok"} (no ticket; used by redeem preflight)
//	POST /v1/challenge  {"export_id","requester_node"} -> {"challenge","expires_at"}
//	POST /v1/pickup     {"ticket","challenge","requester_sig"}
//	     -> raw bytes, Content-Type from the ticket, headers
//	        X-A2A-Export-Id, X-A2A-Export-Size, X-A2A-Export-Sha256
//
// The requester must authenticate the vault (the client pins the vault TLS SPKI)
// and the vault authenticates the requester by a single-use challenge signed with
// the requester node key over the ticket digest, export_id, nonce and challenge.
// The vault atomically and durably consumes export_id before reading or sending
// any bytes. A second pickup, including after a vault restart, is refused.
package vaultpickup

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// ProofPrefix is the domain separator for the requester's challenge signature.
// Keeping it in one place makes the Python/Go/Rust client and server agree on the
// exact bytes and prevents a signature made for another purpose being replayed.
const ProofPrefix = "a2a.vault-pickup/1"

// ProofBytes returns the exact bytes the requester signs. holderSig is the
// ticket's holder signature; including it binds the proof to the exact signed
// ticket rather than only to its export id/nonce.
func ProofBytes(exportID, nonce, challenge, holderSig string) []byte {
	return []byte(ProofPrefix + "\n" + exportID + "\n" + nonce + "\n" + challenge + "\n" + holderSig)
}

// Authority is the vault's view of keys, grant validity and dataset bytes. The
// production implementation on the secrets host answers GrantCheck from its local
// ledger/grant copy (fail closed if it cannot reach an authoritative answer) and
// ReadDataset from the unlocked L3 vault.
type Authority struct {
	// HolderKey returns the roster signing key of the holder named in the ticket.
	HolderKey func(holder string) (ed25519.PublicKey, bool)
	// RequesterKey returns the roster signing key of the requesting node.
	RequesterKey func(node string) (ed25519.PublicKey, bool)
	// GrantCheck returns "" when the grant is still valid and not revoked; any
	// other string is a stable refusal code (for example "grant_revoked",
	// "grant_unknown", "grant_window"). It must fail closed.
	GrantCheck func(t access.ExportTicket, now time.Time) string
	// ReadDataset is called only AFTER the durable consume mark has committed.
	ReadDataset func(dataset string) ([]byte, bool)
}

// Options configures a Server.
type Options struct {
	Aud          string
	ConsumeDir   string
	Authority    Authority
	Now          func() time.Time
	Skew         time.Duration
	ChallengeTTL time.Duration
	Audit        func(map[string]any)
}

// Server implements the vault pickup HTTP handler.
type Server struct {
	aud          string
	consumeDir   string
	auth         Authority
	now          func() time.Time
	skew         time.Duration
	challengeTTL time.Duration
	audit        func(map[string]any)
	mu           sync.Mutex
	challenges   map[string]challenge
}

type challenge struct {
	exportID  string
	requester string
	expires   time.Time
	used      bool
	issued    time.Time
}

// NewServer validates options and prepares the durable consume directory.
func NewServer(o Options) (*Server, error) {
	if strings.TrimSpace(o.Aud) == "" {
		return nil, errors.New("vaultpickup: aud is required")
	}
	if strings.TrimSpace(o.ConsumeDir) == "" {
		return nil, errors.New("vaultpickup: consume directory is required")
	}
	if o.Authority.HolderKey == nil || o.Authority.RequesterKey == nil ||
		o.Authority.GrantCheck == nil || o.Authority.ReadDataset == nil {
		return nil, errors.New("vaultpickup: authority callbacks are required")
	}
	if err := os.MkdirAll(o.ConsumeDir, 0o700); err != nil {
		return nil, fmt.Errorf("vaultpickup: consume dir: %w", err)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Skew == 0 {
		o.Skew = 2 * time.Minute
	}
	if o.ChallengeTTL == 0 {
		o.ChallengeTTL = 60 * time.Second
	}
	if o.Audit == nil {
		o.Audit = func(map[string]any) {}
	}
	return &Server{
		aud:          o.Aud,
		consumeDir:   o.ConsumeDir,
		auth:         o.Authority,
		now:          o.Now,
		skew:         o.Skew,
		challengeTTL: o.ChallengeTTL,
		audit:        o.Audit,
		challenges:   map[string]challenge{},
	}, nil
}

// Handler returns the HTTP mux for the pickup service.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/v1/challenge", s.handleChallenge)
	mux.HandleFunc("/v1/pickup", s.handlePickup)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

type challengeRequest struct {
	ExportID      string `json:"export_id"`
	RequesterNode string `json:"requester_node"`
}

type challengeResponse struct {
	Challenge string `json:"challenge"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	var req challengeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "invalid challenge request")
		return
	}
	if !access.ValidRequestID(req.ExportID) || strings.TrimSpace(req.RequesterNode) == "" {
		writeError(w, http.StatusBadRequest, "bad_challenge_request", "export_id and requester_node are required")
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_failed", "could not mint challenge")
		return
	}
	ch := base64.RawURLEncoding.EncodeToString(nonce)
	now := s.now().UTC()
	exp := now.Add(s.challengeTTL)
	s.mu.Lock()
	// Drop expired challenges and bound the map so unauthenticated callers cannot
	// grow memory without bound.
	for k, v := range s.challenges {
		if now.After(v.expires) {
			delete(s.challenges, k)
		}
	}
	if len(s.challenges) >= 4096 {
		s.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "challenge_full", "too many outstanding challenges; retry later")
		return
	}
	s.challenges[ch] = challenge{exportID: req.ExportID, requester: req.RequesterNode, expires: exp, issued: now}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, challengeResponse{Challenge: ch, ExpiresAt: exp.Format(time.RFC3339Nano)})
}

type pickupRequest struct {
	Ticket       access.ExportTicket `json:"ticket"`
	Challenge    string              `json:"challenge"`
	RequesterSig string              `json:"requester_sig"`
}

func (s *Server) handlePickup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	var req pickupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "invalid pickup request")
		return
	}
	now := s.now().UTC()
	t := req.Ticket
	if err := t.Validate(); err != nil {
		s.fail(w, nil, http.StatusBadRequest, "ticket_invalid", "the export ticket is malformed", nil)
		return
	}
	if t.Requester.Agent != "" {
		s.fail(w, map[string]any{"export_id": t.ExportID, "requester": t.Requester.Node},
			http.StatusForbidden, "agent_binding_unsupported",
			"agent-bound tickets cannot be verified by this vault; use node-bound tickets", nil)
		return
	}
	ev := map[string]any{
		"export_id": t.ExportID, "request_id": t.RequestID, "grant_id": t.GrantID,
		"holder": t.Holder, "requester": t.Requester.Node, "dataset": t.Dataset,
	}

	// 1. Consume the challenge. A challenge is single-use even if a later check
	// fails, so a captured proof cannot be retried with a different ticket body.
	if !s.takeChallenge(req.Challenge, t.ExportID, t.Requester.Node, now) {
		s.fail(w, ev, http.StatusForbidden, "challenge_invalid", "challenge is unknown, expired, reused or for another exchange", ev)
		return
	}

	// 2. Authenticate the requester by its node key over a fresh challenge.
	pub, ok := s.auth.RequesterKey(t.Requester.Node)
	if !ok {
		s.fail(w, ev, http.StatusForbidden, "requester_unknown", "requester node key is not known to the vault", ev)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.RequesterSig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, ProofBytes(t.ExportID, t.Nonce, req.Challenge, t.HolderSig), sig) {
		s.fail(w, ev, http.StatusForbidden, "requester_signature_invalid", "requester proof does not verify", ev)
		return
	}

	// 3. Authenticate the holder ticket with canonical encoding and its kid-named
	// roster key. The vault never trusts a ticket merely because it arrived over a
	// TLS connection from some node.
	holderKey, ok := s.auth.HolderKey(t.Holder)
	if !ok {
		s.fail(w, ev, http.StatusForbidden, "holder_unknown", "holder signing key is not known to the vault", ev)
		return
	}
	if !t.Verify(holderKey) {
		s.fail(w, ev, http.StatusForbidden, "holder_signature_invalid", "holder signature does not verify", ev)
		return
	}
	if t.KID != identity.Fingerprint(holderKey) {
		s.fail(w, ev, http.StatusForbidden, "holder_key_id_mismatch", "ticket kid does not match the roster key for holder", ev)
		return
	}
	if t.Aud != s.aud {
		s.fail(w, ev, http.StatusForbidden, "audience_mismatch", "ticket is for another vault", ev)
		return
	}

	// 4. Independent clock, window and revocation checks. The vault does not trust
	// the ticket's own expiry alone; grant_not_after and the authority's grant view
	// are checked against the vault's clock with a bounded skew.
	issued, _ := time.Parse(time.RFC3339Nano, t.IssuedAt)
	expires, _ := time.Parse(time.RFC3339Nano, t.ExpiresAt)
	grantEnd, _ := time.Parse(time.RFC3339Nano, t.GrantNotAfter)
	if now.Before(issued.Add(-s.skew)) {
		s.fail(w, ev, http.StatusForbidden, "ticket_not_yet_valid", "ticket issued in the future", ev)
		return
	}
	if now.After(expires.Add(s.skew)) {
		s.fail(w, ev, http.StatusForbidden, "ticket_expired", "ticket has expired", ev)
		return
	}
	if now.After(grantEnd.Add(s.skew)) {
		s.fail(w, ev, http.StatusForbidden, "grant_expired", "grant has expired", ev)
		return
	}
	if code := s.auth.GrantCheck(t, now); code != "" {
		s.fail(w, ev, http.StatusForbidden, code, "grant is not valid at pickup time", ev)
		return
	}

	// 5. Consume export_id durably BEFORE reading or emitting any bytes. The
	// O_EXCL file is the single winner; a restart still sees the file, so a replay
	// after a crash/restart is refused. Once consumed, a later read failure still
	// leaves the ticket dead (fail closed).
	if err := s.consume(ev, t, now); err != nil {
		if errors.Is(err, errAlreadyConsumed) {
			s.fail(w, ev, http.StatusConflict, "export_consumed", "this export ticket was already consumed", ev)
			return
		}
		s.fail(w, ev, http.StatusInternalServerError, "consume_failed", "could not durably consume the export ticket", ev)
		return
	}

	// 6. Only now resolve and stream the dataset. The vault supplies the digest and
	// size over the authenticated channel; the requester verifies them.
	data, ok := s.auth.ReadDataset(t.Dataset)
	if !ok {
		s.fail(w, ev, http.StatusNotFound, "dataset_unavailable", "dataset is not available", ev)
		return
	}
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	w.Header().Set("Content-Type", t.ContentType)
	w.Header().Set("X-A2A-Export-Id", t.ExportID)
	w.Header().Set("X-A2A-Export-Size", fmt.Sprintf("%d", len(data)))
	w.Header().Set("X-A2A-Export-Sha256", digest)
	w.WriteHeader(http.StatusOK)
	written, werr := w.Write(data)
	// Deliberately no content-derived digest in the audit log: for a low-entropy
	// secret its hash would be an offline guessing oracle. The digest travels
	// only in the authenticated response headers.
	outcome, event := "served", "vault_pickup_served"
	if werr != nil || written != len(data) {
		outcome, event = "incomplete", "vault_pickup_incomplete"
	}
	s.audit(map[string]any{
		"event": event, "outcome": outcome, "export_id": t.ExportID,
		"request_id": t.RequestID, "grant_id": t.GrantID, "holder": t.Holder,
		"requester": t.Requester.Node, "dataset": t.Dataset, "size": len(data), "written": written,
	})
}

func (s *Server) takeChallenge(ch, exportID, requester string, now time.Time) bool {
	if ch == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenges[ch]
	if !ok || c.used || now.After(c.expires) || c.exportID != exportID || c.requester != requester {
		return false
	}
	c.used = true
	// A challenge is single-use; delete it now instead of retaining used entries
	// forever. A replay then fails as unknown rather than growing the map.
	delete(s.challenges, ch)
	return true
}

var errAlreadyConsumed = errors.New("vaultpickup: export already consumed")

func (s *Server) consume(ev map[string]any, t access.ExportTicket, now time.Time) error {
	// export_id is validated as a UUIDv7, so it cannot contain a path separator.
	path := filepath.Join(s.consumeDir, t.ExportID+".json")
	body, err := json.Marshal(map[string]any{
		"export_id": t.ExportID, "request_id": t.RequestID, "grant_id": t.GrantID,
		"holder": t.Holder, "requester": t.Requester.Node, "dataset": t.Dataset,
		"consumed_at": now.Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	if _, err := secretfile.CreateExclusive(path, body, 0o600, secretfile.Key); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errAlreadyConsumed
		}
		return err
	}
	_ = ev
	s.audit(map[string]any{
		"event": "vault_export_consumed", "export_id": t.ExportID, "request_id": t.RequestID,
		"grant_id": t.GrantID, "holder": t.Holder, "requester": t.Requester.Node,
		"dataset": t.Dataset,
	})
	return nil
}

func (s *Server) fail(w http.ResponseWriter, base map[string]any, status int, code, message string, ev map[string]any) {
	event := map[string]any{"event": "vault_pickup_refused", "outcome": "refused", "code": code}
	for k, v := range base {
		event[k] = v
	}
	s.audit(event)
	writeError(w, status, code, message)
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var e apiError
	e.Error.Code = code
	e.Error.Message = message
	writeJSON(w, status, e)
}
