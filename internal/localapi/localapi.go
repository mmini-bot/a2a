// Package localapi defines the 127.0.0.1-only API used by the CLI, the MCP
// shim, the Python client and foreign agents, and a client for it. The daemon
// serves it (package daemon). Nothing here talks to peers.
package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultAddr is loopback only; the daemon must never bind it elsewhere.
const DefaultAddr = "127.0.0.1:7442"

// Error codes returned in Error.Code.
const (
	CodeUnroutable    = "UNROUTABLE"
	CodeNoCurrentPath = "NO_CURRENT_PATH"
	CodeUnknownPeer   = "UNKNOWN_PEER"
	CodeTooLarge      = "TOO_LARGE"
	CodeDiskLow       = "DISK_LOW"
	CodeBadRequest    = "BAD_REQUEST"
	CodeNotFound      = "NOT_FOUND"
	CodeConflict      = "CONFLICT"
	CodeInternal      = "INTERNAL"
)

// Error is the JSON error body.
type Error struct {
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// SendRequest is POST /local/v1/send.
type SendRequest struct {
	To             string `json:"to"` // node or node/agent
	FromAgent      string `json:"from_agent,omitempty"`
	Kind           string `json:"kind"`
	Text           string `json:"text"`
	ContentType    string `json:"content_type,omitempty"`
	CorrelationID  string `json:"correlation_id,omitempty"`
	InReplyTo      string `json:"in_reply_to,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	DeadlineS      int64  `json:"deadline_s,omitempty"`
	RequirePath    bool   `json:"require_path,omitempty"`
	// Attach is a local file path; the daemon stores it as a blob and the
	// envelope references it (SPEC 6).
	Attach string `json:"attach,omitempty"`
}

// BlobRef is a blob reference as shown to agents.
type BlobRef struct {
	Hash        string `json:"hash"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
	Name        string `json:"name,omitempty"`
}

// BlobPutRequest is POST /local/v1/blob/put.
type BlobPutRequest struct {
	Path string `json:"path"`
}

// BlobGetRequest is POST /local/v1/blob/get.
type BlobGetRequest struct {
	Hash string `json:"hash"`
	Dest string `json:"dest"`
}

// PathInfo is the pair-mode evidence for one peer. LastDialFail means no
// advertised endpoint answered; LastRefused means one answered but its service
// said no (503, 401, bad signature). LastErrorKind says which of the two the
// LastError text belongs to: "cannot_reach" or "service_refused".
type PathInfo struct {
	Peer          string `json:"peer"`
	Mode          string `json:"mode"`
	Reason        string `json:"reason"`
	ModeSince     string `json:"mode_since,omitempty"`
	PeerListens   bool   `json:"peer_listens"`
	SelfListens   bool   `json:"self_listens"`
	LastDialOK    string `json:"last_dial_ok,omitempty"`
	LastDialFail  string `json:"last_dial_fail,omitempty"`
	LastRefused   string `json:"last_refused,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	LastErrorKind string `json:"last_error_kind,omitempty"`
	LastContact   string `json:"last_contact,omitempty"`
	EvidenceAgeS  int64  `json:"evidence_age_s"`
	Verdict       string `json:"verdict"`
	PeerRosterSeq uint64 `json:"peer_roster_seq,omitempty"`
	OutboxPending int    `json:"outbox_pending"`
	FirstContact  bool   `json:"first_contact_done"`
}

// SendResponse is the answer to send.
type SendResponse struct {
	MsgID    string   `json:"msg_id"`
	State    string   `json:"state"`
	Deadline string   `json:"deadline"`
	Path     PathInfo `json:"path"`
}

// Message is one inbox item for agents.
type Message struct {
	MsgID         string    `json:"msg_id"`
	From          string    `json:"from"`
	FromAgent     string    `json:"from_agent,omitempty"`
	ToAgent       string    `json:"to_agent,omitempty"`
	Kind          string    `json:"kind"`
	ContentType   string    `json:"content_type,omitempty"`
	Text          string    `json:"text"`
	State         string    `json:"state"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	InReplyTo     string    `json:"in_reply_to,omitempty"`
	CreatedAt     string    `json:"created_at"`
	Deadline      string    `json:"deadline"`
	DuplicateOf   string    `json:"duplicate_of,omitempty"`
	AttemptsSeen  int       `json:"attempts_seen"`
	Blobs         []BlobRef `json:"blobs,omitempty"`
	BlobError     string    `json:"blob_error,omitempty"`
	BlobVerified  string    `json:"blob_verified_at,omitempty"`
	// BlobWait explains a file message that is not AVAILABLE yet, with the
	// seconds since it was accepted.
	BlobWait     string `json:"blob_wait,omitempty"`
	BlobWaitAgeS int64  `json:"blob_wait_age_s,omitempty"`
}

// AckRequest is POST /local/v1/ack.
type AckRequest struct {
	MsgID string `json:"msg_id"`
}

// CompleteRequest is POST /local/v1/complete.
type CompleteRequest struct {
	MsgID   string `json:"msg_id"`
	Outcome string `json:"outcome"` // done | failed | rejected
	Text    string `json:"text,omitempty"`
}

// Status is one outbox row as reported by status.
type Status struct {
	MsgID          string   `json:"msg_id"`
	Peer           string   `json:"peer"`
	Kind           string   `json:"kind"`
	State          string   `json:"state"`
	Attempts       int      `json:"attempts"`
	RetryCount     int      `json:"retry_count,omitempty"`  // times the receiver said "retry later"
	NextAttempt    string   `json:"next_attempt,omitempty"` // when the next offer is due
	Path           string   `json:"path,omitempty"`
	CreatedAt      string   `json:"created_at"`
	Deadline       string   `json:"deadline"`
	AcceptedAt     string   `json:"accepted_at,omitempty"`
	ProcessedAt    string   `json:"processed_at,omitempty"`
	Outcome        string   `json:"outcome,omitempty"`
	OutcomeDetail  string   `json:"outcome_detail,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	ReceiptStages  []string `json:"receipt_stages"`
	CorrelationID  string   `json:"correlation_id,omitempty"`
	IdempotencyKey string   `json:"idempotency_key,omitempty"`
	// BlobWait explains an accepted file message whose blob has not fully
	// left this node, with the seconds since it was accepted.
	BlobWait     string `json:"blob_wait,omitempty"`
	BlobWaitAgeS int64  `json:"blob_wait_age_s,omitempty"`
}

// Client talks to the local daemon.
type Client struct {
	Addr  string
	Token string
	HTTP  *http.Client
}

// ErrNoDaemon means the daemon is not running for this data directory.
var ErrNoDaemon = errors.New("daemon not running")

// NewClient reads run/api.addr and run/api.token from dataDir.
func NewClient(dataDir string) (*Client, error) {
	addr, err1 := os.ReadFile(filepath.Join(dataDir, "run", "api.addr"))
	tok, err2 := os.ReadFile(filepath.Join(dataDir, "run", "api.token"))
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%w (no run/api.addr in %s)", ErrNoDaemon, dataDir)
	}
	return &Client{Addr: strings.TrimSpace(string(addr)), Token: strings.TrimSpace(string(tok)),
		HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// Do calls method path with body in (may be nil) and decodes into out.
func (c *Client) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+c.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(b, &e) == nil && e.Code != "" {
			return &e
		}
		return &Error{Code: CodeInternal, Message: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
