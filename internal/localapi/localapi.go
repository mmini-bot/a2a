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
	"net"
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
	CodeQueueFull     = "QUEUE_FULL"
	CodeBadRequest    = "BAD_REQUEST"
	// CodeAgentScope: the bearer token is scoped to one agent and the request
	// would act as another one (SPEC 3, review finding 19).
	CodeAgentScope = "AGENT_SCOPE"
	CodeNotFound   = "NOT_FOUND"
	CodeConflict   = "CONFLICT"
	// CodeAlreadyCompleted: a complete on a row this caller already finished.
	// HTTP 409, like CONFLICT, but it is the caller's own retry, not a refusal
	// of it: a responder that lost the response can settle the row instead of
	// parking it. The row is not rewritten and no second receipt is queued.
	CodeAlreadyCompleted  = "ALREADY_COMPLETED"
	CodeInternal          = "INTERNAL"
	CodeDisabledByProfile = "disabled_by_profile"
	// Protection apply refusals (design section 9.1). stale_predecessor and
	// revision_conflict are HTTP 409; invalid_successor is HTTP 400;
	// integrity_failure is HTTP 500.
	CodeStalePredecessor = "stale_predecessor"
	CodeRevisionConflict = "revision_conflict"
	CodeInvalidSuccessor = "invalid_successor"
	CodeIntegrityFailure = "integrity_failure"
	// Protected intent send/status errors (design 8.2, 8.7).
	CodeRequestConflict = "request_conflict"
	// The two L3 policy refusals (ARCH-342). Both answer HTTP 422 and CLI
	// exit 8 POLICY_REFUSED; nothing is queued for either.
	CodeL3PayloadForbidden   = "L3_PAYLOAD_FORBIDDEN"
	CodeL3ReceiverUnverified = "L3_RECEIVER_UNVERIFIED"
	// CodeL1L2PublicPathForbidden: a declared L1 or L2 payload may travel only
	// to a peer whose every listen endpoint is a local or overlay address.
	CodeL1L2PublicPathForbidden = "L1L2_PUBLIC_PATH_FORBIDDEN"
	// CodeAttachDenied: an attachment path is outside every configured attach
	// root, has a symlink or '..' component, is not a regular single-linked
	// file, or attachments are disabled. HTTP 403.
	CodeAttachDenied = "ATTACH_DENIED"
	// Broadcast refusals. Nothing is queued for either.
	CodeBroadcastTooWide = "BROADCAST_TOO_WIDE"
	CodeBroadcastNone    = "BROADCAST_NONE"
)

// Error is the JSON error body.
type Error struct {
	Code    string `json:"error"`
	Message string `json:"message"`
	// MsgID is set when a local send reused an idempotency key for a different
	// body: the original message is named, and it was not overwritten.
	MsgID string `json:"msg_id,omitempty"`
	// Resolved and Limit are set on BROADCAST_TOO_WIDE: the number of
	// destination nodes resolved after deduplication, and the configured cap.
	Resolved int    `json:"resolved,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Guidance string `json:"guidance,omitempty"`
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
	// Delegation is the re-delegation record this message's data moves under
	// (SPEC 7). Empty on the non-dispatch path.
	Delegation  string `json:"delegation,omitempty"`
	DeadlineS   int64  `json:"deadline_s,omitempty"`
	RequirePath bool   `json:"require_path,omitempty"`
	// Attach is a local file path; the daemon stores it as a blob and the
	// envelope references it (SPEC 6). The daemon confines it to
	// A2A_ATTACH_ROOT and opens it once, without following a symlink.
	Attach string `json:"attach,omitempty"`
	// AttachData is the attachment's bytes, base64, for a client that has
	// already opened the file under its own confinement (the MCP server).
	// The daemon writes a temp file, fsyncs, hashes and stores it; it never
	// opens a path. At most attach.MaxBytes decoded. Mutually exclusive with
	// Attach.
	AttachData string `json:"attach_data,omitempty"`
	// AttachName is the leaf name for AttachData. It is a display name only;
	// the store is content-addressed.
	AttachName string `json:"attach_name,omitempty"`
	// DataClass is the sender's declared class of the payload (ARCH-342):
	// empty (unclassified), L0, L1, L2 or L3. Anything else is BAD_REQUEST.
	// L3 selects the reference-only branch; declared L0-L2 do not switch it
	// off for a marker body or a reply in an L3 thread.
	DataClass string `json:"data_class,omitempty"`
	// AllowLongText lets Text exceed envelope.MaxInlineText. The wire limit is
	// still envelope.MaxInlinePayload; this only opts out of the dispatch
	// convention that text over 8 KiB should travel as an attachment, and is
	// for a receiver known to read the whole stored message.
	AllowLongText bool `json:"allow_long_text,omitempty"`
	// Broadcast sends one signed envelope to every other roster node. To is
	// then empty or "*". A broadcast is not a reply and is not forwarded by
	// recipients.
	Broadcast bool `json:"broadcast,omitempty"`
}

// CredentialIssueRequest is POST /local/v1/credentials/issue. The subject is
// an agent on another roster node. Scope is a list of short names. TTLSeconds
// zero uses the one-hour default. A credential is not a vault grant.
type CredentialIssueRequest struct {
	SubjectNode  string   `json:"subject_node"`
	SubjectAgent string   `json:"subject_agent"`
	Scope        []string `json:"scope"`
	TTLSeconds   int64    `json:"ttl_seconds,omitempty"`
}

// CredentialIssueResponse returns the signed document. VaultGrant is false.
type CredentialIssueResponse struct {
	ID         string          `json:"id"`
	Credential json.RawMessage `json:"credential"`
	NotBefore  string          `json:"not_before"`
	NotAfter   string          `json:"not_after"`
	VaultGrant bool            `json:"vault_grant"`
}

// CredentialRevokeRequest is POST /local/v1/credentials/revoke.
type CredentialRevokeRequest struct {
	ID string `json:"id"`
}

// CredentialCheckRequest is POST /local/v1/credentials/check. The caller names
// the authenticated subject and the scope it wants to allow. An allow does
// not redeem a vault grant.
type CredentialCheckRequest struct {
	ID           string   `json:"id"`
	SubjectNode  string   `json:"subject_node"`
	SubjectAgent string   `json:"subject_agent"`
	Scope        []string `json:"scope"`
}

// CredentialInfo is one row of GET /local/v1/credentials. The signature is
// not included; issue is what returns the signed document.
type CredentialInfo struct {
	ID           string   `json:"id"`
	SubjectNode  string   `json:"subject_node"`
	SubjectAgent string   `json:"subject_agent"`
	Scope        []string `json:"scope"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	Revoked      bool     `json:"revoked"`
	VaultGrant   bool     `json:"vault_grant"`
}

// GrantRequest is POST /local/v1/delegation/grant: the signed bytes of a Keeper
// authorisation, and the node the caller says holds Keeper authority. The
// authority is an argument (batch thirteen): the ledger does not read it from
// the document.
type GrantRequest struct {
	Keeper string          `json:"keeper"`
	Grant  json.RawMessage `json:"grant"`
}

// GrantResponse names the recorded authorisation and the ledger position it was
// recorded at.
type GrantResponse struct {
	Grant         string `json:"grant"`
	LedgerEntries uint64 `json:"ledger_entries"`
	LedgerTip     string `json:"ledger_tip,omitempty"`
}

// RecordRequest is POST /local/v1/delegation/record: the signed bytes of one
// re-delegation, with the two facts that live outside the document - the data's
// authoritative label and the worker's clearance.
type RecordRequest struct {
	Record          json.RawMessage `json:"record"`
	DataLabel       string          `json:"data_label,omitempty"`
	WorkerClearance string          `json:"worker_clearance,omitempty"`
}

// RecordResponse names the recorded transit and the ledger position.
type RecordResponse struct {
	Record        string `json:"record"`
	LedgerEntries uint64 `json:"ledger_entries"`
	LedgerTip     string `json:"ledger_tip,omitempty"`
}

// AgentKeygenRequest is POST /local/v1/agents/keygen: enrol one agent's own
// signing key on this host (batch nineteen, part B).
type AgentKeygenRequest struct {
	Agent string `json:"agent"`
}

// AgentKeygenResponse names the key that was created, and says what still has
// to happen before peers accept it.
type AgentKeygenResponse struct {
	Agent   string `json:"agent"`
	KeyID   string `json:"key_id"`
	SignKey string `json:"sign_key"`
	Since   string `json:"since"`
	Note    string `json:"note,omitempty"`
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
	// LastRx is when the most recent envelope from this peer was accepted,
	// whichever way it came: pushed by the peer, or pulled back by this node
	// over a connection it opened. LastContact is only the first of the two,
	// so a peer whose mail always comes back on our own dials has a LastRx and
	// no LastContact. A redelivery or a rejection does not set it. MsgsRx is
	// how many envelopes from this peer the running daemon accepted since it
	// started: in memory, like QuotaRefused, and 0 after a restart. LastRx
	// starts, at daemon start, from the inbox rows those acceptances wrote, so
	// a restart and the daemonless file view report the same time.
	LastRx        string `json:"last_rx,omitempty"`
	MsgsRx        int64  `json:"msgs_rx"`
	EvidenceAgeS  int64  `json:"evidence_age_s"`
	Verdict       string `json:"verdict"`
	PeerRosterSeq uint64 `json:"peer_roster_seq,omitempty"`
	OutboxPending int    `json:"outbox_pending"`
	// Durability is this node's guarantee for the records it keeps of the
	// peer's messages (SPEC 5): "full" where a directory can be synced,
	// "journal-only" where an append-and-flush journal is the authority.
	// It is a property of this node's store, repeated on every row.
	Durability   string `json:"durability"`
	FirstContact bool   `json:"first_contact_done"`
	// QuotaRefused is how many requests this sender had refused over its
	// per-sender budget since this daemon started, and QuotaLastRefused when
	// the last one was. The count answers "is someone hammering us" without
	// the audit trail paying one durable line per refused request (SPEC 3).
	QuotaRefused     int64  `json:"quota_refused"`
	QuotaLastRefused string `json:"quota_last_refused,omitempty"`
	// Endpoints is one entry per endpoint the roster advertises for the peer,
	// in roster order.
	Endpoints []EndpointInfo `json:"endpoints"`
}

// RotationPending is an encryption-key rotation the signed roster has not
// caught up with yet: the roster still names a key this node retains but no
// longer holds as current (SPEC 9). It is a warning only inside a bounded
// window; past the window the node refuses to start, so this state never
// becomes a permanent warning nobody reads.
type RotationPending struct {
	EncKey   string `json:"enc_key"`  // the key id the roster names
	Since    string `json:"since"`    // when that key was retired: the rotation's start
	Deadline string `json:"deadline"` // Since + the window; the next start after it refuses
}

// EndpointInfo is what this node knows about one advertised endpoint of a
// peer. Empty strings mean "none": no error, never succeeded, not backing off.
type EndpointInfo struct {
	Endpoint     string `json:"endpoint"`      // as the roster advertises it
	LastError    string `json:"last_error"`    // the last failure's error, cleared by a success
	Failures     int    `json:"failures"`      // consecutive failures, 0 after a success
	LastOK       string `json:"last_ok"`       // time of the last verified answer
	BackoffUntil string `json:"backoff_until"` // when it may be tried again, if it is backing off now
}

// BroadcastRecipient is one node a broadcast queued a message for.
type BroadcastRecipient struct {
	Peer     string `json:"peer"`
	MsgID    string `json:"msg_id"`
	State    string `json:"state"`
	Deadline string `json:"deadline"`
}

// BroadcastSkip is one roster node a broadcast did not queue for, with the
// same code a direct send would have returned.
type BroadcastSkip struct {
	Peer    string `json:"peer"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ProtectedSendRequest is POST /local/v1/protected/send.
type ProtectedSendRequest struct {
	RuleID          string `json:"rule_id"`
	RequestID       string `json:"request_id"`
	Text            string `json:"text"`
	DeadlineSeconds int64  `json:"deadline_seconds"`
}

// ProtectedSendResponse is the answer to POST /local/v1/protected/send and
// GET /local/v1/protected/status. It carries only state, attempt, ids, digests,
// credential reference and deadline (plus a refusal reason when refused).
type ProtectedSendResponse struct {
	RequestID                string `json:"request_id,omitempty"`
	MsgID                    string `json:"msg_id,omitempty"`
	RuleID                   string `json:"rule_id,omitempty"`
	State                    string `json:"state"`
	Attempt                  int    `json:"attempt"`
	ActionDigest             string `json:"action_digest,omitempty"`
	LogicalDigest            string `json:"logical_digest,omitempty"`
	CredentialID             string `json:"credential_id,omitempty"`
	CredentialDigest         string `json:"credential_digest,omitempty"`
	ReceiptDigest            string `json:"receipt_digest,omitempty"`
	AttestationDigest        string `json:"attestation_digest,omitempty"`
	AttestationRequestDigest string `json:"attestation_request_digest,omitempty"`
	Deadline                 string `json:"deadline,omitempty"`
	Reason                   string `json:"reason,omitempty"`
	SupersededBy             string `json:"superseded_by,omitempty"`
}

// SendResponse is the answer to send. Recipients and Skipped are set on a
// broadcast and omitted on a single send. OperationID is one id for a
// broadcast fan-out; Resolved and Limit report the deduplicated destination
// node count and the configured broadcast cap.
type SendResponse struct {
	OperationID string               `json:"operation_id,omitempty"`
	Resolved    int                  `json:"resolved,omitempty"`
	Limit       int                  `json:"limit,omitempty"`
	MsgID       string               `json:"msg_id,omitempty"`
	State       string               `json:"state,omitempty"`
	Deadline    string               `json:"deadline,omitempty"`
	Path        PathInfo             `json:"path,omitempty"`
	Recipients  []BroadcastRecipient `json:"recipients,omitempty"`
	Skipped     []BroadcastSkip      `json:"skipped,omitempty"`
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
	// ReadableAt and AgeS are set on the rows `inbox --stale` lists: when the
	// message became readable and how long it has waited (batch twenty-four).
	ReadableAt string `json:"readable_at,omitempty"`
	AgeS       int64  `json:"age_s,omitempty"`
	// Redacted is set by the MCP server, never by the daemon, when a row
	// carries an L3 marker whose body does not match that marker's shape.
	// Text is then empty: a malformed L3 body is not shown to a model.
	Redacted string `json:"redacted,omitempty"`
}

// MaxInboxWaitS is the longest GET /local/v1/inbox?wait= may block. A longer
// request is clamped, not refused: an adapter that asks for ten minutes wants
// a long poll, and the node's answer to "how long is too long" is this.
const MaxInboxWaitS = 60

// ClampInboxWaitS applies MaxInboxWaitS to a requested wait, in seconds. A
// negative value means "do not wait" so that a caller cannot slip a sleep past
// the cap by asking for less than nothing.
func ClampInboxWaitS(s int) int {
	switch {
	case s <= 0:
		return 0
	case s > MaxInboxWaitS:
		return MaxInboxWaitS
	}
	return s
}

// InboxWaitResponse is GET /local/v1/inbox?wait=<seconds>: the list the caller
// would have got anyway, plus the one fact a waiter needs and an ordinary read
// cannot express - whether the wait ended on a message or on its clock. A read
// without wait still answers the bare array, so nothing that exists today sees
// a different shape; only a caller that asked to wait sees this object.
type InboxWaitResponse struct {
	Messages []Message `json:"messages"`
	// TimedOut is true when the wait elapsed with nothing matching. Messages
	// may still be empty with TimedOut false only if the client disconnected,
	// which has no answer at all.
	TimedOut bool `json:"timed_out"`
}

// AckRequest is POST /local/v1/ack.
type AckRequest struct {
	MsgID     string `json:"msg_id"`
	ClaimID   string `json:"claim_id,omitempty"`
	ClaimOnly bool   `json:"claim_only,omitempty"`
}

// CompleteRequest is POST /local/v1/complete.
type CompleteRequest struct {
	MsgID   string `json:"msg_id"`
	Outcome string `json:"outcome"` // done | failed | rejected
	Text    string `json:"text,omitempty"`
	ClaimID string `json:"claim_id,omitempty"`
}

// Whoami is GET /local/v1/whoami: the principal the bearer names.
type Whoami struct {
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
	Node  string `json:"node"`
	Agent string `json:"agent"`
}

// IdemStatus is GET /local/v1/status?idem=KEY. Status is 200 when the key has
// an outbox row and 404 when no send can still commit under it.
type IdemStatus struct {
	Status  int    `json:"status"`
	MsgID   string `json:"msg_id,omitempty"`
	ReplyTo string `json:"reply_to,omitempty"`
}

// Status is one outbox row as reported by status.
type Status struct {
	MsgID         string `json:"msg_id"`
	Peer          string `json:"peer"`
	Kind          string `json:"kind"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	RetryCount    int    `json:"retry_count,omitempty"`  // times the receiver said "retry later"
	NextAttempt   string `json:"next_attempt,omitempty"` // when the next offer is due
	Path          string `json:"path,omitempty"`
	CreatedAt     string `json:"created_at"`
	Deadline      string `json:"deadline"`
	AcceptedAt    string `json:"accepted_at,omitempty"`
	ProcessedAt   string `json:"processed_at,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	OutcomeDetail string `json:"outcome_detail,omitempty"`
	Reason        string `json:"reason,omitempty"`
	// WaitingForPeer is true while the row is WAITING_PATH. WaitingReason is
	// the operator-facing sentence: the message is in this sender's outbox,
	// and while this sender is asleep nobody delivers it.
	WaitingForPeer bool     `json:"waiting_for_peer,omitempty"`
	WaitingReason  string   `json:"waiting_reason,omitempty"`
	ReceiptStages  []string `json:"receipt_stages"`
	CorrelationID  string   `json:"correlation_id,omitempty"`
	IdempotencyKey string   `json:"idempotency_key,omitempty"`
	// ContentType and ContentTypeKnown are the payload's class as it left this
	// node (ARCH-341 D2). Both are always present: a reader that cannot tell
	// "unknown class" from "no such field" cannot apply the veto. Known is false
	// for a row written before the field existed, and false is not a class.
	ContentType      string `json:"content_type"`
	ContentTypeKnown bool   `json:"content_type_known"`
	// BlobWait explains an accepted file message whose blob has not fully
	// left this node, with the seconds since it was accepted.
	BlobWait     string `json:"blob_wait,omitempty"`
	BlobWaitAgeS int64  `json:"blob_wait_age_s,omitempty"`
	// HubCustody is true when this row has been deposited at the optional
	// relay hub. HubDepositedAt names when custody was confirmed; HubNext is
	// the earliest next deposit attempt after a failed or refused deposit.
	HubCustody     bool   `json:"hub_custody,omitempty"`
	HubDepositedAt string `json:"hub_deposited_at,omitempty"`
	HubNext        string `json:"hub_next,omitempty"`
}

// Client talks to the local daemon.
type Client struct {
	Addr  string
	Token string
	HTTP  *http.Client
}

// ErrNoDaemon means no daemon answered for this data directory: either none is
// running, or its run/ files (the loopback address and the bearer token) cannot
// be read by this account. The error text names which.
var ErrNoDaemon = errors.New("no usable daemon")

// ErrRunFilesUnreadable means the daemon's run/ files exist and this account
// may not open them. It is separated from ErrNoDaemon because the operator's
// next step is different: start the service, or run as the account that owns
// the data directory (batch twenty-two, item 9).
var ErrRunFilesUnreadable = errors.New("the daemon's runtime files are not readable by this account")

// ErrNotLoopback means the address the client was asked to use is not a
// loopback address. The bearer token in run/api.token is a credential, and it
// is never sent anywhere but this machine, whatever the file says.
var ErrNotLoopback = errors.New("refusing to send the bearer token to a non-loopback address")

// ErrNotServed means a daemon is running but does not serve this endpoint: it
// predates the build that added it. A caller may read the data directory
// instead, but has to say that it did.
var ErrNotServed = errors.New("the running daemon does not serve this endpoint (restart it after installing this build)")

// LoopbackProblem reports whether addr is a loopback IP address with a port.
// Only an IP is accepted: a name, even "localhost", is resolved by something
// other than this check, and the token must not ride on that.
func LoopbackProblem(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %q is not host:port", ErrNotLoopback, addr)
	}
	if port == "" {
		return fmt.Errorf("%w: %q names no port", ErrNotLoopback, addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: the address file names %q; only 127.0.0.0/8 or ::1 is accepted", ErrNotLoopback, host)
	}
	return nil
}

// readRunFile reads one file the daemon leaves in run/, naming a permission
// problem as what it is instead of as "no daemon".
func readRunFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", runFileError(path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// runFileError keeps the two reasons apart: a file this account may not open
// ("run as the account that owns the data directory") and a file that is not
// there ("start the service").
func runFileError(path string, err error) error {
	if os.IsPermission(err) {
		return fmt.Errorf("%w (%s: %v)", ErrRunFilesUnreadable, path, err)
	}
	return fmt.Errorf("%w (%s: %v)", ErrNoDaemon, path, err)
}

// NewClient reads run/api.addr and run/api.token from dataDir.
func NewClient(dataDir string) (*Client, error) {
	addrPath := filepath.Join(dataDir, "run", "api.addr")
	tokPath := filepath.Join(dataDir, "run", "api.token")
	addr, err1 := readRunFile(addrPath)
	tok, err2 := readRunFile(tokPath)
	switch {
	case err1 != nil && err2 != nil:
		return nil, fmt.Errorf("%w; %w", err1, err2)
	case err1 != nil:
		return nil, err1
	case err2 != nil:
		return nil, fmt.Errorf("%v (the bearer token: %v)", err1, err2)
	}
	if err := LoopbackProblem(addr); err != nil {
		return nil, err
	}
	return &Client{Addr: addr, Token: tok, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// NewClientWithToken is NewClient with the bearer read from tokenFile instead
// of run/api.token. It exists for a service account that holds an agent bearer
// but must not be able to read the operator token.
func NewClientWithToken(dataDir, tokenFile string) (*Client, error) {
	tok, err := readRunFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("bearer token: %w", err)
	}
	c, err := NewClientWithBearer(dataDir, tok)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// NewClientWithBearer is NewClient with a bearer the caller already holds. A
// server that verified its identity at start-up uses this: the bearer it was
// checked against is the bearer it keeps using, whatever the file says later.
func NewClientWithBearer(dataDir, token string) (*Client, error) {
	addr, err := readRunFile(filepath.Join(dataDir, "run", "api.addr"))
	if err != nil {
		return nil, err
	}
	if err := LoopbackProblem(addr); err != nil {
		return nil, err
	}
	return &Client{Addr: addr, Token: token, HTTP: &http.Client{Timeout: 75 * time.Second}}, nil
}

// HeaderPID and HeaderStarted are what every local API response says about the
// process that answered: its pid and its start time. They exist so a reader can
// tell whether the daemon that answered is the process its supervisor runs
// (batch twenty-nine, item 7) - a replacement daemon in the same data directory
// answers the same routes.
const (
	HeaderPID     = "A2A-Pid"
	HeaderStarted = "A2A-Started"
)

// Do calls method path with body in (may be nil) and decodes into out.
func (c *Client) Do(method, path string, in, out any) error {
	_, err := c.DoResponse(method, path, in, out)
	return err
}

// DoResponse is Do, plus the response headers: the caller that needs to know
// which process answered reads HeaderPID and HeaderStarted from them.
func (c *Client) DoResponse(method, path string, in, out any) (http.Header, error) {
	// Checked again, not only in NewClient: a Client is a struct, and a
	// caller that changed Addr must not be able to send the token off this
	// machine.
	if err := LoopbackProblem(c.Addr); err != nil {
		return nil, err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+c.Addr+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.Header, err
	}
	if resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(b, &e) == nil && e.Code != "" {
			return resp.Header, &e
		}
		if resp.StatusCode == http.StatusNotFound {
			// Not one of ours: a daemon from before this endpoint existed
			// answers 404 with a plain body, and that is worth its own
			// sentence rather than an HTTP status.
			return resp.Header, fmt.Errorf("%w: %s", ErrNotServed, path)
		}
		return resp.Header, &Error{Code: CodeInternal, Message: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))}
	}
	if out != nil {
		return resp.Header, json.Unmarshal(b, out)
	}
	return resp.Header, nil
}

// DelegationProtectionRequest carries a canonical, already signed change
// and a bounded administrative reason code.
type DelegationProtectionRequest struct {
	Change json.RawMessage `json:"change"`
	Reason string          `json:"reason"`
}

type DelegationProtectionResponse struct {
	Revision  uint64 `json:"revision"`
	Digest    string `json:"digest"`
	Downgrade bool   `json:"downgrade"`
}

type DelegationStatusCredentialRequest struct {
	Credential json.RawMessage `json:"credential"`
}
type DelegationStatusCredentialResponse struct {
	ID                 string `json:"id"`
	CredentialDigest   string `json:"credential_digest,omitempty"`
	RevocationSequence int64  `json:"revocation_sequence"`
}
type DelegationStatusRevokeRequest struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type DelegationStatusRevokeResponse struct {
	RevocationSequence int64 `json:"revocation_sequence"`
}

// ProtectedProbeRequest is POST /local/v1/protected/probe: a read-only
// qualification probe for one installed rule on S. It exercises the receiver
// capability exchange and never creates an outbox row or intent.
type ProtectedProbeRequest struct {
	RuleID string `json:"rule_id"`
}

// ProtectedProbeDiagnostic is one non-fatal probe finding.
type ProtectedProbeDiagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ProtectedProbeResponse is the answer to POST /local/v1/protected/probe.
// Qualified is true only when the receiver capability exchange passes every
// qualification check. Failures are reported in Diagnostics and do not make
// the probe request itself fail.
type ProtectedProbeResponse struct {
	RuleID             string                     `json:"rule_id"`
	Qualified          bool                       `json:"qualified"`
	Issuer             string                     `json:"issuer,omitempty"`
	AudienceNode       string                     `json:"audience_node,omitempty"`
	Protection         string                     `json:"protection,omitempty"`
	Freshness          []string                   `json:"freshness,omitempty"`
	ProtocolVersions   []int64                    `json:"protocol_versions,omitempty"`
	CredentialVersions []int64                    `json:"credential_versions,omitempty"`
	Diagnostics        []ProtectedProbeDiagnostic `json:"diagnostics,omitempty"`
}

type DelegationStatusRuleRequest struct {
	Enabled bool `json:"enabled"`
}
type DelegationStatusRuleResponse struct {
	Enabled            bool  `json:"enabled"`
	RevocationSequence int64 `json:"revocation_sequence"`
}
type DelegationStatusSummary struct {
	Enabled            bool   `json:"enabled"`
	RuleEnabled        bool   `json:"rule_enabled"`
	RevocationSequence int64  `json:"revocation_sequence"`
	RecordCount        int    `json:"record_count"`
	RosterSeq          int64  `json:"roster_seq"`
	RosterDigest       string `json:"roster_digest"`
	PolicySeq          int64  `json:"policy_seq"`
	PolicyDigest       string `json:"policy_digest"`
}
