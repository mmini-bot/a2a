package publicgateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// Audit event names emitted through AuditHook at the slice 4.2c decision
// points. A sink can persist them to the durable gateway event stream in the
// resource and audit slice without inventing a different field vocabulary.
const (
	AuditEventRequestDecision       = "gateway_request_decision"
	AuditEventAuthorizationDecision = "gateway_authorization_decision"
	AuditEventSubmissionOutcome     = "gateway_submission_outcome"
	AuditEventResponseRefused       = "gateway_response_refused"
)

// AuditDecision is the terminal or phase outcome of one gateway request.
const (
	AuditDecisionAuthorized  = "authorized"
	AuditDecisionAccepted    = "accepted"
	AuditDecisionDenied      = "denied"
	AuditDecisionRejected    = "rejected"
	AuditDecisionRateLimited = "rate_limited"
	AuditDecisionUnavailable = "unavailable"
)

// AuditEvent is the closed, allowlisted gateway audit record. It carries
// identifiers, bounded validated fields, counts and stable codes only. It has
// no field for message text, request or response bodies, signatures, nonces,
// bearer credentials, private keys or native error text.
type AuditEvent struct {
	Side                string `json:"side"`
	Event               string `json:"event"`
	GatewayID           string `json:"gateway_id,omitempty"`
	GatewayRequestID    string `json:"gateway_request_id,omitempty"`
	Decision            string `json:"decision,omitempty"`
	HTTPStatus          int    `json:"http_status,omitempty"`
	ErrorCode           string `json:"error_code,omitempty"`
	Reason              string `json:"reason,omitempty"`
	CallerAuthenticated bool   `json:"caller_authenticated"`
	CallerPrincipal     string `json:"caller_principal,omitempty"`
	CallerKeyID         string `json:"caller_key_id,omitempty"`
	SourceAddress       string `json:"source_address,omitempty"`
	Method              string `json:"method,omitempty"`
	Route               string `json:"route,omitempty"`
	Operation           string `json:"operation,omitempty"`
	DestinationNode     string `json:"destination_node,omitempty"`
	DestinationAgent    string `json:"destination_agent,omitempty"`
	Kind                string `json:"kind,omitempty"`
	ContentType         string `json:"content_type,omitempty"`
	PayloadBytes        int    `json:"payload_bytes,omitempty"`
	Deadline            string `json:"deadline,omitempty"`
	JSONRPCIDDigest     string `json:"jsonrpc_id_digest,omitempty"`
	RegistryRevision    uint64 `json:"registry_revision,omitempty"`
	Rule                string `json:"rule,omitempty"`
	ReplayOutcome       string `json:"replay_outcome,omitempty"`
	IdempotencyOutcome  string `json:"idempotency_outcome,omitempty"`
	NativeMessageID     string `json:"native_message_id,omitempty"`
}

// AuditHook is the gateway audit sink boundary. Returning an error means the
// event was not durably recorded; the accepted-send path must fail closed
// before native submission when the pre-submission decision hook fails.
type AuditHook interface {
	Emit(ctx context.Context, event AuditEvent) error
}

// AuditFunc adapts a function to AuditHook.
type AuditFunc func(ctx context.Context, event AuditEvent) error

func (f AuditFunc) Emit(ctx context.Context, event AuditEvent) error {
	return f(ctx, event)
}

func jsonRPCIDDigest(id JSONID) string {
	if !id.valid() {
		return ""
	}
	var raw string
	if id.IsString {
		raw = "s:" + id.String
	} else {
		raw = "n:" + strconv.FormatInt(id.Int, 10)
	}
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:16])
}
