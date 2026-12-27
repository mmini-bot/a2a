package publicgateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// Audit event names emitted through AuditHook at the gateway decision and
// administrative hook points. The durable stream accepts only this closed set.
const (
	AuditEventRequestDecision       = "gateway_request_decision"
	AuditEventAuthorizationDecision = "gateway_authorization_decision"
	AuditEventSubmissionOutcome     = "gateway_submission_outcome"
	AuditEventResponseRefused       = "gateway_response_refused"

	// Administrative and failure events. They carry safe field names, stable
	// codes and counts only, never configuration values or credentials.
	AuditEventGatewayEnabled       = "gateway_enabled"
	AuditEventGatewayDisabled      = "gateway_disabled"
	AuditEventConfigRefused        = "gateway_config_refused"
	AuditEventGatewayUnavailable   = "gateway_unavailable"
	AuditEventRegistryReloaded     = "gateway_registry_reloaded"
	AuditEventRegistryReloadFailed = "gateway_registry_reload_failed"
	AuditEventRegistryRevoked      = "gateway_registry_revoked"
	AuditEventKeyRotated           = "gateway_key_rotated"
	AuditEventTLSReloadFailed      = "gateway_tls_reload_failed"
	AuditEventListenerStarted      = "gateway_listener_started"
	AuditEventListenerStopped      = "gateway_listener_stopped"
	AuditEventListenerFailed       = "gateway_listener_failed"
	AuditEventReplayStoreFailed    = "gateway_replay_store_failed"
	AuditEventAuditStoreFailed     = "gateway_audit_store_failed"
	AuditEventOverloadActivated    = "gateway_overload_activated"
	AuditEventOverloadDeactivated  = "gateway_overload_deactivated"
)

// AuditDecision is the terminal or phase outcome of one gateway request.
const (
	AuditDecisionAuthorized  = "authorized"
	AuditDecisionAccepted    = "accepted"
	AuditDecisionDenied      = "denied"
	AuditDecisionRejected    = "rejected"
	AuditDecisionRateLimited = "rate_limited"
	AuditDecisionUnavailable = "unavailable"
	AuditDecisionSuccess     = "success"
	AuditDecisionFailure     = "failure"
)

// AuditEvent is the closed, allowlisted gateway audit record. It carries
// identifiers, bounded validated fields, counts, stable codes and a per-stream
// integrity chain only. It has no field for message text, request or response
// bodies, signatures, nonces, bearer credentials, private keys or native error
// text.
type AuditEvent struct {
	Side                string `json:"side"`
	Event               string `json:"event"`
	EventTime           string `json:"event_time,omitempty"`
	EventID             string `json:"event_id,omitempty"`
	GatewayID           string `json:"gateway_id,omitempty"`
	GatewayRequestID    string `json:"gateway_request_id,omitempty"`
	Decision            string `json:"decision,omitempty"`
	Outcome             string `json:"outcome,omitempty"`
	State               string `json:"state,omitempty"`
	Field               string `json:"field,omitempty"`
	HTTPStatus          int    `json:"http_status,omitempty"`
	ErrorCode           string `json:"error_code,omitempty"`
	Reason              string `json:"reason,omitempty"`
	CallerAuthenticated bool   `json:"caller_authenticated"`
	CallerPrincipal     string `json:"caller_principal,omitempty"`
	CallerKeyID         string `json:"caller_key_id,omitempty"`
	SourceAddress       string `json:"source_address,omitempty"`
	TrustedProxy        bool   `json:"trusted_proxy"`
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
	ConfigRevision      uint64 `json:"config_revision,omitempty"`
	RevocationSequence  uint64 `json:"revocation_sequence,omitempty"`
	Rule                string `json:"rule,omitempty"`
	ReplayOutcome       string `json:"replay_outcome,omitempty"`
	IdempotencyOutcome  string `json:"idempotency_outcome,omitempty"`
	NativeMessageID     string `json:"native_message_id,omitempty"`
	// Aggregated rejection/rate-limit counts preserve the first and last
	// observation times. Required acceptance decisions are always emitted as
	// individual records without these fields.
	Count          uint64 `json:"count,omitempty"`
	FirstEventTime string `json:"first_event_time,omitempty"`
	LastEventTime  string `json:"last_event_time,omitempty"`

	// Durable stream integrity metadata. Emit populates Sequence, PrevDigest
	// and Integrity atomically with the append; callers leave them zero.
	Sequence   uint64 `json:"sequence,omitempty"`
	PrevDigest string `json:"prev_digest,omitempty"`
	Integrity  string `json:"integrity,omitempty"`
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

var knownAuditEvents = map[string]bool{
	AuditEventRequestDecision:       true,
	AuditEventAuthorizationDecision: true,
	AuditEventSubmissionOutcome:     true,
	AuditEventResponseRefused:       true,
	AuditEventGatewayEnabled:        true,
	AuditEventGatewayDisabled:       true,
	AuditEventConfigRefused:         true,
	AuditEventGatewayUnavailable:    true,
	AuditEventRegistryReloaded:      true,
	AuditEventRegistryReloadFailed:  true,
	AuditEventRegistryRevoked:       true,
	AuditEventKeyRotated:            true,
	AuditEventTLSReloadFailed:       true,
	AuditEventListenerStarted:       true,
	AuditEventListenerStopped:       true,
	AuditEventListenerFailed:        true,
	AuditEventReplayStoreFailed:     true,
	AuditEventAuditStoreFailed:      true,
	AuditEventOverloadActivated:     true,
	AuditEventOverloadDeactivated:   true,
}

var administrativeAuditEvents = map[string]bool{
	AuditEventGatewayEnabled:       true,
	AuditEventGatewayDisabled:      true,
	AuditEventConfigRefused:        true,
	AuditEventGatewayUnavailable:   true,
	AuditEventRegistryReloaded:     true,
	AuditEventRegistryReloadFailed: true,
	AuditEventRegistryRevoked:      true,
	AuditEventKeyRotated:           true,
	AuditEventTLSReloadFailed:      true,
	AuditEventListenerStarted:      true,
	AuditEventListenerStopped:      true,
	AuditEventListenerFailed:       true,
	AuditEventReplayStoreFailed:    true,
	AuditEventAuditStoreFailed:     true,
	AuditEventOverloadActivated:    true,
	AuditEventOverloadDeactivated:  true,
}

// IsAdministrativeAuditEvent reports whether name is in the closed
// administrative event set.
func IsAdministrativeAuditEvent(name string) bool { return administrativeAuditEvents[name] }

// validAuditCode reports whether s is a bounded lowercase stable code.
func validAuditCode(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validAuditRule(s string) bool {
	switch s {
	case "", "allowlist", "default_allowlist":
		return true
	}
	return validAuditCode(s)
}

func validAuditDecision(d string) bool {
	switch d {
	case "", AuditDecisionAuthorized, AuditDecisionAccepted, AuditDecisionDenied,
		AuditDecisionRejected, AuditDecisionRateLimited, AuditDecisionUnavailable,
		AuditDecisionSuccess, AuditDecisionFailure:
		return true
	}
	return false
}

func validAuditDigest(s string, hexLen int) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+hexLen || !strings.HasPrefix(s, prefix) {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validAuditFieldName(s string) bool {
	if len(s) == 0 || len(s) > 96 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '[' || c == ']' || c == '-':
		default:
			return false
		}
	}
	return true
}

// SanitizeAuditEvent clears every field that is not in the closed schema or
// whose value does not match its bounded safe form. A secret pasted into a
//
//	bounded identifier or reason field is therefore dropped before persistence.
//
// The returned copy is safe to hand to any AuditHook or durable stream.
func SanitizeAuditEvent(event AuditEvent) AuditEvent {
	ev := event
	ev.Side = "gateway"
	if !knownAuditEvents[ev.Event] {
		ev.Event = ""
	}
	if t, ok := timestamp(ev.EventTime); !ok || t.IsZero() {
		ev.EventTime = ""
	}
	if ids.ValidateUUIDv7(ev.EventID) != nil || strings.ToLower(ev.EventID) != ev.EventID {
		ev.EventID = ""
	}
	if !validGatewayID(ev.GatewayID) {
		ev.GatewayID = ""
	}
	if !validBoundedASCII(ev.GatewayRequestID, 64) {
		ev.GatewayRequestID = ""
	}
	if !validAuditDecision(ev.Decision) {
		ev.Decision = ""
	}
	for _, p := range []*string{&ev.Outcome, &ev.State, &ev.Reason, &ev.ErrorCode, &ev.Rule,
		&ev.ReplayOutcome, &ev.IdempotencyOutcome} {
		if !validAuditCode(*p) {
			*p = ""
		}
	}
	if !validAuditRule(ev.Rule) {
		ev.Rule = ""
	}
	if !validAuditFieldName(ev.Field) {
		ev.Field = ""
	}
	if ev.HTTPStatus < 0 || ev.HTTPStatus > 599 {
		ev.HTTPStatus = 0
	}
	if !validCallerPrincipal(ev.CallerPrincipal) {
		ev.CallerPrincipal = ""
	}
	if !validGatewayID(ev.CallerKeyID) {
		ev.CallerKeyID = ""
	}
	if ev.SourceAddress != "" {
		if ip, err := netip.ParseAddr(ev.SourceAddress); err != nil || ip.Zone() != "" {
			ev.SourceAddress = ""
		} else {
			ev.SourceAddress = ip.Unmap().String()
		}
	}
	switch ev.Method {
	case "POST", "GET", "OPTIONS":
	default:
		ev.Method = ""
	}
	switch ev.Route {
	case GatewayRPCPath, GatewayCardPath:
	default:
		ev.Route = ""
	}
	if ev.Operation != GatewayOperationSend {
		ev.Operation = ""
	}
	if !identity.ValidNodeID(ev.DestinationNode) {
		ev.DestinationNode = ""
	}
	if !agenttok.ValidAgent(ev.DestinationAgent) || ev.DestinationAgent == agenttok.OperatorAgent {
		ev.DestinationAgent = ""
	}
	if ev.Kind != GatewayMessageKind {
		ev.Kind = ""
	}
	if ev.ContentType != GatewayTextContentType {
		ev.ContentType = ""
	}
	if ev.PayloadBytes < 0 || ev.PayloadBytes > MaxTextBytes {
		ev.PayloadBytes = 0
	}
	if t, ok := timestamp(ev.Deadline); !ok || t.IsZero() {
		ev.Deadline = ""
	}
	if !validAuditDigest(ev.JSONRPCIDDigest, 32) {
		ev.JSONRPCIDDigest = ""
	}
	if ev.RegistryRevision >= 1<<53 {
		ev.RegistryRevision = 0
	}
	if ev.ConfigRevision >= 1<<53 {
		ev.ConfigRevision = 0
	}
	if ev.RevocationSequence >= 1<<53 {
		ev.RevocationSequence = 0
	}
	if !validBoundedASCII(ev.NativeMessageID, 128) {
		ev.NativeMessageID = ""
	}
	if ev.Count >= 1<<53 {
		ev.Count = 0
	}
	if t, ok := timestamp(ev.FirstEventTime); !ok || t.IsZero() {
		ev.FirstEventTime = ""
	}
	if t, ok := timestamp(ev.LastEventTime); !ok || t.IsZero() {
		ev.LastEventTime = ""
	}
	// Integrity metadata is owned by the durable stream, never by callers.
	ev.Sequence = 0
	ev.PrevDigest = ""
	ev.Integrity = ""
	return ev
}

// ValidateAuditEvent checks that an already-sanitized event is a complete
// member of the closed audit schema. It never returns or echoes field values.
func ValidateAuditEvent(event AuditEvent) error {
	if !knownAuditEvents[event.Event] || event.Side != "gateway" {
		return errors.New("gateway audit event is not in the closed schema")
	}
	if _, ok := timestamp(event.EventTime); !ok {
		return errors.New("gateway audit event has no valid event time")
	}
	if ids.ValidateUUIDv7(event.EventID) != nil || strings.ToLower(event.EventID) != event.EventID {
		return errors.New("gateway audit event has no valid event id")
	}
	base := event
	base.Sequence, base.PrevDigest, base.Integrity = 0, "", ""
	clean := SanitizeAuditEvent(base)
	if clean != base {
		return errors.New("gateway audit event carries a field outside the closed redacted schema")
	}
	return nil
}

// ConfigRevision returns a stable, nonzero revision for a gateway
// configuration. It hashes the configuration block without exposing any of its
// values and is recorded in decision and administrative audit events.
func ConfigRevision(cfg config.PublicGatewayConfig) uint64 {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return 1
	}
	sum := sha256.Sum256(append([]byte("a2a-public-gateway-config-v1\n"), raw...))
	rev := binary.BigEndian.Uint64(sum[:8]) & ((1 << 53) - 1)
	if rev == 0 {
		rev = 1
	}
	return rev
}
