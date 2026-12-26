package publicgateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
)

var (
	// ErrSubmissionConflict means the native path refused or conflicted with an
	// idempotent row. The gateway maps it to a sanitized conflict response.
	ErrSubmissionConflict = errors.New("gateway submission conflict")
	// ErrSubmissionUnavailable means the native outbox or a dependency could
	// not accept the submission now. The gateway maps it to a sanitized
	// unavailable response.
	ErrSubmissionUnavailable = errors.New("gateway submission unavailable")
)

// Submission is the narrow, fully authorized text-send capability passed to a
// native outbox adapter. It has no attachment, broadcast, delegation, reply,
// correlation, data-class, long-text, mailbox, credential, roster or
// management field. Its unexported marker means only SubmissionCapability can
// construct a verified value, so an adapter in another package cannot be
// induced to accept an arbitrary caller-built struct.
type Submission struct {
	CallerPrincipal  string
	CallerKeyID      string
	GatewayAgent     string
	Destination      Destination
	Kind             string
	ContentType      string
	Text             string
	PayloadBytes     int
	ContextID        string
	HasContextID     bool
	MessageID        string
	IdempotencyKey   string
	Deadline         time.Time
	DeadlineSeconds  int64
	ValidatedAt      time.Time
	RegistryRevision uint64
	verified         bool
}

func (s Submission) Verified() bool    { return s.verified }
func (s Submission) FromAgent() string { return s.GatewayAgent }

// SubmissionResult is the only value returned by the native outbox adapter:
// the native message identifier. State detail stays in the native layer.
type SubmissionResult struct {
	NativeMessageID string
}

// SubmissionSink is the narrow internal submission capability. A later slice
// wires its single Submit method to the real outbox and daemon signing path,
// using the dedicated gateway agent identity and these validated fields only.
// It exposes no read, mailbox, credential, roster or control operation.
type SubmissionSink interface {
	Submit(ctx context.Context, submission Submission) (SubmissionResult, error)
}

// SubmissionCapability revalidates an authorization decision against the
// dedicated gateway identity, accepted roster and closed text-send contract
// before calling the narrow sink. Every refusal is side-effect free and
// sanitized.
type SubmissionCapability struct {
	cfg      config.PublicGatewayConfig
	limits   config.PublicGatewayLimitsConfig
	identity *GatewayIdentity
	roster   RosterView
	source   CallerSource
	sink     SubmissionSink
	now      func() time.Time
	mu       sync.Mutex
	lastNow  time.Time
}

func NewSubmissionCapability(cfg config.PublicGatewayConfig, gatewayIdentity *GatewayIdentity, roster RosterView, source CallerSource, sink SubmissionSink, now func() time.Time) (*SubmissionCapability, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) ||
		!agenttok.ValidAgent(cfg.GatewayAgent) || cfg.GatewayAgent == agenttok.OperatorAgent ||
		gatewayIdentity == nil || roster == nil || source == nil || sink == nil {
		return nil, errors.New("public gateway submission configuration is invalid")
	}
	c := &SubmissionCapability{
		cfg:      cfg,
		limits:   effectiveLimits(cfg.Limits),
		identity: gatewayIdentity,
		roster:   roster,
		source:   source,
		sink:     sink,
		now:      clockOrDefault(now),
	}
	if !c.identityValid() {
		return nil, ErrGatewayIdentity
	}
	return c, nil
}

func (c *SubmissionCapability) identityValid() bool {
	if c == nil || c.identity == nil || c.roster == nil {
		return false
	}
	local := c.roster.LocalNodeID()
	if !identity.ValidNodeID(local) || !agenttok.ValidAgent(c.cfg.GatewayAgent) ||
		c.cfg.GatewayAgent == agenttok.OperatorAgent || !c.roster.HasAgent(local, c.cfg.GatewayAgent) ||
		c.identity.NodeID() != local || c.identity.Agent() != c.cfg.GatewayAgent {
		return false
	}
	pub := c.identity.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	if pinned, ok := c.roster.AgentKey(local, c.cfg.GatewayAgent); ok {
		pinnedPub, err := identity.ParseSignKey(pinned)
		if err != nil || !bytes.Equal(pinnedPub, pub) {
			return false
		}
	}
	return true
}

// trustedNow fails closed on a clock rollback or a zero time value.
func (c *SubmissionCapability) trustedNow() (time.Time, bool) {
	now := c.now()
	if now.IsZero() {
		return time.Time{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastNow.IsZero() && now.Before(c.lastNow) {
		return time.Time{}, false
	}
	c.lastNow = now
	return now, true
}

func (c *SubmissionCapability) destinationValid(dest Destination) bool {
	if c == nil || c.roster == nil {
		return false
	}
	local := c.roster.LocalNodeID()
	return dest.valid() && dest.Agent != agenttok.OperatorAgent && dest.Node != local &&
		c.roster.HasNode(dest.Node) &&
		(dest.Agent == "" || c.roster.HasAgent(dest.Node, dest.Agent))
}

// Submit validates the decision and invokes the sink exactly once. Any failure
// before the sink call, including a forged or expired decision, performs no
// native submission. A sink error is mapped to a fixed sanitized category and
// its internal text is discarded.
func (c *SubmissionCapability) Submit(ctx context.Context, decision *AuthorizationDecision) (SubmissionResult, *APIError) {
	if c == nil || !c.identityValid() {
		return SubmissionResult{}, errUnavailable("gateway_identity_invalid")
	}
	if decision == nil || !decision.authorized {
		return SubmissionResult{}, errForbidden("authorization_required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return SubmissionResult{}, errUnavailable("request_cancelled")
	}
	if !validCallerPrincipal(decision.CallerPrincipal) || !validGatewayID(decision.CallerKeyID) ||
		decision.RegistryRevision == 0 {
		return SubmissionResult{}, errForbidden("authorization_required")
	}
	if decision.GatewayAgent != c.cfg.GatewayAgent || decision.GatewayAgent == agenttok.OperatorAgent ||
		!agenttok.ValidAgent(decision.GatewayAgent) || decision.GatewayAgent != c.identity.Agent() {
		return SubmissionResult{}, errForbidden("gateway_identity_mismatch")
	}
	if !c.destinationValid(decision.Destination) {
		return SubmissionResult{}, errForbidden("destination_denied")
	}
	if decision.Operation != GatewayOperationSend || decision.Kind != GatewayMessageKind ||
		decision.ContentType != GatewayTextContentType {
		return SubmissionResult{}, errForbidden("operation_denied")
	}
	if decision.Text == "" || hasDisallowedControl(decision.Text) || len(decision.Text) != decision.PayloadBytes {
		return SubmissionResult{}, errInvalidRequest("invalid_text")
	}
	if len(decision.Text) > c.limits.MaxTextBytes {
		return SubmissionResult{}, errPayloadTooLarge("text_too_large")
	}
	if decision.HasContextID {
		maxContext := c.limits.MaxContextIDBytes
		if maxContext > MaxContextIDBytes {
			maxContext = MaxContextIDBytes
		}
		if !validBoundedASCII(decision.ContextID, maxContext) {
			return SubmissionResult{}, errInvalidRequest("invalid_context_id")
		}
	} else if decision.ContextID != "" {
		return SubmissionResult{}, errInvalidRequest("invalid_context_id")
	}
	if decision.MessageID != "" {
		if !validMessageID(decision.MessageID) ||
			decision.IdempotencyKey != DeriveIdempotencyKey(c.cfg.GatewayID, decision.CallerPrincipal, decision.MessageID) {
			return SubmissionResult{}, errInvalidRequest("invalid_idempotency_key")
		}
	} else if decision.IdempotencyKey != "" {
		return SubmissionResult{}, errInvalidRequest("invalid_idempotency_key")
	}
	if decision.ValidatedAt.IsZero() || decision.Deadline.IsZero() || decision.DeadlineSeconds < GatewayMinDeadlineSeconds ||
		decision.DeadlineSeconds > int64(c.limits.MaxDeadlineSeconds) || !decision.Deadline.After(decision.ValidatedAt) {
		return SubmissionResult{}, errInvalidRequest("invalid_deadline")
	}
	if int64(decision.Deadline.Sub(decision.ValidatedAt)/time.Second) != decision.DeadlineSeconds ||
		decision.Deadline.Before(decision.ValidatedAt.Add(time.Duration(decision.DeadlineSeconds)*time.Second)) {
		return SubmissionResult{}, errInvalidRequest("invalid_deadline")
	}
	now, ok := c.trustedNow()
	if !ok {
		return SubmissionResult{}, errUnavailable("clock_untrusted")
	}
	if now.Before(decision.ValidatedAt) {
		return SubmissionResult{}, errInvalidRequest("invalid_deadline")
	}
	fresh, err := c.source.ActiveCaller(decision.CallerKeyID, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized):
			return SubmissionResult{}, errUnauthorized("caller_inactive")
		case errors.Is(err, ErrRegistryUnavailable):
			return SubmissionResult{}, errUnavailable("registry_unavailable")
		default:
			return SubmissionResult{}, errUnavailable("registry_unavailable")
		}
	}
	if fresh.KeyID != decision.CallerKeyID || fresh.Principal != decision.CallerPrincipal ||
		!validCallerPrincipal(fresh.Principal) {
		return SubmissionResult{}, errUnauthorized("caller_inactive")
	}
	if fresh.GatewayAgent != c.cfg.GatewayAgent || fresh.GatewayAgent != decision.GatewayAgent ||
		fresh.GatewayAgent == agenttok.OperatorAgent || !agenttok.ValidAgent(fresh.GatewayAgent) {
		return SubmissionResult{}, errForbidden("gateway_identity_mismatch")
	}
	if fresh.Revision < decision.RegistryRevision {
		return SubmissionResult{}, errUnavailable("registry_inconsistent")
	}
	if !fresh.Limits.valid(c.limits) {
		return SubmissionResult{}, errUnavailable("caller_limits_invalid")
	}
	switch decision.Rule {
	case "allowlist":
	case "default_allowlist":
		if fresh.DefaultDestination == nil || *fresh.DefaultDestination != decision.Destination {
			return SubmissionResult{}, errForbidden("destination_denied")
		}
	default:
		return SubmissionResult{}, errForbidden("destination_denied")
	}
	if !containsDestination(fresh.AllowedDestinations, decision.Destination) {
		return SubmissionResult{}, errForbidden("destination_denied")
	}
	maxText := c.limits.MaxTextBytes
	if fresh.Limits.MaxTextBytes < maxText {
		maxText = fresh.Limits.MaxTextBytes
	}
	if len(decision.Text) > maxText {
		return SubmissionResult{}, errPayloadTooLarge("text_too_large")
	}
	maxDeadline := c.limits.MaxDeadlineSeconds
	if fresh.Limits.MaxDeadlineSeconds < maxDeadline {
		maxDeadline = fresh.Limits.MaxDeadlineSeconds
	}
	if maxDeadline < GatewayMinDeadlineSeconds {
		return SubmissionResult{}, errUnavailable("limits_invalid")
	}
	remaining := decision.Deadline.Sub(now)
	if remaining < time.Duration(GatewayMinDeadlineSeconds)*time.Second {
		return SubmissionResult{}, errInvalidRequest("invalid_deadline")
	}
	deadlineSeconds := int64(remaining / time.Second)
	if deadlineSeconds < GatewayMinDeadlineSeconds || deadlineSeconds > decision.DeadlineSeconds ||
		deadlineSeconds > int64(maxDeadline) {
		return SubmissionResult{}, errInvalidRequest("invalid_deadline")
	}
	submission := Submission{
		CallerPrincipal:  decision.CallerPrincipal,
		CallerKeyID:      decision.CallerKeyID,
		GatewayAgent:     decision.GatewayAgent,
		Destination:      decision.Destination,
		Kind:             decision.Kind,
		ContentType:      decision.ContentType,
		Text:             decision.Text,
		PayloadBytes:     decision.PayloadBytes,
		ContextID:        decision.ContextID,
		HasContextID:     decision.HasContextID,
		MessageID:        decision.MessageID,
		IdempotencyKey:   decision.IdempotencyKey,
		Deadline:         decision.Deadline,
		DeadlineSeconds:  deadlineSeconds,
		ValidatedAt:      decision.ValidatedAt,
		RegistryRevision: decision.RegistryRevision,
		verified:         true,
	}
	// Re-check the roster placement and gateway key pin once more immediately
	// before the side-effecting sink call; the policy source or a concurrent
	// roster update may have changed them during revalidation.
	if !c.identityValid() {
		return SubmissionResult{}, errUnavailable("gateway_identity_invalid")
	}
	if !c.destinationValid(decision.Destination) {
		return SubmissionResult{}, errForbidden("destination_denied")
	}
	if ctx.Err() != nil {
		return SubmissionResult{}, errUnavailable("request_cancelled")
	}
	result, err := c.sink.Submit(ctx, submission)
	if err != nil {
		switch {
		case ctx.Err() != nil || errors.Is(err, ErrSubmissionUnavailable) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			return SubmissionResult{}, errUnavailable("native_unavailable")
		case errors.Is(err, ErrSubmissionConflict):
			return SubmissionResult{}, errConflict("native_conflict")
		default:
			return SubmissionResult{}, errConflict("native_refused")
		}
	}
	if len(result.NativeMessageID) == 0 || len(result.NativeMessageID) > 128 ||
		!validBoundedASCII(result.NativeMessageID, 128) || strings.ContainsAny(result.NativeMessageID, "\r\n") {
		return SubmissionResult{}, errUnavailable("invalid_native_result")
	}
	return result, nil
}
