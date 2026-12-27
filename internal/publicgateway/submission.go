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
	// ErrPendingQuota means a new native row could not be created because the
	// caller's pending-quota budget was exhausted at creation time. It maps to
	// the sanitized pending-quota rate limit.
	ErrPendingQuota = errors.New("gateway pending quota exhausted")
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

// SubmissionDisposition reports whether the native adapter created a new row,
// reused an existing idempotent row, or detected a conflict.
type SubmissionDisposition string

const (
	SubmissionDispositionCreated  SubmissionDisposition = "created"
	SubmissionDispositionReused   SubmissionDisposition = "reused"
	SubmissionDispositionConflict SubmissionDisposition = "conflict"
)

// SubmissionResult is the only value returned by the native outbox adapter:
// the native message identifier and whether the row was newly created or
// reused by idempotency resolution. State detail stays in the native layer.
type SubmissionResult struct {
	NativeMessageID string
	// QueueReservationID identifies the gateway queue-share slot held by the
	// accepted native submission. The native completion path releases it with
	// SubmissionCapability.ReleaseQueueReservation when the row is terminal.
	QueueReservationID string
	// Disposition reports created, reused or conflict. The zero value is
	// treated as created for adapters written before this field existed.
	Disposition SubmissionDisposition
	// Reused is a convenience marker equivalent to Disposition == reused.
	Reused bool
	// Existing is an alias marker equivalent to Disposition == reused.
	Existing bool
	// Created is set on newly created rows. The zero value with no other
	// marker is also treated as created for compatibility.
	Created bool
	// Conflict is a convenience marker equivalent to Disposition == conflict.
	Conflict bool
}

func (r SubmissionResult) effectiveDisposition() (SubmissionDisposition, bool) {
	if r.Disposition != "" {
		switch r.Disposition {
		case SubmissionDispositionCreated, SubmissionDispositionReused, SubmissionDispositionConflict:
			return r.Disposition, true
		default:
			return "", false
		}
	}
	if r.Conflict {
		return SubmissionDispositionConflict, true
	}
	if r.Reused || r.Existing {
		return SubmissionDispositionReused, true
	}
	return SubmissionDispositionCreated, true
}

// ReusedRow reports whether the native adapter resolved the submission to an
// existing idempotent row rather than creating a new row.
func (r SubmissionResult) ReusedRow() bool {
	d, ok := r.effectiveDisposition()
	return ok && d == SubmissionDispositionReused
}

// SubmissionSink is the narrow internal submission capability. A later slice
// wires its single Submit method to the real outbox and daemon signing path,
// using the dedicated gateway agent identity and these validated fields only.
// It exposes no read, mailbox, credential, roster or control operation.
type SubmissionSink interface {
	Submit(ctx context.Context, submission Submission) (SubmissionResult, error)
}

// SubmissionPreflighter is an optional sink capability that classifies a
// submission without side effects. A sink that implements it lets the
// capability skip reserving queue capacity for an idempotent retry that will
// reuse an existing native row, even when the gateway share is currently full.
type SubmissionPreflighter interface {
	PreflightSubmission(ctx context.Context, submission Submission) (SubmissionDisposition, error)
}

type queueSubmissionContext struct {
	token   string
	gateway bool
}

type queueReservationContextKey struct{}

type pendingReservationContextKey struct{}

type pendingChargeContextKey struct{}

func withPendingReservation(ctx context.Context, r *PendingReservation) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, pendingReservationContextKey{}, r)
}

func withPendingCharge(ctx context.Context, fn func() *APIError) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, pendingChargeContextKey{}, fn)
}

func ensurePendingCharged(ctx context.Context) *APIError {
	if ctx == nil {
		return nil
	}
	if fn, ok := ctx.Value(pendingChargeContextKey{}).(func() *APIError); ok && fn != nil {
		return fn()
	}
	return nil
}

// PendingReservationFromContext returns the pending-quota reservation handle
// carried on a gateway submission sink context. Native adapters associate it
// with the accepted row's message ID and release it from the store terminal
// hook alongside the queue reservation.
func PendingReservationFromContext(ctx context.Context) *PendingReservation {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(pendingReservationContextKey{}).(*PendingReservation)
	return r
}

// QueueReservationToken returns the queue reservation token carried on the
// narrow sink context for a submission whose slot was already reserved by
// SubmissionCapability. Native adapters that share this controller register
// the token against the created row and release it on terminal state instead
// of reserving a second slot.
func QueueReservationToken(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(queueReservationContextKey{}).(queueSubmissionContext); ok {
		return v.token
	}
	return ""
}

// IsGatewaySubmission reports whether a sink call belongs to the gateway
// class. Native paths use this to reserve from the gateway share when a
// preflight classified the row as new and no slot was pre-reserved.
func IsGatewaySubmission(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(queueReservationContextKey{}).(queueSubmissionContext)
	return ok && v.gateway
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
	queue    *QueueAdmission
	now      func() time.Time
	mu       sync.Mutex
	lastNow  time.Time
}

func NewSubmissionCapability(cfg config.PublicGatewayConfig, gatewayIdentity *GatewayIdentity, roster RosterView, source CallerSource, sink SubmissionSink, now func() time.Time) (*SubmissionCapability, error) {
	limits := effectiveLimits(cfg.Limits)
	// Standalone helper for adapters without a native queue: production
	// wiring uses NewSubmissionCapabilityWithQueue with the native outbox
	// controller and its real total capacity.
	queue, err := NewQueueAdmission(256, limits.GatewayQueueSharePercent)
	if err != nil {
		return nil, errors.New("public gateway submission configuration is invalid")
	}
	return NewSubmissionCapabilityWithQueue(cfg, gatewayIdentity, roster, source, sink, queue, now)
}

// NewSubmissionCapabilityWithQueue is NewSubmissionCapability with an explicit
// queue admission controller, so the final listener can bind the gateway share
// to the native outbox's real total capacity.
func NewSubmissionCapabilityWithQueue(cfg config.PublicGatewayConfig, gatewayIdentity *GatewayIdentity, roster RosterView, source CallerSource, sink SubmissionSink, queue *QueueAdmission, now func() time.Time) (*SubmissionCapability, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) ||
		!agenttok.ValidAgent(cfg.GatewayAgent) || cfg.GatewayAgent == agenttok.OperatorAgent ||
		gatewayIdentity == nil || roster == nil || source == nil || sink == nil || queue == nil {
		return nil, errors.New("public gateway submission configuration is invalid")
	}
	c := &SubmissionCapability{
		cfg:      cfg,
		limits:   effectiveLimits(cfg.Limits),
		identity: gatewayIdentity,
		roster:   roster,
		source:   source,
		sink:     sink,
		queue:    queue,
		now:      clockOrDefault(now),
	}
	if !c.identityValid() {
		return nil, ErrGatewayIdentity
	}
	queue.bindConfig(cfg)
	return c, nil
}

// QueueAdmission returns the queue-share controller used by this capability.
func (c *SubmissionCapability) QueueAdmission() *QueueAdmission {
	if c == nil {
		return nil
	}
	return c.queue
}

// SetObservability attaches shared metrics and an administrative audit hook
// to the queue-share controller.
func (c *SubmissionCapability) SetObservability(metrics *Metrics, audit AuditHook, now func() time.Time) {
	if c == nil || c.queue == nil {
		return
	}
	c.queue.SetObservability(metrics, audit, now)
}

// ReleaseQueueReservation releases one gateway queue-share slot by the token
// returned in SubmissionResult.QueueReservationID.
func (c *SubmissionCapability) ReleaseQueueReservation(token string) bool {
	if c == nil || c.queue == nil {
		return false
	}
	return c.queue.ReleaseToken(token)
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

func (c *SubmissionCapability) prepareSubmission(ctx context.Context, decision *AuthorizationDecision) (Submission, *APIError) {
	if c == nil || !c.identityValid() {
		return Submission{}, errUnavailable("gateway_identity_invalid")
	}
	if decision == nil || !decision.authorized {
		return Submission{}, errForbidden("authorization_required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return Submission{}, errUnavailable("request_cancelled")
	}
	if !validCallerPrincipal(decision.CallerPrincipal) || !validGatewayID(decision.CallerKeyID) ||
		decision.RegistryRevision == 0 {
		return Submission{}, errForbidden("authorization_required")
	}
	if decision.GatewayAgent != c.cfg.GatewayAgent || decision.GatewayAgent == agenttok.OperatorAgent ||
		!agenttok.ValidAgent(decision.GatewayAgent) || decision.GatewayAgent != c.identity.Agent() {
		return Submission{}, errForbidden("gateway_identity_mismatch")
	}
	if !c.destinationValid(decision.Destination) {
		return Submission{}, errForbidden("destination_denied")
	}
	if decision.Operation != GatewayOperationSend || decision.Kind != GatewayMessageKind ||
		decision.ContentType != GatewayTextContentType {
		return Submission{}, errForbidden("operation_denied")
	}
	if decision.Text == "" || hasDisallowedControl(decision.Text) || len(decision.Text) != decision.PayloadBytes {
		return Submission{}, errInvalidRequest("invalid_text")
	}
	if len(decision.Text) > c.limits.MaxTextBytes {
		return Submission{}, errPayloadTooLarge("text_too_large")
	}
	if decision.HasContextID {
		maxContext := c.limits.MaxContextIDBytes
		if maxContext > MaxContextIDBytes {
			maxContext = MaxContextIDBytes
		}
		if !validBoundedASCII(decision.ContextID, maxContext) {
			return Submission{}, errInvalidRequest("invalid_context_id")
		}
	} else if decision.ContextID != "" {
		return Submission{}, errInvalidRequest("invalid_context_id")
	}
	if decision.MessageID != "" {
		if !validMessageID(decision.MessageID) ||
			decision.IdempotencyKey != DeriveIdempotencyKey(c.cfg.GatewayID, decision.CallerPrincipal, decision.MessageID) {
			return Submission{}, errInvalidRequest("invalid_idempotency_key")
		}
	} else if decision.IdempotencyKey != "" {
		return Submission{}, errInvalidRequest("invalid_idempotency_key")
	}
	if decision.ValidatedAt.IsZero() || decision.Deadline.IsZero() || decision.DeadlineSeconds < GatewayMinDeadlineSeconds ||
		decision.DeadlineSeconds > int64(c.limits.MaxDeadlineSeconds) || !decision.Deadline.After(decision.ValidatedAt) {
		return Submission{}, errInvalidRequest("invalid_deadline")
	}
	if int64(decision.Deadline.Sub(decision.ValidatedAt)/time.Second) != decision.DeadlineSeconds ||
		decision.Deadline.Before(decision.ValidatedAt.Add(time.Duration(decision.DeadlineSeconds)*time.Second)) {
		return Submission{}, errInvalidRequest("invalid_deadline")
	}
	now, ok := c.trustedNow()
	if !ok {
		return Submission{}, errUnavailable("clock_untrusted")
	}
	if now.Before(decision.ValidatedAt) {
		return Submission{}, errInvalidRequest("invalid_deadline")
	}
	fresh, err := c.source.ActiveCaller(decision.CallerKeyID, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized):
			return Submission{}, errUnauthorized("caller_inactive")
		case errors.Is(err, ErrRegistryUnavailable):
			return Submission{}, errUnavailable("registry_unavailable")
		default:
			return Submission{}, errUnavailable("registry_unavailable")
		}
	}
	if fresh.KeyID != decision.CallerKeyID || fresh.Principal != decision.CallerPrincipal ||
		!validCallerPrincipal(fresh.Principal) {
		return Submission{}, errUnauthorized("caller_inactive")
	}
	if fresh.GatewayAgent != c.cfg.GatewayAgent || fresh.GatewayAgent != decision.GatewayAgent ||
		fresh.GatewayAgent == agenttok.OperatorAgent || !agenttok.ValidAgent(fresh.GatewayAgent) {
		return Submission{}, errForbidden("gateway_identity_mismatch")
	}
	if fresh.Revision < decision.RegistryRevision {
		return Submission{}, errUnavailable("registry_inconsistent")
	}
	if !fresh.Limits.valid(c.limits) {
		return Submission{}, errUnavailable("caller_limits_invalid")
	}
	switch decision.Rule {
	case "allowlist":
	case "default_allowlist":
		if fresh.DefaultDestination == nil || *fresh.DefaultDestination != decision.Destination {
			return Submission{}, errForbidden("destination_denied")
		}
	default:
		return Submission{}, errForbidden("destination_denied")
	}
	if !containsDestination(fresh.AllowedDestinations, decision.Destination) {
		return Submission{}, errForbidden("destination_denied")
	}
	maxText := c.limits.MaxTextBytes
	if fresh.Limits.MaxTextBytes < maxText {
		maxText = fresh.Limits.MaxTextBytes
	}
	if len(decision.Text) > maxText {
		return Submission{}, errPayloadTooLarge("text_too_large")
	}
	maxDeadline := c.limits.MaxDeadlineSeconds
	if fresh.Limits.MaxDeadlineSeconds < maxDeadline {
		maxDeadline = fresh.Limits.MaxDeadlineSeconds
	}
	if maxDeadline < GatewayMinDeadlineSeconds {
		return Submission{}, errUnavailable("limits_invalid")
	}
	remaining := decision.Deadline.Sub(now)
	if remaining < time.Duration(GatewayMinDeadlineSeconds)*time.Second {
		return Submission{}, errInvalidRequest("invalid_deadline")
	}
	deadlineSeconds := int64(remaining / time.Second)
	if deadlineSeconds < GatewayMinDeadlineSeconds || deadlineSeconds > decision.DeadlineSeconds ||
		deadlineSeconds > int64(maxDeadline) {
		return Submission{}, errInvalidRequest("invalid_deadline")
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
		return Submission{}, errUnavailable("gateway_identity_invalid")
	}
	if !c.destinationValid(decision.Destination) {
		return Submission{}, errForbidden("destination_denied")
	}
	if ctx.Err() != nil {
		return Submission{}, errUnavailable("request_cancelled")
	}
	return submission, nil
}

func (c *SubmissionCapability) classifySinkPreflight(ctx context.Context, submission Submission) (SubmissionDisposition, *APIError) {
	preflight := SubmissionDispositionCreated
	if pf, ok := c.sink.(SubmissionPreflighter); ok {
		d, perr := pf.PreflightSubmission(ctx, submission)
		if perr != nil {
			if errors.Is(perr, ErrSubmissionConflict) {
				return "", errConflict("native_conflict")
			}
			return "", errUnavailable("native_unavailable")
		}
		switch d {
		case SubmissionDispositionCreated, SubmissionDispositionReused:
			preflight = d
		case SubmissionDispositionConflict:
			return "", errConflict("native_conflict")
		default:
			return "", errUnavailable("invalid_native_result")
		}
	}
	return preflight, nil
}

// Preflight validates a decision and asks the sink to classify an idempotent
// retry without side effects. The processor uses it to decide whether a new
// pending-quota reservation must be charged before the authorization audit.
func (c *SubmissionCapability) Preflight(ctx context.Context, decision *AuthorizationDecision) (SubmissionDisposition, *APIError) {
	if ctx == nil {
		ctx = context.Background()
	}
	submission, apiErr := c.prepareSubmission(ctx, decision)
	if apiErr != nil {
		return "", apiErr
	}
	return c.classifySinkPreflight(ctx, submission)
}

// Submit validates the decision and invokes the sink exactly once. Any failure
// before the sink call, including a forged or expired decision, performs no
// native submission. A sink error is mapped to a fixed sanitized category and
// its internal text is discarded.
func (c *SubmissionCapability) Submit(ctx context.Context, decision *AuthorizationDecision) (SubmissionResult, *APIError) {
	if ctx == nil {
		ctx = context.Background()
	}
	submission, apiErr := c.prepareSubmission(ctx, decision)
	if apiErr != nil {
		return SubmissionResult{}, apiErr
	}
	preflight, apiErr := c.classifySinkPreflight(ctx, submission)
	if apiErr != nil {
		return SubmissionResult{}, apiErr
	}
	// Reserve the gateway share of native queue capacity before the
	// side-effecting sink call, except for an idempotent retry preflight
	// already classified as reusing an existing row. The gateway can never
	// consume capacity reserved for direct/local sends.
	var reservation *QueueReservation
	if preflight != SubmissionDispositionReused {
		if apiErr := ensurePendingCharged(ctx); apiErr != nil {
			return SubmissionResult{}, apiErr
		}
		var ok bool
		reservation, ok = c.queue.ReserveGateway()
		if !ok {
			return SubmissionResult{}, errRateLimited("gateway_queue_full", 1)
		}
		if ctx.Err() != nil {
			reservation.Release()
			return SubmissionResult{}, errUnavailable("request_cancelled")
		}
	}
	token := ""
	if reservation != nil {
		token = reservation.Token()
	}
	sinkCtx := context.WithValue(ctx, queueReservationContextKey{}, queueSubmissionContext{token: token, gateway: true})
	result, err := c.sink.Submit(sinkCtx, submission)
	if err != nil {
		if reservation != nil {
			reservation.Release()
		}
		switch {
		case ctx.Err() != nil || errors.Is(err, ErrSubmissionUnavailable) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			return SubmissionResult{}, errUnavailable("native_unavailable")
		case errors.Is(err, ErrPendingQuota):
			return SubmissionResult{}, errRateLimited("pending_quota_exceeded", 1)
		case errors.Is(err, ErrSubmissionConflict):
			return SubmissionResult{}, errConflict("native_conflict")
		default:
			return SubmissionResult{}, errConflict("native_refused")
		}
	}
	if len(result.NativeMessageID) == 0 || len(result.NativeMessageID) > 128 ||
		!validBoundedASCII(result.NativeMessageID, 128) || strings.ContainsAny(result.NativeMessageID, "\r\n") {
		if reservation != nil {
			reservation.Release()
		}
		return SubmissionResult{}, errUnavailable("invalid_native_result")
	}
	disposition, ok := result.effectiveDisposition()
	if !ok {
		if reservation != nil {
			reservation.Release()
		}
		return SubmissionResult{}, errUnavailable("invalid_native_result")
	}
	switch disposition {
	case SubmissionDispositionConflict:
		if reservation != nil {
			reservation.Release()
		}
		return SubmissionResult{}, errConflict("native_conflict")
	case SubmissionDispositionReused:
		// An idempotent retry reuses an existing native row. The new queue
		// reservation is released immediately and no new quota is committed.
		if reservation != nil {
			reservation.Release()
		}
		result.QueueReservationID = ""
		result.Reused = true
		result.Existing = true
		result.Created = false
		if result.Disposition == "" {
			result.Disposition = SubmissionDispositionReused
		}
		return result, nil
	}
	if preflight == SubmissionDispositionReused {
		// A preflight said reused but the sink created a row. Charge the
		// pending quota before accepting the late creation, releasing any late
		// queue reservation if the budget is full.
		if apiErr := ensurePendingCharged(ctx); apiErr != nil {
			if reservation != nil {
				reservation.Release()
			}
			if result.QueueReservationID != "" {
				c.queue.ReleaseToken(result.QueueReservationID)
			}
			return SubmissionResult{}, apiErr
		}
	}
	if reservation != nil {
		result.QueueReservationID = reservation.Token()
	} else if result.QueueReservationID == "" {
		// A preflight said reused but the sink created a row. Reserve now so a
		// concurrent creation cannot bypass the gateway queue share.
		late, ok := c.queue.ReserveGateway()
		if !ok {
			return SubmissionResult{}, errRateLimited("gateway_queue_full", 1)
		}
		result.QueueReservationID = late.Token()
	}
	result.Created = true
	result.Reused = false
	result.Existing = false
	return result, nil
}
