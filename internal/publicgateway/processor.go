package publicgateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

// ProcessResult summarizes the sanitized outcome of one authenticated request
// for tests and metrics. It contains no payload, credential or native error
// text.
type ProcessResult struct {
	Status           int
	Success          bool
	ErrorCode        string
	Reason           string
	NativeMessageID  string
	GatewayRequestID string
	// PendingReservationID is the pending-quota reservation held for an
	// accepted native row. Release it with ReleasePendingReservation when the
	// row reaches a terminal state; rejected requests hold none.
	PendingReservationID string
	// QueueReservationID is the gateway queue-share slot held by an accepted
	// native row. Release it with ReleaseQueueReservation on completion.
	QueueReservationID string
}

// ProcessorOptions supplies shared observability and optional pre-wired
// admission state to the processor without changing its narrow request core.
type ProcessorOptions struct {
	Metrics        *Metrics
	Admission      *AdmissionController
	Now            func() time.Time
	ConfigRevision uint64
}

// Processor is the transport-independent slice 4.2c request core for an
// already authenticated message/send request: strict parse, authorization,
// resource admission, pre-submission audit decision, narrow submission and
// bounded response. It opens no listener and implements no management,
// mailbox or read route.
type Processor struct {
	cfg            config.PublicGatewayConfig
	limits         config.PublicGatewayLimitsConfig
	authorizer     *Authorizer
	submitter      *SubmissionCapability
	audit          AuditHook
	responses      *ResponseWriter
	admission      *AdmissionController
	metrics        *Metrics
	configRevision uint64
	now            func() time.Time
	nextRequest    func() string
}

// NewProcessor builds the request core with a default bounded admission
// controller and private metrics. A disabled or malformed configuration
// returns an error and creates nothing.
func NewProcessor(cfg config.PublicGatewayConfig, authorizer *Authorizer, submitter *SubmissionCapability, audit AuditHook) (*Processor, error) {
	return NewProcessorWithOptions(cfg, authorizer, submitter, audit, ProcessorOptions{})
}

// NewProcessorWithOptions is NewProcessor with shared observability or an
// explicitly configured admission controller (for example with a controlled
// clock or shared metrics with the final listener).
func NewProcessorWithOptions(cfg config.PublicGatewayConfig, authorizer *Authorizer, submitter *SubmissionCapability, audit AuditHook, opts ProcessorOptions) (*Processor, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) ||
		authorizer == nil || submitter == nil || audit == nil {
		return nil, errors.New("public gateway processor configuration is invalid")
	}
	responses, err := NewResponseWriter(cfg, audit)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now == nil {
		now = authorizer.now
	}
	now = clockOrDefault(now)
	metrics := opts.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}
	admission := opts.Admission
	if admission == nil {
		admission, err = NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Now: now, Metrics: metrics, Audit: audit})
		if err != nil {
			return nil, err
		}
	} else {
		admission.SetObservability(metrics, audit)
		if admission.Limits() != effectiveLimits(cfg.Limits) {
			// An injected controller with different limits is a wiring error;
			// refuse it rather than quietly enforcing a different budget.
			return nil, errors.New("public gateway processor admission limits do not match configuration")
		}
	}
	revision := opts.ConfigRevision
	if revision == 0 {
		revision = ConfigRevision(cfg)
	}
	if submitter.queue != nil {
		submitter.SetObservability(metrics, audit, now)
	}
	responses.now = now
	responses.configRevision = revision
	return &Processor{
		cfg:            cfg,
		limits:         effectiveLimits(cfg.Limits),
		authorizer:     authorizer,
		submitter:      submitter,
		audit:          audit,
		responses:      responses,
		admission:      admission,
		metrics:        metrics,
		configRevision: revision,
		now:            now,
		nextRequest:    func() string { return "gw-" + ids.Random(16) },
	}, nil
}

// Metrics returns the shared bounded counters for local diagnostics.
func (p *Processor) Metrics() *Metrics {
	if p == nil {
		return nil
	}
	return p.metrics
}

// Admission returns the admission controller used by this processor.
func (p *Processor) Admission() *AdmissionController {
	if p == nil {
		return nil
	}
	return p.admission
}

// ReleasePendingReservation releases one committed pending-quota reservation
// when its native row reaches a terminal state.
func (p *Processor) ReleasePendingReservation(token string) bool {
	if p == nil || p.admission == nil {
		return false
	}
	return p.admission.ReleasePending(token)
}

// ReleaseQueueReservation releases one gateway queue-share reservation when
// its native row reaches a terminal state.
func (p *Processor) ReleaseQueueReservation(token string) bool {
	if p == nil || p.submitter == nil {
		return false
	}
	return p.submitter.ReleaseQueueReservation(token)
}

// Health returns a bounded local health and metrics report. The listener slice
// decides availability; this reports the processor's own admission and queue
// state without opening a socket.
func (p *Processor) Health() HealthReport {
	if p == nil {
		return DisabledHealth()
	}
	var queue *QueueAdmission
	if p.submitter != nil {
		queue = p.submitter.queue
	}
	available, reason := true, ""
	var auditStatus *AuditStreamStatus
	if stream, ok := p.audit.(*AuditStream); ok && stream != nil {
		st := stream.Status()
		auditStatus = &st
		if !st.Healthy {
			available, reason = false, "audit_unavailable"
		}
	}
	report := BuildHealth(true, available, reason, p.metrics, p.admission, queue)
	report.Audit = auditStatus
	return report
}

func (p *Processor) emitAudit(ctx context.Context, event AuditEvent) error {
	if event.EventTime == "" {
		event.EventTime = timestampNow(p.now())
	}
	if event.EventID == "" {
		event.EventID = ids.UUIDv7()
	}
	if event.ConfigRevision == 0 {
		event.ConfigRevision = p.configRevision
	}
	if event.RevocationSequence == 0 && event.RegistryRevision != 0 {
		event.RevocationSequence = event.RegistryRevision
	}
	err := p.audit.Emit(ctx, event)
	if err != nil {
		p.metrics.IncAuditFailure()
	} else if event.Decision != "" {
		p.metrics.ObserveDecision(event.Decision, event.Reason)
	}
	return err
}

// terminalAuditContext detaches a terminal submission outcome from client
// cancellation while keeping a bounded audit write deadline. Once the native
// row has been accepted, a disconnect must not erase its durable outcome.
func (p *Processor) terminalAuditContext(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := time.Duration(p.limits.HandlerTimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	base := context.Background()
	if parent != nil {
		base = context.WithoutCancel(parent)
	}
	return context.WithTimeout(base, timeout)
}

func (p *Processor) failure(ctx context.Context, rw http.ResponseWriter, id *JSONID, base AuditEvent, apiErr *APIError) ProcessResult {
	apiErr = canonicalAPIError(apiErr)
	event := base
	event.Event = AuditEventRequestDecision
	event.Decision = auditDecisionForError(apiErr.Code)
	event.Outcome = "refused"
	event.HTTPStatus = apiErr.Status
	event.ErrorCode = apiErr.Code
	event.Reason = apiErr.Reason
	_ = p.emitAudit(ctx, event)
	outcome := p.responses.WriteError(ctx, rw, id, apiErr)
	return ProcessResult{
		Status:           outcome.Status,
		ErrorCode:        outcome.Code,
		Reason:           apiErr.Reason,
		GatewayRequestID: event.GatewayRequestID,
	}
}

// Handle processes one authenticated request body and writes one bounded
// response. Authentication and replay admission have already happened in the
// Authenticator. Parse, authorization, resource admission, audit and
// submission-cancellation failures never call the submission sink.
func (p *Processor) Handle(ctx context.Context, rw http.ResponseWriter, auth *AuthenticatedRequest) ProcessResult {
	if p == nil {
		return ProcessResult{Status: http.StatusServiceUnavailable, ErrorCode: ErrorCodeUnavailable, Reason: "internal"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := time.Duration(p.limits.HandlerTimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	requestID := p.nextRequest()
	base := AuditEvent{
		Side:                "gateway",
		GatewayID:           p.cfg.GatewayID,
		GatewayRequestID:    requestID,
		Method:              http.MethodPost,
		Route:               GatewayRPCPath,
		Operation:           GatewayOperationSend,
		CallerAuthenticated: auth != nil,
	}
	if auth == nil {
		return p.failure(ctx, rw, nil, base, errUnauthorized("unauthenticated"))
	}
	if auth.ClientIP.IsValid() {
		base.SourceAddress = auth.ClientIP.String()
	}
	base.TrustedProxy = auth.TrustedProxy
	if validCallerPrincipal(auth.Caller.Principal) {
		base.CallerPrincipal = auth.Caller.Principal
	}
	if validGatewayID(auth.Caller.KeyID) {
		base.CallerKeyID = auth.Caller.KeyID
	}
	if validAuditCode(auth.ReplayOutcome) {
		base.ReplayOutcome = auth.ReplayOutcome
	} else {
		base.ReplayOutcome = "reserved"
	}
	if ctx.Err() != nil {
		return p.failure(ctx, rw, nil, base, errUnavailable("request_cancelled"))
	}
	parsed, apiErr := ParseSendRequest(auth.Body, p.limits)
	if apiErr != nil {
		return p.failure(ctx, rw, nil, base, apiErr)
	}
	base.JSONRPCIDDigest = jsonRPCIDDigest(parsed.ID)
	base.PayloadBytes = len(parsed.Text)
	decision, apiErr := p.authorizer.Authorize(ctx, auth.Caller, parsed)
	if apiErr != nil {
		return p.failure(ctx, rw, &parsed.ID, base, apiErr)
	}
	// Resource admission runs after the authorization snapshot is resolved so
	// the caller's current registry limits apply, and before the accepted
	// authorization decision is made durable. Exhaustion returns promptly and
	// performs no submission.
	admissionCaller := Caller{
		Principal: decision.CallerPrincipal,
		KeyID:     decision.CallerKeyID,
		Revision:  decision.RegistryRevision,
		Limits:    decision.Limits,
	}
	lease, apiErr := p.admission.AcquireContextDeferredPending(ctx, admissionCaller)
	if apiErr != nil {
		base.CallerPrincipal = decision.CallerPrincipal
		base.CallerKeyID = decision.CallerKeyID
		base.DestinationNode = decision.Destination.Node
		base.DestinationAgent = decision.Destination.Agent
		base.Kind = decision.Kind
		base.ContentType = decision.ContentType
		base.PayloadBytes = decision.PayloadBytes
		base.Deadline = decision.Deadline.UTC().Format(timestampLayout)
		base.RegistryRevision = decision.RegistryRevision
		base.Rule = decision.Rule
		return p.failure(ctx, rw, &parsed.ID, base, apiErr)
	}
	defer lease.Release()
	// Classify an idempotent retry before charging pending quota. Reusing an
	// existing native row or detecting a conflict must not consume or be
	// blocked by the caller's pending budget for already accepted rows; only a
	// request that will create a new row is charged. The sink rechecks under
	// the native store lock, and a late creation charges pending quota before
	// the row is written.
	if disposition, preflightErr := p.submitter.Preflight(ctx, decision); preflightErr == nil &&
		disposition == SubmissionDispositionCreated {
		if apiErr := lease.ChargePending(); apiErr != nil {
			base.CallerPrincipal = decision.CallerPrincipal
			base.CallerKeyID = decision.CallerKeyID
			base.DestinationNode = decision.Destination.Node
			base.DestinationAgent = decision.Destination.Agent
			base.Kind = decision.Kind
			base.ContentType = decision.ContentType
			base.PayloadBytes = decision.PayloadBytes
			base.Deadline = decision.Deadline.UTC().Format(timestampLayout)
			base.RegistryRevision = decision.RegistryRevision
			base.Rule = decision.Rule
			return p.failure(ctx, rw, &parsed.ID, base, apiErr)
		}
	}

	accepted := base
	accepted.CallerPrincipal = decision.CallerPrincipal
	accepted.CallerKeyID = decision.CallerKeyID
	accepted.DestinationNode = decision.Destination.Node
	accepted.DestinationAgent = decision.Destination.Agent
	accepted.Kind = decision.Kind
	accepted.ContentType = decision.ContentType
	accepted.PayloadBytes = decision.PayloadBytes
	accepted.Deadline = decision.Deadline.UTC().Format(timestampLayout)
	accepted.RegistryRevision = decision.RegistryRevision
	accepted.Rule = decision.Rule
	if decision.MessageID != "" {
		accepted.IdempotencyOutcome = "derived"
	} else {
		accepted.IdempotencyOutcome = "per_request"
	}
	accepted.Event = AuditEventAuthorizationDecision
	accepted.Decision = AuditDecisionAuthorized
	accepted.Outcome = "authorized"
	accepted.HTTPStatus = http.StatusOK
	if err := p.emitAudit(ctx, accepted); err != nil {
		apiErr = errUnavailable("audit_unavailable")
		outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
		return ProcessResult{
			Status:           outcome.Status,
			ErrorCode:        outcome.Code,
			Reason:           apiErr.Reason,
			GatewayRequestID: requestID,
		}
	}
	submitCtx := withPendingReservation(ctx, lease.PendingReservation())
	submitCtx = withPendingCharge(submitCtx, lease.ChargePending)
	result, apiErr := p.submitter.Submit(submitCtx, decision)
	if apiErr != nil {
		event := accepted
		event.Event = AuditEventSubmissionOutcome
		event.Decision = auditDecisionForError(apiErr.Code)
		event.Outcome = "refused"
		event.HTTPStatus = apiErr.Status
		event.ErrorCode = apiErr.Code
		event.Reason = apiErr.Reason
		event.NativeMessageID = ""
		outCtx, cancel := p.terminalAuditContext(ctx)
		emitErr := p.emitAudit(outCtx, event)
		cancel()
		if emitErr != nil {
			apiErr = errUnavailable("audit_unavailable")
		}
		outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
		return ProcessResult{
			Status:           outcome.Status,
			ErrorCode:        outcome.Code,
			Reason:           apiErr.Reason,
			GatewayRequestID: requestID,
		}
	}
	// The native row is accepted: keep the pending quota reservation until
	// its terminal notification, and expose both reservation tokens. An
	// idempotent retry that reused an existing native row consumes neither a
	// new pending reservation nor a new queue slot.
	pendingToken := ""
	if !result.ReusedRow() {
		pendingToken = lease.Commit()
		if pendingToken == "" {
			// The pending reservation should always have been charged before
			// a new row was created; fail closed rather than returning an
			// accepted result with untracked pending quota.
			apiErr = errUnavailable("pending_quota_unavailable")
			event := accepted
			event.Event = AuditEventSubmissionOutcome
			event.Decision = auditDecisionForError(apiErr.Code)
			event.Outcome = "refused"
			event.HTTPStatus = apiErr.Status
			event.ErrorCode = apiErr.Code
			event.Reason = apiErr.Reason
			event.NativeMessageID = result.NativeMessageID
			outCtx, cancel := p.terminalAuditContext(ctx)
			emitErr := p.emitAudit(outCtx, event)
			cancel()
			if emitErr != nil {
				apiErr = errUnavailable("audit_unavailable")
			}
			outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
			return ProcessResult{
				Status:               outcome.Status,
				ErrorCode:            outcome.Code,
				Reason:               apiErr.Reason,
				NativeMessageID:      result.NativeMessageID,
				GatewayRequestID:     requestID,
				QueueReservationID:   result.QueueReservationID,
				PendingReservationID: "",
			}
		}
	}
	event := accepted
	event.Event = AuditEventSubmissionOutcome
	event.Decision = AuditDecisionAccepted
	event.Outcome = "submitted"
	event.HTTPStatus = http.StatusOK
	event.NativeMessageID = result.NativeMessageID
	if result.ReusedRow() {
		event.IdempotencyOutcome = "reused"
	}
	outCtx, cancel := p.terminalAuditContext(ctx)
	emitErr := p.emitAudit(outCtx, event)
	cancel()
	if emitErr != nil {
		apiErr = errUnavailable("audit_unavailable")
		outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
		return ProcessResult{
			Status:               outcome.Status,
			ErrorCode:            outcome.Code,
			Reason:               apiErr.Reason,
			NativeMessageID:      result.NativeMessageID,
			GatewayRequestID:     requestID,
			PendingReservationID: pendingToken,
			QueueReservationID:   result.QueueReservationID,
		}
	}

	success := SuccessResult{
		NativeMessageID: result.NativeMessageID,
		Destination:     decision.Destination.String(),
		ContextID:       decision.ContextID,
		MessageID:       decision.MessageID,
	}
	outcome := p.responses.WriteSuccess(ctx, rw, parsed.ID, success)
	if outcome.Status != http.StatusOK || outcome.Code != "" || outcome.Overflow || outcome.Refused {
		return ProcessResult{
			Status:               outcome.Status,
			ErrorCode:            outcome.Code,
			Reason:               "response_refused",
			NativeMessageID:      result.NativeMessageID,
			GatewayRequestID:     requestID,
			PendingReservationID: pendingToken,
			QueueReservationID:   result.QueueReservationID,
		}
	}
	return ProcessResult{
		Status:               outcome.Status,
		Success:              true,
		NativeMessageID:      result.NativeMessageID,
		GatewayRequestID:     requestID,
		PendingReservationID: pendingToken,
		QueueReservationID:   result.QueueReservationID,
	}
}
